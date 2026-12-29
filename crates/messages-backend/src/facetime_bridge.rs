//! Live FaceTime Audio & Video bridge integrating `enclave-imsg` APNs signaling,
//! `enclave-facetime` QuickRelay/SRTP/SFrame/RTP sessions, and `enclave-media`
//! PipeWire WebRTC AEC3 / AAC-ELD / Camera / AVE / AVD pipelines.
//!
//! # Hardware Privacy & Resource Guarantees
//! - No camera, microphone, PipeWire AEC3, or video codec process is EVER opened
//!   at app startup or while idle.
//! - Audio/video pipelines start lazily only once a call is connecting or active.
//! - On hangup, decline, remote leave, `QuickRelayEvent::Closed`, or `Drop`,
//!   `CameraCapture` is stopped first (hardware LED off immediately), followed
//!   by encoder/decoder/audio teardown and `FaceTimeMediaSession::shutdown`.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crossbeam_channel::{Sender, bounded};
use enclave_facetime::keys::{
    AvcBlobEnvelope, MkmMaterial, SkmMaterial, decrypt_avc_blob, verify_qr_material,
};
use enclave_facetime::proto::avc::{AvcData, StreamGroupKind, VcccMessageWrapper, vccc_message_wrapper};
use enclave_facetime::proto::qr::{MaterialType, QuickRelaySignedData};
use enclave_facetime::quickrelay::QuickRelayConfig;
use enclave_facetime::rtp_audio::{PT_AAC_ELD_24KHZ, PT_AAC_ELD_48KHZ, PT_CN};
use enclave_facetime::rtp_video::{CameraStatus, VideoCodec as FtVideoCodec, VideoRotation};
use enclave_facetime::session::{
    CallMode, FaceTimeMediaSession, FaceTimeSessionConfig, MediaCommand, MediaEvent,
};
use enclave_media::{
    AudioCodec, AudioCodecBackend, AudioCodecId, AudioFrame, AudioJitterBuffer, AudioProfile,
    CameraCapture, CameraCaptureConfig, FullDuplexAudio, FullDuplexAudioConfig, JitterPop,
    VideoCodec as MediaVideoCodec, VideoDecoder, VideoDecoderConfig, VideoEncoder,
    VideoEncoderConfig,
};
use imsg::facetime::{
    AvMode, ConversationMessage, ConversationMessageType, FTWireMessage, FaceTimeEvent,
    FaceTimeEventMeta, FaceTimeJoinParams, FaceTimeLink, QuickRelayAllocation,
    build_request_video_upgrade_message, handle_from_uri,
};
use imsg::messages::{BValue, DeviceTarget, write_bplist};
use messages_types::{
    BackendEvent, FaceTimeCallDirection, FaceTimeCallInfo, FaceTimeCallKind, FaceTimeCallPhase,
    FaceTimeVideoFrame, normalize_handle, pretty_handle,
};
use p256::PublicKey as P256PublicKey;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use prost::Message as _;
use rand::RngCore;
use rust_glass::Waker;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::diagnostics::guid_prefix;
use crate::net_watch::EventFdWaker;

/// NIST P-256 `(p - 1) / 2` in big-endian bytes, used to select Apple's canonical `y <= p - y`
/// point when decompressing a 32-byte compact-X NGM public key to SEC1.
const P256_P_HALF_BE: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

/// Default FaceTime Link lifetime (90 days).
pub const DEFAULT_FACETIME_LINK_TTL_SECS: u64 = 90 * 86_400;

/// Expected wire length of a wrapped 32-byte MKM or SKM secret:
/// `eph_pub(65B uncompressed P-256) || AES-256-KW(32B secret = 40B)`.
pub const WRAPPED_SECRET_WIRE_LEN: usize = 105;

// ---------------------------------------------------------------------------
// Crypto, key-format & wire helpers
// ---------------------------------------------------------------------------

/// Convert Apple's 32-byte compact-X NGM P-256 public key (canonical `y <= p - y`)
/// into a 65-byte uncompressed SEC1 verifying key (`0x04 || X || Y`) suitable for
/// [`enclave_facetime::verify_qr_material`].
pub fn compact_x_to_uncompressed_sec1(compact_x: &[u8; 32]) -> Result<[u8; 65], String> {
    let mut even_sec1 = [0u8; 33];
    even_sec1[0] = 0x02;
    even_sec1[1..].copy_from_slice(compact_x);

    let pk_even = P256PublicKey::from_sec1_bytes(&even_sec1)
        .map_err(|e| format!("invalid compact-X P-256 point: {e}"))?;
    let enc_even = pk_even.to_encoded_point(false);
    let even_bytes = enc_even.as_bytes();
    if even_bytes.len() != 65 {
        return Err("unexpected uncompressed SEC1 length".into());
    }

    let y_even = &even_bytes[33..65];
    let chosen_bytes = if y_even <= P256_P_HALF_BE.as_slice() {
        even_bytes.to_vec()
    } else {
        let mut odd_sec1 = [0u8; 33];
        odd_sec1[0] = 0x03;
        odd_sec1[1..].copy_from_slice(compact_x);
        let pk_odd = P256PublicKey::from_sec1_bytes(&odd_sec1)
            .map_err(|e| format!("invalid odd-parity P-256 point: {e}"))?;
        pk_odd.to_encoded_point(false).as_bytes().to_vec()
    };

    let mut out = [0u8; 65];
    out.copy_from_slice(&chosen_bytes);
    Ok(out)
}

/// Extract a peer's 65-byte uncompressed NGM verifying key from a resolved [`DeviceTarget`].
pub fn peer_ngm_verifying_key_from_target(target: &DeviceTarget) -> Option<[u8; 65]> {
    let ngm = target.ngm.as_ref()?;
    compact_x_to_uncompressed_sec1(&ngm.device_public).ok()
}

/// Decode a `QuickRelaySignedData` protobuf envelope and strictly verify its ECDSA-P256
/// `com.apple.FaceTime.QRKeying` signature against `verifying_key_sec1` and `expected_session_id`.
///
/// Returns the authenticated inner payload bytes ONLY when verification succeeds.
pub fn verify_and_extract_signed_qr_material(
    verifying_key_sec1: &[u8],
    raw_signed_bytes: &[u8],
    expected_session_id: &[u8],
) -> Result<Vec<u8>, String> {
    let signed = QuickRelaySignedData::decode(raw_signed_bytes)
        .map_err(|e| format!("malformed QuickRelaySignedData envelope: {e}"))?;
    verify_qr_material(verifying_key_sec1, &signed, expected_session_id)
        .map_err(|e| format!("QRKeying signature verification rejected: {e}"))?;
    Ok(signed.payload)
}

/// Decoded AVConference negotiation identifiers extracted from `AvcData`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerAvcInfo {
    pub participant_uuid: [u8; 16],
    pub audio_ssrc: u32,
    pub video_ssrc: u32,
}

/// Extract `(participant_uuid, audio_ssrc, video_ssrc)` from protobuf-encoded [`AvcData`].
pub fn extract_peer_avc_info(raw: &[u8]) -> Option<PeerAvcInfo> {
    if raw.is_empty() {
        return None;
    }
    let avc = AvcData::decode(raw).ok()?;
    let participant_uuid: [u8; 16] = avc.participant_uuid.as_slice().try_into().ok()?;

    let mut audio_ssrc = 0u32;
    let mut video_ssrc = 0u32;

    if let Some(ref v2) = avc.blob_v2 {
        if let Some(ref mic) = v2.microphone_u1 {
            audio_ssrc = mic.rtp_ssrc;
        }
        if let Some(ref cam) = v2.camera_u1 {
            video_ssrc = cam.rtp_ssrc;
        }
        for grp in &v2.stream_groups {
            if audio_ssrc == 0
                && (grp.stream_group == StreamGroupKind::StreamGroupMicrophone as u32
                    || grp.fourcc == "micr")
            {
                if let Some(s) = grp.streams.first() {
                    audio_ssrc = s.rtp_ssrc;
                }
            }
            if video_ssrc == 0
                && (grp.stream_group == StreamGroupKind::StreamGroupCamera as u32
                    || grp.fourcc == "came")
            {
                if let Some(s) = grp.streams.first() {
                    video_ssrc = s.rtp_ssrc;
                }
            }
        }
    }

    if let Some(ref v1) = avc.blob_v1 {
        if audio_ssrc == 0 {
            if let Some(ref a) = v1.audio_settings {
                audio_ssrc = a.rtp_ssrc;
            }
        }
        if video_ssrc == 0 {
            if let Some(ref v) = v1.video_settings {
                video_ssrc = v.rtp_ssrc;
            }
        }
    }

    Some(PeerAvcInfo {
        participant_uuid,
        audio_ssrc,
        video_ssrc,
    })
}

/// Build an APNs `c = 211` `FTWireMessage` binary plist distributing the 105-byte wrapped
/// 32-byte MKM & SKM secrets alongside their separate salts (`rtmks`, `rtsks`) and IDs
/// (`rtmki`, `rtski`, `smkil`) from [`MkmMaterial`] and [`SkmMaterial`].
#[allow(clippy::too_many_arguments)]
pub fn build_wrapped_keys_bplist(
    group_id: &str,
    local_participant_id: Option<u64>,
    wrapped_mkm: &[u8],
    wrapped_skm: &[u8],
    local_mkm: &MkmMaterial,
    local_skm: &SkmMaterial,
    target_uri: Option<&str>,
    local_avc_data: Option<&[u8]>,
) -> Vec<u8> {
    let mut entries: Vec<(String, BValue)> = Vec::with_capacity(14);
    entries.push(("s".into(), BValue::str(group_id)));
    entries.push(("fanout-groupID-key".into(), BValue::str(group_id)));
    if let Some(pid) = local_participant_id {
        entries.push(("participant-id-key".into(), BValue::UInt(pid)));
    }
    entries.push(("rtmkm".into(), BValue::data(wrapped_mkm)));
    entries.push(("rtmks".into(), BValue::data(&local_mkm.mks)));
    entries.push(("rtmki".into(), BValue::data(&local_mkm.mki)));
    entries.push(("smkil".into(), BValue::UInt(local_mkm.smkil as u64)));
    entries.push(("rtskm".into(), BValue::data(wrapped_skm)));
    entries.push(("rtsks".into(), BValue::data(&local_skm.sks)));
    entries.push(("rtski".into(), BValue::data(&local_skm.ski)));
    if let Some(uri) = target_uri.filter(|u| !u.is_empty()) {
        entries.push(("rtallmkmuri".into(), BValue::str(uri)));
    }
    if let Some(avc) = local_avc_data.filter(|b| !b.is_empty()) {
        entries.push(("participant-data-key".into(), BValue::data(avc)));
    }
    write_bplist(&BValue::Dict(entries))
}

/// Separate salts and identifiers parsed from `FTWireMessage::extra_fields` on `c = 211`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ParsedWrappedKeyMetadata {
    pub mks: Option<[u8; 16]>,
    pub mki: Option<[u8; 16]>,
    pub sks: Option<[u8; 16]>,
    pub ski: Option<[u8; 16]>,
    pub smkil: Option<usize>,
}

impl std::fmt::Debug for ParsedWrappedKeyMetadata {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedWrappedKeyMetadata")
            .field("has_mks", &self.mks.is_some())
            .field("has_mki", &self.mki.is_some())
            .field("has_sks", &self.sks.is_some())
            .field("has_ski", &self.ski.is_some())
            .field("smkil", &self.smkil)
            .finish()
    }
}

/// Parse MKM/SKM salts and IDs carried alongside `rtmkm`/`rtskm` in a `c = 211` `FTWireMessage`.
pub fn parse_wrapped_keys_metadata(wire: &FTWireMessage) -> ParsedWrappedKeyMetadata {
    let get_16 = |keys: &[&str]| -> Option<[u8; 16]> {
        for &k in keys {
            if let Some(bytes) = wire.extra_fields.get(k).and_then(plist::Value::as_data) {
                if bytes.len() == 16 {
                    let mut arr = [0u8; 16];
                    arr.copy_from_slice(bytes);
                    return Some(arr);
                }
                if (k == "rtmki" || k == "mki") && bytes.len() == 2 {
                    let mut arr = [0u8; 16];
                    arr[0] = bytes[0];
                    arr[1] = bytes[1];
                    return Some(arr);
                }
            }
        }
        None
    };

    let smkil = wire.extra_fields.get("smkil").and_then(|v| {
        v.as_unsigned_integer()
            .or_else(|| v.as_signed_integer().and_then(|n| u64::try_from(n).ok()))
            .map(|n| n as usize)
    });

    ParsedWrappedKeyMetadata {
        mks: get_16(&["rtmks", "mks", "media-key-salt-key"]),
        mki: get_16(&["rtmki", "mki", "media-key-id-key"]),
        sks: get_16(&["rtsks", "sks", "session-key-salt-key"]),
        ski: get_16(&["rtski", "ski", "session-key-id-key"]),
        smkil,
    }
}

/// Construct a [`FaceTimeLink`] from a provisioned `Gondola` pseudonym (`pseud:...`) with a fresh
/// uppercase UUIDv4 conversation group ID and optional human-readable link title.
pub fn create_facetime_link_from_pseudonym(
    pseudonym: &str,
    title: Option<String>,
) -> Result<FaceTimeLink, String> {
    let group_uuid = generate_uuid_v4_upper();
    let mut link = FaceTimeLink::generate(pseudonym, group_uuid, DEFAULT_FACETIME_LINK_TTL_SECS)
        .map_err(|e| format!("FaceTime link generation failed: {e}"))?;
    link.link_name = title.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
    Ok(link)
}

/// Generate a random uppercase RFC 4122 UUIDv4 string.
pub fn generate_uuid_v4_upper() -> String {
    let mut b = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13],
        b[14], b[15]
    )
}

fn random_avc_uuid() -> [u8; 16] {
    let mut b = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    b
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn to_media_video_codec(codec: FtVideoCodec) -> MediaVideoCodec {
    match codec {
        FtVideoCodec::H264 => MediaVideoCodec::H264,
        FtVideoCodec::Hevc => MediaVideoCodec::Hevc,
    }
}

fn to_ft_video_codec(codec: MediaVideoCodec) -> FtVideoCodec {
    match codec {
        MediaVideoCodec::H264 => FtVideoCodec::H264,
        MediaVideoCodec::Hevc => FtVideoCodec::Hevc,
    }
}

fn emit_ui_event(event_tx: &Sender<BackendEvent>, waker: Option<&Waker>, ev: BackendEvent) {
    let _ = event_tx.send(ev);
    if let Some(w) = waker {
        w.wake();
    }
}

// ---------------------------------------------------------------------------
// Hardware media pipelines (opened ONLY during active/connecting calls)
// ---------------------------------------------------------------------------

struct InboundAudioPacket {
    payload_type: u8,
    timestamp: u32,
    data: Vec<u8>,
}

/// Full-duplex PipeWire WebRTC AEC3 + AAC-ELD + JitterBuffer pipeline.
struct AudioMediaHandle {
    stop_flag: Arc<AtomicBool>,
    audio: Arc<Mutex<Option<FullDuplexAudio>>>,
    inbound_tx: Option<Sender<InboundAudioPacket>>,
    capture_bridge_thread: Option<JoinHandle<()>>,
    playout_bridge_thread: Option<JoinHandle<()>>,
    status_notice: Option<String>,
}

impl AudioMediaHandle {
    fn start(media_cmd_tx: Sender<MediaCommand>, initial_muted: bool) -> Result<Self, String> {
        let profile = AudioProfile::AacEld24k;
        let audio = FullDuplexAudio::start(FullDuplexAudioConfig {
            profile,
            enable_aec: true,
            allow_aec_fallback: true,
            capture_target: None,
            playback_target: None,
        })
        .map_err(|e| format!("PipeWire audio unavailable: {e}"))?;
        audio.set_mic_muted(initial_muted);

        let mut enc_codec = AudioCodec::open_best(profile);
        let mut dec_codec = AudioCodec::open_best(profile);
        let enc_backend = enc_codec.backend();
        let aec_active = audio.aec_active();
        let status_notice = match (enc_backend, aec_active) {
            (AudioCodecBackend::FdkAacEld, true) => None,
            (AudioCodecBackend::FdkAacEld, false) => {
                Some("Audio active (PipeWire AEC3 unavailable; using default audio)".to_owned())
            }
            (AudioCodecBackend::FfmpegAac, _) => Some(
                "Audio active (libfdk-aac.so.2 unavailable; using FFmpeg AAC fallback)".to_owned(),
            ),
            (AudioCodecBackend::PcmLoopback, _) => {
                Some("Audio active (libfdk-aac.so.2 unavailable; PCM fallback)".to_owned())
            }
        };

        let stop_flag = Arc::new(AtomicBool::new(false));
        let capture_rx = audio.capture_receiver().clone();
        let cap_stop = Arc::clone(&stop_flag);
        let cap_cmd_tx = media_cmd_tx;

        let capture_bridge_thread = thread::Builder::new()
            .name("enclave-ft-aud-tx".to_owned())
            .spawn(move || {
                while !cap_stop.load(Ordering::Acquire) {
                    let frame = match capture_rx.recv_timeout(Duration::from_millis(50)) {
                        Ok(f) => f,
                        Err(crossbeam_channel::RecvTimeoutError::Timeout) => continue,
                        Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
                    };
                    if let Ok(encoded) = enc_codec.encode(&frame.pcm) {
                        if !encoded.is_empty() {
                            let _ = cap_cmd_tx.send(MediaCommand::SendAudioFrame {
                                payload_type: PT_AAC_ELD_24KHZ,
                                timestamp: frame.timestamp_samples as u32,
                                data: encoded,
                                control_data: None,
                            });
                        }
                    }
                }
            })
            .ok();

        let (inbound_tx, inbound_rx) = bounded::<InboundAudioPacket>(64);
        let play_stop = Arc::clone(&stop_flag);
        let audio_shared = Arc::new(Mutex::new(Some(audio)));
        let audio_for_play = Arc::clone(&audio_shared);

        let playout_bridge_thread = thread::Builder::new()
            .name("enclave-ft-aud-rx".to_owned())
            .spawn(move || {
                let mut jitter = AudioJitterBuffer::new(2, 8, profile.frame_samples());
                let mut dec_48k: Option<AudioCodec> = None;
                let frame_step = Duration::from_millis(u64::from(profile.frame_duration_ms()));
                let mut next_tick = Instant::now() + frame_step;
                let mut rx_seq: u16 = 0;

                while !play_stop.load(Ordering::Acquire) {
                    let wait = next_tick.saturating_duration_since(Instant::now());
                    match inbound_rx.recv_timeout(wait.min(Duration::from_millis(20))) {
                        Ok(pkt) => {
                            let pcm_res = match pkt.payload_type {
                                PT_CN => Ok(vec![0i16; profile.frame_samples()]),
                                PT_AAC_ELD_48KHZ => {
                                    let codec48 = dec_48k.get_or_insert_with(|| {
                                        AudioCodec::open_best(AudioProfile::AacEld48k10ms)
                                    });
                                    let id = codec48.codec_id();
                                    codec48.decode(id, &pkt.data)
                                }
                                _ => {
                                    let id = match dec_codec.backend() {
                                        AudioCodecBackend::FdkAacEld => AudioCodecId::AacEld,
                                        AudioCodecBackend::FfmpegAac => AudioCodecId::AacLcAdts,
                                        AudioCodecBackend::PcmLoopback => AudioCodecId::PcmS16Le,
                                    };
                                    dec_codec.decode(id, &pkt.data)
                                }
                            };
                            if let Ok(pcm) = pcm_res {
                                if !pcm.is_empty() {
                                    let frame = AudioFrame {
                                        seq: rx_seq,
                                        timestamp_samples: u64::from(pkt.timestamp),
                                        sample_rate: profile.sample_rate(),
                                        channels: 1,
                                        pcm,
                                    };
                                    rx_seq = rx_seq.wrapping_add(1);
                                    jitter.push(frame);
                                }
                            }
                        }
                        Err(crossbeam_channel::RecvTimeoutError::Timeout) => {}
                        Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
                    }

                    let now = Instant::now();
                    if now >= next_tick {
                        next_tick = now + frame_step;
                        let popped = match jitter.pop() {
                            JitterPop::Buffering => None,
                            JitterPop::Frame(f) => Some(f),
                            JitterPop::PacketLossConcealment { expected_seq, pcm } => {
                                Some(AudioFrame {
                                    seq: expected_seq,
                                    timestamp_samples: u64::from(expected_seq)
                                        * profile.frame_samples() as u64,
                                    sample_rate: profile.sample_rate(),
                                    channels: 1,
                                    pcm,
                                })
                            }
                        };
                        if let Some(frame) = popped {
                            if let Ok(guard) = audio_for_play.lock() {
                                if let Some(ref a) = *guard {
                                    let _ = a.enqueue_playback(frame);
                                }
                            }
                        }
                    }
                }
            })
            .ok();

        Ok(Self {
            stop_flag,
            audio: audio_shared,
            inbound_tx: Some(inbound_tx),
            capture_bridge_thread,
            playout_bridge_thread,
            status_notice,
        })
    }

    fn inbound_sender(&self) -> Option<Sender<InboundAudioPacket>> {
        self.inbound_tx.clone()
    }

    fn set_muted(&self, muted: bool) {
        if let Ok(guard) = self.audio.lock() {
            if let Some(ref a) = *guard {
                a.set_mic_muted(muted);
            }
        }
    }

    fn status_notice(&self) -> Option<&str> {
        self.status_notice.as_deref()
    }

    fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        self.inbound_tx.take();
        let audio = self
            .audio
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(a) = audio {
            a.stop();
        }
        if let Some(h) = self.capture_bridge_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.playout_bridge_thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for AudioMediaHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// PipeWire NV12 camera capture + RGBA self-preview + AVE/SW H.264 encoder pipeline.
struct LocalVideoMediaHandle {
    stop_flag: Arc<AtomicBool>,
    camera: Option<CameraCapture>,
    encoder: Arc<Mutex<Option<VideoEncoder>>>,
    preview_thread: Option<JoinHandle<()>>,
    encode_in_thread: Option<JoinHandle<()>>,
    encode_out_thread: Option<JoinHandle<()>>,
    status_notice: Option<String>,
}

impl LocalVideoMediaHandle {
    fn start(
        call_uuid: String,
        media_cmd_tx: Sender<MediaCommand>,
        event_tx: Sender<BackendEvent>,
        waker: Option<Waker>,
    ) -> Result<Self, String> {
        // Disable CPU-side preview mirroring here because `facetime_ui.rs` mirrors the
        // local self-view PiP on the GPU via `mirrored_uv(...)` (matching MockBackend).
        let cam_cfg = CameraCaptureConfig {
            mirror_preview: false,
            ..CameraCaptureConfig::default()
        };
        let mut camera = CameraCapture::new(cam_cfg)
            .map_err(|e| format!("camera init failed: {e}"))?;
        let preview_rx = camera
            .take_preview_receiver()
            .ok_or_else(|| "camera preview channel unavailable".to_owned())?;
        let nv12_rx = camera
            .take_nv12_receiver()
            .ok_or_else(|| "camera NV12 channel unavailable".to_owned())?;
        camera
            .start_camera()
            .map_err(|e| format!("camera capture unavailable: {e}"))?;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let p_stop = Arc::clone(&stop_flag);
        let p_uuid = call_uuid.clone();
        let p_event_tx = event_tx;
        let p_waker = waker;
        let preview_thread = thread::Builder::new()
            .name("enclave-ft-cam-ui".to_owned())
            .spawn(move || {
                while !p_stop.load(Ordering::Acquire) {
                    match preview_rx
                        .as_channel()
                        .recv_timeout(Duration::from_millis(50))
                    {
                        Ok(rgba) => {
                            let frame = FaceTimeVideoFrame::new(rgba.width, rgba.height, rgba.data);
                            if frame.is_valid() {
                                emit_ui_event(
                                    &p_event_tx,
                                    p_waker.as_ref(),
                                    BackendEvent::FaceTimeLocalVideoFrame {
                                        call_uuid: p_uuid.clone(),
                                        frame,
                                    },
                                );
                            }
                        }
                        Err(crossbeam_channel::RecvTimeoutError::Timeout) => continue,
                        Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
                    }
                }
            })
            .ok();

        let (encoder_shared, encode_in_thread, encode_out_thread, status_notice) =
            match VideoEncoder::start(VideoEncoderConfig::default()) {
                Ok(enc) => {
                    let enc_rx = enc.encoded_receiver().clone();
                    let enc_shared = Arc::new(Mutex::new(Some(enc)));
                    let enc_in = Arc::clone(&enc_shared);
                    let in_stop = Arc::clone(&stop_flag);
                    let in_thread = thread::Builder::new()
                        .name("enclave-ft-vid-enc".to_owned())
                        .spawn(move || {
                            while !in_stop.load(Ordering::Acquire) {
                                match nv12_rx
                                    .as_channel()
                                    .recv_timeout(Duration::from_millis(50))
                                {
                                    Ok(nv12) => {
                                        if let Ok(guard) = enc_in.lock() {
                                            if let Some(ref e) = *guard {
                                                let _ = e.submit_nv12(nv12);
                                            }
                                        }
                                    }
                                    Err(crossbeam_channel::RecvTimeoutError::Timeout) => continue,
                                    Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
                                }
                            }
                        })
                        .ok();

                    let out_stop = Arc::clone(&stop_flag);
                    let out_cmd_tx = media_cmd_tx;
                    let out_thread = thread::Builder::new()
                        .name("enclave-ft-vid-tx".to_owned())
                        .spawn(move || {
                            while !out_stop.load(Ordering::Acquire) {
                                match enc_rx.recv_timeout(Duration::from_millis(50)) {
                                    Ok(au) => {
                                        if au.data.is_empty() {
                                            continue;
                                        }
                                        let rtp_ts =
                                            ((u128::from(au.pts_us) * 24_000) / 1_000_000) as u32;
                                        let _ = out_cmd_tx.send(MediaCommand::SendVideoFrame {
                                            codec: to_ft_video_codec(au.codec),
                                            timestamp: rtp_ts,
                                            is_keyframe: au.is_keyframe,
                                            annex_b: au.data,
                                            image_description: None,
                                            av_footer: None,
                                            rotation: VideoRotation::Deg0,
                                            camera_status: CameraStatus::Front,
                                        });
                                    }
                                    Err(crossbeam_channel::RecvTimeoutError::Timeout) => continue,
                                    Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
                                }
                            }
                        })
                        .ok();
                    (enc_shared, in_thread, out_thread, None)
                }
                Err(err) => (
                    Arc::new(Mutex::new(None)),
                    None,
                    None,
                    Some(format!("Local preview only (video encoder unavailable: {err})")),
                ),
            };

        Ok(Self {
            stop_flag,
            camera: Some(camera),
            encoder: encoder_shared,
            preview_thread,
            encode_in_thread,
            encode_out_thread,
            status_notice,
        })
    }

    fn encoder_handle(&self) -> Arc<Mutex<Option<VideoEncoder>>> {
        Arc::clone(&self.encoder)
    }

    fn status_notice(&self) -> Option<&str> {
        self.status_notice.as_deref()
    }

    fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        // Privacy guarantee: kill camera subprocess FIRST so the hardware LED turns off immediately.
        if let Some(mut cam) = self.camera.take() {
            cam.stop_camera();
        }
        let encoder = self
            .encoder
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(enc) = encoder {
            enc.stop();
        }
        if let Some(h) = self.preview_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.encode_in_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.encode_out_thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for LocalVideoMediaHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Apple AVD VA-API / software H.264/HEVC remote decoder -> bounded latest-frame RGBA8 UI emitter.
struct RemoteVideoMediaHandle {
    codec: Option<MediaVideoCodec>,
    stop_flag: Arc<AtomicBool>,
    decoder: Option<VideoDecoder>,
    frame_thread: Option<JoinHandle<()>>,
}

impl RemoteVideoMediaHandle {
    fn new() -> Self {
        Self {
            codec: None,
            stop_flag: Arc::new(AtomicBool::new(false)),
            decoder: None,
            frame_thread: None,
        }
    }

    fn push_bitstream(
        &mut self,
        call_uuid: &str,
        codec: FtVideoCodec,
        rtp_timestamp: u32,
        annex_b: Vec<u8>,
        event_tx: &Sender<BackendEvent>,
        waker: Option<&Waker>,
    ) {
        let target_codec = to_media_video_codec(codec);
        if self.decoder.is_none() || self.codec != Some(target_codec) {
            self.stop();
            self.stop_flag = Arc::new(AtomicBool::new(false));
            match VideoDecoder::start(VideoDecoderConfig::new(target_codec, 1280, 720)) {
                Ok(mut dec) => {
                    let frame_rx = dec.take_frame_receiver();
                    self.codec = Some(target_codec);
                    self.decoder = Some(dec);
                    if let Some(rx) = frame_rx {
                        let stop = Arc::clone(&self.stop_flag);
                        let uuid = call_uuid.to_owned();
                        let tx = event_tx.clone();
                        let wk = waker.cloned();
                        self.frame_thread = thread::Builder::new()
                            .name("enclave-ft-vdec-ui".to_owned())
                            .spawn(move || {
                                while !stop.load(Ordering::Acquire) {
                                    match rx.as_channel().recv_timeout(Duration::from_millis(50)) {
                                        Ok(rgba) => {
                                            let frame = FaceTimeVideoFrame::new(
                                                rgba.width,
                                                rgba.height,
                                                rgba.data,
                                            );
                                            if frame.is_valid() {
                                                emit_ui_event(
                                                    &tx,
                                                    wk.as_ref(),
                                                    BackendEvent::FaceTimeRemoteVideoFrame {
                                                        call_uuid: uuid.clone(),
                                                        frame,
                                                    },
                                                );
                                            }
                                        }
                                        Err(crossbeam_channel::RecvTimeoutError::Timeout) => {
                                            continue;
                                        }
                                        Err(crossbeam_channel::RecvTimeoutError::Disconnected) => {
                                            break;
                                        }
                                    }
                                }
                            })
                            .ok();
                    }
                }
                Err(err) => {
                    log::warn!(
                        "FaceTime remote video decoder unavailable (call={}): {err}",
                        guid_prefix(call_uuid)
                    );
                    return;
                }
            }
        }

        if let Some(ref dec) = self.decoder {
            let pts_us = (u64::from(rtp_timestamp) * 1_000_000) / 24_000;
            let _ = dec.push_bitstream(pts_us, annex_b);
        }
    }

    fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        if let Some(dec) = self.decoder.take() {
            dec.stop();
        }
        self.codec = None;
        if let Some(h) = self.frame_thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for RemoteVideoMediaHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Shared media sinks accessed directly by the `enclave-ft-events` thread for 0 ms media dispatch.
struct LiveMediaSinks {
    audio_inbound_tx: Option<Sender<InboundAudioPacket>>,
    local_encoder: Option<Arc<Mutex<Option<VideoEncoder>>>>,
    remote_video: RemoteVideoMediaHandle,
    hardware_media_enabled: bool,
    remote_video_announced: bool,
    torn_down: bool,
}

impl LiveMediaSinks {
    fn new(hardware_media_enabled: bool) -> Self {
        Self {
            audio_inbound_tx: None,
            local_encoder: None,
            remote_video: RemoteVideoMediaHandle::new(),
            hardware_media_enabled,
            remote_video_announced: false,
            torn_down: false,
        }
    }

    /// Mark sinks torn down and extract `RemoteVideoMediaHandle` so the caller can stop/join it
    /// strictly OUTSIDE the `sinks` mutex and prevent late frames from respawning decoders.
    fn begin_teardown(&mut self) -> RemoteVideoMediaHandle {
        self.torn_down = true;
        self.audio_inbound_tx = None;
        self.local_encoder = None;
        self.remote_video_announced = false;
        std::mem::replace(&mut self.remote_video, RemoteVideoMediaHandle::new())
    }
}

// ---------------------------------------------------------------------------
// Session signals & outbound actions
// ---------------------------------------------------------------------------

/// Control/lifecycle signals forwarded from `enclave-ft-events` to `BackendWorker`.
#[derive(Debug, Clone)]
pub enum FaceTimeSessionSignal {
    Connected {
        channel_id: u32,
        link_id: u32,
    },
    WrappedPeerKeysReady {
        peer_participant_id: i64,
        wrapped_mkm: Vec<u8>,
        wrapped_skm: Vec<u8>,
    },
    PeerMaterialReceived {
        sender_participant_id: u64,
        material_type: i32,
        content: Vec<u8>,
    },
    ControlMessage {
        participant_id: i64,
        message: VcccMessageWrapper,
    },
    RemoteVideoStarted,
    Error(String),
    Disconnected {
        reason: String,
    },
}

/// Outbound side effects emitted by [`FaceTimeBridge`] for `BackendWorker` to execute on APNs / UI.
#[derive(Debug)]
pub enum FaceTimeAction {
    Emit(BackendEvent),
    NotifyIncoming {
        caller: String,
        is_video: bool,
    },
    AllocateQuickRelay {
        call_uuid: String,
        targets: Vec<DeviceTarget>,
        member_count: u64,
    },
    SendRing {
        params: FaceTimeJoinParams,
        targets: Vec<DeviceTarget>,
    },
    SendAccept {
        params: FaceTimeJoinParams,
        targets: Vec<DeviceTarget>,
    },
    SendPreKey {
        call_uuid: String,
        participant_id: Option<u64>,
        prekey: Vec<u8>,
        targets: Vec<DeviceTarget>,
    },
    /// Send `c = 211` binary plist carrying 105-byte wrapped 32B MKM/SKM secrets PLUS separate
    /// salts (`rtmks`, `rtsks`) and IDs (`rtmki`, `rtski`, `smkil`) to `target`.
    SendWrappedKeysPayload {
        call_uuid: String,
        payload_bplist: Vec<u8>,
        target: DeviceTarget,
    },
    SendLeave {
        call_uuid: String,
        participant_id: Option<u64>,
        is_initiator: bool,
        targets: Vec<DeviceTarget>,
    },
    SendDecline {
        call_uuid: String,
        targets: Vec<DeviceTarget>,
    },
    SendControl {
        message: ConversationMessage,
        targets: Vec<DeviceTarget>,
        sender_override: Option<String>,
    },
}

// ---------------------------------------------------------------------------
// Peer crypto tracking (secrets zeroized on drop, redacted in Debug)
// ---------------------------------------------------------------------------

#[derive(Default, Zeroize, ZeroizeOnDrop)]
struct PeerCryptoSecrets {
    mkm: Option<[u8; 32]>,
    mks: Option<[u8; 16]>,
    skm: Option<[u8; 32]>,
    sks: Option<[u8; 16]>,
}

struct PeerState {
    uri: String,
    participant_id: Option<i64>,
    push_token: Vec<u8>,
    target: Option<DeviceTarget>,
    /// Canonical 65-byte uncompressed SEC1 NGM verifying key (`0x04 || X || Y`).
    ngm_verifying_key_sec1: Option<[u8; 65]>,
    prekey_uncompressed: Option<[u8; 65]>,
    prekey_registered: bool,
    secrets: PeerCryptoSecrets,
    mki: Option<[u8; 16]>,
    ski: Option<[u8; 16]>,
    avc_info: Option<PeerAvcInfo>,
    pending_encrypted_avc_blob: Option<Vec<u8>>,
    media_key_installed: bool,
}

impl std::fmt::Debug for PeerState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerState")
            .field("participant_id", &self.participant_id)
            .field("has_ngm_vk", &self.ngm_verifying_key_sec1.is_some())
            .field("has_prekey", &self.prekey_uncompressed.is_some())
            .field("has_mkm", &self.secrets.mkm.is_some())
            .field("has_mks", &self.secrets.mks.is_some())
            .field("has_mki", &self.mki.is_some())
            .field("has_avc_info", &self.avc_info.is_some())
            .field("media_key_installed", &self.media_key_installed)
            .finish()
    }
}

impl PeerState {
    fn new(uri: String) -> Self {
        Self {
            uri,
            participant_id: None,
            push_token: Vec::new(),
            target: None,
            ngm_verifying_key_sec1: None,
            prekey_uncompressed: None,
            prekey_registered: false,
            secrets: PeerCryptoSecrets::default(),
            mki: None,
            ski: None,
            avc_info: None,
            pending_encrypted_avc_blob: None,
            media_key_installed: false,
        }
    }

    fn apply_target(&mut self, target: DeviceTarget) {
        if self.push_token.is_empty() && !target.push_token.is_empty() {
            self.push_token = target.push_token.clone();
        }
        if self.ngm_verifying_key_sec1.is_none() {
            self.ngm_verifying_key_sec1 = peer_ngm_verifying_key_from_target(&target);
        }
        self.target = Some(target);
    }

    fn try_decrypt_pending_avc(&mut self, session_id: &[u8]) {
        let (Some(skm), Some(sks), Some(ski), Some(raw_blob)) = (
            self.secrets.skm,
            self.secrets.sks,
            self.ski,
            self.pending_encrypted_avc_blob.as_deref(),
        ) else {
            return;
        };
        let Ok(env) = AvcBlobEnvelope::from_bytes(raw_blob) else {
            return;
        };
        let skm_mat = SkmMaterial { skm, sks, ski };
        if let Ok(plain) = decrypt_avc_blob(&skm_mat, session_id, &env) {
            if let Some(avc) = extract_peer_avc_info(&plain) {
                self.avc_info = Some(avc);
                self.pending_encrypted_avc_blob = None;
            }
        }
    }

    fn try_install_media_key(&mut self, session: &FaceTimeMediaSession) -> bool {
        let (Some(pid), Some(mkm), Some(mks), Some(mki), Some(avc)) = (
            self.participant_id,
            self.secrets.mkm,
            self.secrets.mks,
            self.mki,
            self.avc_info,
        ) else {
            return false;
        };
        if avc.audio_ssrc == 0 && avc.video_ssrc == 0 {
            return false;
        }
        let short_mki = [mki[0], mki[1]];
        if session
            .send(MediaCommand::InstallPeerMediaKey {
                participant_id: pid,
                audio_ssrc: avc.audio_ssrc,
                video_ssrc: avc.video_ssrc,
                mkm,
                mks,
                mki: short_mki,
                peer_avc_uuid: avc.participant_uuid,
            })
            .is_ok()
        {
            self.media_key_installed = true;
            return true;
        }
        false
    }
}

struct IncomingCallState {
    info: FaceTimeCallInfo,
    sender_uri: Option<String>,
    sender_token: Option<Vec<u8>>,
    peer_participant_id: Option<i64>,
    uri_to_participant_id: BTreeMap<String, u64>,
    peer_prekey: Option<[u8; 65]>,
    peer_avc_info: Option<PeerAvcInfo>,
    targets: Vec<DeviceTarget>,
}

struct ActiveCallState {
    info: FaceTimeCallInfo,
    self_handle: String,
    is_initiator: bool,
    local_avc_uuid: [u8; 16],
    local_participant_id: Option<i64>,
    session_id: Vec<u8>,
    ngm_signing_key: [u8; 32],
    pending_alloc_request_uuid: Option<String>,
    targets: Vec<DeviceTarget>,
    peers: Vec<PeerState>,
    session: Option<FaceTimeMediaSession>,
    event_router_stop: Arc<AtomicBool>,
    event_router_thread: Option<JoinHandle<()>>,
    sinks: Arc<Mutex<LiveMediaSinks>>,
    audio_media: Option<AudioMediaHandle>,
    local_video_media: Option<LocalVideoMediaHandle>,
    event_tx: Sender<BackendEvent>,
    waker: Option<Waker>,
    hardware_media_enabled: bool,
}

impl ActiveCallState {
    fn local_participant_u64(&self) -> Option<u64> {
        self.local_participant_id.and_then(|p| u64::try_from(p).ok())
    }

    fn ensure_media_started(&mut self) {
        if !self.hardware_media_enabled {
            return;
        }
        let Some(ref session) = self.session else {
            return;
        };
        let cmd_tx = session.command_sender();

        if self.audio_media.is_none() {
            match AudioMediaHandle::start(cmd_tx.clone(), self.info.is_muted) {
                Ok(handle) => {
                    if let Some(notice) = handle.status_notice() {
                        self.info.status_detail = Some(notice.to_owned());
                    }
                    if let Ok(mut guard) = self.sinks.lock() {
                        guard.audio_inbound_tx = handle.inbound_sender();
                    }
                    self.audio_media = Some(handle);
                }
                Err(err) => {
                    log::warn!(
                        "FaceTime audio pipeline fallback (call={}): {err}",
                        guid_prefix(&self.info.call_uuid)
                    );
                    self.info.status_detail = Some(err);
                }
            }
        }

        if self.info.is_video() && self.info.is_camera_on && self.local_video_media.is_none() {
            self.start_local_video(cmd_tx);
        }
    }

    fn start_local_video(&mut self, cmd_tx: Sender<MediaCommand>) {
        if !self.hardware_media_enabled {
            return;
        }
        match LocalVideoMediaHandle::start(
            self.info.call_uuid.clone(),
            cmd_tx,
            self.event_tx.clone(),
            self.waker.clone(),
        ) {
            Ok(handle) => {
                if let Some(notice) = handle.status_notice() {
                    self.info.status_detail = Some(notice.to_owned());
                }
                if let Ok(mut guard) = self.sinks.lock() {
                    guard.local_encoder = Some(handle.encoder_handle());
                }
                self.local_video_media = Some(handle);
            }
            Err(err) => {
                log::warn!(
                    "FaceTime local camera unavailable (call={}): {err}",
                    guid_prefix(&self.info.call_uuid)
                );
                self.info.is_camera_on = false;
                self.info.status_detail = Some(err);
            }
        }
    }

    fn stop_local_video(&mut self) {
        if let Ok(mut guard) = self.sinks.lock() {
            guard.local_encoder = None;
        }
        if let Some(mut vid) = self.local_video_media.take() {
            vid.stop();
        }
    }

    fn teardown_all(&mut self) {
        // 1. Stop camera FIRST so the hardware camera LED turns off immediately.
        self.stop_local_video();

        // 2. Signal router to stop & atomically mark sinks torn down before stopping media
        //    outside the `sinks` mutex so late frames cannot respawn a decoder and `.join()`
        //    never runs under a lock.
        self.event_router_stop.store(true, Ordering::Release);
        let mut extracted_remote_video = self
            .sinks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .begin_teardown();
        extracted_remote_video.stop();
        if let Some(mut aud) = self.audio_media.take() {
            aud.stop();
        }

        // 3. Shut down QuickRelay / SRTP media session and join router thread.
        if let Some(sess) = self.session.take() {
            sess.shutdown();
        }
        if let Some(h) = self.event_router_thread.take() {
            let _ = h.join();
        }

        // 4. Zeroize NGM signing scalar copy held for session start.
        self.ngm_signing_key.zeroize();
    }

    fn find_or_insert_peer_by_uri_or_pid(
        &mut self,
        uri: Option<&str>,
        participant_id: Option<i64>,
        sender_token: Option<&[u8]>,
    ) -> usize {
        if let Some(pid) = participant_id {
            if let Some(idx) = self.peers.iter().position(|p| p.participant_id == Some(pid)) {
                return idx;
            }
        }
        if let Some(tok) = sender_token.filter(|t| !t.is_empty()) {
            if let Some(idx) = self.peers.iter().position(|p| p.push_token.as_slice() == tok) {
                if participant_id.is_some() {
                    self.peers[idx].participant_id = participant_id;
                }
                return idx;
            }
        }
        if let Some(u) = uri.map(normalize_handle).filter(|s| !s.is_empty()) {
            if let Some(idx) = self
                .peers
                .iter()
                .position(|p| p.uri.eq_ignore_ascii_case(&u))
            {
                if participant_id.is_some() && self.peers[idx].participant_id.is_none() {
                    self.peers[idx].participant_id = participant_id;
                }
                return idx;
            }
            let mut peer = PeerState::new(u.clone());
            peer.participant_id = participant_id;
            if let Some(tok) = sender_token {
                peer.push_token = tok.to_vec();
            }
            if let Some(t) = self
                .targets
                .iter()
                .find(|t| {
                    t.participant.eq_ignore_ascii_case(&u)
                        || sender_token.is_some_and(|tok| t.push_token.as_slice() == tok)
                })
                .cloned()
            {
                peer.apply_target(t);
            }
            self.peers.push(peer);
            return self.peers.len() - 1;
        }
        let mut peer = PeerState::new(String::new());
        peer.participant_id = participant_id;
        if let Some(tok) = sender_token {
            peer.push_token = tok.to_vec();
        }
        self.peers.push(peer);
        self.peers.len() - 1
    }

    fn resolve_peer_by_qr_sender(&self, sender_id: u64) -> Option<usize> {
        let session = self.session.as_ref();
        self.peers.iter().position(|p| {
            let Some(raw_pid) = p.participant_id else {
                return false;
            };
            if raw_pid as u64 == sender_id {
                return true;
            }
            session
                .and_then(|s| s.wire_participant_id(raw_pid))
                .is_some_and(|wire_id| wire_id == sender_id)
        })
    }

    fn register_pending_prekeys(&mut self) {
        let Some(ref session) = self.session else {
            return;
        };
        for peer in &mut self.peers {
            if peer.prekey_registered {
                continue;
            }
            if let (Some(pid), Some(pk)) = (peer.participant_id, peer.prekey_uncompressed) {
                let peer_uuid = peer
                    .avc_info
                    .map(|a| a.participant_uuid)
                    .unwrap_or([0u8; 16]);
                if session
                    .send(MediaCommand::RegisterPeerPreKey {
                        participant_id: pid,
                        prekey_uncompressed: pk,
                        peer_avc_uuid: peer_uuid,
                    })
                    .is_ok()
                {
                    peer.prekey_registered = true;
                }
            }
        }
    }
}

impl Drop for ActiveCallState {
    fn drop(&mut self) {
        self.teardown_all();
    }
}

// ---------------------------------------------------------------------------
// FaceTimeBridge coordinator
// ---------------------------------------------------------------------------

/// Shared counters updated lock-free by the event router thread and bridge.
#[derive(Default)]
pub struct FaceTimeBridgeMetrics {
    pub rejected_unverified_materials: AtomicU64,
    pub verified_materials_accepted: AtomicU64,
    pub peer_keys_installed: AtomicU64,
    pub audio_frames_received: AtomicU64,
    pub video_frames_received: AtomicU64,
    pub control_messages_received: AtomicU64,
}

/// Complete live FaceTime Audio & Video call coordinator owned by `BackendWorker`.
pub struct FaceTimeBridge {
    incoming_call: Option<IncomingCallState>,
    active_call: Option<ActiveCallState>,
    created_links: HashMap<String, FaceTimeLink>,
    hardware_media_enabled: bool,
    metrics: Arc<FaceTimeBridgeMetrics>,
    worker_waker: Option<EventFdWaker>,
}

impl FaceTimeBridge {
    /// Create a production FaceTime bridge with hardware PipeWire/Camera/AVE/AVD enabled on demand.
    ///
    /// Opens ZERO hardware devices or threads at creation time.
    pub fn new() -> Self {
        Self {
            incoming_call: None,
            active_call: None,
            created_links: HashMap::new(),
            hardware_media_enabled: true,
            metrics: Arc::new(FaceTimeBridgeMetrics::default()),
            worker_waker: None,
        }
    }

    /// Create an offline/headless bridge with hardware media disabled (for deterministic loopback tests).
    pub fn new_without_hardware_media() -> Self {
        Self {
            incoming_call: None,
            active_call: None,
            created_links: HashMap::new(),
            hardware_media_enabled: false,
            metrics: Arc::new(FaceTimeBridgeMetrics::default()),
            worker_waker: None,
        }
    }

    pub(crate) fn set_worker_waker(&mut self, waker: Option<EventFdWaker>) {
        self.worker_waker = waker;
    }

    pub fn has_active_or_incoming_call(&self) -> bool {
        self.active_call.is_some() || self.incoming_call.is_some()
    }

    pub fn active_call_info(&self) -> Option<&FaceTimeCallInfo> {
        self.active_call.as_ref().map(|c| &c.info)
    }

    pub fn incoming_call_info(&self) -> Option<&FaceTimeCallInfo> {
        self.incoming_call.as_ref().map(|c| &c.info)
    }

    pub fn incoming_peer_handles(&self, call_uuid: &str) -> Option<Vec<String>> {
        self.incoming_call
            .as_ref()
            .filter(|c| c.info.call_uuid == call_uuid)
            .map(|c| c.info.peer_handles.clone())
    }

    pub fn set_incoming_targets(&mut self, call_uuid: &str, targets: Vec<DeviceTarget>) {
        if let Some(ref mut inc) = self.incoming_call {
            if inc.info.call_uuid == call_uuid {
                inc.targets = targets;
            }
        }
    }

    pub fn created_link_count(&self) -> usize {
        self.created_links.len()
    }

    pub fn metrics(&self) -> &FaceTimeBridgeMetrics {
        &self.metrics
    }

    /// Direct command access to the active [`FaceTimeMediaSession`] (used in loopback tests).
    pub fn active_session(&self) -> Option<&FaceTimeMediaSession> {
        self.active_call.as_ref().and_then(|c| c.session.as_ref())
    }

    /// Start an outgoing FaceTime Audio or Video call and request QuickRelay allocation (`c = 200`).
    #[allow(clippy::too_many_arguments)]
    pub fn start_outgoing_call(
        &mut self,
        self_handle: String,
        chat_id: Option<String>,
        peer_handles: Vec<String>,
        display_name: String,
        kind: FaceTimeCallKind,
        targets: Vec<DeviceTarget>,
        ngm_signing_key: [u8; 32],
        event_tx: Sender<BackendEvent>,
        waker: Option<Waker>,
    ) -> Vec<FaceTimeAction> {
        if self.active_call.is_some() {
            return vec![FaceTimeAction::Emit(BackendEvent::Toast {
                is_warning: true,
                message: "A FaceTime call is already in progress".to_owned(),
            })];
        }

        let call_uuid = generate_uuid_v4_upper();
        let local_avc_uuid = random_avc_uuid();
        let info = FaceTimeCallInfo {
            call_uuid: call_uuid.clone(),
            peer_handles: peer_handles.clone(),
            display_name,
            chat_id,
            kind,
            direction: FaceTimeCallDirection::Outgoing,
            phase: FaceTimeCallPhase::Ringing,
            started_at_unix: None,
            is_muted: false,
            is_camera_on: kind == FaceTimeCallKind::Video,
            is_remote_video_active: false,
            status_detail: Some("Allocating QuickRelay…".to_owned()),
            link_url: None,
        };

        let mut peers = Vec::new();
        for uri in &peer_handles {
            let mut peer = PeerState::new(uri.clone());
            if let Some(t) = targets
                .iter()
                .find(|t| t.participant.eq_ignore_ascii_case(uri))
                .cloned()
            {
                peer.apply_target(t);
            }
            peers.push(peer);
        }

        let member_count = (peer_handles.len() + 1) as u64;
        self.active_call = Some(ActiveCallState {
            info: info.clone(),
            self_handle,
            is_initiator: true,
            local_avc_uuid,
            local_participant_id: None,
            session_id: Vec::new(),
            ngm_signing_key,
            pending_alloc_request_uuid: None,
            targets: targets.clone(),
            peers,
            session: None,
            event_router_stop: Arc::new(AtomicBool::new(false)),
            event_router_thread: None,
            sinks: Arc::new(Mutex::new(LiveMediaSinks::new(self.hardware_media_enabled))),
            audio_media: None,
            local_video_media: None,
            event_tx,
            waker,
            hardware_media_enabled: self.hardware_media_enabled,
        });

        log::info!(
            "FaceTime outgoing call initiated (call={}, kind={kind:?}, peers={})",
            guid_prefix(&call_uuid),
            peer_handles.len()
        );

        vec![
            FaceTimeAction::Emit(BackendEvent::FaceTimeCallUpdated(info)),
            FaceTimeAction::AllocateQuickRelay {
                call_uuid,
                targets,
                member_count,
            },
        ]
    }

    /// Record the correlating `c = 200` QuickRelay allocation request UUID once sent over APNs.
    pub fn record_alloc_request_uuid(&mut self, call_uuid: &str, request_uuid: String) {
        if let Some(ref mut call) = self.active_call {
            if call.info.call_uuid == call_uuid {
                call.pending_alloc_request_uuid = Some(request_uuid);
            }
        }
    }

    /// Accept a pending incoming FaceTime call (`with_video` selects Audio vs Video answer).
    #[allow(clippy::too_many_arguments)]
    pub fn accept_incoming_call(
        &mut self,
        call_uuid: &str,
        with_video: bool,
        self_handle: String,
        targets: Vec<DeviceTarget>,
        ngm_signing_key: [u8; 32],
        event_tx: Sender<BackendEvent>,
        waker: Option<Waker>,
    ) -> Vec<FaceTimeAction> {
        let Some(incoming) = self
            .incoming_call
            .take_if(|inc| inc.info.call_uuid == call_uuid)
        else {
            return vec![FaceTimeAction::Emit(BackendEvent::Toast {
                is_warning: true,
                message: "No matching incoming FaceTime call to accept".to_owned(),
            })];
        };

        // Tear down any superseded call cleanly first.
        let mut actions = Vec::new();
        if self.active_call.is_some() {
            actions.extend(self.end_active_call_internal("Replaced by incoming call"));
        }

        let mut info = incoming.info;
        info.kind = if with_video {
            FaceTimeCallKind::Video
        } else {
            FaceTimeCallKind::Audio
        };
        info.phase = FaceTimeCallPhase::Connecting;
        info.is_camera_on = with_video;
        info.status_detail = Some("Connecting…".to_owned());

        let effective_targets = if targets.is_empty() {
            incoming.targets
        } else {
            targets
        };

        let mut peers = Vec::new();
        for uri in &info.peer_handles {
            let mut peer = PeerState::new(uri.clone());
            if let Some(&pid) = incoming
                .uri_to_participant_id
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(uri))
                .map(|(_, v)| v)
            {
                peer.participant_id = Some(pid as i64);
            }
            if incoming
                .sender_uri
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case(uri))
            {
                if peer.participant_id.is_none() {
                    peer.participant_id = incoming.peer_participant_id;
                }
                peer.prekey_uncompressed = incoming.peer_prekey;
                peer.avc_info = incoming.peer_avc_info;
                if let Some(ref tok) = incoming.sender_token {
                    peer.push_token = tok.clone();
                }
            }
            if let Some(t) = effective_targets
                .iter()
                .find(|t| {
                    t.participant.eq_ignore_ascii_case(uri)
                        || (!peer.push_token.is_empty() && t.push_token == peer.push_token)
                })
                .cloned()
            {
                peer.apply_target(t);
            }
            peers.push(peer);
        }

        let member_count = (info.peer_handles.len() + 1).max(2) as u64;
        self.active_call = Some(ActiveCallState {
            info: info.clone(),
            self_handle,
            is_initiator: false,
            local_avc_uuid: random_avc_uuid(),
            local_participant_id: None,
            session_id: Vec::new(),
            ngm_signing_key,
            pending_alloc_request_uuid: None,
            targets: effective_targets.clone(),
            peers,
            session: None,
            event_router_stop: Arc::new(AtomicBool::new(false)),
            event_router_thread: None,
            sinks: Arc::new(Mutex::new(LiveMediaSinks::new(self.hardware_media_enabled))),
            audio_media: None,
            local_video_media: None,
            event_tx,
            waker,
            hardware_media_enabled: self.hardware_media_enabled,
        });

        log::info!(
            "FaceTime incoming call accepted (call={}, with_video={with_video})",
            guid_prefix(call_uuid)
        );

        actions.push(FaceTimeAction::Emit(BackendEvent::FaceTimeCallUpdated(info)));
        actions.push(FaceTimeAction::AllocateQuickRelay {
            call_uuid: call_uuid.to_owned(),
            targets: effective_targets,
            member_count,
        });
        actions
    }

    /// Decline an incoming FaceTime call (`c = 242` `Decline`) and tear down cleanly.
    pub fn decline_call(&mut self, call_uuid: &str) -> Vec<FaceTimeAction> {
        let mut actions = Vec::new();
        if let Some(inc) = self
            .incoming_call
            .take_if(|c| c.info.call_uuid == call_uuid)
        {
            if !inc.targets.is_empty() {
                actions.push(FaceTimeAction::SendDecline {
                    call_uuid: call_uuid.to_owned(),
                    targets: inc.targets,
                });
            }
            actions.push(FaceTimeAction::Emit(BackendEvent::FaceTimeCallEnded {
                call_uuid: call_uuid.to_owned(),
                reason: "Declined".to_owned(),
            }));
            log::info!("FaceTime incoming call declined (call={})", guid_prefix(call_uuid));
            return actions;
        }
        if self
            .active_call
            .as_ref()
            .is_some_and(|c| c.info.call_uuid == call_uuid)
        {
            return self.end_active_call_internal("Declined");
        }
        actions.push(FaceTimeAction::Emit(BackendEvent::FaceTimeCallEnded {
            call_uuid: call_uuid.to_owned(),
            reason: "Declined".to_owned(),
        }));
        actions
    }

    /// Hang up an active or incoming FaceTime call immediately (camera LED off, audio/AEC stopped,
    /// QuickRelay disconnected, APNs `c = 208` Leave sent).
    pub fn end_call(&mut self, call_uuid: &str) -> Vec<FaceTimeAction> {
        if self
            .active_call
            .as_ref()
            .is_some_and(|c| c.info.call_uuid == call_uuid)
        {
            return self.end_active_call_internal("Call Ended");
        }
        if self
            .incoming_call
            .as_ref()
            .is_some_and(|c| c.info.call_uuid == call_uuid)
        {
            return self.decline_call(call_uuid);
        }
        vec![FaceTimeAction::Emit(BackendEvent::FaceTimeCallEnded {
            call_uuid: call_uuid.to_owned(),
            reason: "Call Ended".to_owned(),
        })]
    }

    /// Toggle local microphone mute for an active FaceTime call.
    pub fn toggle_mute(&mut self, call_uuid: &str) -> Vec<FaceTimeAction> {
        let Some(ref mut call) = self.active_call else {
            return Vec::new();
        };
        if call.info.call_uuid != call_uuid {
            return Vec::new();
        }
        call.info.is_muted = !call.info.is_muted;
        if let Some(ref aud) = call.audio_media {
            aud.set_muted(call.info.is_muted);
        }
        if let Some(ref sess) = call.session {
            let _ = sess.send(MediaCommand::SetAudioMuted(call.info.is_muted));
        }
        log::info!(
            "FaceTime mute toggled (call={}, muted={})",
            guid_prefix(call_uuid),
            call.info.is_muted
        );
        vec![FaceTimeAction::Emit(BackendEvent::FaceTimeCallUpdated(
            call.info.clone(),
        ))]
    }

    /// Toggle local camera capture for an active FaceTime call.
    ///
    /// Turning camera OFF immediately drops `CameraCapture` (LED off!) and `VideoEncoder`.
    pub fn toggle_camera(&mut self, call_uuid: &str) -> Vec<FaceTimeAction> {
        let Some(ref mut call) = self.active_call else {
            return Vec::new();
        };
        if call.info.call_uuid != call_uuid {
            return Vec::new();
        }
        let next_on = !call.info.is_camera_on;
        call.info.is_camera_on = next_on;
        if next_on {
            call.info.kind = FaceTimeCallKind::Video;
            if let Some(ref sess) = call.session {
                let cmd_tx = sess.command_sender();
                let _ = sess.send(MediaCommand::SetVideoEnabled(true));
                if call.local_video_media.is_none() {
                    call.start_local_video(cmd_tx);
                }
            }
        } else {
            call.stop_local_video();
            if let Some(ref sess) = call.session {
                let _ = sess.send(MediaCommand::SetVideoEnabled(false));
            }
        }
        log::info!(
            "FaceTime camera toggled (call={}, camera_on={})",
            guid_prefix(call_uuid),
            call.info.is_camera_on
        );
        vec![FaceTimeAction::Emit(BackendEvent::FaceTimeCallUpdated(
            call.info.clone(),
        ))]
    }

    /// Upgrade an active FaceTime Audio call to FaceTime Video.
    pub fn upgrade_to_video(&mut self, call_uuid: &str) -> Vec<FaceTimeAction> {
        let Some(ref mut call) = self.active_call else {
            return Vec::new();
        };
        if call.info.call_uuid != call_uuid {
            return Vec::new();
        }
        call.info.kind = FaceTimeCallKind::Video;
        call.info.is_camera_on = true;
        call.info.status_detail = Some("Upgrading to FaceTime Video…".to_owned());

        if let Some(ref sess) = call.session {
            let cmd_tx = sess.command_sender();
            let _ = sess.send(MediaCommand::RequestVideoUpgrade);
            if call.local_video_media.is_none() {
                call.start_local_video(cmd_tx);
            }
        }

        let mut actions = vec![FaceTimeAction::Emit(BackendEvent::FaceTimeCallUpdated(
            call.info.clone(),
        ))];
        if !call.targets.is_empty() {
            let msg = build_request_video_upgrade_message(call_uuid);
            actions.push(FaceTimeAction::SendControl {
                message: msg,
                targets: call.targets.clone(),
                sender_override: None,
            });
        }
        log::info!(
            "FaceTime audio->video upgrade requested (call={})",
            guid_prefix(call_uuid)
        );
        actions
    }

    /// Store a newly provisioned [`FaceTimeLink`], attach it to any active call, and emit
    /// [`BackendEvent::FaceTimeLinkCreated`].
    pub fn register_created_link(
        &mut self,
        link: FaceTimeLink,
        chat_id: Option<String>,
        self_handle: Option<&str>,
    ) -> Vec<FaceTimeAction> {
        const MAX_CREATED_LINKS: usize = 64;
        let url = link.url();
        let originator = self_handle.map(handle_from_uri);
        let link_msg = link.build_link_created_message(originator);
        if self.created_links.len() >= MAX_CREATED_LINKS
            && !self.created_links.contains_key(&link.pseudonym)
        {
            if let Some(oldest_key) = self
                .created_links
                .iter()
                .min_by(|(_, a), (_, b)| a.creation_epoch_secs.total_cmp(&b.creation_epoch_secs))
                .map(|(k, _)| k.clone())
            {
                self.created_links.remove(&oldest_key);
            }
        }
        self.created_links.insert(link.pseudonym.clone(), link);

        let mut actions = Vec::new();
        if let Some(ref mut call) = self.active_call {
            if chat_id.is_none() || call.info.chat_id == chat_id {
                call.info.link_url = Some(url.clone());
                if !call.targets.is_empty() {
                    actions.push(FaceTimeAction::SendControl {
                        message: link_msg,
                        targets: call.targets.clone(),
                        sender_override: None,
                    });
                }
                actions.push(FaceTimeAction::Emit(BackendEvent::FaceTimeCallUpdated(
                    call.info.clone(),
                )));
            }
        }
        actions.push(FaceTimeAction::Emit(BackendEvent::FaceTimeLinkCreated {
            url,
            chat_id,
        }));
        actions
    }

    /// Handle an incoming APNs [`FaceTimeEvent`] (`c = 200..242`) delivered by `imsg::Messenger`.
    pub fn handle_apns_event<F>(
        &mut self,
        event: FaceTimeEvent,
        resolve_display_and_chat: F,
        signal_tx: Sender<(String, FaceTimeSessionSignal)>,
    ) -> Vec<FaceTimeAction>
    where
        F: Fn(&str) -> (String, Option<String>),
    {
        match event {
            FaceTimeEvent::QuickRelayAllocation(alloc) => {
                self.handle_quickrelay_allocation(alloc, signal_tx)
            }
            FaceTimeEvent::Join {
                wire,
                av_mode,
                is_ring,
                meta,
                ..
            } => self.handle_apns_join(wire, av_mode, is_ring, meta, resolve_display_and_chat),
            FaceTimeEvent::Leave { wire, meta, .. } => self.handle_apns_leave(wire, meta),
            FaceTimeEvent::Update { wire, .. } => self.handle_apns_update(wire),
            FaceTimeEvent::PreKey { wire, meta, .. } => self.handle_apns_prekey(wire, meta),
            FaceTimeEvent::WrappedKeys { wire, meta, .. } => {
                self.handle_apns_wrapped_keys(wire, meta)
            }
            FaceTimeEvent::Control { message, meta, .. } => self.handle_apns_control(message, meta),
            FaceTimeEvent::SendConfirm { uuid, status, .. } => {
                if status != 0 {
                    log::warn!(
                        "FaceTime APNs SendConfirm failed (guid={}, status={status})",
                        uuid.as_deref().map(guid_prefix).unwrap_or("-")
                    );
                }
                Vec::new()
            }
            FaceTimeEvent::Error {
                for_uuid,
                status,
                error,
                ..
            } => {
                let detail = error.unwrap_or_else(|| format!("status={status:?}"));
                log::warn!(
                    "FaceTime APNs wire error (guid={}, status={status:?}): {detail}",
                    for_uuid.as_deref().map(guid_prefix).unwrap_or("-")
                );
                if let Some(ref mut call) = self.active_call {
                    call.info.status_detail = Some(format!("Signaling notice: {detail}"));
                    return vec![FaceTimeAction::Emit(BackendEvent::FaceTimeCallUpdated(
                        call.info.clone(),
                    ))];
                }
                Vec::new()
            }
            FaceTimeEvent::Unknown { command, .. } => {
                log::debug!("Ignoring unknown FaceTime APNs command c={command}");
                Vec::new()
            }
        }
    }

    fn handle_quickrelay_allocation(
        &mut self,
        alloc: QuickRelayAllocation,
        signal_tx: Sender<(String, FaceTimeSessionSignal)>,
    ) -> Vec<FaceTimeAction> {
        let Some(ref mut call) = self.active_call else {
            log::debug!("Received QuickRelay allocation with no active FaceTime call; ignoring");
            return Vec::new();
        };

        if call.session.is_some() {
            log::debug!(
                "Ignoring duplicate QuickRelay allocation for already-started FaceTime call={}",
                guid_prefix(&call.info.call_uuid)
            );
            return Vec::new();
        }

        // Match correlating request UUID if we recorded one.
        if let (Some(expected), Some(actual)) = (
            call.pending_alloc_request_uuid.as_deref(),
            alloc.request_uuid.as_deref(),
        ) {
            if !expected.eq_ignore_ascii_case(actual) {
                log::debug!(
                    "Ignoring stale QuickRelay allocation (expected={}, got={})",
                    guid_prefix(expected),
                    guid_prefix(actual)
                );
                return Vec::new();
            }
        }

        // CRITICAL REQUIREMENT #2: Pass RAW participant IDs to QuickRelayConfig;
        // QuickRelayLink handles HMAC obfuscation via `wire_participant_id`.
        let qr_cfg = QuickRelayConfig::new(
            alloc.relay_socket_addr(),
            alloc.session_key.clone(),
            alloc.session_token.clone(),
            alloc.relay_id.clone(),
            alloc.session_id.clone(),
            alloc.participant_id,
        );

        let call_mode = if call.info.peer_handles.len() <= 1 {
            CallMode::OneToOne
        } else {
            CallMode::Group
        };
        let mut sess_cfg = FaceTimeSessionConfig::new(
            call.info.call_uuid.clone(),
            alloc.session_id.clone(),
            call.local_avc_uuid,
            alloc.participant_id,
        );
        sess_cfg.call_mode = call_mode;
        sess_cfg.audio_only = !call.info.is_video();
        // CRITICAL REQUIREMENT #5: Always wire real NGM P-256 signing key.
        sess_cfg.ngm_signing_key = Some(call.ngm_signing_key);
        sess_cfg.relay = Some(qr_cfg);

        let session = match FaceTimeMediaSession::start(sess_cfg) {
            Ok(s) => s,
            Err(err) => {
                log::error!(
                    "Failed starting FaceTimeMediaSession (call={}): {err}",
                    guid_prefix(&call.info.call_uuid)
                );
                return self.end_active_call_internal(&format!("Media session failed: {err}"));
            }
        };

        call.local_participant_id = Some(alloc.participant_id);
        call.session_id = alloc.session_id.clone();

        // Record assigned raw participant IDs from QuickRelay `qal`.
        let mut uri_to_pid = BTreeMap::new();
        if let Ok(local_u64) = u64::try_from(alloc.participant_id) {
            uri_to_pid.insert(call.self_handle.clone(), local_u64);
        }
        for p in &alloc.participants {
            if p.participant_id == alloc.participant_id {
                continue;
            }
            let norm = normalize_handle(&p.uri);
            if let Ok(pid_u64) = u64::try_from(p.participant_id) {
                if !norm.is_empty() {
                    uri_to_pid.insert(norm.clone(), pid_u64);
                }
            }
            let idx = call.find_or_insert_peer_by_uri_or_pid(
                (!norm.is_empty()).then_some(norm.as_str()),
                Some(p.participant_id),
                (!p.push_token.is_empty()).then_some(p.push_token.as_slice()),
            );
            call.peers[idx].participant_id = Some(p.participant_id);
        }

        let local_prekey = session.local_prekey_uncompressed().to_vec();
        let local_avc_bytes = session.local_avc_data().encode_to_vec();

        // Spawn 0-ms media/control event router thread for this session.
        let router = spawn_session_event_router(
            call.info.call_uuid.clone(),
            session.event_receiver().clone(),
            Arc::clone(&call.event_router_stop),
            Arc::clone(&call.sinks),
            Arc::clone(&self.metrics),
            call.event_tx.clone(),
            call.waker.clone(),
            signal_tx,
            self.worker_waker.clone(),
        );
        call.session = Some(session);
        call.event_router_thread = router;

        // Register any peer PreKeys that arrived ahead of QuickRelay allocation (e.g. incoming Join).
        call.register_pending_prekeys();

        let av_mode = if call.info.is_video() {
            AvMode::Video
        } else {
            AvMode::Audio
        };
        let mut members = vec![call.self_handle.clone()];
        for h in &call.info.peer_handles {
            if !members.iter().any(|m| m.eq_ignore_ascii_case(h)) {
                members.push(h.clone());
            }
        }
        let mut join_params = FaceTimeJoinParams::new(call.info.call_uuid.clone(), members, av_mode);
        join_params.participant_id = call.local_participant_u64();
        join_params.uri_to_participant_id = uri_to_pid;
        join_params.prekey = Some(local_prekey.clone());
        join_params.participant_data = Some(local_avc_bytes);

        let mut actions = Vec::new();
        if call.is_initiator {
            call.info.status_detail = Some("Ringing…".to_owned());
            actions.push(FaceTimeAction::SendRing {
                params: join_params,
                targets: call.targets.clone(),
            });
        } else {
            call.info.phase = FaceTimeCallPhase::Connecting;
            call.info.status_detail = Some("Connecting media…".to_owned());
            call.ensure_media_started();
            actions.push(FaceTimeAction::SendAccept {
                params: join_params,
                targets: call.targets.clone(),
            });
        }

        actions.push(FaceTimeAction::SendPreKey {
            call_uuid: call.info.call_uuid.clone(),
            participant_id: call.local_participant_u64(),
            prekey: local_prekey,
            targets: call.targets.clone(),
        });
        actions.push(FaceTimeAction::Emit(BackendEvent::FaceTimeCallUpdated(
            call.info.clone(),
        )));

        log::info!(
            "FaceTime QuickRelay session started (call={}, local_pid={}, qal_peers={})",
            guid_prefix(&call.info.call_uuid),
            alloc.participant_id,
            alloc.participants.len()
        );
        actions
    }

    fn handle_apns_join<F>(
        &mut self,
        wire: FTWireMessage,
        av_mode: AvMode,
        is_ring: bool,
        meta: FaceTimeEventMeta,
        resolve_display_and_chat: F,
    ) -> Vec<FaceTimeAction>
    where
        F: Fn(&str) -> (String, Option<String>),
    {
        let group_id = wire.group_id.trim().to_owned();
        if group_id.is_empty() {
            return Vec::new();
        }

        let peer_prekey = wire
            .prekey
            .as_deref()
            .and_then(|pk| <[u8; 65]>::try_from(pk).ok())
            .filter(|pk| pk[0] == 0x04);
        let peer_avc = wire
            .participant_data
            .as_deref()
            .and_then(extract_peer_avc_info);
        let sender_pid = wire.participant_id.map(|p| p as i64);

        // Case 1: Matches our active outgoing/connecting call -> remote peer answered/joined!
        if let Some(ref mut call) = self.active_call {
            if call.info.call_uuid.eq_ignore_ascii_case(&group_id) {
                let idx = call.find_or_insert_peer_by_uri_or_pid(
                    meta.sender.as_deref(),
                    sender_pid,
                    meta.sender_token.as_deref(),
                );
                if let Some(pk) = peer_prekey {
                    call.peers[idx].prekey_uncompressed = Some(pk);
                }
                if let Some(avc) = peer_avc {
                    call.peers[idx].avc_info = Some(avc);
                }
                for (uri, pid) in &wire.uri_to_participant_id {
                    let norm = normalize_handle(uri);
                    if !norm.eq_ignore_ascii_case(&call.self_handle) {
                        let p_idx =
                            call.find_or_insert_peer_by_uri_or_pid(Some(&norm), Some(*pid as i64), None);
                        call.peers[p_idx].participant_id = Some(*pid as i64);
                    }
                }
                if av_mode.is_video() {
                    call.info.is_remote_video_active = true;
                }
                if call.info.phase == FaceTimeCallPhase::Ringing {
                    call.info.phase = FaceTimeCallPhase::Connecting;
                    call.info.status_detail = Some("Peer joined — exchanging keys…".to_owned());
                }
                call.register_pending_prekeys();
                call.ensure_media_started();

                let mut installed_now = false;
                if let Some(ref session) = call.session {
                    if call.peers[idx].try_install_media_key(session) {
                        self.metrics
                            .peer_keys_installed
                            .fetch_add(1, Ordering::Relaxed);
                        installed_now = true;
                    }
                }
                if installed_now && call.info.phase != FaceTimeCallPhase::Active {
                    call.info.phase = FaceTimeCallPhase::Active;
                    if call.info.started_at_unix.is_none() {
                        call.info.started_at_unix = Some(now_unix_secs());
                    }
                    call.info.status_detail = None;
                }

                log::info!(
                    "FaceTime peer joined active call (call={}, av_mode={av_mode:?})",
                    guid_prefix(&group_id)
                );
                return vec![FaceTimeAction::Emit(BackendEvent::FaceTimeCallUpdated(
                    call.info.clone(),
                ))];
            }
        }

        // Case 2: New incoming call ring invitation!
        if !is_ring {
            return Vec::new();
        }
        if self
            .incoming_call
            .as_ref()
            .is_some_and(|inc| inc.info.call_uuid.eq_ignore_ascii_case(&group_id))
        {
            return Vec::new();
        }

        let sender_uri = meta
            .sender
            .as_deref()
            .map(normalize_handle)
            .filter(|s| !s.is_empty());
        let mut peer_handles: Vec<String> = wire
            .group_members
            .iter()
            .map(|m| normalize_handle(m))
            .filter(|m| !m.is_empty())
            .collect();
        if let Some(ref s) = sender_uri {
            if !peer_handles.iter().any(|h| h.eq_ignore_ascii_case(s)) {
                peer_handles.insert(0, s.clone());
            }
        }
        let primary_caller = sender_uri
            .clone()
            .or_else(|| peer_handles.first().cloned())
            .unwrap_or_else(|| "Unknown Caller".to_owned());
        let (display_name, chat_id) = resolve_display_and_chat(&primary_caller);
        let display_name = if display_name.trim().is_empty() {
            pretty_handle(&primary_caller)
        } else {
            display_name
        };

        let kind = if av_mode.is_video() {
            FaceTimeCallKind::Video
        } else {
            FaceTimeCallKind::Audio
        };
        let info = FaceTimeCallInfo {
            call_uuid: group_id.clone(),
            peer_handles,
            display_name: display_name.clone(),
            chat_id,
            kind,
            direction: FaceTimeCallDirection::Incoming,
            phase: FaceTimeCallPhase::Ringing,
            started_at_unix: None,
            is_muted: false,
            is_camera_on: false,
            is_remote_video_active: av_mode.is_video(),
            status_detail: Some(if av_mode.is_video() {
                "Incoming FaceTime Video".to_owned()
            } else {
                "Incoming FaceTime Audio".to_owned()
            }),
            link_url: None,
        };

        self.incoming_call = Some(IncomingCallState {
            info: info.clone(),
            sender_uri,
            sender_token: meta.sender_token,
            peer_participant_id: sender_pid,
            uri_to_participant_id: wire.uri_to_participant_id,
            peer_prekey,
            peer_avc_info: peer_avc,
            targets: Vec::new(),
        });

        log::info!(
            "FaceTime incoming call ringing (call={}, kind={kind:?})",
            guid_prefix(&group_id)
        );
        vec![
            FaceTimeAction::Emit(BackendEvent::IncomingFaceTimeCall(info)),
            FaceTimeAction::NotifyIncoming {
                caller: display_name,
                is_video: kind == FaceTimeCallKind::Video,
            },
        ]
    }

    fn handle_apns_leave(&mut self, wire: FTWireMessage, meta: FaceTimeEventMeta) -> Vec<FaceTimeAction> {
        let group_id = wire.group_id.trim().to_owned();
        if group_id.is_empty() {
            return Vec::new();
        }
        if self
            .incoming_call
            .as_ref()
            .is_some_and(|inc| inc.info.call_uuid.eq_ignore_ascii_case(&group_id))
        {
            self.incoming_call = None;
            log::info!(
                "FaceTime incoming call cancelled by caller (call={})",
                guid_prefix(&group_id)
            );
            return vec![FaceTimeAction::Emit(BackendEvent::FaceTimeCallEnded {
                call_uuid: group_id,
                reason: "Caller hung up".to_owned(),
            })];
        }

        let should_end = if let Some(ref mut call) = self.active_call {
            if call.info.call_uuid.eq_ignore_ascii_case(&group_id) {
                let leave_pid = wire.participant_id.map(|p| p as i64);
                let leave_uri = meta.sender.as_deref().map(normalize_handle);
                call.peers.retain(|p| {
                    let pid_match = leave_pid.is_some() && p.participant_id == leave_pid;
                    let uri_match = leave_uri
                        .as_deref()
                        .is_some_and(|u| !u.is_empty() && p.uri.eq_ignore_ascii_case(u));
                    !(pid_match || uri_match)
                });
                // End 1:1 calls immediately or when the last remote peer leaves.
                call.peers.is_empty() || call.info.peer_handles.len() <= 1
            } else {
                false
            }
        } else {
            false
        };

        if should_end {
            log::info!(
                "FaceTime remote peer left call; tearing down (call={})",
                guid_prefix(&group_id)
            );
            return self.end_active_call_without_apns_leave("Call ended by remote");
        }
        Vec::new()
    }

    fn handle_apns_update(&mut self, wire: FTWireMessage) -> Vec<FaceTimeAction> {
        let Some(ref mut call) = self.active_call else {
            return Vec::new();
        };
        if !call.info.call_uuid.eq_ignore_ascii_case(&wire.group_id) {
            return Vec::new();
        }
        if let Some(u1) = wire.is_u_plus_one {
            let mode = if u1 {
                CallMode::OneToOne
            } else {
                CallMode::Group
            };
            if let Some(ref sess) = call.session {
                let _ = sess.send(MediaCommand::SetCallMode(mode));
            }
        }
        Vec::new()
    }

    fn handle_apns_prekey(&mut self, wire: FTWireMessage, meta: FaceTimeEventMeta) -> Vec<FaceTimeAction> {
        let Some(pk) = wire
            .prekey
            .as_deref()
            .and_then(|b| <[u8; 65]>::try_from(b).ok())
            .filter(|b| b[0] == 0x04)
        else {
            return Vec::new();
        };

        if let Some(ref mut inc) = self.incoming_call {
            if inc.info.call_uuid.eq_ignore_ascii_case(&wire.group_id) {
                inc.peer_prekey = Some(pk);
                if inc.peer_participant_id.is_none() {
                    inc.peer_participant_id = wire.participant_id.map(|p| p as i64);
                }
                return Vec::new();
            }
        }

        let Some(ref mut call) = self.active_call else {
            return Vec::new();
        };
        if !call.info.call_uuid.eq_ignore_ascii_case(&wire.group_id) {
            return Vec::new();
        }
        let pid = wire.participant_id.map(|p| p as i64);
        let idx = call.find_or_insert_peer_by_uri_or_pid(
            meta.sender.as_deref(),
            pid,
            meta.sender_token.as_deref(),
        );
        call.peers[idx].prekey_uncompressed = Some(pk);
        if let Some(avc) = wire
            .participant_data
            .as_deref()
            .and_then(extract_peer_avc_info)
        {
            call.peers[idx].avc_info = Some(avc);
        }
        call.register_pending_prekeys();
        Vec::new()
    }

    fn handle_apns_wrapped_keys(
        &mut self,
        wire: FTWireMessage,
        meta: FaceTimeEventMeta,
    ) -> Vec<FaceTimeAction> {
        if meta.verified == Some(false) {
            self.metrics
                .rejected_unverified_materials
                .fetch_add(1, Ordering::Relaxed);
            log::warn!(
                "Rejected unverified APNs c=211 WrappedKeys (call={})",
                guid_prefix(&wire.group_id)
            );
            return Vec::new();
        }

        let Some(ref mut call) = self.active_call else {
            return Vec::new();
        };
        if !call.info.call_uuid.eq_ignore_ascii_case(&wire.group_id) {
            return Vec::new();
        }

        let pid = wire.participant_id.map(|p| p as i64);
        let idx = call.find_or_insert_peer_by_uri_or_pid(
            meta.sender.as_deref(),
            pid,
            meta.sender_token.as_deref(),
        );

        let key_meta = parse_wrapped_keys_metadata(&wire);
        if let Some(mks) = key_meta.mks {
            call.peers[idx].secrets.mks = Some(mks);
        }
        if let Some(mki) = key_meta.mki {
            call.peers[idx].mki = Some(mki);
        }
        if let Some(sks) = key_meta.sks {
            call.peers[idx].secrets.sks = Some(sks);
        }
        if let Some(ski) = key_meta.ski {
            call.peers[idx].ski = Some(ski);
        }
        if let Some(avc) = wire
            .participant_data
            .as_deref()
            .and_then(extract_peer_avc_info)
        {
            call.peers[idx].avc_info = Some(avc);
        }

        let peer_vk = call.peers[idx].ngm_verifying_key_sec1;
        let session_id = call.session_id.clone();

        // Helper: accept either a bare 105-byte wrapped secret (already authenticated by APNs NGM-EC)
        // or a signed `QuickRelaySignedData` envelope (verified strictly via `verify_qr_material`).
        let extract_wrapped_blob = |raw: &[u8]| -> Result<Vec<u8>, String> {
            if raw.len() == WRAPPED_SECRET_WIRE_LEN && raw[0] == 0x04 {
                return Ok(raw.to_vec());
            }
            let vk = peer_vk
                .as_ref()
                .ok_or_else(|| "missing peer NGM verifying key for signed c=211 blob".to_owned())?;
            verify_and_extract_signed_qr_material(vk, raw, &session_id)
        };

        let mut newly_installed = false;
        if let Some(ref session) = call.session {
            if let Some(ref raw_mkm) = wire.wrapped_mkm {
                match extract_wrapped_blob(raw_mkm) {
                    Ok(blob) => match session.unwrap_peer_key(&blob) {
                        Ok(mkm_secret) => {
                            call.peers[idx].secrets.mkm = Some(mkm_secret);
                        }
                        Err(err) => {
                            log::warn!(
                                "Failed unwrapping peer MKM on c=211 (call={}): {err}",
                                guid_prefix(&call.info.call_uuid)
                            );
                        }
                    },
                    Err(err) => {
                        self.metrics
                            .rejected_unverified_materials
                            .fetch_add(1, Ordering::Relaxed);
                        log::warn!(
                            "Rejected c=211 wrapped MKM (call={}): {err}",
                            guid_prefix(&call.info.call_uuid)
                        );
                    }
                }
            }
            if let Some(ref raw_skm) = wire.wrapped_skm {
                match extract_wrapped_blob(raw_skm) {
                    Ok(blob) => match session.unwrap_peer_key(&blob) {
                        Ok(skm_secret) => {
                            call.peers[idx].secrets.skm = Some(skm_secret);
                        }
                        Err(err) => {
                            log::warn!(
                                "Failed unwrapping peer SKM on c=211 (call={}): {err}",
                                guid_prefix(&call.info.call_uuid)
                            );
                        }
                    },
                    Err(err) => {
                        self.metrics
                            .rejected_unverified_materials
                            .fetch_add(1, Ordering::Relaxed);
                        log::warn!(
                            "Rejected c=211 wrapped SKM (call={}): {err}",
                            guid_prefix(&call.info.call_uuid)
                        );
                    }
                }
            }

            call.peers[idx].try_decrypt_pending_avc(&session_id);
            if call.peers[idx].try_install_media_key(session) {
                self.metrics
                    .peer_keys_installed
                    .fetch_add(1, Ordering::Relaxed);
                newly_installed = true;
            }
        }

        if newly_installed && call.info.phase != FaceTimeCallPhase::Active {
            call.info.phase = FaceTimeCallPhase::Active;
            if call.info.started_at_unix.is_none() {
                call.info.started_at_unix = Some(now_unix_secs());
            }
            call.info.status_detail = None;
            call.ensure_media_started();
            log::info!(
                "FaceTime media keys installed; call active (call={})",
                guid_prefix(&call.info.call_uuid)
            );
            return vec![FaceTimeAction::Emit(BackendEvent::FaceTimeCallUpdated(
                call.info.clone(),
            ))];
        }
        Vec::new()
    }

    fn handle_apns_control(
        &mut self,
        message: ConversationMessage,
        _meta: FaceTimeEventMeta,
    ) -> Vec<FaceTimeAction> {
        let group_id = message.conversation_group_uuid_string.trim().to_owned();
        let Ok(kind) = ConversationMessageType::try_from(message.r#type) else {
            return Vec::new();
        };

        match kind {
            ConversationMessageType::Decline => {
                if self
                    .active_call
                    .as_ref()
                    .is_some_and(|c| c.info.call_uuid.eq_ignore_ascii_case(&group_id))
                {
                    log::info!("FaceTime call declined by peer (call={})", guid_prefix(&group_id));
                    return self.end_active_call_without_apns_leave("Declined");
                }
                if self
                    .incoming_call
                    .as_ref()
                    .is_some_and(|c| c.info.call_uuid.eq_ignore_ascii_case(&group_id))
                {
                    self.incoming_call = None;
                    return vec![FaceTimeAction::Emit(BackendEvent::FaceTimeCallEnded {
                        call_uuid: group_id,
                        reason: "Declined".to_owned(),
                    })];
                }
                Vec::new()
            }
            ConversationMessageType::RespondedElsewhere => {
                if self
                    .incoming_call
                    .as_ref()
                    .is_some_and(|c| c.info.call_uuid.eq_ignore_ascii_case(&group_id))
                {
                    self.incoming_call = None;
                    log::info!(
                        "FaceTime incoming call answered on another device (call={})",
                        guid_prefix(&group_id)
                    );
                    return vec![FaceTimeAction::Emit(BackendEvent::FaceTimeCallEnded {
                        call_uuid: group_id,
                        reason: "Answered on another device".to_owned(),
                    })];
                }
                Vec::new()
            }
            ConversationMessageType::RequestVideoUpgrade => {
                let Some(ref mut call) = self.active_call else {
                    return Vec::new();
                };
                if !call.info.call_uuid.eq_ignore_ascii_case(&group_id) {
                    return Vec::new();
                }
                call.info.kind = FaceTimeCallKind::Video;
                call.info.is_remote_video_active = true;
                call.info.status_detail = Some("Remote peer requested video".to_owned());
                vec![FaceTimeAction::Emit(BackendEvent::FaceTimeCallUpdated(
                    call.info.clone(),
                ))]
            }
            ConversationMessageType::ParticipantUpdated => {
                let Some(ref mut call) = self.active_call else {
                    return Vec::new();
                };
                if !call.info.call_uuid.eq_ignore_ascii_case(&group_id) {
                    return Vec::new();
                }
                if let Some(av_i32) = message.av_mode {
                    let av = AvMode::from_proto(Some(av_i32));
                    call.info.is_remote_video_active = av.is_video();
                    if av.is_video() {
                        call.info.kind = FaceTimeCallKind::Video;
                    }
                }
                vec![FaceTimeAction::Emit(BackendEvent::FaceTimeCallUpdated(
                    call.info.clone(),
                ))]
            }
            ConversationMessageType::EncryptedMessage => {
                if let Some(ref enc) = message.encrypted_message {
                    for link in self.created_links.values() {
                        if let Ok(req) = link.decrypt_let_me_in_request(enc) {
                            let joiner_name = req
                                .message
                                .nickname
                                .as_deref()
                                .filter(|s| !s.trim().is_empty())
                                .unwrap_or("Someone");
                            log::info!(
                                "FaceTime Link LetMeInRequest decrypted (group={})",
                                guid_prefix(&link.group_uuid)
                            );
                            return vec![FaceTimeAction::Emit(BackendEvent::Toast {
                                is_warning: false,
                                message: format!("{joiner_name} requested to join your FaceTime Link"),
                            })];
                        }
                    }
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    /// Process a control/lifecycle signal forwarded from [`FaceTimeMediaSession`].
    pub fn handle_session_signal(
        &mut self,
        call_uuid: &str,
        signal: FaceTimeSessionSignal,
    ) -> Vec<FaceTimeAction> {
        let Some(ref active) = self.active_call else {
            return Vec::new();
        };
        if active.info.call_uuid != call_uuid {
            return Vec::new();
        }

        match signal {
            FaceTimeSessionSignal::Connected { channel_id, link_id } => {
                let Some(call) = self.active_call.as_mut() else {
                    return Vec::new();
                };
                log::info!(
                    "FaceTime QuickRelay connected (call={}, ch={channel_id}, link={link_id})",
                    guid_prefix(call_uuid)
                );
                if call.info.phase == FaceTimeCallPhase::Connecting {
                    call.info.status_detail = Some("QuickRelay connected".to_owned());
                }
                call.ensure_media_started();
                vec![FaceTimeAction::Emit(BackendEvent::FaceTimeCallUpdated(
                    call.info.clone(),
                ))]
            }
            // CRITICAL REQUIREMENT #1: `WrappedPeerKeysReady` wraps ONLY the 32-byte MKM and
            // SKM secrets (105B on the wire) — send the salts (`rtmks`/`rtsks`) and IDs
            // (`rtmki`/`rtski`/`smkil`) separately from `local_mkm()` / `local_skm()`.
            FaceTimeSessionSignal::WrappedPeerKeysReady {
                peer_participant_id,
                wrapped_mkm,
                wrapped_skm,
            } => {
                let Some(call) = self.active_call.as_ref() else {
                    return Vec::new();
                };
                let Some(ref session) = call.session else {
                    return Vec::new();
                };
                let peer = call
                    .peers
                    .iter()
                    .find(|p| p.participant_id == Some(peer_participant_id));
                let Some(target) = peer
                    .and_then(|p| p.target.clone())
                    .or_else(|| call.targets.first().cloned())
                else {
                    log::warn!(
                        "No APNs DeviceTarget found for WrappedPeerKeysReady (call={}, pid={peer_participant_id})",
                        guid_prefix(call_uuid)
                    );
                    return Vec::new();
                };
                let target_uri = peer
                    .map(|p| p.uri.as_str())
                    .filter(|u| !u.is_empty())
                    .unwrap_or(target.participant.as_str());
                let avc_bytes = session.local_avc_data().encode_to_vec();
                let payload_bplist = build_wrapped_keys_bplist(
                    &call.info.call_uuid,
                    call.local_participant_u64(),
                    &wrapped_mkm,
                    &wrapped_skm,
                    session.local_mkm(),
                    session.local_skm(),
                    Some(target_uri),
                    Some(&avc_bytes),
                );
                log::info!(
                    "Prepared c=211 wrapped peer keys with separate salts/IDs (call={}, pid={peer_participant_id}, mkm_len={}, skm_len={})",
                    guid_prefix(call_uuid),
                    wrapped_mkm.len(),
                    wrapped_skm.len()
                );
                vec![FaceTimeAction::SendWrappedKeysPayload {
                    call_uuid: call.info.call_uuid.clone(),
                    payload_bplist,
                    target,
                }]
            }
            // CRITICAL REQUIREMENT #4: `PeerMaterialReceived` content is UNAUTHENTICATED until
            // verified via `verify_qr_material` against the sender's NGM verifying key!
            FaceTimeSessionSignal::PeerMaterialReceived {
                sender_participant_id,
                material_type,
                content,
            } => self.handle_peer_material_received(sender_participant_id, material_type, &content),
            FaceTimeSessionSignal::ControlMessage {
                participant_id,
                message,
            } => {
                self.metrics
                    .control_messages_received
                    .fetch_add(1, Ordering::Relaxed);
                let Some(call) = self.active_call.as_mut() else {
                    return Vec::new();
                };
                match message.message {
                    Some(vccc_message_wrapper::Message::StreamGroupState(sgs)) => {
                        if sgs.stream_group_id == StreamGroupKind::StreamGroupCamera as u32 {
                            let remote_vid = sgs.state != 0 && !sgs.is_muted && !sgs.is_paused;
                            if call.info.is_remote_video_active != remote_vid {
                                call.info.is_remote_video_active = remote_vid;
                                if remote_vid {
                                    call.info.kind = FaceTimeCallKind::Video;
                                }
                                return vec![FaceTimeAction::Emit(
                                    BackendEvent::FaceTimeCallUpdated(call.info.clone()),
                                )];
                            }
                        }
                    }
                    Some(vccc_message_wrapper::Message::OneToOneEnabledState(u1)) => {
                        let next_mode = if u1.enabled {
                            CallMode::OneToOne
                        } else {
                            CallMode::Group
                        };
                        if let Some(ref sess) = call.session {
                            let _ = sess.send(MediaCommand::SetCallMode(next_mode));
                        }
                        log::debug!(
                            "FaceTime peer OneToOneEnabledState={} (call={}, pid={participant_id})",
                            u1.enabled,
                            guid_prefix(call_uuid)
                        );
                    }
                    _ => {}
                }
                Vec::new()
            }
            FaceTimeSessionSignal::RemoteVideoStarted => {
                let Some(call) = self.active_call.as_mut() else {
                    return Vec::new();
                };
                if !call.info.is_remote_video_active || !call.info.is_video() {
                    call.info.kind = FaceTimeCallKind::Video;
                    call.info.is_remote_video_active = true;
                    return vec![FaceTimeAction::Emit(BackendEvent::FaceTimeCallUpdated(
                        call.info.clone(),
                    ))];
                }
                Vec::new()
            }
            FaceTimeSessionSignal::Error(msg) => {
                log::warn!(
                    "FaceTime media session warning (call={}): {msg}",
                    guid_prefix(call_uuid)
                );
                Vec::new()
            }
            // CRITICAL REQUIREMENT #3: Handle `QuickRelayEvent::Closed` (surfaced as
            // `MediaEvent::Disconnected`) cleanly to end the call and tear down media immediately!
            FaceTimeSessionSignal::Disconnected { reason } => {
                log::info!(
                    "FaceTime media session disconnected (call={}): {reason}",
                    guid_prefix(call_uuid)
                );
                self.end_active_call_internal(&reason)
            }
        }
    }

    fn handle_peer_material_received(
        &mut self,
        sender_participant_id: u64,
        material_type: i32,
        content: &[u8],
    ) -> Vec<FaceTimeAction> {
        let Some(ref mut call) = self.active_call else {
            return Vec::new();
        };

        let Some(peer_idx) = call.resolve_peer_by_qr_sender(sender_participant_id) else {
            self.metrics
                .rejected_unverified_materials
                .fetch_add(1, Ordering::Relaxed);
            log::warn!(
                "Rejected PeerMaterialReceived from unknown sender (call={}, mat_type={material_type})",
                guid_prefix(&call.info.call_uuid)
            );
            return Vec::new();
        };

        let mat_kind = MaterialType::try_from(material_type).ok();
        let session_id = call.session_id.clone();

        match mat_kind {
            Some(MaterialType::Avcblob) => {
                // AVCBlob is authenticated via AES-256-GCM under the peer's verified SKM/SKS.
                call.peers[peer_idx].pending_encrypted_avc_blob = Some(content.to_vec());
                call.peers[peer_idx].try_decrypt_pending_avc(&session_id);
                let mut newly_installed = false;
                if let Some(ref session) = call.session {
                    if call.peers[peer_idx].try_install_media_key(session) {
                        self.metrics
                            .peer_keys_installed
                            .fetch_add(1, Ordering::Relaxed);
                        newly_installed = true;
                    }
                }
                if newly_installed && call.info.phase != FaceTimeCallPhase::Active {
                    call.info.phase = FaceTimeCallPhase::Active;
                    if call.info.started_at_unix.is_none() {
                        call.info.started_at_unix = Some(now_unix_secs());
                    }
                    call.info.status_detail = None;
                    return vec![FaceTimeAction::Emit(BackendEvent::FaceTimeCallUpdated(
                        call.info.clone(),
                    ))];
                }
                Vec::new()
            }
            Some(MaterialType::Prekey | MaterialType::Mkm | MaterialType::Skm) => {
                // STRICT VERIFICATION GATE: MUST verify `QuickRelaySignedData` with peer's NGM key!
                let Some(peer_vk) = call.peers[peer_idx].ngm_verifying_key_sec1 else {
                    self.metrics
                        .rejected_unverified_materials
                        .fetch_add(1, Ordering::Relaxed);
                    log::warn!(
                        "Rejected PeerMaterialReceived: missing peer NGM verifying key (call={}, mat_type={material_type})",
                        guid_prefix(&call.info.call_uuid)
                    );
                    return Vec::new();
                };

                let verified_payload =
                    match verify_and_extract_signed_qr_material(&peer_vk, content, &session_id) {
                        Ok(p) => {
                            self.metrics
                                .verified_materials_accepted
                                .fetch_add(1, Ordering::Relaxed);
                            p
                        }
                        Err(err) => {
                            self.metrics
                                .rejected_unverified_materials
                                .fetch_add(1, Ordering::Relaxed);
                            log::warn!(
                                "Rejected unverified PeerMaterialReceived (call={}, mat_type={material_type}): {err}",
                                guid_prefix(&call.info.call_uuid)
                            );
                            return Vec::new();
                        }
                    };

                match mat_kind {
                    Some(MaterialType::Prekey) => {
                        if let Ok(pk) = <[u8; 65]>::try_from(verified_payload.as_slice()) {
                            if pk[0] == 0x04 {
                                call.peers[peer_idx].prekey_uncompressed = Some(pk);
                                call.register_pending_prekeys();
                            }
                        }
                        Vec::new()
                    }
                    Some(MaterialType::Mkm) => {
                        let mut newly_installed = false;
                        if let Some(ref session) = call.session {
                            match session.unwrap_peer_key(&verified_payload) {
                                Ok(mkm_secret) => {
                                    call.peers[peer_idx].secrets.mkm = Some(mkm_secret);
                                    if call.peers[peer_idx].try_install_media_key(session) {
                                        self.metrics
                                            .peer_keys_installed
                                            .fetch_add(1, Ordering::Relaxed);
                                        newly_installed = true;
                                    }
                                }
                                Err(err) => {
                                    log::warn!(
                                        "Failed unwrapping verified QR MKM (call={}): {err}",
                                        guid_prefix(&call.info.call_uuid)
                                    );
                                }
                            }
                        }
                        if newly_installed && call.info.phase != FaceTimeCallPhase::Active {
                            call.info.phase = FaceTimeCallPhase::Active;
                            if call.info.started_at_unix.is_none() {
                                call.info.started_at_unix = Some(now_unix_secs());
                            }
                            call.info.status_detail = None;
                            return vec![FaceTimeAction::Emit(BackendEvent::FaceTimeCallUpdated(
                                call.info.clone(),
                            ))];
                        }
                        Vec::new()
                    }
                    Some(MaterialType::Skm) => {
                        let mut newly_installed = false;
                        if let Some(ref session) = call.session {
                            match session.unwrap_peer_key(&verified_payload) {
                                Ok(skm_secret) => {
                                    call.peers[peer_idx].secrets.skm = Some(skm_secret);
                                    call.peers[peer_idx].try_decrypt_pending_avc(&session_id);
                                    if call.peers[peer_idx].try_install_media_key(session) {
                                        self.metrics
                                            .peer_keys_installed
                                            .fetch_add(1, Ordering::Relaxed);
                                        newly_installed = true;
                                    }
                                }
                                Err(err) => {
                                    log::warn!(
                                        "Failed unwrapping verified QR SKM (call={}): {err}",
                                        guid_prefix(&call.info.call_uuid)
                                    );
                                }
                            }
                        }
                        if newly_installed && call.info.phase != FaceTimeCallPhase::Active {
                            call.info.phase = FaceTimeCallPhase::Active;
                            if call.info.started_at_unix.is_none() {
                                call.info.started_at_unix = Some(now_unix_secs());
                            }
                            call.info.status_detail = None;
                            return vec![FaceTimeAction::Emit(BackendEvent::FaceTimeCallUpdated(
                                call.info.clone(),
                            ))];
                        }
                        Vec::new()
                    }
                    _ => Vec::new(),
                }
            }
            _ => {
                self.metrics
                    .rejected_unverified_materials
                    .fetch_add(1, Ordering::Relaxed);
                Vec::new()
            }
        }
    }

    /// Tear down any active or incoming call during backend shutdown (`Drop` / `Shutdown`).
    pub fn shutdown(&mut self) -> Vec<FaceTimeAction> {
        let mut actions = Vec::new();
        if let Some(inc) = self.incoming_call.take() {
            actions.push(FaceTimeAction::Emit(BackendEvent::FaceTimeCallEnded {
                call_uuid: inc.info.call_uuid,
                reason: "Backend shutdown".to_owned(),
            }));
        }
        if self.active_call.is_some() {
            actions.extend(self.end_active_call_internal("Backend shutdown"));
        }
        actions
    }

    fn end_active_call_internal(&mut self, reason: &str) -> Vec<FaceTimeAction> {
        let Some(mut call) = self.active_call.take() else {
            return Vec::new();
        };
        let call_uuid = call.info.call_uuid.clone();
        let pid = call.local_participant_u64();
        let is_initiator = call.is_initiator;
        let targets = call.targets.clone();
        call.teardown_all();

        let mut actions = Vec::new();
        if !targets.is_empty() {
            actions.push(FaceTimeAction::SendLeave {
                call_uuid: call_uuid.clone(),
                participant_id: pid,
                is_initiator,
                targets,
            });
        }
        actions.push(FaceTimeAction::Emit(BackendEvent::FaceTimeCallEnded {
            call_uuid,
            reason: reason.to_owned(),
        }));
        actions
    }

    fn end_active_call_without_apns_leave(&mut self, reason: &str) -> Vec<FaceTimeAction> {
        let Some(mut call) = self.active_call.take() else {
            return Vec::new();
        };
        let call_uuid = call.info.call_uuid.clone();
        call.teardown_all();
        vec![FaceTimeAction::Emit(BackendEvent::FaceTimeCallEnded {
            call_uuid,
            reason: reason.to_owned(),
        })]
    }

    /// Attach a pre-constructed [`FaceTimeMediaSession`] (e.g. from
    /// [`FaceTimeMediaSession::start_loopback_pair`]) to the active call for deterministic
    /// offline integration testing without live Apple QuickRelay servers.
    #[allow(clippy::too_many_arguments)]
    pub fn attach_loopback_session(
        &mut self,
        session: FaceTimeMediaSession,
        local_participant_id: i64,
        session_id: Vec<u8>,
        peer_participant_id: i64,
        peer_uri: &str,
        peer_ngm_verifying_key_sec1: [u8; 65],
        signal_tx: Sender<(String, FaceTimeSessionSignal)>,
    ) -> Result<(), String> {
        let call = self
            .active_call
            .as_mut()
            .ok_or_else(|| "no active FaceTime call to attach loopback session".to_owned())?;
        call.local_participant_id = Some(local_participant_id);
        call.session_id = session_id;
        let idx = call.find_or_insert_peer_by_uri_or_pid(
            Some(peer_uri),
            Some(peer_participant_id),
            None,
        );
        call.peers[idx].participant_id = Some(peer_participant_id);
        call.peers[idx].ngm_verifying_key_sec1 = Some(peer_ngm_verifying_key_sec1);

        let router = spawn_session_event_router(
            call.info.call_uuid.clone(),
            session.event_receiver().clone(),
            Arc::clone(&call.event_router_stop),
            Arc::clone(&call.sinks),
            Arc::clone(&self.metrics),
            call.event_tx.clone(),
            call.waker.clone(),
            signal_tx,
            self.worker_waker.clone(),
        );
        call.session = Some(session);
        call.event_router_thread = router;
        call.register_pending_prekeys();
        Ok(())
    }
}

impl Default for FaceTimeBridge {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for FaceTimeBridge {
    fn drop(&mut self) {
        if let Some(mut call) = self.active_call.take() {
            call.teardown_all();
        }
        self.incoming_call = None;
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_session_event_router(
    call_uuid: String,
    rx: crossbeam_channel::Receiver<MediaEvent>,
    stop_flag: Arc<AtomicBool>,
    sinks: Arc<Mutex<LiveMediaSinks>>,
    metrics: Arc<FaceTimeBridgeMetrics>,
    event_tx: Sender<BackendEvent>,
    waker: Option<Waker>,
    signal_tx: Sender<(String, FaceTimeSessionSignal)>,
    worker_waker: Option<EventFdWaker>,
) -> Option<JoinHandle<()>> {
    thread::Builder::new()
        .name("enclave-ft-events".to_owned())
        .spawn(move || {
            let emit_signal = |sig: FaceTimeSessionSignal| {
                if signal_tx.send((call_uuid.clone(), sig)).is_ok()
                    && let Some(w) = &worker_waker
                {
                    w.wake();
                }
            };
            while !stop_flag.load(Ordering::Acquire) {
                let ev = match rx.recv_timeout(Duration::from_millis(50)) {
                    Ok(ev) => ev,
                    Err(crossbeam_channel::RecvTimeoutError::Timeout) => continue,
                    Err(crossbeam_channel::RecvTimeoutError::Disconnected) => {
                        if !stop_flag.load(Ordering::Acquire) {
                            let mut rv = sinks
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .begin_teardown();
                            rv.stop();
                            emit_signal(FaceTimeSessionSignal::Disconnected {
                                reason: "Media session closed".to_owned(),
                            });
                        }
                        break;
                    }
                };
                match ev {
                    MediaEvent::AudioFrame {
                        payload_type,
                        timestamp,
                        data,
                        ..
                    } => {
                        metrics.audio_frames_received.fetch_add(1, Ordering::Relaxed);
                        let tx = sinks
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .audio_inbound_tx
                            .clone();
                        if let Some(tx) = tx {
                            let _ = tx.try_send(InboundAudioPacket {
                                payload_type,
                                timestamp,
                                data,
                            });
                        }
                    }
                    MediaEvent::VideoFrame {
                        codec,
                        timestamp,
                        annex_b,
                        ..
                    } => {
                        metrics.video_frames_received.fetch_add(1, Ordering::Relaxed);
                        let announce_video = {
                            let mut guard = sinks.lock().unwrap_or_else(|e| e.into_inner());
                            if guard.torn_down {
                                false
                            } else {
                                if guard.hardware_media_enabled {
                                    guard.remote_video.push_bitstream(
                                        &call_uuid,
                                        codec,
                                        timestamp,
                                        annex_b,
                                        &event_tx,
                                        waker.as_ref(),
                                    );
                                }
                                if !guard.remote_video_announced {
                                    guard.remote_video_announced = true;
                                    true
                                } else {
                                    false
                                }
                            }
                        };
                        if announce_video {
                            emit_signal(FaceTimeSessionSignal::RemoteVideoStarted);
                        }
                    }
                    MediaEvent::KeyFrameRequested { .. } => {
                        let enc_arc = sinks
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .local_encoder
                            .clone();
                        if let Some(enc_arc) = enc_arc {
                            if let Ok(enc_guard) = enc_arc.lock()
                                && let Some(ref enc) = *enc_guard
                            {
                                enc.request_keyframe();
                            }
                        }
                    }
                    MediaEvent::Connected {
                        channel_id,
                        link_id,
                    } => {
                        emit_signal(FaceTimeSessionSignal::Connected {
                            channel_id,
                            link_id,
                        });
                    }
                    MediaEvent::WrappedPeerKeysReady {
                        peer_participant_id,
                        wrapped_mkm,
                        wrapped_skm,
                    } => {
                        emit_signal(FaceTimeSessionSignal::WrappedPeerKeysReady {
                            peer_participant_id,
                            wrapped_mkm,
                            wrapped_skm,
                        });
                    }
                    MediaEvent::PeerMaterialReceived {
                        sender_participant_id,
                        material_type,
                        content,
                    } => {
                        emit_signal(FaceTimeSessionSignal::PeerMaterialReceived {
                            sender_participant_id,
                            material_type,
                            content,
                        });
                    }
                    MediaEvent::ControlMessage {
                        participant_id,
                        message,
                    } => {
                        emit_signal(FaceTimeSessionSignal::ControlMessage {
                            participant_id,
                            message,
                        });
                    }
                    MediaEvent::Error(msg) => {
                        emit_signal(FaceTimeSessionSignal::Error(msg));
                    }
                    MediaEvent::Disconnected { reason } => {
                        let mut rv = sinks
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .begin_teardown();
                        rv.stop();
                        emit_signal(FaceTimeSessionSignal::Disconnected { reason });
                        break;
                    }
                    MediaEvent::Stats(_) => {}
                }
            }
        })
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    use crossbeam_channel::{Receiver, unbounded};
    use enclave_facetime::keys::{NgmSigningKey, encrypt_avc_blob};
    use imsg::facetime::{
        ConversationMessageType, encrypt_let_me_in_request, wrap_encrypted_control_message,
    };
    use imsg::messages::{IdsPublicIdentity, NgmDevicePublic, PeerCapabilities};
    use imsg::ngm::NgmIdentity;

    fn make_target(uri: &str, token: &[u8], ngm: &NgmIdentity) -> DeviceTarget {
        DeviceTarget {
            participant: uri.to_owned(),
            push_token: token.to_vec(),
            session_token: vec![0xaa; 16],
            identity: IdsPublicIdentity {
                ec_public: Vec::new(),
                rsa_public_der: Vec::new(),
            },
            ngm: Some(NgmDevicePublic {
                device_public: ngm.device_public_compact(),
                prekey_public: ngm.prekey_public_compact(),
                prekey_timestamp_bits: 0,
                prekey_signature: [0u8; 64],
                tetra_version: Some(13),
            }),
            tetra: None,
            capabilities: PeerCapabilities::default(),
            linked_uris: vec![uri.to_owned()],
        }
    }

    fn drain_signals_into_bridge(
        bridge: &mut FaceTimeBridge,
        rx: &Receiver<(String, FaceTimeSessionSignal)>,
        timeout: Duration,
    ) -> Vec<FaceTimeAction> {
        let deadline = Instant::now() + timeout;
        let mut actions = Vec::new();
        while Instant::now() < deadline {
            match rx.recv_timeout(Duration::from_millis(25)) {
                Ok((uuid, sig)) => {
                    actions.extend(bridge.handle_session_signal(&uuid, sig));
                }
                Err(_) => break,
            }
        }
        actions
    }

    fn wait_for_wrapped_keys_action(
        bridge: &mut FaceTimeBridge,
        rx: &Receiver<(String, FaceTimeSessionSignal)>,
    ) -> Vec<u8> {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok((uuid, sig)) = rx.recv_timeout(Duration::from_millis(50)) {
                let actions = bridge.handle_session_signal(&uuid, sig);
                for a in actions {
                    if let FaceTimeAction::SendWrappedKeysPayload { payload_bplist, .. } = a {
                        return payload_bplist;
                    }
                }
            }
        }
        panic!("timed out waiting for SendWrappedKeysPayload action");
    }

    #[test]
    fn compact_x_to_uncompressed_sec1_matches_imsg_ngm_and_verifies_qr_material() {
        let session_id = b"facetime-session-16b".to_vec();
        let payload = b"wrapped-32-byte-secret-test-payload";

        // Test 8 fresh NGM identities to cover both even and odd canonical `y <= p - y` cases.
        for _ in 0..8 {
            let ngm = NgmIdentity::generate().expect("generate NgmIdentity");
            let sec1 = compact_x_to_uncompressed_sec1(&ngm.device_public_compact())
                .expect("decompress canonical compact-X");
            let ft_signer =
                NgmSigningKey::from_bytes(ngm.device_scalar()).expect("NgmSigningKey from scalar");
            assert_eq!(
                sec1,
                ft_signer
                    .verifying_key_uncompressed()
                    .expect("verifying key"),
                "canonical compact-X decompression must match NgmSigningKey bit-for-bit"
            );

            let signed = ft_signer
                .sign_qr_material(&session_id, payload)
                .expect("sign QR material");
            let encoded = signed.encode_to_vec();

            // Valid verification passes and returns exact inner payload.
            let verified = verify_and_extract_signed_qr_material(&sec1, &encoded, &session_id)
                .expect("valid QRKeying signature must verify");
            assert_eq!(verified, payload);

            // Wrong session_id rejected.
            assert!(
                verify_and_extract_signed_qr_material(&sec1, &encoded, b"wrong-session-id")
                    .is_err()
            );

            // Tampered payload rejected.
            let mut tampered = signed.clone();
            tampered.payload[0] ^= 0xff;
            assert!(
                verify_and_extract_signed_qr_material(
                    &sec1,
                    &tampered.encode_to_vec(),
                    &session_id
                )
                .is_err()
            );

            // Tampered signature rejected.
            let mut bad_sig = signed.clone();
            if let Some(last) = bad_sig.signature.last_mut() {
                *last ^= 0x01;
            }
            assert!(
                verify_and_extract_signed_qr_material(
                    &sec1,
                    &bad_sig.encode_to_vec(),
                    &session_id
                )
                .is_err()
            );
        }
    }

    #[test]
    fn loopback_full_call_lifecycle_wrapped_keys_salts_and_bidirectional_av_media() {
        let ngm_a = NgmIdentity::generate().unwrap();
        let ngm_b = NgmIdentity::generate().unwrap();
        let vk_a = compact_x_to_uncompressed_sec1(&ngm_a.device_public_compact()).unwrap();
        let vk_b = compact_x_to_uncompressed_sec1(&ngm_b.device_public_compact()).unwrap();

        let target_a = make_target("mailto:alice@example.com", b"tok-a", &ngm_a);
        let target_b = make_target("mailto:bob@example.com", b"tok-b", &ngm_b);

        let (ev_a_tx, _ev_a_rx) = unbounded();
        let (ev_b_tx, _ev_b_rx) = unbounded();
        let (sig_a_tx, sig_a_rx) = unbounded();
        let (sig_b_tx, sig_b_rx) = unbounded();

        let mut bridge_a = FaceTimeBridge::new_without_hardware_media();
        let mut bridge_b = FaceTimeBridge::new_without_hardware_media();

        // 1. Alice starts outgoing FaceTime Video call -> emits Ringing + AllocateQuickRelay.
        let start_actions = bridge_a.start_outgoing_call(
            "mailto:alice@example.com".to_owned(),
            Some("mailto:bob@example.com".to_owned()),
            vec!["mailto:bob@example.com".to_owned()],
            "Bob".to_owned(),
            FaceTimeCallKind::Video,
            vec![target_b.clone()],
            *ngm_a.device_scalar(),
            ev_a_tx,
            None,
        );
        let call_uuid = bridge_a.active_call_info().unwrap().call_uuid.clone();
        assert_eq!(
            bridge_a.active_call_info().unwrap().phase,
            FaceTimeCallPhase::Ringing
        );
        assert!(start_actions
            .iter()
            .any(|a| matches!(a, FaceTimeAction::AllocateQuickRelay { .. })));

        // 2. Start connected loopback FaceTimeMediaSession pair (real SRTP + SFrame + RTP).
        let session_id = vec![0x42u8; 16];
        let mut cfg_a = FaceTimeSessionConfig::new(
            call_uuid.clone(),
            session_id.clone(),
            [0x11; 16],
            1001,
        );
        cfg_a.audio_only = false;
        cfg_a.ngm_signing_key = Some(*ngm_a.device_scalar());
        let mut cfg_b = FaceTimeSessionConfig::new(
            call_uuid.clone(),
            session_id.clone(),
            [0x22; 16],
            2002,
        );
        cfg_b.audio_only = false;
        cfg_b.ngm_signing_key = Some(*ngm_b.device_scalar());

        let (sess_a, sess_b) = FaceTimeMediaSession::start_loopback_pair(cfg_a, cfg_b).unwrap();
        let a_prekey = sess_a.local_prekey_uncompressed();
        let b_prekey = sess_b.local_prekey_uncompressed();
        let a_mkm_expected = sess_a.local_mkm().clone();
        let a_skm_expected = sess_a.local_skm().clone();
        let a_avc_bytes = sess_a.local_avc_data().encode_to_vec();
        let b_avc_bytes = sess_b.local_avc_data().encode_to_vec();

        bridge_a
            .attach_loopback_session(
                sess_a,
                1001,
                session_id.clone(),
                2002,
                "mailto:bob@example.com",
                vk_b,
                sig_a_tx.clone(),
            )
            .unwrap();

        // 3. Deliver incoming Ring (`c = 207`) to Bob -> emits IncomingFaceTimeCall + NotifyIncoming.
        let ring_wire = FTWireMessage {
            group_id: call_uuid.clone(),
            participant_id: Some(1001),
            group_members: vec![
                "mailto:alice@example.com".to_owned(),
                "mailto:bob@example.com".to_owned(),
            ],
            prekey: Some(a_prekey.to_vec()),
            prekey_wrap_mode: Some(1),
            participant_data: Some(a_avc_bytes),
            join_notification: Some(1),
            ..Default::default()
        };
        let inc_actions = bridge_b.handle_apns_event(
            FaceTimeEvent::Join {
                topic: "com.apple.private.alloy.facetime.multi".to_owned(),
                wire: ring_wire,
                context: None,
                av_mode: AvMode::Video,
                is_ring: true,
                is_initiator: true,
                meta: FaceTimeEventMeta {
                    sender: Some("mailto:alice@example.com".to_owned()),
                    sender_token: Some(b"tok-a".to_vec()),
                    verified: Some(true),
                    ..Default::default()
                },
            },
            |_| ("Alice".to_owned(), Some("mailto:alice@example.com".to_owned())),
            sig_b_tx.clone(),
        );
        assert!(inc_actions
            .iter()
            .any(|a| matches!(a, FaceTimeAction::Emit(BackendEvent::IncomingFaceTimeCall(_)))));
        assert!(inc_actions
            .iter()
            .any(|a| matches!(a, FaceTimeAction::NotifyIncoming { is_video: true, .. })));

        // 4. Bob accepts with Video & attaches his loopback session.
        let accept_actions = bridge_b.accept_incoming_call(
            &call_uuid,
            true,
            "mailto:bob@example.com".to_owned(),
            vec![target_a],
            *ngm_b.device_scalar(),
            ev_b_tx,
            None,
        );
        assert!(accept_actions
            .iter()
            .any(|a| matches!(a, FaceTimeAction::AllocateQuickRelay { .. })));

        bridge_b
            .attach_loopback_session(
                sess_b,
                2002,
                session_id.clone(),
                1001,
                "mailto:alice@example.com",
                vk_a,
                sig_b_tx.clone(),
            )
            .unwrap();

        // Bob already had Alice's PreKey from `c = 207`, so attaching loopback immediately wraps Bob's keys!
        let b_to_a_c211 = wait_for_wrapped_keys_action(&mut bridge_b, &sig_b_rx);

        // 5. Deliver Bob's Join (`c = 207`) to Alice -> triggers Alice wrapping her 32B secrets for Bob!
        let b_join_wire = FTWireMessage {
            group_id: call_uuid.clone(),
            participant_id: Some(2002),
            prekey: Some(b_prekey.to_vec()),
            prekey_wrap_mode: Some(1),
            participant_data: Some(b_avc_bytes),
            join_notification: Some(1),
            ..Default::default()
        };
        let _ = bridge_a.handle_apns_event(
            FaceTimeEvent::Join {
                topic: "com.apple.private.alloy.facetime.multi".to_owned(),
                wire: b_join_wire,
                context: None,
                av_mode: AvMode::Video,
                is_ring: false,
                is_initiator: false,
                meta: FaceTimeEventMeta {
                    sender: Some("mailto:bob@example.com".to_owned()),
                    sender_token: Some(b"tok-b".to_vec()),
                    verified: Some(true),
                    ..Default::default()
                },
            },
            |_| ("Bob".to_owned(), None),
            sig_a_tx.clone(),
        );
        let a_to_b_c211 = wait_for_wrapped_keys_action(&mut bridge_a, &sig_a_rx);

        // Verify Requirement #1 on wire: 105-byte bare wrapped 32B secrets + separate salts & IDs!
        let decoded_a_to_b = FTWireMessage::decode_plist(&a_to_b_c211).unwrap();
        assert_eq!(
            decoded_a_to_b.wrapped_mkm.as_deref().map(<[u8]>::len),
            Some(WRAPPED_SECRET_WIRE_LEN)
        );
        assert_eq!(
            decoded_a_to_b.wrapped_skm.as_deref().map(<[u8]>::len),
            Some(WRAPPED_SECRET_WIRE_LEN)
        );
        let parsed_meta = parse_wrapped_keys_metadata(&decoded_a_to_b);
        assert_eq!(parsed_meta.mks, Some(a_mkm_expected.mks));
        assert_eq!(parsed_meta.mki, Some(a_mkm_expected.mki));
        assert_eq!(parsed_meta.sks, Some(a_skm_expected.sks));
        assert_eq!(parsed_meta.ski, Some(a_skm_expected.ski));
        assert_eq!(parsed_meta.smkil, Some(2));

        // 6. Exchange `c = 211` WrappedKeys between Alice and Bob -> both transition to Active!
        let _ = bridge_b.handle_apns_event(
            FaceTimeEvent::WrappedKeys {
                topic: "com.apple.private.alloy.facetime.multi".to_owned(),
                wire: decoded_a_to_b,
                meta: FaceTimeEventMeta {
                    sender: Some("mailto:alice@example.com".to_owned()),
                    verified: Some(true),
                    ..Default::default()
                },
            },
            |_| ("Alice".to_owned(), None),
            sig_b_tx.clone(),
        );
        let decoded_b_to_a = FTWireMessage::decode_plist(&b_to_a_c211).unwrap();
        let _ = bridge_a.handle_apns_event(
            FaceTimeEvent::WrappedKeys {
                topic: "com.apple.private.alloy.facetime.multi".to_owned(),
                wire: decoded_b_to_a,
                meta: FaceTimeEventMeta {
                    sender: Some("mailto:bob@example.com".to_owned()),
                    verified: Some(true),
                    ..Default::default()
                },
            },
            |_| ("Bob".to_owned(), None),
            sig_a_tx.clone(),
        );

        assert_eq!(
            bridge_a.active_call_info().unwrap().phase,
            FaceTimeCallPhase::Active
        );
        assert_eq!(
            bridge_b.active_call_info().unwrap().phase,
            FaceTimeCallPhase::Active
        );
        assert!(bridge_a.active_call_info().unwrap().started_at_unix.is_some());
        assert!(bridge_b.active_call_info().unwrap().started_at_unix.is_some());

        // 7. Send encrypted AAC-ELD audio and H.264 video frames over the live loopback pair!
        bridge_a
            .active_session()
            .unwrap()
            .send(MediaCommand::SendAudioFrame {
                payload_type: PT_AAC_ELD_24KHZ,
                timestamp: 480,
                data: vec![0xaa; 32],
                control_data: None,
            })
            .unwrap();
        bridge_a
            .active_session()
            .unwrap()
            .send(MediaCommand::SendVideoFrame {
                codec: FtVideoCodec::H264,
                timestamp: 800,
                is_keyframe: true,
                annex_b: vec![0, 0, 0, 1, 0x65, 0x88, 0x84, 0x21, 0xaa, 0xbb],
                image_description: None,
                av_footer: None,
                rotation: VideoRotation::Deg0,
                camera_status: CameraStatus::Front,
            })
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if bridge_b.metrics().audio_frames_received.load(Ordering::Relaxed) >= 1
                && bridge_b.metrics().video_frames_received.load(Ordering::Relaxed) >= 1
            {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(bridge_b.metrics().audio_frames_received.load(Ordering::Relaxed) >= 1);
        assert!(bridge_b.metrics().video_frames_received.load(Ordering::Relaxed) >= 1);

        // 8. Clean hangup tears down both cleanly.
        let end_a = bridge_a.end_call(&call_uuid);
        assert!(bridge_a.active_call_info().is_none());
        assert!(end_a
            .iter()
            .any(|a| matches!(a, FaceTimeAction::SendLeave { .. })));
        let _ = bridge_b.end_call(&call_uuid);
        assert!(bridge_b.active_call_info().is_none());
    }

    #[test]
    fn peer_material_received_rejects_forged_and_accepts_verified_qr_signed_material() {
        let ngm_a = NgmIdentity::generate().unwrap();
        let ngm_b = NgmIdentity::generate().unwrap();
        let ngm_attacker = NgmIdentity::generate().unwrap();
        let vk_b = compact_x_to_uncompressed_sec1(&ngm_b.device_public_compact()).unwrap();
        let target_b = make_target("mailto:bob@example.com", b"tok-b", &ngm_b);

        let (ev_tx, _ev_rx) = unbounded();
        let (sig_tx, sig_rx) = unbounded();

        let mut bridge_a = FaceTimeBridge::new_without_hardware_media();
        let _ = bridge_a.start_outgoing_call(
            "mailto:alice@example.com".to_owned(),
            None,
            vec!["mailto:bob@example.com".to_owned()],
            "Bob".to_owned(),
            FaceTimeCallKind::Audio,
            vec![target_b],
            *ngm_a.device_scalar(),
            ev_tx,
            None,
        );
        let call_uuid = bridge_a.active_call_info().unwrap().call_uuid.clone();
        let session_id = vec![0x99u8; 16];

        let mut cfg_a = FaceTimeSessionConfig::new(
            call_uuid.clone(),
            session_id.clone(),
            [0x11; 16],
            1001,
        );
        cfg_a.ngm_signing_key = Some(*ngm_a.device_scalar());
        let mut cfg_b = FaceTimeSessionConfig::new(
            call_uuid.clone(),
            session_id.clone(),
            [0x22; 16],
            2002,
        );
        cfg_b.ngm_signing_key = Some(*ngm_b.device_scalar());
        let (sess_a, sess_b) = FaceTimeMediaSession::start_loopback_pair(cfg_a, cfg_b).unwrap();

        let b_prekey = sess_b.local_prekey_uncompressed();
        let a_prekey = sess_a.local_prekey_uncompressed();
        let b_mkm = sess_b.local_mkm().clone();
        let b_skm = sess_b.local_skm().clone();
        let b_avc_bytes = sess_b.local_avc_data().encode_to_vec();

        bridge_a
            .attach_loopback_session(
                sess_a,
                1001,
                session_id.clone(),
                2002,
                "mailto:bob@example.com",
                vk_b,
                sig_tx.clone(),
            )
            .unwrap();

        // 1. Forged signature from attacker's NGM key MUST be rejected!
        let attacker_signer = NgmSigningKey::from_bytes(ngm_attacker.device_scalar()).unwrap();
        let forged_prekey = attacker_signer
            .sign_qr_material(&session_id, &b_prekey)
            .unwrap()
            .encode_to_vec();
        let _ = bridge_a.handle_session_signal(
            &call_uuid,
            FaceTimeSessionSignal::PeerMaterialReceived {
                sender_participant_id: 2002,
                material_type: MaterialType::Prekey as i32,
                content: forged_prekey,
            },
        );

        // 2. Unsigned raw PreKey bytes (not a signed envelope) MUST be rejected!
        let _ = bridge_a.handle_session_signal(
            &call_uuid,
            FaceTimeSessionSignal::PeerMaterialReceived {
                sender_participant_id: 2002,
                material_type: MaterialType::Prekey as i32,
                content: b_prekey.to_vec(),
            },
        );

        // 3. Valid Bob signature over WRONG session_id MUST be rejected!
        let bob_signer = NgmSigningKey::from_bytes(ngm_b.device_scalar()).unwrap();
        let wrong_sess_signed = bob_signer
            .sign_qr_material(b"other-session-id", &b_prekey)
            .unwrap()
            .encode_to_vec();
        let _ = bridge_a.handle_session_signal(
            &call_uuid,
            FaceTimeSessionSignal::PeerMaterialReceived {
                sender_participant_id: 2002,
                material_type: MaterialType::Prekey as i32,
                content: wrong_sess_signed,
            },
        );

        // 4. Unknown sender participant ID MUST be rejected!
        let valid_prekey_signed = bob_signer
            .sign_qr_material(&session_id, &b_prekey)
            .unwrap()
            .encode_to_vec();
        let _ = bridge_a.handle_session_signal(
            &call_uuid,
            FaceTimeSessionSignal::PeerMaterialReceived {
                sender_participant_id: 9999,
                material_type: MaterialType::Prekey as i32,
                content: valid_prekey_signed.clone(),
            },
        );

        assert_eq!(
            bridge_a
                .metrics()
                .rejected_unverified_materials
                .load(Ordering::Relaxed),
            4
        );
        assert_eq!(
            bridge_a
                .metrics()
                .verified_materials_accepted
                .load(Ordering::Relaxed),
            0
        );

        // 5. Now deliver AUTHENTIC Bob-signed PreKey -> accepted and triggers WrappedPeerKeysReady!
        let _ = bridge_a.handle_session_signal(
            &call_uuid,
            FaceTimeSessionSignal::PeerMaterialReceived {
                sender_participant_id: 2002,
                material_type: MaterialType::Prekey as i32,
                content: valid_prekey_signed,
            },
        );
        let wrapped_c211 = wait_for_wrapped_keys_action(&mut bridge_a, &sig_rx);
        assert!(!wrapped_c211.is_empty());

        // 6. Deliver Bob's salts/IDs via c=211 (without wrapped secrets) + Bob's NGM-signed MKM/SKM
        //    and encrypted AVCBlob via PeerMaterialReceived -> verifies, decrypts, installs!
        let wrapped_mkm_for_a =
            enclave_facetime::wrap_mkm_for_peer(&a_prekey, &b_mkm.mkm).unwrap();
        let wrapped_skm_for_a =
            enclave_facetime::wrap_mkm_for_peer(&a_prekey, &b_skm.skm).unwrap();
        let signed_mkm = bob_signer
            .sign_qr_material(&session_id, &wrapped_mkm_for_a)
            .unwrap()
            .encode_to_vec();
        let signed_skm = bob_signer
            .sign_qr_material(&session_id, &wrapped_skm_for_a)
            .unwrap()
            .encode_to_vec();
        let enc_avc = encrypt_avc_blob(&b_skm, &session_id, 1, &b_avc_bytes)
            .unwrap()
            .to_bytes();

        // Supply salts & IDs via c=211 metadata (extra_fields).
        let mut extra_fields = plist::Dictionary::new();
        extra_fields.insert("rtmks".into(), plist::Value::Data(b_mkm.mks.to_vec()));
        extra_fields.insert("rtmki".into(), plist::Value::Data(b_mkm.mki.to_vec()));
        extra_fields.insert("rtsks".into(), plist::Value::Data(b_skm.sks.to_vec()));
        extra_fields.insert("rtski".into(), plist::Value::Data(b_skm.ski.to_vec()));
        let _ = bridge_a.handle_apns_event(
            FaceTimeEvent::WrappedKeys {
                topic: "com.apple.private.alloy.facetime.multi".to_owned(),
                wire: FTWireMessage {
                    group_id: call_uuid.clone(),
                    participant_id: Some(2002),
                    extra_fields,
                    ..Default::default()
                },
                meta: FaceTimeEventMeta {
                    sender: Some("mailto:bob@example.com".to_owned()),
                    verified: Some(true),
                    ..Default::default()
                },
            },
            |_| ("Bob".to_owned(), None),
            sig_tx.clone(),
        );

        // Send encrypted AVCBlob BEFORE SKM to prove deferred decryption works cleanly!
        let _ = bridge_a.handle_session_signal(
            &call_uuid,
            FaceTimeSessionSignal::PeerMaterialReceived {
                sender_participant_id: 2002,
                material_type: MaterialType::Avcblob as i32,
                content: enc_avc,
            },
        );
        let _ = bridge_a.handle_session_signal(
            &call_uuid,
            FaceTimeSessionSignal::PeerMaterialReceived {
                sender_participant_id: 2002,
                material_type: MaterialType::Mkm as i32,
                content: signed_mkm,
            },
        );
        let _ = bridge_a.handle_session_signal(
            &call_uuid,
            FaceTimeSessionSignal::PeerMaterialReceived {
                sender_participant_id: 2002,
                material_type: MaterialType::Skm as i32,
                content: signed_skm,
            },
        );

        assert_eq!(
            bridge_a
                .metrics()
                .verified_materials_accepted
                .load(Ordering::Relaxed),
            3
        );
        assert_eq!(
            bridge_a
                .metrics()
                .peer_keys_installed
                .load(Ordering::Relaxed),
            1
        );
        assert_eq!(
            bridge_a.active_call_info().unwrap().phase,
            FaceTimeCallPhase::Active
        );

        sess_b.shutdown();
        let _ = bridge_a.shutdown();
    }

    #[test]
    fn facetime_mute_camera_upgrade_remote_leave_and_quickrelay_closed_teardown() {
        let ngm_a = NgmIdentity::generate().unwrap();
        let ngm_b = NgmIdentity::generate().unwrap();
        let vk_a = compact_x_to_uncompressed_sec1(&ngm_a.device_public_compact()).unwrap();
        let vk_b = compact_x_to_uncompressed_sec1(&ngm_b.device_public_compact()).unwrap();
        let target_a = make_target("mailto:alice@example.com", b"tok-a", &ngm_a);
        let target_b = make_target("mailto:bob@example.com", b"tok-b", &ngm_b);

        let (ev_a_tx, _ev_a_rx) = unbounded();
        let (ev_b_tx, _ev_b_rx) = unbounded();
        let (sig_a_tx, sig_a_rx) = unbounded();
        let (sig_b_tx, sig_b_rx) = unbounded();

        let mut bridge_a = FaceTimeBridge::new_without_hardware_media();
        let mut bridge_b = FaceTimeBridge::new_without_hardware_media();

        // Outgoing Audio call on A, incoming + accept audio on B.
        let _ = bridge_a.start_outgoing_call(
            "mailto:alice@example.com".to_owned(),
            None,
            vec!["mailto:bob@example.com".to_owned()],
            "Bob".to_owned(),
            FaceTimeCallKind::Audio,
            vec![target_b],
            *ngm_a.device_scalar(),
            ev_a_tx,
            None,
        );
        let call_uuid = bridge_a.active_call_info().unwrap().call_uuid.clone();
        let session_id = vec![0x55u8; 16];

        let mut cfg_a = FaceTimeSessionConfig::new(
            call_uuid.clone(),
            session_id.clone(),
            [0x11; 16],
            1001,
        );
        cfg_a.ngm_signing_key = Some(*ngm_a.device_scalar());
        let mut cfg_b = FaceTimeSessionConfig::new(
            call_uuid.clone(),
            session_id.clone(),
            [0x22; 16],
            2002,
        );
        cfg_b.ngm_signing_key = Some(*ngm_b.device_scalar());
        let (sess_a, sess_b) = FaceTimeMediaSession::start_loopback_pair(cfg_a, cfg_b).unwrap();

        let a_prekey = sess_a.local_prekey_uncompressed();
        let b_prekey = sess_b.local_prekey_uncompressed();
        let a_avc = sess_a.local_avc_data().encode_to_vec();
        let b_avc = sess_b.local_avc_data().encode_to_vec();

        bridge_a
            .attach_loopback_session(
                sess_a,
                1001,
                session_id.clone(),
                2002,
                "mailto:bob@example.com",
                vk_b,
                sig_a_tx.clone(),
            )
            .unwrap();

        let _ = bridge_b.handle_apns_event(
            FaceTimeEvent::Join {
                topic: "com.apple.private.alloy.facetime.multi".to_owned(),
                wire: FTWireMessage {
                    group_id: call_uuid.clone(),
                    participant_id: Some(1001),
                    prekey: Some(a_prekey.to_vec()),
                    participant_data: Some(a_avc),
                    ..Default::default()
                },
                context: None,
                av_mode: AvMode::Audio,
                is_ring: true,
                is_initiator: true,
                meta: FaceTimeEventMeta {
                    sender: Some("mailto:alice@example.com".to_owned()),
                    verified: Some(true),
                    ..Default::default()
                },
            },
            |_| ("Alice".to_owned(), None),
            sig_b_tx.clone(),
        );
        let _ = bridge_b.accept_incoming_call(
            &call_uuid,
            false,
            "mailto:bob@example.com".to_owned(),
            vec![target_a],
            *ngm_b.device_scalar(),
            ev_b_tx,
            None,
        );
        bridge_b
            .attach_loopback_session(
                sess_b,
                2002,
                session_id.clone(),
                1001,
                "mailto:alice@example.com",
                vk_a,
                sig_b_tx.clone(),
            )
            .unwrap();

        let b_to_a = wait_for_wrapped_keys_action(&mut bridge_b, &sig_b_rx);
        let _ = bridge_a.handle_apns_event(
            FaceTimeEvent::PreKey {
                topic: "com.apple.private.alloy.facetime.multi".to_owned(),
                wire: FTWireMessage {
                    group_id: call_uuid.clone(),
                    participant_id: Some(2002),
                    prekey: Some(b_prekey.to_vec()),
                    participant_data: Some(b_avc),
                    ..Default::default()
                },
                meta: FaceTimeEventMeta {
                    sender: Some("mailto:bob@example.com".to_owned()),
                    verified: Some(true),
                    ..Default::default()
                },
            },
            |_| ("Bob".to_owned(), None),
            sig_a_tx.clone(),
        );
        let a_to_b = wait_for_wrapped_keys_action(&mut bridge_a, &sig_a_rx);

        let _ = bridge_b.handle_apns_event(
            FaceTimeEvent::WrappedKeys {
                topic: "com.apple.private.alloy.facetime.multi".to_owned(),
                wire: FTWireMessage::decode_plist(&a_to_b).unwrap(),
                meta: FaceTimeEventMeta {
                    sender: Some("mailto:alice@example.com".to_owned()),
                    verified: Some(true),
                    ..Default::default()
                },
            },
            |_| ("Alice".to_owned(), None),
            sig_b_tx.clone(),
        );
        let _ = bridge_a.handle_apns_event(
            FaceTimeEvent::WrappedKeys {
                topic: "com.apple.private.alloy.facetime.multi".to_owned(),
                wire: FTWireMessage::decode_plist(&b_to_a).unwrap(),
                meta: FaceTimeEventMeta {
                    sender: Some("mailto:bob@example.com".to_owned()),
                    verified: Some(true),
                    ..Default::default()
                },
            },
            |_| ("Bob".to_owned(), None),
            sig_a_tx.clone(),
        );

        // 1. Mute toggle -> broadcasts SFrame StreamGroupState across loopback to Bob!
        let _ = bridge_a.toggle_mute(&call_uuid);
        assert!(bridge_a.active_call_info().unwrap().is_muted);
        let _ = drain_signals_into_bridge(&mut bridge_b, &sig_b_rx, Duration::from_millis(500));
        assert!(
            bridge_b
                .metrics()
                .control_messages_received
                .load(Ordering::Relaxed)
                >= 1
        );
        let _ = bridge_a.toggle_mute(&call_uuid);
        assert!(!bridge_a.active_call_info().unwrap().is_muted);

        // 2. Audio -> Video upgrade emits SendControl(RequestVideoUpgrade); delivering to Bob updates Bob!
        let up_actions = bridge_a.upgrade_to_video(&call_uuid);
        assert_eq!(
            bridge_a.active_call_info().unwrap().kind,
            FaceTimeCallKind::Video
        );
        assert!(bridge_a.active_call_info().unwrap().is_camera_on);
        let ctrl_msg = up_actions
            .into_iter()
            .find_map(|a| match a {
                FaceTimeAction::SendControl { message, .. } => Some(message),
                _ => None,
            })
            .expect("upgrade must emit RequestVideoUpgrade control message");
        assert_eq!(
            ctrl_msg.r#type,
            ConversationMessageType::RequestVideoUpgrade as i32
        );
        let _ = bridge_b.handle_apns_event(
            FaceTimeEvent::Control {
                topic: "com.apple.private.alloy.facetime.multi".to_owned(),
                message: ctrl_msg,
                control_code: Some(ConversationMessageType::RequestVideoUpgrade as i64),
                meta: FaceTimeEventMeta::default(),
            },
            |_| ("Alice".to_owned(), None),
            sig_b_tx.clone(),
        );
        assert_eq!(
            bridge_b.active_call_info().unwrap().kind,
            FaceTimeCallKind::Video
        );
        assert!(bridge_b.active_call_info().unwrap().is_remote_video_active);

        // 3. Camera toggle off & back on.
        let _ = bridge_a.toggle_camera(&call_uuid);
        assert!(!bridge_a.active_call_info().unwrap().is_camera_on);
        let _ = bridge_a.toggle_camera(&call_uuid);
        assert!(bridge_a.active_call_info().unwrap().is_camera_on);

        // 4. QuickRelayEvent::Closed -> FaceTimeSessionSignal::Disconnected tears down Alice cleanly!
        let closed_actions = bridge_a.handle_session_signal(
            &call_uuid,
            FaceTimeSessionSignal::Disconnected {
                reason: "QuickRelay connection closed: reset".to_owned(),
            },
        );
        assert!(bridge_a.active_call_info().is_none());
        assert!(closed_actions.iter().any(|a| matches!(
            a,
            FaceTimeAction::Emit(BackendEvent::FaceTimeCallEnded { reason, .. })
                if reason.contains("QuickRelay connection closed")
        )));
        assert!(closed_actions
            .iter()
            .any(|a| matches!(a, FaceTimeAction::SendLeave { .. })));

        // 5. Remote Leave (`c = 208`) tears down Bob cleanly without sending redundant Leave!
        let leave_actions = bridge_b.handle_apns_event(
            FaceTimeEvent::Leave {
                topic: "com.apple.private.alloy.facetime.multi".to_owned(),
                wire: FTWireMessage::leave(&call_uuid, Some(1001)),
                meta: FaceTimeEventMeta {
                    sender: Some("mailto:alice@example.com".to_owned()),
                    ..Default::default()
                },
            },
            |_| ("Alice".to_owned(), None),
            sig_b_tx,
        );
        assert!(bridge_b.active_call_info().is_none());
        assert!(leave_actions.iter().any(|a| matches!(
            a,
            FaceTimeAction::Emit(BackendEvent::FaceTimeCallEnded { .. })
        )));
        assert!(!leave_actions
            .iter()
            .any(|a| matches!(a, FaceTimeAction::SendLeave { .. })));
    }

    #[test]
    fn facetime_link_creation_url_format_and_let_me_in_decryption() {
        let link = create_facetime_link_from_pseudonym(
            "pseud:AuroraGondolaTest42",
            Some("M4 Max Sync".to_owned()),
        )
        .expect("create FaceTimeLink");
        let url = link.url();
        assert!(
            url.starts_with("https://facetime.apple.com/join#v=1&p=AuroraGondolaTest42&k="),
            "unexpected link URL: {url}"
        );
        let (parsed_pseud, parsed_pub) = FaceTimeLink::parse_url(&url).expect("parse link URL");
        assert_eq!(parsed_pseud, "pseud:AuroraGondolaTest42");
        assert_eq!(parsed_pub, link.public_key);

        let mut bridge = FaceTimeBridge::new_without_hardware_media();
        let actions = bridge.register_created_link(
            link,
            Some("mailto:alice@example.com".to_owned()),
            Some("tel:+14155550100"),
        );
        assert_eq!(bridge.created_link_count(), 1);
        assert!(actions.iter().any(|a| matches!(
            a,
            FaceTimeAction::Emit(BackendEvent::FaceTimeLinkCreated { url: u, chat_id })
                if u == &url && chat_id.as_deref() == Some("mailto:alice@example.com")
        )));

        // Verify stored link decrypts an incoming E2EE `LetMeInRequest` cleanly.
        let req_inner = ConversationMessage {
            version: 1,
            r#type: ConversationMessageType::LetMeInRequest as i32,
            nickname: Some("Guest iPhone".to_owned()),
            ..Default::default()
        };
        let (enc, _joiner_priv) =
            encrypt_let_me_in_request(&parsed_pub, &req_inner).expect("encrypt LetMeInRequest");
        let outer = wrap_encrypted_control_message(ConversationMessageType::LetMeInRequest, enc);
        let (sig_tx, _sig_rx) = unbounded();
        let lmi_actions = bridge.handle_apns_event(
            FaceTimeEvent::Control {
                topic: "com.apple.private.alloy.facetime.multi".to_owned(),
                message: outer,
                control_code: Some(ConversationMessageType::EncryptedMessage as i64),
                meta: FaceTimeEventMeta::default(),
            },
            |_| ("Unknown".to_owned(), None),
            sig_tx,
        );
        assert!(lmi_actions.iter().any(|a| matches!(
            a,
            FaceTimeAction::Emit(BackendEvent::Toast { message, .. })
                if message.contains("Guest iPhone")
        )));
    }

    #[test]
    fn live_media_sinks_teardown_prevents_decoder_respawn_and_caps_created_links() {
        let mut active_sinks = LiveMediaSinks::new(false);
        assert!(!active_sinks.torn_down);
        let detached_video = active_sinks.begin_teardown();
        assert!(active_sinks.torn_down);
        assert!(active_sinks.audio_inbound_tx.is_none());
        assert!(active_sinks.local_encoder.is_none());
        drop(detached_video);

        // Verify created_links enforces the 64-entry cap and evicts oldest links cleanly.
        let mut bridge = FaceTimeBridge::new_without_hardware_media();
        for i in 0..72u64 {
            let mut link = create_facetime_link_from_pseudonym(
                &format!("pseud:CapTest{i:03}"),
                None,
            )
            .expect("create link");
            link.creation_epoch_secs = (1_700_000_000 + i) as f64;
            let _ = bridge.register_created_link(link, None, None);
        }
        assert_eq!(bridge.created_link_count(), 64);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn session_event_router_wakes_eventfd_immediately_on_media_event() {
        use crate::net_watch::poll_wait_fds;

        let (media_tx, media_rx) = unbounded();
        let (event_tx, _event_rx) = unbounded();
        let (sig_tx, sig_rx) = unbounded();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let sinks = Arc::new(Mutex::new(LiveMediaSinks::new(false)));
        let metrics = Arc::new(FaceTimeBridgeMetrics::default());
        let waker = EventFdWaker::new().expect("create eventfd waker");

        let router = spawn_session_event_router(
            "CALL-WAKE-1".to_owned(),
            media_rx,
            stop_flag.clone(),
            sinks,
            metrics,
            event_tx,
            None,
            sig_tx,
            Some(waker.clone()),
        )
        .expect("spawn session event router");

        // Send a MediaEvent from another thread while the caller is blocked in `poll_wait_fds`.
        let sender = thread::spawn(move || {
            thread::sleep(Duration::from_millis(20));
            media_tx
                .send(MediaEvent::Connected {
                    channel_id: 7,
                    link_id: 42,
                })
                .unwrap();
            media_tx
        });

        let t0 = Instant::now();
        let wake = poll_wait_fds(
            None,
            Some(waker.raw_fd()),
            None,
            None,
            None,
            Some(Duration::from_secs(3)),
        )
        .expect("poll_wait_fds");
        let elapsed = t0.elapsed();
        assert!(wake.waker_signaled, "EventFdWaker must wake poll_wait_fds immediately");
        assert!(
            elapsed < Duration::from_millis(250),
            "FaceTime router wake took {elapsed:?} (expected immediate << 250ms)"
        );
        waker.drain();

        let (call_uuid, sig) = sig_rx
            .recv_timeout(Duration::from_millis(200))
            .expect("signal forwarded");
        assert_eq!(call_uuid, "CALL-WAKE-1");
        assert!(matches!(
            sig,
            FaceTimeSessionSignal::Connected {
                channel_id: 7,
                link_id: 42
            }
        ));

        let media_tx = sender.join().unwrap();
        stop_flag.store(true, Ordering::Release);
        drop(media_tx);
        router.join().unwrap();
    }
}
