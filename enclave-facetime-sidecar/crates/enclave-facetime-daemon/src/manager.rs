//! FaceTime call state machine, QuickRelay/SRTP/SFrame session coordination,
//! and lazy PipeWire/Camera/AVE/AVD hardware media management.
//!
//! Hardware & Cryptographic Invariants:
//! - Zero camera, microphone, PipeWire AEC3, or video codec handles are opened
//!   while idle; hardware starts lazily only when a call is connecting/active.
//! - On hangup, decline, remote leave, QuickRelay close, or drop, `CameraCapture`
//!   is stopped FIRST (hardware camera LED off immediately).
//! - Raw QuickRelay participant IDs are passed to `QuickRelayConfig` (internal
//!   HMAC obfuscation is handled by `QuickRelayLink`).
//! - `c = 211` wrapped peer keys carry separate salts (`rtmks`, `rtsks`) and
//!   identifiers (`rtmki`, `rtski`, `smkil`) from `local_mkm()` / `local_skm()`.
//! - `PeerMaterialReceived` payloads are strictly verified with `verify_qr_material`
//!   against the peer's NGM verifying key before installing any keys.

use crate::bridge_client::SignalingBridge;
use crate::protocol::{
    BridgeEvent, BridgeEventMeta, BridgeQrParticipant, BridgeTarget, CallDirection, CallInfo,
    CallPhase, ControlEvent, ControlRequest, DaemonStatus, normalize_handle,
};
use base64::Engine as _;
use crossbeam_channel::{Sender, bounded};
use enclave_facetime::keys::{
    AvcBlobEnvelope, MkmMaterial, SkmMaterial, decrypt_avc_blob, verify_qr_material,
};
use enclave_facetime::proto::avc::{
    AvcData, StreamGroupKind, VcccMessageWrapper, vccc_message_wrapper,
};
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
use p256::PublicKey as P256PublicKey;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use prost::Message as _;
use rand::RngCore;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, ZeroizeOnDrop};

const P256_P_HALF_BE: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

const WRAPPED_SECRET_WIRE_LEN: usize = 105;

// Wire constants matching `imsg/proto/facetime.proto`.
const MSG_TYPE_RESPONDED_ELSEWHERE: i32 = 6;
const MSG_TYPE_DECLINE: i32 = 9;
const MSG_TYPE_REQUEST_VIDEO_UPGRADE: i32 = 22;
const MSG_TYPE_PARTICIPANT_UPDATED: i32 = 33;

/// Minimal protobuf encoder for outgoing `c = 242` `ConversationMessage` control frames
/// (wire-exact tags from `imsg/proto/facetime.proto`, avoiding any dependency on `imsg`).
#[derive(Clone, PartialEq, prost::Message)]
struct WireConversationMessage {
    #[prost(uint32, tag = "1")]
    version: u32,
    #[prost(int32, tag = "2")]
    msg_type: i32,
    #[prost(string, tag = "5")]
    conversation_group_uuid_string: String,
    #[prost(int32, optional, tag = "28")]
    av_mode: Option<i32>,
}

fn encode_request_video_upgrade(group_id: &str) -> Vec<u8> {
    let msg = WireConversationMessage {
        version: 1,
        msg_type: MSG_TYPE_REQUEST_VIDEO_UPGRADE,
        conversation_group_uuid_string: group_id.to_owned(),
        av_mode: Some(2),
    };
    msg.encode_to_vec()
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn random_uuid_v4_upper() -> String {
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

fn b64_decode(s: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .ok()
}

/// Convert Apple's 32-byte compact-X NGM public key to 65-byte uncompressed SEC1.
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

fn peer_ngm_verifying_key(target: &BridgeTarget) -> Option<[u8; 65]> {
    let ngm = target.ngm.as_ref()?;
    let raw = b64_decode(&ngm.device_public_b64)?;
    let arr: [u8; 32] = raw.try_into().ok()?;
    compact_x_to_uncompressed_sec1(&arr).ok()
}

fn verify_and_extract_signed_qr_material(
    verifying_key_sec1: &[u8],
    raw_signed_bytes: &[u8],
    expected_session_id: &[u8],
) -> Result<Vec<u8>, String> {
    let signed = QuickRelaySignedData::decode(raw_signed_bytes)
        .map_err(|e| format!("malformed QuickRelaySignedData: {e}"))?;
    verify_qr_material(verifying_key_sec1, &signed, expected_session_id)
        .map_err(|e| format!("QRKeying signature verification failed: {e}"))?;
    Ok(signed.payload)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PeerAvcInfo {
    participant_uuid: [u8; 16],
    audio_ssrc: u32,
    video_ssrc: u32,
}

fn extract_peer_avc_info(raw: &[u8]) -> Option<PeerAvcInfo> {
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
                && let Some(s) = grp.streams.first() {
                    audio_ssrc = s.rtp_ssrc;
                }
            if video_ssrc == 0
                && (grp.stream_group == StreamGroupKind::StreamGroupCamera as u32
                    || grp.fourcc == "came")
                && let Some(s) = grp.streams.first() {
                    video_ssrc = s.rtp_ssrc;
                }
        }
    }
    if let Some(ref v1) = avc.blob_v1 {
        if audio_ssrc == 0
            && let Some(ref a) = v1.audio_settings {
                audio_ssrc = a.rtp_ssrc;
            }
        if video_ssrc == 0
            && let Some(ref v) = v1.video_settings {
                video_ssrc = v.rtp_ssrc;
            }
    }

    Some(PeerAvcInfo {
        participant_uuid,
        audio_ssrc,
        video_ssrc,
    })
}

#[allow(clippy::too_many_arguments)]
fn build_wrapped_keys_bplist(
    group_id: &str,
    local_participant_id: Option<u64>,
    wrapped_mkm: &[u8],
    wrapped_skm: &[u8],
    local_mkm: &MkmMaterial,
    local_skm: &SkmMaterial,
    target_uri: Option<&str>,
    local_avc_data: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    let mut dict = plist::Dictionary::new();
    dict.insert("s".into(), plist::Value::String(group_id.to_owned()));
    dict.insert(
        "fanout-groupID-key".into(),
        plist::Value::String(group_id.to_owned()),
    );
    if let Some(pid) = local_participant_id {
        dict.insert("participant-id-key".into(), plist::Value::Integer(pid.into()));
    }
    dict.insert("rtmkm".into(), plist::Value::Data(wrapped_mkm.to_vec()));
    dict.insert("rtmks".into(), plist::Value::Data(local_mkm.mks.to_vec()));
    dict.insert("rtmki".into(), plist::Value::Data(local_mkm.mki.to_vec()));
    dict.insert(
        "smkil".into(),
        plist::Value::Integer((local_mkm.smkil as u64).into()),
    );
    dict.insert("rtskm".into(), plist::Value::Data(wrapped_skm.to_vec()));
    dict.insert("rtsks".into(), plist::Value::Data(local_skm.sks.to_vec()));
    dict.insert("rtski".into(), plist::Value::Data(local_skm.ski.to_vec()));
    if let Some(uri) = target_uri.filter(|u| !u.is_empty()) {
        dict.insert("rtallmkmuri".into(), plist::Value::String(uri.to_owned()));
    }
    if let Some(avc) = local_avc_data.filter(|b| !b.is_empty()) {
        dict.insert(
            "participant-data-key".into(),
            plist::Value::Data(avc.to_vec()),
        );
    }
    let mut buf = Vec::new();
    plist::to_writer_binary(&mut buf, &plist::Value::Dictionary(dict))
        .map_err(|e| format!("encode wrapped keys bplist: {e}"))?;
    Ok(buf)
}

// ---------------------------------------------------------------------------
// Hardware media handles (lazy, opened ONLY during active/connecting calls)
// ---------------------------------------------------------------------------

struct InboundAudioPacket {
    payload_type: u8,
    timestamp: u32,
    data: Vec<u8>,
}

struct AudioMediaHandle {
    stop_flag: Arc<AtomicBool>,
    audio: Arc<Mutex<Option<FullDuplexAudio>>>,
    inbound_tx: Option<Sender<InboundAudioPacket>>,
    capture_thread: Option<JoinHandle<()>>,
    playout_thread: Option<JoinHandle<()>>,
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
        let stop_flag = Arc::new(AtomicBool::new(false));
        let capture_rx = audio.capture_receiver().clone();
        let cap_stop = Arc::clone(&stop_flag);

        let capture_thread = thread::Builder::new()
            .name("enclave-ft-aud-tx".into())
            .spawn(move || {
                while !cap_stop.load(Ordering::Acquire) {
                    let frame = match capture_rx.recv_timeout(Duration::from_millis(50)) {
                        Ok(f) => f,
                        Err(crossbeam_channel::RecvTimeoutError::Timeout) => continue,
                        Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
                    };
                    if let Ok(encoded) = enc_codec.encode(&frame.pcm)
                        && !encoded.is_empty() {
                            let _ = media_cmd_tx.send(MediaCommand::SendAudioFrame {
                                payload_type: PT_AAC_ELD_24KHZ,
                                timestamp: frame.timestamp_samples as u32,
                                data: encoded,
                                control_data: None,
                            });
                        }
                }
            })
            .ok();

        let (inbound_tx, inbound_rx) = bounded::<InboundAudioPacket>(64);
        let play_stop = Arc::clone(&stop_flag);
        let audio_shared = Arc::new(Mutex::new(Some(audio)));
        let audio_for_play = Arc::clone(&audio_shared);

        let playout_thread = thread::Builder::new()
            .name("enclave-ft-aud-rx".into())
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
                            if let Ok(pcm) = pcm_res
                                && !pcm.is_empty() {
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
                        if let Some(frame) = popped
                            && let Ok(guard) = audio_for_play.lock()
                                && let Some(ref a) = *guard {
                                    let _ = a.enqueue_playback(frame);
                                }
                    }
                }
            })
            .ok();

        Ok(Self {
            stop_flag,
            audio: audio_shared,
            inbound_tx: Some(inbound_tx),
            capture_thread,
            playout_thread,
        })
    }

    fn inbound_sender(&self) -> Option<Sender<InboundAudioPacket>> {
        self.inbound_tx.clone()
    }

    fn set_muted(&self, muted: bool) {
        if let Ok(guard) = self.audio.lock()
            && let Some(ref a) = *guard {
                a.set_mic_muted(muted);
            }
    }

    fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        self.inbound_tx.take();
        let audio = self.audio.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(a) = audio {
            a.stop();
        }
        if let Some(h) = self.capture_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.playout_thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for AudioMediaHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

struct LocalVideoMediaHandle {
    stop_flag: Arc<AtomicBool>,
    camera: Option<CameraCapture>,
    encoder: Arc<Mutex<Option<VideoEncoder>>>,
    encode_in_thread: Option<JoinHandle<()>>,
    encode_out_thread: Option<JoinHandle<()>>,
}

impl LocalVideoMediaHandle {
    fn start(media_cmd_tx: Sender<MediaCommand>) -> Result<Self, String> {
        let cam_cfg = CameraCaptureConfig {
            mirror_preview: false,
            ..CameraCaptureConfig::default()
        };
        let mut camera = CameraCapture::new(cam_cfg).map_err(|e| format!("camera init: {e}"))?;
        let nv12_rx = camera
            .take_nv12_receiver()
            .ok_or_else(|| "camera NV12 channel unavailable".to_owned())?;
        camera
            .start_camera()
            .map_err(|e| format!("camera capture unavailable: {e}"))?;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let (encoder_shared, encode_in_thread, encode_out_thread) =
            match VideoEncoder::start(VideoEncoderConfig::default()) {
                Ok(enc) => {
                    let enc_rx = enc.encoded_receiver().clone();
                    let enc_shared = Arc::new(Mutex::new(Some(enc)));
                    let enc_in = Arc::clone(&enc_shared);
                    let in_stop = Arc::clone(&stop_flag);
                    let in_thread = thread::Builder::new()
                        .name("enclave-ft-vid-enc".into())
                        .spawn(move || {
                            while !in_stop.load(Ordering::Acquire) {
                                match nv12_rx.as_channel().recv_timeout(Duration::from_millis(50)) {
                                    Ok(nv12) => {
                                        if let Ok(guard) = enc_in.lock()
                                            && let Some(ref e) = *guard {
                                                let _ = e.submit_nv12(nv12);
                                            }
                                    }
                                    Err(crossbeam_channel::RecvTimeoutError::Timeout) => continue,
                                    Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
                                }
                            }
                        })
                        .ok();

                    let out_stop = Arc::clone(&stop_flag);
                    let out_thread = thread::Builder::new()
                        .name("enclave-ft-vid-tx".into())
                        .spawn(move || {
                            while !out_stop.load(Ordering::Acquire) {
                                match enc_rx.recv_timeout(Duration::from_millis(50)) {
                                    Ok(au) => {
                                        if au.data.is_empty() {
                                            continue;
                                        }
                                        let rtp_ts =
                                            ((u128::from(au.pts_us) * 24_000) / 1_000_000) as u32;
                                        let codec = match au.codec {
                                            MediaVideoCodec::H264 => FtVideoCodec::H264,
                                            MediaVideoCodec::Hevc => FtVideoCodec::Hevc,
                                        };
                                        let _ = media_cmd_tx.send(MediaCommand::SendVideoFrame {
                                            codec,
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
                    (enc_shared, in_thread, out_thread)
                }
                Err(err) => {
                    log::warn!("FaceTime video encoder unavailable: {err}");
                    (Arc::new(Mutex::new(None)), None, None)
                }
            };

        Ok(Self {
            stop_flag,
            camera: Some(camera),
            encoder: encoder_shared,
            encode_in_thread,
            encode_out_thread,
        })
    }

    fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        // Stop camera FIRST so the hardware LED turns off immediately.
        if let Some(mut cam) = self.camera.take() {
            cam.stop_camera();
        }
        let enc = self
            .encoder
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(e) = enc {
            e.stop();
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

struct RemoteVideoMediaHandle {
    codec: Option<MediaVideoCodec>,
    decoder: Option<VideoDecoder>,
}

impl RemoteVideoMediaHandle {
    fn new() -> Self {
        Self {
            codec: None,
            decoder: None,
        }
    }

    fn push_bitstream(&mut self, codec: FtVideoCodec, rtp_timestamp: u32, annex_b: Vec<u8>) {
        let target_codec = match codec {
            FtVideoCodec::H264 => MediaVideoCodec::H264,
            FtVideoCodec::Hevc => MediaVideoCodec::Hevc,
        };
        if self.decoder.is_none() || self.codec != Some(target_codec) {
            self.stop();
            if let Ok(dec) = VideoDecoder::start(VideoDecoderConfig::new(target_codec, 1280, 720)) {
                self.codec = Some(target_codec);
                self.decoder = Some(dec);
            } else {
                return;
            }
        }
        if let Some(ref dec) = self.decoder {
            let pts_us = (u64::from(rtp_timestamp) * 1_000_000) / 24_000;
            let _ = dec.push_bitstream(pts_us, annex_b);
        }
    }

    fn stop(&mut self) {
        if let Some(dec) = self.decoder.take() {
            dec.stop();
        }
        self.codec = None;
    }
}

impl Drop for RemoteVideoMediaHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

struct LiveMediaSinks {
    audio_inbound_tx: Option<Sender<InboundAudioPacket>>,
    remote_video: RemoteVideoMediaHandle,
    hardware_media_enabled: bool,
    remote_video_announced: bool,
    torn_down: bool,
}

impl LiveMediaSinks {
    fn new(hardware_media_enabled: bool) -> Self {
        Self {
            audio_inbound_tx: None,
            remote_video: RemoteVideoMediaHandle::new(),
            hardware_media_enabled,
            remote_video_announced: false,
            torn_down: false,
        }
    }

    fn begin_teardown(&mut self) -> RemoteVideoMediaHandle {
        self.torn_down = true;
        self.audio_inbound_tx = None;
        self.remote_video_announced = false;
        std::mem::replace(&mut self.remote_video, RemoteVideoMediaHandle::new())
    }
}

/// Signals sent from the QuickRelay/SRTP event router thread back to [`FaceTimeManager`].
#[derive(Debug, Clone)]
pub enum SessionSignal {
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

// ---------------------------------------------------------------------------
// Peer crypto tracking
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
    target: Option<BridgeTarget>,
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

    fn apply_target(&mut self, target: BridgeTarget) {
        if self.push_token.is_empty()
            && let Some(tok) = b64_decode(&target.push_token_b64) {
                self.push_token = tok;
            }
        if self.ngm_verifying_key_sec1.is_none() {
            self.ngm_verifying_key_sec1 = peer_ngm_verifying_key(&target);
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
        if let Ok(plain) = decrypt_avc_blob(&skm_mat, session_id, &env)
            && let Some(avc) = extract_peer_avc_info(&plain) {
                self.avc_info = Some(avc);
                self.pending_encrypted_avc_blob = None;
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
    info: CallInfo,
    sender_uri: Option<String>,
    sender_token: Option<Vec<u8>>,
    peer_participant_id: Option<i64>,
    uri_to_participant_id: BTreeMap<String, u64>,
    peer_prekey: Option<[u8; 65]>,
    peer_avc_info: Option<PeerAvcInfo>,
    targets: Vec<BridgeTarget>,
}

struct ActiveCallState {
    info: CallInfo,
    self_handle: String,
    is_initiator: bool,
    local_avc_uuid: [u8; 16],
    local_participant_id: Option<i64>,
    session_id: Vec<u8>,
    ngm_signing_key: [u8; 32],
    pending_alloc_request_uuid: Option<String>,
    targets: Vec<BridgeTarget>,
    peers: Vec<PeerState>,
    session: Option<FaceTimeMediaSession>,
    event_router_stop: Arc<AtomicBool>,
    event_router_thread: Option<JoinHandle<()>>,
    sinks: Arc<Mutex<LiveMediaSinks>>,
    audio_media: Option<AudioMediaHandle>,
    local_video_media: Option<LocalVideoMediaHandle>,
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
            match AudioMediaHandle::start(cmd_tx.clone(), self.info.muted) {
                Ok(handle) => {
                    if let Ok(mut guard) = self.sinks.lock() {
                        guard.audio_inbound_tx = handle.inbound_sender();
                    }
                    self.audio_media = Some(handle);
                }
                Err(err) => {
                    log::warn!("FaceTime audio pipeline fallback: {err}");
                    self.info.status_detail = Some(err);
                }
            }
        }
        if self.info.video && self.info.camera_enabled && self.local_video_media.is_none() {
            self.start_local_video(cmd_tx);
        }
    }

    fn start_local_video(&mut self, cmd_tx: Sender<MediaCommand>) {
        if !self.hardware_media_enabled {
            return;
        }
        match LocalVideoMediaHandle::start(cmd_tx) {
            Ok(handle) => {
                self.local_video_media = Some(handle);
            }
            Err(err) => {
                log::warn!("FaceTime camera unavailable: {err}");
                self.info.camera_enabled = false;
                self.info.status_detail = Some(err);
            }
        }
    }

    fn stop_local_video(&mut self) {
        if let Some(mut vid) = self.local_video_media.take() {
            vid.stop();
        }
    }

    fn teardown_all(&mut self) {
        // 1. Camera FIRST so LED turns off immediately.
        self.stop_local_video();

        // 2. Signal router to stop & stop remote video outside mutex.
        self.event_router_stop.store(true, Ordering::Release);
        let mut remote_vid = self
            .sinks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .begin_teardown();
        remote_vid.stop();

        if let Some(mut aud) = self.audio_media.take() {
            aud.stop();
        }
        if let Some(sess) = self.session.take() {
            sess.shutdown();
        }
        if let Some(h) = self.event_router_thread.take() {
            let _ = h.join();
        }
        self.ngm_signing_key.zeroize();
    }

    fn find_or_insert_peer(
        &mut self,
        uri: Option<&str>,
        participant_id: Option<i64>,
        sender_token: Option<&[u8]>,
    ) -> usize {
        if let Some(pid) = participant_id
            && let Some(idx) = self.peers.iter().position(|p| p.participant_id == Some(pid)) {
                return idx;
            }
        if let Some(tok) = sender_token.filter(|t| !t.is_empty())
            && let Some(idx) = self.peers.iter().position(|p| p.push_token.as_slice() == tok) {
                if participant_id.is_some() {
                    self.peers[idx].participant_id = participant_id;
                }
                return idx;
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
                .find(|t| t.participant.eq_ignore_ascii_case(&u))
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

fn spawn_session_event_router(
    call_id: String,
    event_rx: crossbeam_channel::Receiver<MediaEvent>,
    stop: Arc<AtomicBool>,
    sinks: Arc<Mutex<LiveMediaSinks>>,
    signal_tx: Sender<(String, SessionSignal)>,
) -> Option<JoinHandle<()>> {
    thread::Builder::new()
        .name("enclave-ft-events".into())
        .spawn(move || {
            while !stop.load(Ordering::Acquire) {
                let ev = match event_rx.recv_timeout(Duration::from_millis(50)) {
                    Ok(ev) => ev,
                    Err(crossbeam_channel::RecvTimeoutError::Timeout) => continue,
                    Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
                };
                match ev {
                    MediaEvent::AudioFrame {
                        payload_type,
                        timestamp,
                        data,
                        ..
                    } => {
                        if let Ok(guard) = sinks.lock()
                            && !guard.torn_down
                                && let Some(ref tx) = guard.audio_inbound_tx {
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
                        let mut announced = false;
                        if let Ok(mut guard) = sinks.lock()
                            && !guard.torn_down {
                                if !guard.remote_video_announced {
                                    guard.remote_video_announced = true;
                                    announced = true;
                                }
                                if guard.hardware_media_enabled {
                                    guard.remote_video.push_bitstream(codec, timestamp, annex_b);
                                }
                            }
                        if announced {
                            let _ = signal_tx
                                .send((call_id.clone(), SessionSignal::RemoteVideoStarted));
                        }
                    }
                    MediaEvent::Connected {
                        channel_id,
                        link_id,
                    } => {
                        let _ = signal_tx.send((
                            call_id.clone(),
                            SessionSignal::Connected {
                                channel_id,
                                link_id,
                            },
                        ));
                    }
                    MediaEvent::WrappedPeerKeysReady {
                        peer_participant_id,
                        wrapped_mkm,
                        wrapped_skm,
                    } => {
                        let _ = signal_tx.send((
                            call_id.clone(),
                            SessionSignal::WrappedPeerKeysReady {
                                peer_participant_id,
                                wrapped_mkm,
                                wrapped_skm,
                            },
                        ));
                    }
                    MediaEvent::PeerMaterialReceived {
                        sender_participant_id,
                        material_type,
                        content,
                    } => {
                        let _ = signal_tx.send((
                            call_id.clone(),
                            SessionSignal::PeerMaterialReceived {
                                sender_participant_id,
                                material_type,
                                content,
                            },
                        ));
                    }
                    MediaEvent::ControlMessage {
                        participant_id,
                        message,
                    } => {
                        let _ = signal_tx.send((
                            call_id.clone(),
                            SessionSignal::ControlMessage {
                                participant_id,
                                message,
                            },
                        ));
                    }
                    MediaEvent::Error(msg) => {
                        let _ = signal_tx.send((call_id.clone(), SessionSignal::Error(msg)));
                    }
                    MediaEvent::Disconnected { reason } => {
                        let _ =
                            signal_tx.send((call_id.clone(), SessionSignal::Disconnected { reason }));
                        break;
                    }
                    _ => {}
                }
            }
        })
        .ok()
}

// ---------------------------------------------------------------------------
// FaceTimeManager (sidecar core state machine)
// ---------------------------------------------------------------------------

/// Core state machine owned by `enclave-facetime-daemon`.
pub struct FaceTimeManager {
    bridge: Arc<dyn SignalingBridge>,
    hardware_media_enabled: bool,
    self_handle: Option<String>,
    self_aliases: Vec<String>,
    bridge_ready: bool,
    has_facetime_cert: bool,
    has_ngm_key: bool,
    incoming_call: Option<IncomingCallState>,
    active_call: Option<ActiveCallState>,
    signal_tx: Sender<(String, SessionSignal)>,
}

impl FaceTimeManager {
    pub fn new(
        bridge: Arc<dyn SignalingBridge>,
        hardware_media_enabled: bool,
        signal_tx: Sender<(String, SessionSignal)>,
    ) -> Self {
        Self {
            bridge,
            hardware_media_enabled,
            self_handle: None,
            self_aliases: Vec::new(),
            bridge_ready: false,
            has_facetime_cert: false,
            has_ngm_key: false,
            incoming_call: None,
            active_call: None,
            signal_tx,
        }
    }

    pub fn status(&self) -> DaemonStatus {
        DaemonStatus {
            bridge_connected: self.bridge.is_connected() && self.bridge_ready,
            self_handle: self.self_handle.clone(),
            has_facetime_cert: self.has_facetime_cert,
            has_ngm_key: self.has_ngm_key,
            hardware_media_enabled: self.hardware_media_enabled,
            incoming_call: self.incoming_call.as_ref().map(|c| c.info.clone()),
            active_call: self.active_call.as_ref().map(|c| c.info.clone()),
        }
    }

    /// Tear down any active/incoming call immediately (e.g. on SIGINT/SIGTERM).
    pub fn shutdown(&mut self) -> Vec<ControlEvent> {
        let mut events = Vec::new();
        if let Some(inc) = self.incoming_call.take() {
            events.push(ControlEvent::CallEnded {
                call_id: inc.info.call_id,
                reason: "Sidecar shutting down".into(),
            });
        }
        if self.active_call.is_some() {
            events.extend(self.end_active_call(true, "Sidecar shutting down"));
        }
        events
    }

    /// Handle a GUI control RPC, returning `(rpc_result, broadcast_events)`.
    pub fn handle_control_request(
        &mut self,
        req: ControlRequest,
    ) -> Result<(Value, Vec<ControlEvent>), (&'static str, String)> {
        match req {
            ControlRequest::Status {} => {
                let st = self.status();
                let val = serde_json::to_value(&st)
                    .map_err(|e| ("internal_error", format!("serialize status: {e}")))?;
                Ok((val, Vec::new()))
            }
            ControlRequest::StartCall { handle, video } => self.cmd_start_call(&handle, video),
            ControlRequest::AcceptCall { call_id, video } => self.cmd_accept_call(&call_id, video),
            ControlRequest::DeclineCall { call_id } => self.cmd_decline_call(&call_id),
            ControlRequest::Hangup { call_id } => self.cmd_hangup(&call_id),
            ControlRequest::SetMuted { call_id, muted } => self.cmd_set_muted(&call_id, muted),
            ControlRequest::SetVideo { call_id, enabled } => self.cmd_set_video(&call_id, enabled),
        }
    }

    fn fetch_context_and_ngm(&mut self) -> Result<(String, [u8; 32]), (&'static str, String)> {
        let ctx = self
            .bridge
            .get_context(true)
            .map_err(|e| ("bridge_unavailable", e))?;
        self.self_handle = Some(ctx.self_handle.clone());
        self.self_aliases = ctx.self_aliases.clone();
        self.bridge_ready = ctx.connected;
        self.has_facetime_cert = ctx.has_facetime_cert;
        self.has_ngm_key = ctx.has_ngm_key;
        let scalar = ctx
            .ngm_signing_key
            .map(|k| *k)
            .ok_or((
                "missing_ngm_key",
                "NGM device signing key is unavailable on crypto bridge".to_owned(),
            ))?;
        Ok((ctx.self_handle, scalar))
    }

    fn cmd_start_call(
        &mut self,
        handle: &str,
        video: bool,
    ) -> Result<(Value, Vec<ControlEvent>), (&'static str, String)> {
        if self.active_call.is_some() {
            return Err(("call_in_progress", "a FaceTime call is already active".into()));
        }
        let norm_peer = normalize_handle(handle);
        if norm_peer.is_empty() {
            return Err(("invalid_handle", "handle must not be empty".into()));
        }
        let (self_handle, ngm_scalar) = self.fetch_context_and_ngm()?;
        if norm_peer.eq_ignore_ascii_case(&self_handle) {
            return Err(("invalid_handle", "cannot call own handle".into()));
        }
        let peer_handles = vec![norm_peer.clone()];
        let targets = self
            .bridge
            .resolve_targets(&peer_handles)
            .map_err(|e| ("target_lookup_failed", e))?;
        if targets.is_empty() {
            return Err((
                "no_targets",
                "no FaceTime-reachable devices found for handle".into(),
            ));
        }

        let call_id = random_uuid_v4_upper();
        let req_uuid = self
            .bridge
            .allocate_quickrelay(&call_id, &targets, 2)
            .map_err(|e| ("quickrelay_alloc_failed", e))?;

        let info = CallInfo {
            call_id: call_id.clone(),
            peer_handles: peer_handles.clone(),
            direction: CallDirection::Outgoing,
            phase: CallPhase::Ringing,
            video,
            muted: false,
            camera_enabled: video,
            remote_video_active: false,
            started_at_unix: None,
            status_detail: Some("Allocating QuickRelay".into()),
        };

        let mut peer = PeerState::new(norm_peer.clone());
        if let Some(t) = targets
            .iter()
            .find(|t| t.participant.eq_ignore_ascii_case(&norm_peer))
            .cloned()
        {
            peer.apply_target(t);
        }

        self.active_call = Some(ActiveCallState {
            info: info.clone(),
            self_handle,
            is_initiator: true,
            local_avc_uuid: random_avc_uuid(),
            local_participant_id: None,
            session_id: Vec::new(),
            ngm_signing_key: ngm_scalar,
            pending_alloc_request_uuid: Some(req_uuid),
            targets,
            peers: vec![peer],
            session: None,
            event_router_stop: Arc::new(AtomicBool::new(false)),
            event_router_thread: None,
            sinks: Arc::new(Mutex::new(LiveMediaSinks::new(self.hardware_media_enabled))),
            audio_media: None,
            local_video_media: None,
            hardware_media_enabled: self.hardware_media_enabled,
        });

        let result = serde_json::to_value(&info)
            .map_err(|e| ("internal_error", format!("serialize call: {e}")))?;
        Ok((result, vec![ControlEvent::CallStateChanged { call: info }]))
    }

    fn cmd_accept_call(
        &mut self,
        call_id: &str,
        video: bool,
    ) -> Result<(Value, Vec<ControlEvent>), (&'static str, String)> {
        let Some(incoming) = self
            .incoming_call
            .take_if(|c| c.info.call_id.eq_ignore_ascii_case(call_id))
        else {
            return Err(("call_not_found", "no matching ringing incoming call".into()));
        };

        let (self_handle, ngm_scalar) = match self.fetch_context_and_ngm() {
            Ok(pair) => pair,
            Err(err) => {
                // Restore incoming call if bridge context lookup failed.
                self.incoming_call = Some(incoming);
                return Err(err);
            }
        };

        let mut events = Vec::new();
        if self.active_call.is_some() {
            events.extend(self.end_active_call(true, "Replaced by incoming call"));
        }

        let resolved_targets = self
            .bridge
            .resolve_targets(&incoming.info.peer_handles)
            .unwrap_or_default();
        let effective_targets = if resolved_targets.is_empty() {
            incoming.targets
        } else {
            resolved_targets
        };

        let member_count = (incoming.info.peer_handles.len() + 1).max(2) as u64;
        let req_uuid = self
            .bridge
            .allocate_quickrelay(&incoming.info.call_id, &effective_targets, member_count)
            .map_err(|e| ("quickrelay_alloc_failed", e))?;

        let mut info = incoming.info;
        info.video = video;
        info.camera_enabled = video;
        info.phase = CallPhase::Connecting;
        info.status_detail = Some("Connecting".into());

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
                .find(|t| t.participant.eq_ignore_ascii_case(uri))
                .cloned()
            {
                peer.apply_target(t);
            }
            peers.push(peer);
        }

        self.active_call = Some(ActiveCallState {
            info: info.clone(),
            self_handle,
            is_initiator: false,
            local_avc_uuid: random_avc_uuid(),
            local_participant_id: None,
            session_id: Vec::new(),
            ngm_signing_key: ngm_scalar,
            pending_alloc_request_uuid: Some(req_uuid),
            targets: effective_targets,
            peers,
            session: None,
            event_router_stop: Arc::new(AtomicBool::new(false)),
            event_router_thread: None,
            sinks: Arc::new(Mutex::new(LiveMediaSinks::new(self.hardware_media_enabled))),
            audio_media: None,
            local_video_media: None,
            hardware_media_enabled: self.hardware_media_enabled,
        });

        events.push(ControlEvent::CallStateChanged { call: info.clone() });
        let result = serde_json::to_value(&info)
            .map_err(|e| ("internal_error", format!("serialize call: {e}")))?;
        Ok((result, events))
    }

    fn cmd_decline_call(
        &mut self,
        call_id: &str,
    ) -> Result<(Value, Vec<ControlEvent>), (&'static str, String)> {
        if let Some(inc) = self
            .incoming_call
            .take_if(|c| c.info.call_id.eq_ignore_ascii_case(call_id))
        {
            let mut targets = inc.targets;
            if targets.is_empty() {
                targets = self
                    .bridge
                    .resolve_targets(&inc.info.peer_handles)
                    .unwrap_or_default();
            }
            if !targets.is_empty() {
                let _ = self.bridge.send_decline(&inc.info.call_id, &targets);
            }
            return Ok((
                json!({ "call_id": inc.info.call_id, "ended": true }),
                vec![ControlEvent::CallEnded {
                    call_id: inc.info.call_id,
                    reason: "Declined".into(),
                }],
            ));
        }
        if self
            .active_call
            .as_ref()
            .is_some_and(|c| c.info.call_id.eq_ignore_ascii_case(call_id))
        {
            let events = self.end_active_call(true, "Declined");
            return Ok((json!({ "call_id": call_id, "ended": true }), events));
        }
        Err(("call_not_found", "no matching call to decline".into()))
    }

    fn cmd_hangup(
        &mut self,
        call_id: &str,
    ) -> Result<(Value, Vec<ControlEvent>), (&'static str, String)> {
        if self
            .active_call
            .as_ref()
            .is_some_and(|c| c.info.call_id.eq_ignore_ascii_case(call_id))
        {
            let events = self.end_active_call(true, "Call Ended");
            return Ok((json!({ "call_id": call_id, "ended": true }), events));
        }
        if self
            .incoming_call
            .as_ref()
            .is_some_and(|c| c.info.call_id.eq_ignore_ascii_case(call_id))
        {
            return self.cmd_decline_call(call_id);
        }
        Err(("call_not_found", "no matching call to hang up".into()))
    }

    fn cmd_set_muted(
        &mut self,
        call_id: &str,
        muted: bool,
    ) -> Result<(Value, Vec<ControlEvent>), (&'static str, String)> {
        let Some(ref mut call) = self.active_call else {
            return Err(("call_not_found", "no active call".into()));
        };
        if !call.info.call_id.eq_ignore_ascii_case(call_id) {
            return Err(("call_not_found", "call_id does not match active call".into()));
        }
        call.info.muted = muted;
        if let Some(ref aud) = call.audio_media {
            aud.set_muted(muted);
        }
        if let Some(ref sess) = call.session {
            let _ = sess.send(MediaCommand::SetAudioMuted(muted));
        }
        let info = call.info.clone();
        let val = serde_json::to_value(&info)
            .map_err(|e| ("internal_error", format!("serialize call: {e}")))?;
        Ok((val, vec![ControlEvent::CallStateChanged { call: info }]))
    }

    fn cmd_set_video(
        &mut self,
        call_id: &str,
        enabled: bool,
    ) -> Result<(Value, Vec<ControlEvent>), (&'static str, String)> {
        let Some(ref mut call) = self.active_call else {
            return Err(("call_not_found", "no active call".into()));
        };
        if !call.info.call_id.eq_ignore_ascii_case(call_id) {
            return Err(("call_not_found", "call_id does not match active call".into()));
        }
        let was_audio_only = !call.info.video;
        call.info.camera_enabled = enabled;
        if enabled {
            call.info.video = true;
            if let Some(ref sess) = call.session {
                let cmd_tx = sess.command_sender();
                if was_audio_only {
                    let _ = sess.send(MediaCommand::RequestVideoUpgrade);
                } else {
                    let _ = sess.send(MediaCommand::SetVideoEnabled(true));
                }
                if call.local_video_media.is_none() {
                    call.start_local_video(cmd_tx);
                }
            }
            if was_audio_only && !call.targets.is_empty() {
                let raw = encode_request_video_upgrade(&call.info.call_id);
                let _ = self.bridge.send_control(&raw, &call.targets, None);
            }
        } else {
            call.stop_local_video();
            if let Some(ref sess) = call.session {
                let _ = sess.send(MediaCommand::SetVideoEnabled(false));
            }
        }
        let info = call.info.clone();
        let val = serde_json::to_value(&info)
            .map_err(|e| ("internal_error", format!("serialize call: {e}")))?;
        Ok((val, vec![ControlEvent::CallStateChanged { call: info }]))
    }

    fn end_active_call(&mut self, send_leave: bool, reason: &str) -> Vec<ControlEvent> {
        let Some(mut call) = self.active_call.take() else {
            return Vec::new();
        };
        let call_id = call.info.call_id.clone();
        let local_pid = call.local_participant_u64();
        let is_initiator = call.is_initiator;
        let targets = call.targets.clone();

        // Tear down camera LED, audio, and QuickRelay FIRST.
        call.teardown_all();

        if send_leave && !targets.is_empty() {
            let _ = self
                .bridge
                .send_leave(&call_id, local_pid, is_initiator, &targets);
        }

        vec![ControlEvent::CallEnded {
            call_id,
            reason: reason.to_owned(),
        }]
    }

    // -----------------------------------------------------------------------
    // Incoming BridgeEvents from rust-crypto-bridge (`facetime-bridge.sock`)
    // -----------------------------------------------------------------------

    pub fn handle_bridge_event(&mut self, event: BridgeEvent) -> Vec<ControlEvent> {
        match event {
            BridgeEvent::Ready {
                self_handle,
                self_aliases,
                connected,
                has_facetime_cert,
                has_ngm_key,
            } => {
                self.self_handle = Some(self_handle);
                self.self_aliases = self_aliases;
                self.bridge_ready = connected;
                self.has_facetime_cert = has_facetime_cert;
                self.has_ngm_key = has_ngm_key;
                Vec::new()
            }
            BridgeEvent::QuickRelayAllocation {
                request_uuid,
                session_id_b64,
                participant_id,
                participants,
                relay_ip,
                relay_port,
                session_token_b64,
                session_key_b64,
                relay_id_b64,
                ..
            } => self.handle_quickrelay_allocation(
                request_uuid,
                &session_id_b64,
                participant_id,
                participants,
                &relay_ip,
                relay_port,
                &session_token_b64,
                &session_key_b64,
                &relay_id_b64,
            ),
            BridgeEvent::Join {
                group_id,
                participant_id,
                uri_to_participant_id,
                group_members,
                prekey_b64,
                participant_data_b64,
                av_mode,
                is_ring,
                meta,
                ..
            } => self.handle_join(
                group_id,
                participant_id,
                uri_to_participant_id,
                group_members,
                prekey_b64.as_deref(),
                participant_data_b64.as_deref(),
                &av_mode,
                is_ring,
                meta,
            ),
            BridgeEvent::Leave {
                group_id,
                participant_id,
                meta,
                ..
            } => self.handle_leave(&group_id, participant_id, meta),
            BridgeEvent::Update {
                group_id,
                is_u_plus_one,
                ..
            } => {
                if let Some(ref call) = self.active_call
                    && call.info.call_id.eq_ignore_ascii_case(&group_id)
                        && let Some(u1) = is_u_plus_one {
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
            BridgeEvent::PreKey {
                group_id,
                participant_id,
                prekey_b64,
                participant_data_b64,
                meta,
                ..
            } => {
                self.handle_prekey(
                    &group_id,
                    participant_id,
                    prekey_b64.as_deref(),
                    participant_data_b64.as_deref(),
                    meta,
                );
                Vec::new()
            }
            BridgeEvent::WrappedKeys {
                group_id,
                participant_id,
                wrapped_mkm_b64,
                wrapped_skm_b64,
                participant_data_b64,
                mks_b64,
                mki_b64,
                sks_b64,
                ski_b64,
                meta,
                ..
            } => self.handle_wrapped_keys(
                &group_id,
                participant_id,
                wrapped_mkm_b64.as_deref(),
                wrapped_skm_b64.as_deref(),
                participant_data_b64.as_deref(),
                mks_b64.as_deref(),
                mki_b64.as_deref(),
                sks_b64.as_deref(),
                ski_b64.as_deref(),
                meta,
            ),
            BridgeEvent::Control {
                group_id,
                message_type,
                av_mode,
                ..
            } => self.handle_control(&group_id, message_type, av_mode),
            BridgeEvent::WireError { error, status, .. } => {
                let msg = error.unwrap_or_else(|| format!("FaceTime wire error (status={status:?})"));
                vec![ControlEvent::Error {
                    code: "facetime_wire_error".into(),
                    message: msg,
                }]
            }
            BridgeEvent::SendConfirm { status, .. } => {
                if status != 0 {
                    vec![ControlEvent::Error {
                        code: "facetime_send_confirm_failed".into(),
                        message: format!("FaceTime signaling delivery rejected (status={status})"),
                    }]
                } else {
                    Vec::new()
                }
            }
            BridgeEvent::Unknown { .. } => Vec::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_quickrelay_allocation(
        &mut self,
        request_uuid: Option<String>,
        session_id_b64: &str,
        participant_id: i64,
        participants: Vec<BridgeQrParticipant>,
        relay_ip: &str,
        relay_port: u16,
        session_token_b64: &str,
        session_key_b64: &str,
        relay_id_b64: &str,
    ) -> Vec<ControlEvent> {
        let Some(ref mut call) = self.active_call else {
            return Vec::new();
        };
        if call.session.is_some() {
            return Vec::new();
        }
        if let (Some(expected), Some(actual)) = (
            call.pending_alloc_request_uuid.as_deref(),
            request_uuid.as_deref(),
        )
            && !expected.eq_ignore_ascii_case(actual) {
                return Vec::new();
            }

        let (Some(session_id), Some(session_token), Some(session_key), Ok(ip)) = (
            b64_decode(session_id_b64),
            b64_decode(session_token_b64),
            b64_decode(session_key_b64),
            relay_ip.parse::<IpAddr>(),
        ) else {
            return self.end_active_call(true, "Invalid QuickRelay allocation payload");
        };
        let relay_id = b64_decode(relay_id_b64).unwrap_or_default();

        // Pass RAW participant ID; QuickRelayLink handles HMAC obfuscation.
        let qr_cfg = QuickRelayConfig::new(
            SocketAddr::new(ip, relay_port),
            session_key,
            session_token,
            relay_id,
            session_id.clone(),
            participant_id,
        );
        let call_mode = if call.info.peer_handles.len() <= 1 {
            CallMode::OneToOne
        } else {
            CallMode::Group
        };
        let mut sess_cfg = FaceTimeSessionConfig::new(
            call.info.call_id.clone(),
            session_id.clone(),
            call.local_avc_uuid,
            participant_id,
        );
        sess_cfg.call_mode = call_mode;
        sess_cfg.audio_only = !call.info.video;
        sess_cfg.ngm_signing_key = Some(call.ngm_signing_key);
        sess_cfg.relay = Some(qr_cfg);

        let session = match FaceTimeMediaSession::start(sess_cfg) {
            Ok(s) => s,
            Err(err) => {
                return self.end_active_call(true, &format!("Media session failed: {err}"));
            }
        };

        call.local_participant_id = Some(participant_id);
        call.session_id = session_id;

        let mut uri_to_pid = BTreeMap::new();
        if let Ok(local_u64) = u64::try_from(participant_id) {
            uri_to_pid.insert(call.self_handle.clone(), local_u64);
        }
        for p in &participants {
            if p.participant_id == participant_id {
                continue;
            }
            let norm = normalize_handle(&p.uri);
            if let Ok(pid_u64) = u64::try_from(p.participant_id)
                && !norm.is_empty() {
                    uri_to_pid.insert(norm.clone(), pid_u64);
                }
            let tok = b64_decode(&p.push_token_b64).unwrap_or_default();
            let idx = call.find_or_insert_peer(
                (!norm.is_empty()).then_some(norm.as_str()),
                Some(p.participant_id),
                (!tok.is_empty()).then_some(tok.as_slice()),
            );
            call.peers[idx].participant_id = Some(p.participant_id);
        }

        let local_prekey = session.local_prekey_uncompressed().to_vec();
        let local_avc_bytes = session.local_avc_data().encode_to_vec();
        let router = spawn_session_event_router(
            call.info.call_id.clone(),
            session.event_receiver().clone(),
            Arc::clone(&call.event_router_stop),
            Arc::clone(&call.sinks),
            self.signal_tx.clone(),
        );
        call.session = Some(session);
        call.event_router_thread = router;
        call.register_pending_prekeys();

        let av_mode = if call.info.video { "video" } else { "audio" };
        let mut members = vec![call.self_handle.clone()];
        for h in &call.info.peer_handles {
            if !members.iter().any(|m| m.eq_ignore_ascii_case(h)) {
                members.push(h.clone());
            }
        }
        let call_id = call.info.call_id.clone();
        let local_pid_u64 = call.local_participant_u64();
        let targets = call.targets.clone();

        if call.is_initiator {
            call.info.status_detail = Some("Ringing".into());
            let _ = self.bridge.send_ring(
                &call_id,
                av_mode,
                local_pid_u64,
                &uri_to_pid,
                &members,
                Some(&local_prekey),
                Some(&local_avc_bytes),
                &targets,
            );
        } else {
            call.info.phase = CallPhase::Connecting;
            call.info.status_detail = Some("Connecting media".into());
            call.ensure_media_started();
            let _ = self.bridge.send_accept(
                &call_id,
                av_mode,
                local_pid_u64,
                &uri_to_pid,
                &members,
                Some(&local_prekey),
                Some(&local_avc_bytes),
                &targets,
            );
        }
        let _ = self
            .bridge
            .send_prekey(&call_id, local_pid_u64, &local_prekey, &targets);

        vec![ControlEvent::CallStateChanged {
            call: call.info.clone(),
        }]
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_join(
        &mut self,
        group_id: String,
        participant_id: Option<u64>,
        uri_to_participant_id: BTreeMap<String, u64>,
        group_members: Vec<String>,
        prekey_b64: Option<&str>,
        participant_data_b64: Option<&str>,
        av_mode: &str,
        is_ring: bool,
        meta: BridgeEventMeta,
    ) -> Vec<ControlEvent> {
        let group_id = group_id.trim().to_owned();
        if group_id.is_empty() {
            return Vec::new();
        }
        let is_video = av_mode.eq_ignore_ascii_case("video");
        let peer_prekey = prekey_b64
            .and_then(b64_decode)
            .and_then(|b| <[u8; 65]>::try_from(b).ok())
            .filter(|pk| pk[0] == 0x04);
        let peer_avc = participant_data_b64
            .and_then(b64_decode)
            .and_then(|b| extract_peer_avc_info(&b));
        let sender_pid = participant_id.map(|p| p as i64);
        let sender_tok = meta.sender_token_b64.as_deref().and_then(b64_decode);

        if let Some(ref mut call) = self.active_call
            && call.info.call_id.eq_ignore_ascii_case(&group_id) {
                let idx = call.find_or_insert_peer(
                    meta.sender.as_deref(),
                    sender_pid,
                    sender_tok.as_deref(),
                );
                if let Some(pk) = peer_prekey {
                    call.peers[idx].prekey_uncompressed = Some(pk);
                }
                if let Some(avc) = peer_avc {
                    call.peers[idx].avc_info = Some(avc);
                }
                for (uri, pid) in &uri_to_participant_id {
                    let norm = normalize_handle(uri);
                    if !norm.eq_ignore_ascii_case(&call.self_handle) {
                        let p_idx = call.find_or_insert_peer(Some(&norm), Some(*pid as i64), None);
                        call.peers[p_idx].participant_id = Some(*pid as i64);
                    }
                }
                if is_video {
                    call.info.remote_video_active = true;
                }
                if call.info.phase == CallPhase::Ringing {
                    call.info.phase = CallPhase::Connecting;
                    call.info.status_detail = Some("Peer joined".into());
                }
                call.register_pending_prekeys();
                call.ensure_media_started();

                let installed = call
                    .session
                    .as_ref()
                    .is_some_and(|s| call.peers[idx].try_install_media_key(s));
                if installed && call.info.phase != CallPhase::Active {
                    call.info.phase = CallPhase::Active;
                    if call.info.started_at_unix.is_none() {
                        call.info.started_at_unix = Some(now_unix_secs());
                    }
                    call.info.status_detail = None;
                }
                return vec![ControlEvent::CallStateChanged {
                    call: call.info.clone(),
                }];
            }

        if !is_ring {
            return Vec::new();
        }
        if self
            .incoming_call
            .as_ref()
            .is_some_and(|inc| inc.info.call_id.eq_ignore_ascii_case(&group_id))
        {
            return Vec::new();
        }

        let sender_uri = meta
            .sender
            .as_deref()
            .map(normalize_handle)
            .filter(|s| !s.is_empty());
        let mut peer_handles: Vec<String> = group_members
            .iter()
            .map(|m| normalize_handle(m))
            .filter(|m| {
                !m.is_empty()
                    && !self
                        .self_handle
                        .as_deref()
                        .is_some_and(|s| s.eq_ignore_ascii_case(m))
            })
            .collect();
        if let Some(ref s) = sender_uri
            && !peer_handles.iter().any(|h| h.eq_ignore_ascii_case(s)) {
                peer_handles.insert(0, s.clone());
            }

        let info = CallInfo {
            call_id: group_id,
            peer_handles,
            direction: CallDirection::Incoming,
            phase: CallPhase::Ringing,
            video: is_video,
            muted: false,
            camera_enabled: false,
            remote_video_active: is_video,
            started_at_unix: None,
            status_detail: Some(if is_video {
                "Incoming FaceTime Video".into()
            } else {
                "Incoming FaceTime Audio".into()
            }),
        };

        self.incoming_call = Some(IncomingCallState {
            info: info.clone(),
            sender_uri,
            sender_token: sender_tok,
            peer_participant_id: sender_pid,
            uri_to_participant_id,
            peer_prekey,
            peer_avc_info: peer_avc,
            targets: Vec::new(),
        });

        vec![ControlEvent::IncomingCall { call: info }]
    }

    fn handle_leave(
        &mut self,
        group_id: &str,
        participant_id: Option<u64>,
        meta: BridgeEventMeta,
    ) -> Vec<ControlEvent> {
        if self
            .incoming_call
            .as_ref()
            .is_some_and(|inc| inc.info.call_id.eq_ignore_ascii_case(group_id))
        {
            self.incoming_call = None;
            return vec![ControlEvent::CallEnded {
                call_id: group_id.to_owned(),
                reason: "Caller hung up".into(),
            }];
        }

        let should_end = if let Some(ref mut call) = self.active_call {
            if call.info.call_id.eq_ignore_ascii_case(group_id) {
                let leave_pid = participant_id.map(|p| p as i64);
                let leave_uri = meta.sender.as_deref().map(normalize_handle);
                call.peers.retain(|p| {
                    let pid_match = leave_pid.is_some() && p.participant_id == leave_pid;
                    let uri_match = leave_uri
                        .as_deref()
                        .is_some_and(|u| !u.is_empty() && p.uri.eq_ignore_ascii_case(u));
                    !(pid_match || uri_match)
                });
                call.peers.is_empty() || call.info.peer_handles.len() <= 1
            } else {
                false
            }
        } else {
            false
        };

        if should_end {
            self.end_active_call(false, "Call ended by remote")
        } else {
            Vec::new()
        }
    }

    fn handle_prekey(
        &mut self,
        group_id: &str,
        participant_id: Option<u64>,
        prekey_b64: Option<&str>,
        participant_data_b64: Option<&str>,
        meta: BridgeEventMeta,
    ) {
        let Some(pk) = prekey_b64
            .and_then(b64_decode)
            .and_then(|b| <[u8; 65]>::try_from(b).ok())
            .filter(|b| b[0] == 0x04)
        else {
            return;
        };
        if let Some(ref mut inc) = self.incoming_call
            && inc.info.call_id.eq_ignore_ascii_case(group_id) {
                inc.peer_prekey = Some(pk);
                if inc.peer_participant_id.is_none() {
                    inc.peer_participant_id = participant_id.map(|p| p as i64);
                }
                return;
            }
        let Some(ref mut call) = self.active_call else {
            return;
        };
        if !call.info.call_id.eq_ignore_ascii_case(group_id) {
            return;
        }
        let sender_tok = meta.sender_token_b64.as_deref().and_then(b64_decode);
        let idx = call.find_or_insert_peer(
            meta.sender.as_deref(),
            participant_id.map(|p| p as i64),
            sender_tok.as_deref(),
        );
        call.peers[idx].prekey_uncompressed = Some(pk);
        if let Some(avc) = participant_data_b64
            .and_then(b64_decode)
            .and_then(|b| extract_peer_avc_info(&b))
        {
            call.peers[idx].avc_info = Some(avc);
        }
        call.register_pending_prekeys();
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_wrapped_keys(
        &mut self,
        group_id: &str,
        participant_id: Option<u64>,
        wrapped_mkm_b64: Option<&str>,
        wrapped_skm_b64: Option<&str>,
        participant_data_b64: Option<&str>,
        mks_b64: Option<&str>,
        mki_b64: Option<&str>,
        sks_b64: Option<&str>,
        ski_b64: Option<&str>,
        meta: BridgeEventMeta,
    ) -> Vec<ControlEvent> {
        if meta.verified == Some(false) {
            log::warn!("rejected unverified APNs c=211 WrappedKeys");
            return Vec::new();
        }
        let Some(ref mut call) = self.active_call else {
            return Vec::new();
        };
        if !call.info.call_id.eq_ignore_ascii_case(group_id) {
            return Vec::new();
        }
        let sender_tok = meta.sender_token_b64.as_deref().and_then(b64_decode);
        let idx = call.find_or_insert_peer(
            meta.sender.as_deref(),
            participant_id.map(|p| p as i64),
            sender_tok.as_deref(),
        );

        let dec16 = |s: Option<&str>| -> Option<[u8; 16]> {
            let b = b64_decode(s?)?;
            if b.len() == 16 {
                b.try_into().ok()
            } else if b.len() == 2 {
                let mut arr = [0u8; 16];
                arr[0] = b[0];
                arr[1] = b[1];
                Some(arr)
            } else {
                None
            }
        };
        if let Some(mks) = dec16(mks_b64) {
            call.peers[idx].secrets.mks = Some(mks);
        }
        if let Some(mki) = dec16(mki_b64) {
            call.peers[idx].mki = Some(mki);
        }
        if let Some(sks) = dec16(sks_b64) {
            call.peers[idx].secrets.sks = Some(sks);
        }
        if let Some(ski) = dec16(ski_b64) {
            call.peers[idx].ski = Some(ski);
        }
        if let Some(avc) = participant_data_b64
            .and_then(b64_decode)
            .and_then(|b| extract_peer_avc_info(&b))
        {
            call.peers[idx].avc_info = Some(avc);
        }

        let peer_vk = call.peers[idx].ngm_verifying_key_sec1;
        let session_id = call.session_id.clone();
        let extract_blob = |raw: &[u8]| -> Result<Vec<u8>, String> {
            if raw.len() == WRAPPED_SECRET_WIRE_LEN && raw[0] == 0x04 {
                return Ok(raw.to_vec());
            }
            let vk = peer_vk
                .as_ref()
                .ok_or_else(|| "missing peer NGM verifying key".to_owned())?;
            verify_and_extract_signed_qr_material(vk, raw, &session_id)
        };

        let mut newly_installed = false;
        if let Some(ref session) = call.session {
            if let Some(raw_mkm) = wrapped_mkm_b64.and_then(b64_decode)
                && let Ok(blob) = extract_blob(&raw_mkm)
                    && let Ok(secret) = session.unwrap_peer_key(&blob) {
                        call.peers[idx].secrets.mkm = Some(secret);
                    }
            if let Some(raw_skm) = wrapped_skm_b64.and_then(b64_decode)
                && let Ok(blob) = extract_blob(&raw_skm)
                    && let Ok(secret) = session.unwrap_peer_key(&blob) {
                        call.peers[idx].secrets.skm = Some(secret);
                    }
            call.peers[idx].try_decrypt_pending_avc(&session_id);
            if call.peers[idx].try_install_media_key(session) {
                newly_installed = true;
            }
        }

        if newly_installed && call.info.phase != CallPhase::Active {
            call.info.phase = CallPhase::Active;
            if call.info.started_at_unix.is_none() {
                call.info.started_at_unix = Some(now_unix_secs());
            }
            call.info.status_detail = None;
            call.ensure_media_started();
            return vec![ControlEvent::CallStateChanged {
                call: call.info.clone(),
            }];
        }
        Vec::new()
    }

    fn handle_control(
        &mut self,
        group_id: &str,
        message_type: i32,
        av_mode: Option<i32>,
    ) -> Vec<ControlEvent> {
        match message_type {
            MSG_TYPE_DECLINE => {
                if self
                    .active_call
                    .as_ref()
                    .is_some_and(|c| c.info.call_id.eq_ignore_ascii_case(group_id))
                {
                    return self.end_active_call(false, "Declined");
                }
                if self
                    .incoming_call
                    .as_ref()
                    .is_some_and(|c| c.info.call_id.eq_ignore_ascii_case(group_id))
                {
                    self.incoming_call = None;
                    return vec![ControlEvent::CallEnded {
                        call_id: group_id.to_owned(),
                        reason: "Declined".into(),
                    }];
                }
                Vec::new()
            }
            MSG_TYPE_RESPONDED_ELSEWHERE => {
                if self
                    .incoming_call
                    .as_ref()
                    .is_some_and(|c| c.info.call_id.eq_ignore_ascii_case(group_id))
                {
                    self.incoming_call = None;
                    return vec![ControlEvent::CallEnded {
                        call_id: group_id.to_owned(),
                        reason: "Answered on another device".into(),
                    }];
                }
                Vec::new()
            }
            MSG_TYPE_REQUEST_VIDEO_UPGRADE => {
                if let Some(ref mut call) = self.active_call
                    && call.info.call_id.eq_ignore_ascii_case(group_id) {
                        call.info.video = true;
                        call.info.remote_video_active = true;
                        call.info.status_detail = Some("Remote peer requested video".into());
                        return vec![ControlEvent::CallStateChanged {
                            call: call.info.clone(),
                        }];
                    }
                Vec::new()
            }
            MSG_TYPE_PARTICIPANT_UPDATED => {
                if let Some(ref mut call) = self.active_call
                    && call.info.call_id.eq_ignore_ascii_case(group_id)
                        && let Some(mode) = av_mode {
                            let vid = mode == 2;
                            call.info.remote_video_active = vid;
                            if vid {
                                call.info.video = true;
                            }
                            return vec![ControlEvent::CallStateChanged {
                                call: call.info.clone(),
                            }];
                        }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    // -----------------------------------------------------------------------
    // Signals from FaceTimeMediaSession
    // -----------------------------------------------------------------------

    pub fn handle_session_signal(
        &mut self,
        call_id: &str,
        signal: SessionSignal,
    ) -> Vec<ControlEvent> {
        let Some(ref active) = self.active_call else {
            return Vec::new();
        };
        if !active.info.call_id.eq_ignore_ascii_case(call_id) {
            return Vec::new();
        }

        match signal {
            SessionSignal::Connected { .. } => {
                let Some(call) = self.active_call.as_mut() else {
                    return Vec::new();
                };
                if call.info.phase == CallPhase::Connecting {
                    call.info.status_detail = Some("QuickRelay connected".into());
                }
                call.ensure_media_started();
                vec![ControlEvent::CallStateChanged {
                    call: call.info.clone(),
                }]
            }
            SessionSignal::WrappedPeerKeysReady {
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
                    return Vec::new();
                };
                let target_uri = peer
                    .map(|p| p.uri.as_str())
                    .filter(|u| !u.is_empty())
                    .unwrap_or(target.participant.as_str());
                let avc_bytes = session.local_avc_data().encode_to_vec();
                if let Ok(payload) = build_wrapped_keys_bplist(
                    &call.info.call_id,
                    call.local_participant_u64(),
                    &wrapped_mkm,
                    &wrapped_skm,
                    session.local_mkm(),
                    session.local_skm(),
                    Some(target_uri),
                    Some(&avc_bytes),
                ) {
                    let _ = self
                        .bridge
                        .send_wrapped_keys(&call.info.call_id, &payload, &target);
                }
                Vec::new()
            }
            SessionSignal::PeerMaterialReceived {
                sender_participant_id,
                material_type,
                content,
            } => self.handle_peer_material(sender_participant_id, material_type, &content),
            SessionSignal::ControlMessage { message, .. } => {
                let Some(call) = self.active_call.as_mut() else {
                    return Vec::new();
                };
                match message.message {
                    Some(vccc_message_wrapper::Message::StreamGroupState(sgs)) => {
                        if sgs.stream_group_id == StreamGroupKind::StreamGroupCamera as u32 {
                            let remote_vid = sgs.state != 0 && !sgs.is_muted && !sgs.is_paused;
                            if call.info.remote_video_active != remote_vid {
                                call.info.remote_video_active = remote_vid;
                                if remote_vid {
                                    call.info.video = true;
                                }
                                return vec![ControlEvent::CallStateChanged {
                                    call: call.info.clone(),
                                }];
                            }
                        }
                    }
                    Some(vccc_message_wrapper::Message::OneToOneEnabledState(u1)) => {
                        let next = if u1.enabled {
                            CallMode::OneToOne
                        } else {
                            CallMode::Group
                        };
                        if let Some(ref sess) = call.session {
                            let _ = sess.send(MediaCommand::SetCallMode(next));
                        }
                    }
                    _ => {}
                }
                Vec::new()
            }
            SessionSignal::RemoteVideoStarted => {
                let Some(call) = self.active_call.as_mut() else {
                    return Vec::new();
                };
                if !call.info.remote_video_active || !call.info.video {
                    call.info.video = true;
                    call.info.remote_video_active = true;
                    return vec![ControlEvent::CallStateChanged {
                        call: call.info.clone(),
                    }];
                }
                Vec::new()
            }
            SessionSignal::Error(msg) => vec![ControlEvent::Error {
                code: "media_session_error".into(),
                message: msg,
            }],
            SessionSignal::Disconnected { reason } => self.end_active_call(true, &reason),
        }
    }

    fn handle_peer_material(
        &mut self,
        sender_participant_id: u64,
        material_type: i32,
        content: &[u8],
    ) -> Vec<ControlEvent> {
        let Some(ref mut call) = self.active_call else {
            return Vec::new();
        };
        let Some(peer_idx) = call.resolve_peer_by_qr_sender(sender_participant_id) else {
            return Vec::new();
        };
        let mat_kind = MaterialType::try_from(material_type).ok();
        let session_id = call.session_id.clone();

        match mat_kind {
            Some(MaterialType::Avcblob) => {
                call.peers[peer_idx].pending_encrypted_avc_blob = Some(content.to_vec());
                call.peers[peer_idx].try_decrypt_pending_avc(&session_id);
                let installed = call
                    .session
                    .as_ref()
                    .is_some_and(|s| call.peers[peer_idx].try_install_media_key(s));
                if installed && call.info.phase != CallPhase::Active {
                    call.info.phase = CallPhase::Active;
                    if call.info.started_at_unix.is_none() {
                        call.info.started_at_unix = Some(now_unix_secs());
                    }
                    call.info.status_detail = None;
                    return vec![ControlEvent::CallStateChanged {
                        call: call.info.clone(),
                    }];
                }
                Vec::new()
            }
            Some(MaterialType::Prekey | MaterialType::Mkm | MaterialType::Skm) => {
                let Some(peer_vk) = call.peers[peer_idx].ngm_verifying_key_sec1 else {
                    return Vec::new();
                };
                let Ok(verified) =
                    verify_and_extract_signed_qr_material(&peer_vk, content, &session_id)
                else {
                    return Vec::new();
                };
                match mat_kind {
                    Some(MaterialType::Prekey) => {
                        if let Ok(pk) = <[u8; 65]>::try_from(verified.as_slice())
                            && pk[0] == 0x04 {
                                call.peers[peer_idx].prekey_uncompressed = Some(pk);
                                call.register_pending_prekeys();
                            }
                    }
                    Some(MaterialType::Mkm) => {
                        if let Some(ref session) = call.session
                            && let Ok(secret) = session.unwrap_peer_key(&verified) {
                                call.peers[peer_idx].secrets.mkm = Some(secret);
                                if call.peers[peer_idx].try_install_media_key(session)
                                    && call.info.phase != CallPhase::Active
                                {
                                    call.info.phase = CallPhase::Active;
                                    if call.info.started_at_unix.is_none() {
                                        call.info.started_at_unix = Some(now_unix_secs());
                                    }
                                    call.info.status_detail = None;
                                    return vec![ControlEvent::CallStateChanged {
                                        call: call.info.clone(),
                                    }];
                                }
                            }
                    }
                    Some(MaterialType::Skm) => {
                        if let Some(ref session) = call.session
                            && let Ok(secret) = session.unwrap_peer_key(&verified) {
                                call.peers[peer_idx].secrets.skm = Some(secret);
                                call.peers[peer_idx].try_decrypt_pending_avc(&session_id);
                                if call.peers[peer_idx].try_install_media_key(session)
                                    && call.info.phase != CallPhase::Active
                                {
                                    call.info.phase = CallPhase::Active;
                                    if call.info.started_at_unix.is_none() {
                                        call.info.started_at_unix = Some(now_unix_secs());
                                    }
                                    call.info.status_detail = None;
                                    return vec![ControlEvent::CallStateChanged {
                                        call: call.info.clone(),
                                    }];
                                }
                            }
                    }
                    _ => {}
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }
}
