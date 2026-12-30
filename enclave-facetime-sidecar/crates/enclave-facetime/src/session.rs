//! High-level synchronous [`FaceTimeMediaSession`] backed by an internal background `tokio`
//! runtime thread and `crossbeam-channel` command/event queues for `enclave-media` and
//! `enclave-messages`.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crossbeam_channel::{Receiver, Sender, unbounded};
use prost::Message;
use rand::{RngCore, rngs::OsRng};
use zeroize::Zeroize;
use tokio::sync::mpsc as tokio_mpsc;
use tokio::task::JoinSet;

use crate::error::{FaceTimeError, Result};
use crate::keys::{
    MkmMaterial, NgmSigningKey, PreKeyPair, QuickRelayKeys, SkmMaterial,
    derive_srtp_master_key_salt, encrypt_avc_blob, unwrap_mkm_from_peer, wrap_mkm_for_peer,
};
use crate::proto::avc::{
    AvcData, OneToOneEnabledState, StreamGroupKind, StreamGroupState, VcGenerateKeyFrame,
    VcMediaNegotiationBlob, VcMediaNegotiationBlobAudioSettings,
    VcMediaNegotiationBlobBandwidthSettings, VcMediaNegotiationBlobV2,
    VcMediaNegotiationBlobV2BandwidthSettings, VcMediaNegotiationBlobV2CameraSettingsU1,
    VcMediaNegotiationBlobV2CodecFeatures, VcMediaNegotiationBlobV2GeneralInfo,
    VcMediaNegotiationBlobV2MicrophoneSettingsU1, VcMediaNegotiationBlobV2StreamGroup,
    VcMediaNegotiationBlobV2StreamGroupPayload, VcMediaNegotiationBlobV2StreamGroupStream,
    VcMediaNegotiationBlobVideoPayloadSettings, VcMediaNegotiationBlobVideoSettings,
    VcccMessageWrapper, vccc_message_wrapper,
};
use crate::proto::qr::{
    IdsqrProtoMaterial, IdsqrProtoMaterialInfo, IdsqrProtoSubscribedStream, MaterialType,
    idsqr_proto_h3_message::Inner,
};
use crate::qr_message::{QrMessage, QrMessageHeader};
use crate::quickrelay::{QuickRelayConfig, QuickRelayEvent, QuickRelayLink};
use crate::rtp_audio::{
    AUDIO_CLOCK_24KHZ, AUDIO_CLOCK_48KHZ, AudioRtpReceiver, AudioRtpSender, FtAudioControlData,
    PT_AAC_ELD_24KHZ, PT_AAC_ELD_48KHZ, PT_CN,
};
use crate::rtp_video::{
    AppleImageDescription, AvFeatureFooter, CameraStatus, PT_H264, PT_HEVC, VIDEO_RTP_CLOCK_RATE,
    VideoCodec, VideoRotation, VideoRtpReceiver, VideoRtpSender,
};
use crate::sframe::{
    SFRAME_AUTH_TAG_LEN, SFrameContext, SFrameHeader, is_sframe_control_packet,
};
use crate::srtp::{AppleSrtpProfile, SrtpCipher, SrtpContext, parse_rtp_header};

/// Largest video RTP payload we emit.
///
/// QPods never raise their MTU above QUIC's initial 1200 bytes, which leaves 1176 bytes for one
/// datagram after pod overhead. Our own framing takes up to 52 of those: QRMessage header (12),
/// RTP header with `FTVideoControlData` (24), and SRTP MKI + ROC trailer + tag (16). An oversized
/// datagram is rejected by the transport, not fragmented.
pub const VIDEO_RTP_PAYLOAD_MTU: usize = 1120;

/// Outbound media commands queued ahead of the session loop before new ones are dropped.
const MAX_QUEUED_MEDIA_COMMANDS: usize = 256;

/// Undelivered events after which media frames and warnings are dropped.
const MAX_QUEUED_MEDIA_EVENTS: usize = 512;

/// Undelivered events after which even peer-triggered control events are dropped.
const MAX_QUEUED_EVENTS: usize = 4096;

/// Call topology determining the active Apple SRTP profile (`GFT` vs `1:1 U+1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallMode {
    /// 1:1 U+1 mode (`Aes128CmHmacSha2mki32` for audio, `Aes128CmHmacSha2mki80` for video).
    OneToOne,
    /// Group FaceTime (`Aes128CmMkiNoAuth`, integrity provided by QPod transport).
    Group,
}

impl CallMode {
    pub const fn audio_srtp_profile(self) -> AppleSrtpProfile {
        match self {
            Self::OneToOne => AppleSrtpProfile::Aes128CmHmacSha2mki32,
            Self::Group => AppleSrtpProfile::Aes128CmMkiNoAuth,
        }
    }

    pub const fn video_srtp_profile(self) -> AppleSrtpProfile {
        match self {
            Self::OneToOne => AppleSrtpProfile::Aes128CmHmacSha2mki80,
            Self::Group => AppleSrtpProfile::Aes128CmMkiNoAuth,
        }
    }
}

/// Configuration for starting a [`FaceTimeMediaSession`].
#[derive(Clone)]
pub struct FaceTimeSessionConfig {
    /// Uppercase UUIDv4 FaceTime conversation/group identifier.
    pub group_id: String,
    /// QuickRelay / call session identifier bytes (`qids`).
    pub session_id: Vec<u8>,
    /// 16-byte local AVConference participant UUID.
    pub local_avc_uuid: [u8; 16],
    /// Local QuickRelay participant ID (`qri`).
    pub local_participant_id: i64,
    /// Initial call topology (`OneToOne` vs `Group`).
    pub call_mode: CallMode,
    /// Start as audio-only (`true`) or audio+video (`false`).
    pub audio_only: bool,
    /// Advertise HEVC (`PT 100`) alongside H.264 (`PT 123`).
    pub enable_hevc: bool,
    /// Enable RFC 2198 RED (`PT 20`) audio redundancy on outbound audio.
    pub enable_audio_red: bool,
    /// Local audio RTP SSRC (0 = auto-generate random non-zero SSRC).
    pub audio_ssrc: u32,
    /// Local video RTP SSRC (0 = auto-generate random non-zero SSRC).
    pub video_ssrc: u32,
    /// Optional 32-byte NGM P-256 device signing key for `com.apple.FaceTime.QRKeying`.
    pub ngm_signing_key: Option<[u8; 32]>,
    /// Optional live QuickRelay connection configuration (`None` for offline/local sessions).
    pub relay: Option<QuickRelayConfig>,
}

// Manual impl: `ngm_signing_key` is the device's long-term private key.
impl std::fmt::Debug for FaceTimeSessionConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FaceTimeSessionConfig")
            .field("group_id", &self.group_id)
            .field("local_participant_id", &self.local_participant_id)
            .field("call_mode", &self.call_mode)
            .field("audio_only", &self.audio_only)
            .field("has_ngm_signing_key", &self.ngm_signing_key.is_some())
            .field("relay", &self.relay)
            .finish_non_exhaustive()
    }
}

impl FaceTimeSessionConfig {
    /// Create a sensible audio-first configuration targeting AAC-ELD (`PT 104`/`101`) + H.264 (`PT 123`).
    pub fn new(
        group_id: impl Into<String>,
        session_id: Vec<u8>,
        local_avc_uuid: [u8; 16],
        local_participant_id: i64,
    ) -> Self {
        Self {
            group_id: group_id.into(),
            session_id,
            local_avc_uuid,
            local_participant_id,
            call_mode: CallMode::OneToOne,
            audio_only: true,
            enable_hevc: true,
            enable_audio_red: true,
            audio_ssrc: 0,
            video_ssrc: 0,
            ngm_signing_key: None,
            relay: None,
        }
    }
}

/// Build the default Enclave `AvcData` (`VCMediaNegotiationBlobV2` + V1):
/// - Audio-first `micr` group 2 + `microphone_u1` advertising **AAC-ELD PT 104 / PT 101 + CN PT 13**
///   (intentionally omitting EVS bit 1 `0x02` so iOS/macOS negotiates clean `libfdk-aac` AAC-ELD!)
/// - Video `came` group 1 + `camera_u1` advertising **H.264 PT 123** (+ optional **HEVC PT 100**)
///   at the **24,000 Hz** Apple RTP clock rate!
pub fn build_default_avc_data(
    participant_uuid: [u8; 16],
    audio_ssrc: u32,
    video_ssrc: u32,
    include_video: bool,
    include_hevc: bool,
) -> AvcData {
    // microphone_u1 payloads bitmask:
    //   bit 0 (0x01) = PT 104 AAC-ELD 24 kHz
    //   bit 2 (0x04) = PT 13  CN (Comfort Noise)
    //   bit 6 (0x40) = PT 101 AAC-ELD 48 kHz
    //   (bit 1 = PT 108 EVS intentionally omitted)
    let mic_u1_payloads = 0x01 | 0x04 | 0x40;

    // camera_u1 payloads bitmask: bit 0 = H.264 (PT 123), bit 1 = HEVC (PT 100)
    let cam_u1_payloads = if include_hevc { 0x01 | 0x02 } else { 0x01 };

    let mic_group = VcMediaNegotiationBlobV2StreamGroup {
        stream_group: StreamGroupKind::StreamGroupMicrophone as u32,
        fourcc: "micr".into(),
        streams: vec![VcMediaNegotiationBlobV2StreamGroupStream {
            metadata: 1,
            payload_specifier_or_flags: 0x01,
            quality_index: 200,
            max_network_bitrate: 64_000,
            repaired_max_network_bitrate: 96_000,
            stream_id: 2001,
            repaired_stream_id: 2002,
            rtp_ssrc: audio_ssrc,
            max_media_bitrate: 48_000,
            max_packets_per_second: 50,
            audio_channel_count: 1,
        }],
        payloads: vec![
            VcMediaNegotiationBlobV2StreamGroupPayload {
                codec_type: 1, // AAC-ELD
                rtp_payload: PT_AAC_ELD_24KHZ as u32,
                p_time: 20,
                rtp_sample_rate: AUDIO_CLOCK_24KHZ,
                cipher_suite: 1,
                profile_level_id: 0,
                encoder_usage: 1,
                media_flags: 0,
                rtcp_flags: 1,
            },
            VcMediaNegotiationBlobV2StreamGroupPayload {
                codec_type: 1, // AAC-ELD 48kHz
                rtp_payload: PT_AAC_ELD_48KHZ as u32,
                p_time: 10,
                rtp_sample_rate: AUDIO_CLOCK_48KHZ,
                cipher_suite: 1,
                profile_level_id: 0,
                encoder_usage: 1,
                media_flags: 0,
                rtcp_flags: 1,
            },
            VcMediaNegotiationBlobV2StreamGroupPayload {
                codec_type: 2, // CN
                rtp_payload: PT_CN as u32,
                p_time: 20,
                rtp_sample_rate: AUDIO_CLOCK_24KHZ,
                cipher_suite: 1,
                profile_level_id: 0,
                encoder_usage: 0,
                media_flags: 0,
                rtcp_flags: 0,
            },
        ],
    };

    let mut stream_groups = vec![mic_group];

    let mut cam_payloads = vec![VcMediaNegotiationBlobV2StreamGroupPayload {
        codec_type: 10, // H.264
        rtp_payload: PT_H264 as u32,
        p_time: 33,
        rtp_sample_rate: VIDEO_RTP_CLOCK_RATE,
        cipher_suite: 1,
        profile_level_id: 0x42e01f,
        encoder_usage: 1,
        media_flags: 1,
        rtcp_flags: 1,
    }];
    if include_hevc {
        cam_payloads.push(VcMediaNegotiationBlobV2StreamGroupPayload {
            codec_type: 11, // HEVC
            rtp_payload: PT_HEVC as u32,
            p_time: 33,
            rtp_sample_rate: VIDEO_RTP_CLOCK_RATE,
            cipher_suite: 1,
            profile_level_id: 0x010078,
            encoder_usage: 1,
            media_flags: 1,
            rtcp_flags: 1,
        });
    }

    if include_video {
        stream_groups.push(VcMediaNegotiationBlobV2StreamGroup {
            stream_group: StreamGroupKind::StreamGroupCamera as u32,
            fourcc: "came".into(),
            streams: vec![VcMediaNegotiationBlobV2StreamGroupStream {
                metadata: 1,
                payload_specifier_or_flags: cam_u1_payloads,
                quality_index: 500,
                max_network_bitrate: 2_500_000,
                repaired_max_network_bitrate: 3_000_000,
                stream_id: 1001,
                repaired_stream_id: 1002,
                rtp_ssrc: video_ssrc,
                max_media_bitrate: 2_000_000,
                max_packets_per_second: 120,
                audio_channel_count: 0,
            }],
            payloads: cam_payloads,
        });
    }

    let blob_v2 = VcMediaNegotiationBlobV2 {
        general_info: Some(VcMediaNegotiationBlobV2GeneralInfo {
            nwi: 1,
            cname: format!("enclave-{audio_ssrc:08x}"),
            ab_switches: 0,
            screen_res: (1280u64 << 32) | 720u64,
        }),
        bandwidth_settings: Some(VcMediaNegotiationBlobV2BandwidthSettings {
            setup_mode: 1,
            cap_2g: 64_000,
            cap_3g: 256_000,
            cap_lte: 2_000_000,
            cap_wifi: 4_000_000,
            cap_5g: 4_000_000,
        }),
        codec_features: Some(VcMediaNegotiationBlobV2CodecFeatures {
            audio_features: mic_u1_payloads,
            video_features: Vec::new(),
        }),
        microphone_u1: Some(VcMediaNegotiationBlobV2MicrophoneSettingsU1 {
            rtp_ssrc: audio_ssrc,
            payloads: mic_u1_payloads,
            audio_unit_model: 1,
            cipher_suites: 1,
            rtx_enabled: true,
        }),
        camera_u1: include_video.then_some(VcMediaNegotiationBlobV2CameraSettingsU1 {
            rtp_ssrc: video_ssrc,
            payloads: cam_u1_payloads,
            landscape_aspect_ratio_x: 16,
            landscape_aspect_ratio_y: 9,
            portrait_aspect_ratio_x: 9,
            portrait_aspect_ratio_y: 16,
            mismatch_display_aspect_ratio_x: 16,
            mismatch_display_aspect_ratio_y: 9,
            cipher_suites: 1,
            rtp_clock_rate: VIDEO_RTP_CLOCK_RATE,
        }),
        stream_groups,
    };

    let mut v1_video_collections = vec![VcMediaNegotiationBlobVideoPayloadSettings {
        payload: PT_H264 as u32,
        video_rule_collections: vec![1],
        feature_string: "FLS;".into(),
        parameter_set: 1,
        rtp_clock_rate: VIDEO_RTP_CLOCK_RATE,
    }];
    if include_hevc {
        v1_video_collections.push(VcMediaNegotiationBlobVideoPayloadSettings {
            payload: PT_HEVC as u32,
            video_rule_collections: vec![1],
            feature_string: "FLS;".into(),
            parameter_set: 1,
            rtp_clock_rate: VIDEO_RTP_CLOCK_RATE,
        });
    }

    let blob_v1 = VcMediaNegotiationBlob {
        allow_dynamic_max_bitrate: true,
        allows_contents_modification: false,
        audio_settings: Some(VcMediaNegotiationBlobAudioSettings {
            rtp_ssrc: audio_ssrc,
            audio_unit_model: 1,
            support_flags: 1,
            payload_flags: mic_u1_payloads,
            secondary_flags: 0,
            use_sbr: false,
        }),
        video_settings: include_video.then_some(VcMediaNegotiationBlobVideoSettings {
            rtp_ssrc: video_ssrc,
            allow_rtcp_fb: true,
            video_payload_collections: v1_video_collections,
            custom_video_width: 1280,
            custom_video_height: 720,
            tiles_per_frame: 1,
        }),
        user_agent: "Enclave-FaceTime/1.0".into(),
        baseband_codec: "AAC-ELD".into(),
        baseband_codec_sample_rate: AUDIO_CLOCK_24KHZ,
        bandwidth_settings: vec![VcMediaNegotiationBlobBandwidthSettings {
            configuration: 1,
            max_bandwidth: 4_000_000,
        }],
        media_control_info_version: 2,
    };

    AvcData {
        participant_uuid: participant_uuid.to_vec(),
        blob_v1: Some(blob_v1),
        blob_v2: Some(blob_v2),
        version: 2,
    }
}

/// Snapshot of runtime media counters reported via [`MediaEvent::Stats`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionStats {
    pub call_mode: Option<CallMode>,
    pub audio_muted: bool,
    pub video_enabled: bool,
    pub audio_packets_sent: u64,
    pub audio_packets_received: u64,
    pub video_packets_sent: u64,
    pub video_packets_received: u64,
    pub control_messages_sent: u64,
    pub control_messages_received: u64,
    pub peers_registered: usize,
}

/// Synchronous commands sent by `enclave-media` / `enclave-messages` to [`FaceTimeMediaSession`].
#[derive(Clone)]
pub enum MediaCommand {
    /// Send an encoded audio frame (`PT 104` AAC-ELD 24kHz, `PT 101` AAC-ELD 48kHz, or `PT 13` CN).
    SendAudioFrame {
        payload_type: u8,
        timestamp: u32,
        data: Vec<u8>,
        control_data: Option<FtAudioControlData>,
    },
    /// Send an encoded Annex-B video frame (`H264` or `Hevc`) at 24 kHz RTP clock.
    SendVideoFrame {
        codec: VideoCodec,
        timestamp: u32,
        is_keyframe: bool,
        annex_b: Vec<u8>,
        image_description: Option<AppleImageDescription>,
        av_footer: Option<AvFeatureFooter>,
        rotation: VideoRotation,
        camera_status: CameraStatus,
    },
    /// Toggle local microphone mute (broadcasts `StreamGroupState` over SFrame).
    SetAudioMuted(bool),
    /// Toggle local camera stream (broadcasts `StreamGroupState` over SFrame).
    SetVideoEnabled(bool),
    /// Request mid-call audio -> video upgrade (enables camera stream group & notifies peers).
    RequestVideoUpgrade,
    /// Request an IDR keyframe from a specific peer SSRC via SFrame `VCGenerateKeyFrame`.
    RequestKeyFrame {
        peer_participant_id: i64,
        ssrc: u32,
        stream_id: u32,
    },
    /// Register a peer's P-256 PreKey and AVC UUID, wrapping our MKM & SKM for them.
    RegisterPeerPreKey {
        participant_id: i64,
        prekey_uncompressed: [u8; 65],
        peer_avc_uuid: [u8; 16],
    },
    /// Install a peer's unwrapped MKM/MKS/MKI so we can decrypt their SRTP and SFrame streams.
    InstallPeerMediaKey {
        participant_id: i64,
        audio_ssrc: u32,
        video_ssrc: u32,
        mkm: [u8; 32],
        mks: [u8; 16],
        mki: [u8; 2],
        peer_avc_uuid: [u8; 16],
    },
    /// Switch between 1:1 U+1 and Group SRTP profiles and notify peers via `OneToOneEnabledState`.
    SetCallMode(CallMode),
    /// Update SFU stream subscriptions via `PUT /QR/SessionInfo`.
    SubscribeStreams {
        peer_participant_id: i64,
        stream_ids: Vec<u32>,
    },
    /// Emit a [`MediaEvent::Stats`] snapshot.
    RequestStats,
    /// Hang up cleanly (`PUT /QR/UnAllocBind`, stop background runtime).
    Hangup,
}

impl MediaCommand {
    const fn is_media(&self) -> bool {
        matches!(
            self,
            Self::SendAudioFrame { .. } | Self::SendVideoFrame { .. }
        )
    }
}

// Manual impl: `InstallPeerMediaKey` carries raw key material, and frames are bulk media.
impl std::fmt::Debug for MediaCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SendAudioFrame { payload_type, timestamp, data, .. } => f
                .debug_struct("SendAudioFrame")
                .field("payload_type", payload_type)
                .field("timestamp", timestamp)
                .field("len", &data.len())
                .finish_non_exhaustive(),
            Self::SendVideoFrame { codec, timestamp, is_keyframe, annex_b, .. } => f
                .debug_struct("SendVideoFrame")
                .field("codec", codec)
                .field("timestamp", timestamp)
                .field("is_keyframe", is_keyframe)
                .field("len", &annex_b.len())
                .finish_non_exhaustive(),
            Self::SetAudioMuted(muted) => f.debug_tuple("SetAudioMuted").field(muted).finish(),
            Self::SetVideoEnabled(on) => f.debug_tuple("SetVideoEnabled").field(on).finish(),
            Self::RequestVideoUpgrade => f.write_str("RequestVideoUpgrade"),
            Self::RequestKeyFrame { peer_participant_id, ssrc, stream_id } => f
                .debug_struct("RequestKeyFrame")
                .field("peer_participant_id", peer_participant_id)
                .field("ssrc", ssrc)
                .field("stream_id", stream_id)
                .finish(),
            Self::RegisterPeerPreKey { participant_id, .. } => f
                .debug_struct("RegisterPeerPreKey")
                .field("participant_id", participant_id)
                .finish_non_exhaustive(),
            Self::InstallPeerMediaKey { participant_id, audio_ssrc, video_ssrc, mki, .. } => f
                .debug_struct("InstallPeerMediaKey")
                .field("participant_id", participant_id)
                .field("audio_ssrc", audio_ssrc)
                .field("video_ssrc", video_ssrc)
                .field("mki", mki)
                .finish_non_exhaustive(),
            Self::SetCallMode(mode) => f.debug_tuple("SetCallMode").field(mode).finish(),
            Self::SubscribeStreams { peer_participant_id, stream_ids } => f
                .debug_struct("SubscribeStreams")
                .field("peer_participant_id", peer_participant_id)
                .field("stream_ids", stream_ids)
                .finish(),
            Self::RequestStats => f.write_str("RequestStats"),
            Self::Hangup => f.write_str("Hangup"),
        }
    }
}

/// Synchronous events delivered from [`FaceTimeMediaSession`] to `enclave-media` / `enclave-messages`.
#[derive(Debug, Clone)]
pub enum MediaEvent {
    /// QuickRelay transport connected and bound.
    Connected { channel_id: u32, link_id: u32 },
    /// Decoded audio frame from a remote participant.
    AudioFrame {
        participant_id: i64,
        ssrc: u32,
        payload_type: u8,
        timestamp: u32,
        data: Vec<u8>,
        recovered_from_red: bool,
        control_data: Option<FtAudioControlData>,
    },
    /// Decoded Annex-B video frame from a remote participant (AVFeature footer stripped).
    VideoFrame {
        participant_id: i64,
        ssrc: u32,
        codec: VideoCodec,
        timestamp: u32,
        is_keyframe: bool,
        annex_b: Vec<u8>,
        image_description: Option<AppleImageDescription>,
        av_features: Option<AvFeatureFooter>,
        rotation: VideoRotation,
        camera_status: CameraStatus,
    },
    /// Wrapped 32-byte MKM/SKM secrets for a newly registered peer (`eph_pub(65) || AES-KW(40)`),
    /// to also send over APNs `c = 211`. The matching salts and identifiers travel beside them and
    /// come from [`FaceTimeMediaSession::local_mkm`] / [`FaceTimeMediaSession::local_skm`].
    WrappedPeerKeysReady {
        peer_participant_id: i64,
        wrapped_mkm: Vec<u8>,
        wrapped_skm: Vec<u8>,
    },
    /// Incoming QuickRelay keying material indication from a peer.
    ///
    /// `content` is unauthenticated until checked with [`crate::keys::verify_qr_material`] against
    /// the sender's NGM key. `sender_participant_id` is the raw `qri` once that peer has been
    /// named in any command, and otherwise the obfuscated wire ID, which can be matched using
    /// [`FaceTimeMediaSession::wire_participant_id`].
    PeerMaterialReceived {
        sender_participant_id: u64,
        material_type: i32,
        content: Vec<u8>,
    },
    /// Decrypted `VCControlChannelV2` SFrame control message from a peer.
    ControlMessage {
        participant_id: i64,
        message: VcccMessageWrapper,
    },
    /// Remote peer requested a keyframe on our video stream.
    KeyFrameRequested {
        participant_id: i64,
        ssrc: u32,
        stream_id: u32,
    },
    /// Runtime statistics snapshot.
    Stats(SessionStats),
    /// Non-fatal error or warning.
    Error(String),
    /// Session disconnected and background loop exited.
    Disconnected { reason: String },
}

/// High-level FaceTime media session owning an internal background `tokio` runtime thread
/// and exposing a purely synchronous `crossbeam-channel` API.
pub struct FaceTimeMediaSession {
    cmd_tx: Sender<MediaCommand>,
    event_rx: Receiver<MediaEvent>,
    local_prekey: PreKeyPair,
    relay_keys: Arc<OnceLock<Arc<QuickRelayKeys>>>,
    local_mkm: MkmMaterial,
    local_skm: SkmMaterial,
    local_avc_data: AvcData,
    audio_ssrc: u32,
    video_ssrc: u32,
    worker: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for FaceTimeMediaSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FaceTimeMediaSession")
            .field("audio_ssrc", &self.audio_ssrc)
            .field("video_ssrc", &self.video_ssrc)
            .finish_non_exhaustive()
    }
}

/// Bounded front of the event channel: a consumer that stops draining must not turn incoming
/// video or a flood of undecryptable packets into unbounded memory growth.
struct EventSink {
    tx: Sender<MediaEvent>,
}

impl EventSink {
    /// Returns `false` if the event was dropped.
    fn send(&self, event: MediaEvent) -> bool {
        let limit = match event {
            MediaEvent::AudioFrame { .. } | MediaEvent::VideoFrame { .. } | MediaEvent::Error(_) => {
                MAX_QUEUED_MEDIA_EVENTS
            }
            MediaEvent::ControlMessage { .. }
            | MediaEvent::KeyFrameRequested { .. }
            | MediaEvent::PeerMaterialReceived { .. } => MAX_QUEUED_EVENTS,
            MediaEvent::Connected { .. }
            | MediaEvent::WrappedPeerKeysReady { .. }
            | MediaEvent::Stats(_)
            | MediaEvent::Disconnected { .. } => usize::MAX,
        };
        self.tx.len() < limit && self.tx.send(event).is_ok()
    }
}

/// Internal transport abstraction allowing both live [`QuickRelayLink`] and in-memory loopback
/// tests to exercise the exact same encryption, framing, and media processing code.
enum TransportBackend {
    Live(Arc<QuickRelayLink>),
    Loopback {
        tx: tokio_mpsc::UnboundedSender<QrMessage>,
    },
    Offline,
}

impl TransportBackend {
    fn send_avc_parts(&self, header: &QrMessageHeader, payload: &[u8]) -> Result<()> {
        match self {
            Self::Live(link) => link.send_avc_parts(header, payload, false),
            Self::Loopback { tx } => tx
                .send(QrMessage::new(header.clone(), payload.to_vec()))
                .map_err(|_| FaceTimeError::Session("loopback peer disconnected".into())),
            Self::Offline => Ok(()),
        }
    }

    fn send_avc_owned(&self, header: &QrMessageHeader, payload: Vec<u8>) -> Result<()> {
        match self {
            Self::Live(link) => link.send_avc_parts(header, &payload, false),
            Self::Loopback { tx } => tx
                .send(QrMessage::new(header.clone(), payload))
                .map_err(|_| FaceTimeError::Session("loopback peer disconnected".into())),
            Self::Offline => Ok(()),
        }
    }
}

struct PeerMediaState {
    participant_id: i64,
    audio_ssrc: u32,
    video_ssrc: u32,
    peer_mkm: [u8; 32],
    peer_mks: [u8; 16],
    peer_mki: [u8; 2],
    audio_srtp_rx: SrtpContext,
    video_srtp_rx: SrtpContext,
    audio_rx: AudioRtpReceiver,
    video_rx: VideoRtpReceiver,
    sframe_tx: SFrameContext,
    sframe_rx: SFrameContext,
}

struct SessionRuntimeState {
    config: FaceTimeSessionConfig,
    audio_ssrc: u32,
    video_ssrc: u32,
    call_mode: CallMode,
    audio_muted: bool,
    video_enabled: bool,
    local_mkm: MkmMaterial,
    local_skm: SkmMaterial,
    local_ngm: Option<NgmSigningKey>,
    audio_tx: AudioRtpSender,
    video_tx: VideoRtpSender,
    audio_srtp_tx: SrtpContext,
    video_srtp_tx: SrtpContext,
    peers: HashMap<i64, PeerMediaState>,
    ssrc_to_peer: HashMap<u32, i64>,
    /// Obfuscated wire participant ID -> raw `qri`, for every participant named so far.
    wire_ids: HashMap<u64, i64>,
    relay_keys: Arc<OnceLock<Arc<QuickRelayKeys>>>,
    /// Accumulated SFU subscriptions; each `SessionInfo` update restates all of them.
    subscriptions: HashMap<i64, Vec<u32>>,
    vccc_seq: u32,
    stats: SessionStats,
    generation_counter: u32,
    /// Reusable packet-building scratch buffer (eliminates per-packet heap allocations on TX).
    rtp_scratch: Vec<u8>,
    /// Reusable SRTP encrypt/decrypt scratch buffer (eliminates per-packet heap allocations on TX/RX).
    srtp_scratch: Vec<u8>,
    /// Bounded queue of early `VCControlChannelV2` SFrame control packets received before the
    /// peer's media keys finished arriving over APNs / QuickRelay material exchange.
    pending_sframe_packets: VecDeque<(Option<u64>, Instant, Vec<u8>)>,
}

const MAX_PENDING_SFRAME_PACKETS: usize = 16;
const MAX_PENDING_SFRAME_PER_SENDER: usize = 4;
const MAX_PENDING_SFRAME_BYTES: usize = 4096;
const PENDING_SFRAME_TTL: Duration = Duration::from_secs(8);

impl SessionRuntimeState {
    fn new(
        config: FaceTimeSessionConfig,
        audio_ssrc: u32,
        video_ssrc: u32,
        local_mkm: MkmMaterial,
        local_skm: SkmMaterial,
        relay_keys: Arc<OnceLock<Arc<QuickRelayKeys>>>,
    ) -> Result<Self> {
        let local_ngm = match config.ngm_signing_key {
            Some(bytes) => Some(NgmSigningKey::from_bytes(&bytes)?),
            None => None,
        };

        let (aud_key, aud_salt) = local_mkm.derive_srtp_master_key_salt(audio_ssrc)?;
        let (vid_key, vid_salt) = local_mkm.derive_srtp_master_key_salt(video_ssrc)?;

        let call_mode = config.call_mode;
        let audio_srtp_tx =
            SrtpContext::new(call_mode.audio_srtp_profile(), &aud_key, &aud_salt, false);
        let video_srtp_tx =
            SrtpContext::new(call_mode.video_srtp_profile(), &vid_key, &vid_salt, false);

        let video_enabled = !config.audio_only;
        let stats = SessionStats {
            call_mode: Some(call_mode),
            audio_muted: false,
            video_enabled,
            ..Default::default()
        };

        Ok(Self {
            audio_tx: AudioRtpSender::new(audio_ssrc, config.enable_audio_red, true),
            video_tx: VideoRtpSender::new(video_ssrc, VIDEO_RTP_PAYLOAD_MTU),
            config,
            audio_ssrc,
            video_ssrc,
            call_mode,
            audio_muted: false,
            video_enabled,
            local_mkm,
            local_skm,
            local_ngm,
            audio_srtp_tx,
            video_srtp_tx,
            peers: HashMap::new(),
            ssrc_to_peer: HashMap::new(),
            wire_ids: HashMap::new(),
            relay_keys,
            subscriptions: HashMap::new(),
            vccc_seq: 1,
            stats,
            generation_counter: 1,
            rtp_scratch: Vec::with_capacity(1500),
            srtp_scratch: Vec::with_capacity(1500),
            pending_sframe_packets: VecDeque::new(),
        })
    }

    fn rebuild_ciphers_for_mode(&mut self) -> Result<()> {
        let (aud_key, aud_salt) = self.local_mkm.derive_srtp_master_key_salt(self.audio_ssrc)?;
        let (vid_key, vid_salt) = self.local_mkm.derive_srtp_master_key_salt(self.video_ssrc)?;
        self.audio_srtp_tx.replace_cipher(Arc::new(SrtpCipher::new(
            self.call_mode.audio_srtp_profile(),
            &aud_key,
            &aud_salt,
        )));
        self.video_srtp_tx.replace_cipher(Arc::new(SrtpCipher::new(
            self.call_mode.video_srtp_profile(),
            &vid_key,
            &vid_salt,
        )));
        for peer in self.peers.values_mut() {
            let (ak, asalt) =
                derive_srtp_master_key_salt(&peer.peer_mkm, &peer.peer_mks, peer.audio_ssrc)?;
            let (vk, vsalt) =
                derive_srtp_master_key_salt(&peer.peer_mkm, &peer.peer_mks, peer.video_ssrc)?;
            let ac = Arc::new(SrtpCipher::new(
                self.call_mode.audio_srtp_profile(),
                &ak,
                &asalt,
            ));
            let vc = Arc::new(SrtpCipher::new(
                self.call_mode.video_srtp_profile(),
                &vk,
                &vsalt,
            ));
            peer.audio_srtp_rx
                .register_mki_cipher(peer.peer_mki, Arc::clone(&ac));
            peer.audio_srtp_rx.replace_cipher(ac);
            peer.video_srtp_rx
                .register_mki_cipher(peer.peer_mki, Arc::clone(&vc));
            peer.video_srtp_rx.replace_cipher(vc);
        }
        Ok(())
    }

    /// Remember a participant so inbound wire IDs can be resolved back to its raw `qri`.
    fn note_participant(&mut self, participant_id: i64) {
        if let Some(keys) = self.relay_keys.get() {
            self.wire_ids
                .insert(keys.map_participant_id(participant_id), participant_id);
        }
    }

    /// Raw `qri` for an ID received from the transport (unchanged if not known yet).
    fn resolve_participant(&self, wire_id: u64) -> u64 {
        self.wire_ids
            .get(&wire_id)
            .map_or(wire_id, |&raw| raw as u64)
    }

    /// Install or update a peer's media keys.
    #[allow(clippy::too_many_arguments)]
    fn install_peer(
        &mut self,
        participant_id: i64,
        audio_ssrc: u32,
        video_ssrc: u32,
        mkm: [u8; 32],
        mks: [u8; 16],
        mki: [u8; 2],
        peer_avc_uuid: &[u8; 16],
    ) -> Result<()> {
        let (ak, asalt) = derive_srtp_master_key_salt(&mkm, &mks, audio_ssrc)?;
        let (vk, vsalt) = derive_srtp_master_key_salt(&mkm, &mks, video_ssrc)?;
        let local_uuid = &self.config.local_avc_uuid;
        let mut sframe_tx = SFrameContext::from_mkm(
            &self.local_mkm.mkm,
            &self.local_mkm.mks,
            local_uuid,
            peer_avc_uuid,
            true,
        )?;
        let mut sframe_rx = SFrameContext::from_mkm(&mkm, &mks, peer_avc_uuid, local_uuid, true)?;
        let audio_cipher = Arc::new(SrtpCipher::new(
            self.call_mode.audio_srtp_profile(),
            &ak,
            &asalt,
        ));
        let video_cipher = Arc::new(SrtpCipher::new(
            self.call_mode.video_srtp_profile(),
            &vk,
            &vsalt,
        ));

        // Per-stream receive state (ROC, replay window, reassembly) follows the SSRC: it survives
        // a key rotation but not a peer that came back with a new stream.
        let new_audio_rx = || {
            (
                SrtpContext::with_cipher(Arc::clone(&audio_cipher), true),
                AudioRtpReceiver::new(true),
            )
        };
        let new_video_rx = || {
            (
                SrtpContext::with_cipher(Arc::clone(&video_cipher), true),
                VideoRtpReceiver::new(),
            )
        };
        let (mut audio, mut video) = match self.peers.remove(&participant_id) {
            Some(old) => {
                self.ssrc_to_peer.retain(|_, id| *id != participant_id);
                // Our own MKM did not change, so a fresh context would restart the CTR counter
                // under the same key; and a fresh receive context would forget its replay window.
                sframe_tx.continue_counter_from(&old.sframe_tx);
                if old.sframe_rx.has_same_keys(&sframe_rx) {
                    sframe_rx = old.sframe_rx;
                }
                (
                    if old.audio_ssrc == audio_ssrc {
                        (old.audio_srtp_rx, old.audio_rx)
                    } else {
                        new_audio_rx()
                    },
                    if old.video_ssrc == video_ssrc {
                        (old.video_srtp_rx, old.video_rx)
                    } else {
                        new_video_rx()
                    },
                )
            }
            None => (new_audio_rx(), new_video_rx()),
        };
        audio.0.register_mki_cipher(mki, Arc::clone(&audio_cipher));
        audio.0.replace_cipher(audio_cipher);
        video.0.register_mki_cipher(mki, Arc::clone(&video_cipher));
        video.0.replace_cipher(video_cipher);

        // 0 means "no such stream" (e.g. an audio-only peer).
        for ssrc in [audio_ssrc, video_ssrc] {
            if ssrc != 0 {
                self.ssrc_to_peer.insert(ssrc, participant_id);
            }
        }
        self.peers.insert(
            participant_id,
            PeerMediaState {
                participant_id,
                audio_ssrc,
                video_ssrc,
                peer_mkm: mkm,
                peer_mks: mks,
                peer_mki: mki,
                audio_srtp_rx: audio.0,
                video_srtp_rx: video.0,
                audio_rx: audio.1,
                video_rx: video.1,
                sframe_tx,
                sframe_rx,
            },
        );
        self.stats.peers_registered = self.peers.len();
        Ok(())
    }

    /// Build the signed `MKM` + `SKM` upload for one peer. Receivers reject unsigned material, so
    /// a missing or failing NGM key is an error rather than a silent downgrade.
    fn signed_peer_material(
        &self,
        participant_id: i64,
        wrapped_mkm: &[u8],
        wrapped_skm: &[u8],
    ) -> Result<IdsqrProtoMaterial> {
        let ngm = self.local_ngm.as_ref().ok_or_else(|| {
            FaceTimeError::Session("no NGM signing key: QR keying material not uploaded".into())
        })?;
        let sign = |payload: &[u8]| {
            ngm.sign_qr_material(&self.config.session_id, payload)
                .map(|s| s.encode_to_vec())
        };
        Ok(IdsqrProtoMaterial {
            receiver_participant_id: participant_id as u64,
            sender_participant_id: self.config.local_participant_id as u64,
            material_infos: vec![
                IdsqrProtoMaterialInfo {
                    material_id: self.local_mkm.mki.to_vec(),
                    material_type: MaterialType::Mkm as i32,
                    material_content: sign(wrapped_mkm)?,
                },
                IdsqrProtoMaterialInfo {
                    material_id: self.local_skm.ski.to_vec(),
                    material_type: MaterialType::Skm as i32,
                    material_content: sign(wrapped_skm)?,
                },
            ],
        })
    }

    fn broadcast_vccc(
        &mut self,
        body: vccc_message_wrapper::Message,
        transport: &TransportBackend,
    ) -> Result<()> {
        let msg = VcccMessageWrapper {
            sequence_number: self.vccc_seq,
            message: Some(body),
        };
        self.vccc_seq = self.vccc_seq.wrapping_add(1);

        // One unreachable peer must not keep the others from learning about a mute.
        let mut first_error = None;
        for peer in self.peers.values_mut() {
            let encrypted = match peer.sframe_tx.encrypt_vccc_message(&msg) {
                Ok(encrypted) => encrypted,
                Err(e) => {
                    first_error.get_or_insert(e);
                    continue;
                }
            };
            let qr_header = QrMessageHeader {
                participant_id: Some(self.config.local_participant_id as u64),
                ..Default::default()
            };
            match transport.send_avc_owned(&qr_header, encrypted) {
                Ok(()) => self.stats.control_messages_sent += 1,
                Err(e) => {
                    first_error.get_or_insert(e);
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    fn handle_inbound_avc(&mut self, qr_msg: QrMessage, event_tx: &EventSink) {
        let sender_hint = qr_msg.header.participant_id;
        if let Err(e) = qr_msg.for_each_packet(|pkt| {
            if pkt.is_empty() {
                return;
            }
            if is_sframe_control_packet(pkt) {
                self.handle_inbound_sframe(sender_hint, pkt, event_tx);
            } else if (pkt[0] >> 6) == 2 {
                // RFC 5761 demux: these second bytes are RTCP packet types, never our RTP ones.
                if pkt.get(1).is_some_and(|pt| (192..=223).contains(pt)) {
                    return;
                }
                self.handle_inbound_srtp(pkt, event_tx);
            }
        }) {
            let _ = event_tx.send(MediaEvent::Error(format!(
                "failed to unpack QRMessage packets: {e}"
            )));
        }
    }

    fn handle_inbound_sframe(
        &mut self,
        sender_hint: Option<u64>,
        packet: &[u8],
        event_tx: &EventSink,
    ) {
        let hinted_id = sender_hint.map(|pid| self.resolve_participant(pid) as i64);
        let matched = if let Some(id) = hinted_id
            && let Some(peer) = self.peers.get_mut(&id)
        {
            peer.sframe_rx
                .decrypt_vccc_message(packet)
                .ok()
                .map(|vccc| (id, vccc))
        } else {
            self.peers.iter_mut().find_map(|(&pid, peer)| {
                peer.sframe_rx
                    .decrypt_vccc_message(packet)
                    .ok()
                    .map(|vccc| (pid, vccc))
            })
        };

        if let Some((pid, vccc)) = matched {
            self.emit_decrypted_vccc(pid, vccc, event_tx);
            return;
        }

        // In live calls (and loopback handshakes), a peer's initial `StreamGroupState` or
        // `OneToOneEnabledState` SFrame packet can arrive slightly before `InstallPeerMediaKey`
        // completes. Validate the SFrame header/length and buffer a strictly bounded, TTL-expiring
        // queue per sender until the peer's key is installed rather than dropping the state
        // transition with a spurious decrypt error.
        let awaiting_peer_key = match hinted_id {
            Some(id) => !self.peers.contains_key(&id),
            None => self.peers.is_empty(),
        };
        if awaiting_peer_key {
            let now = Instant::now();
            self.pending_sframe_packets
                .retain(|(_, ts, _)| now.saturating_duration_since(*ts) <= PENDING_SFRAME_TTL);
            let valid_vccc_sframe = packet.len() <= MAX_PENDING_SFRAME_BYTES
                && SFrameHeader::decode(packet).is_ok_and(|h| {
                    !h.signature_present
                        && h.key_id == 0
                        && packet.len() >= h.header_len + SFRAME_AUTH_TAG_LEN
                });
            if valid_vccc_sframe {
                let per_sender = self
                    .pending_sframe_packets
                    .iter()
                    .filter(|(hint, _, _)| *hint == sender_hint)
                    .count();
                if per_sender >= MAX_PENDING_SFRAME_PER_SENDER {
                    if let Some(pos) = self
                        .pending_sframe_packets
                        .iter()
                        .position(|(hint, _, _)| *hint == sender_hint)
                    {
                        self.pending_sframe_packets.remove(pos);
                    }
                }
                if self.pending_sframe_packets.len() >= MAX_PENDING_SFRAME_PACKETS {
                    self.pending_sframe_packets.pop_front();
                }
                self.pending_sframe_packets
                    .push_back((sender_hint, now, packet.to_vec()));
            }
            return;
        }

        let _ = event_tx.send(MediaEvent::Error(
            "failed to decrypt inbound VCControlChannelV2 SFrame packet".into(),
        ));
    }

    fn emit_decrypted_vccc(&mut self, pid: i64, vccc: VcccMessageWrapper, event_tx: &EventSink) {
        self.stats.control_messages_received += 1;
        if let Some(vccc_message_wrapper::Message::GenerateKeyFrame(ref kf)) = vccc.message {
            let _ = event_tx.send(MediaEvent::KeyFrameRequested {
                participant_id: pid,
                ssrc: kf.ssrc,
                stream_id: kf.stream_id,
            });
        }
        let _ = event_tx.send(MediaEvent::ControlMessage {
            participant_id: pid,
            message: vccc,
        });
    }

    fn replay_pending_sframe_for_peer(&mut self, participant_id: i64, event_tx: &EventSink) {
        if self.pending_sframe_packets.is_empty() {
            return;
        }
        let now = Instant::now();
        let queued = std::mem::take(&mut self.pending_sframe_packets);
        let mut remaining = VecDeque::new();
        for (sender_hint, buffered_at, packet) in queued {
            if now.saturating_duration_since(buffered_at) > PENDING_SFRAME_TTL {
                continue;
            }
            let hinted_id = sender_hint.map(|pid| self.resolve_participant(pid) as i64);
            if hinted_id.is_some_and(|id| id != participant_id) {
                remaining.push_back((sender_hint, buffered_at, packet));
                continue;
            }
            let decrypted = self
                .peers
                .get_mut(&participant_id)
                .and_then(|peer| peer.sframe_rx.decrypt_vccc_message(&packet).ok());
            if let Some(vccc) = decrypted {
                self.emit_decrypted_vccc(participant_id, vccc, event_tx);
            } else if hinted_id == Some(participant_id) {
                let _ = event_tx.send(MediaEvent::Error(
                    "failed to decrypt inbound VCControlChannelV2 SFrame packet".into(),
                ));
            } else {
                remaining.push_back((sender_hint, buffered_at, packet));
            }
        }
        self.pending_sframe_packets = remaining;
    }

    fn handle_inbound_srtp(&mut self, packet: &[u8], event_tx: &EventSink) {
        let header = match parse_rtp_header(packet) {
            Ok(h) => h,
            Err(e) => {
                let _ = event_tx.send(MediaEvent::Error(format!("invalid RTP header: {e}")));
                return;
            }
        };

        let Some(&peer_id) = self.ssrc_to_peer.get(&header.ssrc) else {
            return;
        };
        let Some(peer) = self.peers.get_mut(&peer_id) else {
            return;
        };

        if header.ssrc == peer.audio_ssrc {
            match peer
                .audio_srtp_rx
                .decrypt_rtp_parsed_into(packet, &header, &mut self.srtp_scratch)
            {
                Ok(()) => match peer.audio_rx.process_rtp_parsed(&self.srtp_scratch, &header) {
                    Ok(decoded) => {
                        self.stats.audio_packets_received += 1;
                        for frame in decoded.frames {
                            let _ = event_tx.send(MediaEvent::AudioFrame {
                                participant_id: peer.participant_id,
                                ssrc: decoded.ssrc,
                                payload_type: frame.payload_type,
                                timestamp: frame.timestamp,
                                data: frame.data,
                                recovered_from_red: frame.recovered_from_red,
                                control_data: decoded.control_data,
                            });
                        }
                    }
                    Err(e) => {
                        let _ = event_tx.send(MediaEvent::Error(format!(
                            "audio RTP depacketize error: {e}"
                        )));
                    }
                },
                Err(e) => {
                    let _ = event_tx.send(MediaEvent::Error(format!(
                        "audio SRTP decrypt error: {e}"
                    )));
                }
            }
        } else if header.ssrc == peer.video_ssrc {
            match peer
                .video_srtp_rx
                .decrypt_rtp_parsed_into(packet, &header, &mut self.srtp_scratch)
            {
                Ok(()) => match peer.video_rx.process_rtp_parsed(&self.srtp_scratch, &header) {
                    Ok(Some(frame)) => {
                        self.stats.video_packets_received += 1;
                        let rotation = frame
                            .control_data
                            .map(|c| c.rotation)
                            .unwrap_or(VideoRotation::Deg0);
                        let camera_status = frame
                            .control_data
                            .map(|c| c.camera_status)
                            .unwrap_or(CameraStatus::Front);
                        let _ = event_tx.send(MediaEvent::VideoFrame {
                            participant_id: peer.participant_id,
                            ssrc: frame.ssrc,
                            codec: frame.codec,
                            timestamp: frame.timestamp,
                            is_keyframe: frame.is_keyframe,
                            annex_b: frame.annex_b,
                            image_description: frame.image_description,
                            av_features: frame.av_features,
                            rotation,
                            camera_status,
                        });
                    }
                    Ok(None) => {
                        self.stats.video_packets_received += 1;
                    }
                    Err(e) => {
                        let _ = event_tx.send(MediaEvent::Error(format!(
                            "video RTP depacketize error: {e}"
                        )));
                    }
                },
                Err(e) => {
                    let _ = event_tx.send(MediaEvent::Error(format!(
                        "video SRTP decrypt error: {e}"
                    )));
                }
            }
        }

        if self.srtp_scratch.capacity() > 16 * 1024 {
            self.srtp_scratch.clear();
            self.srtp_scratch.shrink_to(2048);
        }
    }
}

impl FaceTimeMediaSession {
    /// Start a [`FaceTimeMediaSession`] with its own internal background `tokio` runtime thread.
    pub fn start(config: FaceTimeSessionConfig) -> Result<Self> {
        Self::start_internal(config, None)
    }

    /// Start two connected local [`FaceTimeMediaSession`] instances wired back-to-back in memory
    /// (with their MKM/SSRC peer keys already exchanged via `GFT-MKM-Wrapping` if desired) for
    /// deterministic end-to-end testing without live Apple servers.
    pub fn start_loopback_pair(
        mut config_a: FaceTimeSessionConfig,
        mut config_b: FaceTimeSessionConfig,
    ) -> Result<(Self, Self)> {
        config_a.relay = None;
        config_b.relay = None;

        let (a_to_b_tx, a_to_b_rx) = tokio_mpsc::unbounded_channel();
        let (b_to_a_tx, b_to_a_rx) = tokio_mpsc::unbounded_channel();

        let sess_a = Self::start_internal(config_a, Some((a_to_b_tx, b_to_a_rx)))?;
        let sess_b = Self::start_internal(config_b, Some((b_to_a_tx, a_to_b_rx)))?;
        Ok((sess_a, sess_b))
    }

    fn start_internal(
        config: FaceTimeSessionConfig,
        loopback: Option<(
            tokio_mpsc::UnboundedSender<QrMessage>,
            tokio_mpsc::UnboundedReceiver<QrMessage>,
        )>,
    ) -> Result<Self> {
        let local_prekey = PreKeyPair::generate();
        let relay_keys = Arc::new(OnceLock::new());
        let local_mkm = MkmMaterial::generate();
        let local_skm = SkmMaterial::generate();

        let audio_ssrc = if config.audio_ssrc != 0 {
            config.audio_ssrc
        } else {
            non_zero_random_u32()
        };
        let video_ssrc = if config.video_ssrc != 0 {
            config.video_ssrc
        } else {
            let mut s = non_zero_random_u32();
            if s == audio_ssrc {
                s = s.wrapping_add(1).max(1);
            }
            s
        };

        let local_avc_data = build_default_avc_data(
            config.local_avc_uuid,
            audio_ssrc,
            video_ssrc,
            !config.audio_only,
            config.enable_hevc,
        );

        let runtime_state = SessionRuntimeState::new(
            config.clone(),
            audio_ssrc,
            video_ssrc,
            local_mkm.clone(),
            local_skm.clone(),
            Arc::clone(&relay_keys),
        )?;

        let (cmd_tx, cmd_rx) = unbounded::<MediaCommand>();
        let (event_tx, event_rx) = unbounded::<MediaEvent>();
        let event_tx = EventSink { tx: event_tx };
        let avc_data_for_thread = local_avc_data.clone();

        let worker = thread::Builder::new()
            .name("enclave-facetime-rt".into())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = event_tx.send(MediaEvent::Error(format!(
                            "failed to create tokio runtime: {e}"
                        )));
                        let _ = event_tx.send(MediaEvent::Disconnected {
                            reason: "runtime init failed".into(),
                        });
                        return;
                    }
                };

                rt.block_on(async move {
                    run_session_loop(
                        runtime_state,
                        avc_data_for_thread,
                        cmd_rx,
                        event_tx,
                        loopback,
                    )
                    .await;
                });
            })?;

        Ok(Self {
            cmd_tx,
            event_rx,
            local_prekey,
            relay_keys,
            local_mkm,
            local_skm,
            local_avc_data,
            audio_ssrc,
            video_ssrc,
            worker: Some(worker),
        })
    }

    /// Cloneable synchronous command sender (`crossbeam_channel::Sender<MediaCommand>`).
    pub fn command_sender(&self) -> Sender<MediaCommand> {
        self.cmd_tx.clone()
    }

    /// Synchronous event receiver (`crossbeam_channel::Receiver<MediaEvent>`).
    pub fn event_receiver(&self) -> &Receiver<MediaEvent> {
        &self.event_rx
    }

    /// Convenience method to send a command directly.
    pub fn send(&self, cmd: MediaCommand) -> Result<()> {
        self.cmd_tx
            .send(cmd)
            .map_err(|_| FaceTimeError::Session("media session worker is closed".into()))
    }

    /// Local 65-byte uncompressed P-256 PreKey (`rtmpk` / `material_type = 11`).
    pub fn local_prekey_uncompressed(&self) -> [u8; 65] {
        self.local_prekey.public_key_uncompressed()
    }

    /// Unwrap a 32-byte MKM/SKM secret that a peer wrapped to our PreKey (`rtmkm` / `rtskm`, or
    /// the payload of a verified `QuickRelaySignedData`).
    pub fn unwrap_peer_key(&self, wrapped: &[u8]) -> Result<[u8; 32]> {
        let mut key = unwrap_mkm_from_peer(&self.local_prekey, wrapped)?;
        let out = <[u8; 32]>::try_from(key.as_slice()).map_err(|_| {
            FaceTimeError::MalformedPacket(format!(
                "wrapped peer key is {} bytes, expected 32",
                key.len()
            ))
        });
        key.zeroize();
        out
    }

    /// Obfuscated wire ID the relay uses for `participant_id` on this connection (`None` until
    /// QuickRelay is connected). The mapping is keyed per connection and one-way.
    pub fn wire_participant_id(&self, participant_id: i64) -> Option<u64> {
        self.relay_keys
            .get()
            .map(|keys| keys.map_participant_id(participant_id))
    }

    /// Local Media Key Material (`MKM`).
    pub fn local_mkm(&self) -> &MkmMaterial {
        &self.local_mkm
    }

    /// Local Session Key Material (`SKM`).
    pub fn local_skm(&self) -> &SkmMaterial {
        &self.local_skm
    }

    /// Local `AvcData` (`VCMediaNegotiationBlobV2` + V1) ready for `c = 207` and QR `AVCBLOB`.
    pub fn local_avc_data(&self) -> &AvcData {
        &self.local_avc_data
    }

    pub fn audio_ssrc(&self) -> u32 {
        self.audio_ssrc
    }

    pub fn video_ssrc(&self) -> u32 {
        self.video_ssrc
    }

    /// Cleanly hang up and join the background runtime thread.
    pub fn shutdown(mut self) {
        let _ = self.cmd_tx.send(MediaCommand::Hangup);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for FaceTimeMediaSession {
    fn drop(&mut self) {
        let _ = self.cmd_tx.send(MediaCommand::Hangup);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

fn non_zero_random_u32() -> u32 {
    loop {
        let v = OsRng.next_u32();
        if v != 0 {
            return v;
        }
    }
}

async fn run_session_loop(
    mut state: SessionRuntimeState,
    local_avc_data: AvcData,
    cmd_rx: Receiver<MediaCommand>,
    event_tx: EventSink,
    loopback: Option<(
        tokio_mpsc::UnboundedSender<QrMessage>,
        tokio_mpsc::UnboundedReceiver<QrMessage>,
    )>,
) {
    // Bridge synchronous crossbeam_channel::Receiver into tokio without polling.
    let (async_cmd_tx, async_cmd_rx) = tokio_mpsc::unbounded_channel();
    let queued_media = Arc::new(AtomicUsize::new(0));
    let mut commands = CommandQueue {
        rx: async_cmd_rx,
        deferred: VecDeque::new(),
        queued_media: Arc::clone(&queued_media),
    };
    let bridge_task = tokio::task::spawn_blocking(move || {
        while let Ok(cmd) = cmd_rx.recv() {
            if cmd.is_media() {
                if queued_media.load(Ordering::Relaxed) >= MAX_QUEUED_MEDIA_COMMANDS {
                    continue; // Late media is worthless; never let it pile up.
                }
                queued_media.fetch_add(1, Ordering::Relaxed);
            }
            let is_hangup = matches!(cmd, MediaCommand::Hangup);
            if async_cmd_tx.send(cmd).is_err() || is_hangup {
                break;
            }
        }
    });

    let mut qr_events_rx: Option<tokio_mpsc::Receiver<QuickRelayEvent>> = None;
    let mut loopback_rx: Option<tokio_mpsc::UnboundedReceiver<QrMessage>> = None;

    let transport = if let Some((tx, rx)) = loopback {
        loopback_rx = Some(rx);
        let _ = event_tx.send(MediaEvent::Connected {
            channel_id: 1,
            link_id: 1,
        });
        TransportBackend::Loopback { tx }
    } else if let Some(mut relay_cfg) = state.config.relay.clone() {
        // Attach encrypted AVCBlob as initial AllocBind material if none provided.
        let mut avc_bytes = Vec::with_capacity(local_avc_data.encoded_len());
        if local_avc_data.encode(&mut avc_bytes).is_ok()
            && let Ok(env) =
                encrypt_avc_blob(&state.local_skm, &state.config.session_id, 1, &avc_bytes)
        {
            relay_cfg.initial_materials.push(IdsqrProtoMaterial {
                receiver_participant_id: 0,
                sender_participant_id: state.config.local_participant_id as u64,
                material_infos: vec![IdsqrProtoMaterialInfo {
                    material_id: state.local_skm.ski.to_vec(),
                    material_type: MaterialType::Avcblob as i32,
                    material_content: env.to_bytes(),
                }],
            });
        }

        // Keep serving commands while connecting so a hangup takes effect immediately.
        let connect = QuickRelayLink::connect(relay_cfg);
        tokio::pin!(connect);
        let outcome = loop {
            tokio::select! {
                biased;
                cmd = commands.recv_new() => match cmd {
                    None | Some(MediaCommand::Hangup) => {
                        let _ = event_tx.send(MediaEvent::Disconnected {
                            reason: "hangup".into(),
                        });
                        return;
                    }
                    Some(cmd) if cmd.is_media() => {}
                    Some(cmd) => commands.deferred.push_back(cmd),
                },
                res = &mut connect => break res,
            }
        };
        match outcome {
            Ok(mut link) => {
                let _ = state.relay_keys.set(link.shared_keys());
                let channel_id = link.alloc_response().channel_id;
                let link_id = link.alloc_response().link_id;
                qr_events_rx = link.take_event_receiver();
                let _ = event_tx.send(MediaEvent::Connected {
                    channel_id,
                    link_id,
                });
                TransportBackend::Live(Arc::new(link))
            }
            Err(e) => {
                let _ = event_tx.send(MediaEvent::Error(format!(
                    "QuickRelay connect failed: {e}"
                )));
                let _ = event_tx.send(MediaEvent::Disconnected {
                    reason: format!("QuickRelay connect failed: {e}"),
                });
                return;
            }
        }
    } else {
        TransportBackend::Offline
    };

    let mut disconnect_reason = "closed".to_string();
    // Control-plane requests run beside the loop: a slow round trip must not stall media.
    let mut requests: JoinSet<Result<()>> = JoinSet::new();

    loop {
        tokio::select! {
            Some(res) = requests.join_next(), if !requests.is_empty() => {
                if let Ok(Err(e)) = res {
                    let _ = event_tx.send(MediaEvent::Error(e.to_string()));
                }
            }
            maybe_cmd = commands.recv() => {
                let Some(cmd) = maybe_cmd else {
                    break;
                };
                match cmd {
                    MediaCommand::SendAudioFrame { payload_type, timestamp, data, control_data } => {
                        if state.audio_muted {
                            continue;
                        }
                        match state.audio_tx.build_packet_into(
                            payload_type,
                            timestamp,
                            &data,
                            control_data.as_ref(),
                            &mut state.rtp_scratch,
                        ) {
                            Ok(header) => {
                                let mki = state.local_mkm.short_mki();
                                match state.audio_srtp_tx.encrypt_rtp_parsed_into(
                                    &state.rtp_scratch,
                                    &header,
                                    mki,
                                    &mut state.srtp_scratch,
                                ) {
                                    Ok(()) => {
                                        let qr_header = QrMessageHeader {
                                            participant_id: Some(state.config.local_participant_id as u64),
                                            primary_stream_id: Some(2001),
                                            ..Default::default()
                                        };
                                        if let Err(e) =
                                            transport.send_avc_parts(&qr_header, &state.srtp_scratch)
                                        {
                                            let _ = event_tx.send(MediaEvent::Error(e.to_string()));
                                        } else {
                                            state.stats.audio_packets_sent += 1;
                                        }
                                    }
                                    Err(e) => {
                                        let _ = event_tx.send(MediaEvent::Error(format!(
                                            "audio SRTP encrypt failed: {e}"
                                        )));
                                    }
                                }
                            }
                            Err(e) => {
                                let _ = event_tx.send(MediaEvent::Error(format!(
                                    "audio RTP build failed: {e}"
                                )));
                            }
                        }
                        if state.rtp_scratch.capacity() > 16 * 1024 {
                            state.rtp_scratch.clear();
                            state.rtp_scratch.shrink_to(2048);
                        }
                        if state.srtp_scratch.capacity() > 16 * 1024 {
                            state.srtp_scratch.clear();
                            state.srtp_scratch.shrink_to(2048);
                        }
                    }
                    MediaCommand::SendVideoFrame {
                        codec,
                        timestamp,
                        is_keyframe,
                        annex_b,
                        image_description,
                        av_footer,
                        rotation,
                        camera_status,
                    } => {
                        if !state.video_enabled {
                            continue;
                        }
                        let mki = state.local_mkm.short_mki();
                        let qr_header = QrMessageHeader {
                            participant_id: Some(state.config.local_participant_id as u64),
                            primary_stream_id: Some(1001),
                            ..Default::default()
                        };
                        let mut per_pkt_failed = false;
                        let video_srtp_tx = &mut state.video_srtp_tx;
                        let srtp_scratch = &mut state.srtp_scratch;
                        let stats = &mut state.stats;
                        let res = state.video_tx.for_each_frame_packet(
                            codec,
                            timestamp,
                            is_keyframe,
                            &annex_b,
                            image_description.as_ref(),
                            av_footer.as_ref(),
                            rotation,
                            camera_status,
                            &mut state.rtp_scratch,
                            |rtp, header| {
                                if let Err(e) = video_srtp_tx.encrypt_rtp_parsed_into(
                                    rtp,
                                    header,
                                    mki,
                                    srtp_scratch,
                                ) {
                                    let _ = event_tx.send(MediaEvent::Error(format!(
                                        "video SRTP encrypt failed: {e}"
                                    )));
                                    per_pkt_failed = true;
                                    return Err(e);
                                }
                                if let Err(e) = transport.send_avc_parts(&qr_header, srtp_scratch) {
                                    let _ = event_tx.send(MediaEvent::Error(e.to_string()));
                                    per_pkt_failed = true;
                                    return Err(e);
                                }
                                stats.video_packets_sent += 1;
                                Ok(())
                            },
                        );
                        if let Err(e) = res
                            && !per_pkt_failed
                        {
                            let _ = event_tx.send(MediaEvent::Error(format!(
                                "video RTP packetize failed: {e}"
                            )));
                        }
                        if state.rtp_scratch.capacity() > 16 * 1024 {
                            state.rtp_scratch.clear();
                            state.rtp_scratch.shrink_to(2048);
                        }
                        if state.srtp_scratch.capacity() > 16 * 1024 {
                            state.srtp_scratch.clear();
                            state.srtp_scratch.shrink_to(2048);
                        }
                    }
                    MediaCommand::SetAudioMuted(muted) => {
                        state.audio_muted = muted;
                        state.stats.audio_muted = muted;
                        let body = vccc_message_wrapper::Message::StreamGroupState(StreamGroupState {
                            stream_group_id: StreamGroupKind::StreamGroupMicrophone as u32,
                            state: if muted { 0 } else { 1 },
                            active_stream_ids: if muted { vec![] } else { vec![2001] },
                            is_muted: muted,
                            is_paused: muted,
                        });
                        if let Err(e) = state.broadcast_vccc(body, &transport) {
                            let _ = event_tx.send(MediaEvent::Error(e.to_string()));
                        }
                    }
                    MediaCommand::SetVideoEnabled(enabled) => {
                        state.video_enabled = enabled;
                        state.stats.video_enabled = enabled;
                        let body = vccc_message_wrapper::Message::StreamGroupState(StreamGroupState {
                            stream_group_id: StreamGroupKind::StreamGroupCamera as u32,
                            state: if enabled { 1 } else { 0 },
                            active_stream_ids: if enabled { vec![1001] } else { vec![] },
                            is_muted: !enabled,
                            is_paused: !enabled,
                        });
                        if let Err(e) = state.broadcast_vccc(body, &transport) {
                            let _ = event_tx.send(MediaEvent::Error(e.to_string()));
                        }
                    }
                    MediaCommand::RequestVideoUpgrade => {
                        state.video_enabled = true;
                        state.stats.video_enabled = true;
                        let body = vccc_message_wrapper::Message::StreamGroupState(StreamGroupState {
                            stream_group_id: StreamGroupKind::StreamGroupCamera as u32,
                            state: 1,
                            active_stream_ids: vec![1001],
                            is_muted: false,
                            is_paused: false,
                        });
                        if let Err(e) = state.broadcast_vccc(body, &transport) {
                            let _ = event_tx.send(MediaEvent::Error(e.to_string()));
                        }
                    }
                    MediaCommand::RequestKeyFrame { peer_participant_id, ssrc, stream_id } => {
                        let msg = VcccMessageWrapper {
                            sequence_number: state.vccc_seq,
                            message: Some(vccc_message_wrapper::Message::GenerateKeyFrame(
                                VcGenerateKeyFrame {
                                    stream_group_id: StreamGroupKind::StreamGroupCamera as u32,
                                    ssrc,
                                    stream_id,
                                    reason: 1,
                                },
                            )),
                        };
                        state.vccc_seq = state.vccc_seq.wrapping_add(1);
                        if let Some(peer) = state.peers.get_mut(&peer_participant_id) {
                            match peer.sframe_tx.encrypt_vccc_message(&msg) {
                                Ok(encrypted) => {
                                    let qr_header = QrMessageHeader {
                                        participant_id: Some(state.config.local_participant_id as u64),
                                        ..Default::default()
                                    };
                                    if let Err(e) = transport.send_avc_owned(&qr_header, encrypted) {
                                        let _ = event_tx.send(MediaEvent::Error(e.to_string()));
                                    } else {
                                        state.stats.control_messages_sent += 1;
                                    }
                                }
                                Err(e) => {
                                    let _ = event_tx.send(MediaEvent::Error(e.to_string()));
                                }
                            }
                        }
                    }
                    MediaCommand::RegisterPeerPreKey { participant_id, prekey_uncompressed, .. } => {
                        state.note_participant(participant_id);
                        match (
                            wrap_mkm_for_peer(&prekey_uncompressed, &state.local_mkm.mkm),
                            wrap_mkm_for_peer(&prekey_uncompressed, &state.local_skm.skm),
                        ) {
                            (Ok(wrapped_mkm), Ok(wrapped_skm)) => {
                                // Sign and upload via PUT /QR/Material if live QuickRelay is active.
                                if let TransportBackend::Live(ref link) = transport {
                                    match state.signed_peer_material(participant_id, &wrapped_mkm, &wrapped_skm) {
                                        Ok(mat) => {
                                            let link = Arc::clone(link);
                                            requests.spawn(async move {
                                                link.put_material(vec![mat]).await.map(|_| ())
                                            });
                                        }
                                        Err(e) => {
                                            let _ = event_tx.send(MediaEvent::Error(e.to_string()));
                                        }
                                    }
                                }
                                let _ = event_tx.send(MediaEvent::WrappedPeerKeysReady {
                                    peer_participant_id: participant_id,
                                    wrapped_mkm,
                                    wrapped_skm,
                                });
                            }
                            (Err(e), _) | (_, Err(e)) => {
                                let _ = event_tx.send(MediaEvent::Error(format!(
                                    "GFT-MKM-Wrapping failed: {e}"
                                )));
                            }
                        }
                    }
                    MediaCommand::InstallPeerMediaKey {
                        participant_id,
                        audio_ssrc,
                        video_ssrc,
                        mkm,
                        mks,
                        mki,
                        peer_avc_uuid,
                    } => {
                        state.note_participant(participant_id);
                        if let Err(e) = state.install_peer(
                            participant_id,
                            audio_ssrc,
                            video_ssrc,
                            mkm,
                            mks,
                            mki,
                            &peer_avc_uuid,
                        ) {
                            let _ = event_tx.send(MediaEvent::Error(format!(
                                "failed to install peer media keys: {e}"
                            )));
                        } else {
                            state.replay_pending_sframe_for_peer(participant_id, &event_tx);
                        }
                    }
                    MediaCommand::SetCallMode(mode) => {
                        // Restating the current mode only re-announces it: rebuilding would drop
                        // the 1:1 cipher still needed for packets in flight across the switch.
                        if state.call_mode != mode {
                            state.call_mode = mode;
                            state.stats.call_mode = Some(mode);
                            if let Err(e) = state.rebuild_ciphers_for_mode() {
                                let _ = event_tx.send(MediaEvent::Error(e.to_string()));
                            }
                        }
                        let body = vccc_message_wrapper::Message::OneToOneEnabledState(
                            OneToOneEnabledState {
                                enabled: mode == CallMode::OneToOne,
                                participant_id: state.config.local_participant_id as u64,
                                generation: state.generation_counter,
                            },
                        );
                        state.generation_counter = state.generation_counter.wrapping_add(1);
                        if let Err(e) = state.broadcast_vccc(body, &transport) {
                            let _ = event_tx.send(MediaEvent::Error(e.to_string()));
                        }
                    }
                    MediaCommand::SubscribeStreams { peer_participant_id, stream_ids } => {
                        state.note_participant(peer_participant_id);
                        state.subscriptions.insert(peer_participant_id, stream_ids);
                        if let TransportBackend::Live(ref link) = transport {
                            let subs = state
                                .subscriptions
                                .iter()
                                .map(|(&peer, ids)| IdsqrProtoSubscribedStream {
                                    wildcard_subscription: ids.is_empty(),
                                    peer_participant_id: peer as u64,
                                    peer_stream_ids: ids.clone(),
                                    is_blacklisted: false,
                                })
                                .collect();
                            state.generation_counter = state.generation_counter.wrapping_add(1);
                            let generation = state.generation_counter;
                            let link = Arc::clone(link);
                            requests.spawn(async move {
                                link.update_session_info(vec![1001, 2001], subs, false, generation)
                                    .await
                                    .map(|_| ())
                            });
                        }
                    }
                    MediaCommand::RequestStats => {
                        let _ = event_tx.send(MediaEvent::Stats(state.stats.clone()));
                    }
                    MediaCommand::Hangup => {
                        disconnect_reason = "hangup".into();
                        break;
                    }
                }
            }
            maybe_lb = recv_opt(&mut loopback_rx) => {
                match maybe_lb {
                    Some(qr_msg) => state.handle_inbound_avc(qr_msg, &event_tx),
                    // A closed channel is always ready: stop polling it or the loop spins.
                    None => loopback_rx = None,
                }
            }
            maybe_qr = recv_opt_bounded(&mut qr_events_rx) => {
                if maybe_qr.is_none() {
                    qr_events_rx = None;
                }
                if let Some(qr_event) = maybe_qr {
                    match qr_event {
                        QuickRelayEvent::AvcDatagram(qr_msg) => {
                            state.handle_inbound_avc(qr_msg, &event_tx);
                        }
                        QuickRelayEvent::Indication(ind) => {
                            if let Some(Inner::PutmaterialIndication(pm)) = ind.inner {
                                for mat in pm.materials {
                                    let sender = state.resolve_participant(mat.sender_participant_id);
                                    for info in mat.material_infos {
                                        let _ = event_tx.send(MediaEvent::PeerMaterialReceived {
                                            sender_participant_id: sender,
                                            material_type: info.material_type,
                                            content: info.material_content,
                                        });
                                    }
                                }
                            }
                        }
                        QuickRelayEvent::TransportError(msg) => {
                            let _ = event_tx.send(MediaEvent::Error(msg));
                        }
                        QuickRelayEvent::Closed(reason) => {
                            disconnect_reason = format!("QuickRelay connection closed: {reason}");
                            break;
                        }
                        QuickRelayEvent::IdsDatagram(_) | QuickRelayEvent::StatsResponse(_) => {}
                    }
                }
            }
        }
    }

    state.pending_sframe_packets.clear();
    requests.shutdown().await;
    if let TransportBackend::Live(link) = transport {
        let _ = link.disconnect(1).await;
    }

    bridge_task.abort();
    let _ = event_tx.send(MediaEvent::Disconnected {
        reason: disconnect_reason,
    });
}

/// Session-side end of the command bridge.
struct CommandQueue {
    rx: tokio_mpsc::UnboundedReceiver<MediaCommand>,
    /// Commands accepted while the relay connection was still being set up.
    deferred: VecDeque<MediaCommand>,
    queued_media: Arc<AtomicUsize>,
}

impl CommandQueue {
    /// Next command, serving deferred ones first. Cancel-safe.
    async fn recv(&mut self) -> Option<MediaCommand> {
        match self.deferred.pop_front() {
            Some(cmd) => Some(cmd),
            None => self.recv_new().await,
        }
    }

    async fn recv_new(&mut self) -> Option<MediaCommand> {
        let cmd = self.rx.recv().await?;
        if cmd.is_media() {
            self.queued_media.fetch_sub(1, Ordering::Relaxed);
        }
        Some(cmd)
    }
}

async fn recv_opt_bounded<T>(rx: &mut Option<tokio_mpsc::Receiver<T>>) -> Option<T> {
    match rx {
        Some(r) => r.recv().await,
        None => std::future::pending().await,
    }
}

async fn recv_opt<T>(rx: &mut Option<tokio_mpsc::UnboundedReceiver<T>>) -> Option<T> {
    match rx {
        Some(r) => r.recv().await,
        None => std::future::pending().await,
    }
}
