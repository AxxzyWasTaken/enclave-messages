//! Clean-room QuickRelay GlobalLink (QUIC TLS 1.3 External PSK + HTTP/3 + QPod),
//! AVConference cryptography, Apple SRTP/SFrame, and Audio/Video RTP framing for FaceTime.

pub mod error;
pub mod keys;
pub mod qr_message;
pub mod quickrelay;
pub mod rtp_audio;
pub mod rtp_video;
pub mod session;
pub mod sframe;
pub mod srtp;

/// Generated protobuf wire schemas (`proto/qr.proto` and `proto/avconference.proto`).
pub mod proto {
    pub mod qr {
        include!(concat!(env!("OUT_DIR"), "/enclave.facetime.qr.rs"));
    }

    pub mod avc {
        include!(concat!(env!("OUT_DIR"), "/enclave.facetime.avc.rs"));
    }
}

pub use error::{FaceTimeError, Result};
pub use keys::{
    AvcBlobEnvelope, MkmMaterial, NgmSigningKey, PreKeyPair, QuickRelayKeys, SkmMaterial,
    decrypt_avc_blob, derive_avc_blob_key, derive_srtp_master_key_salt, encrypt_avc_blob,
    unwrap_mkm_from_peer, verify_qr_material, wrap_mkm_for_peer,
};
pub use qr_message::{
    IndicationStreamDecoder, LinkMessage, LinkMessageCommand, QrMessage, QrMessageHeader,
    StunBindingMessage, TurnChannelData, encode_indication_frame,
};
pub use quickrelay::{
    QR_FACETIME_SERVICE_ID, QuickRelayConfig, QuickRelayEvent, QuickRelayLink,
    build_qr_h3_request, build_quic_psk_config, generate_qpod_cid,
};
pub use rtp_audio::{
    AUDIO_CLOCK_24KHZ, AUDIO_CLOCK_48KHZ, AudioParser, AudioRtpReceiver, AudioRtpSender,
    DecodedAudioFrame, DecodedAudioPacket, FtAudioControlData, PT_AAC_ELD_24KHZ, PT_AAC_ELD_48KHZ,
    PT_CN, PT_EVS_24KHZ, PT_RED, RedAudioBlock, RedDepacketizer, RedPacketizer, depacketize_red,
};
pub use rtp_video::{
    APPLE_IMAGE_DESCRIPTION_MAGIC, AppleImageDescription, AvFeatureEntry, AvFeatureFooter,
    CameraStatus, DecodedVideoFrame, FecPacketHeader, FtVideoControlData, Gf16RsFec,
    H264RtpDepacketizer, H264RtpPacketizer, HevcRtpDepacketizer, HevcRtpPacketizer, PT_H264,
    PT_HEVC, VIDEO_RTP_CLOCK_RATE, VideoCodec, VideoDecoderConfig, VideoRotation, VideoRtpReceiver,
    VideoRtpSender, append_avfeature_footer, avfeature_tags, rbsp_escape_epb, rbsp_unescape_epb,
    strip_avfeature_footer,
};
pub use session::{
    CallMode, FaceTimeMediaSession, FaceTimeSessionConfig, MediaCommand, MediaEvent, SessionStats,
    build_default_avc_data,
};
pub use sframe::{
    SFRAME_AUTH_TAG_LEN, SFrameContext, SFrameHeader, SFrameKeys, VCCC_SFRAME_HEADER_BYTE,
    is_sframe_control_packet, is_vccc_sframe_packet,
};
pub use srtp::{
    APPLE_MKI_LEN, APPLE_ROC_TRAILER_FLAG, APPLE_ROC_TRAILER_LEN, AppleSrtpProfile, RtpHeaderInfo,
    SrtpCipher, SrtpContext, aes_cm_kdf, build_rtp_packet, parse_rtp_header,
};
