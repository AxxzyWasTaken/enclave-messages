//! Tests for key wrapping, participant-ID obfuscation, secret redaction and resource bounds.

use std::time::Duration;

use enclave_facetime::keys::QuickRelayKeys;
use enclave_facetime::proto::qr::{IdsqrProtoMaterial, IdsqrProtoSubscribedStream};
use enclave_facetime::qr_message::{QrMessage, QrMessageHeader};
use enclave_facetime::quickrelay::{QuickRelayConfig, map_materials, map_subscriptions};
use enclave_facetime::rtp_audio::PT_AAC_ELD_24KHZ;
use enclave_facetime::rtp_video::{CameraStatus, VideoCodec, VideoRotation, VideoRtpSender};
use enclave_facetime::session::{
    FaceTimeMediaSession, FaceTimeSessionConfig, MediaCommand, MediaEvent, VIDEO_RTP_PAYLOAD_MTU,
};
use enclave_facetime::srtp::{AppleSrtpProfile, SrtpContext};

/// Largest datagram a QPod accepts at QUIC's initial 1200-byte MTU.
const QPOD_MAX_DATAGRAM: usize = 1176;

fn config(id: i64) -> FaceTimeSessionConfig {
    FaceTimeSessionConfig::new("group", b"session".to_vec(), [id as u8; 16], id)
}

#[test]
fn full_size_video_packets_fit_in_one_qpod_datagram() {
    for codec in [VideoCodec::H264, VideoCodec::Hevc] {
        for profile in [
            AppleSrtpProfile::Aes128CmMkiNoAuth,
            AppleSrtpProfile::Aes128CmHmacSha2mki80,
        ] {
            let mut srtp = SrtpContext::new(profile, &[1; 16], &[2; 14], false);
            let mut frame = vec![0, 0, 0, 1, 0x65, 0x01];
            frame.resize(300_000, 0x55);
            // Over 128 packets, so some carry the explicit ROC trailer as well as the tag.
            let packets = VideoRtpSender::new(7, VIDEO_RTP_PAYLOAD_MTU)
                .build_frame_packets(
                    codec,
                    1,
                    true,
                    &frame,
                    None,
                    None,
                    VideoRotation::Deg0,
                    CameraStatus::Front,
                )
                .unwrap();
            assert!(packets.len() > 256);
            let largest = packets
                .iter()
                .map(|rtp| {
                    let header = QrMessageHeader {
                        participant_id: Some(u64::MAX),
                        primary_stream_id: Some(1001),
                        ..Default::default()
                    };
                    QrMessage::new(header, srtp.encrypt_rtp(rtp, [1, 2]).unwrap())
                        .encode()
                        .len()
                })
                .max()
                .unwrap();
            assert!(largest <= QPOD_MAX_DATAGRAM, "{codec:?} {profile:?}: {largest}");
        }
    }
}

#[test]
fn wrapped_peer_keys_are_the_bare_secrets_and_open_with_the_session_prekey() {
    let (a, b) = FaceTimeMediaSession::start_loopback_pair(config(1), config(2)).unwrap();
    a.send(MediaCommand::RegisterPeerPreKey {
        participant_id: 2,
        prekey_uncompressed: b.local_prekey_uncompressed(),
        peer_avc_uuid: [2; 16],
    })
    .unwrap();
    let (mkm, skm) = loop {
        match a.event_receiver().recv_timeout(Duration::from_secs(5)).unwrap() {
            MediaEvent::WrappedPeerKeysReady { wrapped_mkm, wrapped_skm, .. } => {
                break (wrapped_mkm, wrapped_skm);
            }
            MediaEvent::Error(e) => panic!("{e}"),
            _ => {}
        }
    };
    // 65-byte ephemeral key || AES-KW(32-byte secret).
    assert_eq!((mkm.len(), skm.len()), (105, 105));
    assert_eq!(b.unwrap_peer_key(&mkm).unwrap(), a.local_mkm().mkm);
    assert_eq!(b.unwrap_peer_key(&skm).unwrap(), a.local_skm().skm);
    assert!(a.unwrap_peer_key(&mkm).is_err());
}

#[test]
fn outbound_materials_and_subscriptions_never_carry_raw_participant_ids() {
    let keys = QuickRelayKeys::derive(&[1; 20], [2; 12], &[3; 16], &[4; 16], 41).unwrap();
    let mats = map_materials(
        &keys,
        vec![IdsqrProtoMaterial {
            sender_participant_id: 41,
            receiver_participant_id: 0,
            ..Default::default()
        }],
    );
    assert_eq!(mats[0].sender_participant_id, keys.map_participant_id(41));
    assert_eq!(mats[0].receiver_participant_id, 0, "0 addresses everyone");
    let subs = map_subscriptions(
        &keys,
        vec![IdsqrProtoSubscribedStream {
            peer_participant_id: 42,
            ..Default::default()
        }],
    );
    assert_eq!(subs[0].peer_participant_id, keys.map_participant_id(42));
}

#[test]
fn debug_output_redacts_secrets() {
    let mut cfg = config(1);
    cfg.ngm_signing_key = Some([0xd7; 32]);
    cfg.relay = Some(QuickRelayConfig::new(
        "127.0.0.1:1".parse().unwrap(),
        vec![0xd7; 20],
        vec![0xd7; 16],
        vec![0; 16],
        vec![0; 16],
        1,
    ));
    let cmd = MediaCommand::InstallPeerMediaKey {
        participant_id: 1,
        audio_ssrc: 1,
        video_ssrc: 2,
        mkm: [0xd7; 32],
        mks: [0xd7; 16],
        mki: [0, 1],
        peer_avc_uuid: [0; 16],
    };
    for text in [format!("{cfg:?}"), format!("{cmd:?}")] {
        assert!(!text.contains("215"), "{text}");
    }
}

#[test]
fn undrained_media_events_are_bounded() {
    let (a, b) = FaceTimeMediaSession::start_loopback_pair(config(1), config(2)).unwrap();
    b.send(MediaCommand::InstallPeerMediaKey {
        participant_id: 1,
        audio_ssrc: a.audio_ssrc(),
        video_ssrc: 0,
        mkm: a.local_mkm().mkm,
        mks: a.local_mkm().mks,
        mki: a.local_mkm().short_mki(),
        peer_avc_uuid: [1; 16],
    })
    .unwrap();
    for i in 0..4_000u32 {
        a.send(MediaCommand::SendAudioFrame {
            payload_type: PT_AAC_ELD_24KHZ,
            timestamp: i * 480,
            data: vec![0; 16],
            control_data: None,
        })
        .unwrap();
        if i % 100 == 0 {
            a.send(MediaCommand::RequestStats).unwrap();
            while !matches!(
                a.event_receiver().recv_timeout(Duration::from_secs(5)).unwrap(),
                MediaEvent::Stats(_)
            ) {}
        }
    }
    std::thread::sleep(Duration::from_millis(200));
    let queued = b.event_receiver().len();
    assert!((400..=520).contains(&queued), "{queued} events queued");
    // Terminal events still get through.
    let events = b.event_receiver().clone();
    b.shutdown();
    assert!(matches!(
        events.try_iter().last(),
        Some(MediaEvent::Disconnected { .. })
    ));
}
