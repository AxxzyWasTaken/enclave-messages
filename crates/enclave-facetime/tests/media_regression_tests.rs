//! Regression tests for loss, reordering, replay, rekeying and mode-switch behaviour.

use std::sync::Arc;
use std::time::{Duration, Instant};

use enclave_facetime::FaceTimeError;
use enclave_facetime::keys::MkmMaterial;
use enclave_facetime::proto::qr::{
    IdsqrProtoErrorIndication, IdsqrProtoH3Message, idsqr_proto_h3_message::Inner,
};
use enclave_facetime::qr_message::{
    IndicationStreamDecoder, STUN_ATTR_XOR_MAPPED_ADDRESS, STUN_BINDING_RESPONSE,
    StunBindingMessage, encode_indication_frame,
};
use enclave_facetime::rtp_audio::{
    AudioParser, AudioRtpReceiver, AudioRtpSender, PT_AAC_ELD_24KHZ, PT_CN,
};
use enclave_facetime::rtp_video::{
    AppleImageDescription, CameraStatus, DecodedVideoFrame, FT_VIDEO_CONTROL_EXT_PROFILE,
    FecPacketHeader, FtVideoControlData, PT_H264, PT_HEVC, VideoCodec, VideoRotation,
    VideoRtpReceiver, VideoRtpSender,
};
use enclave_facetime::session::{
    CallMode, FaceTimeMediaSession, FaceTimeSessionConfig, MediaCommand, MediaEvent,
};
use enclave_facetime::srtp::{
    AppleSrtpProfile, SrtpCipher, SrtpContext, build_rtp_packet, parse_rtp_header,
};

const SSRC: u32 = 0x1234_5678;
const MKI: [u8; 2] = [0x0a, 0x0b];

// ---------------------------------------------------------------------------
// SRTP
// ---------------------------------------------------------------------------

fn cipher(profile: AppleSrtpProfile, key: u8) -> Arc<SrtpCipher> {
    Arc::new(SrtpCipher::new(profile, &[key; 16], &[key; 14]))
}

fn rtp(seq: u16) -> Vec<u8> {
    build_rtp_packet(
        PT_AAC_ELD_24KHZ,
        false,
        seq,
        u32::from(seq) * 480,
        SSRC,
        None,
        b"payload",
    )
}

/// Encrypt sequence number `seq` as it looks on the wire with rollover counter `roc`.
fn protect(c: &SrtpCipher, seq: u16, roc: u32, mki: [u8; 2]) -> Vec<u8> {
    let plain = rtp(seq);
    let header = parse_rtp_header(&plain).unwrap();
    c.encrypt_rtp(&plain, &header, roc, mki).unwrap()
}

#[test]
fn srtp_small_reorder_after_rollover_keeps_the_current_roc() {
    let c = cipher(AppleSrtpProfile::Aes128CmHmacSha2mki32, 1);
    let mut rx = SrtpContext::with_cipher(Arc::clone(&c), true);
    // Synchronise to ROC 1 through the explicit trailer carried by seq 0.
    rx.decrypt_rtp(&protect(&c, 0, 1, MKI)).unwrap();
    for seq in [5, 3, 4, 7, 6] {
        let plain = rx.decrypt_rtp(&protect(&c, seq, 1, MKI)).unwrap();
        assert_eq!(plain, rtp(seq));
    }
    // A packet from just before the wrap still belongs to ROC 0.
    assert_eq!(
        rx.decrypt_rtp(&protect(&c, 65_535, 0, MKI)).unwrap(),
        rtp(65_535)
    );
    assert_eq!(rx.get_roc(SSRC), Some(1));
}

#[test]
fn srtp_replayed_trailer_packet_neither_passes_nor_rolls_back_the_roc() {
    let c = cipher(AppleSrtpProfile::Aes128CmHmacSha2mki80, 2);
    let mut rx = SrtpContext::with_cipher(Arc::clone(&c), true);
    let old = protect(&c, 128, 0, MKI);
    rx.decrypt_rtp(&old).unwrap();
    rx.decrypt_rtp(&protect(&c, 256, 3, MKI)).unwrap();
    assert!(matches!(
        rx.decrypt_rtp(&old),
        Err(FaceTimeError::ReplayDetected(_))
    ));
    assert_eq!(rx.get_roc(SSRC), Some(3));
    rx.decrypt_rtp(&protect(&c, 257, 3, MKI)).unwrap();
}

#[test]
fn srtp_forged_packets_create_no_state() {
    let c = cipher(AppleSrtpProfile::Aes128CmHmacSha2mki32, 3);
    let mut rx = SrtpContext::with_cipher(Arc::clone(&c), true);
    let mut forged = protect(&c, 0, 9, MKI);
    *forged.last_mut().unwrap() ^= 1;
    assert!(rx.decrypt_rtp(&forged).is_err());
    assert_eq!(rx.get_roc(SSRC), None);
}

#[test]
fn srtp_one_to_one_packets_in_flight_survive_the_switch_to_group() {
    let one = cipher(AppleSrtpProfile::Aes128CmHmacSha2mki32, 4);
    let group = cipher(AppleSrtpProfile::Aes128CmMkiNoAuth, 4);
    let mut rx = SrtpContext::with_cipher(Arc::clone(&one), true);
    rx.register_mki_cipher(MKI, Arc::clone(&one));
    rx.decrypt_rtp(&protect(&one, 1, 0, MKI)).unwrap();

    rx.register_mki_cipher(MKI, Arc::clone(&group));
    rx.replace_cipher(Arc::clone(&group));
    // The sender switches later than we do.
    assert_eq!(
        rx.decrypt_rtp(&protect(&one, 2, 0, MKI)).unwrap(),
        rtp(2)
    );
    assert_eq!(
        rx.decrypt_rtp(&protect(&group, 4, 0, MKI)).unwrap(),
        rtp(4)
    );
    assert_eq!(
        rx.decrypt_rtp(&protect(&one, 3, 0, MKI)).unwrap(),
        rtp(3)
    );
    assert_eq!(rx.get_roc(SSRC), Some(0));
}

#[test]
fn srtp_group_mode_rejects_an_unknown_mki_instead_of_emitting_garbage() {
    let known = cipher(AppleSrtpProfile::Aes128CmMkiNoAuth, 5);
    let rotated = cipher(AppleSrtpProfile::Aes128CmMkiNoAuth, 6);
    let mut rx = SrtpContext::with_cipher(Arc::clone(&known), true);
    rx.register_mki_cipher(MKI, Arc::clone(&known));
    rx.decrypt_rtp(&protect(&known, 1, 0, MKI)).unwrap();
    assert!(rx.decrypt_rtp(&protect(&rotated, 2, 0, [0x77, 0x77])).is_err());
    // Once the rotated key is known the same packet decrypts.
    rx.register_mki_cipher([0x77, 0x77], Arc::clone(&rotated));
    assert_eq!(
        rx.decrypt_rtp(&protect(&rotated, 2, 0, [0x77, 0x77])).unwrap(),
        rtp(2)
    );
}

#[test]
fn srtcp_under_the_previous_mki_survives_key_rotation() {
    let old = cipher(AppleSrtpProfile::Aes128CmHmacSha2mki80, 7);
    let new = cipher(AppleSrtpProfile::Aes128CmHmacSha2mki80, 8);
    let mut tx = SrtpContext::with_cipher(Arc::clone(&old), false);
    let mut rx = SrtpContext::with_cipher(Arc::clone(&old), true);
    rx.register_mki_cipher(MKI, Arc::clone(&old));
    rx.register_mki_cipher([0x0a, 0x0c], Arc::clone(&new));
    rx.replace_cipher(new);

    let mut rtcp = vec![0x80, 201, 0, 1];
    rtcp.extend_from_slice(&SSRC.to_be_bytes());
    rtcp.extend_from_slice(&[9; 8]);
    let wire = tx.encrypt_rtcp(&rtcp, MKI).unwrap();
    assert_eq!(rx.decrypt_rtcp(&wire).unwrap(), rtcp);
}

// ---------------------------------------------------------------------------
// STUN & QuickRelay indications
// ---------------------------------------------------------------------------

#[test]
fn stun_ignores_attributes_after_message_integrity() {
    let genuine = StunBindingMessage {
        message_type: STUN_BINDING_RESPONSE,
        transaction_id: [7; 12],
        xor_mapped_address: Some("192.0.2.10:4000".parse().unwrap()),
    };
    let mut wire = genuine.encode_signed(b"session");
    wire.extend_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    wire.extend_from_slice(&[0, 8, 0, 1, 0xde, 0xad, 1, 2, 3, 4]);
    let body_len = (wire.len() - 20) as u16;
    wire[2..4].copy_from_slice(&body_len.to_be_bytes());
    assert_eq!(
        StunBindingMessage::decode_and_verify(&wire, b"session").unwrap(),
        genuine
    );
}

#[test]
fn indication_stream_recovers_after_an_undecodable_frame() {
    let msg = IdsqrProtoH3Message {
        inner: Some(Inner::ErrorIndication(IdsqrProtoErrorIndication::default())),
    };
    let good = encode_indication_frame(&msg).unwrap();
    let mut bad = good[..2].to_vec();
    bad.extend_from_slice(&[0, 3, 0xff, 0xff, 0xff]);

    let mut dec = IndicationStreamDecoder::new();
    assert!(dec.push_chunk(&bad).is_err());
    assert_eq!(dec.pending_bytes(), 0);
    assert_eq!(dec.push_chunk(&good).unwrap(), vec![msg.clone()]);

    let mixed = [bad.as_slice(), good.as_slice()].concat();
    assert_eq!(dec.push_chunk(&mixed).unwrap(), vec![msg]);
}

// ---------------------------------------------------------------------------
// Audio RTP
// ---------------------------------------------------------------------------

#[test]
fn audio_comfort_noise_round_trips_with_length_prefix_and_red() {
    for use_red in [false, true] {
        let mut tx = AudioRtpSender::new(SSRC, use_red, true);
        let mut rx = AudioRtpReceiver::new(true);
        let voice = tx.build_packet(PT_AAC_ELD_24KHZ, 480, b"voice", None).unwrap();
        rx.process_rtp(&voice).unwrap();
        let sid = tx.build_packet(PT_CN, 960, &[0x48], None).unwrap();
        let frames = rx.process_rtp(&sid).unwrap().frames;
        assert_eq!(frames.len(), 1, "red={use_red}");
        assert_eq!(frames[0].payload_type, PT_CN);
        assert_eq!(frames[0].data, [0x48]);
    }
}

#[test]
fn audio_bundled_subframes_get_consecutive_timestamps() {
    let body = AudioParser::encode_subframes(&[b"one", b"two", b"three"]).unwrap();
    let start = u32::MAX - 479;
    let pkt = build_rtp_packet(PT_AAC_ELD_24KHZ, false, 1, start, SSRC, None, &body);
    let frames = AudioRtpReceiver::new(true).process_rtp(&pkt).unwrap().frames;
    let stamps: Vec<u32> = frames.iter().map(|f| f.timestamp).collect();
    assert_eq!(stamps, [start, 0, 480]);
}

// ---------------------------------------------------------------------------
// Video RTP
// ---------------------------------------------------------------------------

fn annex_b(codec: VideoCodec, fill: u8, len: usize) -> Vec<u8> {
    let mut nal = vec![0, 0, 0, 1];
    match codec {
        VideoCodec::H264 => nal.push(0x41),
        VideoCodec::Hevc => nal.extend_from_slice(&[0x02, 0x01]),
    }
    nal.resize(nal.len() + len, fill);
    nal
}

fn packets(tx: &mut VideoRtpSender, codec: VideoCodec, ts: u32, frame: &[u8]) -> Vec<Vec<u8>> {
    tx.build_frame_packets(
        codec,
        ts,
        false,
        frame,
        None,
        None,
        VideoRotation::Deg0,
        CameraStatus::Front,
    )
    .unwrap()
}

fn feed<'a>(
    rx: &mut VideoRtpReceiver,
    pkts: impl IntoIterator<Item = &'a Vec<u8>>,
) -> Vec<DecodedVideoFrame> {
    pkts.into_iter()
        .filter_map(|p| rx.process_rtp(p).unwrap())
        .collect()
}

#[test]
fn video_reordered_fragments_and_interleaved_frames_reassemble() {
    for codec in [VideoCodec::H264, VideoCodec::Hevc] {
        let mut tx = VideoRtpSender::new(SSRC, 200);
        let (f1, f2) = (annex_b(codec, 0x11, 900), annex_b(codec, 0x22, 900));
        let (p1, p2) = (packets(&mut tx, codec, 1, &f1), packets(&mut tx, codec, 2, &f2));
        assert!(p1.len() >= 5);

        let reversed = feed(&mut VideoRtpReceiver::new(), p1.iter().rev());
        assert_eq!(reversed.len(), 1);
        assert_eq!(reversed[0].annex_b, f1);

        // The tail of frame 1 arrives behind the head of frame 2.
        let tail = p1.len() - 1;
        let order = p1[..tail]
            .iter()
            .chain(&p2[..2])
            .chain(&p1[tail..])
            .chain(&p2[2..]);
        let frames = feed(&mut VideoRtpReceiver::new(), order);
        let got: Vec<_> = frames.iter().map(|f| f.annex_b.clone()).collect();
        assert_eq!(got, [f1, f2]);
    }
}

#[test]
fn video_frame_with_a_lost_packet_is_dropped_and_the_next_one_decodes() {
    for codec in [VideoCodec::H264, VideoCodec::Hevc] {
        let count = packets(
            &mut VideoRtpSender::new(SSRC, 200),
            codec,
            1,
            &annex_b(codec, 0x11, 900),
        )
        .len();
        for lost in 0..count {
            let mut tx = VideoRtpSender::new(SSRC, 200);
            let mut rx = VideoRtpReceiver::new();
            let mut p1 = packets(&mut tx, codec, 1, &annex_b(codec, 0x11, 900));
            p1.remove(lost);
            assert!(feed(&mut rx, &p1).is_empty(), "{codec:?} lost {lost}");
            for ts in 2..12u32 {
                let frame = annex_b(codec, ts as u8, 900);
                let got = feed(&mut rx, &packets(&mut tx, codec, ts, &frame));
                assert_eq!(got.len(), 1, "{codec:?} lost {lost} ts {ts}");
                assert_eq!(got[0].annex_b, frame);
            }
        }
    }
}

#[test]
fn video_parameter_sets_are_not_lost_when_the_head_packet_is_reordered() {
    let desc = AppleImageDescription::new_h264(
        640,
        480,
        vec![vec![0x67, 0x42, 0xe0, 0x1f, 1]],
        vec![vec![0x68, 0xce, 0x3c, 0x80]],
    )
    .unwrap();
    let mut tx = VideoRtpSender::new(SSRC, 200);
    let mut slice = vec![0, 0, 0, 1, 0x65];
    slice.resize(190, 0x33);
    let pkts = tx
        .build_frame_packets(
            VideoCodec::H264,
            1,
            true,
            &slice,
            Some(&desc),
            None,
            VideoRotation::Deg0,
            CameraStatus::Front,
        )
        .unwrap();
    assert_eq!(pkts.len(), 2);
    let frames = feed(&mut VideoRtpReceiver::new(), pkts.iter().rev());
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].image_description, Some(desc));
}

#[test]
fn video_reassembly_crosses_the_sequence_number_wrap() {
    let mut tx = VideoRtpSender::new(SSRC, 200);
    let mut rx = VideoRtpReceiver::new();
    let frame = annex_b(VideoCodec::H264, 0x44, 900);
    let mut delivered = 0u32;
    // Enough frames to push the 16-bit sequence number through zero.
    for ts in 1..=14_000u32 {
        delivered += feed(&mut rx, &packets(&mut tx, VideoCodec::H264, ts, &frame)).len() as u32;
    }
    assert_eq!(delivered, 14_000);
}

#[test]
fn video_padding_and_fec_parity_do_not_corrupt_frames() {
    let nal = |fill: u8| vec![0x41, fill, fill, fill];
    let expected = |fill: u8| annex_b(VideoCodec::H264, fill, 3);
    let mut rx = VideoRtpReceiver::new();

    let first = build_rtp_packet(PT_H264, true, 1, 10, SSRC, None, &nal(1));
    assert_eq!(rx.process_rtp(&first).unwrap().unwrap().annex_b, expected(1));

    // Padding-only packet.
    let mut padding = build_rtp_packet(PT_H264, false, 2, 10, SSRC, None, &[0, 0, 0, 4]);
    padding[0] |= 0x20;
    assert_eq!(rx.process_rtp(&padding).unwrap(), None);

    // Reed-Solomon parity packet for the same stream.
    let ext = FtVideoControlData {
        fec_header: Some(FecPacketHeader {
            base_seq: 1,
            source_count: 1,
            parity_count: 1,
            index: 1,
        }),
        ..Default::default()
    }
    .encode_rtp_extension_bytes();
    let parity = build_rtp_packet(
        PT_H264,
        false,
        3,
        10,
        SSRC,
        Some((FT_VIDEO_CONTROL_EXT_PROFILE, &ext)),
        &[0xa5; 32],
    );
    assert_eq!(rx.process_rtp(&parity).unwrap(), None);

    let next = build_rtp_packet(PT_H264, true, 4, 20, SSRC, None, &nal(2));
    assert_eq!(rx.process_rtp(&next).unwrap().unwrap().annex_b, expected(2));
}

#[test]
fn video_incomplete_frames_cannot_accumulate() {
    let mut rx = VideoRtpReceiver::new();
    // Endless frames that never complete, then a flood inside one frame.
    for i in 0..5_000u32 {
        let p = build_rtp_packet(PT_HEVC, false, i as u16, i, SSRC, None, &[2, 1, 0]);
        assert!(rx.process_rtp(&p).unwrap().is_none());
    }
    let mut limited = false;
    for i in 0..5_000u32 {
        let p = build_rtp_packet(PT_HEVC, false, i as u16, 9_999, SSRC, None, &[2, 1, 0]);
        limited |= rx.process_rtp(&p).is_err();
    }
    assert!(limited);
}

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

const UUID_A: [u8; 16] = [0xaa; 16];
const UUID_B: [u8; 16] = [0xbb; 16];

fn session_pair() -> (FaceTimeMediaSession, FaceTimeMediaSession) {
    let cfg = |uuid, id| {
        let mut c = FaceTimeSessionConfig::new("group", b"session".to_vec(), uuid, id);
        c.audio_only = false;
        c.call_mode = CallMode::OneToOne;
        c
    };
    FaceTimeMediaSession::start_loopback_pair(cfg(UUID_A, 1), cfg(UUID_B, 2)).unwrap()
}

fn install(peer_id: i64, uuid: [u8; 16], ssrcs: (u32, u32), mkm: &MkmMaterial) -> MediaCommand {
    MediaCommand::InstallPeerMediaKey {
        participant_id: peer_id,
        audio_ssrc: ssrcs.0,
        video_ssrc: ssrcs.1,
        mkm: mkm.mkm,
        mks: mkm.mks,
        mki: mkm.short_mki(),
        peer_avc_uuid: uuid,
    }
}

fn install_from(peer_id: i64, uuid: [u8; 16], peer: &FaceTimeMediaSession) -> MediaCommand {
    install(
        peer_id,
        uuid,
        (peer.audio_ssrc(), peer.video_ssrc()),
        peer.local_mkm(),
    )
}

fn audio(timestamp: u32, data: &[u8]) -> MediaCommand {
    MediaCommand::SendAudioFrame {
        payload_type: PT_AAC_ELD_24KHZ,
        timestamp,
        data: data.to_vec(),
        control_data: None,
    }
}

/// Wait until every earlier command has been processed.
fn sync(s: &FaceTimeMediaSession) {
    s.send(MediaCommand::RequestStats).unwrap();
    expect(s, |e| matches!(e, MediaEvent::Stats(_)));
}

/// Next event accepted by `want`; any `Error` on the way fails the test.
fn expect(s: &FaceTimeMediaSession, want: impl Fn(&MediaEvent) -> bool) -> MediaEvent {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let ev = s
            .event_receiver()
            .recv_deadline(deadline)
            .expect("expected event did not arrive");
        if want(&ev) {
            return ev;
        }
        assert!(!matches!(ev, MediaEvent::Error(_)), "unexpected {ev:?}");
    }
}

fn expect_audio(s: &FaceTimeMediaSession, data: &[u8]) {
    let ev = expect(s, |e| matches!(e, MediaEvent::AudioFrame { .. }));
    assert!(matches!(ev, MediaEvent::AudioFrame { data: d, .. } if d == data));
}

#[test]
fn session_reinstalling_a_peer_key_does_not_restart_the_sframe_counter() {
    let (a, b) = session_pair();
    a.send(install_from(2, UUID_B, &b)).unwrap();
    b.send(install_from(1, UUID_A, &a)).unwrap();
    sync(&b);
    for stream_id in 1..=3 {
        a.send(MediaCommand::RequestKeyFrame {
            peer_participant_id: 2,
            ssrc: b.video_ssrc(),
            stream_id,
        })
        .unwrap();
        let ev = expect(&b, |e| matches!(e, MediaEvent::KeyFrameRequested { .. }));
        assert!(matches!(ev, MediaEvent::KeyFrameRequested { stream_id: s, .. } if s == stream_id));
        a.send(install_from(2, UUID_B, &b)).unwrap();
    }
}

#[test]
fn session_follows_a_peer_that_returns_with_new_ssrcs() {
    let (a, b) = session_pair();
    b.send(install(1, UUID_A, (0x111, 0x222), a.local_mkm())).unwrap();
    b.send(install_from(1, UUID_A, &a)).unwrap();
    sync(&b);
    a.send(audio(480, b"after-rejoin")).unwrap();
    expect_audio(&b, b"after-rejoin");
}

#[test]
fn session_one_sided_mode_switch_keeps_audio_flowing() {
    let (a, b) = session_pair();
    a.send(install_from(2, UUID_B, &b)).unwrap();
    b.send(install_from(1, UUID_A, &a)).unwrap();
    sync(&b);
    a.send(audio(480, b"before")).unwrap();
    expect_audio(&b, b"before");

    // B switches first; A is still sending 1:1 packets until it follows.
    b.send(MediaCommand::SetCallMode(CallMode::Group)).unwrap();
    sync(&b);
    // Several packets: read as a Group trailer, a 1:1 tag looks harmless about half the time.
    for i in 2..18u32 {
        a.send(audio(i * 480, b"in-flight")).unwrap();
        expect_audio(&b, b"in-flight");
        // Restating the mode must not discard the grace period.
        b.send(MediaCommand::SetCallMode(CallMode::Group)).unwrap();
        sync(&b);
    }
    a.send(MediaCommand::SetCallMode(CallMode::Group)).unwrap();
    a.send(audio(18 * 480, b"group")).unwrap();
    expect_audio(&b, b"group");
}

#[test]
fn session_shutdown_is_prompt_while_the_relay_never_answers() {
    use enclave_facetime::quickrelay::QuickRelayConfig;
    // A bound socket that never replies: packets vanish without an ICMP error.
    let black_hole = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut cfg = FaceTimeSessionConfig::new("group", b"session".to_vec(), UUID_A, 1);
    cfg.relay = Some(QuickRelayConfig::new(
        black_hole.local_addr().unwrap(),
        vec![1; 20],
        vec![2; 16],
        vec![3; 16],
        b"session".to_vec(),
        1,
    ));
    let session = FaceTimeMediaSession::start(cfg).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    let started = Instant::now();
    let events = session.event_receiver().clone();
    session.shutdown();
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "shutdown took {:?}",
        started.elapsed()
    );
    assert!(matches!(
        events.try_iter().last(),
        Some(MediaEvent::Disconnected { .. })
    ));
}

#[test]
fn stacked_qr_message_rejects_truncated_tail_atomically() {
    use enclave_facetime::qr_message::{QrMessage, QrMessageHeader};

    let hdr = QrMessageHeader {
        stacked: true,
        ..Default::default()
    };
    // First sub-packet is valid ([0, 3, 1, 2, 3]), second declares 10 bytes but only has 2.
    let truncated = QrMessage::new(hdr.clone(), vec![0, 3, 1, 2, 3, 0, 10, 0xaa, 0xbb]);
    assert!(matches!(
        truncated.unpack_packets(),
        Err(FaceTimeError::PacketTooShort { .. })
    ));

    // Trailing single byte (truncated length prefix) must also fail cleanly.
    let odd_tail = QrMessage::new(hdr, vec![0, 2, 0x11, 0x22, 0x00]);
    assert!(matches!(
        odd_tail.unpack_packets(),
        Err(FaceTimeError::MalformedPacket(_))
    ));
}

#[test]
fn srtp_group_mode_bounds_ssrc_tracking_table() {
    let c = cipher(AppleSrtpProfile::Aes128CmMkiNoAuth, 9);
    let mut rx = SrtpContext::with_cipher(Arc::clone(&c), true);
    rx.register_mki_cipher(MKI, Arc::clone(&c));

    for ssrc in 1..=1024u32 {
        let plain = build_rtp_packet(PT_AAC_ELD_24KHZ, false, 1, 480, ssrc, None, b"ok");
        let hdr = parse_rtp_header(&plain).unwrap();
        let wire = c.encrypt_rtp(&plain, &hdr, 0, MKI).unwrap();
        rx.decrypt_rtp(&wire).unwrap();
    }

    // The 1025th distinct SSRC must be rejected cleanly instead of growing unboundedly.
    let plain = build_rtp_packet(PT_AAC_ELD_24KHZ, false, 1, 480, 1025, None, b"overflow");
    let hdr = parse_rtp_header(&plain).unwrap();
    let wire = c.encrypt_rtp(&plain, &hdr, 0, MKI).unwrap();
    assert!(rx.decrypt_rtp(&wire).is_err());
}

#[test]
fn sframe_authenticates_before_replay_check() {
    use enclave_facetime::sframe::SFrameContext;

    let mkm = [0x33u8; 32];
    let mks = [0x44u8; 16];
    let mut tx = SFrameContext::from_mkm(&mkm, &mks, &UUID_A, &UUID_B, false).unwrap();
    let mut rx = SFrameContext::from_mkm(&mkm, &mks, &UUID_A, &UUID_B, true).unwrap();

    let valid = tx.encrypt(b"hello", &[]).unwrap();
    let (_, pt) = rx.decrypt(&valid, &[]).unwrap();
    assert_eq!(pt, b"hello");

    // Genuine replay returns ReplayDetected.
    assert!(matches!(
        rx.decrypt(&valid, &[]),
        Err(FaceTimeError::ReplayDetected(_))
    ));

    // Forged tag on the same replayed counter must fail authentication FIRST, never leak replay state.
    let mut forged = valid.clone();
    *forged.last_mut().unwrap() ^= 0xff;
    assert!(matches!(
        rx.decrypt(&forged, &[]),
        Err(FaceTimeError::AuthenticationFailed)
    ));
}

#[test]
fn video_fua_and_hevc_fu_reject_oversized_reassembly_without_oom() {
    use enclave_facetime::rtp_video::{H264RtpDepacketizer, HevcRtpDepacketizer};

    // H.264 FU-A: start fragment + continuations exceeding 4 MiB cap.
    let mut h264 = H264RtpDepacketizer::default();
    let mut start = vec![0x60 | 28, 0x80 | 5];
    start.resize(65_536, 0xaa);
    assert!(h264.depacketize(&start).unwrap().is_empty());
    let mut cont = vec![0x60 | 28, 0x05];
    cont.resize(65_536, 0xbb);
    let mut hit_err = false;
    for _ in 0..80 {
        if h264.depacketize(&cont).is_err() {
            hit_err = true;
            break;
        }
    }
    assert!(hit_err, "H.264 FU-A must reject >4 MiB reassembly");
    // Must recover cleanly for subsequent valid single NALs.
    assert_eq!(h264.depacketize(&[0x41, 1, 2]).unwrap(), [0, 0, 0, 1, 0x41, 1, 2]);

    // HEVC FU: start fragment + continuations exceeding 4 MiB cap.
    let mut hevc = HevcRtpDepacketizer::default();
    let mut h_start = vec![(49 << 1), 0x01, 0x80 | 19];
    h_start.resize(65_536, 0xcc);
    assert!(hevc.depacketize(&h_start).unwrap().is_empty());
    let mut h_cont = vec![(49 << 1), 0x01, 19];
    h_cont.resize(65_536, 0xdd);
    let mut h_hit_err = false;
    for _ in 0..80 {
        if hevc.depacketize(&h_cont).is_err() {
            h_hit_err = true;
            break;
        }
    }
    assert!(h_hit_err, "HEVC FU must reject >4 MiB reassembly");
    assert_eq!(
        hevc.depacketize(&[0x02, 0x01, 9, 8]).unwrap(),
        [0, 0, 0, 1, 0x02, 0x01, 9, 8]
    );
}

#[test]
fn video_unprefixed_image_description_roundtrips_for_h264_and_hevc() {
    use enclave_facetime::rtp_video::{
        AvFeatureFooter, avfeature_tags, split_annex_b_nals,
    };

    let h264_desc = AppleImageDescription::new_h264(
        1280,
        720,
        vec![vec![0x67, 0x42, 0xe0, 0x1f, 0xda, 0x05]],
        vec![vec![0x68, 0xce, 0x3c, 0x80]],
    )
    .unwrap();
    let raw_h264_desc = h264_desc.encode();
    // Raw ImageDescription contains internal `00 00 00 01` (data_ref_index = 1); split_annex_b_nals
    // must keep it intact as one slice.
    assert_eq!(split_annex_b_nals(&raw_h264_desc), vec![raw_h264_desc.as_slice()]);

    let hevc_desc = AppleImageDescription::new_hevc(
        1280,
        720,
        vec![vec![0x40, 0x01, 0x0c, 0x01]],
        vec![vec![0x42, 0x01, 0x01, 0x01]],
        vec![vec![0x44, 0x01, 0xc1, 0x73]],
    );
    let raw_hevc_desc = hevc_desc.encode();
    assert_eq!(split_annex_b_nals(&raw_hevc_desc), vec![raw_hevc_desc.as_slice()]);

    let footer = AvFeatureFooter::new()
        .with_entry(avfeature_tags::RVRA1, [0x00, 0x00, 0x01, 0x7f])
        .with_entry(avfeature_tags::VRAE, b"studio");

    for (codec, desc, idr) in [
        (VideoCodec::H264, h264_desc, annex_b(VideoCodec::H264, 0x5a, 2400)),
        (VideoCodec::Hevc, hevc_desc, annex_b(VideoCodec::Hevc, 0x6b, 2400)),
    ] {
        let mut tx = VideoRtpSender::new(SSRC, 1120);
        let mut rx = VideoRtpReceiver::new();
        let pkts = tx
            .build_frame_packets(
                codec,
                800,
                true,
                &idr,
                Some(&desc),
                Some(&footer),
                VideoRotation::Deg90,
                CameraStatus::Front,
            )
            .unwrap();
        let got = feed(&mut rx, &pkts);
        assert_eq!(got.len(), 1, "{codec:?}");
        assert!(got[0].is_keyframe);
        assert_eq!(got[0].image_description.as_ref(), Some(&desc));
        assert_eq!(got[0].av_features.as_ref(), Some(&footer));
        let mut expected_annex_b = desc.to_annex_b_parameter_sets();
        expected_annex_b.extend_from_slice(&idr);
        assert_eq!(got[0].annex_b, expected_annex_b);
    }

    // Compound fragmented unit: `[ImageDescription][00 00 00 01][IDR]` sent over FU-A (H.264)
    // and FU (HEVC) must recover BOTH parameter sets AND the trailing IDR slice.
    let compound_h264 = {
        let mut v = raw_h264_desc.clone();
        v.extend_from_slice(&annex_b(VideoCodec::H264, 0x3e, 32));
        v
    };
    let f_nri = compound_h264[0] & 0xe0;
    let nal_type = compound_h264[0] & 0x1f;
    let split = 40usize;
    let mut fua_1 = vec![f_nri | 28, 0x80 | nal_type];
    fua_1.extend_from_slice(&compound_h264[1..split]);
    let mut fua_2 = vec![f_nri | 28, 0x40 | nal_type];
    fua_2.extend_from_slice(&compound_h264[split..]);
    let mut rx_h264 = VideoRtpReceiver::new();
    let p1 = build_rtp_packet(PT_H264, false, 1, 800, SSRC, None, &fua_1);
    let p2 = build_rtp_packet(PT_H264, true, 2, 800, SSRC, None, &fua_2);
    assert!(rx_h264.process_rtp(&p1).unwrap().is_none());
    let f_h264 = rx_h264.process_rtp(&p2).unwrap().unwrap();
    assert!(f_h264.is_keyframe);
    assert!(f_h264.image_description.is_some());
    assert!(f_h264.annex_b.ends_with(&annex_b(VideoCodec::H264, 0x3e, 32)));

    let compound_hevc = {
        let mut v = raw_hevc_desc.clone();
        v.extend_from_slice(&annex_b(VideoCodec::Hevc, 0x4f, 32));
        v
    };
    let orig_hdr = u16::from_be_bytes([compound_hevc[0], compound_hevc[1]]);
    let orig_type = ((orig_hdr >> 9) & 0x3f) as u8;
    let fu_hdr_be = ((orig_hdr & 0x81ff) | (49u16 << 9)).to_be_bytes();
    let mut fu_1 = vec![fu_hdr_be[0], fu_hdr_be[1], 0x80 | orig_type];
    fu_1.extend_from_slice(&compound_hevc[2..split]);
    let mut fu_2 = vec![fu_hdr_be[0], fu_hdr_be[1], 0x40 | orig_type];
    fu_2.extend_from_slice(&compound_hevc[split..]);
    let mut rx_hevc = VideoRtpReceiver::new();
    let q1 = build_rtp_packet(PT_HEVC, false, 1, 800, SSRC, None, &fu_1);
    let q2 = build_rtp_packet(PT_HEVC, true, 2, 800, SSRC, None, &fu_2);
    assert!(rx_hevc.process_rtp(&q1).unwrap().is_none());
    let f_hevc = rx_hevc.process_rtp(&q2).unwrap().unwrap();
    assert!(f_hevc.is_keyframe);
    assert!(f_hevc.image_description.is_some());
    assert!(f_hevc.annex_b.ends_with(&annex_b(VideoCodec::Hevc, 0x4f, 32)));
}

#[test]
fn audio_malformed_red_and_subframes_never_panic_or_poison_dedup() {
    use enclave_facetime::rtp_audio::PT_RED;

    let mut rx = AudioRtpReceiver::new(true);

    // Truncated RED headers and oversized block lengths must fail without panicking.
    for bad_red in [
        vec![],
        vec![0x80 | PT_AAC_ELD_24KHZ, 0x00],
        vec![0x80 | PT_AAC_ELD_24KHZ, 0x00, 0x00, 0x20, PT_AAC_ELD_24KHZ, 1, 2],
    ] {
        let pkt = build_rtp_packet(PT_RED, false, 1, 480, SSRC, None, &bad_red);
        assert!(rx.process_rtp(&pkt).is_err());
    }

    // A RED block with malformed length-prefixed sub-frame (len=0) must fail AND not mark its
    // timestamp as seen, so a valid copy at the same timestamp still decodes.
    let bad_sub = vec![PT_AAC_ELD_24KHZ, 0x00];
    let bad_pkt = build_rtp_packet(PT_RED, false, 2, 960, SSRC, None, &bad_sub);
    assert!(rx.process_rtp(&bad_pkt).is_err());

    let good_sub = vec![PT_AAC_ELD_24KHZ, 0x03, 0x11, 0x22, 0x33];
    let good_pkt = build_rtp_packet(PT_RED, false, 3, 960, SSRC, None, &good_sub);
    let dec = rx.process_rtp(&good_pkt).unwrap();
    assert_eq!(dec.frames.len(), 1);
    assert_eq!(dec.frames[0].data, [0x11, 0x22, 0x33]);
}

#[test]
fn session_loopback_end_to_end_audio_video_control_and_clean_teardown() {
    use enclave_facetime::rtp_video::{AvFeatureFooter, avfeature_tags};

    let desc = AppleImageDescription::new_h264(
        640,
        480,
        vec![vec![0x67, 0x42, 0xe0, 0x1f, 0x01]],
        vec![vec![0x68, 0xce, 0x3c, 0x80]],
    )
    .unwrap();
    let footer = AvFeatureFooter::new().with_entry(avfeature_tags::VRAE, b"clean");

    for _round in 0..3 {
        let mut cfg_a = FaceTimeSessionConfig::new("g", b"s".to_vec(), UUID_A, 1);
        cfg_a.audio_only = false;
        let mut cfg_b = FaceTimeSessionConfig::new("g", b"s".to_vec(), UUID_B, 2);
        cfg_b.audio_only = false;

        let (a, b) = FaceTimeMediaSession::start_loopback_pair(cfg_a, cfg_b).unwrap();
        a.send(install_from(2, UUID_B, &b)).unwrap();
        b.send(install_from(1, UUID_A, &a)).unwrap();
        sync(&a);
        sync(&b);

        // 1. Audio over zero-copy session path
        a.send(audio(480, b"audio-zc")).unwrap();
        expect_audio(&b, b"audio-zc");

        // 2. Video IDR with ImageDescription + AvFeatureFooter over zero-copy session path
        let idr = annex_b(VideoCodec::H264, 0x7c, 4096);
        a.send(MediaCommand::SendVideoFrame {
            codec: VideoCodec::H264,
            timestamp: 800,
            is_keyframe: true,
            annex_b: idr.clone(),
            image_description: Some(desc.clone()),
            av_footer: Some(footer.clone()),
            rotation: VideoRotation::Deg90,
            camera_status: CameraStatus::Front,
        })
        .unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut got_video = false;
        while Instant::now() < deadline {
            match b.event_receiver().recv_timeout(Duration::from_secs(1)).unwrap() {
                MediaEvent::VideoFrame {
                    is_keyframe,
                    image_description,
                    av_features,
                    rotation,
                    annex_b: received_annex_b,
                    ..
                } => {
                    assert!(is_keyframe);
                    assert_eq!(image_description.as_ref(), Some(&desc));
                    assert_eq!(av_features.as_ref(), Some(&footer));
                    assert_eq!(rotation, VideoRotation::Deg90);
                    let mut expected = desc.to_annex_b_parameter_sets();
                    expected.extend_from_slice(&idr);
                    assert_eq!(received_annex_b, expected);
                    got_video = true;
                    break;
                }
                MediaEvent::Error(e) => panic!("unexpected video error: {e}"),
                _ => {}
            }
        }
        assert!(got_video, "must receive reassembled video frame");

        // 3. Control message over SFrame zero-alloc hint path
        a.send(MediaCommand::SetAudioMuted(true)).unwrap();
        let mut got_ctrl = false;
        while Instant::now() < deadline {
            match b.event_receiver().recv_timeout(Duration::from_secs(1)).unwrap() {
                MediaEvent::ControlMessage { participant_id, .. } => {
                    assert_eq!(participant_id, 1);
                    got_ctrl = true;
                    break;
                }
                MediaEvent::Error(e) => panic!("unexpected control error: {e}"),
                _ => {}
            }
        }
        assert!(got_ctrl, "must receive SFrame control message");

        a.shutdown();
        b.shutdown();
    }
}
