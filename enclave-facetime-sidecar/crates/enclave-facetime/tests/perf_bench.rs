//! Release microbenchmarks and allocation counters for `enclave-facetime` hot paths.
//!
//! Run with:
//! `cargo test --release -p enclave-facetime --test perf_bench -- --ignored --nocapture --test-threads=1`

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use enclave_facetime::keys::QuickRelayKeys;
use enclave_facetime::proto::qr::{
    IdsqrProtoErrorIndication, IdsqrProtoH3Message, idsqr_proto_h3_message::Inner,
};
use enclave_facetime::qr_message::{
    IndicationStreamDecoder, QrMessage, QrMessageHeader, encode_indication_frame,
};
use enclave_facetime::rtp_audio::{
    AudioRtpReceiver, AudioRtpSender, FtAudioControlData, PT_AAC_ELD_24KHZ,
};
use enclave_facetime::rtp_video::{
    AppleImageDescription, AvFeatureFooter, CameraStatus, Gf16RsFec, VideoCodec, VideoRotation,
    VideoRtpReceiver, VideoRtpSender, avfeature_tags,
};
use enclave_facetime::session::{
    CallMode, FaceTimeMediaSession, FaceTimeSessionConfig, MediaCommand, MediaEvent,
    VIDEO_RTP_PAYLOAD_MTU,
};
use enclave_facetime::sframe::SFrameContext;
use enclave_facetime::srtp::{AppleSrtpProfile, SrtpContext, build_rtp_packet};

struct CountingAlloc;

static ALLOC_COUNT: AtomicU64 = AtomicU64::new(0);
static ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(new_size as u64, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

fn reset_allocs() {
    ALLOC_COUNT.store(0, Ordering::SeqCst);
    ALLOC_BYTES.store(0, Ordering::SeqCst);
}

fn read_allocs() -> (u64, u64) {
    (
        ALLOC_COUNT.load(Ordering::SeqCst),
        ALLOC_BYTES.load(Ordering::SeqCst),
    )
}

#[test]
#[ignore]
fn bench_enclave_facetime_hot_paths() {
    println!("=== enclave-facetime hot-path microbenchmarks ===");

    // 1. SRTP encrypt + decrypt roundtrip across all 3 Apple profiles
    let key = [0x42u8; 16];
    let salt = [0x24u8; 14];
    let ssrc = 0x1122_3344u32;
    let mki = [0x01, 0x02];

    for (label, profile, payload_len, iters) in [
        ("srtp_1to1_audio_120B", AppleSrtpProfile::Aes128CmHmacSha2mki32, 120usize, 100_000u64),
        ("srtp_1to1_video_1100B", AppleSrtpProfile::Aes128CmHmacSha2mki80, 1100usize, 50_000u64),
        ("srtp_group_video_1100B", AppleSrtpProfile::Aes128CmMkiNoAuth, 1100usize, 100_000u64),
    ] {
        let mut tx = SrtpContext::new(profile, &key, &salt, false);
        let mut rx = SrtpContext::new(profile, &key, &salt, true);
        let payload = vec![0xab; payload_len];
        let mut template = build_rtp_packet(104, false, 0, 0, ssrc, None, &payload);

        reset_allocs();
        let t0 = Instant::now();
        for i in 0..iters {
            let seq = (i as u16).wrapping_add(1);
            template[2..4].copy_from_slice(&seq.to_be_bytes());
            let enc = tx.encrypt_rtp(black_box(&template), mki).unwrap();
            let dec = rx.decrypt_rtp(black_box(&enc)).unwrap();
            black_box(dec.len());
        }
        let dt = t0.elapsed();
        let (allocs, bytes) = read_allocs();
        let ns_op = dt.as_nanos() as f64 / iters as f64;
        let kpps = iters as f64 / dt.as_secs_f64() / 1000.0;
        println!(
            "{label:32}: {ns_op:7.1} ns/rt ({kpps:7.1} kpps) | allocs/op={:.2} bytes/op={:.0}",
            allocs as f64 / iters as f64,
            bytes as f64 / iters as f64
        );
    }

    // 2. SFrame control encrypt + decrypt
    {
        let mkm = [0x11u8; 32];
        let mks = [0x22u8; 16];
        let mut tx = SFrameContext::from_mkm(&mkm, &mks, &[1; 16], &[2; 16], false).unwrap();
        let mut rx = SFrameContext::from_mkm(&mkm, &mks, &[1; 16], &[2; 16], true).unwrap();
        let msg = [0x5au8; 64];
        let iters = 100_000u64;
        reset_allocs();
        let t0 = Instant::now();
        for _ in 0..iters {
            let enc = tx.encrypt(black_box(&msg), &[]).unwrap();
            let (_, dec) = rx.decrypt(black_box(&enc), &[]).unwrap();
            black_box(dec.len());
        }
        let dt = t0.elapsed();
        let (allocs, bytes) = read_allocs();
        let ns_op = dt.as_nanos() as f64 / iters as f64;
        println!(
            "{:32}: {ns_op:7.1} ns/rt | allocs/op={:.2} bytes/op={:.0}",
            "sframe_enc_dec_64B",
            allocs as f64 / iters as f64,
            bytes as f64 / iters as f64
        );
    }

    // 3. QR HBH AES-256-GCM encrypt + decrypt
    {
        let client_keys = QuickRelayKeys::derive(&[0xaa; 20], [0xbb; 12], b"tok", b"rid", 7).unwrap();
        let mut server_keys = client_keys.clone();
        server_keys.hbh_rx_key = client_keys.hbh_tx_key;
        let msg = QrMessage::new(
            QrMessageHeader {
                participant_id: Some(99),
                primary_stream_id: Some(2001),
                ..Default::default()
            },
            vec![0x77; 128],
        );
        let iters = 50_000u64;
        reset_allocs();
        let t0 = Instant::now();
        for i in 0..iters {
            let mut nonce = [0u8; 12];
            nonce[4..12].copy_from_slice(&i.to_be_bytes());
            let enc = msg.encrypt_hbh(&client_keys, nonce).unwrap();
            let dec = enc.decrypt_hbh(&server_keys).unwrap();
            black_box(dec.payload.len());
        }
        let dt = t0.elapsed();
        let (allocs, bytes) = read_allocs();
        let ns_op = dt.as_nanos() as f64 / iters as f64;
        println!(
            "{:32}: {ns_op:7.1} ns/rt | allocs/op={:.2} bytes/op={:.0}",
            "qr_hbh_enc_dec_128B",
            allocs as f64 / iters as f64,
            bytes as f64 / iters as f64
        );
    }

    // 4. Audio RTP sender + receiver (RED + length prefix + FTAudioControlData)
    {
        let mut tx = AudioRtpSender::new(ssrc, true, true);
        let mut rx = AudioRtpReceiver::new(true);
        let ctrl = FtAudioControlData {
            voice_activity: true,
            red_active: true,
            audio_level_dbov: 20,
            owd_ms: 15,
            ..Default::default()
        };
        let frame = [0x33u8; 80];
        // Warmup RED history
        for i in 0..4u32 {
            let pkt = tx.build_packet(PT_AAC_ELD_24KHZ, i * 480, &frame, Some(&ctrl)).unwrap();
            let _ = rx.process_rtp(&pkt).unwrap();
        }
        let iters = 100_000u64;
        reset_allocs();
        let t0 = Instant::now();
        for i in 4..(4 + iters) {
            let pkt = tx
                .build_packet(PT_AAC_ELD_24KHZ, (i as u32).wrapping_mul(480), black_box(&frame), Some(&ctrl))
                .unwrap();
            let dec = rx.process_rtp(black_box(&pkt)).unwrap();
            black_box(dec.frames.len());
        }
        let dt = t0.elapsed();
        let (allocs, bytes) = read_allocs();
        let ns_op = dt.as_nanos() as f64 / iters as f64;
        println!(
            "{:32}: {ns_op:7.1} ns/pkt | allocs/op={:.2} bytes/op={:.0}",
            "audio_rtp_red_tx_rx_80B",
            allocs as f64 / iters as f64,
            bytes as f64 / iters as f64
        );
    }

    // 5. Video RTP sender + receiver (H.264 24 KiB P-frame + 32 KiB IDR with ImageDesc+AVFeature)
    {
        let mut tx = VideoRtpSender::new(ssrc, VIDEO_RTP_PAYLOAD_MTU);
        let mut rx = VideoRtpReceiver::new();
        let mut p_frame = vec![0, 0, 0, 1, 0x41];
        for i in 0..24_000usize {
            p_frame.push(((i * 37) & 0xfe | 1) as u8);
        }
        let iters = 5_000u64;
        reset_allocs();
        let t0 = Instant::now();
        for i in 1..=iters {
            let pkts = tx
                .build_frame_packets(
                    VideoCodec::H264,
                    (i as u32).wrapping_mul(800),
                    false,
                    black_box(&p_frame),
                    None,
                    None,
                    VideoRotation::Deg0,
                    CameraStatus::Front,
                )
                .unwrap();
            for p in &pkts {
                if let Some(f) = rx.process_rtp(black_box(p)).unwrap() {
                    black_box(f.annex_b.len());
                }
            }
        }
        let dt = t0.elapsed();
        let (allocs, bytes) = read_allocs();
        let us_frame = dt.as_secs_f64() * 1e6 / iters as f64;
        println!(
            "{:32}: {us_frame:7.1} us/frame | allocs/frame={:.1} bytes/frame={:.0}",
            "video_h264_24k_pframe_tx_rx",
            allocs as f64 / iters as f64,
            bytes as f64 / iters as f64
        );
    }

    {
        let mut tx = VideoRtpSender::new(ssrc, VIDEO_RTP_PAYLOAD_MTU);
        let mut rx = VideoRtpReceiver::new();
        let sps = vec![0x67, 0x42, 0xe0, 0x1f, 0xda, 0x05];
        let pps = vec![0x68, 0xce, 0x3c, 0x80];
        let desc = AppleImageDescription::new_h264(1280, 720, vec![sps], vec![pps]).unwrap();
        let footer = AvFeatureFooter::new()
            .with_entry(avfeature_tags::RVRA1, [0x00, 0x00, 0x01, 0x7f])
            .with_entry(avfeature_tags::VRAE, b"portrait");
        let mut idr = vec![0, 0, 0, 1, 0x65];
        for i in 0..32_000usize {
            idr.push(((i * 53) & 0xfe | 1) as u8);
        }
        let iters = 2_000u64;
        reset_allocs();
        let t0 = Instant::now();
        for i in 1..=iters {
            let pkts = tx
                .build_frame_packets(
                    VideoCodec::H264,
                    (i as u32).wrapping_mul(800),
                    true,
                    black_box(&idr),
                    Some(&desc),
                    Some(&footer),
                    VideoRotation::Deg90,
                    CameraStatus::Front,
                )
                .unwrap();
            for p in &pkts {
                if let Some(f) = rx.process_rtp(black_box(p)).unwrap() {
                    black_box(f.annex_b.len());
                }
            }
        }
        let dt = t0.elapsed();
        let (allocs, bytes) = read_allocs();
        let us_frame = dt.as_secs_f64() * 1e6 / iters as f64;
        println!(
            "{:32}: {us_frame:7.1} us/frame | allocs/frame={:.1} bytes/frame={:.0}",
            "video_h264_32k_idr_full_tx_rx",
            allocs as f64 / iters as f64,
            bytes as f64 / iters as f64
        );
    }

    // 6. GF(16) Reed-Solomon FEC encode + 4-loss decode (k=8, m=4, 1100B shards)
    {
        let fec = Gf16RsFec::new(8, 4).unwrap();
        let owned: Vec<Vec<u8>> = (0..8u8)
            .map(|i| (0..1100usize).map(|j| ((j * 17 + i as usize * 31) & 0xff) as u8).collect())
            .collect();
        let refs: Vec<&[u8]> = owned.iter().map(|v| v.as_slice()).collect();
        let iters = 10_000u64;
        reset_allocs();
        let t0 = Instant::now();
        for _ in 0..iters {
            let parities = fec.encode(black_box(&refs)).unwrap();
            let rx_shards: [(usize, &[u8]); 8] = [
                (0, &owned[0]),
                (2, &owned[2]),
                (4, &owned[4]),
                (6, &owned[6]),
                (8, &parities[0]),
                (9, &parities[1]),
                (10, &parities[2]),
                (11, &parities[3]),
            ];
            let rec = fec.decode(black_box(&rx_shards)).unwrap();
            black_box(rec.len());
        }
        let dt = t0.elapsed();
        let (allocs, bytes) = read_allocs();
        let us_blk = dt.as_secs_f64() * 1e6 / iters as f64;
        println!(
            "{:32}: {us_blk:7.2} us/block | allocs/blk={:.1} bytes/blk={:.0}",
            "gf16_fec_k8_m4_1100B_enc_dec",
            allocs as f64 / iters as f64,
            bytes as f64 / iters as f64
        );
    }

    // 7. IndicationStreamDecoder multi-frame chunk burst
    {
        let ind = IdsqrProtoH3Message {
            inner: Some(Inner::ErrorIndication(IdsqrProtoErrorIndication {
                error_code: 200,
                error_reason: "ok".into(),
                txn_id: 42,
            })),
        };
        let frame = encode_indication_frame(&ind).unwrap();
        let mut burst = Vec::with_capacity(frame.len() * 200);
        for _ in 0..200 {
            burst.extend_from_slice(&frame);
        }
        let iters = 2_000u64;
        let mut dec = IndicationStreamDecoder::new();
        reset_allocs();
        let t0 = Instant::now();
        for _ in 0..iters {
            let msgs = dec.push_chunk(black_box(&burst)).unwrap();
            black_box(msgs.len());
        }
        let dt = t0.elapsed();
        let (allocs, bytes) = read_allocs();
        let us_burst = dt.as_secs_f64() * 1e6 / iters as f64;
        println!(
            "{:32}: {us_burst:7.2} us/200-burst | allocs/burst={:.1} bytes/burst={:.0}",
            "indication_decoder_200_burst",
            allocs as f64 / iters as f64,
            bytes as f64 / iters as f64
        );
    }

    // 8. End-to-end FaceTimeMediaSession loopback throughput (audio + video)
    {
        let mut cfg_a = FaceTimeSessionConfig::new("bench-g", b"bench-s".to_vec(), [0xaa; 16], 1);
        cfg_a.audio_only = false;
        cfg_a.call_mode = CallMode::OneToOne;
        let mut cfg_b = FaceTimeSessionConfig::new("bench-g", b"bench-s".to_vec(), [0xbb; 16], 2);
        cfg_b.audio_only = false;
        cfg_b.call_mode = CallMode::OneToOne;

        let (a, b) = FaceTimeMediaSession::start_loopback_pair(cfg_a, cfg_b).unwrap();
        let _ = a.event_receiver().recv_timeout(Duration::from_secs(2)).unwrap();
        let _ = b.event_receiver().recv_timeout(Duration::from_secs(2)).unwrap();
        b.send(MediaCommand::InstallPeerMediaKey {
            participant_id: 1,
            audio_ssrc: a.audio_ssrc(),
            video_ssrc: a.video_ssrc(),
            mkm: a.local_mkm().mkm,
            mks: a.local_mkm().mks,
            mki: a.local_mkm().short_mki(),
            peer_avc_uuid: [0xaa; 16],
        })
        .unwrap();
        b.send(MediaCommand::RequestStats).unwrap();
        let _ = b.event_receiver().recv_timeout(Duration::from_secs(2)).unwrap();

        let n_audio = 5_000u32;
        let audio_payload = vec![0x55u8; 80];
        let t0 = Instant::now();
        let rx_b = b.event_receiver().clone();
        let drainer = std::thread::spawn(move || {
            let mut got = 0u32;
            while got < n_audio {
                if let Ok(MediaEvent::AudioFrame { .. }) = rx_b.recv_timeout(Duration::from_secs(5)) {
                    got += 1;
                } else {
                    break;
                }
            }
            got
        });
        for i in 1..=n_audio {
            a.send(MediaCommand::SendAudioFrame {
                payload_type: PT_AAC_ELD_24KHZ,
                timestamp: i * 480,
                data: audio_payload.clone(),
                control_data: None,
            })
            .unwrap();
            // Pace gently in batches of 100 so command queue cap (256) never drops frames
            if i % 100 == 0 {
                a.send(MediaCommand::RequestStats).unwrap();
                while !matches!(
                    a.event_receiver().recv_timeout(Duration::from_secs(5)).unwrap(),
                    MediaEvent::Stats(_)
                ) {}
            }
        }
        let received = drainer.join().unwrap();
        let dt = t0.elapsed();
        let kpps = received as f64 / dt.as_secs_f64() / 1000.0;
        println!(
            "{:32}: {:7.2} ms for {received}/{n_audio} audio frames ({kpps:6.1} kpps)",
            "session_loopback_5k_audio",
            dt.as_secs_f64() * 1000.0
        );

        a.shutdown();
        b.shutdown();
    }
}
