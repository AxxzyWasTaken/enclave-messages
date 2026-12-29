use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use enclave_facetime::keys::{
    AvcBlobEnvelope, GFT_MKM_WRAPPING_LABEL, MkmMaterial, NgmSigningKey, PreKeyPair,
    QR_HBH_KDF_LABEL, QR_QUIC_V0_LABEL, QUICKRELAY_KDF_LABEL, QuickRelayKeys, SHORT_MKI_LEN,
    SkmMaterial, decrypt_avc_blob, decrypt_hbh_with_key, derive_srtp_master_key_salt,
    encrypt_avc_blob, encrypt_avc_blob_with_nonce_and_aad, unwrap_mkm_from_peer,
    verify_qr_material, wrap_mkm_for_peer, wrap_mkm_with_ephemeral,
};
use enclave_facetime::proto::avc::{
    OneToOneEnabledState, StreamGroupKind, StreamGroupState, VcGenerateKeyFrame, VcRateControl,
    VcWindowState, VcccMessageWrapper, vccc_message_wrapper,
};
use enclave_facetime::proto::qr::{
    IdsqrProtoAllocBindRequest, IdsqrProtoAllocBindResponse, IdsqrProtoErrorIndication,
    IdsqrProtoGoAwayIndication, IdsqrProtoH3Message, IdsqrProtoMaterial, IdsqrProtoMaterialInfo,
    IdsqrProtoPeerPublishedStream, IdsqrProtoPutMaterialIndication, IdsqrProtoPutMaterialRequest,
    IdsqrProtoPutMaterialResponse, IdsqrProtoQPodConnectionId, IdsqrProtoSessionInfoIndication,
    IdsqrProtoSessionInfoRequest, IdsqrProtoSessionInfoResponse, IdsqrProtoStatsRequest,
    IdsqrProtoStatsResponse, IdsqrProtoSubscribedStream, IdsqrProtoUnAllocBindRequest,
    IdsqrProtoUnAllocBindResponse, MaterialType, QPodType, idsqr_proto_h3_message::Inner,
};
use enclave_facetime::qr_message::{
    IndicationStreamDecoder, LinkMessage, LinkMessageCommand, QrMessage, QrMessageHeader,
    STUN_BINDING_REQUEST, STUN_BINDING_RESPONSE, StunBindingMessage, TurnChannelData,
    encode_indication_frame,
};
use enclave_facetime::quickrelay::{
    QR_FACETIME_SERVICE_ID, QR_H3_USER_AGENT, QR_H3_VERSION_HEADER, build_qr_h3_request,
    build_quic_psk_config, current_ntp_timestamp, generate_qpod_cid_from_rand,
};
use enclave_facetime::rtp_audio::{
    AUDIO_CLOCK_24KHZ, AUDIO_CLOCK_48KHZ, AudioParser, AudioRtpReceiver, AudioRtpSender,
    FtAudioControlData, PT_AAC_ELD_24KHZ, PT_AAC_ELD_48KHZ, PT_CN, PT_RED, RedDepacketizer,
    RedPacketizer, depacketize_red,
};
use enclave_facetime::rtp_video::{
    ANNEXB_START_CODE, APPLE_IMAGE_DESCRIPTION_MAGIC, AppleImageDescription, AvFeatureFooter,
    CameraStatus, FecPacketHeader, FtVideoControlData, Gf16RsFec, H264RtpDepacketizer,
    H264RtpPacketizer, HevcRtpDepacketizer, HevcRtpPacketizer, PT_H264, PT_HEVC,
    VIDEO_RTP_CLOCK_RATE, VideoCodec, VideoDecoderConfig, VideoRotation, VideoRtpReceiver,
    VideoRtpSender, append_avfeature_footer, avfeature_tags, gf16_div, gf16_inv, gf16_mul,
    rbsp_escape_epb, rbsp_unescape_epb, split_annex_b_nals, strip_avfeature_footer,
};
use enclave_facetime::session::{
    CallMode, FaceTimeMediaSession, FaceTimeSessionConfig, MediaCommand, MediaEvent,
    build_default_avc_data,
};
use enclave_facetime::sframe::{
    SFRAME_AUTH_TAG_LEN, SFrameContext, SFrameHeader, SFrameKeys, VCCC_SFRAME_HEADER_BYTE,
    is_sframe_control_packet, is_vccc_sframe_packet,
};
use enclave_facetime::srtp::{
    APPLE_ROC_TRAILER_FLAG, AppleSrtpProfile, SrtpCipher, SrtpContext, aes_cm_kdf,
    build_rtp_packet, parse_rtp_header,
};
use enclave_facetime::FaceTimeError;

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use http::Method;
use prost::Message;
use sha2::Sha256;
use std::sync::Arc;

type HmacSha256 = Hmac<Sha256>;

// ============================================================================
// 1. Protobuf & Media Negotiation Tests
// ============================================================================

#[test]
fn proto_qr_h3_message_all_variants_round_trip() {
    let variants = vec![
        Inner::AllocbindRequest(IdsqrProtoAllocBindRequest {
            service_id: QR_FACETIME_SERVICE_ID,
            client_os_version: "macOS 15.0".into(),
            client_hw_version: "Mac16,5".into(),
            capabilities: 0xff,
            subscribed_streams: vec![IdsqrProtoSubscribedStream {
                wildcard_subscription: true,
                peer_participant_id: 42,
                peer_stream_ids: vec![1001, 2001],
                is_blacklisted: false,
            }],
            all_wildcard_subscription: true,
            max_concurrent_streams: 16,
            channel_binding_info: 1,
            max_embedded_stats_response_delay: 500,
            materials: vec![IdsqrProtoMaterial {
                receiver_participant_id: 0,
                sender_participant_id: 7,
                material_infos: vec![IdsqrProtoMaterialInfo {
                    material_id: vec![1, 2, 3, 4],
                    material_type: MaterialType::Prekey as i32,
                    material_content: vec![0x04; 65],
                }],
            }],
            client_qpod_cids: vec![
                IdsqrProtoQPodConnectionId {
                    pod_type: QPodType::Avc as i32,
                    connection_id: vec![0x01, 0x80, 0x11, 0x22],
                },
                IdsqrProtoQPodConnectionId {
                    pod_type: QPodType::Ids as i32,
                    connection_id: vec![0x11, 0x80, 0x33, 0x44],
                },
            ],
            session_id: vec![0xaa; 16],
            participant_id: 0xdeadbeef,
        }),
        Inner::AllocbindResponse(IdsqrProtoAllocBindResponse {
            client_address: "203.0.113.5:50000".into(),
            channel_id: 1234,
            channel_settings: vec![1, 2],
            peer_published_streams: vec![IdsqrProtoPeerPublishedStream {
                peer_participant_id: 99,
                peer_stream_ids: vec![2001],
            }],
            link_id: 7,
            materials: vec![],
            server_qpod_cids: vec![IdsqrProtoQPodConnectionId {
                pod_type: QPodType::Avc as i32,
                connection_id: vec![0x02, 0x80, 0xaa, 0xbb],
            }],
            active_participants: vec![7, 99],
            generation_counter: 1,
        }),
        Inner::PutmaterialRequest(IdsqrProtoPutMaterialRequest { materials: vec![] }),
        Inner::PutmaterialResponse(IdsqrProtoPutMaterialResponse { status: 0 }),
        Inner::PutmaterialIndication(IdsqrProtoPutMaterialIndication {
            materials: vec![],
            txn_id: 55,
        }),
        Inner::SessioninfoRequest(IdsqrProtoSessionInfoRequest {
            published_stream_ids: vec![1001, 2001],
            subscribed_streams: vec![],
            all_wildcard_subscription: false,
            max_concurrent_streams: 8,
            link_id: 7,
            request_id: 12,
            command_flag: 0,
            generation_counter: 2,
        }),
        Inner::SessioninfoResponse(IdsqrProtoSessionInfoResponse {
            peer_published_streams: vec![],
            lightweight_participant_id_list: vec![99],
            command_flag: 0,
            generation_counter: 2,
        }),
        Inner::SessioninfoIndication(IdsqrProtoSessionInfoIndication {
            peer_published_streams: vec![],
            lightweight_participant_id_list: vec![99],
            generation_counter: 3,
            txn_id: 56,
        }),
        Inner::StatsRequest(IdsqrProtoStatsRequest {
            client_timestamp_ms: 1000,
            client_latency_ms: 12,
            sent_packets: 100,
            received_packets: 98,
            ntp_timestamp: current_ntp_timestamp(),
        }),
        Inner::StatsResponse(IdsqrProtoStatsResponse {
            client_timestamp_ms: 1000,
            server_timestamp_ms: 1012,
            sent_packets: 100,
            received_packets: 98,
            uplink_bandwidth_bps: 3_000_000,
        }),
        Inner::UnallocbindRequest(IdsqrProtoUnAllocBindRequest {
            reason: 1,
            client_context_blob: vec![0x10, 0x00],
        }),
        Inner::UnallocbindResponse(IdsqrProtoUnAllocBindResponse { status: 0 }),
        Inner::GoawayIndication(IdsqrProtoGoAwayIndication {
            reason: 2,
            txn_id: 99,
            server_blob: vec![1, 2],
        }),
        Inner::ErrorIndication(IdsqrProtoErrorIndication {
            error_code: 400,
            error_reason: "bad request".into(),
            txn_id: 100,
        }),
    ];

    for inner in variants {
        let msg = IdsqrProtoH3Message { inner: Some(inner) };
        let encoded = msg.encode_to_vec();
        let decoded = IdsqrProtoH3Message::decode(encoded.as_slice()).unwrap();
        assert_eq!(msg, decoded);
    }
}

#[test]
fn proto_avconference_default_negotiation_blob_audio_first_aac_eld_and_24khz_video() {
    let avc = build_default_avc_data([0x77; 16], 0x11223344, 0x55667788, true, true);
    let encoded = avc.encode_to_vec();
    let decoded = enclave_facetime::proto::avc::AvcData::decode(encoded.as_slice()).unwrap();
    assert_eq!(avc, decoded);

    let v2 = decoded.blob_v2.expect("blob_v2 present");
    let mic_u1 = v2.microphone_u1.expect("microphone_u1 present");
    // Bit 0 (0x01) = PT 104 AAC-ELD 24kHz, Bit 2 (0x04) = PT 13 CN, Bit 6 (0x40) = PT 101 AAC-ELD 48kHz
    assert_eq!(mic_u1.payloads & 0x01, 0x01);
    assert_eq!(mic_u1.payloads & 0x04, 0x04);
    assert_eq!(mic_u1.payloads & 0x40, 0x40);
    // Bit 1 (0x02) = PT 108 EVS MUST be omitted so peers negotiate clean AAC-ELD!
    assert_eq!(mic_u1.payloads & 0x02, 0);

    let cam_u1 = v2.camera_u1.expect("camera_u1 present");
    assert_eq!(cam_u1.rtp_clock_rate, VIDEO_RTP_CLOCK_RATE);
    assert_eq!(cam_u1.payloads, 0x03); // H.264 + HEVC

    // Stream group 2 (`micr`) is first, advertising PT 104 (24kHz), PT 101 (48kHz), PT 13 (CN).
    assert_eq!(v2.stream_groups[0].stream_group, StreamGroupKind::StreamGroupMicrophone as u32);
    assert_eq!(v2.stream_groups[0].fourcc, "micr");
    let mic_pts: Vec<(u32, u32)> = v2.stream_groups[0]
        .payloads
        .iter()
        .map(|p| (p.rtp_payload, p.rtp_sample_rate))
        .collect();
    assert_eq!(
        mic_pts,
        vec![
            (PT_AAC_ELD_24KHZ as u32, AUDIO_CLOCK_24KHZ),
            (PT_AAC_ELD_48KHZ as u32, AUDIO_CLOCK_48KHZ),
            (PT_CN as u32, AUDIO_CLOCK_24KHZ),
        ]
    );

    // Stream group 1 (`came`) advertises H.264 PT 123 & HEVC PT 100 at 24 kHz RTP clock!
    assert_eq!(v2.stream_groups[1].stream_group, StreamGroupKind::StreamGroupCamera as u32);
    assert_eq!(v2.stream_groups[1].fourcc, "came");
    let vid_pts: Vec<(u32, u32)> = v2.stream_groups[1]
        .payloads
        .iter()
        .map(|p| (p.rtp_payload, p.rtp_sample_rate))
        .collect();
    assert_eq!(
        vid_pts,
        vec![
            (PT_H264 as u32, VIDEO_RTP_CLOCK_RATE),
            (PT_HEVC as u32, VIDEO_RTP_CLOCK_RATE),
        ]
    );
}

#[test]
fn proto_vccc_message_wrapper_round_trip() {
    let msgs = vec![
        vccc_message_wrapper::Message::StreamGroupState(StreamGroupState {
            stream_group_id: 2,
            state: 1,
            active_stream_ids: vec![2001],
            is_muted: false,
            is_paused: false,
        }),
        vccc_message_wrapper::Message::OneToOneEnabledState(OneToOneEnabledState {
            enabled: true,
            participant_id: 12345,
            generation: 4,
        }),
        vccc_message_wrapper::Message::GenerateKeyFrame(VcGenerateKeyFrame {
            stream_group_id: 1,
            ssrc: 0x55667788,
            stream_id: 1001,
            reason: 1,
        }),
        vccc_message_wrapper::Message::RateControl(VcRateControl {
            target_bitrate_bps: 1_500_000,
            estimated_bandwidth_bps: 2_400_000,
            packet_loss_permille: 5,
            rtt_ms: 28,
            owd_ms: 14,
        }),
        vccc_message_wrapper::Message::WindowState(VcWindowState {
            width: 1280,
            height: 720,
            orientation: 1,
            is_visible: true,
        }),
    ];

    for (i, m) in msgs.into_iter().enumerate() {
        let w = VcccMessageWrapper {
            sequence_number: i as u32,
            message: Some(m),
        };
        let bytes = w.encode_to_vec();
        let dec = VcccMessageWrapper::decode(bytes.as_slice()).unwrap();
        assert_eq!(w, dec);
    }
}

// ============================================================================
// 2. AVConference Keys & QuickRelay KDF Tests
// ============================================================================

#[test]
fn keys_quickrelay_kdf_vectors_match_reference_hkdf_and_hmac() {
    let qrsk = [0x11u8; 20];
    let salt = [0x22u8; 12];
    let qrst = b"session-token-bytes";
    let qrsi = b"relay-id-01234567";
    let qri: i64 = 0x0102_0304_0506_0708;

    let keys = QuickRelayKeys::derive(&qrsk, salt, qrst, qrsi, qri).unwrap();

    // Independent reference HKDF-SHA256(salt, qrsk)
    let hk = Hkdf::<Sha256>::new(Some(&salt), &qrsk);

    let mut expected_psk = [0u8; 32];
    hk.expand(QR_QUIC_V0_LABEL, &mut expected_psk).unwrap();
    assert_eq!(keys.quic_psk, expected_psk);

    let mut expected_id = vec![0x00];
    expected_id.extend_from_slice(&salt);
    expected_id.extend_from_slice(qrst);
    assert_eq!(keys.quic_psk_identity, expected_id);

    let mut hbh_info = QR_HBH_KDF_LABEL.to_vec();
    hbh_info.extend_from_slice(qrsi);
    hbh_info.extend_from_slice(&qri.to_be_bytes());
    let mut expected_hbh = [0u8; 64];
    hk.expand(&hbh_info, &mut expected_hbh).unwrap();
    assert_eq!(keys.hbh_tx_key, expected_hbh[0..32]);
    assert_eq!(keys.hbh_rx_key, expected_hbh[32..64]);

    let mut sess_info = QUICKRELAY_KDF_LABEL.to_vec();
    sess_info.extend_from_slice(qrsi);
    sess_info.extend_from_slice(&qri.to_be_bytes());
    let mut expected_sess = [0u8; 48];
    hk.expand(&sess_info, &mut expected_sess).unwrap();
    assert_eq!(keys.session_key, expected_sess[0..32]);
    assert_eq!(keys.id_hmac_key, expected_sess[32..48]);

    // Verify mapped participant ID = HMAC-SHA256(id_hmac_key, i64be(qri))[..8]
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&expected_sess[32..48]).unwrap();
    mac.update(&qri.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    assert_eq!(keys.map_participant_id_bytes(qri), digest[..8]);
    assert_eq!(
        keys.map_participant_id(qri),
        u64::from_be_bytes(digest[..8].try_into().unwrap())
    );

    // HBH AES-256-GCM round-trip + tamper rejection
    let nonce = [0x99u8; 12];
    let pt = b"RTCP Receiver Report payload";
    let aad = b"qr-header-aad";
    let sealed = keys.encrypt_hbh_outbound(nonce, pt, aad).unwrap();
    assert_eq!(sealed.auth_tag.len(), 16);
    let opened = decrypt_hbh_with_key(&keys.hbh_tx_key, &sealed, aad).unwrap();
    assert_eq!(opened, pt);

    // Wrong key (rx_key != tx_key) or tampered AAD/tag must fail
    assert!(keys.decrypt_hbh_inbound(&sealed, aad).is_err());
    assert!(decrypt_hbh_with_key(&keys.hbh_tx_key, &sealed, b"wrong-aad").is_err());
    let mut bad = sealed.clone();
    bad.auth_tag[0] ^= 0x01;
    assert!(matches!(
        decrypt_hbh_with_key(&keys.hbh_tx_key, &bad, aad),
        Err(FaceTimeError::AuthenticationFailed)
    ));
}

#[test]
fn keys_mkm_ratchet_and_per_ssrc_srtp_derivation() {
    let mkm0 = MkmMaterial::from_parts([0x41; 32], [0x52; 16], [0x00, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(mkm0.smkil, SHORT_MKI_LEN);
    assert_eq!(mkm0.short_mki(), [0x00, 0x10]);

    let encoded = mkm0.encode();
    let decoded = MkmMaterial::decode(&encoded).unwrap();
    assert_eq!(decoded.mkm, mkm0.mkm);
    assert_eq!(decoded.mks, mkm0.mks);
    assert_eq!(decoded.mki, mkm0.mki);

    let group_id = "9F8B7C6D-5E4F-4A3B-8C2D-1E0F9A8B7C6D";
    let mkm1 = mkm0.ratchet(group_id).unwrap();
    assert_ne!(mkm1.mkm, mkm0.mkm);
    assert_eq!(mkm1.short_mki(), [0x00, 0x11]);
    assert_eq!(mkm1.generation, 1);

    // Reference HKDF-SHA256(salt = mks, ikm = mkm, info = u32le(ssrc), len = 30)
    let ssrc = 0x1234_5678u32;
    let (k, s) = derive_srtp_master_key_salt(&mkm0.mkm, &mkm0.mks, ssrc).unwrap();
    let hk = Hkdf::<Sha256>::new(Some(&mkm0.mks), &mkm0.mkm);
    let mut ref_okm = [0u8; 30];
    hk.expand(&ssrc.to_le_bytes(), &mut ref_okm).unwrap();
    assert_eq!(k, ref_okm[0..16]);
    assert_eq!(s, ref_okm[16..30]);

    let (k2, s2) = derive_srtp_master_key_salt(&mkm0.mkm, &mkm0.mks, ssrc + 1).unwrap();
    assert_ne!(k, k2);
    assert_ne!(s, s2);
}

#[test]
fn keys_ngm_qrkeying_sign_verify_and_tamper_rejection() {
    let ngm = NgmSigningKey::generate();
    let vk = ngm.verifying_key_uncompressed().unwrap();
    let session_id = b"session-uuid-1234";
    let payload = b"prekey-or-mkm-bytes";

    let signed = ngm.sign_qr_material(session_id, payload).unwrap();
    verify_qr_material(&vk, &signed, session_id).unwrap();

    // Cross-session replay rejected
    assert!(verify_qr_material(&vk, &signed, b"other-session-id").is_err());

    // Tampered payload rejected
    let mut tampered = signed.clone();
    tampered.payload[0] ^= 0xff;
    assert!(verify_qr_material(&vk, &tampered, session_id).is_err());

    // Wrong verifying key rejected
    let other_vk = NgmSigningKey::generate().verifying_key_uncompressed().unwrap();
    assert!(verify_qr_material(&other_vk, &signed, session_id).is_err());
}

#[test]
fn keys_gft_mkm_wrapping_round_trip_kat_and_tamper_rejection() {
    let alice_prekey = PreKeyPair::generate();
    let bob_prekey = PreKeyPair::generate();
    let eph = PreKeyPair::from_secret_bytes(&[0x33; 32]).unwrap();
    let mkm = [0xab; 32];

    // Wrap 32B MKM -> 65B eph_pub + 40B RFC 3394 wrapped key = 105B
    let wrapped = wrap_mkm_with_ephemeral(&eph, &bob_prekey.public_key_uncompressed(), &mkm).unwrap();
    assert_eq!(wrapped.len(), 65 + 32 + 8);
    assert_eq!(&wrapped[..65], &eph.public_key_uncompressed());

    // Verify independent KDF matches the wrapped output
    let shared = bob_prekey.diffie_hellman(&eph.public_key_uncompressed()).unwrap();
    let mut info = GFT_MKM_WRAPPING_LABEL.to_vec();
    info.extend_from_slice(&bob_prekey.public_key_uncompressed()[1..65]);
    info.extend_from_slice(&eph.public_key_uncompressed()[1..65]);
    let mut wrap_key = [0u8; 32];
    Hkdf::<Sha256>::new(None, &shared).expand(&info, &mut wrap_key).unwrap();
    let ref_unwrapped = aes_kw::KekAes256::from(wrap_key)
        .unwrap_vec(&wrapped[65..])
        .unwrap();
    assert_eq!(ref_unwrapped, mkm);

    // Unwrap via API
    let unwrapped = unwrap_mkm_from_peer(&bob_prekey, &wrapped).unwrap();
    assert_eq!(unwrapped, mkm);

    // Also test full 64B MKM bundle with random ephemeral
    let bundle = MkmMaterial::generate().encode();
    let wrapped_bundle = wrap_mkm_for_peer(&bob_prekey.public_key_uncompressed(), &bundle).unwrap();
    assert_eq!(wrapped_bundle.len(), 65 + 64 + 8);
    assert_eq!(unwrap_mkm_from_peer(&bob_prekey, &wrapped_bundle).unwrap(), bundle);

    // Wrong recipient PreKey rejected
    assert!(unwrap_mkm_from_peer(&alice_prekey, &wrapped).is_err());

    // Tampered wrapped ciphertext rejected (AES-KW integrity check)
    let mut tampered = wrapped.clone();
    tampered[70] ^= 0x01;
    assert!(matches!(
        unwrap_mkm_from_peer(&bob_prekey, &tampered),
        Err(FaceTimeError::AuthenticationFailed)
    ));
}

#[test]
fn keys_avc_blob_aes_256_gcm_round_trip_and_tamper_rejection() {
    let skm = SkmMaterial::generate();
    let session_id = b"facetime-session-abc";
    let plaintext = b"ConversationParticipant AVCData blob";

    let env = encrypt_avc_blob(&skm, session_id, 1, plaintext).unwrap();
    let wire = env.to_bytes();
    let parsed = AvcBlobEnvelope::from_bytes(&wire).unwrap();
    assert_eq!(parsed, env);

    let dec = decrypt_avc_blob(&skm, session_id, &parsed).unwrap();
    assert_eq!(dec, plaintext);

    // Wrong session_id fails
    assert!(decrypt_avc_blob(&skm, b"wrong-session", &parsed).is_err());

    // Modified version (covered by AAD) fails
    let mut bad_ver = parsed.clone();
    bad_ver.version = 2;
    assert!(decrypt_avc_blob(&skm, session_id, &bad_ver).is_err());

    // Deterministic nonce & explicit AAD
    let det = encrypt_avc_blob_with_nonce_and_aad(&skm, session_id, 1, [0x44; 12], &[1, 0, 0, 0], plaintext).unwrap();
    assert_eq!(decrypt_avc_blob(&skm, session_id, &det).unwrap(), plaintext);
}

// ============================================================================
// 3. Apple SRTP & SRTCP Tests (All 3 Profiles + RFC 3711 KAT + ROC + Tamper)
// ============================================================================

#[test]
fn srtp_rfc3711_appendix_b3_kdf_test_vector() {
    // Official RFC 3711 Appendix B.3 Key Derivation Test Vector
    let master_key: [u8; 16] = [
        0xe1, 0xf9, 0x7a, 0x0d, 0x3e, 0x01, 0x8b, 0xe0, 0xd6, 0x4f, 0xa3, 0x2c, 0x06, 0xde, 0x41,
        0x39,
    ];
    let master_salt: [u8; 14] = [
        0x0e, 0xc6, 0x75, 0xad, 0x49, 0x8a, 0xfe, 0xeb, 0xb6, 0x96, 0x0b, 0x3a, 0xab, 0xe6,
    ];

    let cipher_key = aes_cm_kdf(0x00, &master_key, &master_salt, 16);
    let cipher_salt = aes_cm_kdf(0x02, &master_key, &master_salt, 14);
    let auth_key = aes_cm_kdf(0x01, &master_key, &master_salt, 20);

    assert_eq!(
        cipher_key,
        [
            0xc6, 0x1e, 0x7a, 0x93, 0x74, 0x4f, 0x39, 0xee, 0x10, 0x73, 0x4a, 0xfe, 0x3f, 0xf7,
            0xa0, 0x87
        ]
    );
    assert_eq!(
        cipher_salt,
        [
            0x30, 0xcb, 0xbc, 0x08, 0x86, 0x3d, 0x8c, 0x85, 0xd4, 0x9d, 0xb3, 0x4a, 0x9a, 0xe1
        ]
    );
    assert_eq!(
        auth_key,
        [
            0xce, 0xbe, 0x32, 0x1f, 0x6f, 0xf7, 0x71, 0x6b, 0x6f, 0xd4, 0xab, 0x49, 0xaf, 0x25,
            0x6a, 0x15, 0x6d, 0x38, 0xba, 0xa4
        ]
    );
}

#[test]
fn srtp_all_three_apple_profiles_round_trip_trailers_and_tamper_rejection() {
    let master_key: [u8; 16] = [
        0x0d, 0xcd, 0x21, 0x3e, 0x4c, 0xbc, 0xf2, 0x8f, 0x01, 0x7f, 0x69, 0x94, 0x40, 0x1e, 0x28,
        0x89,
    ];
    let master_salt: [u8; 14] = [
        0x62, 0x77, 0x60, 0x38, 0xc0, 0x6d, 0xc9, 0x41, 0x9f, 0x6d, 0xd9, 0x43, 0x3e, 0x7c,
    ];
    let ssrc = 0x1234_5678u32;
    let payload = b"Apple AVConference RTP payload test data!";

    for profile in [
        AppleSrtpProfile::Aes128CmMkiNoAuth,
        AppleSrtpProfile::Aes128CmHmacSha2mki32,
        AppleSrtpProfile::Aes128CmHmacSha2mki80,
    ] {
        let mut tx = SrtpContext::new(profile, &master_key, &master_salt, true);
        let mut rx = SrtpContext::new(profile, &master_key, &master_salt, true);

        // 1. Sequence number NOT divisible by 128 (seq = 5000 = 0x1388)
        let rtp1 = build_rtp_packet(104, false, 5000, 480, ssrc, None, payload);
        let mki = [0xab, 0xcd];
        let enc1 = tx.encrypt_rtp(&rtp1, mki).unwrap();

        let expected_trailer1 = profile.roc_trailer_len(5000);
        let expected_auth = profile.rtp_auth_tag_len();
        assert_eq!(enc1.len(), rtp1.len() + 2 + expected_trailer1 + expected_auth);
        let mki_off = enc1.len() - expected_auth - expected_trailer1 - 2;
        assert_eq!(&enc1[mki_off..mki_off + 2], &mki);
        if expected_trailer1 == 4 {
            assert_eq!(&enc1[mki_off + 2..mki_off + 6], &[0x00, 0x00, 0x00, APPLE_ROC_TRAILER_FLAG]);
        }

        // Ciphertext must differ from plaintext
        assert_ne!(&enc1[12..12 + payload.len()], payload);
        assert_eq!(rx.decrypt_rtp(&enc1).unwrap(), rtp1);

        // Replay of exact same packet must be rejected
        assert!(matches!(
            rx.decrypt_rtp(&enc1),
            Err(FaceTimeError::ReplayDetected(_))
        ));

        // 2. Sequence number WITH `seq & 0x7f == 0` (0x5080) -> carries 4B ROC trailer in ALL profiles
        let rtp2 = build_rtp_packet(104, false, 0x5080, 960, ssrc, None, payload);
        let mki2 = [0x12, 0x34];
        let enc2 = tx.encrypt_rtp(&rtp2, mki2).unwrap();
        assert_eq!(enc2.len(), rtp2.len() + 2 + 4 + expected_auth);
        let trailer_off = enc2.len() - expected_auth - 4;
        assert_eq!(
            &enc2[trailer_off..trailer_off + 4],
            &[0x00, 0x00, 0x00, APPLE_ROC_TRAILER_FLAG]
        );

        // Tampering with auth tag OR ROC trailer must fail for authenticated profiles
        if expected_auth > 0 {
            let mut bad_tag = enc2.clone();
            let last = bad_tag.len() - 1;
            bad_tag[last] ^= 0xff;
            assert!(matches!(
                rx.decrypt_rtp(&bad_tag),
                Err(FaceTimeError::AuthenticationFailed)
            ));

            let mut bad_roc = enc2.clone();
            bad_roc[trailer_off + 2] = 0x05; // spoof ROC = 5
            assert!(matches!(
                rx.decrypt_rtp(&bad_roc),
                Err(FaceTimeError::AuthenticationFailed)
            ));
            // Forged ROC packet must NOT have mutated rx ROC state!
            assert_eq!(rx.get_roc(ssrc), Some(0));
        }

        assert_eq!(rx.decrypt_rtp(&enc2).unwrap(), rtp2);
        // Replay of `seq & 0x7f == 0` packet must ALSO be rejected!
        assert!(matches!(
            rx.decrypt_rtp(&enc2),
            Err(FaceTimeError::ReplayDetected(_))
        ));
    }
}

#[test]
fn srtp_roc_rollover_resync_and_key_rotation() {
    let key_old = [0x11u8; 16];
    let salt_old = [0x22u8; 14];
    let key_new = [0x33u8; 16];
    let salt_new = [0x44u8; 14];
    let ssrc = 0xdead_beef;
    let payload = b"video frame slice";

    // Test u16::MAX -> 0 rollover + cipher rotation preserving ROC + late old-MKI packet
    let profile = AppleSrtpProfile::Aes128CmHmacSha2mki80;
    let old_cipher = Arc::new(SrtpCipher::new(profile, &key_old, &salt_old));
    let new_cipher = Arc::new(SrtpCipher::new(profile, &key_new, &salt_new));

    let mut tx = SrtpContext::with_cipher(Arc::clone(&old_cipher), true);
    let mut rx = SrtpContext::with_cipher(Arc::clone(&old_cipher), true);
    rx.register_mki_cipher([0x00, 0x01], Arc::clone(&old_cipher));
    rx.register_mki_cipher([0x00, 0x02], Arc::clone(&new_cipher));

    let p_late = build_rtp_packet(123, false, u16::MAX - 1, 100, ssrc, None, payload);
    let enc_late = tx.encrypt_rtp(&p_late, [0x00, 0x01]).unwrap();

    let p_max = build_rtp_packet(123, false, u16::MAX, 200, ssrc, None, payload);
    let enc_max = tx.encrypt_rtp(&p_max, [0x00, 0x01]).unwrap();
    assert_eq!(rx.decrypt_rtp(&enc_max).unwrap(), p_max);
    assert_eq!(rx.get_roc(ssrc), Some(0));

    // Rotate active cipher without losing ROC state
    tx.replace_cipher(Arc::clone(&new_cipher));
    rx.replace_cipher(Arc::clone(&new_cipher));

    // Rollover to seq = 1 -> ROC increments to 1!
    let p_wrap = build_rtp_packet(123, true, 1, 300, ssrc, None, payload);
    let enc_wrap = tx.encrypt_rtp(&p_wrap, [0x00, 0x02]).unwrap();
    assert_eq!(rx.decrypt_rtp(&enc_wrap).unwrap(), p_wrap);
    assert_eq!(rx.get_roc(ssrc), Some(1));

    // Late packet from before rollover encrypted under old MKI [0x00, 0x01] STILL decrypts!
    assert_eq!(rx.decrypt_rtp(&enc_late).unwrap(), p_late);

    // Explicit 24-bit ROC trailer resynchronization (e.g. mid-call join at ROC = 0x123456)
    let mut mid_tx = SrtpContext::new(AppleSrtpProfile::Aes128CmHmacSha2mki32, &key_old, &salt_old, true);
    let mut mid_rx = SrtpContext::new(AppleSrtpProfile::Aes128CmHmacSha2mki32, &key_old, &salt_old, true);
    mid_tx.set_roc(ssrc, 0x123456);
    let p_sync = build_rtp_packet(104, false, 0x4080, 1000, ssrc, None, payload);
    let enc_sync = mid_tx.encrypt_rtp(&p_sync, [0x00, 0x10]).unwrap();
    assert_eq!(mid_rx.decrypt_rtp(&enc_sync).unwrap(), p_sync);
    assert_eq!(mid_rx.get_roc(ssrc), Some(0x123456));

    // Following packet without explicit ROC trailer decrypts seamlessly using resynced ROC!
    let p_next = build_rtp_packet(104, false, 0x4081, 1480, ssrc, None, payload);
    let enc_next = mid_tx.encrypt_rtp(&p_next, [0x00, 0x10]).unwrap();
    assert_eq!(mid_rx.decrypt_rtp(&enc_next).unwrap(), p_next);
}

#[test]
fn srtcp_round_trip_and_tamper_rejection() {
    let key = [0xaa; 16];
    let salt = [0xbb; 14];
    // Minimal RTCP Receiver Report (PT=201, 20 bytes)
    let rtcp = vec![
        0x80, 201, 0x00, 0x04, 0x12, 0x34, 0x56, 0x78, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c,
    ];

    for profile in [
        AppleSrtpProfile::Aes128CmMkiNoAuth,
        AppleSrtpProfile::Aes128CmHmacSha2mki32,
        AppleSrtpProfile::Aes128CmHmacSha2mki80,
    ] {
        let mut tx = SrtpContext::new(profile, &key, &salt, true);
        let mut rx = SrtpContext::new(profile, &key, &salt, true);

        let enc = tx.encrypt_rtcp(&rtcp, [0x00, 0x00]).unwrap();
        assert_eq!(enc.len(), rtcp.len() + 4 + 2 + profile.rtcp_auth_tag_len());

        if profile.rtcp_auth_tag_len() > 0 {
            let mut bad = enc.clone();
            let last = bad.len() - 1;
            bad[last] ^= 0x80;
            assert!(matches!(
                rx.decrypt_rtcp(&bad),
                Err(FaceTimeError::AuthenticationFailed)
            ));
        }

        assert_eq!(rx.decrypt_rtcp(&enc).unwrap(), rtcp);
        assert!(matches!(
            rx.decrypt_rtcp(&enc),
            Err(FaceTimeError::ReplayDetected(_))
        ));
    }
}

// ============================================================================
// 4. VCControlChannelV2 SFrame Tests
// ============================================================================

#[test]
fn sframe_vccc_v2_round_trip_0x40_header_tamper_and_replay() {
    let mkm = [0x55u8; 32];
    let mks = [0x66u8; 16];
    let alice_uuid = [0x01u8; 16];
    let bob_uuid = [0x02u8; 16];

    let mut tx = SFrameContext::from_mkm(&mkm, &mks, &alice_uuid, &bob_uuid, true).unwrap();
    let mut rx = SFrameContext::from_mkm(&mkm, &mks, &alice_uuid, &bob_uuid, true).unwrap();

    let vccc = VcccMessageWrapper {
        sequence_number: 7,
        message: Some(vccc_message_wrapper::Message::StreamGroupState(
            StreamGroupState {
                stream_group_id: 2,
                state: 1,
                active_stream_ids: vec![2001],
                is_muted: true,
                is_paused: false,
            },
        )),
    };

    let frame0 = tx.encrypt_vccc_message(&vccc).unwrap();
    assert_eq!(frame0[0], VCCC_SFRAME_HEADER_BYTE);
    assert!(is_vccc_sframe_packet(&frame0));
    assert!(is_sframe_control_packet(&frame0));

    let hdr = SFrameHeader::decode(&frame0).unwrap();
    assert_eq!(hdr.key_id, 0);
    assert_eq!(hdr.counter, 0);
    assert_eq!(hdr.header_len, 5);
    assert_eq!(frame0.len(), 5 + vccc.encoded_len() + SFRAME_AUTH_TAG_LEN);

    // Tamper tag -> AuthenticationFailed
    let mut bad = frame0.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    assert!(matches!(
        rx.decrypt_vccc_message(&bad),
        Err(FaceTimeError::AuthenticationFailed)
    ));

    // Tamper header counter -> AuthenticationFailed
    let mut bad_ctr = frame0.clone();
    bad_ctr[4] ^= 0x01;
    assert!(matches!(
        rx.decrypt_vccc_message(&bad_ctr),
        Err(FaceTimeError::AuthenticationFailed)
    ));

    // Valid decrypt
    assert_eq!(rx.decrypt_vccc_message(&frame0).unwrap(), vccc);

    // Replay rejected
    assert!(matches!(
        rx.decrypt_vccc_message(&frame0),
        Err(FaceTimeError::ReplayDetected(0))
    ));

    // Out-of-order delivery within 64-frame window works
    let f1 = tx.encrypt(b"msg-1", b"aad").unwrap();
    let f2 = tx.encrypt(b"msg-2", b"aad").unwrap();
    assert_eq!(rx.decrypt(&f2, b"aad").unwrap().1, b"msg-2");
    assert_eq!(rx.decrypt(&f1, b"aad").unwrap().1, b"msg-1");
    assert!(rx.decrypt(&f1, b"aad").is_err());

    // Extended KID (> 7) works cleanly
    let keys = SFrameKeys::from_base_key([0x77; 32]).unwrap();
    let mut ext_tx = SFrameContext::new(keys.clone(), 0x1234, true);
    let mut ext_rx = SFrameContext::new(keys, 0x1234, true);
    let ext_frame = ext_tx.encrypt(b"extended-kid", &[]).unwrap();
    let (ext_hdr, ext_pt) = ext_rx.decrypt(&ext_frame, &[]).unwrap();
    assert_eq!(ext_hdr.key_id, 0x1234);
    assert_eq!(ext_pt, b"extended-kid");
}

// ============================================================================
// 5. QRMessage, Indications, TURN ChannelData, STUN & QuickRelay Config Tests
// ============================================================================

#[test]
fn qr_message_bitfield_header_stacked_and_hbh_round_trip() {
    let full_hdr = QrMessageHeader {
        version: 1,
        participant_id: Some(0x0123_4567_89ab_cdef),
        primary_stream_id: Some(2001),
        secondary_stream_id: Some(2002),
        link_id: Some(42),
        priority: Some(3),
        sequence: Some(9001),
        hbh_encrypted: false,
        stacked: false,
    };
    let msg = QrMessage::new(full_hdr.clone(), b"srtp-payload".to_vec());
    let wire = msg.encode();
    assert_eq!(wire.len(), full_hdr.encoded_len() + b"srtp-payload".len());
    let decoded = QrMessage::decode(&wire).unwrap();
    assert_eq!(decoded, msg);

    // Minimal header (no optional fields)
    let min_msg = QrMessage::new(QrMessageHeader::default(), vec![0x40, 0x01]);
    let min_wire = min_msg.encode();
    assert_eq!(min_wire.len(), 2 + 2);
    assert_eq!(QrMessage::decode(&min_wire).unwrap(), min_msg);

    // Stacked packet framing
    let stacked = QrMessage::from_stacked_packets(
        QrMessageHeader {
            participant_id: Some(99),
            ..Default::default()
        },
        &[b"pkt-one", b"pkt-two-longer", b"3"],
    )
    .unwrap();
    let stacked_dec = QrMessage::decode(&stacked.encode()).unwrap();
    assert!(stacked_dec.header.stacked);
    assert_eq!(
        stacked_dec.unpack_packets().unwrap(),
        vec![b"pkt-one".to_vec(), b"pkt-two-longer".to_vec(), b"3".to_vec()]
    );

    // HBH encrypt / decrypt with symmetric keys (simulate server decrypting client tx)
    let client_keys = QuickRelayKeys::derive(&[0xaa; 20], [0xbb; 12], b"tok", b"rid", 7).unwrap();
    let mut server_keys = client_keys.clone();
    server_keys.hbh_rx_key = client_keys.hbh_tx_key; // server rx == client tx

    let enc_qr = msg.encrypt_hbh(&client_keys, [0x55; 12]).unwrap();
    assert!(enc_qr.header.hbh_encrypted);
    let dec_qr = enc_qr.decrypt_hbh(&server_keys).unwrap();
    assert_eq!(dec_qr, msg);

    // Header tamper breaks HBH AAD verification
    let mut tampered = enc_qr.clone();
    tampered.header.link_id = Some(999);
    assert!(matches!(
        tampered.decrypt_hbh(&server_keys),
        Err(FaceTimeError::AuthenticationFailed)
    ));
}

#[test]
fn qr_indications_streaming_decoder_turn_and_stun_codecs() {
    let m1 = IdsqrProtoH3Message {
        inner: Some(Inner::PutmaterialIndication(IdsqrProtoPutMaterialIndication {
            materials: vec![],
            txn_id: 1,
        })),
    };
    let m2 = IdsqrProtoH3Message {
        inner: Some(Inner::SessioninfoIndication(
            IdsqrProtoSessionInfoIndication {
                peer_published_streams: vec![IdsqrProtoPeerPublishedStream {
                    peer_participant_id: 55,
                    peer_stream_ids: vec![1001, 2001],
                }],
                lightweight_participant_id_list: vec![55],
                generation_counter: 9,
                txn_id: 2,
            },
        )),
    };

    let mut stream_bytes = encode_indication_frame(&m1).unwrap();
    stream_bytes.extend_from_slice(&encode_indication_frame(&m2).unwrap());

    // Feed 1 byte at a time to verify incremental framing works across arbitrary boundaries
    let mut dec = IndicationStreamDecoder::new();
    let mut got = Vec::new();
    for chunk in stream_bytes.chunks(1) {
        got.extend(dec.push_chunk(chunk).unwrap());
    }
    assert_eq!(dec.pending_bytes(), 0);
    assert_eq!(got, vec![m1, m2]);

    // TURN ChannelData
    let turn = TurnChannelData {
        channel_number: 0x4001,
        data: b"u+1-media".to_vec(),
    };
    let turn_wire = turn.encode().unwrap();
    assert!(TurnChannelData::is_channel_data(&turn_wire));
    assert_eq!(TurnChannelData::decode(&turn_wire).unwrap(), turn);

    // IDS LinkMessage (commands 4 & 6)
    let lm = LinkMessage {
        command: LinkMessageCommand::CandidateExchange,
        link_id: 7,
        payload: b"candidate".to_vec(),
    };
    assert_eq!(LinkMessage::decode(&lm.encode().unwrap()).unwrap(), lm);

    // Simplified STUN Binding with MESSAGE-INTEGRITY keyed by session_id (IPv4 & IPv6)
    let session_id = b"apple-session-key-16";
    for addr in [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42)), 16393),
        SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            16393,
        ),
    ] {
        let stun = StunBindingMessage {
            message_type: STUN_BINDING_RESPONSE,
            transaction_id: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc],
            xor_mapped_address: Some(addr),
        };
        let wire = stun.encode_signed(session_id);
        assert_eq!(
            StunBindingMessage::decode_and_verify(&wire, session_id).unwrap(),
            stun
        );
        assert!(StunBindingMessage::decode_and_verify(&wire, b"wrong-session").is_err());
    }

    let req = StunBindingMessage {
        message_type: STUN_BINDING_REQUEST,
        transaction_id: [0xaa; 12],
        xor_mapped_address: None,
    };
    assert_eq!(
        StunBindingMessage::decode_and_verify(&req.encode_signed(session_id), session_id).unwrap(),
        req
    );
}

#[test]
fn quickrelay_qpod_cid_h3_request_and_rustls_psk_config() {
    // Verify 4-byte CID formula: (rand & 0x0fff_ffff) | (type << 28) | 0x0080_0000
    let avc_cid = generate_qpod_cid_from_rand(QPodType::Avc, 0xf123_4567);
    assert_eq!(u32::from_be_bytes(avc_cid), 0x01a3_4567);
    let ids_cid = generate_qpod_cid_from_rand(QPodType::Ids, 0xf123_4567);
    assert_eq!(u32::from_be_bytes(ids_cid), 0x11a3_4567);

    // Verify HTTP/3 request headers & authority formatting
    let addr_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(17, 57, 144, 1)), 443);
    let req = build_qr_h3_request(Method::PUT, addr_v4, "/QR/AllocBind", 42).unwrap();
    assert_eq!(req.uri().to_string(), "https://17.57.144.1:443/QR/AllocBind");
    assert_eq!(req.headers()["version"], QR_H3_VERSION_HEADER);
    assert_eq!(req.headers()["user-agent"], QR_H3_USER_AGENT);
    assert_eq!(req.headers()["txn_id"], "42");

    // Verify real OpenBubbles/rustls TLS 1.3 External PSK + quinn::ClientConfig construction
    let keys = QuickRelayKeys::derive(&[0xab; 20], [0xcd; 12], b"qrst-token", b"qrsi-id", 1).unwrap();
    assert!(build_quic_psk_config(&keys, "17.57.144.1").is_ok());
    assert!(build_quic_psk_config(&keys, "2620:149:a40::1").is_ok());
    assert!(build_quic_psk_config(&keys, "qr.ess.apple.com").is_ok());
}

// ============================================================================
// 6. Audio RTP (AAC-ELD, CN, RFC 2198 RED, AudioParser, FTAudioControlData)
// ============================================================================

#[test]
fn audio_red_depacketizer_recovers_lost_packet_and_deduplicates() {
    let mut red_tx = RedPacketizer::new(2);
    let mut red_rx = RedDepacketizer::default();

    let p1 = red_tx.packetize(PT_AAC_ELD_24KHZ, 480, b"frame-1").unwrap();
    let _p2_lost = red_tx.packetize(PT_AAC_ELD_24KHZ, 960, b"frame-2-lost").unwrap();
    let p3 = red_tx.packetize(PT_AAC_ELD_24KHZ, 1440, b"frame-3").unwrap();

    // Receive packet 1 normally
    let b1 = red_rx.depacketize_unique(480, &p1).unwrap();
    assert_eq!(b1.len(), 1);
    assert_eq!(b1[0].data, b"frame-1");
    assert!(b1[0].is_primary);

    // Packet 2 is LOST on the network; receive packet 3!
    // Stateless parse sees all 3 blocks (ts 480, ts 960, ts 1440).
    let all_p3 = depacketize_red(1440, &p3).unwrap();
    assert_eq!(all_p3.len(), 3);
    assert_eq!(all_p3[0].timestamp, 480);
    assert_eq!(all_p3[1].timestamp, 960);
    assert_eq!(all_p3[2].timestamp, 1440);

    // Deduplicating depacketizer skips ts 480 (already seen), recovers ts 960, and delivers ts 1440!
    let unique_p3 = red_rx.depacketize_unique(1440, &p3).unwrap();
    assert_eq!(unique_p3.len(), 2);
    assert_eq!(unique_p3[0].timestamp, 960);
    assert_eq!(unique_p3[0].data, b"frame-2-lost");
    assert!(!unique_p3[0].is_primary);
    assert_eq!(unique_p3[1].timestamp, 1440);
    assert_eq!(unique_p3[1].data, b"frame-3");
    assert!(unique_p3[1].is_primary);
}

#[test]
fn audio_parser_control_data_and_full_rtp_pipeline() {
    let packed = AudioParser::encode_subframes(&[b"sub1", b"subframe-two"]).unwrap();
    assert_eq!(
        AudioParser::parse_subframes(&packed).unwrap(),
        vec![b"sub1".to_vec(), b"subframe-two".to_vec()]
    );
    assert!(AudioParser::parse_subframes(&[0x00]).is_err());
    assert!(AudioParser::parse_subframes(&[0x05, 0xaa, 0xbb]).is_err());

    let ctrl = FtAudioControlData {
        voice_activity: true,
        dtx_active: false,
        red_active: true,
        audio_level_dbov: 28,
        owd_ms: 19,
        packet_loss_permille: 12,
        target_bitrate_kbps: 48,
        feedback_sequence: 1024,
    };

    let mut tx = AudioRtpSender::new(0x0a0b_0c0d, true, true);
    let mut rx = AudioRtpReceiver::new(true);

    let rtp1 = tx
        .build_packet(PT_AAC_ELD_24KHZ, 480, b"aac-eld-24k-1", Some(&ctrl))
        .unwrap();
    assert_eq!(parse_rtp_header(&rtp1).unwrap().payload_type, PT_RED);

    let _lost = tx
        .build_packet(PT_AAC_ELD_24KHZ, 960, b"aac-eld-24k-2", Some(&ctrl))
        .unwrap();
    let rtp3 = tx
        .build_packet(PT_AAC_ELD_48KHZ, 1440, b"aac-eld-48k-3", Some(&ctrl))
        .unwrap();

    let dec1 = rx.process_rtp(&rtp1).unwrap();
    assert_eq!(dec1.control_data, Some(ctrl));
    assert_eq!(dec1.frames.len(), 1);
    assert_eq!(dec1.frames[0].data, b"aac-eld-24k-1");
    assert!(!dec1.frames[0].recovered_from_red);

    let dec3 = rx.process_rtp(&rtp3).unwrap();
    assert_eq!(dec3.frames.len(), 2);
    assert_eq!(dec3.frames[0].data, b"aac-eld-24k-2");
    assert!(dec3.frames[0].recovered_from_red);
    assert_eq!(dec3.frames[1].payload_type, PT_AAC_ELD_48KHZ);
    assert_eq!(dec3.frames[1].data, b"aac-eld-48k-3");
    assert!(!dec3.frames[1].recovered_from_red);
}

// ============================================================================
// 7. Video RTP (H.264, HEVC, ImageDescription, AVFeature EPB, GF(16) RS FEC)
// ============================================================================

#[test]
fn video_h264_and_hevc_packetize_depacketize_with_apple_image_description() {
    // H.264 STAP-A & FU-A + Apple ImageDescription passthrough + stale FU-A discard
    let sps = vec![0x67, 0x42, 0xe0, 0x1f, 0xda, 0x05, 0x82, 0x51];
    let pps = vec![0x68, 0xce, 0x3c, 0x80];
    let img_desc = AppleImageDescription::new_h264(1280, 720, vec![sps.clone()], vec![pps.clone()]).unwrap();
    let img_desc_bytes = img_desc.encode();
    assert_eq!(&img_desc_bytes[..4], &APPLE_IMAGE_DESCRIPTION_MAGIC);
    let parsed_h264_desc = AppleImageDescription::parse(&img_desc_bytes).unwrap();
    assert_eq!(parsed_h264_desc, img_desc);

    let mut big_idr = vec![0x65]; // H.264 IDR NAL header
    big_idr.extend((0..300u16).map(|i| (i & 0xff) as u8));
    let mut annex_b = Vec::new();
    annex_b.extend_from_slice(&ANNEXB_START_CODE);
    annex_b.extend_from_slice(&img_desc_bytes);
    annex_b.extend_from_slice(&ANNEXB_START_CODE);
    annex_b.extend_from_slice(&big_idr);

    let pkts = H264RtpPacketizer::packetize(&annex_b, 120).unwrap();
    assert!(pkts.len() >= 4);

    let mut depkt = H264RtpDepacketizer::default();
    let mut reassembled = Vec::new();
    for p in &pkts {
        reassembled.extend_from_slice(&depkt.depacketize(p).unwrap());
    }
    let out_nals = split_annex_b_nals(&reassembled);
    assert_eq!(out_nals.len(), 2);
    assert_eq!(out_nals[0], img_desc_bytes.as_slice());
    assert_eq!(out_nals[1], big_idr.as_slice());

    // New FU-A start discards stale incomplete fragment
    assert!(depkt.depacketize(&[0x7c, 0x81, 0xaa]).unwrap().is_empty());
    assert!(depkt.depacketize(&[0x7c, 0x81, 0xbb]).unwrap().is_empty());
    assert_eq!(
        depkt.depacketize(&[0x7c, 0x41, 0xcc]).unwrap(),
        vec![0x00, 0x00, 0x00, 0x01, 0x61, 0xbb, 0xcc]
    );

    // HEVC hvcC ImageDescription + FU fragmentation (preserving TID & F=1 ImageDescription!)
    let vps = vec![0x40, 0x01, 0x0c, 0x01, 0xff, 0xff];
    let hevc_sps = vec![0x42, 0x01, 0x01, 0x01, 0x60, 0x00];
    let hevc_pps = vec![0x44, 0x01, 0xc0, 0xf7, 0xc0];
    let hevc_desc = AppleImageDescription::new_hevc(
        1920,
        1080,
        vec![vps.clone()],
        vec![hevc_sps.clone()],
        vec![hevc_pps.clone()],
    );
    let hevc_desc_bytes = hevc_desc.encode();
    let parsed_hevc = AppleImageDescription::parse(&hevc_desc_bytes).unwrap();
    assert_eq!(parsed_hevc, hevc_desc);
    match &parsed_hevc.config {
        VideoDecoderConfig::Hevc {
            vps: pv,
            sps: ps,
            pps: pp,
            ..
        } => {
            assert_eq!(pv, &vec![vps]);
            assert_eq!(ps, &vec![hevc_sps]);
            assert_eq!(pp, &vec![hevc_pps]);
        }
        _ => panic!("expected HEVC config"),
    }

    // Fragmented HEVC ImageDescription (F=1, orig_type=9) + IDR with tid=3
    let mut hevc_idr = vec![0x28, 0x03]; // type 20 IDR_N_LP, tid=3
    hevc_idr.extend((0..100u8).collect::<Vec<_>>());
    let mut hevc_annex = Vec::new();
    hevc_annex.extend_from_slice(&ANNEXB_START_CODE);
    hevc_annex.extend_from_slice(&hevc_desc_bytes);
    hevc_annex.extend_from_slice(&ANNEXB_START_CODE);
    hevc_annex.extend_from_slice(&hevc_idr);

    // Small MTU forces fragmentation of BOTH the ImageDescription (F=1) and the IDR!
    let hevc_pkts = HevcRtpPacketizer::packetize(&hevc_annex, 64).unwrap();
    let mut hevc_depkt = HevcRtpDepacketizer::default();
    let mut hevc_out = Vec::new();
    for p in &hevc_pkts {
        hevc_out.extend_from_slice(&hevc_depkt.depacketize(p).unwrap());
    }
    let hevc_nals = split_annex_b_nals(&hevc_out);
    assert_eq!(hevc_nals.len(), 2);
    assert_eq!(hevc_nals[0], hevc_desc_bytes.as_slice());
    assert_eq!(hevc_nals[1], hevc_idr.as_slice());
}

#[test]
fn video_avfeature_nal_footer_emulation_prevention_escaping_and_stripping() {
    // Direct RBSP escape/unescape stress cases including overlapping zeros & 0x03 literals
    for raw in [
        vec![0x00, 0x00, 0x00],
        vec![0x00, 0x00, 0x01],
        vec![0x00, 0x00, 0x02],
        vec![0x00, 0x00, 0x03],
        vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        vec![0x00, 0x00, 0x03, 0x03, 0x00, 0x00, 0x01, 0x00, 0x00, 0x02],
    ] {
        let esc = rbsp_escape_epb(&raw);
        // Must NEVER contain start-code emulation sequences 00 00 00, 00 00 01, 00 00 02
        for w in esc.windows(3) {
            assert!(
                !(w[0] == 0x00 && w[1] == 0x00 && w[2] <= 0x02),
                "found unescaped emulation sequence {w:02x?} in {esc:02x?}"
            );
        }
        assert_eq!(rbsp_unescape_epb(&esc), raw);
    }

    // Build an adversarial AVFeature footer containing ALL known Apple tags and tricky byte patterns
    let footer = AvFeatureFooter::new()
        .with_entry(avfeature_tags::RVRA1, [0x00, 0x00, 0x01, 0x00, 0x00, 0x00])
        .with_entry(avfeature_tags::CH1, [0x00, 0x00, 0x02, 0x00, 0x00, 0x03, 0x03])
        .with_entry(avfeature_tags::CR, [0x00, 0x00, 0x00, 0x00, 0x00])
        .with_entry(avfeature_tags::CF, [0x01, 0x02])
        .with_entry(avfeature_tags::FA, [0x00, 0x00])
        .with_entry(avfeature_tags::VRAE, b"portrait")
        .with_entry(avfeature_tags::SW, [0x00]);

    // VCL NAL intentionally ending with [0x00, 0x00] to test boundary escaping!
    let vcl_nal = vec![0x65, 0x88, 0x84, 0x21, 0xa0, 0x00, 0x00];
    let with_footer = append_avfeature_footer(&vcl_nal, &footer).unwrap();

    // Verify ZERO forbidden start-code sequences anywhere in the emitted NAL!
    for w in with_footer.windows(3) {
        assert!(
            !(w[0] == 0x00 && w[1] == 0x00 && w[2] <= 0x02),
            "start-code emulation leaked into NAL: {with_footer:02x?}"
        );
    }

    let (stripped_nal, parsed_footer) = strip_avfeature_footer(&with_footer);
    assert_eq!(stripped_nal, vcl_nal);
    let parsed_footer = parsed_footer.expect("AVFeature footer parsed");
    assert_eq!(parsed_footer, footer);
    assert_eq!(
        parsed_footer.get(avfeature_tags::VRAE),
        Some(b"portrait".as_slice())
    );

    // Stripping a plain NAL without AVFeature leaves it untouched
    let (untouched, none) = strip_avfeature_footer(&vcl_nal);
    assert_eq!(untouched, vcl_nal);
    assert!(none.is_none());
}

#[test]
fn video_control_data_and_full_24khz_pipeline() {
    let ctrl = FtVideoControlData {
        camera_status: CameraStatus::Back,
        rotation: VideoRotation::Deg90,
        is_keyframe: true,
        ltr_flags: 0x05,
        packets_per_frame: 3,
        frame_sequence_number: 42,
        fec_header: Some(FecPacketHeader {
            base_seq: 1000,
            source_count: 8,
            parity_count: 4,
            index: 2,
        }),
    };
    let ext = ctrl.encode_rtp_extension_bytes();
    assert_eq!(
        FtVideoControlData::decode_from_rtp_extension(&ext).unwrap(),
        Some(ctrl)
    );

    // Full sender -> receiver keyframe test with ImageDescription + AVFeature footer
    let sps = vec![0x67, 0x42, 0xe0, 0x1f, 0xaa];
    let pps = vec![0x68, 0xce, 0x3c, 0x80];
    let desc = AppleImageDescription::new_h264(1280, 720, vec![sps.clone()], vec![pps.clone()]).unwrap();
    let footer = AvFeatureFooter::new().with_entry(avfeature_tags::RVRA1, [0x00, 0x00, 0x01, 0x7f]);
    let mut idr = vec![0x00, 0x00, 0x00, 0x01, 0x65];
    idr.extend(vec![0xab; 400]);

    let mut sender = VideoRtpSender::new(0x5566_7788, 180);
    let mut receiver = VideoRtpReceiver::new();

    let rtp_pkts = sender
        .build_frame_packets(
            VideoCodec::H264,
            24_000,
            true,
            &idr,
            Some(&desc),
            Some(&footer),
            VideoRotation::Deg270,
            CameraStatus::Front,
        )
        .unwrap();
    assert!(rtp_pkts.len() >= 3);

    let mut decoded_frame = None;
    for pkt in &rtp_pkts {
        assert_eq!(parse_rtp_header(pkt).unwrap().payload_type, PT_H264);
        if let Some(f) = receiver.process_rtp(pkt).unwrap() {
            decoded_frame = Some(f);
        }
    }

    let frame = decoded_frame.expect("keyframe assembled on marker bit");
    assert!(frame.is_keyframe);
    assert_eq!(frame.timestamp, VIDEO_RTP_CLOCK_RATE);
    assert_eq!(frame.image_description, Some(desc));
    assert_eq!(frame.av_features, Some(footer));
    assert_eq!(frame.control_data.unwrap().rotation, VideoRotation::Deg270);
    // Decoded Annex-B contains extracted SPS, PPS, and clean stripped IDR!
    let nals = split_annex_b_nals(&frame.annex_b);
    assert_eq!(nals.len(), 3);
    assert_eq!(nals[0], sps.as_slice());
    assert_eq!(nals[1], pps.as_slice());
    assert_eq!(nals[2], &idr[4..]);
}

#[test]
fn video_gf16_field_axioms_and_reed_solomon_fec_recovery() {
    // Exhaustive GF(16) multiplicative inverse & distributivity checks
    for a in 1u8..16 {
        let inv = gf16_inv(a);
        assert_eq!(gf16_mul(a, inv), 1, "inverse failed for {a}");
        assert_eq!(gf16_div(a, a), 1);
        for b in 0u8..16 {
            assert_eq!(gf16_mul(a, b), gf16_mul(b, a));
            assert_eq!(gf16_div(gf16_mul(b, a), a), b);
            for c in 0u8..16 {
                assert_eq!(
                    gf16_mul(a, b ^ c),
                    gf16_mul(a, b) ^ gf16_mul(a, c),
                    "distributivity failed"
                );
            }
        }
    }

    // Systematic GF(16) RS FEC (k=8, m=4) with variable-length packets including 0B, 1B, and 1150B
    let fec = Gf16RsFec::new(8, 4).unwrap();
    let owned_sources: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x5a],
        (0..17u8).collect(),
        (0..255u8).collect(),
        vec![0x00; 64],
        vec![0xff; 123],
        (0..500u16).map(|i| (i * 37) as u8).collect(),
        (0..1150u16).map(|i| (i ^ (i >> 3)) as u8).collect(),
    ];
    let source_refs: Vec<&[u8]> = owned_sources.iter().map(|v| v.as_slice()).collect();
    let parities = fec.encode(&source_refs).unwrap();
    assert_eq!(parities.len(), 4);

    // 1. Lose 4 source packets (indices 0, 2, 5, 7), recover using remaining 4 sources + all 4 parities
    let rx_1: Vec<(usize, &[u8])> = vec![
        (1, &owned_sources[1]),
        (3, &owned_sources[3]),
        (4, &owned_sources[4]),
        (6, &owned_sources[6]),
        (8, &parities[0]),
        (9, &parities[1]),
        (10, &parities[2]),
        (11, &parities[3]),
    ];
    assert_eq!(fec.decode(&rx_1).unwrap(), owned_sources);

    // 2. Lose mixed 2 source packets (3, 7) + 2 parity packets (8, 10)
    let rx_2: Vec<(usize, &[u8])> = vec![
        (0, &owned_sources[0]),
        (1, &owned_sources[1]),
        (2, &owned_sources[2]),
        (4, &owned_sources[4]),
        (5, &owned_sources[5]),
        (6, &owned_sources[6]),
        (9, &parities[1]),
        (11, &parities[3]),
    ];
    assert_eq!(fec.decode(&rx_2).unwrap(), owned_sources);

    // 3. Too few shards (7 < k=8) returns Fec error cleanly
    assert!(matches!(
        fec.decode(&rx_2[..7]),
        Err(FaceTimeError::Fec(_))
    ));

    // 4. Max block size k=10, m=5 (k+m=15) losing 5 source packets
    let fec_max = Gf16RsFec::new(10, 5).unwrap();
    let src10: Vec<Vec<u8>> = (0..10u8).map(|i| vec![i.wrapping_mul(29); (i as usize + 1) * 33]).collect();
    let refs10: Vec<&[u8]> = src10.iter().map(|v| v.as_slice()).collect();
    let par5 = fec_max.encode(&refs10).unwrap();
    let rx_max: Vec<(usize, &[u8])> = vec![
        (0, &src10[0]),
        (2, &src10[2]),
        (4, &src10[4]),
        (6, &src10[6]),
        (8, &src10[8]),
        (10, &par5[0]),
        (11, &par5[1]),
        (12, &par5[2]),
        (13, &par5[3]),
        (14, &par5[4]),
    ];
    assert_eq!(fec_max.decode(&rx_max).unwrap(), src10);
}

// ============================================================================
// 8. End-to-End FaceTimeMediaSession Sync Crossbeam-Channel Loopback Test
// ============================================================================

#[test]
fn session_end_to_end_loopback_audio_video_sframe_and_mode_switch() {
    let group_id = "11111111-2222-4333-8444-555555555555";
    let session_id = b"loopback-session-1".to_vec();
    let uuid_a = [0xaa; 16];
    let uuid_b = [0xbb; 16];

    let mut cfg_a = FaceTimeSessionConfig::new(group_id, session_id.clone(), uuid_a, 1001);
    cfg_a.audio_only = false;
    cfg_a.call_mode = CallMode::OneToOne;

    let mut cfg_b = FaceTimeSessionConfig::new(group_id, session_id, uuid_b, 2002);
    cfg_b.audio_only = false;
    cfg_b.call_mode = CallMode::OneToOne;

    let (sess_a, sess_b) = FaceTimeMediaSession::start_loopback_pair(cfg_a, cfg_b).unwrap();

    // Both report Connected immediately
    let ev_a = sess_a.event_receiver().recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(matches!(ev_a, MediaEvent::Connected { .. }));
    let ev_b = sess_b.event_receiver().recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(matches!(ev_b, MediaEvent::Connected { .. }));

    // Install peer MKM keys on both sides (1:1 U+1 SRTP + SFrame)
    sess_a
        .send(MediaCommand::InstallPeerMediaKey {
            participant_id: 2002,
            audio_ssrc: sess_b.audio_ssrc(),
            video_ssrc: sess_b.video_ssrc(),
            mkm: sess_b.local_mkm().mkm,
            mks: sess_b.local_mkm().mks,
            mki: sess_b.local_mkm().short_mki(),
            peer_avc_uuid: uuid_b,
        })
        .unwrap();
    sess_b
        .send(MediaCommand::InstallPeerMediaKey {
            participant_id: 1001,
            audio_ssrc: sess_a.audio_ssrc(),
            video_ssrc: sess_a.video_ssrc(),
            mkm: sess_a.local_mkm().mkm,
            mks: sess_a.local_mkm().mks,
            mki: sess_a.local_mkm().short_mki(),
            peer_avc_uuid: uuid_a,
        })
        .unwrap();

    // Verify PreKey wrapping command produces WrappedPeerKeysReady
    sess_a
        .send(MediaCommand::RegisterPeerPreKey {
            participant_id: 2002,
            prekey_uncompressed: sess_b.local_prekey_uncompressed(),
            peer_avc_uuid: uuid_b,
        })
        .unwrap();
    let wrapped_ev = sess_a.event_receiver().recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(matches!(
        wrapped_ev,
        MediaEvent::WrappedPeerKeysReady {
            peer_participant_id: 2002,
            ..
        }
    ));

    // 1. Send AAC-ELD PT 104 audio from A -> B (encrypted with 1:1 Aes128CmHmacSha2mki32 + RED)
    sess_a
        .send(MediaCommand::SendAudioFrame {
            payload_type: PT_AAC_ELD_24KHZ,
            timestamp: 480,
            data: b"hello-aac-eld-24k".to_vec(),
            control_data: Some(FtAudioControlData {
                voice_activity: true,
                owd_ms: 15,
                ..Default::default()
            }),
        })
        .unwrap();

    let rx_aud = sess_b.event_receiver().recv_timeout(Duration::from_secs(2)).unwrap();
    match rx_aud {
        MediaEvent::AudioFrame {
            participant_id,
            payload_type,
            timestamp,
            data,
            ..
        } => {
            assert_eq!(participant_id, 1001);
            assert_eq!(payload_type, PT_AAC_ELD_24KHZ);
            assert_eq!(timestamp, 480);
            assert_eq!(data, b"hello-aac-eld-24k");
        }
        other => panic!("expected AudioFrame, got {other:?}"),
    }

    // 2. Send H.264 PT 123 keyframe with ImageDescription + AVFeature footer from B -> A
    let sps = vec![0x67, 0x42, 0xe0, 0x1f, 0x01];
    let pps = vec![0x68, 0xce, 0x3c, 0x80];
    let desc = AppleImageDescription::new_h264(1280, 720, vec![sps], vec![pps]).unwrap();
    let footer = AvFeatureFooter::new().with_entry(avfeature_tags::RVRA1, [0x00, 0x00, 0x01]);
    let mut idr = vec![0x00, 0x00, 0x00, 0x01, 0x65];
    idr.extend(vec![0x77; 1500]); // multi-packet FU-A!

    sess_b
        .send(MediaCommand::SendVideoFrame {
            codec: VideoCodec::H264,
            timestamp: 24_000,
            is_keyframe: true,
            annex_b: idr,
            image_description: Some(desc.clone()),
            av_footer: Some(footer.clone()),
            rotation: VideoRotation::Deg90,
            camera_status: CameraStatus::Front,
        })
        .unwrap();

    let rx_vid = sess_a.event_receiver().recv_timeout(Duration::from_secs(2)).unwrap();
    match rx_vid {
        MediaEvent::VideoFrame {
            participant_id,
            codec,
            is_keyframe,
            image_description,
            av_features,
            rotation,
            ..
        } => {
            assert_eq!(participant_id, 2002);
            assert_eq!(codec, VideoCodec::H264);
            assert!(is_keyframe);
            assert_eq!(image_description, Some(desc));
            assert_eq!(av_features, Some(footer));
            assert_eq!(rotation, VideoRotation::Deg90);
        }
        other => panic!("expected VideoFrame, got {other:?}"),
    }

    // 3. Send SFrame VCControlChannelV2 keyframe request & mute toggle from A -> B
    sess_a
        .send(MediaCommand::RequestKeyFrame {
            peer_participant_id: 2002,
            ssrc: sess_b.video_ssrc(),
            stream_id: 1001,
        })
        .unwrap();

    let kf_ev = sess_b.event_receiver().recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(matches!(
        kf_ev,
        MediaEvent::KeyFrameRequested {
            participant_id: 1001,
            stream_id: 1001,
            ..
        }
    ));
    let ctrl_ev = sess_b.event_receiver().recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(matches!(ctrl_ev, MediaEvent::ControlMessage { participant_id: 1001, .. }));

    // 4. Switch BOTH peers to Group mode (Aes128CmMkiNoAuth) and send another audio frame!
    sess_a.send(MediaCommand::SetCallMode(CallMode::Group)).unwrap();
    sess_b.send(MediaCommand::SetCallMode(CallMode::Group)).unwrap();
    // Drain the OneToOneEnabledState control messages
    let _ = sess_a.event_receiver().recv_timeout(Duration::from_secs(2)).unwrap();
    let _ = sess_b.event_receiver().recv_timeout(Duration::from_secs(2)).unwrap();

    sess_a
        .send(MediaCommand::SendAudioFrame {
            payload_type: PT_AAC_ELD_24KHZ,
            timestamp: 960,
            data: b"group-gft-audio".to_vec(),
            control_data: None,
        })
        .unwrap();
    let rx_gft = sess_b.event_receiver().recv_timeout(Duration::from_secs(2)).unwrap();
    match rx_gft {
        MediaEvent::AudioFrame { data, timestamp, .. } => {
            assert_eq!(timestamp, 960);
            assert_eq!(data, b"group-gft-audio");
        }
        other => panic!("expected GFT AudioFrame, got {other:?}"),
    }

    // 5. Stats snapshot & clean hangup
    sess_a.send(MediaCommand::RequestStats).unwrap();
    let stats_ev = sess_a.event_receiver().recv_timeout(Duration::from_secs(2)).unwrap();
    match stats_ev {
        MediaEvent::Stats(s) => {
            assert_eq!(s.audio_packets_sent, 2);
            assert!(s.video_packets_received >= 2);
            assert_eq!(s.peers_registered, 1);
            assert_eq!(s.call_mode, Some(CallMode::Group));
        }
        other => panic!("expected Stats, got {other:?}"),
    }

    sess_a.shutdown();
    sess_b.shutdown();
}

#[test]
fn video_h264_fragmented_image_description_and_hevc_24khz_pipeline() {
    // 1. Force FU-A fragmentation of H.264 Apple ImageDescription (small MTU = 50)
    let sps = vec![0x67, 0x42, 0xe0, 0x1f, 0xda, 0x05];
    let pps = vec![0x68, 0xce, 0x3c, 0x80];
    let h264_desc = AppleImageDescription::new_h264(1280, 720, vec![sps], vec![pps]).unwrap();
    let desc_bytes = h264_desc.encode();
    let mut annex_b = ANNEXB_START_CODE.to_vec();
    annex_b.extend_from_slice(&desc_bytes);

    let frags = H264RtpPacketizer::packetize(&annex_b, 50).unwrap();
    assert!(frags.len() >= 3, "ImageDescription must be fragmented via FU-A");
    let mut depkt = H264RtpDepacketizer::default();
    let mut out = Vec::new();
    for f in &frags {
        out.extend_from_slice(&depkt.depacketize(f).unwrap());
    }
    let parsed = AppleImageDescription::parse(&out).unwrap();
    assert_eq!(parsed, h264_desc);

    // 2. Full 24 kHz HEVC (PT 100) VideoRtpSender -> VideoRtpReceiver pipeline
    let vps = vec![0x40, 0x01, 0x0c, 0x01, 0xff, 0xff];
    let hevc_sps = vec![0x42, 0x01, 0x01, 0x01, 0x60, 0x00];
    let hevc_pps = vec![0x44, 0x01, 0xc0, 0xf7, 0xc0];
    let hevc_desc = AppleImageDescription::new_hevc(
        1920,
        1080,
        vec![vps.clone()],
        vec![hevc_sps.clone()],
        vec![hevc_pps.clone()],
    );
    let footer = AvFeatureFooter::new()
        .with_entry(avfeature_tags::CH1, [0x00, 0x00, 0x02])
        .with_entry(avfeature_tags::SW, [0x01]);
    let mut hevc_idr = vec![0x00, 0x00, 0x00, 0x01, 0x26, 0x01]; // IDR_W_RADL
    hevc_idr.extend(vec![0x55; 350]);

    let mut tx = VideoRtpSender::new(0x9988_7766, 120);
    let mut rx = VideoRtpReceiver::new();
    let pkts = tx
        .build_frame_packets(
            VideoCodec::Hevc,
            48_000,
            true,
            &hevc_idr,
            Some(&hevc_desc),
            Some(&footer),
            VideoRotation::Deg180,
            CameraStatus::External,
        )
        .unwrap();
    assert!(pkts.len() >= 4);

    let mut got = None;
    for p in &pkts {
        assert_eq!(parse_rtp_header(p).unwrap().payload_type, PT_HEVC);
        if let Some(frame) = rx.process_rtp(p).unwrap() {
            got = Some(frame);
        }
    }
    let frame = got.expect("HEVC frame reassembled");
    assert_eq!(frame.codec, VideoCodec::Hevc);
    assert!(frame.is_keyframe);
    assert_eq!(frame.image_description, Some(hevc_desc));
    assert_eq!(frame.av_features, Some(footer));
    let nals = split_annex_b_nals(&frame.annex_b);
    assert_eq!(nals.len(), 4); // VPS, SPS, PPS, IDR
    assert_eq!(nals[0], vps.as_slice());
    assert_eq!(nals[1], hevc_sps.as_slice());
    assert_eq!(nals[2], hevc_pps.as_slice());
    assert_eq!(nals[3], &hevc_idr[4..]);
}

#[test]
fn session_audio_only_mute_gating_and_video_upgrade_loopback() {
    let group_id = "22222222-3333-4444-8555-666666666666";
    let session_id = b"upgrade-session".to_vec();
    let uuid_a = [0x11; 16];
    let uuid_b = [0x22; 16];

    let cfg_a = FaceTimeSessionConfig::new(group_id, session_id.clone(), uuid_a, 10);
    let cfg_b = FaceTimeSessionConfig::new(group_id, session_id, uuid_b, 20);
    // Default config is audio_only = true
    assert!(cfg_a.audio_only);

    let (sess_a, sess_b) = FaceTimeMediaSession::start_loopback_pair(cfg_a, cfg_b).unwrap();
    let _ = sess_a.event_receiver().recv_timeout(Duration::from_secs(2)).unwrap();
    let _ = sess_b.event_receiver().recv_timeout(Duration::from_secs(2)).unwrap();

    sess_a
        .send(MediaCommand::InstallPeerMediaKey {
            participant_id: 20,
            audio_ssrc: sess_b.audio_ssrc(),
            video_ssrc: sess_b.video_ssrc(),
            mkm: sess_b.local_mkm().mkm,
            mks: sess_b.local_mkm().mks,
            mki: sess_b.local_mkm().short_mki(),
            peer_avc_uuid: uuid_b,
        })
        .unwrap();
    sess_b
        .send(MediaCommand::InstallPeerMediaKey {
            participant_id: 10,
            audio_ssrc: sess_a.audio_ssrc(),
            video_ssrc: sess_a.video_ssrc(),
            mkm: sess_a.local_mkm().mkm,
            mks: sess_a.local_mkm().mks,
            mki: sess_a.local_mkm().short_mki(),
            peer_avc_uuid: uuid_a,
        })
        .unwrap();

    // Mute A -> B receives StreamGroupState(is_muted=true), and audio sent while muted is suppressed
    sess_a.send(MediaCommand::SetAudioMuted(true)).unwrap();
    let mute_ev = sess_b.event_receiver().recv_timeout(Duration::from_secs(2)).unwrap();
    match mute_ev {
        MediaEvent::ControlMessage { message, .. } => match message.message {
            Some(vccc_message_wrapper::Message::StreamGroupState(s)) => {
                assert_eq!(s.stream_group_id, StreamGroupKind::StreamGroupMicrophone as u32);
                assert!(s.is_muted);
            }
            other => panic!("expected StreamGroupState, got {other:?}"),
        },
        other => panic!("expected ControlMessage, got {other:?}"),
    }

    sess_a
        .send(MediaCommand::SendAudioFrame {
            payload_type: PT_AAC_ELD_24KHZ,
            timestamp: 480,
            data: b"suppressed-while-muted".to_vec(),
            control_data: None,
        })
        .unwrap();
    assert!(sess_b.event_receiver().recv_timeout(Duration::from_millis(80)).is_err());

    // Upgrade A from audio-only to video -> B receives StreamGroupState(camera enabled) + HEVC frame!
    sess_a.send(MediaCommand::RequestVideoUpgrade).unwrap();
    let upg_ev = sess_b.event_receiver().recv_timeout(Duration::from_secs(2)).unwrap();
    match upg_ev {
        MediaEvent::ControlMessage { message, .. } => match message.message {
            Some(vccc_message_wrapper::Message::StreamGroupState(s)) => {
                assert_eq!(s.stream_group_id, StreamGroupKind::StreamGroupCamera as u32);
                assert!(!s.is_muted);
            }
            other => panic!("expected camera StreamGroupState, got {other:?}"),
        },
        other => panic!("expected ControlMessage, got {other:?}"),
    }

    let hevc_idr = vec![0x00, 0x00, 0x00, 0x01, 0x26, 0x01, 0xaa, 0xbb, 0xcc];
    sess_a
        .send(MediaCommand::SendVideoFrame {
            codec: VideoCodec::Hevc,
            timestamp: 24_000,
            is_keyframe: true,
            annex_b: hevc_idr,
            image_description: None,
            av_footer: None,
            rotation: VideoRotation::Deg0,
            camera_status: CameraStatus::Front,
        })
        .unwrap();
    let vid_ev = sess_b.event_receiver().recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(matches!(
        vid_ev,
        MediaEvent::VideoFrame {
            codec: VideoCodec::Hevc,
            is_keyframe: true,
            ..
        }
    ));

    sess_a.shutdown();
    sess_b.shutdown();
}

#[test]
fn parsers_reject_malformed_and_truncated_inputs_without_panicking() {
    assert!(QrMessage::decode(&[]).is_err());
    assert!(QrMessage::decode(&[0x00, 0x00]).is_err()); // version 0 invalid
    assert!(QrMessage::decode(&[0x10, 0x01, 0xaa]).is_err()); // truncated participant_id

    assert!(TurnChannelData::decode(&[0x00, 0x01, 0x00, 0x00]).is_err());
    assert!(LinkMessage::decode(&[0x00, 0x09, 0x00, 0x01, 0x00, 0x00]).is_err());
    assert!(StunBindingMessage::decode_and_verify(&[0u8; 20], b"key").is_err());

    assert!(parse_rtp_header(&[0u8; 4]).is_err());
    assert!(parse_rtp_header(&[0x40; 12]).is_err()); // version != 2
    assert!(SFrameHeader::decode(&[]).is_err());
    assert!(SFrameHeader::decode(&[0x00]).is_err()); // ctr_len == 0
    assert!(SFrameHeader::decode(&[0x48]).is_err()); // X=1, KLEN=0

    assert!(depacketize_red(0, &[]).is_err());
    assert!(depacketize_red(0, &[0x80, 0x00]).is_err()); // truncated RED header

    assert!(AppleImageDescription::parse(&[0x00, 0x01, 0x02]).is_err());
    assert!(Gf16RsFec::new(0, 4).is_err());
    assert!(Gf16RsFec::new(10, 6).is_err()); // k + m = 16 > 15
}

#[test]
fn session_buffers_early_sframe_control_packet_until_peer_key_installed() {
    let group_id = "33333333-4444-4555-8666-777777777777";
    let session_id = b"early-sframe-session".to_vec();
    let uuid_a = [0x31; 16];
    let uuid_b = [0x42; 16];

    let cfg_a = FaceTimeSessionConfig::new(group_id, session_id.clone(), uuid_a, 101);
    let cfg_b = FaceTimeSessionConfig::new(group_id, session_id, uuid_b, 202);
    let (sess_a, sess_b) = FaceTimeMediaSession::start_loopback_pair(cfg_a, cfg_b).unwrap();
    let _ = sess_a.event_receiver().recv_timeout(Duration::from_secs(2)).unwrap();
    let _ = sess_b.event_receiver().recv_timeout(Duration::from_secs(2)).unwrap();

    // Install ONLY peer B's key on A; intentionally do NOT install peer A's key on B yet!
    sess_a
        .send(MediaCommand::InstallPeerMediaKey {
            participant_id: 202,
            audio_ssrc: sess_b.audio_ssrc(),
            video_ssrc: sess_b.video_ssrc(),
            mkm: sess_b.local_mkm().mkm,
            mks: sess_b.local_mkm().mks,
            mki: sess_b.local_mkm().short_mki(),
            peer_avc_uuid: uuid_b,
        })
        .unwrap();

    // Send a mute SFrame control packet from A -> B BEFORE B has A's media keys.
    sess_a.send(MediaCommand::SetAudioMuted(true)).unwrap();
    // B must NOT emit a spurious decryption error while awaiting A's key.
    assert!(
        sess_b
            .event_receiver()
            .recv_timeout(Duration::from_millis(60))
            .is_err(),
        "early SFrame packet arriving before peer key install must be buffered, not errored"
    );

    // Now install A's key on B -> B must immediately replay and emit the buffered ControlMessage.
    sess_b
        .send(MediaCommand::InstallPeerMediaKey {
            participant_id: 101,
            audio_ssrc: sess_a.audio_ssrc(),
            video_ssrc: sess_a.video_ssrc(),
            mkm: sess_a.local_mkm().mkm,
            mks: sess_a.local_mkm().mks,
            mki: sess_a.local_mkm().short_mki(),
            peer_avc_uuid: uuid_a,
        })
        .unwrap();
    let replayed = sess_b
        .event_receiver()
        .recv_timeout(Duration::from_secs(2))
        .expect("replayed ControlMessage after InstallPeerMediaKey");
    match replayed {
        MediaEvent::ControlMessage {
            participant_id,
            message,
        } => {
            assert_eq!(participant_id, 101);
            match message.message {
                Some(vccc_message_wrapper::Message::StreamGroupState(s)) => {
                    assert_eq!(
                        s.stream_group_id,
                        StreamGroupKind::StreamGroupMicrophone as u32
                    );
                    assert!(s.is_muted);
                }
                other => panic!("expected StreamGroupState, got {other:?}"),
            }
        }
        other => panic!("expected replayed ControlMessage, got {other:?}"),
    }

    sess_a.shutdown();
    sess_b.shutdown();
}
