//! End-to-end integration and security tests for `enclave-crypto-bridge`.

use base64::Engine as _;
use enclave_crypto_bridge::cloudkit_bridge::{
    build_record_delete_operation, MiCZone, ALL_MIC_ZONES, RECENTLY_DELETED_RETENTION_SECS,
    RECOVERABLE_MESSAGE_DELETE_ZONE, SCHEDULED_MESSAGE_ZONE,
};
use enclave_crypto_bridge::ecosystem::format_public_kt_fingerprint_bound;
use enclave_crypto_bridge::error::scrub_secrets;
use enclave_crypto_bridge::mmcs_bridge::{
    MmcsDownloadAttempt, MmcsRefreshProvider, MAX_MMCS_REFRESH_ATTEMPTS,
};
use enclave_crypto_bridge::protocol::{
    decode_core_bridge_event, parse_bridge_request, BridgeEvent, BridgeOutbound, BridgeResponse,
    DeliveryStatusTag, EncryptionTier, KeyVerificationState, PeerReachability, ServiceKind,
    StickerDescriptor, BRIDGE_MAX_FRAME_BYTES, BRIDGE_PROTOCOL_VERSION,
};
use enclave_crypto_bridge::sender_key_wire::{WiredSenderKeyEngine, DEFAULT_SENDER_KEY_THRESHOLD};
use enclave_crypto_bridge::sync_commands::{
    build_send_later_immessage, build_sticker_tapback_payload, decode_send_later_control,
    dispatch_sync_command, encode_audio_saved_receipt, encode_delete_sync, encode_mark_unread_sync,
    encode_nickname_sync, encode_peer_sync, encode_read_sync, encode_send_later_control,
    encode_spam_report, encode_spam_report_ack, encode_storage_flush_ack, filter_self_sync_targets,
    parse_send_later_inner_payload, parse_sticker_tapback_payload, DecodedSyncCommand,
    DeleteSyncPayload, MarkUnreadSyncPayload, NicknameSyncAction, NicknameSyncPayload,
    PeerSyncPayload, ReadSyncPayload, SendLaterControlOp, SpamReportAckPayload, SpamReportPayload,
    SpamReportReason, AMT_STICKER_TAPBACK_ADD, AMT_STICKER_TAPBACK_REMOVE, CMD_AUDIO_SAVED_RECEIPT,
    CMD_REPORT_SPAM, CMD_REPORT_SPAM_ACK, CMD_STORAGE_FLUSH_ACK, CMD_SYNC_CHAT_STATE,
    CMD_SYNC_DELETE, CMD_SYNC_MARK_UNREAD, CMD_SYNC_NICKNAME, CMD_SYNC_PEER_MESSAGE,
    CMD_SYNC_READ_STATE, SCHEDULE_TYPE_SEND_LATER,
};
use enclave_crypto_bridge::transport::{read_frame_capped, write_frame_capped};
use enclave_crypto_bridge::{
    BridgeError, BridgeResult, BridgeSession, BridgeWorker, TransportMode, WorkerMode,
};
use imsg::cloudkit_proto as ckdp;
use imsg::kt::{
    ecvrf_proof_to_hash, ecvrf_prove, map_empty_hash, map_leaf_hash, merkle_leaf_hash,
    merkle_node_hash, merkle_root_from_leaves, KtGossipData, SignedTreeHead,
};
use imsg::messages::{DeviceTarget, IdsPublicIdentity, PeerCapabilities};
use imsg::sender_key::SenderKeyMaterial;
use imsg::sms_reg::{SmsRelayDevice, SmsRelayEnableResponse};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{json, Value};
use std::io::Cursor;
use zeroize::Zeroizing;

fn make_worker(mode: WorkerMode) -> BridgeWorker {
    let session =
        BridgeSession::new_local_loopback("mailto:alice@example.com", None).expect("session init");
    BridgeWorker::new(session, mode)
}

fn make_device(participant: &str, token_byte: u8, linked_uris: Vec<&str>) -> DeviceTarget {
    DeviceTarget {
        participant: participant.to_owned(),
        push_token: vec![token_byte; 32],
        session_token: Vec::new(),
        identity: IdsPublicIdentity {
            ec_public: Vec::new(),
            rsa_public_der: Vec::new(),
        },
        ngm: None,
        tetra: None,
        capabilities: PeerCapabilities::default(),
        linked_uris: linked_uris.into_iter().map(str::to_owned).collect(),
    }
}

fn parse_json_line(out: &BridgeOutbound) -> Value {
    let line = out.encode_ndjson().expect("encode ndjson");
    assert!(line.ends_with('\n'));
    assert!(line.len() <= BRIDGE_MAX_FRAME_BYTES);
    serde_json::from_str(line.trim()).expect("valid json")
}

// ---------------------------------------------------------------------------
// 1. Exact NDJSON v1 compatibility with `enclave-blood/crypto_bridge.blood`
// ---------------------------------------------------------------------------

#[test]
fn crypto_bridge_blood_all_19_commands_and_events_wire_compatible() {
    let mut worker = make_worker(WorkerMode::CoreUi);

    // 1. send_message (verbatim JSON emitted by `crypto_bridge.blood::encode_bridge_command`)
    let send_frame = r#"{"v":1,"id":1,"kind":"send_message","chat_id":"tel:+15551234567","client_temp_guid":"temp-1","service":"imessage","text":"Hello Blood","reply_to_guid":"orig-0"}"#;
    let out = worker.handle_frame(send_frame);
    assert_eq!(out.len(), 1);
    let ev = decode_core_bridge_event(&out[0].encode_ndjson().unwrap()).unwrap();
    match ev {
        BridgeEvent::SendConfirmed {
            request_id,
            chat_id,
            client_temp_guid,
            wire_guid,
            service,
        } => {
            assert_eq!(request_id, 1);
            assert_eq!(chat_id, "tel:+15551234567");
            assert_eq!(client_temp_guid, "temp-1");
            assert!(!wire_guid.is_empty());
            assert_eq!(service, ServiceKind::IMessage);
            assert_eq!(
                worker.session().outbound_encryption(&wire_guid),
                Some(EncryptionTier::Pq3Tetra)
            );
        }
        other => panic!("expected SendConfirmed, got {other:?}"),
    }

    // 2. schedule_send_later
    let sched_frame = r#"{"v":1,"id":2,"kind":"schedule_send_later","chat_id":"tel:+15551234567","client_temp_guid":"temp-sched","service":"imessage","text":"Morning!","send_at_unix_s":1800000000}"#;
    let out = worker.handle_frame(sched_frame);
    assert_eq!(out.len(), 1);
    let sched_guid = match decode_core_bridge_event(&out[0].encode_ndjson().unwrap()).unwrap() {
        BridgeEvent::SendConfirmed {
            request_id: 2,
            wire_guid,
            ..
        } => wire_guid,
        other => panic!("expected SendConfirmed for schedule, got {other:?}"),
    };

    // 3. edit_message
    let edit_frame = r#"{"v":1,"id":3,"kind":"edit_message","chat_id":"tel:+15551234567","target_guid":"orig-0","new_text":"Edited text"}"#;
    let out = worker.handle_frame(edit_frame);
    assert!(matches!(
        decode_core_bridge_event(&out[0].encode_ndjson().unwrap()).unwrap(),
        BridgeEvent::SendConfirmed { request_id: 3, .. }
    ));

    // 4. unsend_message
    let unsend_frame = r#"{"v":1,"id":4,"kind":"unsend_message","chat_id":"tel:+15551234567","target_guid":"orig-0"}"#;
    let out = worker.handle_frame(unsend_frame);
    assert!(matches!(
        decode_core_bridge_event(&out[0].encode_ndjson().unwrap()).unwrap(),
        BridgeEvent::SendConfirmed { request_id: 4, .. }
    ));

    // 5. toggle_tapback (classic, emoji, and sticker with vaulted key + valid Apple URL)
    for (id, tag) in [(5u64, "classic:heart"), (6, "emoji:🚀")] {
        let f = format!(
            r#"{{"v":1,"id":{id},"kind":"toggle_tapback","chat_id":"tel:+15551234567","target_guid":"orig-0","reaction":"{tag}","enable":true}}"#
        );
        let out = worker.handle_frame(&f);
        assert!(matches!(
            decode_core_bridge_event(&out[0].encode_ndjson().unwrap()).unwrap(),
            BridgeEvent::SendConfirmed { request_id, .. } if request_id == id
        ));
    }
    let (stk_up, _) = worker
        .session_mut()
        .mmcs
        .prepare_v1_upload(b"png-sticker-bytes", "cat.png")
        .unwrap();
    let sticker_tapback_req = json!({
        "v": 1,
        "id": 7,
        "kind": "toggle_tapback",
        "chat_id": "tel:+15551234567",
        "target_guid": "orig-0",
        "reaction": "sticker:STK-1",
        "enable": true,
        "sticker": {
            "attachment_guid": "STK-1",
            "filename": "cat.png",
            "mime_type": "image/png",
            "mmcs_url": "https://p55-content.icloud.com/asset/stk-1",
            "mmcs_owner": "owner-1",
            "mmcs_signature_hex": stk_up.file_sig_hex,
            "key_handle": stk_up.key_handle,
            "file_size": 17,
            "scale": 1.25,
            "rotation_deg": 15.0,
            "offset_x": 0.1,
            "offset_y": -0.2
        }
    })
    .to_string();
    let out = worker.handle_frame(&sticker_tapback_req);
    assert!(matches!(
        decode_core_bridge_event(&out[0].encode_ndjson().unwrap()).unwrap(),
        BridgeEvent::SendConfirmed { request_id: 7, .. }
    ));

    // 6. retry_message (fallback_to_sms fails closed when unpaired!)
    let retry_sms = r#"{"v":1,"id":8,"kind":"retry_message","chat_id":"tel:+15551234567","guid":"temp-1","fallback_to_sms":true}"#;
    let out = worker.handle_frame(retry_sms);
    assert!(matches!(
        decode_core_bridge_event(&out[0].encode_ndjson().unwrap()).unwrap(),
        BridgeEvent::SendFailed {
            request_id: 8,
            can_fallback_sms: false,
            ..
        }
    ));

    // 7. query_reachability
    let reach_frame =
        r#"{"v":1,"id":9,"kind":"query_reachability","handle_uri":"mailto:bob@example.com"}"#;
    let out = worker.handle_frame(reach_frame);
    assert_eq!(
        decode_core_bridge_event(&out[0].encode_ndjson().unwrap()).unwrap(),
        BridgeEvent::ReachabilityResult {
            request_id: 9,
            handle_uri: "mailto:bob@example.com".into(),
            reachability: PeerReachability::ReachablePq3,
        }
    );

    // 8. set_read_receipt_policy
    let rr_frame = r#"{"v":1,"id":10,"kind":"set_read_receipt_policy","chat_id":"tel:+15551234567","send_receipts":false}"#;
    let out = worker.handle_frame(rr_frame);
    assert_eq!(
        worker.session().read_receipt_policy("tel:+15551234567"),
        Some(false)
    );
    let j = parse_json_line(&out[0]);
    assert_eq!(j["kind"], "response");
    assert_eq!(j["id"], 10);
    assert_eq!(j["ok"], true);

    // 9. verify_contact_key
    let ckv_frame =
        r#"{"v":1,"id":11,"kind":"verify_contact_key","handle_uri":"mailto:bob@example.com"}"#;
    let out = worker.handle_frame(ckv_frame);
    assert!(matches!(
        decode_core_bridge_event(&out[0].encode_ndjson().unwrap()).unwrap(),
        BridgeEvent::KeyVerificationUpdated {
            state: KeyVerificationState::Unavailable,
            ..
        }
    ));

    // 10-11. reschedule_send_later & cancel_send_later
    let resched = format!(
        r#"{{"v":1,"id":12,"kind":"reschedule_send_later","chat_id":"tel:+15551234567","guid":"{sched_guid}","new_send_at_unix_s":1800003600}}"#
    );
    assert_eq!(
        parse_json_line(&worker.handle_frame(&resched)[0])["ok"],
        true
    );

    let cancel = format!(
        r#"{{"v":1,"id":13,"kind":"cancel_send_later","chat_id":"tel:+15551234567","guid":"{sched_guid}"}}"#
    );
    assert_eq!(
        parse_json_line(&worker.handle_frame(&cancel)[0])["ok"],
        true
    );

    // 12-19. Remaining crypto_bridge.blood commands:
    let remaining = [
        r#"{"v":1,"id":14,"kind":"flush_storage_ack","committed_count":7}"#,
        r#"{"v":1,"id":15,"kind":"report_spam","chat_id":"c-spam","message_guid":"M-1","reported_sender":"mailto:spam@bad.invalid","reason":"phishing","block_sender":true}"#,
        r#"{"v":1,"id":16,"kind":"sync_read_state","chat_id":"c-1","last_read_guid":"M-2","timestamp_ns":1000}"#,
        r#"{"v":1,"id":17,"kind":"sync_mark_unread","chat_id":"c-1","unread":true,"timestamp_ns":1001}"#,
        r#"{"v":1,"id":18,"kind":"send_audio_saved_receipt","chat_id":"c-1","guid":"550E8400-E29B-41D4-A716-446655440000"}"#,
        r#"{"v":1,"id":22,"kind":"send_played_receipt","chat_id":"c-1","guid":"550E8400-E29B-41D4-A716-446655440000","recipients":["tel:+15550109999"]}"#,
        r#"{"v":1,"id":19,"kind":"cloudkit_sync_zone","zone_name":"scheduledMessageZone","max_records":50}"#,
        r#"{"v":1,"id":20,"kind":"session_connect","self_handle":"mailto:alice@example.com"}"#,
        r#"{"v":1,"id":21,"kind":"session_keepalive"}"#,
    ];
    for frame in remaining {
        let outs = worker.handle_frame(frame);
        assert!(!outs.is_empty(), "empty output for {frame}");
        for item in &outs {
            assert!(
                item.is_core_ui_compatible(),
                "CoreUi mode emitted incompatible frame: {}",
                item.encode_ndjson().unwrap()
            );
            // Every event in CoreUi mode MUST decode via `decode_core_bridge_event`!
            if let BridgeOutbound::Event(_) = item {
                decode_core_bridge_event(&item.encode_ndjson().unwrap()).unwrap();
            }
        }
    }
    assert!(worker
        .session()
        .is_sender_blocked("mailto:spam@bad.invalid"));
}

// ---------------------------------------------------------------------------
// 2. Stdio Loop + Hardened Unix Domain Socket Round-Trip
// ---------------------------------------------------------------------------

#[test]
fn stdio_loop_emits_ready_recovers_from_bad_frames_and_exits_cleanly() {
    let mut worker = make_worker(WorkerMode::Full);
    let input = concat!(
        "{not-json}\n",
        "{\"v\":99,\"id\":2,\"kind\":\"session_keepalive\"}\n",
        "{\"v\":1,\"id\":3,\"kind\":\"query_reachability\",\"handle_uri\":\"mailto:bob@example.com\"}\n"
    );
    let mut reader = Cursor::new(input.as_bytes());
    let mut output = Vec::new();
    worker
        .run_stdio_loop(&mut reader, &mut output)
        .expect("stdio loop succeeds");

    let text = String::from_utf8(output).expect("utf8 output");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines.len(),
        4,
        "expected ready + 2 errors + 1 reachability: {lines:?}"
    );

    assert!(matches!(
        decode_core_bridge_event(lines[0]).unwrap(),
        BridgeEvent::EngineReady {
            pq3_active: true,
            ..
        }
    ));
    let err1: Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(err1["kind"], "error");
    assert_eq!(err1["code"], "invalid_json");

    let err2: Value = serde_json::from_str(lines[2]).unwrap();
    assert_eq!(err2["kind"], "error");
    assert_eq!(err2["id"], 2);
    assert_eq!(err2["code"], "unsupported_version");

    assert!(matches!(
        decode_core_bridge_event(lines[3]).unwrap(),
        BridgeEvent::ReachabilityResult { request_id: 3, .. }
    ));
}

#[cfg(unix)]
#[test]
fn unix_socket_server_enforces_permissions_peercred_and_roundtrips() {
    use enclave_crypto_bridge::transport::unix_socket::SecureUnixListener;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;

    let tmp_dir = std::env::temp_dir().join(format!(
        "enclave-bridge-sock-test-{}",
        imsg::messages::random_uuid().1
    ));
    let sock_path = tmp_dir.join("enclave-imsg.sock");

    // Refuses to overwrite a regular non-socket file fail-closed!
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let non_sock = tmp_dir.join("not-a-socket");
    std::fs::write(&non_sock, b"keep").unwrap();
    let err = SecureUnixListener::bind(&non_sock)
        .err()
        .expect("must fail");
    assert!(matches!(err, BridgeError::SecurityViolation(_)));
    std::fs::remove_file(&non_sock).unwrap();

    let sock_for_thread = sock_path.clone();
    let mut worker = make_worker(WorkerMode::Full);
    let handle = std::thread::spawn(move || {
        worker
            .run_unix_socket_server(&sock_for_thread, Some(1))
            .expect("unix socket server exits cleanly");
    });

    // Wait cleanly for socket bind + chmod 0600 (zero race under heavy parallel test load).
    for _ in 0..500 {
        if let Ok(meta) = std::fs::metadata(&sock_path) {
            if (meta.permissions().mode() & 0o777) == 0o600 {
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let dir_mode = std::fs::metadata(&tmp_dir).unwrap().permissions().mode() & 0o777;
    let sock_mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);
    assert_eq!(sock_mode, 0o600);

    let stream = UnixStream::connect(&sock_path).expect("connect to bridge socket");
    let mut writer = stream.try_clone().unwrap();
    let mut reader = BufReader::new(stream);

    // 1. Receive initial EngineReady
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert!(matches!(
        decode_core_bridge_event(&line).unwrap(),
        BridgeEvent::EngineReady { .. }
    ));

    // 2. Send keepalive request and read response
    writer
        .write_all(b"{\"v\":1,\"id\":42,\"kind\":\"session_keepalive\"}\n")
        .unwrap();
    writer.flush().unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    let resp: Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(resp["id"], 42);
    assert_eq!(resp["ok"], true);
    assert_eq!(resp["result"]["keepalive_count"], 1);

    drop(writer);
    drop(reader);
    handle.join().expect("server thread joined");
    assert!(!sock_path.exists(), "socket file cleaned up on Drop");
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

// ---------------------------------------------------------------------------
// 3. APNs/IDS Session Lifecycle (sleep/wake, reconnect, push-token rotation, aliases)
// ---------------------------------------------------------------------------

#[test]
fn session_lifecycle_sleep_wake_token_rotation_and_aliases() {
    let mut worker = make_worker(WorkerMode::Full);

    // Alias deduplication & exclusion of primary self_handle
    let out = worker.handle_frame(
        r#"{"v":1,"id":1,"kind":"set_self_aliases","aliases":["mailto:ALICE@example.com","tel:+15550001111","tel:+15550001111","mailto:alice2@icloud.com"]}"#,
    );
    let aliases = &parse_json_line(&out[0])["result"]["aliases"];
    assert_eq!(
        aliases,
        &json!(["tel:+15550001111", "mailto:alice2@icloud.com"])
    );

    // Normal health check (< 5s jump) -> healthy
    let out = worker
        .handle_frame(r#"{"v":1,"id":2,"kind":"session_health_check","boottime_jump_ms":250}"#);
    assert_eq!(out.len(), 1);
    assert_eq!(parse_json_line(&out[0])["result"]["needs_reconnect"], false);

    // Sleep/wake jump (>= 5s) -> degraded lifecycle event + needs_reconnect = true
    let out = worker
        .handle_frame(r#"{"v":1,"id":3,"kind":"session_health_check","boottime_jump_ms":15000}"#);
    assert_eq!(out.len(), 2);
    assert_eq!(parse_json_line(&out[0])["kind"], "session_lifecycle");
    assert_eq!(parse_json_line(&out[0])["state"], "degraded");
    assert_eq!(parse_json_line(&out[1])["result"]["needs_reconnect"], true);

    // Reconnect with push-token rotation triggers re_registration_required = true
    let tok_before = worker.session().push_token().to_vec();
    let out = worker
        .handle_frame(r#"{"v":1,"id":4,"kind":"session_reconnect","reason":"apns_token_rotated"}"#);
    assert_eq!(out.len(), 2);
    let lifecycle = parse_json_line(&out[0]);
    assert_eq!(lifecycle["kind"], "session_lifecycle");
    assert_eq!(lifecycle["token_rotated"], true);
    assert_eq!(lifecycle["re_registration_required"], true);
    assert_ne!(worker.session().push_token(), tok_before.as_slice());
}

// ---------------------------------------------------------------------------
// 4. All macOS 27.2 Cross-Device Sync Commands + Self-Sync Privacy Filter
// ---------------------------------------------------------------------------

#[test]
fn macos_27_2_sync_commands_roundtrip_and_self_only_target_isolation() {
    let guid = "550E8400-E29B-41D4-A716-446655440000";
    let self_tok = vec![0x01; 32];
    let devices = vec![
        make_device("mailto:alice@example.com", 0x01, vec![]), // own device -> EXCLUDE
        make_device("mailto:ALICE@example.com", 0x02, vec![]), // own sibling Mac -> INCLUDE
        make_device("tel:+15550001111", 0x03, vec![]), // own sibling iPhone via alias -> INCLUDE
        make_device(
            "mailto:other@example.com",
            0x04,
            vec!["mailto:alice2@icloud.com"],
        ), // linked URI -> INCLUDE
        make_device("mailto:alice@example.com", 0x02, vec![]), // duplicate token -> DEDUP
        make_device("mailto:bob@example.com", 0x99, vec![]), // third party -> MUST EXCLUDE!
    ];
    let filtered = filter_self_sync_targets(
        &devices,
        "mailto:alice@example.com",
        &["tel:+15550001111".into(), "mailto:alice2@icloud.com".into()],
        &self_tok,
    );
    assert_eq!(filtered.len(), 3);
    assert!(
        filtered
            .iter()
            .all(|d| d.participant != "mailto:bob@example.com"),
        "third-party peer MUST NEVER receive self-sync fanout"
    );

    // c=104 Audio Saved receipt
    let env_104 = encode_audio_saved_receipt(
        guid,
        "mailto:alice@example.com",
        &self_tok,
        &[make_device("mailto:bob@example.com", 0x99, vec![])],
        11,
    )
    .unwrap()
    .expect("envelope");
    let dec_104 = dispatch_sync_command(CMD_AUDIO_SAVED_RECEIPT, &env_104).unwrap();
    assert!(
        matches!(dec_104, DecodedSyncCommand::AudioSaved(ref r) if r.guid == guid && r.msg_id == 11)
    );

    // c=105 Peer Sync
    let p105 = PeerSyncPayload {
        guid: guid.into(),
        chat_id: "chat-1".into(),
        sender: "mailto:alice@example.com".into(),
        participants: vec!["mailto:bob@example.com".into()],
        text: "synced hello".into(),
        service: ServiceKind::IMessage,
        is_outbound: true,
        timestamp_ns: 12345,
        group_id: Some("grp-1".into()),
    };
    let w105 = encode_peer_sync(&p105).unwrap();
    assert_eq!(
        dispatch_sync_command(CMD_SYNC_PEER_MESSAGE, &w105).unwrap(),
        DecodedSyncCommand::PeerSync(p105)
    );

    // c=111 Read Sync
    let p111 = ReadSyncPayload {
        chat_id: "chat-1".into(),
        last_read_guid: guid.into(),
        participants: vec!["mailto:bob@example.com".into()],
        timestamp_ns: 22222,
    };
    let w111 = encode_read_sync(&p111).unwrap();
    assert_eq!(
        dispatch_sync_command(CMD_SYNC_READ_STATE, &w111).unwrap(),
        DecodedSyncCommand::ReadSync(p111)
    );

    // c=119 Delete Sync
    let p119 = DeleteSyncPayload {
        sync_guid: "DEL-SYNC-1".into(),
        chat_id: "chat-1".into(),
        message_guids: vec![guid.into()],
        recoverable: true,
        deleted_at_unix_s: 1_750_000_000,
    };
    let w119 = encode_delete_sync(&p119).unwrap();
    assert_eq!(
        dispatch_sync_command(CMD_SYNC_DELETE, &w119).unwrap(),
        DecodedSyncCommand::DeleteSync(p119)
    );

    // c=124 Mark-Unread vs c=125 Chat-State
    let p124 = MarkUnreadSyncPayload {
        chat_id: "chat-1".into(),
        guid: Some(guid.into()),
        unread: true,
        muted: None,
        pinned: None,
        pin_order: None,
        read_receipts: None,
        timestamp_ns: 33333,
    };
    let (cmd124, w124) = encode_mark_unread_sync(&p124).unwrap();
    assert_eq!(cmd124, CMD_SYNC_MARK_UNREAD);
    assert_eq!(
        dispatch_sync_command(cmd124, &w124).unwrap(),
        DecodedSyncCommand::MarkUnreadSync(p124)
    );

    let p125 = MarkUnreadSyncPayload {
        chat_id: "chat-1".into(),
        guid: None,
        unread: false,
        muted: Some(true),
        pinned: Some(true),
        pin_order: Some(2),
        read_receipts: Some(false),
        timestamp_ns: 33334,
    };
    let (cmd125, w125) = encode_mark_unread_sync(&p125).unwrap();
    assert_eq!(cmd125, CMD_SYNC_CHAT_STATE);
    assert_eq!(
        dispatch_sync_command(cmd125, &w125).unwrap(),
        DecodedSyncCommand::MarkUnreadSync(p125)
    );

    // c=127 Nickname Sync (verifies record_key_bytes is NEVER exposed in Debug or safe JSON!)
    let secret_nk = vec![
        0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB,
        0xCC,
    ];
    let p127 = NicknameSyncPayload {
        nickname_record_id: "NICK-REC-1".into(),
        action: NicknameSyncAction::Share,
        first_name: Some("Alice".into()),
        last_name: Some("Aurora".into()),
        audience_handles: vec!["mailto:bob@example.com".into()],
        poster_sha256_hex: Some("abcd".into()),
        record_key_bytes: Some(Zeroizing::new(secret_nk.clone())),
    };
    let w127 = encode_nickname_sync(&p127).unwrap();
    let dec127 = dispatch_sync_command(CMD_SYNC_NICKNAME, &w127).unwrap();
    assert_eq!(dec127, DecodedSyncCommand::NicknameSync(p127));
    let safe_json = dec127.to_safe_json().to_string();
    assert!(!safe_json.contains(&hex::encode(&secret_nk)));
    assert!(safe_json.contains("\"has_record_key\":true"));

    // c=131 / c=132 Spam Report & Ack
    let p131 = SpamReportPayload {
        report_guid: "RPT-1".into(),
        chat_id: "chat-spam".into(),
        message_guid: guid.into(),
        reported_sender: "tel:+15559990000".into(),
        reason: SpamReportReason::Phishing,
        block_sender: true,
        timestamp_ns: 44444,
    };
    let w131 = encode_spam_report(&p131).unwrap();
    assert_eq!(
        dispatch_sync_command(CMD_REPORT_SPAM, &w131).unwrap(),
        DecodedSyncCommand::SpamReport(p131)
    );

    let p132 = SpamReportAckPayload {
        report_guid: "RPT-1".into(),
        message_guid: guid.into(),
        accepted: true,
        status_code: 0,
    };
    let w132 = encode_spam_report_ack(&p132).unwrap();
    assert_eq!(
        dispatch_sync_command(CMD_REPORT_SPAM_ACK, &w132).unwrap(),
        DecodedSyncCommand::SpamReportAck(p132)
    );

    // c=160 Storage Flush Ack
    let (ack160, w160) = encode_storage_flush_ack(Some(guid), 77, 15).unwrap();
    assert_eq!(
        dispatch_sync_command(CMD_STORAGE_FLUSH_ACK, &w160).unwrap(),
        DecodedSyncCommand::StorageFlushAck(ack160)
    );

    // BridgeSession incoming dispatch verifies state effects + fail-closed self-device auth
    let mut session = BridgeSession::new_local_loopback("mailto:alice@example.com", None).unwrap();
    let evs = session
        .ingest_incoming_sync_command(CMD_AUDIO_SAVED_RECEIPT, &env_104, false)
        .unwrap();
    assert!(evs.iter().any(|e| matches!(
        e,
        BridgeEvent::DeliveryUpdated {
            status: DeliveryStatusTag::Saved,
            ..
        }
    )));
    // Unauthenticated non-self sender MUST be rejected on c=119 and c=131!
    assert!(matches!(
        session.ingest_incoming_sync_command(CMD_SYNC_DELETE, &w119, false),
        Err(BridgeError::SecurityViolation(_))
    ));
    assert!(matches!(
        session.ingest_incoming_sync_command(CMD_REPORT_SPAM, &w131, false),
        Err(BridgeError::SecurityViolation(_))
    ));
    assert!(!session.is_sender_blocked("tel:+15559990000"));
    // Authenticated self-device c=131 succeeds!
    let _ = session
        .ingest_incoming_sync_command(CMD_REPORT_SPAM, &w131, true)
        .unwrap();
    assert!(session.is_sender_blocked("tel:+15559990000"));

    // Inner command mismatch rejected fail-closed (c=111 bytes dispatched as c=119)
    assert!(dispatch_sync_command(CMD_SYNC_DELETE, &w111).is_err());

    // Large recipient list (>95 recipients) has zero u8 overflow panic in audio saved receipt!
    let many_recips: Vec<String> = (0..120)
        .map(|i| format!("mailto:user{i}@example.com"))
        .collect();
    let (saved_ev, saved_meta) = session
        .send_audio_saved_receipt("big-group", guid, &many_recips)
        .unwrap();
    assert!(matches!(
        saved_ev,
        BridgeEvent::DeliveryUpdated {
            status: DeliveryStatusTag::Saved,
            ..
        }
    ));
    assert_eq!(saved_meta["target_count"], 120);

    // c=103 Played receipt protocol + session validation
    let (played_ev, played_meta) = session
        .send_played_receipt("c-1", guid, &["tel:+15550109999".to_owned()])
        .unwrap();
    assert!(matches!(
        played_ev,
        BridgeEvent::DeliveryUpdated {
            status: DeliveryStatusTag::Played,
            ..
        }
    ));
    assert_eq!(played_meta["command"], 103);
    assert_eq!(played_meta["target_count"], 1);
    assert!(played_meta["wire_bytes"].as_u64().unwrap_or(0) > 0);
    assert!(session.send_played_receipt("c-1", "   ", &[]).is_err());
    assert!(session
        .send_played_receipt("c-1", "bad\nguid", &["tel:+15550109999".to_owned()])
        .is_err());

    // Outbound send_audio_message emits AttachmentSent (with accurate MIME) + SendConfirmed
    let tmp_opus = std::env::temp_dir().join(format!(
        "enclave-test-audio-{}.opus",
        std::process::id()
    ));
    std::fs::write(&tmp_opus, b"OggS\x00\x02fakeopuspayload").unwrap();
    let (att_ev, conf_ev, aud_meta) = session.send_audio_message(
        99,
        "tel:+15550109999",
        "temp-aud-99",
        ServiceKind::IMessage,
        tmp_opus.to_str().unwrap(),
        2500,
        &[10, 40, 80],
        None,
        &[],
        None,
    );
    let _ = std::fs::remove_file(&tmp_opus);
    match att_ev.expect("send_audio_message must emit AttachmentSent") {
        BridgeEvent::AttachmentSent {
            client_temp_guid,
            wire_guid,
            mime_type,
            kind,
            ..
        } => {
            assert_eq!(client_temp_guid, "temp-aud-99");
            assert_eq!(wire_guid, "WIRE-temp-aud-99");
            assert_eq!(mime_type, "audio/ogg");
            assert_eq!(kind, "audio");
        }
        other => panic!("expected AttachmentSent, got {other:?}"),
    }
    assert!(matches!(
        conf_ev,
        BridgeEvent::SendConfirmed { ref wire_guid, .. } if wire_guid == "WIRE-temp-aud-99"
    ));
    assert_eq!(aud_meta["wire_guid"], "WIRE-temp-aud-99");
}

// ---------------------------------------------------------------------------
// 5. Wired O(1) Group Sender Keys (`imsg::sender_key`)
// ---------------------------------------------------------------------------

#[test]
fn sender_key_o1_distribution_out_of_order_replay_and_rotation_lockout() {
    let mut alice = WiredSenderKeyEngine::generate().unwrap();
    let mut bob = WiredSenderKeyEngine::generate().unwrap();
    let mut charlie = WiredSenderKeyEngine::generate().unwrap();

    assert_eq!(alice.group_threshold(), DEFAULT_SENDER_KEY_THRESHOLD);
    assert!(!alice.should_use_sender_key(Some("grp-1"), 2, false));
    assert!(alice.should_use_sender_key(Some("grp-1"), 3, false));
    assert!(alice.should_use_sender_key(Some("grp-1"), 2, true));

    let bob_tok = vec![0xB0; 32];
    let charlie_tok = vec![0xC0; 32];
    let bundle = alice
        .prepare_distribution("grp-1", 101, &[bob_tok.clone(), charlie_tok.clone()])
        .unwrap();
    assert_eq!(bundle.pending_tokens.len(), 2);

    // Wrap via pairwise distribution envelope (`skd=1`) and distribute to Bob & Charlie
    let pairwise_wire =
        WiredSenderKeyEngine::wrap_pairwise_distribution_inner(&bundle.material_bplist, "grp-1");
    let (outer_gid, unwrapped) =
        WiredSenderKeyEngine::unwrap_pairwise_distribution_inner(&pairwise_wire).unwrap();
    assert_eq!(outer_gid, "grp-1");
    bob.ingest_pairwise_distribution_inner(&pairwise_wire, Some("grp-1"))
        .unwrap();
    charlie.ingest_peer_key_bplist(&unwrapped).unwrap();
    alice.mark_distributed("grp-1", &bundle.pending_tokens);

    // Duplicate (group_id, key_index) slot overwrite MUST fail closed (replay-window reset guard)!
    assert!(matches!(
        bob.ingest_peer_key_bplist(&unwrapped),
        Err(BridgeError::SecurityViolation(_))
    ));

    // Mismatched outer pairwise wrapper `gid` MUST fail closed!
    let spoofed_wrapper = WiredSenderKeyEngine::wrap_pairwise_distribution_inner(
        &bundle.material_bplist,
        "grp-spoofed",
    );
    assert!(matches!(
        charlie.ingest_pairwise_distribution_inner(&spoofed_wrapper, None),
        Err(BridgeError::SecurityViolation(_))
    ));

    // SenderKeyMaterial without P-256 signing public key MUST fail closed!
    let mut unsigned_mat = SenderKeyMaterial::from_bplist(&unwrapped).unwrap();
    unsigned_mat.key_index[0] ^= 0x55;
    unsigned_mat.sender_signing_pub.clear();
    assert!(matches!(
        bob.ingest_peer_material(unsigned_mat),
        Err(BridgeError::SecurityViolation(_))
    ));

    // Second distribution call sees 0 pending devices
    let again = alice
        .prepare_distribution("grp-1", 101, &[bob_tok.clone(), charlie_tok.clone()])
        .unwrap();
    assert_eq!(again.pending_tokens.len(), 0);
    assert_eq!(again.summary.already_distributed_count, 2);

    // O(1) seal 3 messages once on Alice
    let m1 = alice.seal_group_payload("grp-1", b"msg-one").unwrap();
    let m2 = alice.seal_group_payload("grp-1", b"msg-two").unwrap();
    let m3 = alice.seal_group_payload("grp-1", b"msg-three").unwrap();

    // Bob opens OUT-OF-ORDER (m3 -> m1 -> m2)
    assert_eq!(
        bob.open_group_payload(&m3.wire_bplist).unwrap().1,
        b"msg-three"
    );
    assert_eq!(
        bob.open_group_payload(&m1.wire_bplist).unwrap().1,
        b"msg-one"
    );
    assert_eq!(
        bob.open_group_payload(&m2.wire_bplist).unwrap().1,
        b"msg-two"
    );

    // Replay of m2 fails closed!
    assert!(bob.open_group_payload(&m2.wire_bplist).is_err());

    // Tampered ciphertext fails closed!
    let mut tampered = m1.wire_bplist.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xFF;
    assert!(charlie.open_group_payload(&tampered).is_err());

    // Charlie opens valid m1
    assert_eq!(
        charlie.open_group_payload(&m1.wire_bplist).unwrap().1,
        b"msg-one"
    );

    // Membership change (Charlie removed -> c=190 rotation): distribute new gen ONLY to Bob
    let (rot_summary, rot_mat) = alice.rotate_on_membership_changed("grp-1", 101).unwrap();
    assert_eq!(rot_summary.generation_counter, 1);
    bob.ingest_peer_key_bplist(&rot_mat).unwrap();

    let post_rot = alice
        .seal_group_payload("grp-1", b"secret-after-charlie-left")
        .unwrap();
    assert_eq!(
        bob.open_group_payload(&post_rot.wire_bplist).unwrap().1,
        b"secret-after-charlie-left"
    );
    assert!(
        charlie.open_group_payload(&post_rot.wire_bplist).is_err(),
        "removed member Charlie MUST NOT decrypt post-rotation message"
    );

    // Worker NDJSON boundary: sender_key_distribute NEVER leaks raw key material
    let mut worker = make_worker(WorkerMode::Full);
    let out = worker.handle_frame(&format!(
        r#"{{"v":1,"id":50,"kind":"sender_key_distribute","group_id":"grp-ipc","participant_id":7,"device_tokens_hex":["{}"]}}"#,
        hex::encode(&bob_tok)
    ));
    let j = parse_json_line(&out[0]);
    assert_eq!(j["ok"], true);
    assert!(j["result"].get("material_bplist").is_none());
    assert!(j["result"].get("key_material").is_none());
}

// ---------------------------------------------------------------------------
// 6. StatusKit Focus ("Notifications Silenced" / "Notify Anyway")
// ---------------------------------------------------------------------------

#[test]
fn statuskit_focus_silenced_notify_anyway_expiry_and_tamper_rejection() {
    let mut worker = make_worker(WorkerMode::Full);

    // Subscribe to Bob's channel (key generated & held strictly inside Rust)
    let out = worker.handle_frame(
        r#"{"v":1,"id":1,"kind":"statuskit_subscribe","handle_uri":"mailto:bob@example.com","channel_id":"chan-bob-focus"}"#,
    );
    assert_eq!(parse_json_line(&out[0])["ok"], true);

    // Publish silenced Focus expiring far in future
    let future_exp = 4_102_444_800u64; // 2100-01-01
    let pub_req = format!(
        r#"{{"v":1,"id":2,"kind":"statuskit_publish","channel_id":"chan-bob-focus","is_available":false,"focus_mode_id":"com.apple.sleep.sleep-mode","expires_at_unix_s":{future_exp}}}"#
    );
    let pub_out = parse_json_line(&worker.handle_frame(&pub_req)[0]);
    assert_eq!(pub_out["ok"], true);
    let upd_b64 = pub_out["result"]["update_bplist_b64"]
        .as_str()
        .unwrap()
        .to_owned();

    // Ingest encrypted update -> FocusStatusUpdated(is_available=false) + can_notify_anyway=true
    let ing_req = format!(
        r#"{{"v":1,"id":3,"kind":"statuskit_ingest","handle_uri":"mailto:bob@example.com","update_bplist_b64":"{upd_b64}"}}"#
    );
    let ing_out = worker.handle_frame(&ing_req);
    assert_eq!(ing_out.len(), 2);
    assert_eq!(parse_json_line(&ing_out[0])["kind"], "focus_status_updated");
    assert_eq!(parse_json_line(&ing_out[0])["is_available"], false);
    assert_eq!(
        parse_json_line(&ing_out[1])["result"]["can_notify_anyway"],
        true
    );

    // Replaying the identical status update MUST fail closed (`security_violation`)!
    let replay_out = parse_json_line(&worker.handle_frame(&ing_req)[0]);
    assert_eq!(replay_out["kind"], "error");
    assert_eq!(replay_out["code"], "security_violation");

    // Regressive timestamp status update MUST fail closed (`security_violation`)!
    let (_, old_bplist) = worker
        .session_mut()
        .statuskit
        .publish_status_at("chan-bob-focus", true, None, None, 1_000)
        .unwrap();
    let old_b64 = base64::engine::general_purpose::STANDARD.encode(&old_bplist);
    let old_req = format!(
        r#"{{"v":1,"id":6,"kind":"statuskit_ingest","handle_uri":"mailto:bob@example.com","update_bplist_b64":"{old_b64}"}}"#
    );
    let old_out = parse_json_line(&worker.handle_frame(&old_req)[0]);
    assert_eq!(old_out["kind"], "error");
    assert_eq!(old_out["code"], "security_violation");

    // Peer subscription with explicit key NEVER overwrites owned channel key, and
    // cross-handle loopback channel collision fails closed!
    let peer_key_b64 = base64::engine::general_purpose::STANDARD.encode([0x42u8; 32]);
    let peer_sub_ok = parse_json_line(
        &worker.handle_frame(&format!(
            r#"{{"v":1,"id":7,"kind":"statuskit_subscribe","handle_uri":"mailto:eve@example.com","channel_id":"chan-bob-focus","channel_key_b64":"{peer_key_b64}"}}"#
        ))[0],
    );
    assert_eq!(peer_sub_ok["ok"], true);
    // Publishing on owned channel STILL authenticates under Bob's original owned key (not Eve's key)!
    let (_, fresh_bplist) = worker
        .session_mut()
        .statuskit
        .publish_status(
            "chan-bob-focus",
            false,
            Some("work".into()),
            Some(future_exp),
        )
        .unwrap();
    assert!(worker
        .session_mut()
        .statuskit
        .ingest_encrypted_update("mailto:bob@example.com", &fresh_bplist)
        .is_ok());
    assert!(worker
        .session_mut()
        .statuskit
        .ingest_encrypted_update("mailto:eve@example.com", &fresh_bplist)
        .is_err());

    // Cross-handle keyless subscribe on already-owned channel MUST fail closed!
    let cross_sub = parse_json_line(
        &worker.handle_frame(
            r#"{"v":1,"id":8,"kind":"statuskit_subscribe","handle_uri":"mailto:mallory@example.com","channel_id":"chan-bob-focus"}"#,
        )[0],
    );
    assert_eq!(cross_sub["kind"], "error");
    assert_eq!(cross_sub["code"], "security_violation");

    // Exercise "Notify Anyway" override on send_message
    let send_urgent = r#"{"v":1,"id":4,"kind":"send_message","chat_id":"mailto:bob@example.com","client_temp_guid":"urgent-1","service":"imessage","text":"Urgent call me","recipients":["mailto:bob@example.com"],"notify_anyway":true}"#;
    let _ = worker.handle_frame(send_urgent);
    assert!(worker
        .session()
        .statuskit
        .last_notify_anyway_s("mailto:bob@example.com")
        .is_some());

    // Expiry reverts Focus to available
    let expired_view = worker
        .session()
        .statuskit
        .query_availability("mailto:bob@example.com", future_exp + 1);
    assert!(expired_view.is_available);
    assert!(!expired_view.can_notify_anyway);

    // Tampered AEAD ciphertext fails closed
    let mut raw_upd = base64::engine::general_purpose::STANDARD
        .decode(&upd_b64)
        .unwrap();
    let idx = raw_upd.len() / 2;
    raw_upd[idx] ^= 0x5A;
    let bad_b64 = base64::engine::general_purpose::STANDARD.encode(&raw_upd);
    let bad_req = format!(
        r#"{{"v":1,"id":5,"kind":"statuskit_ingest","handle_uri":"mailto:bob@example.com","update_bplist_b64":"{bad_b64}"}}"#
    );
    let bad_out = parse_json_line(&worker.handle_frame(&bad_req)[0]);
    assert_eq!(bad_out["kind"], "error");
}

// ---------------------------------------------------------------------------
// 7. Contact Key Verification (RFC 9381 ECVRF + Merkle + Gossip Split-View)
// ---------------------------------------------------------------------------

#[test]
fn key_transparency_inclusion_verified_rollback_rejected_and_split_view_flagged() {
    let mut worker = make_worker(WorkerMode::Full);

    // Generate real Ed25519 KT log signing keypair
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("ed25519 pkcs8");
    let log_kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("ed25519 kp");
    let log_pk_b64 = base64::engine::general_purpose::STANDARD.encode(log_kp.public_key().as_ref());

    // Prove ECVRF + sparse Merkle map + RFC 6962 PAT log inclusion for Bob
    let mut vrf_sk = [0u8; 32];
    vrf_sk[31] = 7;
    let peer = "mailto:bob@example.com";
    let (vrf_proof, vrf_pk) = ecvrf_prove(&vrf_sk, peer.as_bytes()).expect("ecvrf prove");
    let vrf_beta = ecvrf_proof_to_hash(&vrf_proof).expect("vrf beta");
    let map_index: [u8; 32] = vrf_beta[..32].try_into().unwrap();

    // Pin trust-anchor keys write-once via IPC
    let cfg_req = json!({
        "v": 1,
        "id": 1,
        "kind": "kt_configure_keys",
        "vrf_public_key_hex": hex::encode(vrf_pk),
        "log_signing_key_b64": log_pk_b64,
    })
    .to_string();
    assert_eq!(
        parse_json_line(&worker.handle_frame(&cfg_req)[0])["ok"],
        true
    );

    // Attempting to overwrite pinned trust-anchor keys MUST fail closed!
    let overwrite_resp = parse_json_line(&worker.handle_frame(&cfg_req)[0]);
    assert_eq!(overwrite_resp["kind"], "error");
    assert_eq!(overwrite_resp["code"], "security_violation");

    let leaf_val = b"bob-ids-public-key-record-v1";
    let map_tree_id = 42u64;
    let map_siblings: Vec<Option<String>> = vec![None; 256];
    let mut cur = map_leaf_hash(map_tree_id, &map_index, leaf_val);
    for height in 0..256u32 {
        let bit_pos = 255 - height as usize;
        let bit = (map_index[bit_pos / 8] >> (7 - (bit_pos % 8))) & 1;
        let sib = map_empty_hash(map_tree_id, height);
        cur = if bit == 0 {
            merkle_node_hash(&cur, &sib)
        } else {
            merkle_node_hash(&sib, &cur)
        };
    }
    let map_root = cur;
    let map_head_bytes =
        SignedTreeHead::canonical_head_bytes(map_tree_id, 1, 1_750_000_000_000, &map_root);
    let map_sig = log_kp.sign(&map_head_bytes).as_ref().to_vec();

    let pat_tree_id = 99u64;
    let pat_leaf = merkle_leaf_hash(&map_head_bytes);
    let pat_root = merkle_root_from_leaves(&[pat_leaf]);
    let pat_head_bytes =
        SignedTreeHead::canonical_head_bytes(pat_tree_id, 1, 1_750_000_000_100, &pat_root);
    let pat_sig = log_kp.sign(&pat_head_bytes).as_ref().to_vec();

    // Unsigned log head MUST fail closed!
    let unsigned_req = json!({
        "v": 1,
        "id": 2,
        "kind": "kt_accept_log_head",
        "tree_id": pat_tree_id,
        "tree_size": 1,
        "timestamp_ms": 1_750_000_000_100u64,
        "root_hash_hex": hex::encode(pat_root),
        "signature_b64": "",
        "consistency_proof_hex": []
    })
    .to_string();
    let unsigned_resp = parse_json_line(&worker.handle_frame(&unsigned_req)[0]);
    assert_eq!(unsigned_resp["kind"], "error");
    assert_eq!(unsigned_resp["code"], "security_violation");

    // Pin validly signed PAT head over IPC
    let pin_req = json!({
        "v": 1,
        "id": 3,
        "kind": "kt_accept_log_head",
        "tree_id": pat_tree_id,
        "tree_size": 1,
        "timestamp_ms": 1_750_000_000_100u64,
        "root_hash_hex": hex::encode(pat_root),
        "signature_b64": base64::engine::general_purpose::STANDARD.encode(&pat_sig),
        "consistency_proof_hex": []
    })
    .to_string();
    assert_eq!(
        parse_json_line(&worker.handle_frame(&pin_req)[0])["ok"],
        true
    );

    // Verify peer inclusion over IPC -> Verified + `KT-XXXXXXXX` prefix
    let verify_req = json!({
        "v": 1,
        "id": 4,
        "kind": "kt_verify_peer_inclusion",
        "handle_uri": peer,
        "vrf_proof_b64": base64::engine::general_purpose::STANDARD.encode(vrf_proof),
        "map_tree_id": map_tree_id,
        "leaf_value_b64": base64::engine::general_purpose::STANDARD.encode(leaf_val),
        "map_siblings_hex": map_siblings,
        "map_head": {
            "tree_id": map_tree_id,
            "tree_size": 1,
            "timestamp_ms": 1_750_000_000_000u64,
            "root_hash_hex": hex::encode(map_root),
            "signature_b64": base64::engine::general_purpose::STANDARD.encode(&map_sig)
        },
        "pat_leaf_index": 0,
        "pat_proof_hex": [],
        "pat_head": {
            "tree_id": pat_tree_id,
            "tree_size": 1,
            "timestamp_ms": 1_750_000_000_100u64,
            "root_hash_hex": hex::encode(pat_root),
            "signature_b64": base64::engine::general_purpose::STANDARD.encode(&pat_sig)
        }
    })
    .to_string();
    let verify_out = worker.handle_frame(&verify_req);
    assert_eq!(verify_out.len(), 2);
    let ev_ver = decode_core_bridge_event(&verify_out[0].encode_ndjson().unwrap()).unwrap();
    match ev_ver {
        BridgeEvent::KeyVerificationUpdated {
            state,
            fingerprint_prefix,
            ..
        } => {
            assert_eq!(state, KeyVerificationState::Verified);
            assert!(fingerprint_prefix.starts_with("KT-"));
            assert_eq!(fingerprint_prefix.len(), 11);
        }
        other => panic!("expected KeyVerificationUpdated, got {other:?}"),
    }

    // Consistency rollback (conflicting signed root at same size 1) rejected!
    let mut bad_root = pat_root;
    bad_root[0] ^= 0xFF;
    let bad_head_bytes =
        SignedTreeHead::canonical_head_bytes(pat_tree_id, 1, 1_750_000_000_100, &bad_root);
    let bad_head = SignedTreeHead {
        tree_id: pat_tree_id,
        tree_size: 1,
        timestamp_ms: 1_750_000_000_100,
        root_hash: bad_root,
        signature: log_kp.sign(&bad_head_bytes).as_ref().to_vec(),
        head_bytes: bad_head_bytes,
    };
    assert!(worker
        .session_mut()
        .kt
        .accept_log_head(bad_head, &[])
        .is_err());

    // Split-view signed gossip (different root_hash at same tree_size=1) transitions peer to Issue!
    let mut evil_root = pat_root;
    evil_root[0] ^= 0xAA;
    let evil_head_bytes =
        SignedTreeHead::canonical_head_bytes(pat_tree_id, 1, 1_750_000_000_200, &evil_root);
    let evil_gossip = KtGossipData {
        tree_id: pat_tree_id,
        tree_size: 1,
        root_hash: evil_root,
        timestamp_ms: 1_750_000_000_200,
        signature: log_kp.sign(&evil_head_bytes).as_ref().to_vec(),
    }
    .encode();
    let ev = worker
        .session_mut()
        .verify_contact_key(peer, Some(&evil_gossip))
        .expect("gossip processed");
    assert_eq!(
        ev,
        BridgeEvent::KeyVerificationUpdated {
            handle_uri: peer.into(),
            state: KeyVerificationState::Issue,
            fingerprint_prefix: String::new(),
        }
    );

    // Subsequent non-conflicting signed gossip MUST NOT clear Issue or fabricate a fingerprint!
    let ok_gossip = KtGossipData {
        tree_id: pat_tree_id,
        tree_size: 1,
        root_hash: pat_root,
        timestamp_ms: 1_750_000_000_100,
        signature: pat_sig,
    }
    .encode();
    let ev_after = worker
        .session_mut()
        .verify_contact_key(peer, Some(&ok_gossip))
        .expect("gossip processed");
    assert_eq!(
        ev_after,
        BridgeEvent::KeyVerificationUpdated {
            handle_uri: peer.into(),
            state: KeyVerificationState::Issue,
            fingerprint_prefix: String::new(),
        }
    );

    // Non-conflicting gossip for an unverified peer stays NotVerified with empty fingerprint!
    let unverified_gossip = worker
        .session_mut()
        .verify_contact_key("mailto:charlie@example.com", Some(&ok_gossip))
        .expect("gossip processed");
    assert_eq!(
        unverified_gossip,
        BridgeEvent::KeyVerificationUpdated {
            handle_uri: "mailto:charlie@example.com".into(),
            state: KeyVerificationState::NotVerified,
            fingerprint_prefix: String::new(),
        }
    );
}

// ---------------------------------------------------------------------------
// 8. Send Later (`DelayedSending`) & Sticker Tapbacks (`amt=2007`/`3007`)
// ---------------------------------------------------------------------------

#[test]
fn send_later_and_sticker_tapback_roundtrip_and_validation() {
    let send_at = 1_800_000_000u64;
    let (msg, wire) = build_send_later_immessage(
        None,
        "Happy Birthday!",
        vec!["mailto:bob@example.com".into()],
        "mailto:alice@example.com".into(),
        "GRP-1".into(),
        send_at,
    )
    .unwrap();
    let meta = parse_send_later_inner_payload(&wire, &msg.id, "mailto:alice@example.com").unwrap();
    assert_eq!(meta.schedule_type, SCHEDULE_TYPE_SEND_LATER);
    assert_eq!(meta.send_at_unix_s, send_at);
    assert_eq!(meta.text, "Happy Birthday!");

    // Pre-2001 timestamp rejected fail-closed
    assert!(build_send_later_immessage(
        None,
        "bad",
        vec![],
        "mailto:alice@example.com".into(),
        String::new(),
        100,
    )
    .is_err());

    // Control ops round-trip
    for op in [
        SendLaterControlOp::Reschedule {
            target_guid: msg.id.clone(),
            new_send_at_unix_s: send_at + 3600,
        },
        SendLaterControlOp::Cancel {
            target_guid: msg.id.clone(),
        },
        SendLaterControlOp::SendNow {
            target_guid: msg.id.clone(),
        },
    ] {
        let enc = encode_send_later_control(&op).unwrap();
        assert_eq!(decode_send_later_control(&enc).unwrap(), op);
    }

    // Cancelling with wrong chat_id or unknown GUID fails closed!
    let mut worker = make_worker(WorkerMode::Full);
    let out = worker.handle_frame(
        r#"{"v":1,"id":1,"kind":"schedule_send_later","chat_id":"c1","client_temp_guid":"t1","service":"imessage","text":"Later","send_at_unix_s":1800000000}"#,
    );
    let guid = parse_json_line(&out[0])["wire_guid"]
        .as_str()
        .unwrap()
        .to_owned();
    let wrong_chat = parse_json_line(
        &worker.handle_frame(&format!(
            r#"{{"v":1,"id":20,"kind":"cancel_send_later","chat_id":"wrong-chat","guid":"{guid}"}}"#
        ))[0],
    );
    assert_eq!(wrong_chat["kind"], "error");
    let unknown_guid = parse_json_line(
        &worker.handle_frame(
            r#"{"v":1,"id":21,"kind":"reschedule_send_later","chat_id":"c1","guid":"NO-SUCH-GUID","new_send_at_unix_s":1800009999}"#,
        )[0],
    );
    assert_eq!(unknown_guid["kind"], "error");

    let _ = worker.handle_frame(&format!(
        r#"{{"v":1,"id":2,"kind":"cancel_send_later","chat_id":"c1","guid":"{guid}"}}"#
    ));
    let err_out = parse_json_line(
        &worker.handle_frame(&format!(
            r#"{{"v":1,"id":3,"kind":"reschedule_send_later","chat_id":"c1","guid":"{guid}","new_send_at_unix_s":1800009999}}"#
        ))[0],
    );
    assert_eq!(err_out["kind"], "error");

    // Sticker Tapback add without sticker descriptor MUST fail closed!
    assert!(build_sticker_tapback_payload(
        &msg.id,
        Some(0),
        "Happy Birthday!",
        true,
        vec!["mailto:bob@example.com".into()],
        None,
        None,
    )
    .is_err());

    // Sticker Tapback with non-Apple SSRF mmcs_url MUST fail closed!
    let mut bad_sticker = StickerDescriptor {
        attachment_guid: "STK-GUID-77".into(),
        filename: "cat.png".into(),
        mime_type: Some("image/png".into()),
        uti_type: Some("public.png".into()),
        mmcs_url: Some("https://evil.s3.amazonaws.com/cat.png".into()),
        mmcs_owner: Some("owner-1".into()),
        mmcs_signature_hex: Some("8101020304".into()),
        key_handle: None,
        file_size: 4096,
        scale: Some(1.5),
        rotation_deg: Some(22.5),
        offset_x: Some(0.25),
        offset_y: Some(-0.5),
    };
    assert!(build_sticker_tapback_payload(
        &msg.id,
        Some(0),
        "Happy Birthday!",
        true,
        vec!["mailto:bob@example.com".into()],
        Some(&bad_sticker),
        Some([0xABu8; 32]),
    )
    .is_err());

    // Sticker Tapback amt=2007 (add) with valid Apple URL + real key + preserved transforms
    bad_sticker.mmcs_url = Some("https://p55-content.icloud.com/asset".into());
    let (add_payload, add_wire) = build_sticker_tapback_payload(
        &msg.id,
        Some(0),
        "Happy Birthday!",
        true,
        vec!["mailto:bob@example.com".into()],
        Some(&bad_sticker),
        Some([0xABu8; 32]),
    )
    .unwrap();
    assert_eq!(add_payload.reaction.amt(true), AMT_STICKER_TAPBACK_ADD);
    let att = add_payload.sticker_attachment.as_ref().unwrap();
    assert_eq!(att.decryption_key, [0xABu8; 32]);
    let stk_meta: Value = serde_json::from_str(att.sticker.as_deref().unwrap()).unwrap();
    assert_eq!(stk_meta["scale"], 1.5);
    assert_eq!(stk_meta["rotation_deg"], 22.5);
    assert_eq!(stk_meta["offset_x"], 0.25);
    assert_eq!(stk_meta["offset_y"], -0.5);
    let parsed_add = parse_sticker_tapback_payload(&add_wire).unwrap();
    assert!(parsed_add.enable);
    assert_eq!(parsed_add.target_guid, msg.id);

    let (rem_payload, rem_wire) = build_sticker_tapback_payload(
        &msg.id,
        Some(0),
        "Happy Birthday!",
        false,
        vec!["mailto:bob@example.com".into()],
        None,
        None,
    )
    .unwrap();
    assert_eq!(rem_payload.reaction.amt(false), AMT_STICKER_TAPBACK_REMOVE);
    let parsed_rem = parse_sticker_tapback_payload(&rem_wire).unwrap();
    assert!(!parsed_rem.enable);
}

// ---------------------------------------------------------------------------
// 9. Bidirectional 6-Zone CloudKit MiC + Multi-Gen PCS + 30-Day Recently Deleted
// ---------------------------------------------------------------------------

#[test]
fn cloudkit_6_zones_multigen_pcs_recently_deleted_and_two_stage_staging() {
    let mut worker = make_worker(WorkerMode::Full);

    // Save PCS-encrypted records across all 6 canonical MiC zones
    for (idx, zone_name) in ALL_MIC_ZONES.iter().enumerate() {
        let payload_b64 = base64::engine::general_purpose::STANDARD
            .encode(format!("zone-{zone_name}-secret-payload"));
        let req = json!({
            "v": 1,
            "id": 100 + idx as u64,
            "kind": "cloudkit_save_record",
            "zone_name": zone_name,
            "record_name": format!("REC-{idx}"),
            "record_type": "MiCRecord",
            "fields_b64": { "body": payload_b64 },
            "unencrypted_strings": { "guid": format!("GUID-{idx}"), "parentID": "chat-root" }
        })
        .to_string();
        let resp = parse_json_line(&worker.handle_frame(&req)[0]);
        assert_eq!(resp["ok"], true, "failed save on zone {zone_name}: {resp}");
        assert_eq!(resp["result"]["zone_name"], *zone_name);
    }

    // Rotate PCS service key -> prior zones STILL decrypt via multi-gen unwrap!
    let gens = worker.session_mut().cloudkit.rotate_service_key().unwrap();
    assert_eq!(gens, 2);

    // Sync `messageManateeZone` -> emits per-record `cloudkit_record_staged`, summary `cloudkit_records_staged`, and compact RPC response (no staged_rows duplication)
    let sync_out = worker.handle_frame(
        r#"{"v":1,"id":200,"kind":"cloudkit_sync_zone","zone_name":"messageManateeZone","max_records":50}"#,
    );
    assert_eq!(sync_out.len(), 3);
    let rec_ev = decode_core_bridge_event(&sync_out[0].encode_ndjson().unwrap()).unwrap();
    assert!(matches!(
        rec_ev,
        BridgeEvent::CloudKitRecordStaged {
            zone_name,
            decrypt_ok: true,
            ..
        } if zone_name == "messageManateeZone"
    ));
    let sum_ev = decode_core_bridge_event(&sync_out[1].encode_ndjson().unwrap()).unwrap();
    assert!(matches!(
        sum_ev,
        BridgeEvent::CloudKitRecordsStaged {
            record_count: 1,
            ..
        }
    ));
    let sync_rpc = parse_json_line(&sync_out[2]);
    assert!(sync_rpc["result"].get("staged_rows").is_none());
    let tok1 = sync_rpc["result"]["next_token_b64"]
        .as_str()
        .unwrap()
        .to_owned();

    // Incremental change_token_b64 returns 0 rows when nothing new changed
    let sync_empty = worker.handle_frame(&format!(
        r#"{{"v":1,"id":210,"kind":"cloudkit_sync_zone","zone_name":"messageManateeZone","change_token_b64":"{tok1}","max_records":50}}"#
    ));
    assert_eq!(
        sync_empty.len(),
        2,
        "0 staged records -> only summary + response"
    );
    assert_eq!(parse_json_line(&sync_empty[1])["result"]["record_count"], 0);

    // Save 3 new records and paginate incrementally with max_records=2 -> 2 then 1
    for n in 0..3u32 {
        let req = json!({
            "v": 1,
            "id": 220 + n as u64,
            "kind": "cloudkit_save_record",
            "zone_name": "messageManateeZone",
            "record_name": format!("PAGE-{n}"),
            "record_type": "MiCRecord",
            "fields_b64": { "body": base64::engine::general_purpose::STANDARD.encode(format!("p-{n}")) },
            "unencrypted_strings": { "guid": format!("PGUID-{n}") }
        })
        .to_string();
        assert_eq!(parse_json_line(&worker.handle_frame(&req)[0])["ok"], true);
    }
    let page1 = worker.handle_frame(&format!(
        r#"{{"v":1,"id":225,"kind":"cloudkit_sync_zone","zone_name":"messageManateeZone","change_token_b64":"{tok1}","max_records":2}}"#
    ));
    assert_eq!(
        parse_json_line(page1.last().unwrap())["result"]["record_count"],
        2
    );
    let tok2 = parse_json_line(page1.last().unwrap())["result"]["next_token_b64"]
        .as_str()
        .unwrap()
        .to_owned();
    let page2 = worker.handle_frame(&format!(
        r#"{{"v":1,"id":226,"kind":"cloudkit_sync_zone","zone_name":"messageManateeZone","change_token_b64":"{tok2}","max_records":2}}"#
    ));
    assert_eq!(
        parse_json_line(page2.last().unwrap())["result"]["record_count"],
        1
    );

    // Optimistic concurrency etag conflict fails closed!
    let conflict = parse_json_line(
        &worker.handle_frame(&json!({
            "v": 1,
            "id": 227,
            "kind": "cloudkit_save_record",
            "zone_name": "messageManateeZone",
            "record_name": "PAGE-0",
            "record_type": "MiCRecord",
            "fields_b64": { "body": base64::engine::general_purpose::STANDARD.encode("overwrite") },
            "unencrypted_strings": {},
            "expected_etag": "wrong-etag"
        }).to_string())[0],
    );
    assert_eq!(conflict["kind"], "error");
    assert_eq!(conflict["code"], "cloudkit_error");

    // Bidirectional RecordDelete protobuf encodes exact RecordDeleteType (214)
    let del_op = build_record_delete_operation(MiCZone::Message, "_owner", "REC-1").unwrap();
    assert_eq!(
        del_op.request.unwrap().r#type,
        Some(ckdp::operation::Type::RecordDeleteType as i32)
    );
    let del_resp = parse_json_line(
        &worker.handle_frame(
            r#"{"v":1,"id":201,"kind":"cloudkit_delete_record","zone_name":"messageManateeZone","record_name":"REC-1"}"#,
        )[0],
    );
    assert_eq!(del_resp["ok"], true);
    assert_eq!(del_resp["result"]["operation_type"], 214);

    // 30-day Recently Deleted (`recoverableMessageDeleteZone`):
    // Anchor near live system clock so clock-enforcing IPC recovery tests real window.
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let soft1 = parse_json_line(
        &worker.handle_frame(&format!(
            r#"{{"v":1,"id":202,"kind":"cloudkit_soft_delete","chat_id":"chat-del","message_guids":["M-1","M-2"],"deleted_at_unix_s":{now_s}}}"#
        ))[0],
    );
    let rmd_name_ok = soft1["result"]["record"]["record_name"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        soft1["result"]["staged"]["zone_name"],
        RECOVERABLE_MESSAGE_DELETE_ZONE
    );
    // Privacy check: chatGuid / originalChatGuid MUST NOT leak in unencrypted_strings!
    assert!(soft1["result"]["staged"]["unencrypted_strings"]
        .get("originalChatGuid")
        .is_none());
    assert!(soft1["result"]["staged"]["unencrypted_strings"]
        .get("chatGuid")
        .is_none());

    // Recover within 29 days -> succeeds!
    let rec_ok = parse_json_line(
        &worker.handle_frame(&format!(
            r#"{{"v":1,"id":203,"kind":"cloudkit_recover_deleted","record_name":"{rmd_name_ok}","now_unix_s":{}}}"#,
            now_s + 29 * 86_400
        ))[0],
    );
    assert_eq!(rec_ok["ok"], true);
    assert_eq!(rec_ok["result"]["message_guids"], json!(["M-1", "M-2"]));

    // Stage an already-expired soft-delete and attempt clock-bypass recovery with now_unix_s: 0 -> FAILS CLOSED!
    let old_deleted = now_s.saturating_sub(RECENTLY_DELETED_RETENTION_SECS + 120);
    let soft2 = parse_json_line(
        &worker.handle_frame(&format!(
            r#"{{"v":1,"id":204,"kind":"cloudkit_soft_delete","chat_id":"chat-del","message_guids":["M-3"],"deleted_at_unix_s":{old_deleted}}}"#
        ))[0],
    );
    let rmd_name_exp = soft2["result"]["record"]["record_name"]
        .as_str()
        .unwrap()
        .to_owned();
    let rec_bypass = parse_json_line(
        &worker.handle_frame(&format!(
            r#"{{"v":1,"id":205,"kind":"cloudkit_recover_deleted","record_name":"{rmd_name_exp}","now_unix_s":0}}"#
        ))[0],
    );
    assert_eq!(rec_bypass["kind"], "error");
    assert_eq!(SCHEDULED_MESSAGE_ZONE, "scheduledMessageZone");
}

// ---------------------------------------------------------------------------
// 10. Authenticated SMS/MMS Relay (`alloy.sms`)
// ---------------------------------------------------------------------------

#[test]
fn sms_relay_enforces_authenticated_pairing_and_auto_mms_upgrade() {
    let mut worker = make_worker(WorkerMode::Full);

    // Initially unpaired & unsubscribed
    let probe0 =
        parse_json_line(&worker.handle_frame(r#"{"v":1,"id":1,"kind":"sms_relay_probe"}"#)[0]);
    assert_eq!(probe0["result"]["is_ready"], false);

    // Pairing request fails closed before discovering a sibling iPhone
    let early_pair = parse_json_line(
        &worker.handle_frame(
            r#"{"v":1,"id":2,"kind":"sms_relay_request_pairing","device_name":"Aurora Mac"}"#,
        )[0],
    );
    assert_eq!(early_pair["kind"], "error");

    // Subscribe to `alloy.sms` and register discovered sibling iPhone
    worker.session_mut().sms_relay.set_subscribed_topic(true);
    worker
        .session_mut()
        .sms_relay
        .update_discovered_devices(vec![SmsRelayDevice {
            participant: "mailto:alice@example.com".into(),
            push_token: vec![0xAA; 32],
            session_token: vec![0xBB; 16],
            supports_ngm: true,
            supports_mms: true,
        }]);

    // Request pairing (`c=142`)
    let pair_resp = parse_json_line(
        &worker.handle_frame(
            r#"{"v":1,"id":3,"kind":"sms_relay_request_pairing","device_name":"Aurora Mac"}"#,
        )[0],
    );
    assert_eq!(pair_resp["ok"], true);
    let req_guid = pair_resp["result"]["request_guid"]
        .as_str()
        .unwrap()
        .to_owned();

    // `sms_relay_apply_confirm` over IPC MUST ALWAYS fail closed (`security_violation`)!
    let ipc_confirm = parse_json_line(
        &worker.handle_frame(&format!(
            r#"{{"v":1,"id":4,"kind":"sms_relay_apply_confirm","request_guid":"{req_guid}","accepted":true,"authenticated":true}}"#
        ))[0],
    );
    assert_eq!(ipc_confirm["kind"], "error");
    assert_eq!(ipc_confirm["code"], "security_violation");
    assert!(!worker.session().sms_relay.is_ready());

    // Unauthenticated `c=145` on Rust transport layer MUST also fail closed!
    let unauth_resp = SmsRelayEnableResponse {
        request_guid: Some(req_guid.clone()),
        accepted: true,
        disabled: false,
        pin: None,
        reason: None,
        verified: Some(false),
    };
    assert!(matches!(
        worker
            .session_mut()
            .apply_verified_sms_relay_confirm(&unauth_resp, None),
        Err(BridgeError::SecurityViolation(_))
    ));
    assert!(!worker.session().sms_relay.is_ready());

    // Mismatched `request_guid` ignored (state_changed = false)
    let mismatch_resp = SmsRelayEnableResponse {
        request_guid: Some("WRONG-GUID".into()),
        accepted: true,
        disabled: false,
        pin: None,
        reason: None,
        verified: Some(true),
    };
    assert!(!worker
        .session_mut()
        .apply_verified_sms_relay_confirm(&mismatch_resp, None)
        .unwrap());
    assert!(!worker.session().sms_relay.is_ready());

    // Authenticated matching `c=145` from `alloy.sms` transport pairs cleanly!
    let ok_resp = SmsRelayEnableResponse {
        request_guid: Some(req_guid),
        accepted: true,
        disabled: false,
        pin: None,
        reason: None,
        verified: Some(true),
    };
    assert!(worker
        .session_mut()
        .apply_verified_sms_relay_confirm(&ok_resp, None)
        .unwrap());
    assert!(worker.session().sms_relay.is_ready());

    // Short GSM-7 single-recipient -> SMS (`c=143`)
    let sms = parse_json_line(
        &worker.handle_frame(
            r#"{"v":1,"id":7,"kind":"sms_relay_send","chat_id":"tel:+15553334444","recipients":["+15553334444"],"text":"Hello SMS"}"#,
        )[0],
    );
    assert_eq!(sms["ok"], true);
    assert_eq!(sms["result"]["command"], 143);
    assert_eq!(sms["result"]["effective_service"], "SMS");

    // >160 GSM-7 chars -> auto-MMS (`c=144`)
    let long_text = "A".repeat(170);
    let mms_long = parse_json_line(
        &worker.handle_frame(&format!(
            r#"{{"v":1,"id":8,"kind":"sms_relay_send","chat_id":"tel:+15553334444","recipients":["+15553334444"],"text":"{long_text}"}}"#
        ))[0],
    );
    assert_eq!(mms_long["ok"], true);
    assert_eq!(mms_long["result"]["command"], 144);
    assert_eq!(mms_long["result"]["effective_service"], "MMS");

    // Group recipients -> auto-MMS (`c=144`)
    let mms_group = parse_json_line(
        &worker.handle_frame(
            r#"{"v":1,"id":9,"kind":"sms_relay_send","chat_id":"grp-sms","recipients":["+15553334444","+15555556666"],"text":"Group hi"}"#,
        )[0],
    );
    assert_eq!(mms_group["result"]["command"], 144);
    assert_eq!(mms_group["result"]["effective_service"], "MMS");

    // Unbounded legacy `media_parts_count: u64::MAX` MUST fail closed cleanly without OOM!
    let oom_attempt = parse_json_line(
        &worker.handle_frame(
            r#"{"v":1,"id":11,"kind":"sms_relay_send","chat_id":"tel:+15553334444","recipients":["+15553334444"],"text":"boom","media_parts_count":18446744073709551615}"#,
        )[0],
    );
    assert_eq!(oom_attempt["kind"], "error");
    assert_eq!(oom_attempt["code"], "invalid_field_value");

    // Real bounded `media_parts` triggers auto-MMS (`c=144`)!
    let part_b64 = base64::engine::general_purpose::STANDARD.encode(b"\x89PNG\r\n\x1a\nfake");
    let mms_subj = parse_json_line(
        &worker.handle_frame(
            &json!({
                "v": 1,
                "id": 10,
                "kind": "sms_relay_send",
                "chat_id": "tel:+15553334444",
                "recipients": ["+15553334444"],
                "text": "See attached",
                "subject": "Photos",
                "media_parts": [{
                    "filename": "photo.png",
                    "mime_type": "image/png",
                    "data_b64": part_b64
                }]
            })
            .to_string(),
        )[0],
    );
    assert_eq!(mms_subj["ok"], true);
    assert_eq!(mms_subj["result"]["command"], 144);
}

// ---------------------------------------------------------------------------
// 11. MMCS v1/v2 + Multi-Gen PCS Unwrap + SSRF Guard + Refresh-Token Recovery
// ---------------------------------------------------------------------------

struct MockRefresher {
    calls: usize,
}

impl MmcsRefreshProvider for MockRefresher {
    fn refresh_download_token(
        &mut self,
        _mmcs_url: &str,
        _mmcs_owner: &str,
        _signature: &[u8],
    ) -> BridgeResult<String> {
        self.calls += 1;
        Ok(format!("fresh-token-{}", self.calls))
    }
}

#[test]
fn mmcs_v1_v2_multigen_pcs_ssrf_and_refresh_token_recovery() {
    let mut worker = make_worker(WorkerMode::Full);
    let payload = b"Enclave Blood MMCS encrypted attachment bytes 1234567890";
    let pt_b64 = base64::engine::general_purpose::STANDARD.encode(payload);

    // v1 upload via worker (key stays behind opaque `mmcs-key-*` handle)
    let up1 = parse_json_line(
        &worker.handle_frame(&format!(
            r#"{{"v":1,"id":1,"kind":"mmcs_upload","plaintext_b64":"{pt_b64}","filename":"photo.heic","use_v2":false}}"#
        ))[0],
    );
    assert_eq!(up1["ok"], true);
    let key_handle = up1["result"]["key_handle"].as_str().unwrap().to_owned();
    let sig_hex = up1["result"]["file_sig_hex"].as_str().unwrap().to_owned();
    assert!(key_handle.starts_with("mmcs-key-"));

    // v2 upload via worker
    let up2 = parse_json_line(
        &worker.handle_frame(&format!(
            r#"{{"v":1,"id":2,"kind":"mmcs_upload","plaintext_b64":"{pt_b64}","filename":"video.mov","use_v2":true}}"#
        ))[0],
    );
    assert_eq!(up2["ok"], true);
    assert_eq!(up2["result"]["version"], 2);

    // Non-Apple URLs (including arbitrary S3 / Azure buckets!) rejected fail-closed (SSRF guard)
    for bad_url in [
        "https://evil.example.com/asset",
        "https://attacker-bucket.s3.amazonaws.com/exfil",
        "https://attacker.blob.core.windows.net/exfil",
    ] {
        let ssrf = parse_json_line(
            &worker.handle_frame(&format!(
                r#"{{"v":1,"id":3,"kind":"mmcs_download","mmcs_url":"{bad_url}","mmcs_owner":"o1","signature_hex":"{sig_hex}","key_handle":"{key_handle}"}}"#
            ))[0],
        );
        assert_eq!(
            ssrf["kind"], "error",
            "expected SSRF rejection for {bad_url}"
        );
        assert_eq!(ssrf["code"], "mmcs_error");
    }

    // Empty signature_hex MUST fail closed with `security_violation`!
    let apple_url = "https://p55-content.icloud.com/asset/test-1";
    let empty_sig = parse_json_line(
        &worker.handle_frame(&format!(
            r#"{{"v":1,"id":31,"kind":"mmcs_download","mmcs_url":"{apple_url}","mmcs_owner":"o1","signature_hex":"","key_handle":"{key_handle}"}}"#
        ))[0],
    );
    assert_eq!(empty_sig["kind"], "error");
    assert_eq!(empty_sig["code"], "security_violation");

    // Valid Apple URL download & decrypt with exact expected_size succeeds
    let dl_ok = parse_json_line(
        &worker.handle_frame(&format!(
            r#"{{"v":1,"id":4,"kind":"mmcs_download","mmcs_url":"{apple_url}","mmcs_owner":"o1","signature_hex":"{sig_hex}","key_handle":"{key_handle}","expected_size":{}}}"#,
            payload.len()
        ))[0],
    );
    assert_eq!(dl_ok["ok"], true);
    let recovered = base64::engine::general_purpose::STANDARD
        .decode(dl_ok["result"]["plaintext_b64"].as_str().unwrap())
        .unwrap();
    assert_eq!(recovered.as_slice(), payload);

    // Mismatched expected_size fails closed!
    let dl_bad_size = parse_json_line(
        &worker.handle_frame(&format!(
            r#"{{"v":1,"id":41,"kind":"mmcs_download","mmcs_url":"{apple_url}","mmcs_owner":"o1","signature_hex":"{sig_hex}","key_handle":"{key_handle}","expected_size":9999}}"#
        ))[0],
    );
    assert_eq!(dl_bad_size["kind"], "error");
    assert_eq!(dl_bad_size["code"], "mmcs_error");

    // Tampered ciphertext fails `0x81 || SHA1` sig verification fail-closed
    let mut bad_ct = worker
        .session()
        .mmcs
        .get_local_blob(&sig_hex)
        .unwrap()
        .to_vec();
    bad_ct[0] ^= 0xFF;
    let bad_ct_b64 = base64::engine::general_purpose::STANDARD.encode(&bad_ct);
    let dl_bad = parse_json_line(
        &worker.handle_frame(&format!(
            r#"{{"v":1,"id":5,"kind":"mmcs_download","mmcs_url":"{apple_url}","mmcs_owner":"o1","signature_hex":"{sig_hex}","key_handle":"{key_handle}","ciphertext_b64":"{bad_ct_b64}"}}"#
        ))[0],
    );
    assert_eq!(dl_bad["kind"], "error");
    assert_eq!(dl_bad["code"], "crypto_error");

    // Multi-gen PCS asset key unwrap via RFC 3394 AES-128 Key Wrap + chunk key unwrap
    let old_zone_key = vec![0x33u8; 16];
    let new_zone_key = vec![0x44u8; 16];
    let asset_key = [0x77u8; 16];
    let wrap_key = imsg::pcs::derive_wrapping_key(&old_zone_key);
    let wrapped = imsg::pcs_zone::aes_key_wrap(&wrap_key[..], &asset_key).unwrap();
    let pcs_handle = worker
        .session_mut()
        .mmcs
        .unwrap_pcs_asset_key_multigen(&wrapped, &[new_zone_key.clone(), old_zone_key.clone()])
        .expect("multigen unwrap succeeds with gen-0 key");
    assert!(pcs_handle.starts_with("mmcs-pcs-key-"));
    assert!(worker.session().mmcs.has_key_handle(&pcs_handle));

    // Unwrap a chunk key using the vaulted PCS asset key handle
    let chunk_key = [0x99u8; 16];
    let wrapped_chunk = imsg::pcs_zone::aes_key_wrap(&asset_key, &chunk_key).unwrap();
    let unwrapped_chunk = worker
        .session()
        .mmcs
        .unwrap_chunk_key_with_pcs_handle(&pcs_handle, &wrapped_chunk)
        .expect("chunk key unwrap succeeds");
    assert_eq!(*unwrapped_chunk, chunk_key);
    // Wrong key list fails closed
    assert!(worker
        .session_mut()
        .mmcs
        .unwrap_pcs_asset_key_multigen(&wrapped, &[new_zone_key])
        .is_err());

    // Bounded refresh-token recovery hook retries expired 401 token and succeeds on attempt 2
    let ct_good = worker
        .session()
        .mmcs
        .get_local_blob(&sig_hex)
        .unwrap()
        .to_vec();
    let sig_bytes = hex::decode(&sig_hex).unwrap();
    let mut refresher = MockRefresher { calls: 0 };
    let (pt, retries) = worker
        .session_mut()
        .mmcs
        .download_with_refresh_recovery(
            apple_url,
            "o1",
            &sig_bytes,
            "expired-initial-tok",
            &key_handle,
            Some(payload.len() as u64),
            &mut refresher,
            |_url, tok| {
                if tok == "fresh-token-2" {
                    MmcsDownloadAttempt::Ok(ct_good.clone())
                } else {
                    MmcsDownloadAttempt::TokenExpired { status_code: 401 }
                }
            },
        )
        .expect("recovered after 2 refreshes");
    assert_eq!(pt.as_slice(), payload);
    assert_eq!(retries, MAX_MMCS_REFRESH_ATTEMPTS);
    assert_eq!(refresher.calls, MAX_MMCS_REFRESH_ATTEMPTS);

    // Mismatched expected_size in download_with_refresh_recovery fails closed
    let mut refresher_size = MockRefresher { calls: 0 };
    let bad_size_dl = worker.session_mut().mmcs.download_with_refresh_recovery(
        apple_url,
        "o1",
        &sig_bytes,
        "fresh-token-2",
        &key_handle,
        Some(payload.len() as u64 + 17),
        &mut refresher_size,
        |_url, _tok| MmcsDownloadAttempt::Ok(ct_good.clone()),
    );
    assert!(matches!(bad_size_dl, Err(BridgeError::Mmcs(_))));

    // Exhausting refresh retries fails closed
    let mut refresher2 = MockRefresher { calls: 0 };
    let exhausted = worker.session_mut().mmcs.download_with_refresh_recovery(
        apple_url,
        "o1",
        &sig_bytes,
        "expired",
        &key_handle,
        Some(payload.len() as u64),
        &mut refresher2,
        |_url, _tok| MmcsDownloadAttempt::TokenExpired { status_code: 403 },
    );
    assert!(exhausted.is_err());
    assert_eq!(refresher2.calls, MAX_MMCS_REFRESH_ATTEMPTS);
}

// ---------------------------------------------------------------------------
// 12. Fail-Closed Adversarial Framing & Secret Scrubbing
// ---------------------------------------------------------------------------

#[test]
fn fail_closed_oversized_invalid_frames_and_zero_secret_leaks() {
    // Oversized > 1 MiB frame rejected by bounded reader without OOM
    let huge = format!("{}\n", "x".repeat(BRIDGE_MAX_FRAME_BYTES + 64));
    let mut cur = Cursor::new(huge.as_bytes());
    let err = read_frame_capped(&mut cur, BRIDGE_MAX_FRAME_BYTES).unwrap_err();
    assert!(matches!(err, BridgeError::FrameTooLarge { .. }));

    // Invalid UTF-8 rejected cleanly
    let bad_utf8: &[u8] = &[0xff, 0xfe, b'\n'];
    let mut cur = Cursor::new(bad_utf8);
    assert!(matches!(
        read_frame_capped(&mut cur, BRIDGE_MAX_FRAME_BYTES),
        Err(BridgeError::InvalidJson(_))
    ));

    // Empty / bad version / unknown kind / missing field / wrong type
    assert!(matches!(
        parse_bridge_request(""),
        Err(BridgeError::EmptyFrame)
    ));
    assert!(matches!(
        parse_bridge_request(r#"{"v":2,"id":1,"kind":"session_keepalive"}"#),
        Err(BridgeError::UnsupportedVersion(2))
    ));
    assert!(matches!(
        parse_bridge_request(&format!(
            r#"{{"v":{BRIDGE_PROTOCOL_VERSION},"id":1,"kind":"evil_cmd"}}"#
        )),
        Err(BridgeError::UnknownKind(_))
    ));
    assert!(matches!(
        parse_bridge_request(r#"{"v":1,"id":1,"kind":"send_message","chat_id":"c"}"#),
        Err(BridgeError::MissingField(_))
    ));
    assert!(matches!(
        parse_bridge_request(r#"{"v":1,"id":"not-a-u64","kind":"session_keepalive"}"#),
        Err(BridgeError::InvalidFieldValue(_))
    ));

    // Secret scrubbing in BridgeResponse::Error & BridgeEvent::SendFailed
    let hex_key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let b64_tok = "QWxhZGRpbjpvcGVuIHNlc2FtZSB0b2tlbiBmb3IgdGVzdA==";
    let uuid = "550E8400-E29B-41D4-A716-446655440000";
    let leaked_err = BridgeError::Crypto(format!(
        "decryption failed for {uuid} private_key={hex_key} auth_token:{b64_tok} -----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----"
    ));
    let resp_line = BridgeResponse::from_error(Some(9), &leaked_err)
        .encode_ndjson()
        .unwrap();
    assert!(resp_line.contains(uuid));
    assert!(!resp_line.contains(hex_key));
    assert!(!resp_line.contains(b64_tok));
    assert!(!resp_line.contains("SECRET"));

    let fail_line = BridgeEvent::SendFailed {
        request_id: 10,
        chat_id: "c1".into(),
        guid: uuid.into(),
        reason: format!("mme_auth_token={b64_tok} key_material={hex_key}"),
        can_fallback_sms: false,
    }
    .encode_ndjson()
    .unwrap();
    assert!(!fail_line.contains(hex_key));
    assert!(!fail_line.contains(b64_tok));

    // Extended scrubber: Authorization header, URL userinfo, query params, JWT, base64url;
    // normal English "token expired" stays readable.
    let scrubbed = scrub_secrets(
        "Authorization: Bearer super_secret_bearer_123 https://alice:my_secret_pw@p55.icloud.com/p?token=abc123&ok=1 jwt=eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.sig_val_xyz987654321 token expired",
    );
    assert!(!scrubbed.contains("super_secret_bearer_123"));
    assert!(!scrubbed.contains("my_secret_pw"));
    assert!(!scrubbed.contains("abc123"));
    assert!(!scrubbed.contains("sig_val_xyz987654321"));
    assert!(scrubbed.contains("token expired"));

    // Outbound FrameTooLarge in run_stdio_loop emits compact frame_too_large error and keeps loop alive!
    let mut worker = make_worker(WorkerMode::Full);
    // Upload an ~800 KiB payload whose base64 download response exceeds 1 MiB.
    let big_pt = vec![0x5Au8; 800 * 1024];
    let (up_sum, _) = worker
        .session_mut()
        .mmcs
        .prepare_v1_upload(&big_pt, "huge.bin")
        .unwrap();
    let dl_huge = json!({
        "v": 1,
        "id": 900,
        "kind": "mmcs_download",
        "mmcs_url": "https://p55-content.icloud.com/asset/huge",
        "mmcs_owner": "o1",
        "signature_hex": up_sum.file_sig_hex,
        "key_handle": up_sum.key_handle,
    })
    .to_string();
    let input = format!("{dl_huge}\n{{\"v\":1,\"id\":901,\"kind\":\"session_keepalive\"}}\n");
    let mut reader = Cursor::new(input.as_bytes());
    let mut output = Vec::new();
    worker
        .run_stdio_loop(&mut reader, &mut output)
        .expect("stdio loop survives outbound FrameTooLarge");
    let out_text = String::from_utf8(output).unwrap();
    let lines: Vec<&str> = out_text.lines().collect();
    assert_eq!(
        lines.len(),
        3,
        "expected ready + frame_too_large + keepalive: {lines:?}"
    );
    let err_900: Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(err_900["kind"], "error");
    assert_eq!(err_900["id"], 900);
    assert_eq!(err_900["code"], "frame_too_large");
    let ok_901: Value = serde_json::from_str(lines[2]).unwrap();
    assert_eq!(ok_901["kind"], "response");
    assert_eq!(ok_901["id"], 901);
    assert_eq!(ok_901["ok"], true);
}

// ---------------------------------------------------------------------------
// 13. Live CLI Binary Stdio Pipe + Group SenderKey Auto-Activation + CoreUi Filter
// ---------------------------------------------------------------------------

#[test]
fn send_message_auto_activates_sender_key_for_group_and_core_ui_filters_extended_events() {
    let mut worker = make_worker(WorkerMode::CoreUi);
    let grp_send = r#"{"v":1,"id":77,"kind":"send_message","chat_id":"grp-chat","client_temp_guid":"grp-tmp-1","service":"imessage","text":"Hello 3-person group","recipients":["mailto:b@example.com","mailto:c@example.com","mailto:d@example.com"],"group_id":"GRP-AUTO-1"}"#;
    let outs = worker.handle_frame(grp_send);
    assert_eq!(outs.len(), 1);
    assert!(matches!(
        decode_core_bridge_event(&outs[0].encode_ndjson().unwrap()).unwrap(),
        BridgeEvent::SendConfirmed { request_id: 77, .. }
    ));

    // In CoreUi mode, daemon-only `SyncCommandReceived` is filtered out while `WorkerResponse` passes through.
    worker
        .session_mut()
        .push_event(BridgeEvent::SyncCommandReceived {
            command: CMD_SYNC_READ_STATE,
            summary: json!({"command": CMD_SYNC_READ_STATE}),
        });
    let drained = worker.handle_frame(r#"{"v":1,"id":79,"kind":"poll_events","timeout_ms":0}"#);
    assert_eq!(
        drained.len(),
        1,
        "CoreUi must filter out daemon-only sync_command_received"
    );
    assert_eq!(parse_json_line(&drained[0])["kind"], "response");

    // Verify `IncomingWire` and `StorageBatchComplete` round-trip identically to `crypto_bridge.blood`.
    let incoming = BridgeEvent::IncomingWire {
        guid: "IN-1".into(),
        chat_id: "mailto:bob@example.com".into(),
        sender: "mailto:bob@example.com".into(),
        is_from_me: false,
        service: ServiceKind::IMessage,
        timestamp_ns: 999_000_111,
        encryption: EncryptionTier::Pq3Tetra,
        signature_verified: true,
        replay_sender_key: "imessage:mailto:bob@example.com".into(),
        replay_counter: 1,
        payload_json: r#"{"v":1,"kind":"text","body":{"text":"Hi"}}"#.into(),
        participants: Vec::new(),
        group_name: None,
        wants_delivered: false,
    };
    assert_eq!(
        decode_core_bridge_event(&incoming.encode_ndjson().unwrap()).unwrap(),
        incoming
    );
    let batch = BridgeEvent::StorageBatchComplete {
        batch_id: "batch-1".into(),
        highest_token: "tok-99".into(),
        message_count: 12,
    };
    assert_eq!(
        decode_core_bridge_event(&batch.encode_ndjson().unwrap()).unwrap(),
        batch
    );
}

#[test]
fn compiled_cli_binary_stdio_roundtrip() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let bin = env!("CARGO_BIN_EXE_enclave-crypto-bridge");

    // 1. Explicit `--local-loopback` mode succeeds deterministically
    let mut child = Command::new(bin)
        .args([
            "--stdio",
            "--core-ui",
            "--local-loopback",
            "--self-handle",
            "mailto:cli@example.com",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn enclave-crypto-bridge binary");

    {
        let stdin = child.stdin.as_mut().expect("stdin");
        stdin
            .write_all(
                b"{\"v\":1,\"id\":1,\"kind\":\"query_reachability\",\"handle_uri\":\"mailto:bob@example.com\"}\n",
            )
            .unwrap();
        stdin
            .write_all(b"{\"v\":1,\"id\":2,\"kind\":\"session_keepalive\"}\n")
            .unwrap();
    }

    let output = child.wait_with_output().expect("wait binary");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines.len(),
        3,
        "expected ready + reachability + keepalive: {lines:?}"
    );
    assert!(matches!(
        decode_core_bridge_event(lines[0]).unwrap(),
        BridgeEvent::EngineReady { ref self_handle, pq3_active: true, .. } if self_handle == "mailto:cli@example.com"
    ));
    assert!(matches!(
        decode_core_bridge_event(lines[1]).unwrap(),
        BridgeEvent::ReachabilityResult {
            request_id: 1,
            reachability: PeerReachability::ReachablePq3,
            ..
        }
    ));
    let keepalive: Value = serde_json::from_str(lines[2]).unwrap();
    assert_eq!(keepalive["kind"], "response");
    assert_eq!(keepalive["id"], 2);
    assert_eq!(keepalive["ok"], true);

    // 2. Default production mode (WITHOUT `--local-loopback`) fails closed!
    let mut prod_child = Command::new(bin)
        .args(["--stdio", "--self-handle", "mailto:prod@example.com"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn prod enclave-crypto-bridge binary");
    {
        let stdin = prod_child.stdin.as_mut().expect("stdin");
        stdin
            .write_all(
                b"{\"v\":1,\"id\":1,\"kind\":\"query_reachability\",\"handle_uri\":\"mailto:bob@example.com\"}\n",
            )
            .unwrap();
        stdin
            .write_all(b"{\"v\":1,\"id\":2,\"kind\":\"session_keepalive\"}\n")
            .unwrap();
    }
    let prod_out = prod_child.wait_with_output().expect("wait prod binary");
    assert!(prod_out.status.success());
    let prod_stdout = String::from_utf8(prod_out.stdout).expect("utf8 stdout");
    let prod_lines: Vec<&str> = prod_stdout.lines().collect();
    assert_eq!(prod_lines.len(), 3);
    assert!(matches!(
        decode_core_bridge_event(prod_lines[0]).unwrap(),
        BridgeEvent::EngineReady {
            pq3_active: false,
            ..
        }
    ));
    assert!(matches!(
        decode_core_bridge_event(prod_lines[1]).unwrap(),
        BridgeEvent::ReachabilityResult {
            request_id: 1,
            reachability: PeerReachability::Unknown,
            ..
        }
    ));
    let prod_ka: Value = serde_json::from_str(prod_lines[2]).unwrap();
    assert_eq!(prod_ka["kind"], "error");
    assert_eq!(prod_ka["code"], "not_connected");
}

// ---------------------------------------------------------------------------
// 14. Production LiveRequired Fail-Closed Mode & Concurrent Unix Socket Test
// ---------------------------------------------------------------------------

#[test]
fn live_required_mode_fails_closed_without_attached_transport() {
    let session = BridgeSession::new("mailto:prod@example.com", None).expect("session init");
    assert_eq!(session.transport_mode(), TransportMode::LiveRequired);
    assert!(!session.has_live_transport());
    let mut worker = BridgeWorker::new(session, WorkerMode::Full);

    // send_message fails closed with SendFailed (NEVER synthetic SendConfirmed!)
    let send_out = worker.handle_frame(
        r#"{"v":1,"id":1,"kind":"send_message","chat_id":"mailto:bob@example.com","client_temp_guid":"tmp-1","service":"imessage","text":"hello"}"#,
    );
    assert!(matches!(
        decode_core_bridge_event(&send_out[0].encode_ndjson().unwrap()).unwrap(),
        BridgeEvent::SendFailed { request_id: 1, .. }
    ));

    // query_reachability returns Unknown (never fabricates ReachablePq3)
    let reach_out = worker.handle_frame(
        r#"{"v":1,"id":2,"kind":"query_reachability","handle_uri":"mailto:bob@example.com"}"#,
    );
    assert_eq!(
        decode_core_bridge_event(&reach_out[0].encode_ndjson().unwrap()).unwrap(),
        BridgeEvent::ReachabilityResult {
            request_id: 2,
            handle_uri: "mailto:bob@example.com".into(),
            reachability: PeerReachability::Unknown,
        }
    );

    // keepalive, mmcs_refresh_token, cloudkit_sync_zone, sync_read_state all fail closed (`not_connected`)
    for req in [
        r#"{"v":1,"id":3,"kind":"session_keepalive"}"#,
        r#"{"v":1,"id":4,"kind":"mmcs_refresh_token","mmcs_url":"https://p55-content.icloud.com/a","mmcs_owner":"o","signature_hex":"8101020304"}"#,
        r#"{"v":1,"id":5,"kind":"cloudkit_sync_zone","zone_name":"messageManateeZone","max_records":10}"#,
        r#"{"v":1,"id":6,"kind":"sync_read_state","chat_id":"c1","last_read_guid":"M-1","timestamp_ns":10}"#,
    ] {
        let resp = parse_json_line(&worker.handle_frame(req)[0]);
        assert_eq!(resp["kind"], "error", "expected error for {req}");
        assert_eq!(
            resp["code"], "not_connected",
            "expected not_connected for {req}"
        );
    }
}

#[cfg(unix)]
#[test]
fn unix_socket_server_handles_concurrent_clients_and_rejects_symlink_parent() {
    use enclave_crypto_bridge::transport::unix_socket::SecureUnixListener;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::{symlink, DirBuilderExt};
    use std::os::unix::net::UnixStream;

    let short_id = &imsg::messages::random_uuid().1[..8];
    let base_dir = std::path::PathBuf::from(format!("/tmp/eb-c-{short_id}"));
    let real_parent = base_dir.join("r");
    let link_parent = base_dir.join("l");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&real_parent)
        .unwrap();
    symlink(&real_parent, &link_parent).unwrap();

    // Symlink parent directory MUST fail closed with SecurityViolation!
    let err = SecureUnixListener::bind(link_parent.join("s.sock"))
        .err()
        .expect("symlink parent must fail");
    assert!(matches!(err, BridgeError::SecurityViolation(_)));

    // Concurrent 2-client test: client 1 stays open/idle while client 2 completes keepalive immediately!
    let sock_path = real_parent.join("c.sock");
    let sock_for_server = sock_path.clone();
    let mut worker = make_worker(WorkerMode::Full);
    let server = std::thread::spawn(move || {
        worker
            .run_unix_socket_server(&sock_for_server, Some(2))
            .expect("concurrent unix socket server exits cleanly");
    });

    for _ in 0..500 {
        if sock_path.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }

    // Client 1 connects, reads EngineReady, and stays idle (does NOT close!)
    let c1 = UnixStream::connect(&sock_path).expect("client 1 connect");
    let mut c1_reader = BufReader::new(c1.try_clone().unwrap());
    let mut line1 = String::new();
    c1_reader.read_line(&mut line1).unwrap();
    assert!(matches!(
        decode_core_bridge_event(&line1).unwrap(),
        BridgeEvent::EngineReady { .. }
    ));

    // Client 2 connects while Client 1 is still open and completes an RPC immediately!
    let c2 = UnixStream::connect(&sock_path).expect("client 2 connect");
    c2.set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let mut c2_writer = c2.try_clone().unwrap();
    let mut c2_reader = BufReader::new(c2);
    let mut line2 = String::new();
    c2_reader.read_line(&mut line2).unwrap();
    assert!(matches!(
        decode_core_bridge_event(&line2).unwrap(),
        BridgeEvent::EngineReady { .. }
    ));
    c2_writer
        .write_all(b"{\"v\":1,\"id\":88,\"kind\":\"session_keepalive\"}\n")
        .unwrap();
    c2_writer.flush().unwrap();
    line2.clear();
    c2_reader.read_line(&mut line2).unwrap();
    let resp2: Value = serde_json::from_str(line2.trim()).unwrap();
    assert_eq!(resp2["id"], 88);
    assert_eq!(resp2["ok"], true);

    drop(c2_writer);
    drop(c2_reader);
    drop(c1_reader);
    drop(c1);
    server.join().expect("server thread joined cleanly");
    assert!(!sock_path.exists());
    let _ = std::fs::remove_dir_all(&base_dir);
}

// ---------------------------------------------------------------------------
// 15. Security Hardening Regression Tests (Re-Audit Invariants)
// ---------------------------------------------------------------------------

#[test]
fn sender_key_rotation_scoping_p256_validation_and_slot_purge() {
    // 1. IPC `sender_key_rotate` strictly scopes redistribution to explicit `device_tokens_hex`
    let mut worker = make_worker(WorkerMode::Full);
    let bob_tok = hex::encode([0xB1u8; 32]);
    let rot_empty = parse_json_line(
        &worker.handle_frame(
            r#"{"v":1,"id":1,"kind":"sender_key_rotate","group_id":"grp-scope","participant_id":7}"#,
        )[0],
    );
    assert_eq!(rot_empty["ok"], true);
    assert_eq!(rot_empty["result"]["pending_device_count"], 0);

    let rot_scoped = parse_json_line(
        &worker.handle_frame(&format!(
            r#"{{"v":1,"id":2,"kind":"sender_key_rotate","group_id":"grp-scope","participant_id":7,"device_tokens_hex":["{bob_tok}"]}}"#
        ))[0],
    );
    assert_eq!(rot_scoped["ok"], true);
    assert_eq!(rot_scoped["result"]["pending_device_count"], 1);

    // 2. `ingest_peer_material` rejects short keys and off-curve 65-byte P-256 keys
    let mut alice = WiredSenderKeyEngine::generate().unwrap();
    let mut bob = WiredSenderKeyEngine::generate().unwrap();
    let bundle = alice
        .prepare_distribution("grp-p256", 1, &[vec![0xB1u8; 32]])
        .unwrap();

    let mut short_key_mat = SenderKeyMaterial::from_bplist(&bundle.material_bplist).unwrap();
    short_key_mat.sender_signing_pub = vec![0x04; 32];
    assert!(matches!(
        bob.ingest_peer_material(short_key_mat),
        Err(BridgeError::SecurityViolation(_))
    ));

    let mut off_curve_mat = SenderKeyMaterial::from_bplist(&bundle.material_bplist).unwrap();
    off_curve_mat.sender_signing_pub = vec![0x04; 65];
    off_curve_mat.sender_signing_pub[1..33].fill(0x01);
    off_curve_mat.sender_signing_pub[33..65].fill(0x02);
    assert!(matches!(
        bob.ingest_peer_material(off_curve_mat),
        Err(BridgeError::SecurityViolation(_))
    ));

    // 3. Valid material ingests and `purge_old_keys` frees `ingested_slots` in lockstep
    let valid_mat = SenderKeyMaterial::from_bplist(&bundle.material_bplist).unwrap();
    let created = valid_mat.created_at_s;
    bob.ingest_peer_material(valid_mat).unwrap();
    assert_eq!(bob.tracked_slot_count(), 1);
    bob.purge_old_keys(created.saturating_add(4_000), 600);
    assert_eq!(bob.tracked_slot_count(), 0);
}

#[test]
fn kt_fingerprint_binding_live_guard_p256_validation_and_sticky_issue_events() {
    // 1. Fingerprint binds `leaf_value` cryptographically (key swap changes `KT-XXXXXXXX`)
    let beta = [0x42u8; 64];
    let fp1 = format_public_kt_fingerprint_bound("mailto:bob@example.com", &beta, b"key-v1");
    let fp2 = format_public_kt_fingerprint_bound("mailto:bob@example.com", &beta, b"key-v2");
    assert_ne!(fp1, fp2);
    assert!(fp1.starts_with("KT-"));
    assert_eq!(fp1.len(), 11);

    // 2. `kt_configure_keys` over IPC MUST fail closed in `LiveRequired` mode!
    let live_session = BridgeSession::new("mailto:prod@example.com", None).unwrap();
    let mut live_worker = BridgeWorker::new(live_session, WorkerMode::Full);
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let log_kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let log_pk_b64 = base64::engine::general_purpose::STANDARD.encode(log_kp.public_key().as_ref());
    let mut vrf_sk = [0u8; 32];
    vrf_sk[31] = 9;
    let peer = "mailto:bob@example.com";
    let (vrf_proof, vrf_pk) = ecvrf_prove(&vrf_sk, peer.as_bytes()).unwrap();
    let vrf_beta = ecvrf_proof_to_hash(&vrf_proof).unwrap();
    let map_index: [u8; 32] = vrf_beta[..32].try_into().unwrap();

    let live_cfg = parse_json_line(
        &live_worker.handle_frame(
            &json!({
                "v": 1,
                "id": 1,
                "kind": "kt_configure_keys",
                "vrf_public_key_hex": hex::encode(vrf_pk),
                "log_signing_key_b64": log_pk_b64,
            })
            .to_string(),
        )[0],
    );
    assert_eq!(live_cfg["kind"], "error");
    assert_eq!(live_cfg["code"], "security_violation");

    // 3. Programmatic `configure_keys` rejects off-curve 65-byte P-256 key and enforces write-once
    let mut worker = make_worker(WorkerMode::Full);
    let mut bad_p256 = vec![0x04u8; 65];
    bad_p256[1..33].fill(0x03);
    bad_p256[33..65].fill(0x05);
    assert!(matches!(
        worker.session_mut().kt.configure_keys(vrf_pk, bad_p256),
        Err(BridgeError::InvalidFieldValue(_))
    ));
    worker
        .session_mut()
        .kt
        .configure_keys(vrf_pk, log_kp.public_key().as_ref().to_vec())
        .unwrap();
    assert!(matches!(
        worker
            .session_mut()
            .kt
            .configure_keys(vrf_pk, log_kp.public_key().as_ref().to_vec()),
        Err(BridgeError::SecurityViolation(_))
    ));

    // 4. `accept_log_head` rejects `tree_size == 0`
    let zero_head_bytes =
        SignedTreeHead::canonical_head_bytes(99, 0, 1_750_000_000_000, &[0u8; 32]);
    let zero_head = SignedTreeHead {
        tree_id: 99,
        tree_size: 0,
        timestamp_ms: 1_750_000_000_000,
        root_hash: [0u8; 32],
        signature: log_kp.sign(&zero_head_bytes).as_ref().to_vec(),
        head_bytes: zero_head_bytes,
    };
    assert!(matches!(
        worker.session_mut().kt.accept_log_head(zero_head, &[]),
        Err(BridgeError::InvalidFieldValue(_))
    ));

    // Build valid map + PAT proof for peer
    let leaf_val = b"bob-ids-key-v1";
    let map_tree_id = 42u64;
    let map_siblings: Vec<Option<String>> = vec![None; 256];
    let mut cur = map_leaf_hash(map_tree_id, &map_index, leaf_val);
    for height in 0..256u32 {
        let bit_pos = 255 - height as usize;
        let bit = (map_index[bit_pos / 8] >> (7 - (bit_pos % 8))) & 1;
        let sib = map_empty_hash(map_tree_id, height);
        cur = if bit == 0 {
            merkle_node_hash(&cur, &sib)
        } else {
            merkle_node_hash(&sib, &cur)
        };
    }
    let map_root = cur;
    let map_head_bytes =
        SignedTreeHead::canonical_head_bytes(map_tree_id, 1, 1_750_000_000_000, &map_root);
    let map_sig = log_kp.sign(&map_head_bytes).as_ref().to_vec();

    let pat_tree_id = 99u64;
    let pat_leaf = merkle_leaf_hash(&map_head_bytes);
    let pat_root = merkle_root_from_leaves(&[pat_leaf]);
    let pat_head_bytes =
        SignedTreeHead::canonical_head_bytes(pat_tree_id, 1, 1_750_000_000_100, &pat_root);
    let pat_sig = log_kp.sign(&pat_head_bytes).as_ref().to_vec();

    // 5. Unpinned `pat_head` MUST fail closed!
    let verify_req_val = |handle: &str, m_tid: u64| {
        json!({
            "v": 1,
            "id": 10,
            "kind": "kt_verify_peer_inclusion",
            "handle_uri": handle,
            "vrf_proof_b64": base64::engine::general_purpose::STANDARD.encode(vrf_proof),
            "map_tree_id": m_tid,
            "leaf_value_b64": base64::engine::general_purpose::STANDARD.encode(leaf_val),
            "map_siblings_hex": map_siblings,
            "map_head": {
                "tree_id": map_tree_id,
                "tree_size": 1,
                "timestamp_ms": 1_750_000_000_000u64,
                "root_hash_hex": hex::encode(map_root),
                "signature_b64": base64::engine::general_purpose::STANDARD.encode(&map_sig)
            },
            "pat_leaf_index": 0,
            "pat_proof_hex": [],
            "pat_head": {
                "tree_id": pat_tree_id,
                "tree_size": 1,
                "timestamp_ms": 1_750_000_000_100u64,
                "root_hash_hex": hex::encode(pat_root),
                "signature_b64": base64::engine::general_purpose::STANDARD.encode(&pat_sig)
            }
        })
        .to_string()
    };
    let unpinned_out = worker.handle_frame(&verify_req_val(peer, map_tree_id));
    assert_eq!(
        parse_json_line(unpinned_out.last().unwrap())["code"],
        "security_violation"
    );

    // Pin PAT head, then verify that caller-supplied `map_head.tree_id != map_tree_id`
    // fails closed WITHOUT poisoning `sticky_issues` (NEW-B)!
    worker
        .session_mut()
        .kt
        .accept_log_head(
            SignedTreeHead {
                tree_id: pat_tree_id,
                tree_size: 1,
                timestamp_ms: 1_750_000_000_100,
                root_hash: pat_root,
                signature: pat_sig.clone(),
                head_bytes: pat_head_bytes,
            },
            &[],
        )
        .unwrap();

    let caller_mismatch_out = worker.handle_frame(&verify_req_val(peer, map_tree_id + 1));
    assert_eq!(
        caller_mismatch_out.len(),
        1,
        "caller map_tree_id mismatch must NOT emit sticky Issue"
    );
    assert_eq!(
        parse_json_line(&caller_mismatch_out[0])["code"],
        "security_violation"
    );
    assert_ne!(
        worker.session().kt.query_peer_status(peer).state,
        KeyVerificationState::Issue
    );

    // Trigger genuine log-signed `pat_head` split-view equivocation (same tree_id &
    // tree_size=1, DIFFERENT root_hash, validly signed by the log signing key):
    // MUST emit `KeyVerificationUpdated { state: Issue }` BEFORE error response!
    let mut equiv_pat_root = pat_root;
    equiv_pat_root[0] ^= 0xFF;
    let equiv_pat_head_bytes =
        SignedTreeHead::canonical_head_bytes(pat_tree_id, 1, 1_750_000_000_200, &equiv_pat_root);
    let equiv_pat_sig = log_kp.sign(&equiv_pat_head_bytes).as_ref().to_vec();
    let equiv_req = json!({
        "v": 1,
        "id": 11,
        "kind": "kt_verify_peer_inclusion",
        "handle_uri": peer,
        "vrf_proof_b64": base64::engine::general_purpose::STANDARD.encode(vrf_proof),
        "map_tree_id": map_tree_id,
        "leaf_value_b64": base64::engine::general_purpose::STANDARD.encode(leaf_val),
        "map_siblings_hex": map_siblings,
        "map_head": {
            "tree_id": map_tree_id,
            "tree_size": 1,
            "timestamp_ms": 1_750_000_000_000u64,
            "root_hash_hex": hex::encode(map_root),
            "signature_b64": base64::engine::general_purpose::STANDARD.encode(&map_sig)
        },
        "pat_leaf_index": 0,
        "pat_proof_hex": [],
        "pat_head": {
            "tree_id": pat_tree_id,
            "tree_size": 1,
            "timestamp_ms": 1_750_000_000_200u64,
            "root_hash_hex": hex::encode(equiv_pat_root),
            "signature_b64": base64::engine::general_purpose::STANDARD.encode(&equiv_pat_sig)
        }
    })
    .to_string();

    let mismatch_out = worker.handle_frame(&equiv_req);
    assert_eq!(
        mismatch_out.len(),
        2,
        "expected Issue event + error response"
    );
    assert_eq!(
        decode_core_bridge_event(&mismatch_out[0].encode_ndjson().unwrap()).unwrap(),
        BridgeEvent::KeyVerificationUpdated {
            handle_uri: peer.into(),
            state: KeyVerificationState::Issue,
            fingerprint_prefix: String::new(),
        }
    );
    assert_eq!(
        parse_json_line(&mismatch_out[1])["code"],
        "security_violation"
    );

    // 6. Sticky `Issue` MUST NOT be cleared even by a valid proof with mixed-case handle!
    let sticky_out = worker.handle_frame(&verify_req_val("MAILTO:BOB@EXAMPLE.COM", map_tree_id));
    assert_eq!(
        decode_core_bridge_event(&sticky_out[0].encode_ndjson().unwrap()).unwrap(),
        BridgeEvent::KeyVerificationUpdated {
            handle_uri: peer.into(),
            state: KeyVerificationState::Issue,
            fingerprint_prefix: String::new(),
        }
    );
    assert_eq!(
        worker
            .session()
            .kt
            .query_peer_status("MAILTO:BOB@EXAMPLE.COM")
            .state,
        KeyVerificationState::Issue
    );
}

#[test]
fn secret_scrubber_compound_json_multi_url_and_base64url_hardening() {
    let sample = concat!(
        r#"{"a":"ok","token":"compact_json_secret_1","skm":"sender_key_material_secret_2"} "#,
        r#"foo="bar",password=comma_pw_3;sessionid=sess_4;passcode=998877;mnemonic=word1;hmac=hval_5 "#,
        r#"record_nk=nick_key_6 group_mk=master_key_7 "#,
        r#"https://u1:pw_one@a.icloud.com/x https://u2:pw_two@b.icloud.com/y "#,
        r#"AbCdEfGhIjKlMnOpQrStUvWxYz0123-_45"#,
    );
    let out = scrub_secrets(sample);
    for secret in [
        "compact_json_secret_1",
        "sender_key_material_secret_2",
        "comma_pw_3",
        "sess_4",
        "998877",
        "word1",
        "hval_5",
        "nick_key_6",
        "master_key_7",
        "pw_one",
        "pw_two",
        "AbCdEfGhIjKlMnOpQrStUvWxYz0123-_45",
    ] {
        assert!(!out.contains(secret), "secret `{secret}` leaked in `{out}`");
    }
}

#[test]
fn cloudkit_unified_seq_pagination_future_delete_and_service_key_cap() {
    let mut worker = make_worker(WorkerMode::Full);

    // Interleave save(R1) -> save(R2) -> delete(R1) -> save(R3) on `messageManateeZone`
    let save_rec = |w: &mut BridgeWorker, id: u64, name: &str| {
        let req = json!({
            "v": 1,
            "id": id,
            "kind": "cloudkit_save_record",
            "zone_name": "messageManateeZone",
            "record_name": name,
            "record_type": "MiCRecord",
            "fields_b64": { "body": base64::engine::general_purpose::STANDARD.encode(name) },
            "unencrypted_strings": { "guid": name }
        })
        .to_string();
        assert_eq!(parse_json_line(&w.handle_frame(&req)[0])["ok"], true);
    };
    save_rec(&mut worker, 1, "R1");
    save_rec(&mut worker, 2, "R2");
    let del_r1 = parse_json_line(
        &worker.handle_frame(
            r#"{"v":1,"id":3,"kind":"cloudkit_delete_record","zone_name":"messageManateeZone","record_name":"R1"}"#,
        )[0],
    );
    assert_eq!(del_r1["ok"], true);
    save_rec(&mut worker, 4, "R3");

    // Paginate strictly with max_records = 1 -> MUST visit R2, tombstone(R1), R3 in exact seq order with ZERO skips!
    let mut token: Option<String> = None;
    let mut seen_records = Vec::new();
    let mut seen_deletes = Vec::new();
    for step in 0..5 {
        let batch = worker
            .session()
            .cloudkit
            .sync_zone_to_staging(MiCZone::Message, token.as_deref(), 1)
            .unwrap();
        let page_total = batch.staged_rows.len() + batch.deleted_record_names.len();
        assert!(page_total <= 1, "page {step} exceeded cap=1: {page_total}");
        for row in batch.staged_rows {
            seen_records.push(row.record_name);
        }
        seen_deletes.extend(batch.deleted_record_names);
        if page_total == 0 {
            break;
        }
        token = batch.next_token_b64;
    }
    assert_eq!(seen_records, vec!["R2".to_owned(), "R3".to_owned()]);
    assert_eq!(seen_deletes, vec!["R1".to_owned()]);

    // Future `deleted_at_unix_s` fails closed!
    let future_del = parse_json_line(
        &worker.handle_frame(
            r#"{"v":1,"id":5,"kind":"cloudkit_soft_delete","chat_id":"c1","message_guids":["M-1"],"deleted_at_unix_s":18446744073709551615}"#,
        )[0],
    );
    assert_eq!(future_del["kind"], "error");

    // PCS service key rotation caps cleanly at 64 generations
    for _ in 0..80 {
        let _ = worker.session_mut().cloudkit.rotate_service_key().unwrap();
    }
    assert_eq!(worker.session().cloudkit.service_key_generations(), 64);
}

#[test]
fn statuskit_owned_hijack_case_normalization_and_equal_ts_replay_after_fifo_eviction() {
    let mut worker = make_worker(WorkerMode::Full);

    // 1. Owned channel created directly blocks keyless subscribe hijack by another handle
    worker
        .session_mut()
        .statuskit
        .create_owned_channel("chan-local-only")
        .unwrap();
    assert!(matches!(
        worker.session_mut().statuskit.subscribe_channel(
            "mailto:hijacker@example.com",
            "chan-local-only",
            None
        ),
        Err(BridgeError::SecurityViolation(_))
    ));

    // 2. Case-insensitive normalization across subscribe/ingest/query/notify_anyway
    worker
        .session_mut()
        .statuskit
        .subscribe_channel("MAILTO:BOB@EXAMPLE.COM", "chan-case", None)
        .unwrap();
    let (_, bplist) = worker
        .session_mut()
        .statuskit
        .publish_status_at(
            "chan-case",
            false,
            Some("dnd".into()),
            Some(4_102_444_800),
            10_000,
        )
        .unwrap();
    worker
        .session_mut()
        .statuskit
        .ingest_encrypted_update("mailto:bob@example.com", &bplist)
        .unwrap();
    assert!(
        !worker
            .session()
            .statuskit
            .query_availability("MAILTO:BOB@EXAMPLE.COM", 10_001)
            .is_available
    );
    worker
        .session_mut()
        .statuskit
        .record_notify_anyway("MAILTO:BOB@EXAMPLE.COM", 10_005);
    assert_eq!(
        worker
            .session()
            .statuskit
            .last_notify_anyway_s("mailto:bob@example.com"),
        Some(10_005)
    );

    // 3. Equal-timestamp replay MUST STILL be rejected after 4,200 updates evict global FIFO!
    worker
        .session_mut()
        .statuskit
        .subscribe_channel("mailto:flood@example.com", "chan-flood", None)
        .unwrap();
    for i in 0..4_200u64 {
        let (_, upd) = worker
            .session_mut()
            .statuskit
            .publish_status_at("chan-flood", true, None, None, 20_000 + i)
            .unwrap();
        worker
            .session_mut()
            .statuskit
            .ingest_encrypted_update("mailto:flood@example.com", &upd)
            .unwrap();
    }
    assert!(matches!(
        worker
            .session_mut()
            .statuskit
            .ingest_encrypted_update("mailto:bob@example.com", &bplist),
        Err(BridgeError::SecurityViolation(_))
    ));
}

#[test]
fn protocol_sync_sticker_send_later_transport_and_live_cloudkit_fail_closed_checks() {
    // 1. Exact inner command matching between c=124 and c=125
    let p124 = MarkUnreadSyncPayload {
        chat_id: "c1".into(),
        guid: Some("M-1".into()),
        unread: true,
        muted: None,
        pinned: None,
        pin_order: None,
        read_receipts: None,
        timestamp_ns: 10,
    };
    let (cmd124, w124) = encode_mark_unread_sync(&p124).unwrap();
    assert_eq!(cmd124, CMD_SYNC_MARK_UNREAD);
    assert!(dispatch_sync_command(CMD_SYNC_CHAT_STATE, &w124).is_err());

    let p125 = MarkUnreadSyncPayload {
        chat_id: "c1".into(),
        guid: None,
        unread: false,
        muted: Some(true),
        pinned: None,
        pin_order: None,
        read_receipts: None,
        timestamp_ns: 11,
    };
    let (cmd125, w125) = encode_mark_unread_sync(&p125).unwrap();
    assert_eq!(cmd125, CMD_SYNC_CHAT_STATE);
    assert!(dispatch_sync_command(CMD_SYNC_MARK_UNREAD, &w125).is_err());

    // 2. `PeerSync::to_safe_json` exposes `group_id`
    let p105 = DecodedSyncCommand::PeerSync(PeerSyncPayload {
        guid: "G-1".into(),
        chat_id: "c1".into(),
        sender: "mailto:a@example.com".into(),
        participants: vec!["mailto:b@example.com".into()],
        text: "hi".into(),
        service: ServiceKind::IMessage,
        is_outbound: true,
        timestamp_ns: 99,
        group_id: Some("GRP-42".into()),
    });
    assert_eq!(p105.to_safe_json()["group_id"], "GRP-42");

    // 3. Sticker tapback rejects zero key, missing mmcs_url/sig, and invalid transform floats
    let base_stk = StickerDescriptor {
        attachment_guid: "STK-2".into(),
        filename: "dog.png".into(),
        mime_type: Some("image/png".into()),
        uti_type: Some("public.png".into()),
        mmcs_url: Some("https://p55-content.icloud.com/asset/dog".into()),
        mmcs_owner: Some("o1".into()),
        mmcs_signature_hex: Some("8101020304".into()),
        key_handle: None,
        file_size: 128,
        scale: Some(1.0),
        rotation_deg: Some(0.0),
        offset_x: Some(0.0),
        offset_y: Some(0.0),
    };
    assert!(build_sticker_tapback_payload(
        "M-1",
        Some(0),
        "hi",
        true,
        vec![],
        Some(&base_stk),
        Some([0u8; 32]),
    )
    .is_err());
    assert!(build_sticker_tapback_payload(
        "M-1",
        Some(0),
        "hi",
        true,
        vec![],
        Some(&base_stk),
        None,
    )
    .is_err());

    let mut no_url = base_stk.clone();
    no_url.mmcs_url = None;
    assert!(build_sticker_tapback_payload(
        "M-1",
        Some(0),
        "hi",
        true,
        vec![],
        Some(&no_url),
        Some([0x11u8; 32]),
    )
    .is_err());

    let mut bad_scale = base_stk.clone();
    bad_scale.scale = Some(0.0);
    assert!(build_sticker_tapback_payload(
        "M-1",
        Some(0),
        "hi",
        true,
        vec![],
        Some(&bad_scale),
        Some([0x11u8; 32]),
    )
    .is_err());

    let mut nan_offset = base_stk;
    nan_offset.offset_x = Some(f64::NAN);
    assert!(build_sticker_tapback_payload(
        "M-1",
        Some(0),
        "hi",
        true,
        vec![],
        Some(&nan_offset),
        Some([0x11u8; 32]),
    )
    .is_err());

    // 4. Send Later rejects SMS/RCS, double-cancel fails closed, and c=160 requires self-device auth
    let mut worker = make_worker(WorkerMode::Full);
    let sms_sched = worker.handle_frame(
        r#"{"v":1,"id":1,"kind":"schedule_send_later","chat_id":"c1","client_temp_guid":"t1","service":"sms","text":"nope","send_at_unix_s":1800000000}"#,
    );
    assert!(matches!(
        decode_core_bridge_event(&sms_sched[0].encode_ndjson().unwrap()).unwrap(),
        BridgeEvent::SendFailed { request_id: 1, .. }
    ));

    let ok_sched = worker.handle_frame(
        r#"{"v":1,"id":2,"kind":"schedule_send_later","chat_id":"c1","client_temp_guid":"t2","service":"imessage","text":"ok","send_at_unix_s":1800000000}"#,
    );
    let sguid = parse_json_line(&ok_sched[0])["wire_guid"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        parse_json_line(
            &worker.handle_frame(&format!(
                r#"{{"v":1,"id":3,"kind":"cancel_send_later","chat_id":"c1","guid":"{sguid}"}}"#
            ))[0]
        )["ok"],
        true
    );
    let repeat_cancel = parse_json_line(
        &worker.handle_frame(&format!(
            r#"{{"v":1,"id":4,"kind":"cancel_send_later","chat_id":"c1","guid":"{sguid}"}}"#
        ))[0],
    );
    assert_eq!(repeat_cancel["kind"], "error");

    let (_, w160) =
        encode_storage_flush_ack(Some("550E8400-E29B-41D4-A716-446655440000"), 1, 5).unwrap();
    assert!(matches!(
        worker
            .session_mut()
            .ingest_incoming_sync_command(CMD_STORAGE_FLUSH_ACK, &w160, false),
        Err(BridgeError::SecurityViolation(_))
    ));
    assert!(worker
        .session_mut()
        .ingest_incoming_sync_command(CMD_STORAGE_FLUSH_ACK, &w160, true)
        .is_ok());

    // 5. `sms_relay_send` rejects mismatched `media_parts_count` vs `media_parts.len()`
    let mismatch_sms = parse_json_line(
        &worker.handle_frame(
            r#"{"v":1,"id":5,"kind":"sms_relay_send","chat_id":"tel:+15553334444","recipients":["+15553334444"],"text":"hi","media_parts_count":2}"#,
        )[0],
    );
    assert_eq!(mismatch_sms["kind"], "error");
    assert_eq!(mismatch_sms["code"], "invalid_field_value");

    // 6. `write_frame_capped` rejects embedded CR/LF frame injection
    let mut sink = Vec::new();
    assert!(matches!(
        write_frame_capped(&mut sink, "{\"v\":1}\n{\"v\":1}"),
        Err(BridgeError::InvalidJson(_))
    ));
    assert!(matches!(
        write_frame_capped(&mut sink, "{\"v\":1}\r"),
        Err(BridgeError::InvalidJson(_))
    ));

    // 7. `LiveRequired` mode fails closed on Send Later & recoverable delete without CloudKit transport
    let live_session = BridgeSession::new("mailto:prod@example.com", None).unwrap();
    let mut live_worker = BridgeWorker::new(live_session, WorkerMode::Full);
    let live_sched = live_worker.handle_frame(
        r#"{"v":1,"id":10,"kind":"schedule_send_later","chat_id":"c1","client_temp_guid":"t10","service":"imessage","text":"later","send_at_unix_s":1800000000}"#,
    );
    assert!(matches!(
        decode_core_bridge_event(&live_sched[0].encode_ndjson().unwrap()).unwrap(),
        BridgeEvent::SendFailed { request_id: 10, .. }
    ));
    let live_del = parse_json_line(
        &live_worker.handle_frame(
            r#"{"v":1,"id":11,"kind":"sync_delete","chat_id":"c1","message_guids":["M-1"],"recoverable":true,"deleted_at_unix_s":1750000000}"#,
        )[0],
    );
    assert_eq!(live_del["kind"], "error");
    assert_eq!(live_del["code"], "not_connected");
}

#[test]
fn scrub_secrets_closes_all_nested_json_bearer_embedded_and_url_subdelim_bypasses() {
    let cases = [
        (r#"{"meta":{"token":"nested_secret_1"}}"#, "nested_secret_1"),
        (
            r#"{"a":1,"Authorization":"Bearer bearer_in_json_2"}"#,
            "bearer_in_json_2",
        ),
        (
            r#"{"a":"1","token": "space_after_colon_3"}"#,
            "space_after_colon_3",
        ),
        (r#"err={"nk":"embedded_nk_4"}"#, "embedded_nk_4"),
        (r#"https://alice:p,w;sub@a.icloud.com/x"#, "p,w;sub"),
        (
            r#"err=nk:chained_nk_5 prefix:skm=chained_skm_6"#,
            "chained_nk_5",
        ),
        (
            r#"err=nk:chained_nk_5 prefix:skm=chained_skm_6"#,
            "chained_skm_6",
        ),
        (r#"{"token": "Bearer double_hop_7"}"#, "double_hop_7"),
    ];
    for (input, secret) in cases {
        let scrubbed = scrub_secrets(input);
        assert!(
            !scrubbed.contains(secret),
            "bypass leaked `{secret}` from `{input}` -> `{scrubbed}`"
        );
    }
    // Two comma-separated URLs where the first has sub-delims in password still scrub BOTH!
    let dual = scrub_secrets("https://u1:p,1@a.icloud.com,https://u2:p;2@b.icloud.com/z");
    assert!(!dual.contains("p,1"), "dual url 1 leaked: {dual}");
    assert!(!dual.contains("p;2"), "dual url 2 leaked: {dual}");
}

#[test]
fn kt_forged_inputs_do_not_poison_sticky_issue_and_gossip_flood_never_evicts_issue() {
    let mut worker = make_worker(WorkerMode::Full);
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let log_kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let mut vrf_sk = [0u8; 32];
    vrf_sk[31] = 11;
    let peer = "mailto:victim@example.com";
    let (vrf_proof, vrf_pk) = ecvrf_prove(&vrf_sk, peer.as_bytes()).unwrap();
    let vrf_beta = ecvrf_proof_to_hash(&vrf_proof).unwrap();
    let map_index: [u8; 32] = vrf_beta[..32].try_into().unwrap();
    worker
        .session_mut()
        .kt
        .configure_keys(vrf_pk, log_kp.public_key().as_ref().to_vec())
        .unwrap();

    let leaf_val = b"victim-key-v1";
    let map_tree_id = 42u64;
    let map_siblings: Vec<Option<[u8; 32]>> = vec![None; 256];
    let mut cur = map_leaf_hash(map_tree_id, &map_index, leaf_val);
    for height in 0..256u32 {
        let bit_pos = 255 - height as usize;
        let bit = (map_index[bit_pos / 8] >> (7 - (bit_pos % 8))) & 1;
        let sib = map_empty_hash(map_tree_id, height);
        cur = if bit == 0 {
            merkle_node_hash(&cur, &sib)
        } else {
            merkle_node_hash(&sib, &cur)
        };
    }
    let map_root = cur;
    let map_head_bytes =
        SignedTreeHead::canonical_head_bytes(map_tree_id, 1, 1_750_000_000_000, &map_root);
    let map_sig = log_kp.sign(&map_head_bytes).as_ref().to_vec();

    let pat_tree_id = 99u64;
    let pat_leaf = merkle_leaf_hash(&map_head_bytes);
    let pat_root = merkle_root_from_leaves(&[pat_leaf]);
    let pat_head_bytes =
        SignedTreeHead::canonical_head_bytes(pat_tree_id, 1, 1_750_000_000_100, &pat_root);
    let pat_sig = log_kp.sign(&pat_head_bytes).as_ref().to_vec();

    worker
        .session_mut()
        .kt
        .accept_log_head(
            SignedTreeHead {
                tree_id: pat_tree_id,
                tree_size: 1,
                timestamp_ms: 1_750_000_000_100,
                root_hash: pat_root,
                signature: pat_sig.clone(),
                head_bytes: pat_head_bytes.clone(),
            },
            &[],
        )
        .unwrap();

    // 1. Forged signature on pat_head with conflicting root MUST fail closed WITHOUT poisoning `victim` into Issue!
    let mut forged_pat_root = pat_root;
    forged_pat_root[0] ^= 0xFF;
    let forged_pat_head = SignedTreeHead {
        tree_id: pat_tree_id,
        tree_size: 1,
        timestamp_ms: 1_750_000_000_100,
        root_hash: forged_pat_root,
        signature: vec![0xDE; 64],
        head_bytes: SignedTreeHead::canonical_head_bytes(
            pat_tree_id,
            1,
            1_750_000_000_100,
            &forged_pat_root,
        ),
    };
    let good_map_head = SignedTreeHead {
        tree_id: map_tree_id,
        tree_size: 1,
        timestamp_ms: 1_750_000_000_000,
        root_hash: map_root,
        signature: map_sig,
        head_bytes: map_head_bytes,
    };
    assert!(worker
        .session_mut()
        .kt
        .verify_peer_inclusion(
            peer,
            &vrf_proof,
            map_tree_id,
            leaf_val,
            &map_siblings,
            &good_map_head,
            0,
            &[],
            &forged_pat_head,
        )
        .is_err());
    assert_eq!(
        worker.session().kt.query_peer_status(peer).state,
        KeyVerificationState::NotVerified,
        "forged pat_head MUST NOT poison peer into sticky Issue"
    );

    // 2. Forged gossip signature & tree_size=0 MUST fail closed WITHOUT poisoning `victim`!
    let forged_gossip = KtGossipData {
        tree_id: pat_tree_id,
        tree_size: 1,
        root_hash: forged_pat_root,
        timestamp_ms: 1_750_000_000_200,
        signature: vec![0xAB; 64],
    }
    .encode();
    assert!(worker
        .session_mut()
        .kt
        .check_peer_gossip(peer, &forged_gossip)
        .is_err());
    assert_eq!(
        worker.session().kt.query_peer_status(peer).state,
        KeyVerificationState::NotVerified
    );

    let zero_size_gossip = KtGossipData {
        tree_id: pat_tree_id,
        tree_size: 0,
        root_hash: pat_root,
        timestamp_ms: 1_750_000_000_200,
        signature: pat_sig.clone(),
    }
    .encode();
    assert!(worker
        .session_mut()
        .kt
        .check_peer_gossip(peer, &zero_size_gossip)
        .is_err());

    // 3. Genuine log-signed split-view gossip records non-evictable sticky `Issue` that survives 4,200 other gossip calls!
    let evil_head_bytes =
        SignedTreeHead::canonical_head_bytes(pat_tree_id, 1, 1_750_000_000_300, &forged_pat_root);
    let signed_evil_gossip = KtGossipData {
        tree_id: pat_tree_id,
        tree_size: 1,
        root_hash: forged_pat_root,
        timestamp_ms: 1_750_000_000_300,
        signature: log_kp.sign(&evil_head_bytes).as_ref().to_vec(),
    }
    .encode();
    let issue = worker
        .session_mut()
        .kt
        .check_peer_gossip(peer, &signed_evil_gossip)
        .unwrap();
    assert_eq!(issue.state, KeyVerificationState::Issue);

    let ok_gossip = KtGossipData {
        tree_id: pat_tree_id,
        tree_size: 1,
        root_hash: pat_root,
        timestamp_ms: 1_750_000_000_100,
        signature: pat_sig,
    }
    .encode();
    for i in 0..4_200u32 {
        let flood_handle = format!("mailto:flood{i}@example.com");
        let st = worker
            .session_mut()
            .kt
            .check_peer_gossip(&flood_handle, &ok_gossip)
            .unwrap();
        assert_eq!(st.state, KeyVerificationState::NotVerified);
    }
    assert_eq!(
        worker.session().kt.query_peer_status(peer).state,
        KeyVerificationState::Issue,
        "gossip flood MUST NEVER evict a genuine sticky Issue"
    );
}

#[test]
fn sender_key_future_timestamp_cloudkit_80_rotations_and_mmcs_zero_expected_size() {
    // 1. SenderKey rejects future `created_at_s = u64::MAX` (prevents immortal slot DoS)
    let mut alice = WiredSenderKeyEngine::generate().unwrap();
    let mut bob = WiredSenderKeyEngine::generate().unwrap();
    let bundle = alice
        .prepare_distribution("grp-skew", 1, &[vec![0xB2u8; 32]])
        .unwrap();
    let mut future_mat = SenderKeyMaterial::from_bplist(&bundle.material_bplist).unwrap();
    future_mat.created_at_s = u64::MAX;
    assert!(matches!(
        bob.ingest_peer_material(future_mat),
        Err(BridgeError::SecurityViolation(_))
    ));

    // 2. CloudKit preserves decryption of prior records across 80 (>64) PCS service key rotations
    //    and returns empty batch for `max_records == 0`.
    let mut worker = make_worker(WorkerMode::Full);
    worker
        .session_mut()
        .cloudkit
        .save_encrypted_record(
            MiCZone::Message,
            "PRE-ROT-REC",
            "MiCRecord",
            &[("body", b"survives-80-rotations")],
            &[("guid", "G-PRE")],
        )
        .unwrap();
    for _ in 0..80 {
        let _ = worker.session_mut().cloudkit.rotate_service_key().unwrap();
    }
    assert_eq!(worker.session().cloudkit.service_key_generations(), 64);

    let zero_batch = worker
        .session()
        .cloudkit
        .sync_zone_to_staging(MiCZone::Message, None, 0)
        .unwrap();
    assert!(zero_batch.staged_rows.is_empty());
    assert!(zero_batch.deleted_record_names.is_empty());

    let post_rot_batch = worker
        .session()
        .cloudkit
        .sync_zone_to_staging(MiCZone::Message, None, 10)
        .unwrap();
    assert_eq!(post_rot_batch.staged_rows.len(), 1);
    assert_eq!(post_rot_batch.staged_rows[0].record_name, "PRE-ROT-REC");

    // 3. Explicit `expected_size: 0` on non-empty MMCS download MUST fail closed!
    let (up, _) = worker
        .session_mut()
        .mmcs
        .prepare_v1_upload(b"non-empty-bytes", "f.bin")
        .unwrap();
    let dl_zero = parse_json_line(
        &worker.handle_frame(&format!(
            r#"{{"v":1,"id":7,"kind":"mmcs_download","mmcs_url":"https://p55-content.icloud.com/asset/z","mmcs_owner":"o1","signature_hex":"{}","key_handle":"{}","expected_size":0}}"#,
            up.file_sig_hex, up.key_handle
        ))[0],
    );
    assert_eq!(dl_zero["kind"], "error");
    assert_eq!(dl_zero["code"], "mmcs_error");

    // 4. `sender_key_rotate` loopback deduplicates tokens and excludes own token
    let own_hex = hex::encode(worker.session().push_token());
    let peer_hex = hex::encode([0xC7u8; 32]);
    let rot = parse_json_line(
        &worker.handle_frame(&format!(
            r#"{{"v":1,"id":8,"kind":"sender_key_rotate","group_id":"grp-dedup","participant_id":1,"device_tokens_hex":["{own_hex}","{peer_hex}","{peer_hex}"]}}"#
        ))[0],
    );
    assert_eq!(rot["ok"], true);
    assert_eq!(rot["result"]["pending_device_count"], 1);
}

#[test]
fn round2_cloudkit_canonical_wire_v1_incoming_wire_replay_and_batch_withhold() {
    // 1. CRIT-1: CloudKitSyncZone emits canonical enclave_wire v:1 JSON for message records
    //    and fails closed with decrypt_ok = false when a record cannot map to enclave_wire v:1.
    let mut worker = make_worker(WorkerMode::Full);
    let save_msg = json!({
        "v": 1,
        "id": 1,
        "kind": "cloudkit_save_record",
        "zone_name": "messageManateeZone",
        "record_name": "MSG-CANON-1",
        "record_type": "MiCRecord",
        "fields_b64": { "body": base64::engine::general_purpose::STANDARD.encode("Hello CloudKit") },
        "unencrypted_strings": { "guid": "CK-GUID-1", "parentID": "chat-ck-1" }
    })
    .to_string();
    assert_eq!(
        parse_json_line(&worker.handle_frame(&save_msg)[0])["ok"],
        true
    );

    let save_opaque = json!({
        "v": 1,
        "id": 2,
        "kind": "cloudkit_save_record",
        "zone_name": "messageManateeZone",
        "record_name": "MSG-OPAQUE-2",
        "record_type": "MiCRecord",
        "fields_b64": { "opaque_blob": base64::engine::general_purpose::STANDARD.encode([0xFFu8, 0xFE, 0x00, 0x01]) },
        "unencrypted_strings": { "guid": "CK-GUID-2", "parentID": "chat-ck-1" }
    })
    .to_string();
    assert_eq!(
        parse_json_line(&worker.handle_frame(&save_opaque)[0])["ok"],
        true
    );

    let sync_out = worker.handle_frame(
        r#"{"v":1,"id":3,"kind":"cloudkit_sync_zone","zone_name":"messageManateeZone","max_records":10}"#,
    );
    let mut saw_canon = false;
    let mut saw_opaque_false = false;
    for item in &sync_out {
        if let BridgeOutbound::Event(BridgeEvent::CloudKitRecordStaged {
            record_name,
            decrypt_ok,
            payload_json,
            ..
        }) = item
        {
            if record_name == "MSG-CANON-1" {
                assert!(*decrypt_ok);
                let w: Value = serde_json::from_str(payload_json).expect("canonical wire json");
                assert_eq!(w["v"], 1);
                assert_eq!(w["kind"], "text");
                assert_eq!(w["body"]["text"], "Hello CloudKit");
                saw_canon = true;
            } else if record_name == "MSG-OPAQUE-2" {
                assert!(
                    !*decrypt_ok,
                    "unmappable CloudKit record MUST set decrypt_ok=false so cursor is held"
                );
                assert!(payload_json.is_empty());
                saw_opaque_false = true;
            }
        }
    }
    assert!(saw_canon && saw_opaque_false);

    // 2. H-3: IncomingWire requires outer signature_verified, replay_sender_key, replay_counter
    assert!(decode_core_bridge_event(
        r#"{"v":1,"kind":"incoming_wire","guid":"G1","chat_id":"c1","sender":"bob","is_from_me":false,"service":"imessage","timestamp_ns":1,"encryption":"pq3_tetra","payload_json":"{}"}"#
    )
    .is_err());
    let c1 = worker
        .session_mut()
        .next_inbound_replay_counter("imessage:mailto:bob@example.com");
    let c2 = worker
        .session_mut()
        .next_inbound_replay_counter("imessage:MAILTO:BOB@EXAMPLE.COM");
    assert!(c1 > 0);
    assert_eq!(c2, c1 + 1);

    // 3. H-11: Oversized IncomingWire withholds StorageBatchComplete (prevents c=160 data loss)
    let ok_wire = BridgeEvent::IncomingWire {
        guid: "W-OK".into(),
        chat_id: "c1".into(),
        sender: "mailto:bob@example.com".into(),
        is_from_me: false,
        service: ServiceKind::IMessage,
        timestamp_ns: 100,
        encryption: EncryptionTier::Pq3Tetra,
        signature_verified: true,
        replay_sender_key: "imessage:mailto:bob@example.com".into(),
        replay_counter: 1,
        payload_json: r#"{"v":1,"kind":"text","body":{"text":"ok"}}"#.into(),
        participants: Vec::new(),
        group_name: None,
        wants_delivered: false,
    };
    let huge_wire = BridgeEvent::IncomingWire {
        guid: "W-HUGE".into(),
        chat_id: "c1".into(),
        sender: "mailto:bob@example.com".into(),
        is_from_me: false,
        service: ServiceKind::IMessage,
        timestamp_ns: 101,
        encryption: EncryptionTier::Pq3Tetra,
        signature_verified: true,
        replay_sender_key: "imessage:mailto:bob@example.com".into(),
        replay_counter: 2,
        payload_json: "A".repeat(BRIDGE_MAX_FRAME_BYTES + 128),
        participants: Vec::new(),
        group_name: None,
        wants_delivered: false,
    };
    let (queued_n, emitted_complete) = worker
        .session_mut()
        .queue_incoming_wire_batch(vec![ok_wire, huge_wire]);
    assert_eq!(queued_n, 1);
    assert!(
        !emitted_complete,
        "StorageBatchComplete MUST be withheld when any IncomingWire fails size/queue cap"
    );
    let polled = worker.session_mut().poll_events(0).unwrap();
    assert!(!polled
        .iter()
        .any(|e| matches!(e, BridgeEvent::StorageBatchComplete { .. })));

    // 4. M-6 & M-7: SenderKey validation before rotation, duplicate temp_guid & retry guards
    let own_hex = hex::encode(worker.session().push_token());
    let bad_dist = parse_json_line(
        &worker.handle_frame(&format!(
            r#"{{"v":1,"id":20,"kind":"sender_key_distribute","group_id":"grp-own","participant_id":1,"device_tokens_hex":["{own_hex}"]}}"#
        ))[0],
    );
    assert_eq!(bad_dist["kind"], "error");
    let bad_rot = parse_json_line(
        &worker.handle_frame(&format!(
            r#"{{"v":1,"id":21,"kind":"sender_key_rotate","group_id":"grp-own","participant_id":1,"device_tokens_hex":["{own_hex}"]}}"#
        ))[0],
    );
    assert_eq!(bad_rot["kind"], "error");

    // Unknown retry_message without text fails closed (does not send empty string)
    let bad_retry = worker.handle_frame(
        r#"{"v":1,"id":22,"kind":"retry_message","chat_id":"c1","guid":"UNKNOWN-GUID","fallback_to_sms":false}"#,
    );
    assert!(matches!(
        decode_core_bridge_event(&bad_retry[0].encode_ndjson().unwrap()).unwrap(),
        BridgeEvent::SendFailed { request_id: 22, .. }
    ));

    // Reusing a client_temp_guid for a different chat fails closed
    let s1 = worker.handle_frame(
        r#"{"v":1,"id":23,"kind":"send_message","chat_id":"chat-A","client_temp_guid":"DUP-TEMP-1","service":"imessage","text":"hello A"}"#,
    );
    assert!(matches!(
        decode_core_bridge_event(&s1[0].encode_ndjson().unwrap()).unwrap(),
        BridgeEvent::SendConfirmed { request_id: 23, .. }
    ));
    let s2 = worker.handle_frame(
        r#"{"v":1,"id":24,"kind":"send_message","chat_id":"chat-B","client_temp_guid":"DUP-TEMP-1","service":"imessage","text":"clobber"}"#,
    );
    assert!(matches!(
        decode_core_bridge_event(&s2[0].encode_ndjson().unwrap()).unwrap(),
        BridgeEvent::SendFailed { request_id: 24, .. }
    ));
    // Retry with mismatched chat_id fails closed
    let s3 = worker.handle_frame(
        r#"{"v":1,"id":25,"kind":"retry_message","chat_id":"chat-WRONG","guid":"DUP-TEMP-1","fallback_to_sms":false}"#,
    );
    assert!(matches!(
        decode_core_bridge_event(&s3[0].encode_ndjson().unwrap()).unwrap(),
        BridgeEvent::SendFailed { request_id: 25, .. }
    ));

    // 5. Round-2b C-1/NEW-M1/NEW-M2/NEW-A: real cloudkit_bridge scheduledPayload & deletePayload keys,
    //    unencrypted chatManateeZone fails closed, secret scrubber Bearer:/Authorization=Bearer,
    //    expired sender-key rejection, and unacked IncomingWire non-eviction.
    let sched_rec = enclave_crypto_bridge::cloudkit_bridge::ScheduledMessageCloudRecord {
        record_name: "sched-ck-1".into(),
        message_guid: "sched-msg-1".into(),
        chat_id: "chat-A".into(),
        send_at_unix_s: 1_800_000_000,
        schedule_state: "pending".into(),
        text: "Hello scheduled CK".into(),
    };
    let _ = worker
        .session_mut()
        .cloudkit
        .save_scheduled_message(&sched_rec)
        .unwrap();
    let sched_out = worker.handle_frame(
        r#"{"v":1,"id":26,"kind":"cloudkit_sync_zone","zone_name":"scheduledMessageZone","max_records":10}"#,
    );
    let sched_staged = sched_out
        .iter()
        .filter_map(|f| decode_core_bridge_event(&f.encode_ndjson().ok()?).ok())
        .find(|e| matches!(e, BridgeEvent::CloudKitRecordStaged { .. }))
        .expect("scheduledMessageZone staged record");
    match sched_staged {
        BridgeEvent::CloudKitRecordStaged {
            decrypt_ok,
            payload_json,
            ..
        } => {
            assert!(
                decrypt_ok,
                "scheduledPayload must project to decrypt_ok=true"
            );
            let v: Value = serde_json::from_str(&payload_json).unwrap();
            assert_eq!(v["v"], 1);
            assert_eq!(v["kind"], "send_later");
        }
        other => panic!("unexpected event: {other:?}"),
    }

    let _ = worker
        .session_mut()
        .cloudkit
        .save_recoverable_delete("chat-A", vec!["msg-del-1".into()], 0)
        .unwrap();
    let del_out = worker.handle_frame(
        r#"{"v":1,"id":27,"kind":"cloudkit_sync_zone","zone_name":"recoverableMessageDeleteZone","max_records":10}"#,
    );
    let del_staged = del_out
        .iter()
        .filter_map(|f| decode_core_bridge_event(&f.encode_ndjson().ok()?).ok())
        .find(|e| matches!(e, BridgeEvent::CloudKitRecordStaged { .. }))
        .expect("recoverableMessageDeleteZone staged record");
    match del_staged {
        BridgeEvent::CloudKitRecordStaged {
            decrypt_ok,
            payload_json,
            ..
        } => {
            assert!(decrypt_ok, "deletePayload must project to decrypt_ok=true");
            let v: Value = serde_json::from_str(&payload_json).unwrap();
            assert_eq!(v["v"], 1);
            assert_eq!(v["kind"], "sync");
            assert_eq!(v["c"], 119);
        }
        other => panic!("unexpected event: {other:?}"),
    }

    // Unencrypted chatManateeZone row MUST fail closed (decrypt_ok=false)
    let unenc_chat_row = enclave_crypto_bridge::cloudkit_bridge::RemoteRecordStagingRow {
        zone_name: "chatManateeZone".into(),
        record_name: "chat-unenc-1".into(),
        guid: "chat-unenc-1".into(),
        record_type: "chat".into(),
        parent_id: Some("chat-unenc-1".into()),
        change_tag: Some("etag-1".into()),
        modified_by_device: None,
        status_value: 0,
        decrypted_fields_b64: std::collections::BTreeMap::new(),
        unencrypted_strings: std::collections::BTreeMap::new(),
        deleted: false,
    };
    let (chat_ok, chat_json) =
        enclave_crypto_bridge::worker::project_cloudkit_row_to_wire_v1(&unenc_chat_row);
    assert!(
        !chat_ok && chat_json.is_empty(),
        "empty decrypted fields in chatManateeZone must fail closed"
    );

    // NEW-M1: secret scrubber redacts `Bearer: secret`, `Authorization=Bearer secret`, `privatekey`, `dsid`
    let scrubbed = scrub_secrets(
        "Bearer: topsecret123 Authorization=Bearer tok987 privatekey=abc123 dsid=11223344",
    );
    assert!(
        !scrubbed.contains("topsecret123"),
        "leaked Bearer: token: {scrubbed}"
    );
    assert!(
        !scrubbed.contains("tok987"),
        "leaked Authorization=Bearer token: {scrubbed}"
    );
    assert!(
        !scrubbed.contains("abc123"),
        "leaked privatekey: {scrubbed}"
    );
    assert!(!scrubbed.contains("11223344"), "leaked dsid: {scrubbed}");

    // NEW-M2: expired sender key (>30 days old) MUST be rejected before insertion
    let mut sk_gen =
        enclave_crypto_bridge::sender_key_wire::WiredSenderKeyEngine::generate().unwrap();
    let pending_sk = sk_gen
        .prepare_distribution("grp-expired", 1, &[vec![0xAA; 32]])
        .unwrap();
    let mut expired_mat =
        imsg::sender_key::SenderKeyMaterial::from_bplist(&pending_sk.material_bplist).unwrap();
    expired_mat.created_at_s = 1_000; // far older than 30 days
    let mut sk_store =
        enclave_crypto_bridge::sender_key_wire::WiredSenderKeyEngine::generate().unwrap();
    let exp_err = sk_store.ingest_peer_material(expired_mat);
    assert!(
        exp_err.is_err(),
        "expired sender key must be rejected before insertion"
    );

    // NEW-A: push_event must NEVER evict unacked IncomingWire when queue is full (4096)
    let mut sess_a = make_worker(WorkerMode::Full);
    for i in 0..4_096usize {
        let ev = BridgeEvent::IncomingWire {
            guid: format!("WIRE-FULL-{i}"),
            chat_id: "chat-full".into(),
            sender: "mailto:bob@example.com".into(),
            is_from_me: false,
            service: ServiceKind::IMessage,
            timestamp_ns: 1_700_000_000_000_000_000 + i as u64,
            encryption: EncryptionTier::Pq3Tetra,
            signature_verified: true,
            replay_sender_key: "imessage:mailto:bob@example.com".into(),
            replay_counter: (i as u64) + 1,
            payload_json: r#"{"v":1,"kind":"text","body":{"text":"hi"}}"#.into(),
            participants: Vec::new(),
            group_name: None,
            wants_delivered: false,
        };
        sess_a.session_mut().try_queue_incoming_wire(ev).unwrap();
    }
    // Non-critical event arrives when all 4096 slots hold unacked IncomingWire -> MUST NOT evict them!
    sess_a.session_mut().push_event(BridgeEvent::PeerTyping {
        chat_id: "chat-full".into(),
        sender: "mailto:bob@example.com".into(),
        is_typing: true,
    });
    let drained_a = sess_a.session_mut().poll_events(1).unwrap();
    let wire_count = drained_a
        .iter()
        .filter(|e| matches!(e, BridgeEvent::IncomingWire { .. }))
        .count();
    assert_eq!(
        wire_count, 4_096,
        "all 4096 unacked IncomingWire events must be preserved without eviction"
    );
}

#[cfg(unix)]
#[test]
fn round2_transport_hardening_and_multiclient_event_broadcast() {
    use enclave_crypto_bridge::transport::unix_socket::SecureUnixListener;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;

    let base = std::env::temp_dir().join(format!(
        "enclave-r2-transport-{}",
        imsg::messages::random_uuid().1
    ));
    std::fs::create_dir_all(&base).unwrap();

    // 1. M-3: Reject `..` traversal BEFORE creating any directories
    let traverse_parent = base.join("should-not-be-created");
    let traverse_sock = traverse_parent.join("..").join("evil.sock");
    let err = SecureUnixListener::bind(&traverse_sock)
        .err()
        .expect(".. traversal must fail closed");
    assert!(matches!(err, BridgeError::SecurityViolation(_)));
    assert!(
        !traverse_parent.exists(),
        "DirBuilder must NOT run before '..' rejection"
    );

    // 2. H-12: Reject non-sticky group/world-writable ancestor directory
    let unsafe_anc = base.join("world-writable-no-sticky");
    let leaf = unsafe_anc.join("private-leaf");
    std::fs::create_dir_all(&leaf).unwrap();
    std::fs::set_permissions(&unsafe_anc, std::fs::Permissions::from_mode(0o777)).unwrap();
    std::fs::set_permissions(&leaf, std::fs::Permissions::from_mode(0o700)).unwrap();
    let err_anc = SecureUnixListener::bind(leaf.join("b.sock"))
        .err()
        .expect("non-sticky world-writable ancestor must fail closed");
    assert!(matches!(err_anc, BridgeError::SecurityViolation(_)));
    std::fs::set_permissions(&unsafe_anc, std::fs::Permissions::from_mode(0o700)).unwrap();

    // 3. M-3: Refuse to unlink an actively listening live Unix socket
    let live_dir = base.join("live-dir");
    std::fs::create_dir_all(&live_dir).unwrap();
    std::fs::set_permissions(&live_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let live_sock = live_dir.join("active.sock");
    let _first = SecureUnixListener::bind(&live_sock).expect("first bind");
    let dup = SecureUnixListener::bind(&live_sock)
        .err()
        .expect("second bind on active listener must fail closed");
    assert!(matches!(dup, BridgeError::SecurityViolation(_)));
    assert!(
        live_sock.exists(),
        "live socket must NOT have been unlinked"
    );
    drop(_first);

    // 4. H-10: Two concurrent Unix socket clients BOTH receive broadcast events (zero event theft)
    let sock_path = base.join("hub-dir").join("bridge.sock");
    let sock_srv = sock_path.clone();
    let mut worker = make_worker(WorkerMode::Full);
    worker.session_mut().push_event(BridgeEvent::PeerTyping {
        chat_id: "chat-hub".into(),
        sender: "mailto:bob@example.com".into(),
        is_typing: true,
    });
    let srv = std::thread::spawn(move || {
        worker
            .run_unix_socket_server(&sock_srv, Some(2))
            .expect("socket server cleanly finishes 2 clients");
    });

    for _ in 0..500 {
        if sock_path.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }

    let c1 = UnixStream::connect(&sock_path).expect("client 1 connect");
    let c2 = UnixStream::connect(&sock_path).expect("client 2 connect");
    let mut w1 = c1.try_clone().unwrap();
    let mut r1 = BufReader::new(c1);
    let mut w2 = c2.try_clone().unwrap();
    let mut r2 = BufReader::new(c2);

    // Both clients read initial EngineReady
    let mut line = String::new();
    r1.read_line(&mut line).unwrap();
    assert!(matches!(
        decode_core_bridge_event(&line).unwrap(),
        BridgeEvent::EngineReady { .. }
    ));
    line.clear();
    r2.read_line(&mut line).unwrap();
    assert!(matches!(
        decode_core_bridge_event(&line).unwrap(),
        BridgeEvent::EngineReady { .. }
    ));

    // Client 1 polls -> receives PeerTyping (broadcast to BOTH c1 and c2!)
    w1.write_all(b"{\"v\":1,\"id\":1,\"kind\":\"poll_events\",\"timeout_ms\":50}\n")
        .unwrap();
    w1.flush().unwrap();
    line.clear();
    r1.read_line(&mut line).unwrap();
    assert!(matches!(
        decode_core_bridge_event(&line).unwrap(),
        BridgeEvent::PeerTyping {
            is_typing: true,
            ..
        }
    ));
    line.clear();
    r1.read_line(&mut line).unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(line.trim()).unwrap()["result"]["drained"],
        1
    );

    // Client 2 ALSO receives the same PeerTyping (NOT stolen by Client 1!)
    w2.write_all(b"{\"v\":1,\"id\":2,\"kind\":\"poll_events\",\"timeout_ms\":50}\n")
        .unwrap();
    w2.flush().unwrap();
    line.clear();
    r2.read_line(&mut line).unwrap();
    assert!(matches!(
        decode_core_bridge_event(&line).unwrap(),
        BridgeEvent::PeerTyping {
            is_typing: true,
            ..
        }
    ));
    line.clear();
    r2.read_line(&mut line).unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(line.trim()).unwrap()["result"]["drained"],
        1
    );

    drop((w1, r1, w2, r2));
    srv.join().expect("server thread joined");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn round2_pass3_sender_key_ratchet_overflow_live_events_and_regressions() {
    use enclave_crypto_bridge::cloudkit_bridge::{
        decrypt_record_to_staging_row, MiCZone, WiredCloudKitBridge,
    };
    use enclave_crypto_bridge::error::scrub_secrets;
    use enclave_crypto_bridge::protocol::EncryptionTier;
    use enclave_crypto_bridge::sender_key_wire::{WiredSenderKeyEngine, MAX_SAFE_RATCHET_INDEX};
    use imsg::message_ops::{
        BalloonPayload, EditPayload, ExtensionApp, ParticipantChange, Reaction, ReactionPayload,
        RenamePayload, UnsendPayload,
    };
    use imsg::messages::{EventMeta, IMMessage, ReceivedEvent};
    use imsg::sender_key::{GroupCiphertext, SenderKeyMaterial};
    use imsg::sms_reg::SmsRelayEvent;

    // 1. HIGH-1: ratchet_index >= MAX_SAFE_RATCHET_INDEX (including u32::MAX) MUST fail
    //    closed with SecurityViolation in both ingest_peer_material and open_group_payload
    //    instead of panicking under overflow-checks=true.
    let mut alice = WiredSenderKeyEngine::generate().unwrap();
    let mut bob = WiredSenderKeyEngine::generate().unwrap();
    let dist = alice
        .prepare_distribution("grp-overflow", 1, &[vec![0x11; 32]])
        .unwrap();
    let mut bad_mat = SenderKeyMaterial::from_bplist(&dist.material_bplist).unwrap();
    bad_mat.ratchet_index = u32::MAX;
    let err_max = bob.ingest_peer_material(bad_mat.clone()).unwrap_err();
    assert!(matches!(err_max, BridgeError::SecurityViolation(_)));

    bad_mat.ratchet_index = MAX_SAFE_RATCHET_INDEX;
    let err_ceil = bob.ingest_peer_material(bad_mat).unwrap_err();
    assert!(matches!(err_ceil, BridgeError::SecurityViolation(_)));

    // Ingest valid material, then send crafted GroupCiphertext with ratchet_index = u32::MAX.
    bob.ingest_peer_key_bplist(&dist.material_bplist).unwrap();
    let sealed = alice.seal_group_payload("grp-overflow", b"hello").unwrap();
    let mut crafted_ct = GroupCiphertext::from_bplist(&sealed.wire_bplist).unwrap();
    crafted_ct.ratchet_index = u32::MAX;
    let ct_err = bob.open_group_payload(&crafted_ct.to_bplist()).unwrap_err();
    assert!(matches!(ct_err, BridgeError::SecurityViolation(_)));

    // 2. HIGH-2 + NEW-M3: Exhaustive ReceivedEvent handling for Reaction, Edit, Unsend,
    //    Balloon, Rename, Participants, and fail-closed StorageBatchComplete withholding on
    //    DecodeError / KeyMismatch / Error.
    let mut worker = make_worker(WorkerMode::Full);
    let verified_meta = |uuid: &str| EventMeta {
        sender: Some("mailto:alice@example.com".into()),
        uuid: Some(uuid.into()),
        timestamp_ns: Some(1_700_000_000_000_000_000),
        verified: Some(true),
    };
    let good_events = vec![
        ReceivedEvent::Message {
            msg: IMMessage::new_text(
                "hi live",
                vec!["mailto:alice@example.com".into()],
                "mailto:alice@example.com".into(),
            ),
            sender: "mailto:alice@example.com".into(),
            verified: Some(true),
            wants_delivered: true,
            timestamp_ns: Some(1_700_000_000_000_000_001),
            target_uri: None,
        },
        ReceivedEvent::Reaction {
            payload: ReactionPayload {
                target_guid: "msg-target-1".into(),
                target_part: Some(0),
                target_text: "hi live".into(),
                reaction: Reaction::Heart,
                enable: true,
                participants: vec!["mailto:alice@example.com".into()],
                after_guid: None,
                sender_guid: None,
                group_name: None,
                sticker_attachment: None,
            },
            meta: verified_meta("rx-1"),
        },
        ReceivedEvent::Edit {
            payload: EditPayload {
                target_guid: "msg-target-1".into(),
                new_text: "hi edited".into(),
                new_html: None,
                part_index: 0,
            },
            meta: verified_meta("ed-1"),
        },
        ReceivedEvent::Unsend {
            payload: UnsendPayload {
                target_guid: "msg-target-1".into(),
                part_index: 0,
            },
            meta: verified_meta("un-1"),
        },
        ReceivedEvent::Balloon {
            payload: BalloonPayload {
                app: ExtensionApp {
                    name: "URL".into(),
                    adam_id: None,
                    bundle_id: "com.apple.messages.URLBalloonProvider".into(),
                },
                text: "https://example.com".into(),
                xml: None,
                participants: vec!["mailto:alice@example.com".into()],
                sender_guid: None,
                group_name: None,
                balloon_part: None,
            },
            meta: verified_meta("bl-1"),
        },
        ReceivedEvent::Rename {
            payload: RenamePayload {
                new_name: "Team Chat".into(),
                old_name: None,
                participants: vec!["mailto:alice@example.com".into()],
                sender_guid: None,
            },
            meta: verified_meta("rn-1"),
        },
        ReceivedEvent::Participants {
            payload: ParticipantChange {
                new_participants: vec!["mailto:alice@example.com".into()],
                source_participants: vec!["mailto:alice@example.com".into()],
                group_version: 2,
                group_name: Some("Team Chat".into()),
                sender_guid: None,
            },
            meta: verified_meta("pc-1"),
        },
        ReceivedEvent::SmsRelay(SmsRelayEvent::ReadReceipt {
            guid: Some("sms-read-1".into()),
            sender: Some("tel:+15550101234".into()),
            timestamp_ns: Some(1_700_000_000_000_000_009),
            verified: Some(true),
        }),
    ];
    let (wired_n, batch_ok) = worker.session_mut().ingest_received_events(good_events);
    assert_eq!(
        wired_n, 5,
        "Message + Reaction + Edit + Unsend + Balloon must all emit IncomingWire"
    );
    assert!(batch_ok, "clean batch must emit StorageBatchComplete");
    let polled = worker.session_mut().poll_events(0).unwrap();

    let mut kinds: Vec<String> = Vec::new();
    for ev in &polled {
        if let BridgeEvent::IncomingWire {
            encryption,
            signature_verified,
            replay_sender_key,
            replay_counter,
            payload_json,
            ..
        } = ev
        {
            assert!(*signature_verified);
            assert!(!replay_sender_key.is_empty());
            assert!(*replay_counter > 0);
            // NEW-M3: live inbound iMessage reports conservative NgmEc (not unproven Pq3Tetra)
            assert_eq!(*encryption, EncryptionTier::NgmEc);
            let v: Value = serde_json::from_str(payload_json).unwrap();
            assert_eq!(v["v"], 1);
            kinds.push(v["kind"].as_str().unwrap().to_owned());
            if v["kind"] == "tapback" {
                assert_eq!(v["amt"], 2000);
                assert_eq!(v["classic"], "heart");
                assert_eq!(v["target_guid"], "msg-target-1");
            } else if v["kind"] == "edit" {
                assert_eq!(v["new_body"]["text"], "hi edited");
                assert_eq!(v["target_guid"], "msg-target-1");
            } else if v["kind"] == "unsend" {
                assert_eq!(v["target_guid"], "msg-target-1");
                assert!(v["retracted_at_ns"].as_u64().unwrap() > 0);
            }
        }
    }
    assert_eq!(kinds, vec!["text", "tapback", "edit", "unsend", "text"]);
    assert!(polled.iter().any(|e| matches!(
        e,
        BridgeEvent::StorageBatchComplete {
            message_count: 5,
            ..
        }
    )));

    // DecodeError in a batch MUST withhold StorageBatchComplete!
    let mixed = vec![
        ReceivedEvent::Edit {
            payload: EditPayload {
                target_guid: "msg-target-2".into(),
                new_text: "partial".into(),
                new_html: None,
                part_index: 0,
            },
            meta: verified_meta("ed-2"),
        },
        ReceivedEvent::DecodeError {
            command: 118,
            outer_keys: vec!["c".into(), "P".into()],
            error: "corrupted bplist".into(),
        },
    ];
    let (mixed_n, mixed_complete) = worker.session_mut().ingest_received_events(mixed);
    assert_eq!(mixed_n, 1);
    assert!(
        !mixed_complete,
        "DecodeError MUST withhold StorageBatchComplete"
    );
    let polled_mixed = worker.session_mut().poll_events(0).unwrap();
    assert!(!polled_mixed
        .iter()
        .any(|e| matches!(e, BridgeEvent::StorageBatchComplete { .. })));
    assert!(polled_mixed.iter().any(
        |e| matches!(e, BridgeEvent::SessionLifecycle { state, .. } if state == "decode_error")
    ));

    // 3. H-3: protocol.rs rejects verified IncomingWire without replay credentials & unpaired counter
    assert!(decode_core_bridge_event(
        r#"{"v":1,"kind":"incoming_wire","guid":"G1","chat_id":"c1","sender":"bob","is_from_me":false,"service":"imessage","timestamp_ns":1,"encryption":"ngm_ec","signature_verified":true,"replay_sender_key":"","replay_counter":0,"payload_json":"{}"}"#
    )
    .is_err());
    assert!(decode_core_bridge_event(
        r#"{"v":1,"kind":"incoming_wire","guid":"G2","chat_id":"c1","sender":"bob","is_from_me":false,"service":"imessage","timestamp_ns":1,"encryption":"ngm_ec","signature_verified":false,"replay_sender_key":"","replay_counter":7,"payload_json":"{}"}"#
    )
    .is_err());

    // 4. H-9: CloudKit cross-zone mismatch in decrypt_record_to_staging_row + future deletedAt
    let mut ck = WiredCloudKitBridge::new_ephemeral("owner-h9", "dev-h9").unwrap();
    let future_del = u64::MAX.to_string();
    let future_err = ck
        .save_encrypted_record(
            MiCZone::RecoverableMessageDelete,
            "REC-FUTURE",
            "RecoverableMessageDeleteRecord",
            &[],
            &[("deletedAt", future_del.as_str())],
        )
        .unwrap_err();
    assert!(matches!(future_err, BridgeError::InvalidFieldValue(_)));

    ck.save_encrypted_record(
        MiCZone::Message,
        "REC-Z1",
        "MiCRecord",
        &[("text", b"hello")],
        &[("guid", "REC-Z1")],
    )
    .unwrap();
    let msg_rec = ck.get_encrypted_record(MiCZone::Message, "REC-Z1").unwrap();
    let msg_ctx = ck.unwrap_zone(MiCZone::Message).unwrap();
    let chat_ctx = ck.unwrap_zone(MiCZone::Chat).unwrap();
    // ctx zone mismatches target zone:
    let z_err1 = decrypt_record_to_staging_row(MiCZone::Chat, msg_rec, &msg_ctx).unwrap_err();
    assert!(matches!(z_err1, BridgeError::SecurityViolation(_)));
    // record's zone_identifier mismatches target zone even with matching chat_ctx:
    let z_err2 = decrypt_record_to_staging_row(MiCZone::Chat, msg_rec, &chat_ctx).unwrap_err();
    assert!(matches!(z_err2, BridgeError::SecurityViolation(_)));

    // 5. NEW-M1: scrub_secrets redacts hyphenated keys, DPoP/Negotiate, and compound bearer;SECRET
    let scrubbed = scrub_secrets(
        "private-key=SUPERSECRET api-key=MYAPIKEY my-nk=NICKKEY Authorization: DPoP DPOPSECRET token=bearer;SEMICOLONSECRET",
    );
    assert!(!scrubbed.contains("SUPERSECRET"), "leaked in: {scrubbed}");
    assert!(!scrubbed.contains("MYAPIKEY"), "leaked in: {scrubbed}");
    assert!(!scrubbed.contains("NICKKEY"), "leaked in: {scrubbed}");
    assert!(!scrubbed.contains("DPOPSECRET"), "leaked in: {scrubbed}");
    assert!(
        !scrubbed.contains("SEMICOLONSECRET"),
        "leaked in: {scrubbed}"
    );
}
