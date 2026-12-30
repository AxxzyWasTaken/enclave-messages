//! Integration tests for the isolated FaceTime signaling endpoint
//! (`--facetime-socket` / `ENCLAVE_FACETIME_BRIDGE_SOCK`) in `enclave-crypto-bridge`.
#![cfg(target_os = "linux")]

use base64::Engine as _;
use enclave_crypto_bridge::facetime_bridge::{
    FaceTimeBridgeEvent, FACETIME_BRIDGE_MAX_FRAME_BYTES,
};
use enclave_crypto_bridge::transport::unix_socket::peer_effective_uid;
use enclave_crypto_bridge::{
    BridgeSession, BridgeWorker, ServerOptions, ShutdownSignal, WorkerMode,
};
use imsg::facetime::{
    AvMode, FTWireMessage, FaceTimeEvent, FaceTimeEventMeta, QuickRelayAllocation,
    QuickRelayParticipant,
};
use imsg::messages::ReceivedEvent;
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

static SEQ: AtomicU32 = AtomicU32::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "enclave-ft-bridge-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn wait_for_path(path: &std::path::Path) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !path.exists() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {}",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn read_json_line(reader: &mut impl BufRead) -> Value {
    let mut line = String::new();
    let n = reader.read_line(&mut line).expect("read json line");
    assert!(n > 0, "unexpected EOF on socket");
    serde_json::from_str(&line).expect("valid JSON line")
}

#[test]
fn facetime_events_route_only_to_facetime_socket_and_never_to_messaging_socket() {
    let d = TempDir::new("iso");
    let msg_sock = d.0.join("run/bridge.sock");
    let ft_sock = d.0.join("run/facetime-bridge.sock");
    let stop = ShutdownSignal::manual().expect("signal");

    let mut session =
        BridgeSession::new_local_loopback("tel:+15550000001", None).expect("session");

    // Inject an incoming FaceTime Join ring + QuickRelay allocation via `ingest_received_events`.
    let call_uuid = "11111111-2222-4333-8444-555555555555".to_owned();
    let mut uri_map = BTreeMap::new();
    uri_map.insert("tel:+15550000002".to_owned(), 42u64);
    let wire = FTWireMessage {
        group_id: call_uuid.clone(),
        participant_id: Some(42),
        uri_to_participant_id: uri_map,
        group_members: vec!["tel:+15550000002".into(), "tel:+15550000001".into()],
        prekey: Some(vec![0x04; 65]),
        prekey_wrap_mode: Some(1),
        participant_data: None,
        join_notification: None,
        client_context_data: None,
        is_u_plus_one: Some(true),
        wrapped_mkm: None,
        wrapped_skm: None,
        mkm_target_uri: None,
        extra_fields: plist::Dictionary::new(),
    };
    let alloc = QuickRelayAllocation {
        request_uuid: Some("REQ-1".into()),
        session_id: vec![0x22; 16],
        session_uuid: "22222222-2222-4222-8222-222222222222".into(),
        participant_id: 7,
        participants: vec![QuickRelayParticipant {
            participant_id: 42,
            uri: "tel:+15550000002".into(),
            push_token: vec![0x99; 32],
        }],
        relay_ip: IpAddr::V4(Ipv4Addr::new(17, 57, 144, 1)),
        relay_port: 443,
        session_token: vec![0x33; 16],
        session_key: vec![0x44; 20],
        relay_id: vec![0x55; 8],
        status: Some(0),
    };
    let (_count, _inc) = session.ingest_received_events(vec![
        ReceivedEvent::FaceTime(FaceTimeEvent::Join {
            topic: "com.apple.private.alloy.facetime.multi".into(),
            wire,
            context: None,
            av_mode: AvMode::Video,
            is_ring: true,
            is_initiator: true,
            meta: FaceTimeEventMeta {
                sender: Some("tel:+15550000002".into()),
                target_uri: Some("tel:+15550000001".into()),
                sender_token: Some(vec![0x99; 32]),
                uuid: Some("EV-JOIN-1".into()),
                timestamp_ns: Some(1_700_000_000_000_000_000),
                verified: Some(true),
            },
        }),
        ReceivedEvent::FaceTime(FaceTimeEvent::QuickRelayAllocation(alloc)),
    ]);

    // Verify zero FaceTime events entered the messaging queue.
    assert!(
        session.poll_events(0).expect("poll_events").is_empty(),
        "FaceTime events must NEVER enter messaging queue"
    );

    let mut worker = BridgeWorker::new(session, WorkerMode::Full);
    let (srv_msg, srv_ft, srv_stop) = (msg_sock.clone(), ft_sock.clone(), stop.clone());
    let server = std::thread::spawn(move || {
        worker.serve(
            &srv_msg,
            ServerOptions {
                persistent: true,
                proactive_push: true,
                shutdown: Some(srv_stop),
                facetime_socket: Some(srv_ft),
                ..ServerOptions::default()
            },
        )
    });

    wait_for_path(&msg_sock);
    wait_for_path(&ft_sock);

    // Check strict 0600 permissions on facetime-bridge.sock and 0700 on parent dir.
    let sock_mode = std::fs::metadata(&ft_sock)
        .expect("stat ft_sock")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(sock_mode, 0o600, "facetime-bridge.sock must be mode 0600");
    let dir_mode = std::fs::metadata(ft_sock.parent().unwrap())
        .expect("stat parent")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o700, "socket parent dir must be mode 0700");

    // Connect messaging client: should receive ONLY `engine_ready`, never FaceTime events.
    let msg_stream = UnixStream::connect(&msg_sock).expect("connect msg_sock");
    msg_stream
        .set_read_timeout(Some(Duration::from_millis(250)))
        .expect("timeout");
    let mut msg_reader = BufReader::new(msg_stream);
    let msg_greeting = read_json_line(&mut msg_reader);
    assert_eq!(msg_greeting["kind"], "engine_ready");

    // Connect FaceTime sidecar client and verify SO_PEERCRED UID matches our own UID.
    let ft_stream = UnixStream::connect(&ft_sock).expect("connect ft_sock");
    let peer_uid = peer_effective_uid(&ft_stream).expect("SO_PEERCRED");
    assert_eq!(peer_uid, rustix::process::geteuid().as_raw());
    ft_stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let mut ft_writer = ft_stream.try_clone().expect("clone");
    let mut ft_reader = BufReader::new(ft_stream);

    let ft_greeting = read_json_line(&mut ft_reader);
    assert_eq!(ft_greeting["v"], 1);
    assert_eq!(ft_greeting["kind"], "facetime_ready");
    assert_eq!(ft_greeting["self_handle"], "tel:+15550000001");

    let ev1 = read_json_line(&mut ft_reader);
    assert_eq!(ev1["kind"], "facetime_join");
    assert_eq!(ev1["group_id"], call_uuid);
    assert_eq!(ev1["av_mode"], "video");
    assert_eq!(ev1["is_ring"], true);
    assert_eq!(ev1["meta"]["sender"], "tel:+15550000002");

    let ev2 = read_json_line(&mut ft_reader);
    assert_eq!(ev2["kind"], "quickrelay_allocation");
    assert_eq!(ev2["participant_id"], 7);
    assert_eq!(ev2["relay_ip"], "17.57.144.1");
    assert_eq!(ev2["relay_port"], 443);

    // Confirm messaging socket received NOTHING after `engine_ready`.
    let mut extra = String::new();
    let msg_read = msg_reader.read_line(&mut extra);
    assert!(
        msg_read.is_err(),
        "messaging socket unexpectedly received data: {extra}"
    );

    // Exercise outbound FaceTime bridge RPCs over `facetime-bridge.sock`.
    ft_writer
        .write_all(b"{\"v\":1,\"id\":1,\"kind\":\"get_context\",\"include_ngm_key\":true}\n")
        .expect("write get_context");
    let ctx_resp = read_json_line(&mut ft_reader);
    assert_eq!(ctx_resp["ok"], true);
    assert_eq!(ctx_resp["id"], 1);
    assert_eq!(ctx_resp["result"]["self_handle"], "tel:+15550000001");
    assert!(ctx_resp["result"]["ngm_signing_key_b64"].is_string());

    ft_writer
        .write_all(
            b"{\"v\":1,\"id\":2,\"kind\":\"resolve_targets\",\"handles\":[\"tel:+15550000002\"]}\n",
        )
        .expect("write resolve_targets");
    let targets_resp = read_json_line(&mut ft_reader);
    assert_eq!(targets_resp["ok"], true);
    let targets = targets_resp["result"]["targets"]
        .as_array()
        .expect("targets array");
    assert!(!targets.is_empty());

    let alloc_req = serde_json::json!({
        "v": 1,
        "id": 3,
        "kind": "allocate_quickrelay",
        "group_id": call_uuid,
        "targets": targets,
        "member_count": 2,
    });
    ft_writer
        .write_all(format!("{alloc_req}\n").as_bytes())
        .expect("write alloc");
    let alloc_resp = read_json_line(&mut ft_reader);
    assert_eq!(alloc_resp["ok"], true);
    assert!(alloc_resp["result"]["request_uuid"].is_string());

    let ring_req = serde_json::json!({
        "v": 1,
        "id": 4,
        "kind": "send_ring",
        "group_id": call_uuid,
        "av_mode": "audio",
        "members": ["tel:+15550000001", "tel:+15550000002"],
        "prekey_b64": base64::engine::general_purpose::STANDARD.encode([0x04u8; 65]),
        "targets": targets,
    });
    ft_writer
        .write_all(format!("{ring_req}\n").as_bytes())
        .expect("write send_ring");
    let ring_resp = read_json_line(&mut ft_reader);
    assert_eq!(ring_resp["ok"], true);
    assert!(ring_resp["result"]["guid"].is_string());

    let leave_req = serde_json::json!({
        "v": 1,
        "id": 5,
        "kind": "send_leave",
        "group_id": call_uuid,
        "participant_id": 7,
        "is_initiator": true,
        "targets": targets,
    });
    ft_writer
        .write_all(format!("{leave_req}\n").as_bytes())
        .expect("write send_leave");
    let leave_resp = read_json_line(&mut ft_reader);
    assert_eq!(leave_resp["ok"], true);

    // Reject malformed / wrong-version / oversized frames fail-closed.
    ft_writer
        .write_all(b"{\"v\":99,\"id\":6,\"kind\":\"get_context\"}\n")
        .expect("write bad version");
    let bad_ver = read_json_line(&mut ft_reader);
    assert_eq!(bad_ver["ok"], false);
    assert_eq!(bad_ver["id"], 6);

    ft_writer
        .write_all(b"not-valid-json\n")
        .expect("write bad json");
    let bad_json = read_json_line(&mut ft_reader);
    assert_eq!(bad_json["ok"], false);

    let huge = format!(
        "{{\"v\":1,\"id\":7,\"kind\":\"send_decline\",\"group_id\":\"{}\",\"targets\":[]}}\n",
        "A".repeat(FACETIME_BRIDGE_MAX_FRAME_BYTES + 128)
    );
    ft_writer.write_all(huge.as_bytes()).expect("write huge");
    let huge_resp = read_json_line(&mut ft_reader);
    assert_eq!(huge_resp["ok"], false);
    assert_eq!(huge_resp["code"], "frame_too_large");

    // Verify clean shutdown unlinks both sockets.
    stop.trigger();
    server.join().expect("join").expect("clean server exit");
    assert!(!msg_sock.exists(), "bridge.sock should be unlinked");
    assert!(!ft_sock.exists(), "facetime-bridge.sock should be unlinked");
}

#[test]
fn live_required_mode_fails_closed_on_outbound_facetime_rpcs() {
    let mut session =
        BridgeSession::new("tel:+15550000001", None).expect("live-required session");
    let err = session
        .handle_facetime_bridge_request(
            enclave_crypto_bridge::FaceTimeBridgeRequest::ResolveTargets {
                handles: vec!["tel:+15550000002".into()],
            },
        )
        .expect_err("must fail closed when live courier not connected");
    assert_eq!(err.code(), "not_connected");

    // Also confirm QuickRelayAllocation Debug redacts session_key_b64.
    let ev = FaceTimeBridgeEvent::QuickRelayAllocation {
        request_uuid: None,
        session_id_b64: "AAAA".into(),
        session_uuid: "00000000-0000-0000-0000-000000000000".into(),
        participant_id: 1,
        participants: vec![],
        relay_ip: "127.0.0.1".into(),
        relay_port: 443,
        session_token_b64: "BBBB".into(),
        session_key_b64: "SUPER_SECRET_QR_SESSION_KEY".into(),
        relay_id_b64: "CCCC".into(),
        status: Some(0),
    };
    let dbg = format!("{ev:?}");
    assert!(!dbg.contains("SUPER_SECRET_QR_SESSION_KEY"));
    assert!(dbg.contains("<redacted>"));
}
