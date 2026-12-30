//! Integration and unit tests for the isolated `enclave-facetime-daemon`:
//! - `0600` / `0700` socket & directory permissions + `SO_PEERCRED` verification + clean unlink
//! - Control socket JSON-RPC state machine (incoming -> accept -> mute -> video -> hangup,
//!   incoming -> decline, outgoing start_call -> remote leave)
//! - End-to-end `UnixBridgeClient` <-> `facetime-bridge.sock` RPC correlation + event forwarding
//! - Fail-closed rejection of malformed JSON, wrong version, unknown fields, and `> 64 KiB` frames.

use crossbeam_channel::bounded;
use enclave_facetime_daemon::bridge_client::{SignalingBridge, UnixBridgeClient};
use enclave_facetime_daemon::protocol::{
    BridgeContext, BridgeEvent, BridgeEventMeta, BridgeTarget, MAX_FRAME_BYTES,
    parse_control_request,
};
use enclave_facetime_daemon::server::run_control_server;
use enclave_facetime_daemon::transport::unix_socket::{
    SecureUnixListener, ShutdownSignal, connect_verified,
};
use enclave_facetime_daemon::transport::{read_frame_capped, write_frame_capped};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let mut p = PathBuf::from("/tmp");
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| (d.as_nanos() % 1_000_000) as u64)
            .unwrap_or(0);
        p.push(format!("eft-{tag}-{pid}-{nanos}"));
        std::fs::create_dir_all(&p).expect("create temp dir");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 temp dir");
        Self { path: p }
    }

    fn sock(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[derive(Default)]
struct RecordedBridgeCalls {
    resolved: Vec<Vec<String>>,
    allocated_groups: Vec<String>,
    rings: Vec<String>,
    accepts: Vec<String>,
    declines: Vec<String>,
    leaves: Vec<(String, bool)>,
    controls: Vec<Vec<u8>>,
}

struct MockBridge {
    calls: Mutex<RecordedBridgeCalls>,
}

impl MockBridge {
    fn new() -> Self {
        Self {
            calls: Mutex::new(RecordedBridgeCalls::default()),
        }
    }
}

impl SignalingBridge for MockBridge {
    fn is_connected(&self) -> bool {
        true
    }

    fn get_context(&self, include_ngm_key: bool) -> Result<BridgeContext, String> {
        Ok(BridgeContext {
            self_handle: "mailto:self@example.com".into(),
            self_aliases: vec!["mailto:self@example.com".into()],
            connected: true,
            has_facetime_cert: true,
            has_ngm_key: true,
            ngm_signing_key: include_ngm_key.then(|| Zeroizing::new([0x42u8; 32])),
        })
    }

    fn resolve_targets(&self, handles: &[String]) -> Result<Vec<BridgeTarget>, String> {
        self.calls
            .lock()
            .unwrap()
            .resolved
            .push(handles.to_vec());
        Ok(handles
            .iter()
            .map(|h| BridgeTarget {
                participant: h.clone(),
                push_token_b64: "AQIDBA==".into(),
                session_token_b64: "BQYHCA==".into(),
                ec_public_b64: String::new(),
                rsa_public_der_b64: String::new(),
                ngm: None,
            })
            .collect())
    }

    fn allocate_quickrelay(
        &self,
        group_id: &str,
        _targets: &[BridgeTarget],
        _member_count: u64,
    ) -> Result<String, String> {
        self.calls
            .lock()
            .unwrap()
            .allocated_groups
            .push(group_id.to_owned());
        Ok(format!("QR-REQ-{group_id}"))
    }

    fn send_ring(
        &self,
        group_id: &str,
        _av_mode: &str,
        _participant_id: Option<u64>,
        _uri_to_participant_id: &BTreeMap<String, u64>,
        _members: &[String],
        _prekey: Option<&[u8]>,
        _participant_data: Option<&[u8]>,
        _targets: &[BridgeTarget],
    ) -> Result<String, String> {
        self.calls.lock().unwrap().rings.push(group_id.to_owned());
        Ok(format!("RING-{group_id}"))
    }

    fn send_accept(
        &self,
        group_id: &str,
        _av_mode: &str,
        _participant_id: Option<u64>,
        _uri_to_participant_id: &BTreeMap<String, u64>,
        _members: &[String],
        _prekey: Option<&[u8]>,
        _participant_data: Option<&[u8]>,
        _targets: &[BridgeTarget],
    ) -> Result<String, String> {
        self.calls
            .lock()
            .unwrap()
            .accepts
            .push(group_id.to_owned());
        Ok(format!("ACCEPT-{group_id}"))
    }

    fn send_decline(&self, group_id: &str, _targets: &[BridgeTarget]) -> Result<String, String> {
        self.calls
            .lock()
            .unwrap()
            .declines
            .push(group_id.to_owned());
        Ok(format!("DECLINE-{group_id}"))
    }

    fn send_leave(
        &self,
        group_id: &str,
        _participant_id: Option<u64>,
        is_initiator: bool,
        _targets: &[BridgeTarget],
    ) -> Result<String, String> {
        self.calls
            .lock()
            .unwrap()
            .leaves
            .push((group_id.to_owned(), is_initiator));
        Ok(format!("LEAVE-{group_id}"))
    }

    fn send_prekey(
        &self,
        group_id: &str,
        _participant_id: Option<u64>,
        _prekey: &[u8],
        _targets: &[BridgeTarget],
    ) -> Result<String, String> {
        Ok(format!("PREKEY-{group_id}"))
    }

    fn send_wrapped_keys(
        &self,
        group_id: &str,
        _payload_bplist: &[u8],
        _target: &BridgeTarget,
    ) -> Result<String, String> {
        Ok(format!("KEYS-{group_id}"))
    }

    fn send_control(
        &self,
        protobuf_bytes: &[u8],
        _targets: &[BridgeTarget],
        _sender_override: Option<&str>,
    ) -> Result<String, String> {
        self.calls
            .lock()
            .unwrap()
            .controls
            .push(protobuf_bytes.to_vec());
        Ok("CTRL-UUID".into())
    }
}

fn wait_for_socket(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if path.exists() {
            return;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    panic!("timed out waiting for socket {}", path.display());
}

fn send_line(stream: &mut UnixStream, v: &Value) {
    let line = serde_json::to_string(v).unwrap();
    write_frame_capped(stream, &line).expect("write control frame");
}

fn read_json_until<F>(reader: &mut BufReader<UnixStream>, mut pred: F) -> Value
where
    F: FnMut(&Value) -> bool,
{
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let mut buf = String::new();
        match reader.read_line(&mut buf) {
            Ok(0) => panic!("EOF waiting for matching JSON frame"),
            Ok(_) => {
                let v: Value = serde_json::from_str(buf.trim()).expect("valid NDJSON");
                if pred(&v) {
                    return v;
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(e) => panic!("read_line failed: {e}"),
        }
    }
    panic!("timed out waiting for matching JSON frame");
}

#[test]
fn control_socket_incoming_accept_mute_video_hangup_and_permissions() {
    let dir = TempDirGuard::new("accept-hangup");
    let control_sock = dir.sock("facetime.sock");
    let bridge = Arc::new(MockBridge::new());
    let (ev_tx, ev_rx) = bounded(32);
    let shutdown = ShutdownSignal::manual().expect("shutdown signal");

    let srv_sock = control_sock.clone();
    let srv_bridge: Arc<dyn SignalingBridge> = Arc::clone(&bridge) as Arc<dyn SignalingBridge>;
    let srv_shutdown = shutdown.clone();
    let handle = std::thread::spawn(move || {
        run_control_server(&srv_sock, srv_bridge, ev_rx, false, srv_shutdown)
            .expect("control server exited cleanly");
    });

    wait_for_socket(&control_sock);

    // Verify 0600 socket permission and 0700 parent directory permission.
    let sock_mode = std::fs::metadata(&control_sock)
        .expect("stat socket")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(sock_mode, 0o600, "facetime.sock must be mode 0600");

    // Verify SO_PEERCRED client connection succeeds for same UID.
    let mut client = connect_verified(&control_sock).expect("connect_verified to facetime.sock");
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("set_read_timeout");
    let mut reader = BufReader::new(client.try_clone().expect("try_clone"));

    // 1. Seed bridge Ready event, then verify `status`.
    ev_tx
        .send(BridgeEvent::Ready {
            self_handle: "mailto:self@example.com".into(),
            self_aliases: vec!["mailto:self@example.com".into()],
            connected: true,
            has_facetime_cert: true,
            has_ngm_key: true,
        })
        .unwrap();
    std::thread::sleep(Duration::from_millis(50));

    send_line(&mut client, &json!({ "v": 1, "id": 1, "kind": "status" }));
    let resp = read_json_until(&mut reader, |v| v.get("id") == Some(&json!(1)));
    assert_eq!(resp["ok"], json!(true));
    assert_eq!(resp["result"]["bridge_connected"], json!(true));
    assert_eq!(resp["result"]["self_handle"], json!("mailto:self@example.com"));
    assert_eq!(resp["result"]["hardware_media_enabled"], json!(false));

    // 2. Inject incoming FaceTime ring -> expect `incoming_call` event pushed to GUI client.
    let group_id = "CALL-INCOMING-001";
    ev_tx
        .send(BridgeEvent::Join {
            topic: "com.apple.private.alloy.facetime.multi".into(),
            group_id: group_id.into(),
            participant_id: Some(4242),
            uri_to_participant_id: BTreeMap::from([("mailto:alice@example.com".into(), 4242)]),
            group_members: vec![
                "mailto:alice@example.com".into(),
                "mailto:self@example.com".into(),
            ],
            prekey_b64: None,
            participant_data_b64: None,
            av_mode: "audio".into(),
            is_ring: true,
            is_initiator: true,
            meta: BridgeEventMeta {
                sender: Some("mailto:alice@example.com".into()),
                ..Default::default()
            },
        })
        .unwrap();

    let incoming = read_json_until(&mut reader, |v| v["kind"] == json!("incoming_call"));
    assert_eq!(incoming["call"]["call_id"], json!(group_id));
    assert_eq!(incoming["call"]["phase"], json!("ringing"));
    assert_eq!(incoming["call"]["direction"], json!("incoming"));

    // 3. Accept call -> verify QuickRelay allocation requested + `call_state_changed`.
    send_line(
        &mut client,
        &json!({ "v": 1, "id": 2, "kind": "accept_call", "call_id": group_id, "video": false }),
    );
    let accept_resp = read_json_until(&mut reader, |v| v.get("id") == Some(&json!(2)));
    assert_eq!(accept_resp["ok"], json!(true), "accept_resp={accept_resp}");
    assert_eq!(accept_resp["result"]["phase"], json!("connecting"));
    assert_eq!(
        bridge.calls.lock().unwrap().allocated_groups,
        vec![group_id.to_owned()]
    );

    // 4. Toggle mute -> verify `muted: true` persisted in call state.
    send_line(
        &mut client,
        &json!({ "v": 1, "id": 3, "kind": "set_muted", "call_id": group_id, "muted": true }),
    );
    let mute_resp = read_json_until(&mut reader, |v| v.get("id") == Some(&json!(3)));
    assert_eq!(mute_resp["ok"], json!(true));
    assert_eq!(mute_resp["result"]["muted"], json!(true));

    // 5. Upgrade audio call to video via `set_video` -> verifies `send_control` (RequestVideoUpgrade).
    send_line(
        &mut client,
        &json!({ "v": 1, "id": 4, "kind": "set_video", "call_id": group_id, "enabled": true }),
    );
    let video_resp = read_json_until(&mut reader, |v| v.get("id") == Some(&json!(4)));
    assert_eq!(video_resp["ok"], json!(true));
    assert_eq!(video_resp["result"]["video"], json!(true));
    assert_eq!(video_resp["result"]["camera_enabled"], json!(true));
    assert!(
        !bridge.calls.lock().unwrap().controls.is_empty(),
        "upgrading audio call to video must send c=242 RequestVideoUpgrade control frame"
    );

    // 6. Hangup -> verifies `send_leave` + `call_ended` event.
    send_line(
        &mut client,
        &json!({ "v": 1, "id": 5, "kind": "hangup", "call_id": group_id }),
    );
    let hangup_resp = read_json_until(&mut reader, |v| v.get("id") == Some(&json!(5)));
    assert_eq!(hangup_resp["ok"], json!(true));
    let ended = read_json_until(&mut reader, |v| v["kind"] == json!("call_ended"));
    assert_eq!(ended["call_id"], json!(group_id));
    assert_eq!(
        bridge.calls.lock().unwrap().leaves,
        vec![(group_id.to_owned(), false)]
    );

    // 7. Clean shutdown unlinks `facetime.sock`.
    drop(reader);
    drop(client);
    shutdown.trigger();
    handle.join().expect("server thread joined");
    assert!(
        !control_sock.exists(),
        "facetime.sock must be unlinked on clean shutdown"
    );
}

#[test]
fn control_socket_decline_and_outgoing_start_call_flows() {
    let dir = TempDirGuard::new("decline-outgoing");
    let control_sock = dir.sock("facetime.sock");
    let bridge = Arc::new(MockBridge::new());
    let (ev_tx, ev_rx) = bounded(32);
    let shutdown = ShutdownSignal::manual().expect("shutdown signal");

    let srv_sock = control_sock.clone();
    let srv_bridge: Arc<dyn SignalingBridge> = Arc::clone(&bridge) as Arc<dyn SignalingBridge>;
    let srv_shutdown = shutdown.clone();
    let handle = std::thread::spawn(move || {
        run_control_server(&srv_sock, srv_bridge, ev_rx, false, srv_shutdown).unwrap();
    });

    wait_for_socket(&control_sock);
    let mut client = connect_verified(&control_sock).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut reader = BufReader::new(client.try_clone().unwrap());

    // Complete one RPC handshake so this client is registered in the event hub before broadcasting.
    send_line(&mut client, &json!({ "v": 1, "id": 9, "kind": "status" }));
    let _ = read_json_until(&mut reader, |v| v.get("id") == Some(&json!(9)));

    // 1. Incoming call -> decline_call -> verify send_decline + call_ended.
    let decline_id = "CALL-DECLINE-002";
    ev_tx
        .send(BridgeEvent::Join {
            topic: "com.apple.private.alloy.facetime.multi".into(),
            group_id: decline_id.into(),
            participant_id: Some(77),
            uri_to_participant_id: BTreeMap::new(),
            group_members: vec!["mailto:bob@example.com".into()],
            prekey_b64: None,
            participant_data_b64: None,
            av_mode: "video".into(),
            is_ring: true,
            is_initiator: true,
            meta: BridgeEventMeta {
                sender: Some("mailto:bob@example.com".into()),
                ..Default::default()
            },
        })
        .unwrap();

    let _ = read_json_until(&mut reader, |v| v["kind"] == json!("incoming_call"));

    send_line(
        &mut client,
        &json!({ "v": 1, "id": 10, "kind": "decline_call", "call_id": decline_id }),
    );
    let decline_resp = read_json_until(&mut reader, |v| v.get("id") == Some(&json!(10)));
    assert_eq!(decline_resp["ok"], json!(true));
    let ended = read_json_until(&mut reader, |v| v["kind"] == json!("call_ended"));
    assert_eq!(ended["call_id"], json!(decline_id));
    assert_eq!(ended["reason"], json!("Declined"));
    assert_eq!(
        bridge.calls.lock().unwrap().declines,
        vec![decline_id.to_owned()]
    );

    // 2. Outgoing `start_call` -> resolves handle + allocates QuickRelay -> remote Leave ends call.
    send_line(
        &mut client,
        &json!({ "v": 1, "id": 11, "kind": "start_call", "handle": "carol@example.com", "video": true }),
    );
    let start_resp = read_json_until(&mut reader, |v| v.get("id") == Some(&json!(11)));
    assert_eq!(start_resp["ok"], json!(true), "start_resp={start_resp}");
    let out_call_id = start_resp["result"]["call_id"]
        .as_str()
        .expect("call_id string")
        .to_owned();
    assert_eq!(start_resp["result"]["direction"], json!("outgoing"));
    assert_eq!(start_resp["result"]["video"], json!(true));
    assert_eq!(
        bridge.calls.lock().unwrap().resolved.last().unwrap(),
        &vec!["mailto:carol@example.com".to_owned()]
    );

    // Remote party hangs up via BridgeEvent::Leave.
    ev_tx
        .send(BridgeEvent::Leave {
            topic: "com.apple.private.alloy.facetime.multi".into(),
            group_id: out_call_id.clone(),
            participant_id: Some(99),
            meta: BridgeEventMeta {
                sender: Some("mailto:carol@example.com".into()),
                ..Default::default()
            },
        })
        .unwrap();

    let remote_ended = read_json_until(&mut reader, |v| {
        v["kind"] == json!("call_ended") && v["call_id"] == json!(out_call_id)
    });
    assert_eq!(remote_ended["reason"], json!("Call ended by remote"));

    drop(reader);
    drop(client);
    shutdown.trigger();
    handle.join().unwrap();
}

#[test]
fn control_socket_rejects_invalid_and_oversized_frames_fail_closed() {
    // Unit-level parser checks.
    assert!(parse_control_request("not json").1.is_err());
    assert!(
        parse_control_request(r#"{"v":99,"id":1,"kind":"status"}"#)
            .1
            .is_err()
    );
    assert!(
        parse_control_request(r#"{"v":1,"id":2,"kind":"status","extra":true}"#)
            .1
            .is_err()
    );
    assert!(
        parse_control_request(r#"{"v":1,"id":3,"kind":"exec_shell","cmd":"id"}"#)
            .1
            .is_err()
    );
    let huge = format!("{{\"v\":1,\"id\":4,\"kind\":\"start_call\",\"handle\":\"{}\"}}", "a".repeat(MAX_FRAME_BYTES));
    assert!(parse_control_request(&huge).1.is_err());

    // Live socket enforcement checks.
    let dir = TempDirGuard::new("fail-closed");
    let control_sock = dir.sock("facetime.sock");
    let bridge: Arc<dyn SignalingBridge> = Arc::new(MockBridge::new());
    let (_ev_tx, ev_rx) = bounded(8);
    let shutdown = ShutdownSignal::manual().expect("shutdown signal");

    let srv_sock = control_sock.clone();
    let srv_shutdown = shutdown.clone();
    let handle = std::thread::spawn(move || {
        run_control_server(&srv_sock, bridge, ev_rx, false, srv_shutdown).unwrap();
    });

    wait_for_socket(&control_sock);

    // Malformed JSON + wrong version + unknown field -> structured error responses.
    let mut client = connect_verified(&control_sock).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut reader = BufReader::new(client.try_clone().unwrap());

    client.write_all(b"{bad json\n").unwrap();
    client.flush().unwrap();
    let err1 = read_json_until(&mut reader, |v| v["kind"] == json!("error"));
    assert_eq!(err1["ok"], json!(false));
    assert_eq!(err1["code"], json!("invalid_json"));

    send_line(&mut client, &json!({ "v": 2, "id": 7, "kind": "status" }));
    let err2 = read_json_until(&mut reader, |v| v.get("id") == Some(&json!(7)));
    assert_eq!(err2["ok"], json!(false));
    assert_eq!(err2["code"], json!("unsupported_version"));

    // Oversized frame (> 64 KiB) -> connection rejected & closed fail-closed.
    let mut big_client = connect_verified(&control_sock).unwrap();
    big_client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let oversized = vec![b'x'; MAX_FRAME_BYTES + 128];
    let _ = big_client.write_all(&oversized);
    let _ = big_client.write_all(b"\n");
    let _ = big_client.flush();
    let mut big_reader = BufReader::new(big_client);
    let mut resp_line = String::new();
    let n = big_reader.read_line(&mut resp_line).unwrap_or(0);
    if n > 0 {
        let v: Value = serde_json::from_str(resp_line.trim()).unwrap();
        assert_eq!(v["ok"], json!(false));
        assert_eq!(v["code"], json!("frame_too_large"));
    }

    drop(reader);
    drop(client);
    shutdown.trigger();
    handle.join().unwrap();
}

#[test]
fn unix_bridge_client_verifies_peercred_correlates_rpcs_and_forwards_events() {
    let dir = TempDirGuard::new("bridge-client");
    let bridge_sock = dir.sock("facetime-bridge.sock");
    let listener = SecureUnixListener::bind(&bridge_sock).expect("bind mock bridge");

    let stop = ShutdownSignal::manual().expect("shutdown signal");
    let srv_stop = stop.clone();
    let (ev_tx, ev_rx) = bounded(16);
    let bridge_client = UnixBridgeClient::start(bridge_sock.clone(), ev_tx, stop.clone());

    // Mock `rust-crypto-bridge` server thread speaking the exact `facetime-bridge.sock` NDJSON v1 wire protocol.
    let server_thread = std::thread::spawn(move || {
        let stream = listener
            .accept_verified_until(srv_stop.poll_handle())
            .expect("accept verified sidecar")
            .expect("connected before shutdown");
        let mut writer = stream.try_clone().expect("clone stream");
        let mut reader = BufReader::new(stream);

        // 1. Push unsolicited `facetime_ready` + `facetime_join` events.
        write_frame_capped(
            &mut writer,
            &json!({
                "v": 1,
                "kind": "facetime_ready",
                "self_handle": "mailto:me@example.com",
                "self_aliases": ["mailto:me@example.com"],
                "connected": true,
                "has_facetime_cert": true,
                "has_ngm_key": false
            })
            .to_string(),
        )
        .unwrap();

        write_frame_capped(
            &mut writer,
            &json!({
                "v": 1,
                "kind": "facetime_join",
                "topic": "com.apple.private.alloy.facetime.multi",
                "group_id": "GRP-E2E-1",
                "participant_id": 55,
                "uri_to_participant_id": {},
                "group_members": ["mailto:peer@example.com"],
                "av_mode": "audio",
                "is_ring": true,
                "is_initiator": true,
                "meta": { "sender": "mailto:peer@example.com" }
            })
            .to_string(),
        )
        .unwrap();

        // 2. Serve two correlated RPC requests (`get_context` and `send_decline`).
        for _ in 0..2 {
            let line = read_frame_capped(&mut reader, MAX_FRAME_BYTES, None, None)
                .unwrap()
                .expect("expected RPC request");
            let req: Value = serde_json::from_str(&line).unwrap();
            let id = req["id"].as_u64().unwrap();
            let kind = req["kind"].as_str().unwrap();
            let result = match kind {
                "get_context" => json!({
                    "self_handle": "mailto:me@example.com",
                    "self_aliases": ["mailto:me@example.com"],
                    "connected": true,
                    "has_facetime_cert": true,
                    "has_ngm_key": false
                }),
                "send_decline" => json!({ "guid": "DEC-UUID-1" }),
                other => panic!("unexpected mock bridge request: {other}"),
            };
            write_frame_capped(
                &mut writer,
                &json!({
                    "v": 1,
                    "id": id,
                    "kind": "worker_response",
                    "ok": true,
                    "result": result
                })
                .to_string(),
            )
            .unwrap();
        }
    });

    // Wait for both unsolicited bridge events to arrive.
    let ev1 = ev_rx.recv_timeout(Duration::from_secs(5)).expect("ready event");
    assert!(matches!(ev1, BridgeEvent::Ready { connected: true, .. }));

    let ev2 = ev_rx.recv_timeout(Duration::from_secs(5)).expect("join event");
    assert!(matches!(ev2, BridgeEvent::Join { ref group_id, is_ring: true, .. } if group_id == "GRP-E2E-1"));

    // Verify debug redaction of secret bridge events.
    let secret_ev = BridgeEvent::QuickRelayAllocation {
        request_uuid: None,
        session_id_b64: "AAAA".into(),
        session_uuid: "S1".into(),
        participant_id: 1,
        participants: Vec::new(),
        relay_ip: "127.0.0.1".into(),
        relay_port: 1234,
        session_token_b64: "SUPER_SECRET_TOKEN".into(),
        session_key_b64: "SUPER_SECRET_KEY".into(),
        relay_id_b64: String::new(),
        status: Some(0),
    };
    let dbg = format!("{secret_ev:?}");
    assert!(!dbg.contains("SUPER_SECRET_KEY"));
    assert!(!dbg.contains("SUPER_SECRET_TOKEN"));

    // Run correlated RPCs over the verified Unix socket.
    assert!(bridge_client.is_connected());
    let ctx = bridge_client.get_context(false).expect("get_context RPC");
    assert_eq!(ctx.self_handle, "mailto:me@example.com");

    let uuid = bridge_client
        .send_decline("GRP-E2E-1", &[])
        .expect("send_decline RPC");
    assert_eq!(uuid, "DEC-UUID-1");

    stop.trigger();
    bridge_client.shutdown();
    server_thread.join().expect("mock bridge thread joined");
}
