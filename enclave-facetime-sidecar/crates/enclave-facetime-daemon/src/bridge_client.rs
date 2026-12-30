//! Isolated FaceTime signaling bridge client (`facetime-bridge.sock`).
//!
//! Connects to `rust-crypto-bridge`'s dedicated FaceTime bridge Unix socket with
//! `SO_PEERCRED` effective-UID verification, correlates synchronous RPCs by `id`,
//! and forwards unsolicited incoming [`BridgeEvent`] frames to the sidecar's event loop.

use crate::protocol::{
    BridgeContext, BridgeEvent, BridgeTarget, MAX_FRAME_BYTES, encode_bridge_request,
};
use crate::transport::unix_socket::{DEFAULT_FRAME_TIMEOUT, ShutdownSignal, connect_verified};
use crate::transport::{read_frame_capped, write_frame_capped};
use base64::Engine as _;
use crossbeam_channel::{Sender, bounded};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::io::BufReader;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use zeroize::Zeroizing;

/// RPC reply timeout over the local Unix bridge socket.
const RPC_TIMEOUT: Duration = Duration::from_secs(10);

/// Abstract signaling transport to `rust-crypto-bridge` (implemented by
/// [`UnixBridgeClient`] in production and mocks in unit tests).
pub trait SignalingBridge: Send + Sync {
    fn is_connected(&self) -> bool;
    fn get_context(&self, include_ngm_key: bool) -> Result<BridgeContext, String>;
    fn resolve_targets(&self, handles: &[String]) -> Result<Vec<BridgeTarget>, String>;
    fn allocate_quickrelay(
        &self,
        group_id: &str,
        targets: &[BridgeTarget],
        member_count: u64,
    ) -> Result<String, String>;
    #[allow(clippy::too_many_arguments)]
    fn send_ring(
        &self,
        group_id: &str,
        av_mode: &str,
        participant_id: Option<u64>,
        uri_to_participant_id: &BTreeMap<String, u64>,
        members: &[String],
        prekey: Option<&[u8]>,
        participant_data: Option<&[u8]>,
        targets: &[BridgeTarget],
    ) -> Result<String, String>;
    #[allow(clippy::too_many_arguments)]
    fn send_accept(
        &self,
        group_id: &str,
        av_mode: &str,
        participant_id: Option<u64>,
        uri_to_participant_id: &BTreeMap<String, u64>,
        members: &[String],
        prekey: Option<&[u8]>,
        participant_data: Option<&[u8]>,
        targets: &[BridgeTarget],
    ) -> Result<String, String>;
    fn send_decline(&self, group_id: &str, targets: &[BridgeTarget]) -> Result<String, String>;
    fn send_leave(
        &self,
        group_id: &str,
        participant_id: Option<u64>,
        is_initiator: bool,
        targets: &[BridgeTarget],
    ) -> Result<String, String>;
    fn send_prekey(
        &self,
        group_id: &str,
        participant_id: Option<u64>,
        prekey: &[u8],
        targets: &[BridgeTarget],
    ) -> Result<String, String>;
    fn send_wrapped_keys(
        &self,
        group_id: &str,
        payload_bplist: &[u8],
        target: &BridgeTarget,
    ) -> Result<String, String>;
    fn send_control(
        &self,
        protobuf_bytes: &[u8],
        targets: &[BridgeTarget],
        sender_override: Option<&str>,
    ) -> Result<String, String>;
}

type PendingMap = HashMap<u64, Sender<Result<Value, String>>>;

struct SharedState {
    writer: Mutex<Option<UnixStream>>,
    pending: Mutex<PendingMap>,
    connected: AtomicBool,
    next_id: AtomicU64,
}

impl SharedState {
    fn fail_all_pending(&self, reason: &str) {
        if let Ok(mut map) = self.pending.lock() {
            for (_, tx) in map.drain() {
                let _ = tx.send(Err(reason.to_owned()));
            }
        }
    }
}

/// Persistent `SO_PEERCRED`-verified Unix socket client connected to
/// `rust-crypto-bridge`'s `--facetime-socket`.
pub struct UnixBridgeClient {
    shared: Arc<SharedState>,
    stop: ShutdownSignal,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl UnixBridgeClient {
    /// Start a background connector/reader thread that connects to `bridge_socket`
    /// (verifying `SO_PEERCRED` peer UID == `geteuid()`) and forwards every incoming
    /// [`BridgeEvent`] to `event_tx`.
    pub fn start(
        bridge_socket: PathBuf,
        event_tx: Sender<BridgeEvent>,
        stop: ShutdownSignal,
    ) -> Self {
        let shared = Arc::new(SharedState {
            writer: Mutex::new(None),
            pending: Mutex::new(HashMap::new()),
            connected: AtomicBool::new(false),
            next_id: AtomicU64::new(1),
        });
        let worker_shared = Arc::clone(&shared);
        let worker_stop = stop.clone();

        let handle = thread::Builder::new()
            .name("enclave-ft-bridge-io".into())
            .spawn(move || {
                let mut backoff_ms = 100u64;
                while !worker_stop.is_set() {
                    let stream = match connect_verified(&bridge_socket) {
                        Ok(s) => {
                            backoff_ms = 100;
                            s
                        }
                        Err(err) => {
                            log::debug!(
                                "waiting for FaceTime bridge socket {}: {err}",
                                bridge_socket.display()
                            );
                            let sleep_step = Duration::from_millis(backoff_ms.min(2_000));
                            backoff_ms = (backoff_ms * 2).min(2_000);
                            let deadline = std::time::Instant::now() + sleep_step;
                            while std::time::Instant::now() < deadline && !worker_stop.is_set() {
                                thread::sleep(Duration::from_millis(25));
                            }
                            continue;
                        }
                    };

                    let Ok(write_half) = stream.try_clone() else {
                        continue;
                    };
                    if let Ok(mut w) = worker_shared.writer.lock() {
                        *w = Some(write_half);
                    }
                    worker_shared.connected.store(true, Ordering::Release);
                    log::info!(
                        "connected to verified FaceTime bridge socket {}",
                        bridge_socket.display()
                    );

                    let mut reader = BufReader::new(stream);
                    while !worker_stop.is_set() {
                        match read_frame_capped(
                            &mut reader,
                            MAX_FRAME_BYTES,
                            Some(DEFAULT_FRAME_TIMEOUT),
                            None,
                        ) {
                            Ok(None) => break,
                            Ok(Some(line)) => {
                                let line = Zeroizing::new(line);
                                dispatch_bridge_line(&line, &worker_shared, &event_tx);
                            }
                            Err(crate::transport::TransportError::Io(e))
                                if e.kind() == std::io::ErrorKind::WouldBlock
                                    || e.kind() == std::io::ErrorKind::TimedOut =>
                            {
                                continue;
                            }
                            Err(err) => {
                                log::warn!("FaceTime bridge read error: {err}");
                                break;
                            }
                        }
                    }

                    worker_shared.connected.store(false, Ordering::Release);
                    if let Ok(mut w) = worker_shared.writer.lock()
                        && let Some(s) = w.take() {
                            let _ = s.shutdown(std::net::Shutdown::Both);
                        }
                    worker_shared.fail_all_pending("FaceTime bridge socket disconnected");
                }
            })
            .ok();

        Self {
            shared,
            stop,
            worker: Mutex::new(handle),
        }
    }

    /// Gracefully stop the bridge reader thread and close the socket.
    pub fn shutdown(&self) {
        self.stop.trigger();
        if let Ok(mut w) = self.shared.writer.lock()
            && let Some(s) = w.take() {
                let _ = s.shutdown(std::net::Shutdown::Both);
            }
        self.shared
            .fail_all_pending("FaceTime sidecar shutting down");
        if let Ok(mut guard) = self.worker.lock()
            && let Some(h) = guard.take() {
                let _ = h.join();
            }
    }

    fn call_rpc(&self, kind: &str, body: Value) -> Result<Value, String> {
        let id = self.shared.next_id.fetch_add(1, Ordering::Relaxed);
        let frame = encode_bridge_request(id, kind, body)?;
        let (tx, rx) = bounded(1);
        {
            let mut pending = self
                .shared
                .pending
                .lock()
                .map_err(|_| "bridge pending lock poisoned".to_owned())?;
            pending.insert(id, tx);
        }
        let write_res = {
            let mut wguard = self
                .shared
                .writer
                .lock()
                .map_err(|_| "bridge writer lock poisoned".to_owned())?;
            match wguard.as_mut() {
                Some(stream) => write_frame_capped(stream, &frame).map_err(|e| e.to_string()),
                None => Err("FaceTime bridge socket is not connected".to_owned()),
            }
        };
        if let Err(err) = write_res {
            if let Ok(mut pending) = self.shared.pending.lock() {
                pending.remove(&id);
            }
            return Err(err);
        }
        match rx.recv_timeout(RPC_TIMEOUT) {
            Ok(res) => res,
            Err(_) => {
                if let Ok(mut pending) = self.shared.pending.lock() {
                    pending.remove(&id);
                }
                Err(format!("bridge RPC '{kind}' timed out"))
            }
        }
    }
}

impl Drop for UnixBridgeClient {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn dispatch_bridge_line(line: &str, shared: &SharedState, event_tx: &Sender<BridgeEvent>) {
    let Ok(val) = serde_json::from_str::<Value>(line) else {
        log::warn!("ignoring malformed JSON from FaceTime bridge");
        return;
    };
    let kind = val
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    if kind == "worker_response" || kind == "worker_error" {
        if let Some(id) = val.get("id").and_then(Value::as_u64) {
            let tx = shared
                .pending
                .lock()
                .ok()
                .and_then(|mut map| map.remove(&id));
            if let Some(tx) = tx {
                let ok = val.get("ok").and_then(Value::as_bool).unwrap_or(false);
                if ok {
                    let result = val.get("result").cloned().unwrap_or(Value::Null);
                    let _ = tx.send(Ok(result));
                } else {
                    let msg = val
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("bridge RPC failed")
                        .to_owned();
                    let _ = tx.send(Err(msg));
                }
            }
        }
        return;
    }

    match serde_json::from_value::<BridgeEvent>(val) {
        Ok(ev) => {
            let _ = event_tx.send(ev);
        }
        Err(err) => {
            log::debug!("ignoring unrecognized bridge event '{kind}': {err}");
        }
    }
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

impl SignalingBridge for UnixBridgeClient {
    fn is_connected(&self) -> bool {
        self.shared.connected.load(Ordering::Acquire)
    }

    fn get_context(&self, include_ngm_key: bool) -> Result<BridgeContext, String> {
        let res = self.call_rpc(
            "get_context",
            json!({ "include_ngm_key": include_ngm_key }),
        )?;
        let self_handle = res
            .get("self_handle")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let self_aliases = res
            .get("self_aliases")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let connected = res
            .get("connected")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let has_facetime_cert = res
            .get("has_facetime_cert")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let has_ngm_key = res
            .get("has_ngm_key")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let ngm_signing_key = match res.get("ngm_signing_key_b64").and_then(Value::as_str) {
            Some(encoded) => {
                let raw = Zeroizing::new(
                    base64::engine::general_purpose::STANDARD
                        .decode(encoded.trim())
                        .map_err(|e| format!("invalid ngm_signing_key_b64: {e}"))?,
                );
                let arr: [u8; 32] = raw
                    .as_slice()
                    .try_into()
                    .map_err(|_| "ngm_signing_key_b64 must decode to 32 bytes".to_owned())?;
                Some(Zeroizing::new(arr))
            }
            None => None,
        };
        Ok(BridgeContext {
            self_handle,
            self_aliases,
            connected,
            has_facetime_cert,
            has_ngm_key,
            ngm_signing_key,
        })
    }

    fn resolve_targets(&self, handles: &[String]) -> Result<Vec<BridgeTarget>, String> {
        let res = self.call_rpc("resolve_targets", json!({ "handles": handles }))?;
        let raw_targets = res
            .get("targets")
            .cloned()
            .unwrap_or_else(|| Value::Array(Vec::new()));
        serde_json::from_value(raw_targets).map_err(|e| format!("parse targets: {e}"))
    }

    fn allocate_quickrelay(
        &self,
        group_id: &str,
        targets: &[BridgeTarget],
        member_count: u64,
    ) -> Result<String, String> {
        let res = self.call_rpc(
            "allocate_quickrelay",
            json!({
                "group_id": group_id,
                "targets": targets,
                "member_count": member_count,
            }),
        )?;
        Ok(res
            .get("request_uuid")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned())
    }

    fn send_ring(
        &self,
        group_id: &str,
        av_mode: &str,
        participant_id: Option<u64>,
        uri_to_participant_id: &BTreeMap<String, u64>,
        members: &[String],
        prekey: Option<&[u8]>,
        participant_data: Option<&[u8]>,
        targets: &[BridgeTarget],
    ) -> Result<String, String> {
        let res = self.call_rpc(
            "send_ring",
            json!({
                "group_id": group_id,
                "av_mode": av_mode,
                "participant_id": participant_id,
                "uri_to_participant_id": uri_to_participant_id,
                "members": members,
                "prekey_b64": prekey.map(b64),
                "participant_data_b64": participant_data.map(b64),
                "targets": targets,
            }),
        )?;
        Ok(res
            .get("guid")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned())
    }

    fn send_accept(
        &self,
        group_id: &str,
        av_mode: &str,
        participant_id: Option<u64>,
        uri_to_participant_id: &BTreeMap<String, u64>,
        members: &[String],
        prekey: Option<&[u8]>,
        participant_data: Option<&[u8]>,
        targets: &[BridgeTarget],
    ) -> Result<String, String> {
        let res = self.call_rpc(
            "send_accept",
            json!({
                "group_id": group_id,
                "av_mode": av_mode,
                "participant_id": participant_id,
                "uri_to_participant_id": uri_to_participant_id,
                "members": members,
                "prekey_b64": prekey.map(b64),
                "participant_data_b64": participant_data.map(b64),
                "targets": targets,
            }),
        )?;
        Ok(res
            .get("guid")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned())
    }

    fn send_decline(&self, group_id: &str, targets: &[BridgeTarget]) -> Result<String, String> {
        let res = self.call_rpc(
            "send_decline",
            json!({
                "group_id": group_id,
                "targets": targets,
            }),
        )?;
        Ok(res
            .get("guid")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned())
    }

    fn send_leave(
        &self,
        group_id: &str,
        participant_id: Option<u64>,
        is_initiator: bool,
        targets: &[BridgeTarget],
    ) -> Result<String, String> {
        let res = self.call_rpc(
            "send_leave",
            json!({
                "group_id": group_id,
                "participant_id": participant_id,
                "is_initiator": is_initiator,
                "targets": targets,
            }),
        )?;
        Ok(res
            .get("guid")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned())
    }

    fn send_prekey(
        &self,
        group_id: &str,
        participant_id: Option<u64>,
        prekey: &[u8],
        targets: &[BridgeTarget],
    ) -> Result<String, String> {
        let res = self.call_rpc(
            "send_prekey",
            json!({
                "group_id": group_id,
                "participant_id": participant_id,
                "prekey_b64": b64(prekey),
                "targets": targets,
            }),
        )?;
        Ok(res
            .get("guid")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned())
    }

    fn send_wrapped_keys(
        &self,
        group_id: &str,
        payload_bplist: &[u8],
        target: &BridgeTarget,
    ) -> Result<String, String> {
        let res = self.call_rpc(
            "send_wrapped_keys",
            json!({
                "group_id": group_id,
                "payload_bplist_b64": b64(payload_bplist),
                "target": target,
            }),
        )?;
        Ok(res
            .get("guid")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned())
    }

    fn send_control(
        &self,
        protobuf_bytes: &[u8],
        targets: &[BridgeTarget],
        sender_override: Option<&str>,
    ) -> Result<String, String> {
        let res = self.call_rpc(
            "send_control",
            json!({
                "protobuf_b64": b64(protobuf_bytes),
                "targets": targets,
                "sender_override": sender_override,
            }),
        )?;
        Ok(res
            .get("guid")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned())
    }
}
