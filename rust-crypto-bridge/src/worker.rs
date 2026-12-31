//! NDJSON v1 worker loop (`stdio` and hardened concurrent Unix domain socket modes)
//! dispatching inbound `BridgeRequest` frames onto `BridgeSession`.
//!
//! Compatibility guarantee:
//! - Every command defined in `enclave-blood/crypto_bridge.blood` dispatches to
//!   exact matching `BridgeEvent` frames (`EngineReady`, `SendConfirmed`,
//!   `SendFailed`, `DeliveryUpdated`, `ReachabilityResult`, `KeyVerificationUpdated`,
//!   `PeerTyping`, `SessionLifecycle`, `FocusStatusUpdated`, `CloudKitRecordsStaged`,
//!   `CloudKitRecordStaged`, `IncomingWire`, `StorageBatchComplete`, `WorkerResponse`,
//!   `WorkerError`).
//! - In `WorkerMode::CoreUi`, only frames decodable by `crypto_bridge.blood` are
//!   emitted. In `WorkerMode::Full` (default for `enclave-imagent`), extended
//!   daemon events (`SyncCommandReceived`, `SmsRelayEvent`) are also emitted.

use crate::cloudkit_bridge::{
    MiCZone, RecoverableDeleteRecord, RemoteRecordStagingRow, ScheduledMessageCloudRecord,
};
use crate::error::{BridgeError, BridgeResult};
use crate::facetime_bridge::{
    encode_facetime_response_err, encode_facetime_response_ok, parse_facetime_bridge_request,
    FaceTimeBridgeEvent, FACETIME_BRIDGE_MAX_FRAME_BYTES, MAX_CONCURRENT_FACETIME_CLIENTS,
    MAX_QUEUED_FACETIME_EVENTS,
};
use crate::protocol::{
    parse_bridge_request_with_id, BridgeEvent, BridgeOutbound, BridgeRequest, BridgeResponse,
    KeyVerificationState, KtTreeHeadInput, BRIDGE_MAX_FRAME_BYTES, MAX_SMS_MEDIA_PARTS,
    MAX_SMS_MEDIA_PART_BYTES,
};
use crate::session::{BridgeSession, TransportMode, MAX_QUEUED_EVENTS};
use crate::sync_commands::{
    DeleteSyncPayload, MarkUnreadSyncPayload, PeerSyncPayload, ReadSyncPayload,
};
use crate::transport::{read_frame_capped, write_frame_capped, write_frame_capped_with_limit};
use base64::Engine as _;
use imsg::kt::SignedTreeHead;
use imsg::sms_reg::SmsRelayContentPart;
use serde::Serialize;
use serde_json::{json, Value};
use std::io::{BufRead, Write};
use std::path::Path;
use zeroize::Zeroizing;

/// Hard cap on simultaneous Unix domain socket clients to defend against
/// connection-exhaustion DoS while preventing single-client head-of-line blocking.
pub const MAX_CONCURRENT_SOCKET_CLIENTS: usize = 16;

/// Upper bound on total `poll_events` wait per request in multi-client Unix socket mode.
const SOCKET_SERVER_MAX_POLL_MS: u64 = 100;

/// Maximum single APNs courier poll slice held under `session_mutex` so polling
/// never starves sibling clients' RPCs.
const SOCKET_SERVER_COURIER_SLICE_MS: u64 = 1;

/// Maximum deleted record names included inline in a single `cloudkit_sync_zone`
/// RPC response so summary replies stay comfortably within `BRIDGE_MAX_FRAME_BYTES`.
const MAX_SUMMARY_DELETED_RECORD_NAMES: usize = 512;

fn to_json_value_checked<T: Serialize>(value: &T, label: &str) -> BridgeResult<Value> {
    serde_json::to_value(value)
        .map_err(|e| BridgeError::Protocol(format!("{label} JSON serialization failed: {e}")))
}

/// Maximum canonical `enclave_wire` JSON payload byte length (512 KiB, matching `src/wire.blood`).
pub const MAX_WIRE_PAYLOAD_BYTES: usize = 512 * 1024;

/// Project a PCS-decrypted [`RemoteRecordStagingRow`] into a canonical
/// `enclave_wire` `v:1` JSON payload compatible with `src/wire.blood` and
/// BlastDoor. Fails closed (`(false, String::new())`) whenever a record cannot
/// be mapped to a canonical `enclave_wire` `v:1` payload or exceeds
/// `MAX_WIRE_PAYLOAD_BYTES`, so `enclave-imagent` holds the zone cursor instead
/// of silently skipping or failing BlastDoor.
pub fn project_cloudkit_row_to_wire_v1(row: &RemoteRecordStagingRow) -> (bool, String) {
    const ALLOWED_KINDS: &[&str] = &[
        "text",
        "tapback",
        "edit",
        "unsend",
        "send_later",
        "poll",
        "background",
        "receipt",
        "sync",
    ];

    let cap_ok = |s: String| -> (bool, String) {
        if s.len() <= MAX_WIRE_PAYLOAD_BYTES {
            (true, s)
        } else {
            (false, String::new())
        }
    };

    let decode_utf8_field = |name: &str| -> Option<String> {
        let b64 = row.decrypted_fields_b64.get(name)?;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .ok()?;
        String::from_utf8(raw).ok()
    };

    // 1. Zone-specific structured records (`scheduledMessageZone`, `recoverableMessageDeleteZone`)
    //    take precedence over generic fields so canonical `cloudkit_bridge.rs` keys
    //    (`scheduledPayload`/`deletePayload`) and legacy keys (`scheduledMessage`/`deletedRecord`)
    //    always project to their authoritative `enclave_wire` `v:1` schema.
    if row.zone_name == "scheduledMessageZone" {
        if let Some(raw_sched) =
            decode_utf8_field("scheduledPayload").or_else(|| decode_utf8_field("scheduledMessage"))
        {
            if let Ok(rec) = serde_json::from_str::<ScheduledMessageCloudRecord>(&raw_sched) {
                let schedule_id = if !rec.message_guid.trim().is_empty() {
                    rec.message_guid.as_str()
                } else {
                    rec.record_name.as_str()
                };
                let server_held = !matches!(
                    rec.schedule_state.as_str(),
                    "local_only" | "cancelled" | "sent"
                );
                let wire = json!({
                    "v": 1,
                    "kind": "send_later",
                    "op": "schedule",
                    "schedule_id": schedule_id,
                    "send_at_unix_s": rec.send_at_unix_s,
                    "body": { "text": rec.text },
                    "server_held": server_held,
                });
                if let Ok(s) = serde_json::to_string(&wire) {
                    return cap_ok(s);
                }
            }
            return (false, String::new());
        }
    }

    if row.zone_name == "recoverableMessageDeleteZone" {
        if let Some(raw_del) =
            decode_utf8_field("deletePayload").or_else(|| decode_utf8_field("deletedRecord"))
        {
            if let Ok(rec) = serde_json::from_str::<RecoverableDeleteRecord>(&raw_del) {
                let mut wire = json!({
                    "v": 1,
                    "kind": "sync",
                    "c": 119,
                    "chat_id": rec.chat_id,
                    "recoverable": true,
                    "deleted_at_unix_s": rec.deleted_at_unix_s,
                });
                if let Some(first_guid) = rec.message_guids.first() {
                    wire["target_guid"] = Value::from(first_guid.as_str());
                }
                if let Ok(s) = serde_json::to_string(&wire) {
                    return cap_ok(s);
                }
            }
            return (false, String::new());
        }
    }

    // 2. Pass through if any decrypted payload field already carries a canonical
    //    `enclave_wire` `v:1` JSON object. Reject malformed `{...` JSON fail-closed
    //    instead of falling through to literal `kind: "text"`.
    for key in [
        "wire_json",
        "enclave_wire",
        "payload_json",
        "body",
        "text",
        "message",
    ] {
        if let Some(s) = decode_utf8_field(key) {
            let trimmed = s.trim();
            if trimmed.starts_with('{') {
                if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                    let is_v1 = val.get("v").and_then(Value::as_u64) == Some(1);
                    let valid_kind = val
                        .get("kind")
                        .and_then(Value::as_str)
                        .is_some_and(|k| ALLOWED_KINDS.contains(&k));
                    if is_v1 && valid_kind {
                        if let Ok(canon) = serde_json::to_string(&val) {
                            return cap_ok(canon);
                        }
                    }
                }
                if matches!(key, "wire_json" | "enclave_wire" | "payload_json") {
                    return (false, String::new());
                }
            }
        }
    }

    // 3. Standard plaintext message fields (`text`, `body`, `message`, `payload`).
    for key in ["text", "body", "message", "payload"] {
        if let Some(text) = decode_utf8_field(key) {
            if text.trim_start().starts_with('{') {
                return (false, String::new());
            }
            let wire = json!({
                "v": 1,
                "kind": "text",
                "body": { "text": text },
            });
            if let Ok(s) = serde_json::to_string(&wire) {
                return cap_ok(s);
            }
        }
    }

    // 4. Chat metadata zone fallback -> canonical `ChatStateSync` (`c=125`).
    //    NEVER emit `decrypt_ok: true` without at least one PCS-decrypted field!
    if matches!(
        row.zone_name.as_str(),
        "chatManateeZone" | "chat1ManateeZone"
    ) && !row.decrypted_fields_b64.is_empty()
    {
        let chat_id = row
            .parent_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(row.guid.as_str());
        if !chat_id.trim().is_empty() {
            let wire = json!({
                "v": 1,
                "kind": "sync",
                "c": 125,
                "chat_id": chat_id,
            });
            if let Ok(s) = serde_json::to_string(&wire) {
                return cap_ok(s);
            }
        }
    }

    // 5. Fail closed: mark decrypt_ok = false so enclave-imagent holds the zone cursor.
    (false, String::new())
}

/// Outbound framing compatibility mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerMode {
    /// Full `enclave-imagent` daemon protocol (core events + RPC responses + extended events).
    Full,
    /// Strictly emit only frame kinds decoded by `enclave-blood/crypto_bridge.blood`.
    CoreUi,
}

/// Stateful NDJSON v1 worker owning a [`BridgeSession`].
pub struct BridgeWorker {
    session: BridgeSession,
    mode: WorkerMode,
}

impl BridgeWorker {
    pub fn new(session: BridgeSession, mode: WorkerMode) -> Self {
        Self { session, mode }
    }

    pub fn mode(&self) -> WorkerMode {
        self.mode
    }

    pub fn session(&self) -> &BridgeSession {
        &self.session
    }

    pub fn session_mut(&mut self) -> &mut BridgeSession {
        &mut self.session
    }

    /// Parse and dispatch one NDJSON v1 frame into zero or more outbound frames.
    /// Never panics on untrusted or malformed input.
    pub fn handle_frame(&mut self, raw_frame: &str) -> Vec<BridgeOutbound> {
        handle_frame_on_session(&mut self.session, self.mode, raw_frame, None)
    }

    /// Run a bounded line-delimited NDJSON v1 worker loop over any `BufRead` + `Write`
    /// (stdin/stdout, in-memory pipes, or an accepted Unix domain socket).
    pub fn run_stdio_loop<R: BufRead, W: Write>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
    ) -> BridgeResult<()> {
        let ready = self.session.engine_ready_event().encode_ndjson()?;
        write_frame_capped(writer, &ready)?;

        loop {
            match read_frame_capped(reader, BRIDGE_MAX_FRAME_BYTES) {
                Ok(None) => return Ok(()),
                Ok(Some(line)) => {
                    let line = Zeroizing::new(line);
                    let outbound = self.handle_frame(&line);
                    write_outbound_batch(writer, &outbound)?;
                }
                Err(err @ BridgeError::Disconnected(_)) | Err(err @ BridgeError::Io(_)) => {
                    return Err(err);
                }
                Err(err) => {
                    let resp = BridgeResponse::from_error(None, &err).encode_ndjson()?;
                    write_frame_capped(writer, &resp)?;
                }
            }
        }
    }

    /// Run a hardened, bounded-concurrency mode-`0600` Unix domain socket server
    /// enforcing `SO_PEERCRED` UID authentication and socket timeouts on every
    /// client connection.
    ///
    /// Concurrency & isolation invariants:
    /// - JSON parsing, base64/hex decoding, frame encoding, socket I/O, `PollEvents`
    ///   idle waits, and live MMCS HTTPS downloads run COMPLETELY outside
    ///   `session_mutex` (zero cross-client head-of-line blocking).
    /// - Every connected client owns an independent bounded inbox in `ClientEventHub`;
    ///   events drained from `BridgeSession` are broadcast to ALL connected clients
    ///   so one client can NEVER steal inbound events meant for another client.
    /// - `EngineReady` is cached behind an `RwLock` so new connections complete
    ///   their handshake immediately without waiting on session I/O.
    #[cfg(unix)]
    pub fn run_unix_socket_server(
        &mut self,
        socket_path: &Path,
        max_connections: Option<usize>,
    ) -> BridgeResult<()> {
        self.serve(
            socket_path,
            ServerOptions {
                max_connections,
                ..ServerOptions::default()
            },
        )
    }

    /// [`Self::run_unix_socket_server`] with explicit [`ServerOptions`].
    ///
    /// On shutdown the order is: stop reading from APNs, save ratchets, unlink the
    /// socket, close the courier, and only then release `session.lock`.
    #[cfg(unix)]
    pub fn serve(&mut self, socket_path: &Path, options: ServerOptions) -> BridgeResult<()> {
        use crate::transport::read_frame_capped_with_deadlines;
        use crate::transport::unix_socket::{
            SecureUnixListener, DEFAULT_SOCKET_FRAME_TIMEOUT, DEFAULT_SOCKET_IDLE_TIMEOUT,
        };
        use std::collections::{HashMap, VecDeque};
        use std::io::BufReader;
        use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
        use std::sync::{Arc, Condvar, Mutex, RwLock};
        use std::time::{Duration, Instant};

        const MAX_CLIENT_INBOX_BYTES: usize = 8 * 1024 * 1024;
        const MAX_CLIENT_LIFETIME: Duration = Duration::from_secs(3_600);
        /// Idle limit for a persistent same-user client: effectively none, while the
        /// per-frame deadline still cuts off a client that stalls mid-frame.
        const PERSISTENT_IDLE_LIMIT: Duration = Duration::from_secs(u32::MAX as u64);

        let ServerOptions {
            max_connections,
            persistent,
            proactive_push,
            shutdown,
            facetime_socket,
        } = options;
        let shutdown = match shutdown {
            Some(s) => s,
            None => ShutdownSignal::manual()?,
        };
        let ft_stop = ShutdownSignal::manual()?;

        struct ClientInboxState {
            queue: VecDeque<(BridgeEvent, usize)>,
            approx_bytes: usize,
            overflowed: bool,
            closed: bool,
        }

        type ClientInbox = Arc<(Mutex<ClientInboxState>, Condvar)>;

        fn approx_event_bytes(ev: &BridgeEvent) -> usize {
            match ev {
                BridgeEvent::IncomingWire { payload_json, .. } => {
                    payload_json.len().saturating_add(256)
                }
                BridgeEvent::CloudKitRecordStaged { payload_json, .. } => {
                    payload_json.len().saturating_add(256)
                }
                BridgeEvent::SyncCommandReceived { summary, .. }
                | BridgeEvent::SmsRelayEvent { summary } => {
                    summary.to_string().len().saturating_add(128)
                }
                BridgeEvent::SessionLifecycle { detail, .. } => detail.len().saturating_add(128),
                BridgeEvent::SendFailed { reason, .. } => reason.len().saturating_add(128),
                _ => 256,
            }
        }

        fn is_critical_unacked_event(ev: &BridgeEvent) -> bool {
            matches!(
                ev,
                BridgeEvent::IncomingWire { .. }
                    | BridgeEvent::CloudKitRecordStaged { .. }
                    | BridgeEvent::CloudKitRecordsStaged { .. }
                    | BridgeEvent::StorageBatchComplete { .. }
            )
        }

        struct ClientEntry {
            inbox: ClientInbox,
            stream: std::os::unix::net::UnixStream,
        }

        /// Lock order: `clients`, then an inbox, then `backlog`.
        struct ClientEventHub {
            clients: Mutex<HashMap<u64, ClientEntry>>,
            /// Critical events nobody has received yet (push mode only).
            backlog: Mutex<VecDeque<BridgeEvent>>,
            keep_backlog: bool,
        }

        impl ClientEventHub {
            fn new(keep_backlog: bool) -> Self {
                Self {
                    clients: Mutex::new(HashMap::new()),
                    backlog: Mutex::new(VecDeque::new()),
                    keep_backlog,
                }
            }

            fn has_clients(&self) -> bool {
                self.clients.lock().is_ok_and(|m| !m.is_empty())
            }

            /// Unblock every client thread by closing its socket.
            fn close_all(&self) {
                if let Ok(map) = self.clients.lock() {
                    for c in map.values() {
                        let _ = c.stream.shutdown(std::net::Shutdown::Both);
                        c.inbox.1.notify_all();
                    }
                }
            }

            fn retain_undelivered<'e>(&self, events: impl Iterator<Item = &'e BridgeEvent>) {
                if !self.keep_backlog {
                    return;
                }
                if let Ok(mut b) = self.backlog.lock() {
                    b.extend(
                        events
                            .filter(|e| {
                                matches!(
                                    e,
                                    BridgeEvent::IncomingWire { .. }
                                        | BridgeEvent::DeliveryUpdated { .. }
                                        | BridgeEvent::SendFailed { .. }
                                        | BridgeEvent::AttachmentDownloaded { .. }
                                )
                            })
                            .cloned(),
                    );
                    let excess = b.len().saturating_sub(MAX_QUEUED_EVENTS);
                    b.drain(..excess);
                }
            }

            fn register(
                &self,
                client_id: u64,
                stream: std::os::unix::net::UnixStream,
            ) -> Option<ClientInbox> {
                let inbox: ClientInbox = Arc::new((
                    Mutex::new(ClientInboxState {
                        queue: VecDeque::new(),
                        approx_bytes: 0,
                        overflowed: false,
                        closed: false,
                    }),
                    Condvar::new(),
                ));
                let mut map = self.clients.lock().ok()?;
                if let (Ok(mut st), Ok(mut backlog)) = (inbox.0.lock(), self.backlog.lock()) {
                    for ev in backlog.drain(..) {
                        let n = approx_event_bytes(&ev);
                        st.approx_bytes = st.approx_bytes.saturating_add(n);
                        st.queue.push_back((ev, n));
                    }
                }
                map.insert(
                    client_id,
                    ClientEntry {
                        inbox: Arc::clone(&inbox),
                        stream,
                    },
                );
                Some(inbox)
            }

            fn unregister(&self, client_id: u64) {
                let Ok(mut map) = self.clients.lock() else {
                    return;
                };
                if let Some(entry) = map.remove(&client_id) {
                    if let Ok(mut st) = entry.inbox.0.lock() {
                        st.closed = true;
                        if map.is_empty() {
                            self.retain_undelivered(st.queue.iter().map(|(e, _)| e));
                        }
                    }
                    entry.inbox.1.notify_all();
                }
            }

            fn broadcast(&self, events: &[BridgeEvent]) {
                if events.is_empty() {
                    return;
                }
                let targets: Vec<ClientInbox> = {
                    let Ok(map) = self.clients.lock() else {
                        return;
                    };
                    if map.is_empty() {
                        self.retain_undelivered(events.iter());
                    }
                    map.values().map(|c| Arc::clone(&c.inbox)).collect()
                };
                for inbox in targets {
                    if let Ok(mut st) = inbox.0.lock() {
                        if st.overflowed {
                            continue;
                        }
                        for ev in events {
                            let ev_bytes = approx_event_bytes(ev);
                            while st.queue.len() >= MAX_QUEUED_EVENTS
                                || st.approx_bytes.saturating_add(ev_bytes) > MAX_CLIENT_INBOX_BYTES
                            {
                                if let Some(pos) = st.queue.iter().position(|(e, _)| {
                                    matches!(
                                        e,
                                        BridgeEvent::PeerTyping { .. }
                                            | BridgeEvent::FocusStatusUpdated { .. }
                                    )
                                }) {
                                    if let Some((_, removed_b)) = st.queue.remove(pos) {
                                        st.approx_bytes = st.approx_bytes.saturating_sub(removed_b);
                                    }
                                } else if is_critical_unacked_event(ev) {
                                    // Fail closed on critical inbox overflow: NEVER drop an
                                    // IncomingWire/CloudKitRecordStaged silently and still deliver
                                    // StorageBatchComplete/CloudKitRecordsStaged to this client.
                                    st.queue.clear();
                                    st.approx_bytes = 0;
                                    st.overflowed = true;
                                    break;
                                } else {
                                    break;
                                }
                            }
                            if st.overflowed {
                                break;
                            }
                            if st.queue.len() < MAX_QUEUED_EVENTS
                                && st.approx_bytes.saturating_add(ev_bytes)
                                    <= MAX_CLIENT_INBOX_BYTES
                            {
                                st.approx_bytes = st.approx_bytes.saturating_add(ev_bytes);
                                st.queue.push_back((ev.clone(), ev_bytes));
                            }
                        }
                        inbox.1.notify_all();
                    }
                }
            }
        }

        struct ActiveClientGuard<'a> {
            counter: &'a AtomicUsize,
            hub: &'a ClientEventHub,
            client_id: u64,
        }
        impl Drop for ActiveClientGuard<'_> {
            fn drop(&mut self) {
                self.hub.unregister(self.client_id);
                self.counter.fetch_sub(1, Ordering::AcqRel);
            }
        }

        struct FaceTimeInboxState {
            queue: VecDeque<FaceTimeBridgeEvent>,
            closed: bool,
        }

        type FaceTimeInbox = Arc<(Mutex<FaceTimeInboxState>, Condvar)>;

        struct FaceTimeClientEntry {
            inbox: FaceTimeInbox,
            stream: std::os::unix::net::UnixStream,
        }

        /// Dedicated event hub for FaceTime signaling clients on `--facetime-socket`.
        /// Completely isolated from `ClientEventHub` (messaging clients never see FaceTime).
        struct FaceTimeEventHub {
            clients: Mutex<HashMap<u64, FaceTimeClientEntry>>,
            backlog: Mutex<VecDeque<FaceTimeBridgeEvent>>,
            enabled: bool,
        }

        impl FaceTimeEventHub {
            fn new(enabled: bool) -> Self {
                Self {
                    clients: Mutex::new(HashMap::new()),
                    backlog: Mutex::new(VecDeque::new()),
                    enabled,
                }
            }

            fn has_clients(&self) -> bool {
                self.clients.lock().is_ok_and(|m| !m.is_empty())
            }

            fn close_all(&self) {
                if let Ok(map) = self.clients.lock() {
                    for c in map.values() {
                        let _ = c.stream.shutdown(std::net::Shutdown::Both);
                        c.inbox.1.notify_all();
                    }
                }
            }

            fn register(
                &self,
                client_id: u64,
                stream: std::os::unix::net::UnixStream,
            ) -> Option<FaceTimeInbox> {
                let inbox: FaceTimeInbox = Arc::new((
                    Mutex::new(FaceTimeInboxState {
                        queue: VecDeque::new(),
                        closed: false,
                    }),
                    Condvar::new(),
                ));
                let mut map = self.clients.lock().ok()?;
                if let (Ok(mut st), Ok(mut backlog)) = (inbox.0.lock(), self.backlog.lock()) {
                    for ev in backlog.drain(..) {
                        st.queue.push_back(ev);
                    }
                }
                map.insert(
                    client_id,
                    FaceTimeClientEntry {
                        inbox: Arc::clone(&inbox),
                        stream,
                    },
                );
                Some(inbox)
            }

            fn unregister(&self, client_id: u64) {
                let Ok(mut map) = self.clients.lock() else {
                    return;
                };
                if let Some(entry) = map.remove(&client_id) {
                    if let Ok(mut st) = entry.inbox.0.lock() {
                        st.closed = true;
                        if map.is_empty() && self.enabled {
                            if let Ok(mut backlog) = self.backlog.lock() {
                                backlog.extend(st.queue.drain(..));
                                let excess = backlog.len().saturating_sub(MAX_QUEUED_FACETIME_EVENTS);
                                backlog.drain(..excess);
                            }
                        }
                    }
                    entry.inbox.1.notify_all();
                }
            }

            fn broadcast(&self, events: &[FaceTimeBridgeEvent]) {
                if !self.enabled || events.is_empty() {
                    return;
                }
                let targets: Vec<FaceTimeInbox> = {
                    let Ok(map) = self.clients.lock() else {
                        return;
                    };
                    if map.is_empty() {
                        if let Ok(mut backlog) = self.backlog.lock() {
                            backlog.extend(events.iter().cloned());
                            let excess = backlog.len().saturating_sub(MAX_QUEUED_FACETIME_EVENTS);
                            backlog.drain(..excess);
                        }
                        return;
                    }
                    map.values().map(|c| Arc::clone(&c.inbox)).collect()
                };
                for inbox in targets {
                    if let Ok(mut st) = inbox.0.lock() {
                        for ev in events {
                            while st.queue.len() >= MAX_QUEUED_FACETIME_EVENTS {
                                st.queue.pop_front();
                            }
                            st.queue.push_back(ev.clone());
                        }
                        inbox.1.notify_all();
                    }
                }
            }
        }

        struct ActiveFaceTimeClientGuard<'a> {
            counter: &'a AtomicUsize,
            hub: &'a FaceTimeEventHub,
            client_id: u64,
        }
        impl Drop for ActiveFaceTimeClientGuard<'_> {
            fn drop(&mut self) {
                self.hub.unregister(self.client_id);
                self.counter.fetch_sub(1, Ordering::AcqRel);
            }
        }

        let listener = SecureUnixListener::bind(socket_path)?;
        let ft_listener = match facetime_socket.as_deref() {
            Some(ft_path) => Some(SecureUnixListener::bind(ft_path)?),
            None => None,
        };
        let initial_ready = self.session.engine_ready_event();
        let initial_ft_ready = self.session.facetime_ready_event();
        let ready_cache = RwLock::new(initial_ready);
        let ft_ready_cache = RwLock::new(initial_ft_ready);
        let session_mutex = Mutex::new(&mut self.session);
        let event_hub = ClientEventHub::new(proactive_push);
        let ft_hub = FaceTimeEventHub::new(ft_listener.is_some());
        let waker = PumpWaker::new()?;
        let accepting = std::sync::atomic::AtomicBool::new(true);
        let fatal_fault = std::sync::atomic::AtomicBool::new(false);
        let active_clients = AtomicUsize::new(0);
        let active_ft_clients = AtomicUsize::new(0);
        let next_client_id = AtomicU64::new(1);
        let mode = self.mode;

        let served = std::thread::scope(|scope| -> BridgeResult<()> {
            // Whatever ends the accept loop must also end the helper threads.
            struct StopAccepting<'a>(
                &'a std::sync::atomic::AtomicBool,
                &'a PumpWaker,
                &'a ShutdownSignal,
                &'a FaceTimeEventHub,
            );
            impl Drop for StopAccepting<'_> {
                fn drop(&mut self) {
                    self.0.store(false, Ordering::Release);
                    self.2.trigger();
                    self.3.close_all();
                    self.1.wake();
                }
            }
            let _stop_accepting = StopAccepting(&accepting, &waker, &ft_stop, &ft_hub);

            if let Some(ref ft_listener_ref) = ft_listener {
                let session_ref = &session_mutex;
                let ft_hub_ref = &ft_hub;
                let ft_ready_ref = &ft_ready_cache;
                let ft_active_ref = &active_ft_clients;
                let next_id_ref = &next_client_id;
                let waker_ref = &waker;
                let shutdown_ref = &shutdown;
                let ft_stop_ref = &ft_stop;
                let fault_ref = &fatal_fault;
                scope.spawn(move || {
                    // Forward external shutdown signal into `ft_stop` so `accept_verified_until`
                    // wakes up on either SIGINT/SIGTERM or main accept-loop exit.
                    std::thread::scope(|ft_scope| {
                        let stop_fwd_shutdown = shutdown_ref;
                        let stop_fwd_ft = ft_stop_ref;
                        ft_scope.spawn(move || {
                            use rustix::event::{poll, PollFd, PollFlags};
                            loop {
                                if stop_fwd_ft.is_set() {
                                    return;
                                }
                                if stop_fwd_shutdown.is_set() {
                                    stop_fwd_ft.trigger();
                                    return;
                                }
                                let mut fds = [
                                    PollFd::new(stop_fwd_shutdown.poll_handle(), PollFlags::IN),
                                    PollFd::new(stop_fwd_ft.poll_handle(), PollFlags::IN),
                                ];
                                match poll(&mut fds, None) {
                                    Ok(_) => {
                                        if !fds[0].revents().is_empty() {
                                            stop_fwd_ft.trigger();
                                        }
                                        return;
                                    }
                                    Err(rustix::io::Errno::INTR) => continue,
                                    Err(_) => return,
                                }
                            }
                        });

                        loop {
                            let stream = match ft_listener_ref
                                .accept_verified_until(ft_stop_ref.poll_handle())
                            {
                                Ok(Some(s)) => s,
                                Ok(None) => {
                                    ft_hub_ref.close_all();
                                    return;
                                }
                                Err(BridgeError::SecurityViolation(_)) => continue,
                                Err(_) => {
                                    ft_hub_ref.close_all();
                                    return;
                                }
                            };

                            let mut reserved = false;
                            let mut cur = ft_active_ref.load(Ordering::Acquire);
                            while cur < MAX_CONCURRENT_FACETIME_CLIENTS {
                                match ft_active_ref.compare_exchange_weak(
                                    cur,
                                    cur + 1,
                                    Ordering::AcqRel,
                                    Ordering::Acquire,
                                ) {
                                    Ok(_) => {
                                        reserved = true;
                                        break;
                                    }
                                    Err(actual) => cur = actual,
                                }
                            }
                            if !reserved {
                                let mut writer = stream;
                                let _ = writer.set_nonblocking(true);
                                if let Ok(err_frame) = encode_facetime_response_err(
                                    None,
                                    &BridgeError::Protocol(
                                        "maximum concurrent FaceTime bridge clients reached".into(),
                                    ),
                                ) {
                                    let _ = write_frame_capped_with_limit(
                                        &mut writer,
                                        &err_frame,
                                        FACETIME_BRIDGE_MAX_FRAME_BYTES,
                                    );
                                }
                                continue;
                            }

                            let client_id = next_id_ref.fetch_add(1, Ordering::Relaxed);
                            ft_scope.spawn(move || {
                                let _slot_guard = ActiveFaceTimeClientGuard {
                                    counter: ft_active_ref,
                                    hub: ft_hub_ref,
                                    client_id,
                                };
                                let (Ok(writer), Ok(closer)) =
                                    (stream.try_clone(), stream.try_clone())
                                else {
                                    return;
                                };
                                let writer = Mutex::new(writer);
                                let mut reader = BufReader::new(stream);

                                let ready_line = {
                                    let Ok(rguard) = ft_ready_ref.read() else {
                                        return;
                                    };
                                    match rguard.encode_ndjson() {
                                        Ok(line) => line,
                                        Err(_) => return,
                                    }
                                };
                                {
                                    let Ok(mut w) = writer.lock() else { return };
                                    if write_frame_capped_with_limit(
                                        &mut *w,
                                        &ready_line,
                                        FACETIME_BRIDGE_MAX_FRAME_BYTES,
                                    )
                                    .is_err()
                                    {
                                        return;
                                    }
                                }
                                let Some(inbox) = ft_hub_ref.register(client_id, closer) else {
                                    return;
                                };
                                // Drain any pre-queued FaceTime events (e.g. when proactive_push is off).
                                if !proactive_push {
                                    if let Ok(mut guard) = session_ref.lock() {
                                        let pending = guard.take_facetime_events();
                                        drop(guard);
                                        if !pending.is_empty() {
                                            ft_hub_ref.broadcast(&pending);
                                        }
                                    }
                                }
                                waker_ref.wake();

                                let push_loop = || {
                                    let _wake_on_exit = WakeOnDrop(waker_ref);
                                    loop {
                                        let batch: Vec<FaceTimeBridgeEvent> = {
                                            let Ok(mut st) = inbox.0.lock() else { return };
                                            while st.queue.is_empty() && !st.closed {
                                                let Ok(next) = inbox.1.wait(st) else { return };
                                                st = next;
                                            }
                                            if st.closed {
                                                return;
                                            }
                                            st.queue.drain(..).collect()
                                        };
                                        let Ok(mut w) = writer.lock() else { return };
                                        for ev in &batch {
                                            match ev.encode_ndjson() {
                                                Ok(line) => {
                                                    if write_frame_capped_with_limit(
                                                        &mut *w,
                                                        &line,
                                                        FACETIME_BRIDGE_MAX_FRAME_BYTES,
                                                    )
                                                    .is_err()
                                                    {
                                                        return;
                                                    }
                                                }
                                                Err(err) => {
                                                    log::warn!(
                                                        "dropping unencodable FaceTime event: {}",
                                                        err.code()
                                                    );
                                                }
                                            }
                                        }
                                    }
                                };

                                std::thread::scope(|client_scope| {
                                    client_scope.spawn(push_loop);
                                    let _close_inbox =
                                        CallOnDrop(|| ft_hub_ref.unregister(client_id));
                                    loop {
                                        if shutdown_ref.is_set() || ft_stop_ref.is_set() {
                                            return;
                                        }
                                        match read_frame_capped_with_deadlines(
                                            &mut reader,
                                            FACETIME_BRIDGE_MAX_FRAME_BYTES,
                                            Some(DEFAULT_SOCKET_FRAME_TIMEOUT),
                                            Some(if persistent {
                                                PERSISTENT_IDLE_LIMIT
                                            } else {
                                                DEFAULT_SOCKET_IDLE_TIMEOUT
                                            }),
                                        ) {
                                            Ok(None) => return,
                                            Ok(Some(line)) => {
                                                let line = Zeroizing::new(line);
                                                let (maybe_id, parsed) =
                                                    parse_facetime_bridge_request(&line);
                                                let resp_line = match (maybe_id, parsed) {
                                                    (Some(req_id), Ok(req)) => {
                                                        let res = match session_ref.lock() {
                                                            Ok(mut guard) => {
                                                                let r = guard
                                                                    .handle_facetime_bridge_request(
                                                                        req,
                                                                    );
                                                                if let Err(e) =
                                                                    guard.flush_live_state()
                                                                {
                                                                    log::error!(
                                                                        "ratchet state not saved: {}",
                                                                        e.code()
                                                                    );
                                                                }
                                                                if let Ok(mut w) =
                                                                    ft_ready_ref.write()
                                                                {
                                                                    *w = guard
                                                                        .facetime_ready_event();
                                                                }
                                                                r
                                                            }
                                                            Err(_) => {
                                                                fault_ref
                                                                    .store(true, Ordering::SeqCst);
                                                                shutdown_ref.trigger();
                                                                ft_stop_ref.trigger();
                                                                Err(BridgeError::Io(
                                                                    "session lock poisoned".into(),
                                                                ))
                                                            }
                                                        };
                                                        waker_ref.wake();
                                                        match res {
                                                            Ok(val) => {
                                                                encode_facetime_response_ok(
                                                                    req_id, val,
                                                                )
                                                            }
                                                            Err(err) => {
                                                                encode_facetime_response_err(
                                                                    Some(req_id),
                                                                    &err,
                                                                )
                                                            }
                                                        }
                                                    }
                                                    (None, Ok(_)) => encode_facetime_response_err(
                                                        None,
                                                        &BridgeError::MissingField("id".into()),
                                                    ),
                                                    (id, Err(err)) => {
                                                        encode_facetime_response_err(id, &err)
                                                    }
                                                };
                                                if let Ok(out) = resp_line {
                                                    let Ok(mut w) = writer.lock() else { return };
                                                    if write_frame_capped_with_limit(
                                                        &mut *w,
                                                        &out,
                                                        FACETIME_BRIDGE_MAX_FRAME_BYTES,
                                                    )
                                                    .is_err()
                                                    {
                                                        return;
                                                    }
                                                }
                                            }
                                            Err(BridgeError::Disconnected(_))
                                            | Err(BridgeError::Io(_)) => return,
                                            Err(err) => {
                                                let Ok(out) =
                                                    encode_facetime_response_err(None, &err)
                                                else {
                                                    return;
                                                };
                                                let Ok(mut w) = writer.lock() else { return };
                                                if write_frame_capped_with_limit(
                                                    &mut *w,
                                                    &out,
                                                    FACETIME_BRIDGE_MAX_FRAME_BYTES,
                                                )
                                                .is_err()
                                                {
                                                    return;
                                                }
                                            }
                                        }
                                    }
                                });
                            });
                        }
                    });
                });
            }

            if proactive_push {
                let finished = || {
                    shutdown.is_set()
                        || fatal_fault.load(Ordering::Acquire)
                        || (!accepting.load(Ordering::Acquire)
                            && active_clients.load(Ordering::Acquire) == 0
                            && active_ft_clients.load(Ordering::Acquire) == 0)
                };
                let (session_ref, hub_ref, ready_ref) = (&session_mutex, &event_hub, &ready_cache);
                let (ft_hub_ref, ft_ready_ref) = (&ft_hub, &ft_ready_cache);
                let (waker_ref, stop_ref, fault_ref) = (&waker, &shutdown, &fatal_fault);
                scope.spawn(move || {
                    // M-3: If the pump thread unwinds on a panic, immediately flag a
                    // fatal fault and trigger server shutdown so the supervisor restarts
                    // the bridge instead of hanging forever with a poisoned mutex.
                    struct PumpPanicGuard<'a>(
                        &'a std::sync::atomic::AtomicBool,
                        &'a ShutdownSignal,
                        &'a ClientEventHub,
                        &'a FaceTimeEventHub,
                    );
                    impl Drop for PumpPanicGuard<'_> {
                        fn drop(&mut self) {
                            if std::thread::panicking() {
                                log::error!(
                                    "bridge pump thread panicked; initiating clean restart exit"
                                );
                                self.0.store(true, Ordering::SeqCst);
                                self.1.trigger();
                                self.2.close_all();
                                self.3.close_all();
                            }
                        }
                    }
                    let _panic_guard = PumpPanicGuard(fault_ref, stop_ref, hub_ref, ft_hub_ref);
                    run_event_pump(PumpContext {
                        lock: &|| match session_ref.lock() {
                            Ok(g) => Some(g),
                            Err(_) => {
                                log::error!(
                                    "session mutex poisoned in pump thread; initiating clean restart exit"
                                );
                                fault_ref.store(true, Ordering::SeqCst);
                                stop_ref.trigger();
                                hub_ref.close_all();
                                ft_hub_ref.close_all();
                                None
                            }
                        },
                        finished: &finished,
                        has_clients: &|| hub_ref.has_clients() || ft_hub_ref.has_clients(),
                        broadcast: &|events: &[BridgeEvent]| hub_ref.broadcast(events),
                        broadcast_facetime: &|events: &[FaceTimeBridgeEvent]| {
                            ft_hub_ref.broadcast(events)
                        },
                        set_ready: &|ready: BridgeEvent| {
                            if let Ok(mut w) = ready_ref.write() {
                                *w = ready;
                            }
                        },
                        set_facetime_ready: &|ready: FaceTimeBridgeEvent| {
                            if let Ok(mut w) = ft_ready_ref.write() {
                                *w = ready;
                            }
                        },
                        waker: waker_ref,
                        shutdown: stop_ref,
                    });
                });
            }

            let mut accepted = 0usize;
            loop {
                if let Some(limit) = max_connections {
                    if accepted >= limit {
                        return Ok(());
                    }
                }
                let stream = match listener.accept_verified_until(shutdown.poll_handle()) {
                    Ok(Some(s)) => s,
                    Ok(None) => {
                        event_hub.close_all();
                        waker.wake();
                        return Ok(());
                    }
                    Err(BridgeError::SecurityViolation(_)) => {
                        // Reject unauthorized peer UID cleanly and keep listening.
                        continue;
                    }
                    Err(err) => {
                        event_hub.close_all();
                        return Err(err);
                    }
                };

                // Atomically reserve a concurrency slot up to MAX_CONCURRENT_SOCKET_CLIENTS.
                let mut reserved = false;
                let mut cur = active_clients.load(Ordering::Acquire);
                while cur < MAX_CONCURRENT_SOCKET_CLIENTS {
                    match active_clients.compare_exchange_weak(
                        cur,
                        cur + 1,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => {
                            reserved = true;
                            break;
                        }
                        Err(actual) => cur = actual,
                    }
                }
                if !reserved {
                    let mut writer = stream;
                    // Strictly non-blocking best-effort rejection so accept thread never stalls.
                    let _ = writer.set_nonblocking(true);
                    if let Ok(err_frame) = BridgeResponse::from_error(
                        None,
                        &BridgeError::Protocol("maximum concurrent socket clients reached".into()),
                    )
                    .encode_ndjson()
                    {
                        let _ = write_frame_capped(&mut writer, &err_frame);
                    }
                    continue;
                }

                accepted = accepted.saturating_add(1);
                let client_id = next_client_id.fetch_add(1, Ordering::Relaxed);
                let session_ref = &session_mutex;
                let ready_ref = &ready_cache;
                let hub_ref = &event_hub;
                let active_ref = &active_clients;
                let waker_ref = &waker;
                let shutdown_ref = &shutdown;
                let fault_ref = &fatal_fault;

                scope.spawn(move || {
                    let _slot_guard = ActiveClientGuard {
                        counter: active_ref,
                        hub: hub_ref,
                        client_id,
                    };
                    let (Ok(writer), Ok(closer)) = (stream.try_clone(), stream.try_clone()) else {
                        return;
                    };
                    let writer = Mutex::new(writer);
                    // One lock per batch, so a pushed event can never split a reply.
                    let send = |frames: &[BridgeOutbound]| -> BridgeResult<()> {
                        let mut w = writer
                            .lock()
                            .map_err(|_| BridgeError::Io("client writer poisoned".into()))?;
                        write_outbound_batch(&mut *w, frames)
                    };
                    let mut reader = BufReader::new(stream);

                    let ready_line = {
                        let Ok(rguard) = ready_ref.read() else {
                            return;
                        };
                        match rguard.encode_ndjson() {
                            Ok(line) => line,
                            Err(_) => return,
                        }
                    };
                    {
                        let Ok(mut w) = writer.lock() else { return };
                        if write_frame_capped(&mut *w, &ready_line).is_err() {
                            return;
                        }
                    }
                    let Some(inbox) = hub_ref.register(client_id, closer) else {
                        return;
                    };
                    // The connection state may have moved on before this client was
                    // registered for pushes; send the greeting again if so.
                    let newer = match ready_ref.read() {
                        Ok(r) => r.encode_ndjson().ok().filter(|l| *l != ready_line),
                        Err(_) => None,
                    };
                    if let Some(line) = newer {
                        let Ok(mut w) = writer.lock() else { return };
                        if write_frame_capped(&mut *w, &line).is_err() {
                            hub_ref.unregister(client_id);
                            return;
                        }
                    }
                    waker_ref.wake();

                    // Deliver events the moment they are broadcast, without a poll.
                    let push_loop = || {
                        let _wake_on_exit = WakeOnDrop(waker_ref);
                        loop {
                            let batch: Vec<BridgeOutbound> = {
                                let Ok(mut st) = inbox.0.lock() else { return };
                                while st.queue.is_empty() && !st.closed && !st.overflowed {
                                    let Ok(next) = inbox.1.wait(st) else { return };
                                    st = next;
                                }
                                if st.closed {
                                    return;
                                }
                                if st.overflowed {
                                    break;
                                }
                                st.approx_bytes = 0;
                                st.queue
                                    .drain(..)
                                    .map(|(e, _)| BridgeOutbound::Event(e))
                                    .collect()
                            };
                            let visible: Vec<BridgeOutbound> = batch
                                .into_iter()
                                .filter(|f| mode == WorkerMode::Full || f.is_core_ui_compatible())
                                .collect();
                            if send(&visible).is_err() {
                                hub_ref.retain_undelivered(visible.iter().filter_map(|f| match f {
                                    BridgeOutbound::Event(e) => Some(e),
                                    _ => None,
                                }));
                                break;
                            }
                        }
                        // A client that cannot take events must reconnect and resync.
                        if let Ok(w) = writer.lock() {
                            let _ = w.shutdown(std::net::Shutdown::Both);
                        }
                    };

                    std::thread::scope(|client_scope| {
                    if proactive_push {
                        client_scope.spawn(push_loop);
                    }
                    // Ends the push loop on every return path below.
                    let _close_inbox = CallOnDrop(|| hub_ref.unregister(client_id));

                    let conn_deadline = Instant::now() + MAX_CLIENT_LIFETIME;
                    loop {
                        if shutdown_ref.is_set() || (!persistent && Instant::now() >= conn_deadline) {
                            return;
                        }
                        match read_frame_capped_with_deadlines(
                            &mut reader,
                            BRIDGE_MAX_FRAME_BYTES,
                            Some(DEFAULT_SOCKET_FRAME_TIMEOUT),
                            Some(if persistent {
                                PERSISTENT_IDLE_LIMIT
                            } else {
                                DEFAULT_SOCKET_IDLE_TIMEOUT
                            }),
                        ) {
                            Ok(None) => return,
                            Ok(Some(line)) => {
                                let line = Zeroizing::new(line);
                                // Parse & validate JSON COMPLETELY outside `session_mutex`.
                                let (maybe_id, parsed) = parse_bridge_request_with_id(&line);
                                let req = match parsed {
                                    Ok(r) => r,
                                    Err(err) => {
                                        let out = vec![BridgeOutbound::Response(
                                            BridgeResponse::from_error(maybe_id, &err),
                                        )];
                                        if send(&out).is_err() {
                                            return;
                                        }
                                        continue;
                                    }
                                };

                                let outbound: Vec<BridgeOutbound> = match req {
                                    // Per-client inbox polling: zero event theft & unlocked Condvar wait.
                                    BridgeRequest::PollEvents {
                                        request_id,
                                        timeout_ms,
                                    } => {
                                        let deadline = Instant::now()
                                            + Duration::from_millis(
                                                timeout_ms.min(SOCKET_SERVER_MAX_POLL_MS),
                                            );
                                        let mut client_events: Vec<BridgeEvent> = Vec::new();
                                        let mut poll_err: Option<BridgeError> = None;

                                        loop {
                                            // 1. Drain any events already in THIS client's inbox (unlocked!).
                                            match inbox.0.lock() {
                                                Ok(mut st) => {
                                                    if st.overflowed {
                                                        poll_err = Some(BridgeError::Protocol(
                                                            "client event inbox overflowed; critical unacked event dropped".into(),
                                                        ));
                                                        break;
                                                    }
                                                    client_events.extend(st.queue.drain(..).map(|(e, _)| e));
                                                    st.approx_bytes = 0;
                                                }
                                                Err(_) => {
                                                    poll_err = Some(BridgeError::Protocol(
                                                        "client event inbox mutex poisoned".into(),
                                                    ));
                                                    break;
                                                }
                                            }
                                            if !client_events.is_empty() {
                                                break;
                                            }

                                            // 2. Opportunistically pump courier with a tiny 1ms slice
                                            //    and broadcast to ALL registered clients.
                                            match session_ref.try_lock() {
                                                // The pump owns the courier in push mode.
                                                _ if proactive_push => {}
                                                Ok(mut guard) => {
                                                    match guard
                                                        .poll_events(SOCKET_SERVER_COURIER_SLICE_MS)
                                                    {
                                                        Ok(polled) => {
                                                            drop(guard);
                                                            if !polled.is_empty() {
                                                                hub_ref.broadcast(&polled);
                                                            }
                                                        }
                                                        Err(err) => {
                                                            drop(guard);
                                                            poll_err = Some(err);
                                                            break;
                                                        }
                                                    }
                                                }
                                                Err(std::sync::TryLockError::WouldBlock) => {}
                                                Err(std::sync::TryLockError::Poisoned(_)) => {
                                                    fault_ref.store(true, Ordering::SeqCst);
                                                    shutdown_ref.trigger();
                                                    hub_ref.close_all();
                                                    waker_ref.wake();
                                                    poll_err = Some(BridgeError::Protocol(
                                                        "session mutex poisoned".into(),
                                                    ));
                                                    break;
                                                }
                                            }

                                            // 3. Re-check own inbox after pump.
                                            match inbox.0.lock() {
                                                Ok(mut st) => {
                                                    if st.overflowed {
                                                        poll_err = Some(BridgeError::Protocol(
                                                            "client event inbox overflowed; critical unacked event dropped".into(),
                                                        ));
                                                        break;
                                                    }
                                                    client_events.extend(st.queue.drain(..).map(|(e, _)| e));
                                                    st.approx_bytes = 0;
                                                }
                                                Err(_) => {
                                                    poll_err = Some(BridgeError::Protocol(
                                                        "client event inbox mutex poisoned".into(),
                                                    ));
                                                    break;
                                                }
                                            }
                                            if !client_events.is_empty() {
                                                break;
                                            }

                                            let now = Instant::now();
                                            if now >= deadline {
                                                break;
                                            }
                                            let slice = (deadline - now)
                                                .min(Duration::from_millis(10));
                                            match inbox.0.lock() {
                                                Ok(st) => {
                                                    if st.overflowed {
                                                        poll_err = Some(BridgeError::Protocol(
                                                            "client event inbox overflowed; critical unacked event dropped".into(),
                                                        ));
                                                        break;
                                                    }
                                                    if st.queue.is_empty() {
                                                        let _ = inbox.1.wait_timeout(st, slice);
                                                    }
                                                }
                                                Err(_) => {
                                                    poll_err = Some(BridgeError::Protocol(
                                                        "client event inbox mutex poisoned".into(),
                                                    ));
                                                    break;
                                                }
                                            }
                                        }

                                        if let Some(err) = poll_err {
                                            vec![BridgeOutbound::Response(
                                                BridgeResponse::from_error(Some(request_id), &err),
                                            )]
                                        } else {
                                            let filtered: Vec<BridgeOutbound> = client_events
                                                .into_iter()
                                                .map(BridgeOutbound::Event)
                                                .filter(|f| {
                                                    mode == WorkerMode::Full
                                                        || f.is_core_ui_compatible()
                                                })
                                                .collect();
                                            let drained = filtered.len();
                                            let mut frames = filtered;
                                            frames.push(BridgeOutbound::Response(
                                                BridgeResponse::ok(
                                                    request_id,
                                                    json!({ "drained": drained }),
                                                ),
                                            ));
                                            frames
                                        }
                                    }

                                    // Two-phase MMCS download: blocking HTTPS transfer runs UNLOCKED!
                                    BridgeRequest::MmcsDownload {
                                        request_id,
                                        mmcs_url,
                                        mmcs_owner,
                                        signature_hex,
                                        key_handle,
                                        expected_size,
                                        ciphertext_b64,
                                    } => {
                                        let res: BridgeResult<Vec<BridgeOutbound>> = (|| {
                                            if signature_hex.trim().is_empty() {
                                                return Err(BridgeError::SecurityViolation(
                                                    "mmcs_download requires non-empty signature_hex"
                                                        .into(),
                                                ));
                                            }
                                            let sig =
                                                hex::decode(signature_hex.trim()).map_err(|e| {
                                                    BridgeError::InvalidFieldValue(format!(
                                                        "signature_hex: {e}"
                                                    ))
                                                })?;
                                            let ct_override = match ciphertext_b64 {
                                                Some(b64) => {
                                                    Some(decode_b64(&b64, "ciphertext_b64")?)
                                                }
                                                None => None,
                                            };
                                            let plan = {
                                                let mut guard = session_ref.lock().map_err(|_| {
                                                    fault_ref.store(true, Ordering::SeqCst);
                                                    shutdown_ref.trigger();
                                                    hub_ref.close_all();
                                                    waker_ref.wake();
                                                    BridgeError::Io("session lock poisoned".into())
                                                })?;
                                                guard.prepare_mmcs_download(
                                                    &mmcs_url,
                                                    &mmcs_owner,
                                                    &sig,
                                                    &key_handle,
                                                    expected_size,
                                                    ct_override,
                                                )?
                                            };
                                            // Execute HTTPS transfer / decryption completely unlocked.
                                            let pt = BridgeSession::finalize_mmcs_download(plan)?;
                                            let pt_b64 = Zeroizing::new(
                                                base64::engine::general_purpose::STANDARD
                                                    .encode(&*pt),
                                            );
                                            Ok(vec![BridgeOutbound::Response(BridgeResponse::ok(
                                                request_id,
                                                json!({
                                                    "plaintext_size": pt.len(),
                                                    "plaintext_b64": pt_b64.as_str(),
                                                }),
                                            ))])
                                        })();
                                        match res {
                                            Ok(frames) => frames,
                                            Err(err) => vec![BridgeOutbound::Response(
                                                BridgeResponse::from_error(Some(request_id), &err),
                                            )],
                                        }
                                    }

                                    // Two-phase auth: blocking Apple GSA / 2FA / IDS calls run UNLOCKED!
                                    BridgeRequest::AuthSignIn {
                                        request_id,
                                        apple_id,
                                        password,
                                    } => execute_unlocked_auth(
                                        session_ref,
                                        ready_ref,
                                        waker_ref,
                                        shutdown_ref,
                                        fault_ref,
                                        || hub_ref.close_all(),
                                        request_id,
                                        move |s| s.prepare_auth_sign_in(apple_id, password),
                                    ),
                                    BridgeRequest::AuthSubmit2fa { request_id, code } => {
                                        execute_unlocked_auth(
                                            session_ref,
                                            ready_ref,
                                            waker_ref,
                                            shutdown_ref,
                                            fault_ref,
                                            || hub_ref.close_all(),
                                            request_id,
                                            move |s| s.prepare_auth_submit_2fa(code),
                                        )
                                    }
                                    BridgeRequest::AuthSetDefaultHandle {
                                        request_id,
                                        handle,
                                    } => execute_unlocked_auth(
                                        session_ref,
                                        ready_ref,
                                        waker_ref,
                                        shutdown_ref,
                                        fault_ref,
                                        || hub_ref.close_all(),
                                        request_id,
                                        move |s| s.prepare_auth_set_default_handle(handle),
                                    ),

                                    other_req => {
                                        let req_id = other_req.request_id();
                                        let raw_out = {
                                            let mut guard = match session_ref.lock() {
                                                Ok(g) => g,
                                                Err(_) => {
                                                    // M-3: Exit cleanly (non-zero) on poisoned lock
                                                    // so the supervisor restarts the bridge.
                                                    log::error!(
                                                        "session lock poisoned; triggering bridge shutdown for supervisor restart"
                                                    );
                                                    fault_ref.store(true, Ordering::SeqCst);
                                                    shutdown_ref.trigger();
                                                    hub_ref.close_all();
                                                    waker_ref.wake();
                                                    let err = BridgeError::Io(
                                                        "session lock poisoned".into(),
                                                    );
                                                    let out = vec![BridgeOutbound::Response(
                                                        BridgeResponse::from_error(
                                                            Some(req_id),
                                                            &err,
                                                        ),
                                                    )];
                                                    let _ = send(&out);
                                                    return;
                                                }
                                            };
                                            let res = match dispatch_request(
                                                &mut guard,
                                                other_req,
                                                mode,
                                                Some(SOCKET_SERVER_COURIER_SLICE_MS),
                                            ) {
                                                Ok(frames) => frames,
                                                Err(err) => vec![BridgeOutbound::Response(
                                                    BridgeResponse::from_error(Some(req_id), &err),
                                                )],
                                            };
                                            // Never acknowledge a send whose ratchet step is not on disk.
                                            if let Err(e) = guard.flush_live_state() {
                                                log::error!("ratchet state not saved: {}", e.code());
                                            }
                                            // Refresh cached EngineReady snapshot whenever session state updates.
                                            if let Ok(mut wguard) = ready_ref.write() {
                                                *wguard = guard.engine_ready_event();
                                            }
                                            res
                                        };
                                        waker_ref.wake();
                                        match mode {
                                            WorkerMode::Full => raw_out,
                                            WorkerMode::CoreUi => raw_out
                                                .into_iter()
                                                .filter(BridgeOutbound::is_core_ui_compatible)
                                                .collect(),
                                        }
                                    }
                                };

                                if send(&outbound).is_err() {
                                    return;
                                }
                            }
                            Err(BridgeError::Disconnected(_)) | Err(BridgeError::Io(_)) => return,
                            Err(err) => {
                                let Ok(resp) = BridgeResponse::from_error(None, &err).encode_ndjson()
                                else {
                                    return;
                                };
                                let Ok(mut w) = writer.lock() else { return };
                                if write_frame_capped(&mut *w, &resp).is_err() {
                                    return;
                                }
                            }
                        }
                    }
                    });
                });
            }
        });
        if fatal_fault.load(Ordering::Acquire) {
            drop(ft_listener);
            drop(listener);
            if self.session.is_live_configured() {
                let _ = self.session.shutdown_live();
            }
            return Err(BridgeError::Io(
                "bridge fatal fault (pump panic or poisoned session lock); exiting for restart"
                    .into(),
            ));
        }
        let saved = self.session.flush_live_state();
        drop(ft_listener);
        drop(listener);
        if self.session.is_live_configured() {
            self.session.shutdown_live()?;
        }
        served.and(saved.map(|_| ()))
    }
}

/// Behaviour of [`BridgeWorker::serve`].
#[cfg(unix)]
#[derive(Default)]
pub struct ServerOptions {
    /// Stop accepting after this many clients (tests and one-shot runs).
    pub max_connections: Option<usize>,
    /// Keep idle same-user clients connected indefinitely.
    pub persistent: bool,
    /// Write events to clients as they happen instead of waiting for `poll_events`,
    /// and run the live connection pump.
    pub proactive_push: bool,
    pub shutdown: Option<ShutdownSignal>,
    /// Optional dedicated mode-`0600` `SO_PEERCRED`-verified Unix socket path for
    /// isolated FaceTime signaling (kept completely separate from messaging clients).
    pub facetime_socket: Option<std::path::PathBuf>,
}

/// A one-way "please stop" flag that can also be waited on with `poll(2)`.
#[cfg(unix)]
#[derive(Clone)]
pub struct ShutdownSignal {
    flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    rx: std::sync::Arc<std::os::unix::net::UnixStream>,
    tx: std::sync::Arc<std::os::unix::net::UnixStream>,
}

#[cfg(unix)]
impl ShutdownSignal {
    /// A signal that only [`Self::trigger`] can set.
    pub fn manual() -> BridgeResult<Self> {
        let (rx, tx) = std::os::unix::net::UnixStream::pair()?;
        tx.set_nonblocking(true)?;
        Ok(Self {
            flag: Default::default(),
            rx: std::sync::Arc::new(rx),
            tx: std::sync::Arc::new(tx),
        })
    }

    /// A signal set by `SIGTERM` or `SIGINT`.
    pub fn from_termination_signals() -> BridgeResult<Self> {
        use signal_hook::consts::{SIGINT, SIGTERM};
        let s = Self::manual()?;
        for sig in [SIGTERM, SIGINT] {
            signal_hook::flag::register(sig, std::sync::Arc::clone(&s.flag))?;
            signal_hook::low_level::pipe::register(sig, s.tx.try_clone()?)?;
        }
        Ok(s)
    }

    pub fn trigger(&self) {
        self.flag.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = (&*self.tx).write(&[1]);
    }

    pub fn is_set(&self) -> bool {
        self.flag.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Readable from the moment the signal is set (never drained).
    fn poll_handle(&self) -> &std::os::unix::net::UnixStream {
        &self.rx
    }
}

#[cfg(unix)]
struct CallOnDrop<F: Fn()>(F);
#[cfg(unix)]
impl<F: Fn()> Drop for CallOnDrop<F> {
    fn drop(&mut self) {
        (self.0)();
    }
}

#[cfg(unix)]
struct WakeOnDrop<'a>(&'a PumpWaker);
#[cfg(unix)]
impl Drop for WakeOnDrop<'_> {
    fn drop(&mut self) {
        self.0.wake();
    }
}

/// Interrupts the pump's wait when a client connects or a request finished.
#[cfg(unix)]
struct PumpWaker {
    rx: std::os::unix::net::UnixStream,
    tx: std::os::unix::net::UnixStream,
}

#[cfg(unix)]
impl PumpWaker {
    fn new() -> BridgeResult<Self> {
        let (rx, tx) = std::os::unix::net::UnixStream::pair()?;
        rx.set_nonblocking(true)?;
        tx.set_nonblocking(true)?;
        Ok(Self { rx, tx })
    }

    fn wake(&self) {
        // A full pipe already guarantees a wakeup.
        let _ = (&self.tx).write(&[1]);
    }

    /// Wait for a wakeup, shutdown, `socket` input, or `timeout`. Returns whether
    /// `socket` is readable.
    fn wait(
        &self,
        socket: Option<&rustix::fd::OwnedFd>,
        shutdown: &ShutdownSignal,
        timeout: std::time::Duration,
    ) -> bool {
        use rustix::event::{poll, PollFd, PollFlags, Timespec};
        use std::io::Read as _;
        let mut fds = vec![
            PollFd::new(&self.rx, PollFlags::IN),
            PollFd::new(shutdown.poll_handle(), PollFlags::IN),
        ];
        if let Some(fd) = socket {
            fds.push(PollFd::new(fd, PollFlags::IN));
        }
        let ts = Timespec {
            tv_sec: timeout.as_secs().min(3_600) as i64,
            tv_nsec: i64::from(timeout.subsec_nanos()),
        };
        if poll(&mut fds, Some(&ts)).is_err() {
            return false;
        }
        let readable = fds.get(2).is_some_and(|f| !f.revents().is_empty());
        if !fds[0].revents().is_empty() {
            let mut sink = [0u8; 256];
            while matches!((&self.rx).read(&mut sink), Ok(n) if n > 0) {}
        }
        readable
    }
}

#[cfg(unix)]
struct PumpContext<'a, 's> {
    lock: &'a (dyn Fn() -> Option<std::sync::MutexGuard<'a, &'s mut BridgeSession>> + Sync),
    finished: &'a (dyn Fn() -> bool + Sync),
    has_clients: &'a (dyn Fn() -> bool + Sync),
    broadcast: &'a (dyn Fn(&[BridgeEvent]) + Sync),
    broadcast_facetime: &'a (dyn Fn(&[FaceTimeBridgeEvent]) + Sync),
    set_ready: &'a (dyn Fn(BridgeEvent) + Sync),
    set_facetime_ready: &'a (dyn Fn(FaceTimeBridgeEvent) + Sync),
    waker: &'a PumpWaker,
    shutdown: &'a ShutdownSignal,
}

/// Longest wait between liveness and suspend checks.
#[cfg(unix)]
const PUMP_IDLE_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
/// How long one read burst may hold the session once data is available.
#[cfg(unix)]
const PUMP_READ_SLICE: std::time::Duration = std::time::Duration::from_millis(40);
/// Slice used when the courier socket cannot be waited on directly.
#[cfg(unix)]
const PUMP_FALLBACK_SLICE: std::time::Duration = std::time::Duration::from_millis(200);
/// Bounded number of concurrent off-pump HTTPS attachment download workers so
/// large media transfers never stall APNs message reads, keepalives, or reconnects.
#[cfg(unix)]
const MAX_CONCURRENT_ATTACHMENT_FETCHES: usize = 3;

#[cfg(unix)]
fn publish_pump_events(
    ctx: &PumpContext<'_, '_>,
    guard: &mut BridgeSession,
) -> (Vec<BridgeEvent>, Vec<FaceTimeBridgeEvent>) {
    let events = guard.take_queued_events();
    let ft_events = guard.take_facetime_events();
    if !events.is_empty() || !ft_events.is_empty() {
        (ctx.set_ready)(guard.engine_ready_event());
        (ctx.set_facetime_ready)(guard.facetime_ready_event());
    }
    (events, ft_events)
}

/// Duplicate one of this process's own descriptors without `unsafe`.
#[cfg(target_os = "linux")]
fn duplicate_own_fd(fd: std::os::fd::RawFd) -> Option<rustix::fd::OwnedFd> {
    use rustix::process::{getpid, pidfd_getfd, pidfd_open, PidfdFlags, PidfdGetfdFlags};
    let me = pidfd_open(getpid(), PidfdFlags::empty()).ok()?;
    pidfd_getfd(me, fd, PidfdGetfdFlags::empty()).ok()
}
#[cfg(all(unix, not(target_os = "linux")))]
fn duplicate_own_fd(_fd: std::os::fd::RawFd) -> Option<rustix::fd::OwnedFd> {
    None
}

/// Background loop owning the live connection: connects with backoff, reads APNs,
/// hands events to clients, then does the slower follow-up work.
///
/// Nothing is read from APNs while no client is connected. Apple keeps unread
/// messages, whereas one read with nobody to store it would be lost.
#[cfg(unix)]
fn run_event_pump(ctx: PumpContext<'_, '_>) {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    let active_fetches = AtomicUsize::new(0);
    let active_registration = AtomicBool::new(false);

    std::thread::scope(|pump_scope| {
        let mut socket: Option<(u64, rustix::fd::OwnedFd)> = None;
        let mut wake_detector = crate::live_courier::SleepWakeDetector::new();
        let mut attempt = 0u32;
        let mut next_attempt = Instant::now();

        let ctx_ref = &ctx;
        let active_fetches_ref = &active_fetches;
        let active_reg_ref = &active_registration;

        // Run blocking HTTPS attachment downloads (V1 MMCS + CloudKit fallback) off the
        // APNs pump thread so incoming texts, keepalives, and reconnects are never stalled.
        let spawn_fetch = |job: crate::session::live::AttachmentFetch| {
            let (msg_guid, attachment_guid) = job.guids();
            active_fetches_ref.fetch_add(1, Ordering::AcqRel);
            let res = std::thread::Builder::new()
                .name("encl-att-fetch".into())
                .spawn_scoped(pump_scope, move || {
                    let _done = CallOnDrop(|| {
                        active_fetches_ref.fetch_sub(1, Ordering::AcqRel);
                        ctx_ref.waker.wake();
                    });
                    let (ev, retry_entry) = job.run();
                    if let Some((key, entry)) = retry_entry {
                        if let Some(mut guard) = (ctx_ref.lock)() {
                            guard.restore_vault_entry(key, entry);
                        }
                    }
                    (ctx_ref.broadcast)(&[ev]);
                });
            if let Err(err) = res {
                active_fetches_ref.fetch_sub(1, Ordering::AcqRel);
                log::error!("failed to spawn attachment fetch worker: {err}");
                (ctx_ref.broadcast)(&[BridgeEvent::AttachmentDownloaded {
                    msg_guid,
                    attachment_guid,
                    ok: false,
                    file_name: String::new(),
                }]);
                ctx_ref.waker.wake();
            }
        };

        // Run blocking HTTPS IDS re-registration off the APNs pump thread as well.
        let spawn_registration = |plan: crate::session::live::RegistrationPlan| {
            if active_reg_ref
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return;
            }
            let res = std::thread::Builder::new()
                .name("encl-ids-rereg".into())
                .spawn_scoped(pump_scope, move || {
                    let _done = CallOnDrop(|| {
                        active_reg_ref.store(false, Ordering::Release);
                        ctx_ref.waker.wake();
                    });
                    let outcome = plan.run();
                    if let Some(mut guard) = (ctx_ref.lock)() {
                        guard.finish_registration(outcome);
                        let (events, ft_events) = publish_pump_events(ctx_ref, &mut guard);
                        drop(guard);
                        (ctx_ref.broadcast)(&events);
                        (ctx_ref.broadcast_facetime)(&ft_events);
                    }
                });
            if let Err(err) = res {
                active_reg_ref.store(false, Ordering::Release);
                log::error!("failed to spawn IDS re-registration worker: {err}");
            }
        };

        while !(ctx.finished)() {
            if !(ctx.has_clients)() {
                ctx.waker.wait(None, ctx.shutdown, PUMP_IDLE_WAIT);
                continue;
            }

            // 1. Establish the connection if needed, without blocking requests.
            let Some(mut guard) = (ctx.lock)() else {
                return;
            };
            if !guard.is_live_configured() {
                let (events, ft_events) = publish_pump_events(&ctx, &mut guard);
                let mut jobs = Vec::new();
                while active_fetches.load(Ordering::Acquire) + jobs.len()
                    < MAX_CONCURRENT_ATTACHMENT_FETCHES
                {
                    let Some(job) = guard.next_attachment_fetch() else {
                        break;
                    };
                    jobs.push(job);
                }
                drop(guard);
                (ctx.broadcast)(&events);
                (ctx.broadcast_facetime)(&ft_events);
                for job in jobs {
                    spawn_fetch(job);
                }
                // Wait for new events, client requests, or worker completions (which wake `ctx.waker`).
                ctx.waker.wait(None, ctx.shutdown, PUMP_IDLE_WAIT);
                continue;
            }
            if wake_detector.check().is_some() {
                // The old connection did not survive suspend; do not wait for a timeout.
                guard.note_live_disconnect();
                attempt = 0;
                next_attempt = Instant::now();
            }
            if let Some(plan) = guard.live_connect_plan() {
                let (events, ft_events) = publish_pump_events(&ctx, &mut guard);
                let mut jobs = Vec::new();
                while active_fetches.load(Ordering::Acquire) + jobs.len()
                    < MAX_CONCURRENT_ATTACHMENT_FETCHES
                {
                    let Some(job) = guard.next_attachment_fetch() else {
                        break;
                    };
                    jobs.push(job);
                }
                drop(guard);
                (ctx.broadcast)(&events);
                (ctx.broadcast_facetime)(&ft_events);
                for job in jobs {
                    spawn_fetch(job);
                }
                // Never stall APNs reconnection behind off-courier attachment downloads.
                socket = None;
                let now = Instant::now();
                if now < next_attempt {
                    let wait = (next_attempt - now).min(PUMP_IDLE_WAIT);
                    ctx.waker.wait(None, ctx.shutdown, wait);
                    continue;
                }
                let outcome = plan.run();
                let Some(mut guard) = (ctx.lock)() else {
                    return;
                };
                match outcome {
                    Ok(done) => {
                        guard.complete_live_connect(done);
                        attempt = 0;
                    }
                    Err(err) => {
                        guard.note_live_connect_failure(&err);
                        next_attempt =
                            Instant::now() + Duration::from_secs((2u64 << attempt.min(4)).min(30));
                        attempt = attempt.saturating_add(1);
                    }
                }
                let (events, ft_events) = publish_pump_events(&ctx, &mut guard);
                drop(guard);
                (ctx.broadcast)(&events);
                (ctx.broadcast_facetime)(&ft_events);
                continue;
            }

            // 2. Wait for data with the session unlocked, then read it in one burst.
            let current = guard.live_socket();
            let backlog = guard.has_pending_live_input();
            drop(guard);
            if let Some((generation, fd)) = current {
                if socket.as_ref().map(|(g, _)| *g) != Some(generation) {
                    socket = duplicate_own_fd(fd).map(|dup| (generation, dup));
                }
            }
            let slice = match &socket {
                _ if backlog => PUMP_READ_SLICE,
                Some((_, fd)) => {
                    if ctx.waker.wait(Some(fd), ctx.shutdown, PUMP_IDLE_WAIT) {
                        PUMP_READ_SLICE
                    } else {
                        Duration::from_millis(1)
                    }
                }
                None => {
                    // Give waiting requests a chance to take the session.
                    std::thread::sleep(Duration::from_millis(5));
                    PUMP_FALLBACK_SLICE
                }
            };
            if (ctx.finished)() {
                return;
            }
            let Some(mut guard) = (ctx.lock)() else {
                return;
            };
            if let Err(e) = guard.poll_live(slice) {
                log::warn!(
                    "reading from iMessage failed ({}): {}",
                    e.code(),
                    e.safe_message()
                );
            }
            let (events, ft_events) = publish_pump_events(&ctx, &mut guard);
            let followups = guard.has_live_followups();
            let registration = if !active_registration.load(Ordering::Acquire) {
                guard.take_registration_plan()
            } else {
                None
            };
            let fetch = guard.has_queued_fetches();
            let pending_live = guard.has_pending_live_input();
            drop(guard);
            (ctx.broadcast)(&events);
            (ctx.broadcast_facetime)(&ft_events);

            // 3. Receipts, resends, registration, and downloads come after delivery.
            if followups {
                let Some(mut guard) = (ctx.lock)() else {
                    return;
                };
                if let Err(e) = guard.run_live_followups() {
                    log::warn!("follow-up traffic failed: {}", e.code());
                }
                if let Err(e) = guard.flush_live_state() {
                    log::error!("ratchet state not saved: {}", e.code());
                }
            }
            if let Some(plan) = registration {
                spawn_registration(plan);
            }
            if fetch
                && !pending_live
                && active_fetches.load(Ordering::Acquire) < MAX_CONCURRENT_ATTACHMENT_FETCHES
            {
                let Some(mut guard) = (ctx.lock)() else {
                    return;
                };
                if !guard.has_pending_live_input() {
                    let job = guard.next_attachment_fetch();
                    let (post_events, post_ft) = publish_pump_events(&ctx, &mut guard);
                    let more_live = guard.has_pending_live_input();
                    let more_fetches = guard.has_queued_fetches();
                    drop(guard);
                    (ctx.broadcast)(&post_events);
                    (ctx.broadcast_facetime)(&post_ft);
                    if let Some(job) = job {
                        spawn_fetch(job);
                        if more_live
                            || (more_fetches
                                && active_fetches.load(Ordering::Acquire)
                                    < MAX_CONCURRENT_ATTACHMENT_FETCHES)
                        {
                            ctx.waker.wake();
                        }
                    }
                }
            } else if pending_live {
                ctx.waker.wake();
            }
        }
    });
}

/// Write a batch of outbound frames enforcing `BRIDGE_MAX_FRAME_BYTES`.
///
/// Security invariants (no commit-then-ack / cursor-advance silent data loss):
/// 1. If ANY `BridgeEvent::IncomingWire` fails encoding or exceeds
///    `BRIDGE_MAX_FRAME_BYTES`, suppress any subsequent
///    `BridgeEvent::StorageBatchComplete` in the same batch and emit an
///    explicit error so `enclave-imagent` NEVER sends `c=160` (`flush_storage_ack`).
/// 2. If ANY `BridgeEvent::CloudKitRecordStaged` fails encoding or exceeds
///    `BRIDGE_MAX_FRAME_BYTES`, suppress subsequent `CloudKitRecordsStaged` AND
///    replace the trailing `Response::Ok` (which carries `next_token_b64`) with
///    an explicit error so the CloudKit zone cursor NEVER advances past a dropped record.
fn write_outbound_batch<W: Write>(writer: &mut W, frames: &[BridgeOutbound]) -> BridgeResult<()> {
    const MAX_BATCH_WRITE_TIME: std::time::Duration = std::time::Duration::from_secs(30);
    let batch_start = std::time::Instant::now();
    let mut dropped_incoming_wire = false;
    let mut dropped_cloudkit_record = false;
    for frame in frames {
        if batch_start.elapsed() > MAX_BATCH_WRITE_TIME {
            return Err(BridgeError::Io(
                "outbound batch write deadline exceeded".into(),
            ));
        }
        if dropped_incoming_wire
            && matches!(
                frame,
                BridgeOutbound::Event(BridgeEvent::StorageBatchComplete { .. })
            )
        {
            let err = BridgeError::Protocol(
                "suppressed storage_batch_complete after dropped/oversized incoming_wire".into(),
            );
            let err_line = BridgeResponse::from_error(frame.request_id(), &err).encode_ndjson()?;
            write_frame_capped(writer, &err_line)?;
            continue;
        }
        if dropped_cloudkit_record
            && matches!(
                frame,
                BridgeOutbound::Event(BridgeEvent::CloudKitRecordsStaged { .. })
                    | BridgeOutbound::Response(BridgeResponse::Ok { .. })
            )
        {
            let err = BridgeError::Protocol(
                "suppressed cloudkit cursor advance after dropped/oversized cloudkit_record_staged"
                    .into(),
            );
            let err_line = BridgeResponse::from_error(frame.request_id(), &err).encode_ndjson()?;
            write_frame_capped(writer, &err_line)?;
            continue;
        }
        let is_incoming_wire = matches!(
            frame,
            BridgeOutbound::Event(BridgeEvent::IncomingWire { .. })
        );
        let is_cloudkit_record = matches!(
            frame,
            BridgeOutbound::Event(BridgeEvent::CloudKitRecordStaged { .. })
        );
        match frame.encode_ndjson() {
            Ok(encoded) => match write_frame_capped(writer, &encoded) {
                Ok(()) => {}
                Err(err @ BridgeError::FrameTooLarge { .. }) => {
                    if is_incoming_wire {
                        dropped_incoming_wire = true;
                    }
                    if is_cloudkit_record {
                        dropped_cloudkit_record = true;
                    }
                    let err_line =
                        BridgeResponse::from_error(frame.request_id(), &err).encode_ndjson()?;
                    write_frame_capped(writer, &err_line)?;
                }
                Err(err) => return Err(err),
            },
            Err(err @ BridgeError::FrameTooLarge { .. }) => {
                if is_incoming_wire {
                    dropped_incoming_wire = true;
                }
                if is_cloudkit_record {
                    dropped_cloudkit_record = true;
                }
                let err_line =
                    BridgeResponse::from_error(frame.request_id(), &err).encode_ndjson()?;
                write_frame_capped(writer, &err_line)?;
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn handle_frame_on_session(
    session: &mut BridgeSession,
    mode: WorkerMode,
    raw_frame: &str,
    max_poll_ms: Option<u64>,
) -> Vec<BridgeOutbound> {
    let (maybe_id, parsed) = parse_bridge_request_with_id(raw_frame);
    let req = match parsed {
        Ok(r) => r,
        Err(err) => {
            return vec![BridgeOutbound::Response(BridgeResponse::from_error(
                maybe_id, &err,
            ))];
        }
    };
    let req_id = req.request_id();
    let raw_out = match dispatch_request(session, req, mode, max_poll_ms) {
        Ok(frames) => frames,
        Err(err) => vec![BridgeOutbound::Response(BridgeResponse::from_error(
            Some(req_id),
            &err,
        ))],
    };
    match mode {
        WorkerMode::Full => raw_out,
        WorkerMode::CoreUi => raw_out
            .into_iter()
            .filter(BridgeOutbound::is_core_ui_compatible)
            .collect(),
    }
}

fn dispatch_request(
    session: &mut BridgeSession,
    req: BridgeRequest,
    mode: WorkerMode,
    max_poll_ms: Option<u64>,
) -> BridgeResult<Vec<BridgeOutbound>> {
    let mut out = Vec::new();
    match req {
        // --- Core 9 `crypto_bridge.blood` commands ---
        BridgeRequest::SendMessage {
            request_id,
            chat_id,
            client_temp_guid,
            service,
            text,
            reply_to_guid,
            recipients,
            group_id,
            use_sender_key,
            notify_anyway,
        } => {
            let (ev, _meta) = session.send_message(
                request_id,
                &chat_id,
                &client_temp_guid,
                service,
                &text,
                reply_to_guid.as_deref(),
                &recipients,
                group_id.as_deref(),
                use_sender_key,
                notify_anyway,
            );
            out.push(BridgeOutbound::Event(ev));
        }
        BridgeRequest::SendAttachment {
            request_id,
            chat_id,
            client_temp_guid,
            service,
            file_path,
            caption,
            reply_to_guid,
            recipients,
            group_id,
        } => {
            let (att_ev, ev, _meta) = session.send_attachment(
                request_id,
                &chat_id,
                &client_temp_guid,
                service,
                &file_path,
                caption.as_deref(),
                reply_to_guid.as_deref(),
                &recipients,
                group_id.as_deref(),
            );
            if let Some(att) = att_ev {
                out.push(BridgeOutbound::Event(att));
            }
            out.push(BridgeOutbound::Event(ev));
        }
        BridgeRequest::SendAudioMessage {
            request_id,
            chat_id,
            client_temp_guid,
            service,
            audio_path,
            duration_ms,
            peaks,
            reply_to_guid,
            recipients,
            group_id,
        } => {
            let (att_ev, ev, _meta) = session.send_audio_message(
                request_id,
                &chat_id,
                &client_temp_guid,
                service,
                &audio_path,
                duration_ms,
                &peaks,
                reply_to_guid.as_deref(),
                &recipients,
                group_id.as_deref(),
            );
            if let Some(att) = att_ev {
                out.push(BridgeOutbound::Event(att));
            }
            out.push(BridgeOutbound::Event(ev));
        }
        BridgeRequest::ScheduleSendLater {
            request_id,
            chat_id,
            client_temp_guid,
            service,
            text,
            send_at_unix_s,
            recipients,
            group_id,
        } => {
            let (ev, _meta) = session.schedule_send_later(
                request_id,
                &chat_id,
                &client_temp_guid,
                service,
                &text,
                send_at_unix_s,
                &recipients,
                group_id.as_deref(),
            );
            out.push(BridgeOutbound::Event(ev));
        }
        BridgeRequest::EditMessage {
            request_id,
            chat_id,
            target_guid,
            new_text,
            part_index,
            recipients,
        } => {
            let (ev, _meta) = session.edit_message(
                request_id,
                &chat_id,
                &target_guid,
                &new_text,
                part_index,
                &recipients,
            );
            out.push(BridgeOutbound::Event(ev));
        }
        BridgeRequest::UnsendMessage {
            request_id,
            chat_id,
            target_guid,
            part_index,
            recipients,
        } => {
            let (ev, _meta) =
                session.unsend_message(request_id, &chat_id, &target_guid, part_index, &recipients);
            out.push(BridgeOutbound::Event(ev));
        }
        BridgeRequest::ToggleTapback {
            request_id,
            chat_id,
            target_guid,
            reaction_tag,
            enable,
            target_part,
            target_text,
            recipients,
            group_id,
            sticker,
        } => {
            let (ev, _meta) = session.toggle_tapback(
                request_id,
                &chat_id,
                &target_guid,
                &reaction_tag,
                enable,
                target_part,
                target_text.as_deref(),
                &recipients,
                group_id.as_deref(),
                sticker.as_ref(),
            );
            out.push(BridgeOutbound::Event(ev));
        }
        BridgeRequest::RetryMessage {
            request_id,
            chat_id,
            guid,
            fallback_to_sms,
            recipients,
            group_id,
            reply_to_guid,
            text,
        } => {
            let (ev, _meta) = session.retry_message(
                request_id,
                &chat_id,
                &guid,
                fallback_to_sms,
                &recipients,
                group_id.as_deref(),
                reply_to_guid.as_deref(),
                text.as_deref(),
            );
            out.push(BridgeOutbound::Event(ev));
        }
        BridgeRequest::QueryReachability {
            request_id,
            handle_uri,
        } => {
            let ev = session.query_reachability(request_id, &handle_uri);
            out.push(BridgeOutbound::Event(ev));
        }
        BridgeRequest::SetReadReceiptPolicy {
            request_id,
            chat_id,
            send_receipts,
        } => {
            session.set_read_receipt_policy(&chat_id, send_receipts)?;
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                json!({
                    "chat_id": chat_id,
                    "send_receipts": send_receipts,
                }),
            )));
        }
        BridgeRequest::VerifyContactKey {
            request_id,
            handle_uri,
            kt_gossip_b64,
        } => {
            let gossip_bytes = match kt_gossip_b64 {
                Some(b64) => Some(decode_b64(&b64, "kt_gossip_b64")?),
                None => None,
            };
            let ev = session.verify_contact_key(&handle_uri, gossip_bytes.as_deref())?;
            out.push(BridgeOutbound::Event(ev));
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                json!({ "handle_uri": handle_uri }),
            )));
        }

        // --- APNs / IDS Session Lifecycle ---
        BridgeRequest::SessionConnect {
            request_id,
            self_handle,
            state_dir,
        } => {
            let (ready, lifecycle) = session.connect(self_handle, state_dir)?;
            out.push(BridgeOutbound::Event(ready));
            out.push(BridgeOutbound::Event(lifecycle));
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                json!({
                    "connected": session.is_connected(),
                    "live_transport": session.has_live_transport(),
                    "self_handle": session.self_handle(),
                }),
            )));
        }
        BridgeRequest::SessionKeepalive { request_id } => {
            let snap = session.keepalive()?;
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                to_json_value_checked(&snap, "session_keepalive")?,
            )));
        }
        BridgeRequest::SessionHealthCheck {
            request_id,
            boottime_jump_ms,
        } => {
            let snap = session.health_check(boottime_jump_ms)?;
            if snap.needs_reconnect {
                out.push(BridgeOutbound::Event(BridgeEvent::SessionLifecycle {
                    state: "degraded".into(),
                    token_rotated: false,
                    re_registration_required: false,
                    detail: snap.detail.clone(),
                }));
            }
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                to_json_value_checked(&snap, "session_health_check")?,
            )));
        }
        BridgeRequest::SessionReconnect { request_id, reason } => {
            let (snap, ev) = session.reconnect(reason.as_deref())?;
            out.push(BridgeOutbound::Event(ev));
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                to_json_value_checked(&snap, "session_reconnect")?,
            )));
        }
        BridgeRequest::SetSelfAliases {
            request_id,
            aliases,
        } => {
            let cleaned = session.set_self_aliases(aliases);
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                json!({ "aliases": cleaned }),
            )));
        }
        BridgeRequest::PollEvents {
            request_id,
            timeout_ms,
        } => {
            let effective_timeout = match max_poll_ms {
                Some(cap) => timeout_ms.min(cap),
                None => timeout_ms,
            };
            let events = session.poll_events(effective_timeout)?;
            let mut count = 0usize;
            for ev in events {
                let frame = BridgeOutbound::Event(ev);
                if mode == WorkerMode::Full || frame.is_core_ui_compatible() {
                    count = count.saturating_add(1);
                    out.push(frame);
                }
            }
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                json!({ "drained": count }),
            )));
        }

        // --- Apple ID Account Auth & Handle Management ---
        BridgeRequest::AuthStatus { request_id } => {
            let snap = session.auth_status();
            out.push(BridgeOutbound::Event(snap.into_event()));
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                to_json_value_checked(&snap, "auth_status")?,
            )));
        }
        BridgeRequest::AuthSignIn {
            request_id,
            apple_id,
            password,
        } => {
            let prep = session.prepare_auth_sign_in(apple_id, password);
            out.extend(finalize_auth_sync(session, request_id, prep));
        }
        BridgeRequest::AuthSubmit2fa { request_id, code } => {
            let prep = session.prepare_auth_submit_2fa(code);
            out.extend(finalize_auth_sync(session, request_id, prep));
        }
        BridgeRequest::AuthSetDefaultHandle { request_id, handle } => {
            let prep = session.prepare_auth_set_default_handle(handle);
            out.extend(finalize_auth_sync(session, request_id, prep));
        }
        BridgeRequest::AuthSignOut { request_id } => {
            let (snap, ready, lifecycle) = session.auth_sign_out()?;
            out.push(BridgeOutbound::Event(snap.into_event()));
            out.push(BridgeOutbound::Event(ready));
            out.push(BridgeOutbound::Event(lifecycle));
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                to_json_value_checked(&snap, "auth_sign_out")?,
            )));
        }

        // --- Wired O(1) Group Sender Keys (`imsg::sender_key`) ---
        BridgeRequest::SenderKeyDistribute {
            request_id,
            group_id,
            participant_id,
            device_tokens_hex,
        } => {
            let mut tokens = Vec::with_capacity(device_tokens_hex.len());
            for h in &device_tokens_hex {
                let trimmed = h.trim();
                if trimmed.is_empty() {
                    return Err(BridgeError::InvalidFieldValue(
                        "device_tokens_hex entries cannot be empty".into(),
                    ));
                }
                tokens.push(hex::decode(trimmed).map_err(|e| {
                    BridgeError::InvalidFieldValue(format!("device_tokens_hex: {e}"))
                })?);
            }
            let summary = session.sender_key_distribute(&group_id, participant_id, &tokens)?;
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                to_json_value_checked(&summary, "sender_key_distribute")?,
            )));
        }
        BridgeRequest::SenderKeyIngest {
            request_id,
            material_bplist_b64,
        } => {
            let raw = Zeroizing::new(decode_b64(&material_bplist_b64, "material_bplist_b64")?);
            let summary = session.sender_keys.ingest_peer_key_bplist(&raw)?;
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                to_json_value_checked(&summary, "sender_key_ingest")?,
            )));
        }
        BridgeRequest::SenderKeySeal {
            request_id,
            group_id,
            plaintext_b64,
        } => {
            let pt = Zeroizing::new(decode_b64(&plaintext_b64, "plaintext_b64")?);
            let sealed = session.sender_keys.seal_group_payload(&group_id, &pt)?;
            let ct_b64 = base64::engine::general_purpose::STANDARD.encode(&sealed.wire_bplist);
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                json!({
                    "group_id": sealed.group_id,
                    "key_index": sealed.key_index,
                    "generation_counter": sealed.generation_counter,
                    "ratchet_index": sealed.ratchet_index,
                    "ciphertext_bplist_b64": ct_b64,
                }),
            )));
        }
        BridgeRequest::SenderKeyOpen {
            request_id,
            ciphertext_bplist_b64,
        } => {
            let wire = decode_b64(&ciphertext_bplist_b64, "ciphertext_bplist_b64")?;
            let (ct, pt) = session.sender_keys.open_group_payload(&wire)?;
            let pt = Zeroizing::new(pt);
            let pt_b64 = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(&*pt));
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                json!({
                    "group_id": ct.group_id,
                    "generation_counter": ct.generation_counter,
                    "ratchet_index": ct.ratchet_index,
                    "plaintext_b64": pt_b64.as_str(),
                }),
            )));
        }
        BridgeRequest::SenderKeyRotate {
            request_id,
            group_id,
            participant_id,
            device_tokens_hex,
        } => {
            let mut tokens = Vec::with_capacity(device_tokens_hex.len());
            for h in &device_tokens_hex {
                let trimmed = h.trim();
                if trimmed.is_empty() {
                    return Err(BridgeError::InvalidFieldValue(
                        "device_tokens_hex entries cannot be empty".into(),
                    ));
                }
                tokens.push(hex::decode(trimmed).map_err(|e| {
                    BridgeError::InvalidFieldValue(format!("device_tokens_hex: {e}"))
                })?);
            }
            let summary = session.sender_key_rotate(&group_id, participant_id, &tokens)?;
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                to_json_value_checked(&summary, "sender_key_rotate")?,
            )));
        }

        // --- macOS 27.2 Cross-Device Sync & Control Commands ---
        BridgeRequest::SyncPeerMessage {
            request_id,
            chat_id,
            guid,
            sender,
            participants,
            text,
            service,
            is_outbound,
            timestamp_ns,
            group_id,
        } => {
            let payload = PeerSyncPayload {
                guid,
                chat_id,
                sender,
                participants,
                text,
                service,
                is_outbound,
                timestamp_ns,
                group_id,
            };
            let res = session.send_sync_peer_message(&payload)?;
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id, res,
            )));
        }
        BridgeRequest::SyncReadState {
            request_id,
            chat_id,
            last_read_guid,
            participants,
            timestamp_ns,
            send_read_receipt,
        } => {
            let payload = ReadSyncPayload {
                chat_id,
                last_read_guid,
                participants,
                timestamp_ns,
            };
            let res = session.send_sync_read_state(&payload, send_read_receipt)?;
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id, res,
            )));
        }
        BridgeRequest::SendTyping {
            request_id,
            chat_id,
            recipients,
            group_id,
            is_typing,
        } => {
            let res = session.send_typing(&chat_id, &recipients, group_id.as_deref(), is_typing)?;
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id, res,
            )));
        }
        BridgeRequest::FetchAttachment {
            request_id,
            msg_guid,
            attachment_guid,
            sender,
        } => {
            session.queue_attachment_fetch(&msg_guid, &attachment_guid, sender.as_deref())?;
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                json!({ "queued": true }),
            )));
        }
        BridgeRequest::SendDeliveredReceipt { request_id, guid } => {
            let queued = session.confirm_delivered_receipt(&guid);
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                json!({ "queued": queued }),
            )));
        }
        BridgeRequest::SyncDelete {
            request_id,
            chat_id,
            message_guids,
            recoverable,
            deleted_at_unix_s,
        } => {
            let payload = DeleteSyncPayload {
                sync_guid: String::new(),
                chat_id,
                message_guids,
                recoverable,
                deleted_at_unix_s,
            };
            let res = session.send_sync_delete(&payload)?;
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id, res,
            )));
        }
        BridgeRequest::SyncMarkUnread {
            request_id,
            chat_id,
            guid,
            unread,
            muted,
            pinned,
            pin_order,
            read_receipts,
            timestamp_ns,
        } => {
            let payload = MarkUnreadSyncPayload {
                chat_id,
                guid,
                unread,
                muted,
                pinned,
                pin_order,
                read_receipts,
                timestamp_ns,
            };
            let res = session.send_sync_mark_unread(&payload)?;
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id, res,
            )));
        }
        BridgeRequest::SyncNickname {
            request_id,
            nickname_record_id,
            action,
            first_name,
            last_name,
            audience_handles,
            poster_sha256_hex,
        } => {
            let res = session.send_sync_nickname(
                nickname_record_id,
                &action,
                first_name,
                last_name,
                audience_handles,
                poster_sha256_hex,
            )?;
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id, res,
            )));
        }
        BridgeRequest::ReportSpam {
            request_id,
            chat_id,
            message_guid,
            reported_sender,
            reason,
            block_sender,
        } => {
            let res = session.send_spam_report(
                &chat_id,
                &message_guid,
                &reported_sender,
                &reason,
                block_sender,
            )?;
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id, res,
            )));
        }
        BridgeRequest::FlushStorageAck {
            request_id,
            committed_count,
        } => {
            let res = session.flush_storage_ack(committed_count)?;
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id, res,
            )));
        }
        BridgeRequest::SendAudioSavedReceipt {
            request_id,
            chat_id,
            guid,
            recipients,
        } => {
            let (ev, res) = session.send_audio_saved_receipt(&chat_id, &guid, &recipients)?;
            out.push(BridgeOutbound::Event(ev));
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id, res,
            )));
        }
        BridgeRequest::SendPlayedReceipt {
            request_id,
            chat_id,
            guid,
            recipients,
        } => {
            let (ev, res) = session.send_played_receipt(&chat_id, &guid, &recipients)?;
            out.push(BridgeOutbound::Event(ev));
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id, res,
            )));
        }
        BridgeRequest::CancelSendLater {
            request_id,
            chat_id,
            guid,
        } => {
            let res = session.cancel_send_later(&chat_id, &guid)?;
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id, res,
            )));
        }
        BridgeRequest::RescheduleSendLater {
            request_id,
            chat_id,
            guid,
            new_send_at_unix_s,
        } => {
            let res = session.reschedule_send_later(&chat_id, &guid, new_send_at_unix_s)?;
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id, res,
            )));
        }

        // --- StatusKit Focus ---
        BridgeRequest::StatusKitSubscribe {
            request_id,
            handle_uri,
            channel_id,
            channel_key_b64,
        } => {
            let key_opt = match channel_key_b64 {
                Some(b64) => {
                    let raw = Zeroizing::new(decode_b64(&b64, "channel_key_b64")?);
                    if raw.len() != 32 {
                        return Err(BridgeError::InvalidFieldValue(
                            "channel_key_b64 must decode to exactly 32 bytes".into(),
                        ));
                    }
                    let mut arr = Zeroizing::new([0u8; 32]);
                    arr.copy_from_slice(&raw);
                    Some(arr)
                }
                None => None,
            };
            let subscribed =
                session
                    .statuskit
                    .subscribe_channel(&handle_uri, &channel_id, key_opt)?;
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                json!({
                    "handle_uri": handle_uri,
                    "channel_id": subscribed,
                }),
            )));
        }
        BridgeRequest::StatusKitPublish {
            request_id,
            channel_id,
            is_available,
            focus_mode_id,
            expires_at_unix_s,
        } => {
            let (uid, bplist) = session.statuskit.publish_status(
                &channel_id,
                is_available,
                focus_mode_id,
                expires_at_unix_s,
            )?;
            let b64 = base64::engine::general_purpose::STANDARD.encode(&bplist);
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                json!({
                    "channel_id": channel_id,
                    "status_unique_id": uid,
                    "update_bplist_b64": b64,
                }),
            )));
        }
        BridgeRequest::StatusKitIngest {
            request_id,
            handle_uri,
            update_bplist_b64,
        } => {
            let bytes = decode_b64(&update_bplist_b64, "update_bplist_b64")?;
            let view = session
                .statuskit
                .ingest_encrypted_update(&handle_uri, &bytes)?;
            out.push(BridgeOutbound::Event(BridgeEvent::FocusStatusUpdated {
                handle_uri: view.handle_uri.clone(),
                is_available: view.is_available,
                focus_mode_id: view.focus_mode_id.clone(),
                expires_at_unix_s: view.expires_at_unix_s,
            }));
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                to_json_value_checked(&view, "statuskit_ingest")?,
            )));
        }
        BridgeRequest::StatusKitQuery {
            request_id,
            handle_uri,
        } => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let view = session.statuskit.query_availability(&handle_uri, now);
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                to_json_value_checked(&view, "statuskit_query")?,
            )));
        }

        // --- Key Transparency ---
        BridgeRequest::KtConfigureKeys {
            request_id,
            vrf_public_key_hex,
            log_signing_key_b64,
        } => {
            if session.transport_mode() == TransportMode::LiveRequired {
                return Err(BridgeError::SecurityViolation(
                    "kt_configure_keys over IPC is disabled in LiveRequired production mode; supply KT trust-anchor keys via startup CLI flags".into(),
                ));
            }
            let vrf_pk = decode_hex_32(&vrf_public_key_hex, "vrf_public_key_hex")?;
            let log_pk = decode_b64(&log_signing_key_b64, "log_signing_key_b64")?;
            session.kt.configure_keys_once(vrf_pk, log_pk)?;
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                json!({
                    "configured": true,
                }),
            )));
        }
        BridgeRequest::KtAcceptLogHead {
            request_id,
            tree_id,
            tree_size,
            timestamp_ms,
            root_hash_hex,
            signature_b64,
            consistency_proof_hex,
        } => {
            let head = build_signed_tree_head(
                tree_id,
                tree_size,
                timestamp_ms,
                &root_hash_hex,
                &signature_b64,
            )?;
            let mut proof = Vec::with_capacity(consistency_proof_hex.len());
            for h in &consistency_proof_hex {
                proof.push(decode_hex_32(h, "consistency_proof_hex")?);
            }
            let accepted_size = session.kt.accept_log_head(head, &proof)?;
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                json!({
                    "tree_id": tree_id,
                    "tree_size": accepted_size,
                }),
            )));
        }
        BridgeRequest::KtVerifyPeerInclusion {
            request_id,
            handle_uri,
            vrf_proof_b64,
            map_tree_id,
            leaf_value_b64,
            map_siblings_hex,
            map_head,
            pat_leaf_index,
            pat_proof_hex,
            pat_head,
        } => {
            let vrf_proof = decode_b64(&vrf_proof_b64, "vrf_proof_b64")?;
            let leaf_value = decode_b64(&leaf_value_b64, "leaf_value_b64")?;
            let mut map_siblings = Vec::with_capacity(map_siblings_hex.len());
            for item in &map_siblings_hex {
                match item {
                    None => map_siblings.push(None),
                    Some(h) => map_siblings.push(Some(decode_hex_32(h, "map_siblings_hex")?)),
                }
            }
            let mut pat_proof = Vec::with_capacity(pat_proof_hex.len());
            for h in &pat_proof_hex {
                pat_proof.push(decode_hex_32(h, "pat_proof_hex")?);
            }
            let map_sth = decode_tree_head_input(&map_head, "map_head")?;
            let pat_sth = decode_tree_head_input(&pat_head, "pat_head")?;
            match session.kt.verify_peer_inclusion(
                &handle_uri,
                &vrf_proof,
                map_tree_id,
                &leaf_value,
                &map_siblings,
                &map_sth,
                pat_leaf_index,
                &pat_proof,
                &pat_sth,
            ) {
                Ok(status) => {
                    out.push(BridgeOutbound::Event(BridgeEvent::KeyVerificationUpdated {
                        handle_uri: status.handle_uri.clone(),
                        state: status.state,
                        fingerprint_prefix: status.fingerprint_prefix.clone(),
                    }));
                    out.push(BridgeOutbound::Response(BridgeResponse::ok(
                        request_id,
                        to_json_value_checked(&status, "kt_verify_peer_inclusion")?,
                    )));
                }
                Err(err) => {
                    let current = session.kt.query_peer_status(&handle_uri);
                    if current.state == KeyVerificationState::Issue {
                        out.push(BridgeOutbound::Event(BridgeEvent::KeyVerificationUpdated {
                            handle_uri: current.handle_uri,
                            state: KeyVerificationState::Issue,
                            fingerprint_prefix: String::new(),
                        }));
                    }
                    out.push(BridgeOutbound::Response(BridgeResponse::from_error(
                        Some(request_id),
                        &err,
                    )));
                }
            }
        }
        BridgeRequest::KtCheckGossip {
            request_id,
            handle_uri,
            gossip_b64,
        } => {
            let raw = decode_b64(&gossip_b64, "gossip_b64")?;
            let status = session.kt.check_peer_gossip(&handle_uri, &raw)?;
            out.push(BridgeOutbound::Event(BridgeEvent::KeyVerificationUpdated {
                handle_uri: status.handle_uri.clone(),
                state: status.state,
                fingerprint_prefix: status.fingerprint_prefix.clone(),
            }));
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                to_json_value_checked(&status, "kt_check_gossip")?,
            )));
        }

        // --- Bidirectional 6-Zone CloudKit MiC ---
        BridgeRequest::CloudKitSyncZone {
            request_id,
            zone_name,
            change_token_b64,
            max_records,
        } => {
            session.require_cloudkit_transport("cloudkit_sync_zone")?;
            let zone = MiCZone::parse(&zone_name)?;
            let batch = session.cloudkit.sync_zone_to_staging(
                zone,
                change_token_b64.as_deref(),
                max_records as usize,
            )?;
            let next_tok = batch.next_token_b64.clone().unwrap_or_default();
            for row in &batch.staged_rows {
                let (decrypt_ok, payload_json) = project_cloudkit_row_to_wire_v1(row);
                out.push(BridgeOutbound::Event(BridgeEvent::CloudKitRecordStaged {
                    zone_name: row.zone_name.clone(),
                    record_name: row.record_name.clone(),
                    guid: row.guid.clone(),
                    record_type: row.record_type.clone(),
                    parent_id: row.parent_id.clone().unwrap_or_default(),
                    change_tag: row.change_tag.clone().unwrap_or_default(),
                    modified_by_device: row.modified_by_device.clone().unwrap_or_default(),
                    decrypt_ok,
                    payload_json,
                    next_change_token: next_tok.clone(),
                }));
            }
            out.push(BridgeOutbound::Event(BridgeEvent::CloudKitRecordsStaged {
                zone_name: batch.zone_name.clone(),
                record_count: batch.staged_rows.len(),
                deleted_count: batch.deleted_record_names.len(),
                next_token_b64: batch.next_token_b64.clone(),
            }));
            let total_deleted_count = batch.deleted_record_names.len();
            let deleted_truncated = total_deleted_count > MAX_SUMMARY_DELETED_RECORD_NAMES;
            let deleted_preview: Vec<String> = batch
                .deleted_record_names
                .into_iter()
                .take(MAX_SUMMARY_DELETED_RECORD_NAMES)
                .collect();
            // Return compact summary in the RPC response (rows were already streamed
            // per-record above; avoids doubling payload size past 1 MiB).
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                json!({
                    "zone_name": batch.zone_name,
                    "record_count": batch.staged_rows.len(),
                    "deleted_count": total_deleted_count,
                    "deleted_record_names": deleted_preview,
                    "deleted_truncated": deleted_truncated,
                    "next_token_b64": batch.next_token_b64,
                }),
            )));
        }
        BridgeRequest::CloudKitSaveRecord {
            request_id,
            zone_name,
            record_name,
            record_type,
            fields_b64,
            unencrypted_strings,
            expected_etag,
        } => {
            session.require_cloudkit_transport("cloudkit_save_record")?;
            let zone = MiCZone::parse(&zone_name)?;
            let mut decoded_fields = Vec::with_capacity(fields_b64.len());
            for (k, v_b64) in &fields_b64 {
                decoded_fields.push((k.clone(), decode_b64(v_b64, k)?));
            }
            let field_refs: Vec<(&str, &[u8])> = decoded_fields
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_slice()))
                .collect();
            let str_refs: Vec<(&str, &str)> = unencrypted_strings
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let staged = session.cloudkit.save_encrypted_record_checked(
                zone,
                &record_name,
                &record_type,
                &field_refs,
                &str_refs,
                expected_etag.as_deref(),
            )?;
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                to_json_value_checked(&staged, "cloudkit_save_record")?,
            )));
        }
        BridgeRequest::CloudKitDeleteRecord {
            request_id,
            zone_name,
            record_name,
        } => {
            session.require_cloudkit_transport("cloudkit_delete_record")?;
            let zone = MiCZone::parse(&zone_name)?;
            let op = session.cloudkit.delete_record(zone, &record_name)?;
            let op_type = op.request.and_then(|r| r.r#type).unwrap_or(0);
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                json!({
                    "zone_name": zone.as_str(),
                    "record_name": record_name,
                    "deleted": true,
                    "operation_type": op_type,
                }),
            )));
        }
        BridgeRequest::CloudKitSoftDelete {
            request_id,
            chat_id,
            message_guids,
            deleted_at_unix_s,
        } => {
            session.require_cloudkit_transport("cloudkit_soft_delete")?;
            let (rec, staged) = session.cloudkit.save_recoverable_delete(
                &chat_id,
                message_guids,
                deleted_at_unix_s,
            )?;
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                json!({
                    "record": rec,
                    "staged": staged,
                }),
            )));
        }
        BridgeRequest::CloudKitRecoverDeleted {
            request_id,
            record_name,
            now_unix_s,
        } => {
            session.require_cloudkit_transport("cloudkit_recover_deleted")?;
            let rec = session
                .cloudkit
                .recover_deleted_record_enforcing_clock(&record_name, now_unix_s)?;
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                to_json_value_checked(&rec, "cloudkit_recover_deleted")?,
            )));
        }

        // --- Authenticated SMS/MMS Relay ---
        BridgeRequest::SmsRelayProbe { request_id } => {
            let snap = session.sms_relay.snapshot();
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                to_json_value_checked(&snap, "sms_relay_probe")?,
            )));
        }
        BridgeRequest::SmsRelayRequestPairing {
            request_id,
            device_name,
        } => {
            let (pairing_guid, wire_bytes) =
                session.sms_relay_request_pairing(device_name.as_deref())?;
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                json!({
                    "request_guid": pairing_guid,
                    "wire_bytes": wire_bytes,
                    "status": session.sms_relay.snapshot(),
                }),
            )));
        }
        BridgeRequest::SmsRelayApplyConfirm { .. } => {
            return Err(BridgeError::SecurityViolation(
                "c=145 SMS relay confirmation cannot be self-asserted over IPC; must arrive over authenticated com.apple.private.alloy.sms transport".into(),
            ));
        }
        BridgeRequest::SmsRelaySend {
            request_id,
            chat_id,
            recipients,
            text,
            subject,
            media_parts,
        } => {
            if media_parts.len() > MAX_SMS_MEDIA_PARTS {
                return Err(BridgeError::InvalidFieldValue(format!(
                    "media_parts length {} exceeds max {MAX_SMS_MEDIA_PARTS}",
                    media_parts.len()
                )));
            }
            let mut parts = Vec::with_capacity(media_parts.len());
            for (idx, part) in media_parts.into_iter().enumerate() {
                if part.mime_type.trim().is_empty() {
                    return Err(BridgeError::InvalidFieldValue(format!(
                        "media_parts[{idx}] requires non-empty mime_type"
                    )));
                }
                let data = decode_b64(&part.data_b64, "media_parts.data_b64")?;
                if data.len() > MAX_SMS_MEDIA_PART_BYTES {
                    return Err(BridgeError::FrameTooLarge {
                        len: data.len(),
                        max: MAX_SMS_MEDIA_PART_BYTES,
                    });
                }
                parts.push(SmsRelayContentPart {
                    filename: part.filename,
                    mime_type: part.mime_type,
                    data,
                });
            }
            let prep = session.sms_relay_send(recipients, &text, subject, parts)?;
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                json!({
                    "chat_id": chat_id,
                    "guid": prep.guid,
                    "command": prep.command_id,
                    "effective_service": prep.effective_service,
                    "wire_bytes": prep.inner_bplist.len(),
                }),
            )));
        }

        // --- MMCS Upload / Download / Refresh Token ---
        BridgeRequest::MmcsUpload {
            request_id,
            plaintext_b64,
            filename,
            use_v2,
        } => {
            let pt = Zeroizing::new(decode_b64(&plaintext_b64, "plaintext_b64")?);
            let summary = if use_v2 {
                session.mmcs.prepare_v2_upload(&pt, &filename)?
            } else {
                let (s, _ct) = session.mmcs.prepare_v1_upload(&pt, &filename)?;
                s
            };
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                to_json_value_checked(&summary, "mmcs_upload")?,
            )));
        }
        BridgeRequest::MmcsDownload {
            request_id,
            mmcs_url,
            mmcs_owner,
            signature_hex,
            key_handle,
            expected_size,
            ciphertext_b64,
        } => {
            if signature_hex.trim().is_empty() {
                return Err(BridgeError::SecurityViolation(
                    "mmcs_download requires non-empty signature_hex".into(),
                ));
            }
            let sig = hex::decode(signature_hex.trim())
                .map_err(|e| BridgeError::InvalidFieldValue(format!("signature_hex: {e}")))?;
            let ct_override = match ciphertext_b64 {
                Some(b64) => Some(decode_b64(&b64, "ciphertext_b64")?),
                None => None,
            };
            let pt = Zeroizing::new(session.mmcs_download_and_decrypt(
                &mmcs_url,
                &mmcs_owner,
                &sig,
                &key_handle,
                expected_size,
                ct_override,
            )?);
            let pt_b64 = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(&*pt));
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                json!({
                    "plaintext_size": pt.len(),
                    "plaintext_b64": pt_b64.as_str(),
                }),
            )));
        }
        BridgeRequest::MmcsRefreshToken {
            request_id,
            mmcs_url,
            mmcs_owner,
            signature_hex,
        } => {
            if signature_hex.trim().is_empty() {
                return Err(BridgeError::SecurityViolation(
                    "mmcs_refresh_token requires non-empty signature_hex".into(),
                ));
            }
            let sig = hex::decode(signature_hex.trim())
                .map_err(|e| BridgeError::InvalidFieldValue(format!("signature_hex: {e}")))?;
            let summary = session.mmcs_refresh_token(&mmcs_url, &mmcs_owner, &sig)?;
            out.push(BridgeOutbound::Response(BridgeResponse::ok(
                request_id,
                to_json_value_checked(&summary, "mmcs_refresh_token")?,
            )));
        }
    }
    Ok(out)
}

fn decode_b64(raw: &str, field: &str) -> BridgeResult<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(raw.trim())
        .map_err(|e| BridgeError::InvalidFieldValue(format!("field '{field}' invalid base64: {e}")))
}

fn decode_hex_32(raw: &str, field: &str) -> BridgeResult<[u8; 32]> {
    let bytes = hex::decode(raw.trim())
        .map_err(|e| BridgeError::InvalidFieldValue(format!("field '{field}' invalid hex: {e}")))?;
    if bytes.len() != 32 {
        return Err(BridgeError::InvalidFieldValue(format!(
            "field '{field}' must be 32 bytes (64 hex chars), got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn build_signed_tree_head(
    tree_id: u64,
    tree_size: u64,
    timestamp_ms: u64,
    root_hash_hex: &str,
    signature_b64: &str,
) -> BridgeResult<SignedTreeHead> {
    if signature_b64.trim().is_empty() {
        return Err(BridgeError::SecurityViolation(
            "KT SignedTreeHead requires non-empty signature_b64".into(),
        ));
    }
    let root_hash = decode_hex_32(root_hash_hex, "root_hash_hex")?;
    let signature = decode_b64(signature_b64, "signature_b64")?;
    if signature.is_empty() {
        return Err(BridgeError::SecurityViolation(
            "KT SignedTreeHead signature decoded to 0 bytes".into(),
        ));
    }
    let head_bytes =
        SignedTreeHead::canonical_head_bytes(tree_id, tree_size, timestamp_ms, &root_hash);
    Ok(SignedTreeHead {
        tree_id,
        tree_size,
        timestamp_ms,
        root_hash,
        head_bytes,
        signature,
    })
}

fn decode_tree_head_input(input: &KtTreeHeadInput, label: &str) -> BridgeResult<SignedTreeHead> {
    build_signed_tree_head(
        input.tree_id,
        input.tree_size,
        input.timestamp_ms,
        &input.root_hash_hex,
        &input.signature_b64,
    )
    .map_err(|e| match e {
        BridgeError::SecurityViolation(msg) => {
            BridgeError::SecurityViolation(format!("{label}: {msg}"))
        }
        other => other,
    })
}

fn build_auth_response_frames(
    session: &BridgeSession,
    request_id: u64,
    res: BridgeResult<(crate::auth::AuthStatusSnapshot, bool)>,
) -> Vec<BridgeOutbound> {
    let mut frames = Vec::new();
    match res {
        Ok((snap, emit_ready)) => {
            frames.push(BridgeOutbound::Event(snap.into_event()));
            if emit_ready {
                frames.push(BridgeOutbound::Event(session.engine_ready_event()));
                frames.push(BridgeOutbound::Event(BridgeEvent::SessionLifecycle {
                    state: if session.is_live_configured() {
                        "connecting".into()
                    } else if session.is_connected() {
                        "connected".into()
                    } else {
                        "awaiting_transport".into()
                    },
                    token_rotated: false,
                    re_registration_required: false,
                    detail: "account identity updated".into(),
                }));
            }
            match to_json_value_checked(&snap, "auth") {
                Ok(v) => frames.push(BridgeOutbound::Response(BridgeResponse::ok(request_id, v))),
                Err(e) => frames.push(BridgeOutbound::Response(BridgeResponse::from_error(
                    Some(request_id),
                    &e,
                ))),
            }
        }
        Err(err) => {
            let snap = session.auth_status();
            frames.push(BridgeOutbound::Event(snap.into_event()));
            frames.push(BridgeOutbound::Response(BridgeResponse::from_error(
                Some(request_id),
                &err,
            )));
        }
    }
    frames
}

fn finalize_auth_sync(
    session: &mut BridgeSession,
    request_id: u64,
    prep: crate::session::AuthPrepareResult,
) -> Vec<BridgeOutbound> {
    let res = match prep {
        crate::session::AuthPrepareResult::Immediate(r) => r.map(|snap| (snap, true)),
        crate::session::AuthPrepareResult::RunLive(job) => {
            let live_res = job.run();
            session.finish_live_auth_result(live_res)
        }
    };
    build_auth_response_frames(session, request_id, res)
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn execute_unlocked_auth<F, C>(
    session_ref: &std::sync::Mutex<&mut BridgeSession>,
    ready_ref: &std::sync::RwLock<BridgeEvent>,
    waker_ref: &PumpWaker,
    shutdown_ref: &ShutdownSignal,
    fault_ref: &std::sync::atomic::AtomicBool,
    close_clients: C,
    request_id: u64,
    prepare: F,
) -> Vec<BridgeOutbound>
where
    F: FnOnce(&mut BridgeSession) -> crate::session::AuthPrepareResult,
    C: FnOnce(),
{
    let prep = {
        let Ok(mut guard) = session_ref.lock() else {
            fault_ref.store(true, std::sync::atomic::Ordering::SeqCst);
            shutdown_ref.trigger();
            close_clients();
            waker_ref.wake();
            let err = BridgeError::Io("session lock poisoned".into());
            return vec![BridgeOutbound::Response(BridgeResponse::from_error(
                Some(request_id),
                &err,
            ))];
        };
        let p = prepare(&mut guard);
        if matches!(p, crate::session::AuthPrepareResult::Immediate(_)) {
            if let Ok(mut wguard) = ready_ref.write() {
                *wguard = guard.engine_ready_event();
            }
            let r = match p {
                crate::session::AuthPrepareResult::Immediate(r) => r.map(|snap| (snap, true)),
                crate::session::AuthPrepareResult::RunLive(_) => unreachable!(),
            };
            let frames = build_auth_response_frames(&guard, request_id, r);
            drop(guard);
            waker_ref.wake();
            return frames;
        }
        p
    };

    let crate::session::AuthPrepareResult::RunLive(job) = prep else {
        unreachable!()
    };
    let live_res = job.run();

    let Ok(mut guard) = session_ref.lock() else {
        fault_ref.store(true, std::sync::atomic::Ordering::SeqCst);
        shutdown_ref.trigger();
        close_clients();
        waker_ref.wake();
        let err = BridgeError::Io("session lock poisoned".into());
        return vec![BridgeOutbound::Response(BridgeResponse::from_error(
            Some(request_id),
            &err,
        ))];
    };
    let res = guard.finish_live_auth_result(live_res);
    if let Ok(mut wguard) = ready_ref.write() {
        *wguard = guard.engine_ready_event();
    }
    let frames = build_auth_response_frames(&guard, request_id, res);
    drop(guard);
    waker_ref.wake();
    frames
}

#[cfg(all(test, unix))]
mod pump_tests {
    use super::*;
    use crate::protocol::decode_core_bridge_event;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::{Duration, Instant};

    static PUMP_TEST_SEQ: AtomicU32 = AtomicU32::new(0);

    fn temp_sock_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "enclave-pump-{tag}-{}-{}",
            std::process::id(),
            PUMP_TEST_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn slow_video_downloads_run_concurrently_without_blocking_incoming_events_or_rpcs() {
        let dir = temp_sock_dir("nonblocking-fetch");
        let sock = dir.join("run/bridge.sock");
        let stop = ShutdownSignal::manual().expect("shutdown signal");

        let mut session =
            BridgeSession::new_local_loopback("tel:+15550000001", None).expect("session");
        // Queue TWO slow 450ms video downloads simultaneously (simulating a 2-video burst).
        session.enqueue_test_slow_fetch(
            "VID-1",
            "VID-1:0",
            Duration::from_millis(450),
            "VID-1_0_clip1.mp4",
        );
        session.enqueue_test_slow_fetch(
            "VID-2",
            "VID-2:0",
            Duration::from_millis(450),
            "VID-2_0_clip2.mp4",
        );
        let mut worker = BridgeWorker::new(session, WorkerMode::Full);

        let (server_sock, server_stop) = (sock.clone(), stop.clone());
        let server = std::thread::spawn(move || {
            worker.serve(
                &server_sock,
                ServerOptions {
                    persistent: true,
                    proactive_push: true,
                    shutdown: Some(server_stop),
                    ..ServerOptions::default()
                },
            )
        });

        while !sock.exists() {
            std::thread::sleep(Duration::from_millis(2));
        }

        let stream = UnixStream::connect(&sock).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let mut w = stream.try_clone().expect("clone");
        let mut r = BufReader::new(stream);

        // 1. Receive initial EngineReady greeting; pump immediately spawns both 450ms fetches.
        let mut line = String::new();
        r.read_line(&mut line).expect("engine ready");
        assert!(matches!(
            decode_core_bridge_event(&line).expect("decode ready"),
            BridgeEvent::EngineReady { .. }
        ));

        // 2. While BOTH 450ms downloads are actively in flight, send a live client RPC
        //    (`session_keepalive`) and verify it answers immediately instead of stalling
        //    behind the downloads (proving neither the pump nor session mutex is blocked).
        std::thread::sleep(Duration::from_millis(30));
        let rpc_start = Instant::now();
        w.write_all(b"{\"v\":1,\"id\":42,\"kind\":\"session_keepalive\"}\n")
            .expect("write rpc");
        w.flush().expect("flush rpc");

        let mut got_rpc_reply = false;
        let mut downloaded = Vec::new();
        let batch_start = Instant::now();
        while !got_rpc_reply || downloaded.len() < 2 {
            line.clear();
            let n = r.read_line(&mut line).expect("read frame");
            assert!(n > 0, "unexpected EOF before all events arrived");
            if line.contains("\"id\":42") && line.contains("\"kind\":\"response\"") {
                got_rpc_reply = true;
                assert!(
                    rpc_start.elapsed() < Duration::from_millis(200),
                    "client RPC stalled behind video downloads: {:?}",
                    rpc_start.elapsed()
                );
                assert!(
                    downloaded.is_empty(),
                    "RPC must complete BEFORE 450ms video downloads finish"
                );
            } else if let Ok(BridgeEvent::AttachmentDownloaded {
                msg_guid,
                ok,
                file_name,
                ..
            }) = decode_core_bridge_event(&line)
            {
                assert!(ok, "synthetic download must succeed");
                downloaded.push((msg_guid, file_name));
            }
        }
        // Two 450ms fetches running in parallel must complete together well under 800ms
        // (sequential execution would take >= 900ms).
        assert!(
            batch_start.elapsed() < Duration::from_millis(800),
            "2 concurrent 450ms fetches serialized instead of running in parallel: {:?}",
            batch_start.elapsed()
        );
        downloaded.sort();
        assert_eq!(
            downloaded,
            vec![
                ("VID-1".to_string(), "VID-1_0_clip1.mp4".to_string()),
                ("VID-2".to_string(), "VID-2_0_clip2.mp4".to_string()),
            ]
        );

        stop.trigger();
        server.join().expect("join").expect("clean shutdown");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
