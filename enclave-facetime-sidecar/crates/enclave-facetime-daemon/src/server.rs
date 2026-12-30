//! Hardened `0600` `SO_PEERCRED` Unix control socket server (`facetime.sock`)
//! and single-owner event loop for `enclave-facetime-daemon`.

use crate::bridge_client::SignalingBridge;
use crate::manager::{FaceTimeManager, SessionSignal};
use crate::protocol::{
    BridgeEvent, ControlEvent, MAX_FRAME_BYTES, encode_control_response_err,
    encode_control_response_ok, parse_control_request,
};
use crate::transport::unix_socket::{
    DEFAULT_FRAME_TIMEOUT, SecureUnixListener, ShutdownSignal,
};
use crate::transport::{TransportError, read_frame_capped, write_frame_capped};
use crossbeam_channel::{Receiver, bounded};
use std::collections::{HashMap, VecDeque};
use std::io::BufReader;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;
use zeroize::Zeroizing;

/// Hard cap on simultaneous GUI control clients connected to `facetime.sock`.
pub const MAX_CONTROL_CLIENTS: usize = 8;

/// Maximum queued events per connected GUI client before dropping oldest.
const MAX_CLIENT_QUEUE: usize = 128;

struct ClientInboxState {
    queue: VecDeque<ControlEvent>,
    closed: bool,
}

type ClientInbox = Arc<(Mutex<ClientInboxState>, Condvar)>;

struct ClientEntry {
    inbox: ClientInbox,
    stream: UnixStream,
}

struct ControlEventHub {
    clients: Mutex<HashMap<u64, ClientEntry>>,
}

impl ControlEventHub {
    fn new() -> Self {
        Self {
            clients: Mutex::new(HashMap::new()),
        }
    }

    fn register(&self, client_id: u64, stream: UnixStream) -> Option<ClientInbox> {
        let inbox: ClientInbox = Arc::new((
            Mutex::new(ClientInboxState {
                queue: VecDeque::new(),
                closed: false,
            }),
            Condvar::new(),
        ));
        let mut map = self.clients.lock().ok()?;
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
        if let Ok(mut map) = self.clients.lock()
            && let Some(entry) = map.remove(&client_id) {
                if let Ok(mut st) = entry.inbox.0.lock() {
                    st.closed = true;
                }
                entry.inbox.1.notify_all();
            }
    }

    fn close_all(&self) {
        if let Ok(map) = self.clients.lock() {
            for c in map.values() {
                let _ = c.stream.shutdown(std::net::Shutdown::Both);
                if let Ok(mut st) = c.inbox.0.lock() {
                    st.closed = true;
                }
                c.inbox.1.notify_all();
            }
        }
    }

    fn broadcast(&self, events: &[ControlEvent]) {
        if events.is_empty() {
            return;
        }
        let targets: Vec<ClientInbox> = {
            let Ok(map) = self.clients.lock() else {
                return;
            };
            map.values().map(|c| Arc::clone(&c.inbox)).collect()
        };
        for inbox in targets {
            if let Ok(mut st) = inbox.0.lock() {
                for ev in events {
                    while st.queue.len() >= MAX_CLIENT_QUEUE {
                        st.queue.pop_front();
                    }
                    st.queue.push_back(ev.clone());
                }
                inbox.1.notify_all();
            }
        }
    }
}

struct ActiveClientGuard<'a> {
    counter: &'a AtomicUsize,
    hub: &'a ControlEventHub,
    client_id: u64,
}

impl Drop for ActiveClientGuard<'_> {
    fn drop(&mut self) {
        self.hub.unregister(self.client_id);
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Run the hardened control socket server until `shutdown` is triggered.
///
/// Guarantees:
/// - `control_socket` is bound with mode `0600` inside a `0700` user-owned directory.
/// - Every client is authenticated via `SO_PEERCRED` effective UID check.
/// - Every frame is bounded strictly to `<= 64 KiB` (`MAX_FRAME_BYTES`).
/// - On `shutdown`, active calls & hardware media are torn down cleanly and the
///   socket is unlinked before returning.
pub fn run_control_server(
    control_socket: &Path,
    bridge: Arc<dyn SignalingBridge>,
    bridge_event_rx: Receiver<BridgeEvent>,
    hardware_media_enabled: bool,
    shutdown: ShutdownSignal,
) -> Result<(), TransportError> {
    let listener = SecureUnixListener::bind(control_socket)?;
    let (signal_tx, signal_rx) = bounded::<(String, SessionSignal)>(64);
    let manager = Mutex::new(FaceTimeManager::new(
        bridge,
        hardware_media_enabled,
        signal_tx,
    ));
    let hub = ControlEventHub::new();
    let active_clients = AtomicUsize::new(0);
    let next_client_id = AtomicU64::new(1);

    std::thread::scope(|scope| {
        // 1. Background pump forwarding bridge events + QuickRelay/SRTP session signals.
        let mgr_ref = &manager;
        let hub_ref = &hub;
        let stop_ref = &shutdown;
        scope.spawn(move || {
            while !stop_ref.is_set() {
                crossbeam_channel::select! {
                    recv(bridge_event_rx) -> msg => {
                        match msg {
                            Ok(ev) => {
                                let out = match mgr_ref.lock() {
                                    Ok(mut m) => m.handle_bridge_event(ev),
                                    Err(_) => return,
                                };
                                hub_ref.broadcast(&out);
                            }
                            Err(_) => {
                                // Bridge event channel closed; wait for shutdown.
                                std::thread::sleep(Duration::from_millis(50));
                            }
                        }
                    }
                    recv(signal_rx) -> msg => {
                        if let Ok((call_id, sig)) = msg {
                            let out = match mgr_ref.lock() {
                                Ok(mut m) => m.handle_session_signal(&call_id, sig),
                                Err(_) => return,
                            };
                            hub_ref.broadcast(&out);
                        }
                    }
                    default(Duration::from_millis(50)) => {}
                }
            }
        });

        // 2. Accept loop for GUI clients on `facetime.sock`.
        loop {
            let stream = match listener.accept_verified_until(shutdown.poll_handle()) {
                Ok(Some(s)) => s,
                Ok(None) => {
                    hub.close_all();
                    break;
                }
                Err(TransportError::SecurityViolation(_)) => continue,
                Err(_) => {
                    hub.close_all();
                    break;
                }
            };

            let mut reserved = false;
            let mut cur = active_clients.load(Ordering::Acquire);
            while cur < MAX_CONTROL_CLIENTS {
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
                let _ = writer.set_nonblocking(true);
                if let Ok(frame) = encode_control_response_err(
                    None,
                    "too_many_clients",
                    "maximum concurrent control clients reached",
                ) {
                    let _ = write_frame_capped(&mut writer, &frame);
                }
                continue;
            }

            let client_id = next_client_id.fetch_add(1, Ordering::Relaxed);
            let mgr_ref = &manager;
            let hub_ref = &hub;
            let active_ref = &active_clients;
            let stop_ref = &shutdown;

            scope.spawn(move || {
                let _guard = ActiveClientGuard {
                    counter: active_ref,
                    hub: hub_ref,
                    client_id,
                };
                let (Ok(writer), Ok(closer)) = (stream.try_clone(), stream.try_clone()) else {
                    return;
                };
                let writer = Mutex::new(writer);
                let mut reader = BufReader::new(stream);
                let Some(inbox) = hub_ref.register(client_id, closer) else {
                    return;
                };

                let push_loop = || {
                    loop {
                        let batch: Vec<ControlEvent> = {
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
                            if let Ok(line) = ev.encode_ndjson()
                                && write_frame_capped(&mut *w, &line).is_err() {
                                    return;
                                }
                        }
                    }
                };

                std::thread::scope(|client_scope| {
                    client_scope.spawn(push_loop);
                    while !stop_ref.is_set() {
                        match read_frame_capped(
                            &mut reader,
                            MAX_FRAME_BYTES,
                            Some(DEFAULT_FRAME_TIMEOUT),
                            None,
                        ) {
                            Ok(None) => break,
                            Ok(Some(line)) => {
                                let line = Zeroizing::new(line);
                                let (req_id, parsed) = parse_control_request(&line);
                                let (resp_line, events) = match parsed {
                                    Ok(req) => {
                                        let outcome = match mgr_ref.lock() {
                                            Ok(mut m) => m.handle_control_request(req),
                                            Err(_) => Err((
                                                "internal_error",
                                                "manager mutex poisoned".to_owned(),
                                            )),
                                        };
                                        match outcome {
                                            Ok((val, evs)) => (
                                                encode_control_response_ok(req_id, val),
                                                evs,
                                            ),
                                            Err((code, msg)) => (
                                                encode_control_response_err(req_id, code, &msg),
                                                Vec::new(),
                                            ),
                                        }
                                    }
                                    Err((code, msg)) => (
                                        encode_control_response_err(req_id, code, &msg),
                                        Vec::new(),
                                    ),
                                };
                                if let Ok(frame) = resp_line {
                                    let Ok(mut w) = writer.lock() else { break };
                                    if write_frame_capped(&mut *w, &frame).is_err() {
                                        break;
                                    }
                                }
                                hub_ref.broadcast(&events);
                            }
                            Err(TransportError::Io(e))
                                if e.kind() == std::io::ErrorKind::WouldBlock
                                    || e.kind() == std::io::ErrorKind::TimedOut =>
                            {
                                continue;
                            }
                            Err(err @ TransportError::FrameTooLarge { .. })
                            | Err(err @ TransportError::InvalidUtf8)
                            | Err(err @ TransportError::InvalidFrame(_)) => {
                                if let Ok(frame) = encode_control_response_err(
                                    None,
                                    err.code(),
                                    &err.to_string(),
                                )
                                    && let Ok(mut w) = writer.lock() {
                                        let _ = write_frame_capped(&mut *w, &frame);
                                    }
                            }
                            Err(_) => break,
                        }
                    }
                    hub_ref.unregister(client_id);
                });
            });
        }
    });

    if let Ok(mut m) = manager.lock() {
        let _ = m.shutdown();
    }
    drop(listener);
    Ok(())
}
