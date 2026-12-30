//! Process-level tests of the persistent live server: `session.lock` ownership,
//! termination signals, and event push. Nothing here reaches the network: the
//! account files are deliberately unparsable, so connecting fails locally.
#![cfg(target_os = "linux")]

use enclave_crypto_bridge::live_courier::SessionLock;
use enclave_crypto_bridge::protocol::{decode_core_bridge_event, BridgeEvent};
use enclave_crypto_bridge::{
    BridgeSession, BridgeWorker, ServerOptions, ShutdownSignal, WorkerMode,
};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

static SEQ: AtomicU32 = AtomicU32::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "enclave-srv-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
    }

    fn with_unparsable_account(tag: &str) -> Self {
        let d = Self::new(tag);
        for f in [
            "push_identity.json",
            "ids_cert.der",
            "ids_key.der",
            "msg_ec.der",
            "msg_rsa.der",
        ] {
            std::fs::write(d.0.join(f), b"not a credential").expect("write");
        }
        d
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn bridge(state: &Path, socket: &Path, extra: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_enclave-crypto-bridge"));
    c.arg("--socket")
        .arg(socket)
        .arg("--state-dir")
        .arg(state)
        .args(["--self-handle", "tel:+15550000001"])
        .args(extra)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    c
}

fn wait_for_socket(child: &mut Child, path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !path.exists() {
        if let Some(st) = child.try_wait().expect("wait") {
            panic!("bridge exited early: {st}");
        }
        assert!(Instant::now() < deadline, "socket did not appear");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn terminate(child: &mut Child, signal: &str) -> std::process::ExitStatus {
    let ok = Command::new("kill")
        .args([signal, &child.id().to_string()])
        .status()
        .expect("kill");
    assert!(ok.success());
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(st) = child.try_wait().expect("wait") {
            return st;
        }
        assert!(Instant::now() < deadline, "bridge ignored {signal}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn read_event(r: &mut impl BufRead) -> BridgeEvent {
    let mut line = String::new();
    r.read_line(&mut line).expect("read event");
    decode_core_bridge_event(&line).expect("valid event")
}

#[test]
fn session_lock_is_exclusive_and_termination_is_clean() {
    for signal in ["-TERM", "-INT"] {
        let d = TempDir::with_unparsable_account("lock");
        let sock = d.0.join("run/bridge.sock");
        let mut first = bridge(&d.0, &sock, &["--live-connect"])
            .spawn()
            .expect("spawn");
        wait_for_socket(&mut first, &sock);
        assert!(SessionLock::acquire(&d.0).is_err(), "bridge owns the lock");

        let second = bridge(&d.0, &d.0.join("run/other.sock"), &["--live-connect"])
            .output()
            .expect("run second");
        assert!(!second.status.success());
        let msg = String::from_utf8_lossy(&second.stderr).into_owned();
        assert!(msg.contains("session.lock is held"), "{msg}");

        // A connected client must not delay the exit.
        let client = UnixStream::connect(&sock).expect("connect");
        let mut r = BufReader::new(client);
        assert!(matches!(
            read_event(&mut r),
            BridgeEvent::EngineReady { .. }
        ));

        assert!(terminate(&mut first, signal).success());
        assert!(!sock.exists(), "bridge.sock removed");
        SessionLock::acquire(&d.0).expect("lock released");
        let mut rest = String::new();
        let _ = r.read_to_string(&mut rest);
    }
}

#[test]
fn live_connect_needs_an_account_and_view_only_leaves_the_lock_alone() {
    let empty = TempDir::new("empty");
    let out = bridge(&empty.0, &empty.0.join("run/b.sock"), &["--live-connect"])
        .output()
        .expect("run");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("no registered iMessage account"));

    let d = TempDir::with_unparsable_account("view");
    let _held = SessionLock::acquire(&d.0).expect("lock");
    let sock = d.0.join("run/b.sock");
    let mut child = bridge(&d.0, &sock, &["--view-only", "--persistent"])
        .spawn()
        .expect("spawn");
    wait_for_socket(&mut child, &sock);
    assert!(terminate(&mut child, "-TERM").success());
}

#[test]
fn an_unusable_account_reports_reconnecting_and_rejects_sends() {
    let d = TempDir::with_unparsable_account("bad");
    let sock = d.0.join("run/bridge.sock");
    let mut child = bridge(&d.0, &sock, &["--live-connect"])
        .spawn()
        .expect("spawn");
    wait_for_socket(&mut child, &sock);
    let stream = UnixStream::connect(&sock).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    let mut w = stream.try_clone().expect("clone");
    let mut r = BufReader::new(stream);
    assert!(matches!(
        read_event(&mut r),
        BridgeEvent::EngineReady { .. }
    ));
    let mut line = String::new();
    while !line.contains("\"reconnecting\"") {
        line.clear();
        assert!(r.read_line(&mut line).expect("status event") > 0);
    }
    w.write_all(
        b"{\"v\":1,\"id\":7,\"kind\":\"send_message\",\"chat_id\":\"tel:+15550000002\",\"client_temp_guid\":\"tmp-1\",\"service\":\"imessage\",\"text\":\"hi\"}\n",
    )
    .expect("send");
    line.clear();
    while !line.contains("\"send_failed\"") {
        assert!(!line.contains("send_confirmed"), "no synthetic success");
        line.clear();
        assert!(r.read_line(&mut line).expect("reply") > 0);
    }
    assert!(terminate(&mut child, "-TERM").success());
}

#[test]
fn events_are_pushed_to_an_idle_client_without_poll_events() {
    let d = TempDir::new("push");
    let sock = d.0.join("run/bridge.sock");
    let stop = ShutdownSignal::manual().expect("signal");
    let session = BridgeSession::new_local_loopback("tel:+15550000001", None).expect("session");
    let mut worker = BridgeWorker::new(session, WorkerMode::Full);
    worker.session_mut().push_event(BridgeEvent::PeerTyping {
        chat_id: "tel:+15550000002".into(),
        sender: "tel:+15550000002".into(),
        is_typing: true,
    });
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
    // This client only ever listens; it sends no request at all.
    let idle = UnixStream::connect(&sock).expect("connect");
    idle.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let mut idle = BufReader::new(idle);
    assert!(matches!(
        read_event(&mut idle),
        BridgeEvent::EngineReady { .. }
    ));
    let ready = Instant::now();
    assert!(matches!(
        read_event(&mut idle),
        BridgeEvent::PeerTyping {
            is_typing: true,
            ..
        }
    ));
    assert!(
        ready.elapsed() < Duration::from_millis(500),
        "push latency {:?}",
        ready.elapsed()
    );
    stop.trigger();
    server.join().expect("join").expect("clean shutdown");
}
