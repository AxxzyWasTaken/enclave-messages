//! `--live` and `--daemon`: import the Stage 1 history, then keep `enclave-crypto-bridge` and
//! `enclave-imagent` running. Whatever goes wrong with the connection, the stored conversations
//! still open.
//!
//! Both modes share one runtime directory and one lock in it: whoever holds the lock runs the two
//! daemons, everyone else connects to their socket.

use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use chrono::{DateTime, Local, Offset, TimeZone, Utc};
use rustix::process::{kill_process, Pid, Signal};
use signal_hook::consts::{SIGCHLD, SIGHUP, SIGINT, SIGTERM};
use signal_hook::iterator::Signals;

use crate::notify;
use crate::process::UiClientBridge;
use crate::stage1_import::{import_stage1, ImportReport};

const LOG_FILE: &str = "enclave-stage2.log";
const LOG_ROTATE_BYTES: u64 = 1024 * 1024;
const RUNTIME_DIR: &str = "enclave-stage2";
const LOCK_FILE: &str = "daemon.lock";
const BRIDGE_START_TIMEOUT: Duration = Duration::from_secs(5);
/// The daemon reads the whole history before it opens its socket.
const IMAGENT_START_TIMEOUT: Duration = Duration::from_secs(60);
/// Time a child gets to finish after SIGTERM. The bridge writes its message keys in it.
const STOP_GRACE: Duration = Duration::from_secs(5);
/// How often a history-only session looks whether Stage 1 has gone.
const STAGE1_CHECK: Duration = Duration::from_secs(10);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
const MAX_LINK_RETRY: Duration = Duration::from_secs(600);
/// A child that ran this long starts again without delay.
const STABLE_RUN: Duration = Duration::from_secs(60);

const NOTICE_STAGE1_RUNNING: &str =
    "Message history only. Your other Enclave app is running and connected.";
const NOTICE_NOT_CONNECTED: &str =
    "Message history only. Sending and receiving isn't connected yet.";

/// Ask a child to stop with SIGTERM and wait for it; kill it only when it does not react.
/// Returns whether it stopped by itself.
fn stop_child(child: &mut Child, grace: Duration) -> bool {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return true;
    }
    let _ = kill_process(Pid::from_child(child), Signal::TERM);
    let deadline = Instant::now() + grace;
    while Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) => thread::sleep(Duration::from_millis(10)),
            Err(_) => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    false
}

#[derive(Default)]
struct ControlState {
    stop: bool,
    check: bool,
}

/// Wakes the supervisor: to stop, or because a child process changed state.
#[derive(Default)]
pub struct Control {
    state: Mutex<ControlState>,
    changed: Condvar,
}

impl Control {
    pub fn stop(&self) {
        if let Ok(mut s) = self.state.lock() {
            s.stop = true;
        }
        self.changed.notify_all();
    }

    fn check(&self) {
        if let Ok(mut s) = self.state.lock() {
            s.check = true;
        }
        self.changed.notify_all();
    }

    /// Sleep until something changed or `limit` passed. Returns whether to stop.
    fn wait(&self, limit: Option<Duration>) -> bool {
        let Ok(guard) = self.state.lock() else { return true };
        let idle = |s: &mut ControlState| !s.stop && !s.check;
        let woken = match limit {
            Some(d) => self.changed.wait_timeout_while(guard, d, idle).map(|(g, _)| g).ok(),
            None => self.changed.wait_while(guard, idle).ok(),
        };
        let Some(mut s) = woken else { return true };
        s.check = false;
        s.stop
    }

    /// Sleep for `d` unless stopped. Returns whether to stop.
    pub fn pause(&self, d: Duration) -> bool {
        let Ok(guard) = self.state.lock() else { return true };
        self.changed.wait_timeout_while(guard, d, |s| !s.stop).map_or(true, |(s, _)| s.stop)
    }

    pub fn stopped(&self) -> bool {
        self.state.lock().map_or(true, |s| s.stop)
    }
}

/// Forward termination signals and child exits to `control`.
fn watch_signals(control: &Arc<Control>) -> Result<(), String> {
    let mut signals =
        Signals::new([SIGTERM, SIGINT, SIGHUP, SIGCHLD]).map_err(|e| format!("cannot watch signals: {e}"))?;
    let control = Arc::clone(control);
    thread::Builder::new()
        .name("signals".into())
        .spawn(move || {
            for signal in signals.forever() {
                if signal == SIGCHLD {
                    control.check();
                } else {
                    control.stop();
                }
            }
        })
        .map(|_| ())
        .map_err(|e| format!("cannot watch signals: {e}"))
}

/// The daemons this process runs. Dropping it stops them.
pub struct LiveDaemons {
    control: Arc<Control>,
    thread: Option<JoinHandle<()>>,
    /// Cleared before an orderly stop; while set, the end of the supervisor ends the process.
    window_open: Arc<Mutex<bool>>,
}

impl LiveDaemons {
    /// Stop `enclave-imagent`, then the bridge, and wait until both are gone.
    pub fn terminate_all(&mut self) {
        if let Ok(mut open) = self.window_open.lock() {
            *open = false;
        }
        self.control.stop();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for LiveDaemons {
    fn drop(&mut self) {
        self.terminate_all();
    }
}

/// A live session: its own daemons, or those of the background service.
pub struct LiveSession {
    pub socket: PathBuf,
    pub daemons: Option<LiveDaemons>,
    /// Status line shown while the daemon reports no iMessage connection at all.
    pub notice: &'static str,
    pub state_dir: PathBuf,
}

/// Diagnostics file in the state directory (mode 0600), echoed to stderr.
struct LiveLog {
    file: Option<File>,
}

impl LiveLog {
    fn open(state_dir: &Path) -> Self {
        let path = state_dir.join(LOG_FILE);
        if fs::symlink_metadata(&path).is_ok_and(|m| m.is_file() && m.len() > LOG_ROTATE_BYTES) {
            let _ = fs::rename(&path, state_dir.join(format!("{LOG_FILE}.old")));
        }
        let file = OpenOptions::new().create(true).append(true).mode(0o600).open(&path);
        if let Err(e) = &file {
            eprintln!("enclave-glass-gui: cannot write {}: {e}", path.display());
        }
        Self { file: file.ok() }
    }

    fn line(&mut self, text: &str) {
        eprintln!("enclave-glass-gui: {text}");
        if let Some(f) = self.file.as_mut() {
            let _ = writeln!(f, "{} {text}", Local::now().format("%Y-%m-%d %H:%M:%S%:z"));
        }
    }

    /// Output target for a child process: the log file, or this process's stderr.
    fn child_output(&self) -> Stdio {
        match self.file.as_ref().and_then(|f| f.try_clone().ok()) {
            Some(f) => Stdio::from(f),
            None => Stdio::inherit(),
        }
    }
}

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty()).map(PathBuf::from)
}

/// Same lookup order as Stage 1: `$LIVE_STATE_DIR`, `$XDG_DATA_HOME/imsg`, `~/.local/share/imsg`.
pub(crate) fn resolve_state_dir(explicit: Option<&Path>) -> Result<PathBuf, String> {
    let dir = explicit
        .map(Path::to_path_buf)
        .or_else(|| env_path("LIVE_STATE_DIR"))
        .or_else(|| env_path("XDG_DATA_HOME").map(|d| d.join("imsg")))
        .or_else(|| env_path("HOME").map(|d| d.join(".local/share/imsg")))
        .ok_or_else(|| "HOME is not set and --state-dir was not provided".to_string())?;
    if !dir.exists() {
        create_private_dir(&dir)?;
    }
    fs::canonicalize(&dir).map_err(|e| format!("cannot open {}: {e}", dir.display()))
}

fn create_private_dir(dir: &Path) -> Result<(), String> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("failed to create {}: {e}", dir.display()))
}

fn runtime_base() -> Result<PathBuf, String> {
    match env_path("XDG_RUNTIME_DIR") {
        Some(dir) => Ok(dir),
        None => env_path("HOME")
            .map(|h| h.join(".cache/enclave/run"))
            .ok_or_else(|| "neither XDG_RUNTIME_DIR nor HOME is set".to_string()),
    }
}

/// Private directory for the sockets. An existing one must be a real directory of this user.
fn open_runtime_dir(dir: &Path) -> Result<(), String> {
    if let Some(parent) = dir.parent().filter(|p| !p.exists()) {
        create_private_dir(parent)?;
    }
    match DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => return Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("failed to create {}: {e}", dir.display())),
    }
    let meta = fs::symlink_metadata(dir).map_err(|e| format!("cannot open {}: {e}", dir.display()))?;
    if !meta.is_dir() || meta.uid() != rustix::process::getuid().as_raw() {
        return Err(format!("{} is not a directory of this user", dir.display()));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("cannot protect {}: {e}", dir.display()))?;
    }
    Ok(())
}

/// The runtime directory, held by the process that runs the daemons.
struct Runtime {
    dir: PathBuf,
    _lock: File,
}

impl Runtime {
    /// `Ok(None)` when another process holds it.
    fn acquire(dir: &Path, state_dir: &Path) -> Result<Option<Self>, String> {
        let path = dir.join(LOCK_FILE);
        let mut lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(&path)
            .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Ok(None),
            Err(TryLockError::Error(e)) => return Err(format!("cannot lock {}: {e}", path.display())),
        }
        // Tells others which history the sockets belong to.
        lock.set_len(0)
            .and_then(|()| lock.write_all(state_dir.to_string_lossy().as_bytes()))
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        Ok(Some(Self { dir: dir.to_path_buf(), _lock: lock }))
    }

    fn imagent_socket(&self) -> PathBuf {
        self.dir.join("imagent.sock")
    }

    fn bridge_socket(&self) -> PathBuf {
        self.dir.join("bridge.sock")
    }
}

/// Whether the daemons in `dir` serve the history in `state_dir`.
fn serves_state_dir(dir: &Path, state_dir: &Path) -> bool {
    fs::read(dir.join(LOCK_FILE)).is_ok_and(|b| b == state_dir.to_string_lossy().as_bytes())
}

/// Process that holds Stage 1's session lock, which our own bridge takes as well. Reads the kernel's
/// lock table, because trying the lock could make a starting Stage 1 miss it.
fn session_lock_holder(state_dir: &Path) -> Option<i32> {
    let meta = fs::metadata(state_dir.join("session.lock")).ok()?;
    lock_table_holder(&fs::read_to_string("/proc/locks").ok()?, meta.ino())
}

/// `1: FLOCK  ADVISORY  WRITE 1234 fd:01:5678 0 EOF`; waiting lockers have `->` in the second field.
fn lock_table_holder(locks: &str, inode: u64) -> Option<i32> {
    locks.lines().find_map(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        let held = f.get(1) == Some(&"FLOCK")
            && f.get(5).and_then(|id| id.rsplit(':').next()).and_then(|i| i.parse().ok()) == Some(inode);
        held.then(|| f[4].parse().unwrap_or(0))
    })
}

/// Arguments of a process, its program first.
fn process_args(pid: i32) -> Vec<Vec<u8>> {
    let raw = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    raw.split(|b| *b == 0).map(<[u8]>::to_vec).collect()
}

/// Whether a process runs `program`, directly or through an interpreter.
fn runs_program(args: &[Vec<u8>], program: &str) -> bool {
    args.iter().any(|a| a.rsplit(|b| *b == b'/').next() == Some(program.as_bytes()))
}

/// Whether a process still holds its files. An exiting one loses its arguments before its locks.
fn is_running(pid: Pid) -> bool {
    let stat = fs::read_to_string(format!("/proc/{}/stat", pid.as_raw_nonzero())).unwrap_or_default();
    stat.rsplit_once(')').is_some_and(|(_, rest)| !rest.trim_start().starts_with(['Z', 'X']))
}

fn serves_socket(pid: Pid, program: &str, socket: &Path) -> bool {
    let args = process_args(pid.as_raw_nonzero().get());
    runs_program(&args, program) && args.iter().any(|a| a == socket.as_os_str().as_encoded_bytes())
}

fn bridge_running_for_socket(socket: &Path) -> bool {
    let running = fs::read_dir("/proc").into_iter().flatten().flatten();
    running
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .filter_map(Pid::from_raw)
        .any(|pid| is_running(pid) && serves_socket(pid, "enclave-crypto-bridge", socket))
}

/// Free `socket`: a daemon that outlived a killed supervisor still serves it, and would keep the
/// session and the store busy.
fn retire_leftover(program: &str, socket: &Path) {
    let running = fs::read_dir("/proc").into_iter().flatten().flatten();
    for pid in running.filter_map(|e| e.file_name().to_str()?.parse().ok()).filter_map(Pid::from_raw) {
        if !serves_socket(pid, program, socket) {
            continue;
        }
        let _ = kill_process(pid, Signal::TERM);
        let deadline = Instant::now() + STOP_GRACE;
        while is_running(pid) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        if is_running(pid) {
            let _ = kill_process(pid, Signal::KILL);
            thread::sleep(Duration::from_millis(50));
        }
    }
    let _ = fs::remove_file(socket);
}

/// Why a session has no connection, should the daemon report none.
/// Empty when our own bridge already holds `session.lock`.
fn offline_notice(state_dir: &Path) -> &'static str {
    let holder = session_lock_holder(state_dir).map(process_args);
    offline_notice_for_holder(holder.as_deref())
}

fn offline_notice_for_holder(holder_args: Option<&[Vec<u8>]>) -> &'static str {
    match holder_args {
        Some(args) if runs_program(args, "enclave-crypto-bridge") => "",
        Some(_) => NOTICE_STAGE1_RUNNING,
        None => NOTICE_NOT_CONNECTED,
    }
}

/// Keep the message store readable by its owner only, also while it is being created.
fn make_store_private(db: &Path) -> Result<(), String> {
    OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(db)
        .and_then(|f| f.set_permissions(fs::Permissions::from_mode(0o600)))
        .map_err(|e| format!("cannot prepare {}: {e}", db.display()))
}

/// Bring `enclave-stage2.db` in `state_dir` up to date with Stage 1.
fn run_import(bin_dir: Option<&Path>, state_dir: &Path, log: &mut LiveLog) -> Result<ImportReport, String> {
    let imagent = UiClientBridge::resolve_binary(bin_dir, "enclave-imagent")?;
    let output = log.child_output();
    let own = std::env::var("IMSG_HANDLE").ok().filter(|h| !h.trim().is_empty());
    let report = import_stage1(state_dir, &state_dir.join("enclave-stage2.db"), own.as_deref(), |db| {
        make_store_private(db)?;
        let status = Command::new(&imagent)
            .arg("--init-db")
            .arg(db)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(output)
            .status()
            .map_err(|e| format!("cannot run {}: {e}", imagent.display()))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("enclave-imagent could not prepare the message store ({status})"))
        }
    })?;
    for w in &report.warnings {
        log.line(&format!("import: {w}"));
    }
    log.line(&report.summary());
    Ok(report)
}

/// `--import-stage1`: import, report, exit.
pub fn import_only(bin_dir: Option<&Path>, state_dir: Option<&Path>) -> Result<String, String> {
    let state_dir = resolve_state_dir(state_dir)?;
    let mut log = LiveLog::open(&state_dir);
    run_import(bin_dir, &state_dir, &mut log).map(|r| r.summary())
}

/// Open a live session: connect to the background service when it runs, else run the daemons here.
pub fn start_live(bin_dir: Option<&Path>, state_dir: Option<&Path>) -> Result<LiveSession, String> {
    open_session(&runtime_base()?, bin_dir, resolve_state_dir(state_dir)?)
}

fn open_session(base: &Path, bin_dir: Option<&Path>, state_dir: PathBuf) -> Result<LiveSession, String> {
    let shared = base.join(RUNTIME_DIR);
    open_runtime_dir(&shared)?;
    let attached = |socket: PathBuf| {
        let notice = if bridge_running_for_socket(&shared.join("bridge.sock")) {
            ""
        } else {
            offline_notice(&state_dir)
        };
        LiveSession { socket, daemons: None, notice, state_dir: state_dir.clone() }
    };

    let socket = shared.join("imagent.sock");
    let runtime = if serves_state_dir(&shared, &state_dir) && UnixStream::connect(&socket).is_ok() {
        return Ok(attached(socket));
    } else if let Some(r) = Runtime::acquire(&shared, &state_dir)? {
        r
    } else if serves_state_dir(&shared, &state_dir) {
        // The service is starting: it may still be reading the history.
        let deadline = Instant::now() + IMAGENT_START_TIMEOUT + BRIDGE_START_TIMEOUT;
        while Instant::now() < deadline {
            if UnixStream::connect(&socket).is_ok() {
                return Ok(attached(socket));
            }
            thread::sleep(Duration::from_millis(50));
        }
        return Err("the Enclave background service does not answer".into());
    } else {
        // The service is busy with another history folder.
        let own = base.join(format!("{RUNTIME_DIR}-{}", std::process::id()));
        open_runtime_dir(&own)?;
        Runtime::acquire(&own, &state_dir)?.ok_or_else(|| format!("{} is in use", own.display()))?
    };

    let control = Arc::new(Control::default());
    // On a signal the supervisor still stops the daemons in order before this process ends.
    watch_signals(&control)?;
    let socket = runtime.imagent_socket();
    let supervisor = Supervisor::new(bin_dir, state_dir.clone(), runtime);
    let (ready, started) = sync_channel(1);
    let ctl = Arc::clone(&control);
    let window_open = Arc::new(Mutex::new(true));
    let window = Arc::clone(&window_open);
    let handle = thread::Builder::new()
        .name("supervisor".into())
        .spawn(move || {
            supervisor.run(&ctl, |result| {
                let _ = ready.send(result);
            });
            // Closing the window clears the flag first; otherwise a signal got us here.
            if ctl.stopped() && window.lock().is_ok_and(|open| *open) {
                std::process::exit(0);
            }
        })
        .map_err(|e| format!("cannot start the supervisor: {e}"))?;
    let result = started.recv().unwrap_or_else(|_| Err("the supervisor stopped".into()));
    let daemons = LiveDaemons { control, thread: Some(handle), window_open };
    result.map(|bridge_started| {
        let notice = if bridge_started { "" } else { offline_notice(&state_dir) };
        LiveSession { socket, daemons: Some(daemons), notice, state_dir }
    })
}

/// `--daemon`: run the daemons and the notifications until SIGTERM or SIGINT.
pub fn run_daemon(bin_dir: Option<&Path>, state_dir: Option<&Path>) -> Result<(), String> {
    let state_dir = resolve_state_dir(state_dir)?;
    let dir = runtime_base()?.join(RUNTIME_DIR);
    open_runtime_dir(&dir)?;
    let control = Arc::new(Control::default());
    watch_signals(&control)?;
    let mut waiting = false;
    let runtime = loop {
        if let Some(r) = Runtime::acquire(&dir, &state_dir)? {
            break r;
        }
        if !waiting {
            eprintln!("enclave-glass-gui: a window runs the message service; taking over when it closes");
            waiting = true;
        }
        if control.pause(Duration::from_secs(2)) {
            return Ok(());
        }
    };
    let mut outcome = Ok(());
    Supervisor::new(bin_dir, state_dir, runtime).run(&control, |result| outcome = result.map(|_| ()));
    outcome
}

/// Runs the two daemons: bridge first, imagent on top of it, and both again when one fails.
struct Supervisor {
    bin_dir: Option<PathBuf>,
    state_dir: PathBuf,
    runtime: Runtime,
    log: LiveLog,
    own_handle: String,
    bridge: Option<Child>,
    imagent: Option<Child>,
    started: Instant,
    failures: u32,
    /// Next attempt to connect a history-only session, and the delay after it.
    link_retry: Option<Instant>,
    link_delay: Duration,
    /// Next attempt after imagent failed to start.
    imagent_retry: Option<Instant>,
}

impl Supervisor {
    fn new(bin_dir: Option<&Path>, state_dir: PathBuf, runtime: Runtime) -> Self {
        Self {
            bin_dir: bin_dir.map(Path::to_path_buf),
            log: LiveLog::open(&state_dir),
            state_dir,
            runtime,
            own_handle: "mailto:local@enclave".to_owned(),
            bridge: None,
            imagent: None,
            started: Instant::now(),
            failures: 0,
            link_retry: None,
            link_delay: Duration::from_secs(30),
            imagent_retry: None,
        }
    }

    /// A failed import must not keep the window from opening on what is already stored.
    fn import(&mut self) {
        match run_import(self.bin_dir.as_deref(), &self.state_dir, &mut self.log) {
            Ok(report) => {
                if let Some(own) = report.self_handle {
                    self.own_handle = own;
                }
            }
            Err(e) => self.log.line(&format!("Stage 1 import failed: {e}")),
        }
    }

    /// Start the bridge unless Stage 1 is connected. Without it a later attempt is scheduled.
    fn start_bridge(&mut self) {
        let socket = self.runtime.bridge_socket();
        retire_leftover("enclave-crypto-bridge", &socket);
        if session_lock_holder(&self.state_dir).is_some() {
            if self.link_retry.is_none() {
                self.log.line("session.lock is held by the Stage 1 daemon: opening the history without a connection");
            }
            self.link_retry = Some(Instant::now() + STAGE1_CHECK);
            return;
        }
        match start_bridge(self.bin_dir.as_deref(), &self.state_dir, &self.own_handle, &socket, &self.log) {
            Ok(child) => {
                self.bridge = Some(child);
                self.link_retry = None;
                self.link_delay = Duration::from_secs(30);
            }
            Err(e) => {
                self.log.line(&format!("no connection, opening the history only: {e}"));
                self.link_retry = Some(Instant::now() + self.link_delay);
                self.link_delay = (self.link_delay * 2).min(MAX_LINK_RETRY);
            }
        }
    }

    fn start_imagent(&mut self) -> Result<(), String> {
        let socket = self.runtime.imagent_socket();
        retire_leftover("enclave-imagent", &socket);
        let db = self.state_dir.join("enclave-stage2.db");
        let bridge = self.runtime.bridge_socket();
        let link = self.bridge.is_some().then_some(bridge.as_path());
        let child = start_imagent(self.bin_dir.as_deref(), &socket, &db, &self.own_handle, link, &self.log)?;
        self.imagent = Some(child);
        self.started = Instant::now();
        Ok(())
    }

    fn stop_imagent(&mut self) {
        if let Some(mut child) = self.imagent.take() {
            if !stop_child(&mut child, STOP_GRACE) {
                self.log.line("enclave-imagent did not stop in time and was killed");
            }
        }
    }

    /// Imagent first, so that nothing new reaches the bridge while it saves its keys.
    fn stop_all(&mut self) {
        self.stop_imagent();
        if let Some(mut child) = self.bridge.take() {
            if !stop_child(&mut child, STOP_GRACE) {
                self.log.line("enclave-crypto-bridge did not stop in time and was killed");
            }
        }
    }

    fn first_start(&mut self) -> Result<(), String> {
        if fs::metadata(&self.state_dir).is_ok_and(|m| m.permissions().mode() & 0o022 != 0) {
            self.log.line("warning: other users can write to the state directory");
        }
        self.import();
        if let Err(e) = make_store_private(&self.state_dir.join("enclave-stage2.db")) {
            self.log.line(&e);
        }
        self.start_bridge();
        match self.start_imagent() {
            Err(e) if self.bridge.is_some() => {
                self.log.line(&format!("retrying without a connection: {e}"));
                self.stop_all();
                self.link_retry = Some(Instant::now() + self.link_delay);
                self.start_imagent()
            }
            other => other,
        }
    }

    /// Notice exited children. Returns whether there were any.
    fn reap(&mut self) -> bool {
        let mut any = false;
        for (name, slot) in [("enclave-imagent", &mut self.imagent), ("enclave-crypto-bridge", &mut self.bridge)] {
            if let Some(Ok(Some(status))) = slot.as_mut().map(Child::try_wait) {
                self.log.line(&format!("{name} stopped unexpectedly ({status}); starting it again"));
                *slot = None;
                any = true;
            }
        }
        if any && self.bridge.is_none() && self.link_retry.is_none() {
            self.link_retry = Some(Instant::now());
        }
        any
    }

    /// Delay before the next start, growing while starts keep failing.
    fn backoff(&mut self) -> Duration {
        if self.started.elapsed() >= STABLE_RUN {
            self.failures = 0;
        }
        let delay = Duration::from_millis(250 << self.failures.min(8)).min(MAX_BACKOFF);
        self.failures += 1;
        delay
    }

    /// Bring back whatever is missing and due.
    fn restore(&mut self) {
        let due = |t: Option<Instant>| t.is_none_or(|t| t <= Instant::now());
        if self.bridge.is_none() && due(self.link_retry) {
            self.start_bridge();
            if self.bridge.is_some() {
                // Imagent connects to a bridge only when it starts. Stage 1 may have added
                // messages since the last import.
                self.stop_imagent();
                self.import();
            }
        }
        if self.imagent.is_none() && due(self.imagent_retry) {
            self.imagent_retry = None;
            match self.start_imagent() {
                Ok(()) => self.log.line(if self.bridge.is_some() { "live session restored" } else { "history session restored" }),
                Err(e) => {
                    self.log.line(&e);
                    self.imagent_retry = Some(Instant::now() + self.backoff());
                }
            }
        }
    }

    fn run(mut self, control: &Arc<Control>, ready: impl FnOnce(Result<bool, String>)) {
        if let Err(e) = self.first_start() {
            self.log.line(&e);
            self.stop_all();
            ready(Err(e));
            return;
        }
        let bridge_started = self.bridge.is_some();
        self.log.line(if bridge_started { "live session started" } else { "history session started" });
        let notifier = notify::spawn(&self.runtime.dir, Arc::clone(control));
        if let Err(e) = &notifier {
            self.log.line(e);
        }
        ready(Ok(bridge_started));
        loop {
            let wake = [self.link_retry, self.imagent_retry].into_iter().flatten().min();
            if control.wait(wake.map(|t| t.saturating_duration_since(Instant::now()))) {
                break;
            }
            if self.reap() && control.pause(self.backoff()) {
                break;
            }
            self.restore();
        }
        self.stop_all();
        if let Ok(t) = notifier {
            let _ = t.join();
        }
        for socket in [self.runtime.imagent_socket(), self.runtime.bridge_socket()] {
            let _ = fs::remove_file(socket);
        }
        if self.runtime.dir.file_name().is_some_and(|n| n != RUNTIME_DIR) {
            let _ = fs::remove_dir_all(&self.runtime.dir);
        }
        self.log.line("session stopped");
    }
}

fn start_bridge(
    bin_dir: Option<&Path>,
    state_dir: &Path,
    own_handle: &str,
    socket: &Path,
    log: &LiveLog,
) -> Result<Child, String> {
    let mut cmd = Command::new(UiClientBridge::resolve_binary(bin_dir, "enclave-crypto-bridge")?);
    cmd.arg("--socket").arg(socket).arg("--state-dir").arg(state_dir).arg("--self-handle").arg(own_handle);
    spawn_with_socket(cmd, "enclave-crypto-bridge", socket, BRIDGE_START_TIMEOUT, false, log)
}

fn start_imagent(
    bin_dir: Option<&Path>,
    socket: &Path,
    db: &Path,
    own_handle: &str,
    bridge: Option<&Path>,
    log: &LiveLog,
) -> Result<Child, String> {
    let mut cmd = Command::new(UiClientBridge::resolve_binary(bin_dir, "enclave-imagent")?);
    cmd.arg("--daemon").arg("--socket").arg(socket).arg("--db").arg(db).arg("--self").arg(own_handle);
    match bridge {
        Some(b) => cmd.arg("--bridge-socket").arg(b),
        None => cmd.arg("--view-only"),
    };
    spawn_with_socket(cmd, "enclave-imagent", socket, IMAGENT_START_TIMEOUT, true, log)
}

/// Spawn a daemon and wait for its socket. `probe` also waits until it accepts a connection; the
/// bridge serves a single peer, so its socket is only checked for existence.
fn spawn_with_socket(
    mut cmd: Command,
    name: &str,
    socket: &Path,
    timeout: Duration,
    probe: bool,
    log: &LiveLog,
) -> Result<Child, String> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(log.child_output())
        .stderr(log.child_output())
        .spawn()
        .map_err(|e| format!("failed to start {name}: {e}"))?;
    let deadline = Instant::now() + timeout;
    let failure = loop {
        if socket.exists() && (!probe || UnixStream::connect(socket).is_ok()) {
            return Ok(child);
        }
        if let Ok(Some(status)) = child.try_wait() {
            break format!("{name} stopped during start ({status}); see {LOG_FILE}");
        }
        if Instant::now() >= deadline {
            break format!("{name} did not start within {} s", timeout.as_secs());
        }
        thread::sleep(Duration::from_millis(5));
    };
    stop_child(&mut child, STOP_GRACE);
    Err(failure)
}

/// Local UTC offsets for `--utc-offsets`: `from:offset` pairs in seconds for every change since
/// 2007 and through next year. The UI client has no time zone database.
pub fn utc_offset_table() -> String {
    const START: i64 = 1_167_609_600;
    const DAY: i64 = 86_400;
    let offset_at = |unix_s: i64| -> i64 {
        let utc: DateTime<Utc> = DateTime::from_timestamp(unix_s, 0).unwrap_or_default();
        i64::from(Local.offset_from_utc_datetime(&utc.naive_utc()).fix().local_minus_utc())
    };
    let end = Utc::now().timestamp() + 400 * DAY;
    let mut current = offset_at(START);
    let mut table = format!("-2208988800:{current}");
    let mut day = START;
    while day < end && table.len() < 8_000 {
        let next = day + DAY;
        let after = offset_at(next);
        if after != current {
            // First second with the new offset.
            let (mut lo, mut hi) = (day, next);
            while hi - lo > 1 {
                let mid = lo + (hi - lo) / 2;
                if offset_at(mid) == current {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            table.push_str(&format!(",{hi}:{after}"));
            current = after;
        }
        day = next;
    }
    table
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_table_is_matched_by_inode_and_kind() {
        let table = "1: POSIX  ADVISORY  WRITE 11 08:02:77 0 EOF\n\
                     2: FLOCK  ADVISORY  WRITE 12 fd:01:4242 0 EOF\n\
                     2: -> FLOCK  ADVISORY  WRITE 13 fd:01:99 0 EOF\n";
        assert_eq!(lock_table_holder(table, 4242), Some(12));
        assert_eq!(lock_table_holder(table, 77), None);
        assert_eq!(lock_table_holder(table, 99), None);
        assert_eq!(lock_table_holder("", 1), None);
    }

    #[test]
    fn a_held_session_lock_is_seen_without_taking_it() {
        let dir = std::env::temp_dir().join(format!("enclave-lock-test-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("dir");
        assert_eq!(session_lock_holder(&dir), None);
        let file = File::create(dir.join("session.lock")).expect("lock file");
        assert_eq!(session_lock_holder(&dir), None);
        file.lock().expect("lock");
        assert!(session_lock_holder(&dir).is_some());
        assert_eq!(offline_notice(&dir), NOTICE_STAGE1_RUNNING);
        // Not `drop`: a child forked by a parallel test may still share the descriptor.
        file.unlock().expect("unlock");
        assert_eq!(session_lock_holder(&dir), None);
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn offline_notice_reflects_session_lock_holder() {
        let bridge = [
            b"/opt/enclave-stage2/bin/enclave-crypto-bridge".to_vec(),
            b"--socket".to_vec(),
            b"/run/user/1000/enclave/bridge.sock".to_vec(),
        ];
        assert_eq!(offline_notice_for_holder(Some(&bridge)), "");

        let stage1 = [b"/usr/local/bin/aurora-imsg".to_vec(), b"daemon".to_vec()];
        assert_eq!(offline_notice_for_holder(Some(&stage1)), NOTICE_STAGE1_RUNNING);

        assert_eq!(offline_notice_for_holder(None), NOTICE_NOT_CONNECTED);
    }

    #[test]
    fn a_second_window_attaches_at_once_and_starts_nothing() {
        let base = std::env::temp_dir().join(format!("encl-attach-{}", std::process::id()));
        let state = base.join("state");
        create_private_dir(&state).expect("dir");
        let bin_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../build");
        let state = fs::canonicalize(state).expect("path");
        let open = || open_session(&base, Some(&bin_dir), state.clone()).expect("session");

        let mut first = open();
        assert!(first.daemons.is_some());
        assert_eq!(first.notice, "");
        let sockets = ["imagent.sock", "bridge.sock"].map(|s| base.join(RUNTIME_DIR).join(s));
        let running = || {
            let ours = |pid: &i32| {
                process_args(*pid).iter().any(|a| sockets.iter().any(|s| a == s.as_os_str().as_encoded_bytes()))
            };
            let all = fs::read_dir("/proc").expect("proc").flatten();
            all.filter_map(|e| e.file_name().to_str()?.parse().ok()).filter(ours).collect::<Vec<i32>>()
        };
        let pids = running();
        assert_eq!(pids.len(), 2);

        let begin = Instant::now();
        let second = open();
        let took = begin.elapsed();
        assert!(second.daemons.is_none());
        assert_eq!(second.notice, "");
        assert_eq!(second.socket, first.socket);
        assert!(took < Duration::from_millis(100), "attached after {took:?}");
        assert_eq!(running(), pids);

        // The end of an attached window leaves the daemons alone; the end of the first stops them.
        drop(second);
        assert!(UnixStream::connect(&first.socket).is_ok());
        first.daemons.as_mut().expect("daemons").terminate_all();
        assert!(!first.socket.exists());
        assert!(running().is_empty());
        fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn a_child_is_killed_only_when_it_ignores_the_signal() {
        let shell = |script: &str| {
            let mut child = Command::new("sh")
                .args(["-c", script])
                .stdout(Stdio::piped())
                .spawn()
                .expect("sh");
            let mut ready = [0u8; 1];
            std::io::Read::read_exact(child.stdout.as_mut().expect("stdout"), &mut ready).expect("ready");
            child
        };
        let mut polite = shell("trap 'exit 0' TERM; echo; while :; do sleep 0.02; done");
        assert!(stop_child(&mut polite, STOP_GRACE));
        let mut deaf = shell("trap '' TERM; echo; while :; do sleep 0.02; done");
        assert!(!stop_child(&mut deaf, Duration::from_millis(150)));
        assert!(matches!(deaf.try_wait(), Ok(Some(_))));
    }

    #[test]
    fn utc_offsets_are_ordered_and_bounded() {
        let table = utc_offset_table();
        let spans: Vec<(i64, i64)> = table
            .split(',')
            .map(|p| p.split_once(':').expect("pair"))
            .map(|(a, b)| (a.parse().expect("from"), b.parse().expect("offset")))
            .collect();
        assert!(!spans.is_empty() && spans.len() <= 512);
        assert!(spans.windows(2).all(|w| w[0].0 < w[1].0 && w[0].1 != w[1].1));
        assert!(spans.iter().all(|s| s.1.abs() <= 64_800));
    }
}
