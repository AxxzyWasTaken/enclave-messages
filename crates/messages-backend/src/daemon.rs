//! Zero-GPU background APNs sync & desktop notification daemon (`enclave-messages --daemon`)
//! with zero-conflict GUI handoff (`gui_active.lock`, `daemon.lock`, `daemon.ctl`).

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};

use imsg::apns::PushIdentity;
use imsg::balloons::classify_balloon;
use imsg::error::{IMessageError, Result as ImsgResult};
use imsg::message_ops::RenamePayload;
use imsg::messages::{DeviceTarget, IdSigningKey, ReceivedEvent, random_uuid};
use imsg::store::{LocalStore, StoredAttachment, StoredMessage};
use messages_types::normalize_handle;

use crate::contacts::ContactsStore;
use crate::desktop::{
    DesktopNotifier, ensure_dir_0700, load_ui_prefs, ui_prefs_path, write_atomic_0600,
};
use crate::diagnostics::guid_prefix;
use crate::live_backend::{
    CourierBundle, DEVICE_TARGET_CACHE_TTL, KEEPALIVE_INTERVAL, MESSENGER_STATE_FILENAME,
    append_redacted_wire_error, base64_encode_standard, cache_insert_device_targets, file_sig,
    has_courier_credentials, hex_encode, is_handle_in_set, load_self_aliases,
    normalize_timestamp_ns, now_unix_ns, now_unix_secs, open_courier_bundle,
    open_local_store_resilient, preview_for_stored_message, resolve_handle_opt,
    resolve_incoming_chat_id_for_store, resolve_state_dir,
    restore_messenger_state_with_legacy_fallback, save_messenger_state_if_changed,
};

/// Exclusive `flock` lock file held by the GUI (`LiveImsgBackend`) for its entire lifetime.
pub const GUI_ACTIVE_LOCK_FILENAME: &str = "gui_active.lock";
/// Exclusive non-blocking `flock` lock file ensuring only one daemon runs per state directory.
pub const DAEMON_LOCK_FILENAME: &str = "daemon.lock";
/// Mode-`0600` Unix domain control socket for GUI <-> daemon handoff and status queries.
pub const DAEMON_CTL_SOCKET_FILENAME: &str = "daemon.ctl";

const PAUSE_READ_TIMEOUT: Duration = Duration::from_millis(5_000);
const CTL_IO_TIMEOUT: Duration = Duration::from_millis(200);
const CTL_SERVER_IO_TIMEOUT: Duration = Duration::from_millis(500);
const PAUSE_WAIT_SLICE: Duration = Duration::from_secs(2);
const APNS_POLL_SLICE: Duration = Duration::from_secs(1);
const STORE_FLUSH_DEBOUNCE: Duration = Duration::from_millis(500);
const STORE_FLUSH_MAX_DELAY: Duration = Duration::from_secs(5);
const UNCONFIGURED_RECHECK_INTERVAL: Duration = Duration::from_secs(5);
const MAX_CTL_LINE_BYTES: usize = 256;

/// Global termination flag set by `SIGTERM` / `SIGINT` handlers in daemon mode.
static GLOBAL_SHUTDOWN: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_termination_signal(_sig: libc::c_int) {
    GLOBAL_SHUTDOWN.store(true, Ordering::SeqCst);
}

#[cfg(unix)]
fn install_signal_handlers() {
    GLOBAL_SHUTDOWN.store(false, Ordering::SeqCst);
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_termination_signal as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        // Leave SA_RESTART unset so blocking syscalls wake promptly on SIGTERM/SIGINT.
        sa.sa_flags = 0;
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
    }
}

#[cfg(not(unix))]
fn install_signal_handlers() {
    GLOBAL_SHUTDOWN.store(false, Ordering::SeqCst);
}

fn open_lock_file_0600(path: &Path) -> io::Result<File> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_dir_0700(parent)?;
        }
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
        opts.mode(0o600);
        let file = opts.open(path)?;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        opts.open(path)
    }
}

#[cfg(unix)]
fn flock_ex_blocking(file: &File) -> io::Result<()> {
    use std::os::fd::AsRawFd as _;
    loop {
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

#[cfg(not(unix))]
fn flock_ex_blocking(_file: &File) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn flock_try_ex(file: &File) -> io::Result<bool> {
    use std::os::fd::AsRawFd as _;
    loop {
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(true);
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if err.kind() == io::ErrorKind::WouldBlock {
            return Ok(false);
        }
        return Err(err);
    }
}

#[cfg(not(unix))]
fn flock_try_ex(_file: &File) -> io::Result<bool> {
    Ok(true)
}

#[cfg(unix)]
fn flock_unlock(file: &File) {
    use std::os::fd::AsRawFd as _;
    unsafe {
        let _ = libc::flock(file.as_raw_fd(), libc::LOCK_UN);
    }
}

#[cfg(not(unix))]
fn flock_unlock(_file: &File) {}

/// Returns `true` if `gui_active.lock` inside `state_dir` is currently held by a GUI instance.
pub fn is_gui_active(state_dir: &Path) -> bool {
    let lock_path = state_dir.join(GUI_ACTIVE_LOCK_FILENAME);
    if !lock_path.exists() {
        return false;
    }
    let Ok(file) = OpenOptions::new().read(true).write(true).open(&lock_path) else {
        return false;
    };
    match flock_try_ex(&file) {
        Ok(true) => {
            flock_unlock(&file);
            false
        }
        Ok(false) => true,
        Err(_) => false,
    }
}

/// Read up to `max_bytes` until `\n` or EOF.
fn read_line_bounded<R: io::Read>(reader: &mut R, max_bytes: usize) -> io::Result<String> {
    let mut buf = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    while buf.len() < max_bytes {
        match reader.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                buf.push(byte[0]);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// RAII guard held by [`crate::LiveImsgBackend`] for the lifetime of the GUI backend worker.
///
/// Acquiring this guard:
/// 1. Takes an exclusive `flock(LOCK_EX)` on `<state_dir>/gui_active.lock` (`0600`).
/// 2. If `<state_dir>/daemon.ctl` exists, sends `"PAUSE\n"` and waits up to 2.5s for `"PAUSED\n"`
///    so the background sync daemon flushes `store.json` (including PQ3/Tetra ratchets) and closes
///    its APNs socket before the GUI opens `LocalStore` or connects to APNs.
///
/// Dropping this guard releases `gui_active.lock` first, then sends a best-effort `"RESUME\n"`
/// nudge to `daemon.ctl` so any paused daemon wakes immediately. If the GUI crashes, the kernel
/// automatically releases `gui_active.lock` and the daemon resumes cleanly on its next check.
pub struct GuiLeaseGuard {
    state_dir: PathBuf,
    lock_file: Option<File>,
}

impl GuiLeaseGuard {
    /// Acquire the GUI lease and pause any active background daemon for `state_dir`.
    pub fn acquire(state_dir: &Path) -> Option<Self> {
        let lock_path = state_dir.join(GUI_ACTIVE_LOCK_FILENAME);
        let file = match open_lock_file_0600(&lock_path) {
            Ok(f) => f,
            Err(err) => {
                log::warn!("Failed to open {}: {err}", lock_path.display());
                return None;
            }
        };
        if let Err(err) = flock_ex_blocking(&file) {
            log::warn!("Failed to lock {}: {err}", lock_path.display());
            return None;
        }

        request_daemon_pause(state_dir);

        Some(Self {
            state_dir: state_dir.to_path_buf(),
            lock_file: Some(file),
        })
    }
}

impl Drop for GuiLeaseGuard {
    fn drop(&mut self) {
        // Release the exclusive flock FIRST so the daemon sees gui_active.lock free immediately.
        if let Some(file) = self.lock_file.take() {
            flock_unlock(&file);
            drop(file);
        }
        notify_daemon_resume(&self.state_dir);
    }
}

#[cfg(unix)]
fn request_daemon_pause(state_dir: &Path) {
    let ctl_path = state_dir.join(DAEMON_CTL_SOCKET_FILENAME);
    if !ctl_path.exists() {
        return;
    }
    let mut stream = match UnixStream::connect(&ctl_path) {
        Ok(s) => s,
        Err(err) => {
            log::debug!(
                "Ignoring unreachable daemon control socket {}: {err}",
                ctl_path.display()
            );
            return;
        }
    };
    let _ = stream.set_write_timeout(Some(CTL_IO_TIMEOUT));
    let _ = stream.set_read_timeout(Some(PAUSE_READ_TIMEOUT));
    if let Err(err) = stream.write_all(b"PAUSE\n").and_then(|()| stream.flush()) {
        log::debug!("Failed to send PAUSE to daemon.ctl: {err}");
        return;
    }
    match read_line_bounded(&mut stream, MAX_CTL_LINE_BYTES) {
        Ok(reply) if reply.trim() == "PAUSED" => {
            log::info!("Background sync daemon paused cleanly for GUI handoff");
        }
        Ok(reply) => {
            log::warn!(
                "Unexpected reply from daemon.ctl during PAUSE handshake: '{}'",
                reply.trim()
            );
        }
        Err(err) => {
            log::warn!("Timed out waiting for daemon PAUSED reply: {err}");
        }
    }
}

#[cfg(not(unix))]
fn request_daemon_pause(_state_dir: &Path) {}

#[cfg(unix)]
fn notify_daemon_resume(state_dir: &Path) {
    let ctl_path = state_dir.join(DAEMON_CTL_SOCKET_FILENAME);
    if !ctl_path.exists() {
        return;
    }
    if let Ok(mut stream) = UnixStream::connect(&ctl_path) {
        let _ = stream.set_write_timeout(Some(CTL_IO_TIMEOUT));
        let _ = stream.set_read_timeout(Some(CTL_IO_TIMEOUT));
        let _ = stream.write_all(b"RESUME\n");
        let _ = stream.flush();
    }
}

#[cfg(not(unix))]
fn notify_daemon_resume(_state_dir: &Path) {}

/// Shared coordination state between the daemon main loop and `daemon-ctl` listener thread.
struct DaemonShared {
    pause_requested: bool,
    is_paused: bool,
    connected: bool,
    msgs_received: u64,
    shutdown: bool,
}

impl Default for DaemonShared {
    fn default() -> Self {
        Self {
            pause_requested: false,
            is_paused: false,
            connected: false,
            msgs_received: 0,
            shutdown: false,
        }
    }
}

#[cfg(unix)]
struct CtlSocketGuard {
    ctl_path: PathBuf,
    shared: Arc<(Mutex<DaemonShared>, Condvar)>,
    thread: Option<JoinHandle<()>>,
}

#[cfg(unix)]
impl Drop for CtlSocketGuard {
    fn drop(&mut self) {
        {
            let (lock, cvar) = &*self.shared;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            guard.shutdown = true;
            guard.connected = false;
            cvar.notify_all();
        }
        // Unblock `UnixListener::accept()` cleanly.
        let _ = UnixStream::connect(&self.ctl_path);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        let _ = std::fs::remove_file(&self.ctl_path);
    }
}

#[cfg(unix)]
fn handle_ctl_client(stream: &mut UnixStream, shared: &Arc<(Mutex<DaemonShared>, Condvar)>) {
    let _ = stream.set_read_timeout(Some(CTL_SERVER_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(CTL_SERVER_IO_TIMEOUT));
    let Ok(line) = read_line_bounded(stream, MAX_CTL_LINE_BYTES) else {
        return;
    };
    match line.trim() {
        "PAUSE" => {
            let (lock, cvar) = &**shared;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if !guard.is_paused {
                guard.pause_requested = true;
                cvar.notify_all();
                let deadline = Instant::now() + PAUSE_READ_TIMEOUT;
                while !guard.is_paused && !guard.shutdown {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    let (next_guard, _) = cvar
                        .wait_timeout(guard, rem)
                        .unwrap_or_else(|e| e.into_inner());
                    guard = next_guard;
                }
            }
            if guard.is_paused {
                // Once paused, `gui_active.lock` is the sole authority keeping the daemon
                // paused so a GUI crash (SIGKILL without RESUME) always recovers cleanly.
                guard.pause_requested = false;
            }
            let paused = guard.is_paused;
            drop(guard);
            if paused {
                let _ = stream.write_all(b"PAUSED\n");
                let _ = stream.flush();
            }
        }
        "RESUME" => {
            let (lock, cvar) = &**shared;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            guard.pause_requested = false;
            cvar.notify_all();
            drop(guard);
            let _ = stream.write_all(b"OK\n");
            let _ = stream.flush();
        }
        "STATUS" => {
            let (lock, _) = &**shared;
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            let payload = serde_json::json!({
                "paused": guard.is_paused,
                "connected": guard.connected,
                "msgs_received": guard.msgs_received,
            });
            drop(guard);
            let msg = format!("{payload}\n");
            let _ = stream.write_all(msg.as_bytes());
            let _ = stream.flush();
        }
        _ => {}
    }
}

/// Active in-memory daemon state held ONLY while the GUI is closed.
/// Dropped completely when paused so paused RSS stays minimal.
struct ActiveDaemonState {
    state_dir: PathBuf,
    store: LocalStore,
    ephemeral_store_dir: Option<PathBuf>,
    contacts: ContactsStore,
    notifier: DesktopNotifier,
    muted_chat_ids: HashSet<String>,
    ui_prefs_sig: Option<(Option<SystemTime>, u64)>,
    self_handle: Option<String>,
    self_aliases: HashSet<String>,
    device_target_cache: HashMap<String, (Instant, Vec<DeviceTarget>)>,
    bundle: Option<CourierBundle>,
    store_dirty: bool,
    first_dirty_at: Option<Instant>,
    last_mutation_at: Option<Instant>,
    reconnect_attempt: u32,
    next_reconnect_at: Option<Instant>,
    last_keepalive_at: Instant,
}

impl Drop for ActiveDaemonState {
    fn drop(&mut self) {
        self.flush_now();
        self.bundle = None;
        if let Some(ephemeral_dir) = self.ephemeral_store_dir.take() {
            let _ = std::fs::remove_dir_all(&ephemeral_dir);
        }
    }
}

impl ActiveDaemonState {
    fn load(state_dir: &Path) -> Self {
        let (store, ephemeral_store_dir) = open_local_store_resilient(state_dir);
        let contacts = ContactsStore::load(state_dir).unwrap_or_else(|err| {
            log::warn!("Daemon failed to load contacts.json: {err}; starting empty");
            ContactsStore::empty(state_dir)
        });
        let ui_prefs_sig = file_sig(&ui_prefs_path(state_dir));
        let ui_prefs = load_ui_prefs(state_dir);
        let notifier = DesktopNotifier::from_prefs(&ui_prefs);
        let self_handle = resolve_handle_opt(state_dir);
        let self_aliases = load_self_aliases(state_dir, self_handle.as_deref());

        Self {
            state_dir: state_dir.to_path_buf(),
            store,
            ephemeral_store_dir,
            contacts,
            notifier,
            muted_chat_ids: ui_prefs.muted_chat_ids,
            ui_prefs_sig,
            self_handle,
            self_aliases,
            device_target_cache: HashMap::new(),
            bundle: None,
            store_dirty: false,
            first_dirty_at: None,
            last_mutation_at: None,
            reconnect_attempt: 0,
            next_reconnect_at: None,
            last_keepalive_at: Instant::now(),
        }
    }

    fn refresh_ui_prefs_if_changed(&mut self) {
        let sig = file_sig(&ui_prefs_path(&self.state_dir));
        if sig != self.ui_prefs_sig {
            self.ui_prefs_sig = sig;
            let prefs = load_ui_prefs(&self.state_dir);
            self.notifier
                .update_prefs(prefs.notifications_enabled, prefs.show_notification_previews);
            self.muted_chat_ids = prefs.muted_chat_ids;
        }
    }

    fn mark_dirty(&mut self) {
        let now = Instant::now();
        if !self.store_dirty {
            self.first_dirty_at = Some(now);
        }
        self.store_dirty = true;
        self.last_mutation_at = Some(now);
    }

    fn flush_if_due(&mut self) {
        if !self.store_dirty {
            return;
        }
        let quiet_due = self
            .last_mutation_at
            .is_some_and(|t| t.elapsed() >= STORE_FLUSH_DEBOUNCE);
        let max_due = self
            .first_dirty_at
            .is_some_and(|t| t.elapsed() >= STORE_FLUSH_MAX_DELAY);
        if quiet_due || max_due {
            self.flush_now();
        }
    }

    /// Atomically persist the active messenger's PQ3/Tetra sessions and EC counters
    /// to `<state_dir>/messenger_state.json` ONLY when the content SHA-256 digest changed
    /// since the last load/write (preventing untouched sessions from clobbering newer GUI
    /// state while guaranteeing every real ratchet/counter mutation is flushed immediately).
    fn flush_messenger_state_now(&mut self) {
        if let Some(bundle) = self.bundle.as_mut() {
            if let Err(err) = save_messenger_state_if_changed(
                &self.state_dir,
                &bundle.messenger,
                &mut bundle.last_persisted_state_sha256,
            ) {
                log::warn!(
                    "Daemon failed to persist {}: {err}",
                    MESSENGER_STATE_FILENAME
                );
            }
        }
    }

    /// Persist `messenger_state.json` atomically and save `store.json` when dirty.
    /// Called on debounce expiry, before reconnect, before pause handoff, and on shutdown.
    fn flush_now(&mut self) {
        self.flush_messenger_state_now();
        if !self.store_dirty {
            return;
        }
        if let Some(bundle) = self.bundle.as_ref() {
            let _ = self.store.snapshot_messenger(&bundle.messenger);
        }
        match self.store.save() {
            Ok(()) => {
                self.store_dirty = false;
                self.first_dirty_at = None;
                self.last_mutation_at = None;
            }
            Err(err) => {
                log::warn!("Daemon failed to save store.json: {err}");
                // Retain store_dirty = true and push back flush timestamps so retries
                // occur on the next debounce window without tight-spinning or data loss.
                let now = Instant::now();
                self.first_dirty_at = Some(now);
                self.last_mutation_at = Some(now);
            }
        }
    }

    fn next_poll_slice(&self) -> Duration {
        if !self.store_dirty {
            return APNS_POLL_SLICE;
        }
        let rem_quiet = self
            .last_mutation_at
            .map(|t| STORE_FLUSH_DEBOUNCE.saturating_sub(t.elapsed()))
            .unwrap_or(Duration::ZERO);
        let rem_max = self
            .first_dirty_at
            .map(|t| STORE_FLUSH_MAX_DELAY.saturating_sub(t.elapsed()))
            .unwrap_or(Duration::ZERO);
        rem_quiet
            .min(rem_max)
            .clamp(Duration::from_millis(10), APNS_POLL_SLICE)
    }

    fn attempt_connect(&mut self) -> bool {
        let Some(handle) = self
            .self_handle
            .clone()
            .or_else(|| resolve_handle_opt(&self.state_dir))
        else {
            return false;
        };
        self.self_handle = Some(handle.clone());
        let norm = normalize_handle(&handle);
        if !norm.is_empty() {
            self.self_aliases.insert(norm);
        }

        match open_courier_bundle(&self.state_dir, &handle) {
            Ok(mut bundle) => {
                // If the GUI acquired the lease while we were connecting to APNs,
                // abort immediately without touching messenger_state.json or polling.
                if is_gui_active(&self.state_dir) {
                    log::info!("GUI took lease during daemon APNs connect; dropping bundle");
                    return false;
                }
                restore_messenger_state_with_legacy_fallback(
                    &self.state_dir,
                    &self.store,
                    &mut bundle,
                );
                let signer = IdSigningKey::Rsa {
                    key: &bundle.ids_key,
                    cert_der: &bundle.ids_cert,
                };
                if let Ok(targets) = bundle
                    .messenger
                    .query_devices(std::slice::from_ref(&handle), &signer)
                {
                    self.store.cache_peer_targets(&targets, now_unix_secs());
                    self.mark_dirty();
                }
                self.bundle = Some(bundle);
                self.device_target_cache.clear();
                self.reconnect_attempt = 0;
                self.next_reconnect_at = None;
                self.last_keepalive_at = Instant::now();
                log::info!("Daemon connected to APNs courier for {handle}");
                true
            }
            Err(err) => {
                log::warn!("Daemon APNs connect failed: {err}");
                self.schedule_backoff();
                false
            }
        }
    }

    fn schedule_backoff(&mut self) {
        self.flush_messenger_state_now();
        self.bundle = None;
        self.device_target_cache.clear();
        self.reconnect_attempt = self.reconnect_attempt.saturating_add(1);
        // Exponential backoff: 2s -> 4s -> 8s -> 16s -> 32s -> 60s.
        let backoff_secs = (1u64 << self.reconnect_attempt.min(6)).min(60);
        self.next_reconnect_at = Some(Instant::now() + Duration::from_secs(backoff_secs));
        log::info!(
            "Daemon entering APNs reconnect backoff ({backoff_secs}s, attempt #{})",
            self.reconnect_attempt
        );
    }

    /// Snapshot state and attempt one fast in-place APNs reconnect before falling back to
    /// exponential backoff. Returns `true` if still connected.
    fn handle_transport_drop(&mut self) -> bool {
        self.flush_now();
        if is_gui_active(&self.state_dir) {
            log::info!("GUI took lease before daemon APNs reconnect; dropping bundle");
            self.bundle = None;
            return false;
        }
        if let Some(bundle) = self.bundle.as_mut() {
            match bundle.messenger.reconnect(&mut bundle.lifecycle) {
                Ok(token_changed) => {
                    if is_gui_active(&self.state_dir) {
                        log::info!("GUI took lease during daemon APNs reconnect; dropping bundle");
                        self.bundle = None;
                        return false;
                    }
                    if token_changed {
                        self.device_target_cache.clear();
                    }
                    if let Some(tok) = bundle.lifecycle.token() {
                        let push_path = self.state_dir.join("push_identity.json");
                        if let Ok(Some(mut push)) = PushIdentity::load_json(&push_path) {
                            push.token = tok.to_vec();
                            let _ = push.save_json(&push_path);
                        } else {
                            let _ = write_atomic_0600(&self.state_dir.join("push_token.bin"), tok);
                        }
                    }
                    self.reconnect_attempt = 0;
                    self.next_reconnect_at = None;
                    self.last_keepalive_at = Instant::now();
                    log::info!("Daemon reconnected APNs courier in place");
                    return true;
                }
                Err(err) => {
                    log::warn!("Daemon in-place APNs reconnect failed: {err}");
                }
            }
        }
        self.schedule_backoff();
        false
    }

    fn resolve_targets(&mut self, uris: &[String]) -> ImsgResult<Vec<DeviceTarget>> {
        let handle = self
            .self_handle
            .clone()
            .ok_or_else(|| IMessageError::Auth("no active self handle".into()))?;
        let mut query_uris: Vec<String> = uris
            .iter()
            .map(|u| normalize_handle(u))
            .filter(|u| !u.is_empty())
            .collect();
        if !query_uris.iter().any(|u| u.eq_ignore_ascii_case(&handle)) {
            query_uris.push(handle);
        }
        query_uris.sort();
        query_uris.dedup();

        // Reuse cached targets within TTL to avoid repeated IDS queries during message bursts.
        let now = Instant::now();
        let mut all_cached = !query_uris.is_empty();
        let mut cached_targets = Vec::new();
        for uri in &query_uris {
            if let Some((ts, devs)) = self.device_target_cache.get(uri) {
                if now.saturating_duration_since(*ts) < DEVICE_TARGET_CACHE_TTL && !devs.is_empty()
                {
                    cached_targets.extend(devs.iter().cloned());
                    continue;
                }
            }
            all_cached = false;
            break;
        }
        if all_cached {
            return Ok(cached_targets);
        }

        let bundle = self
            .bundle
            .as_mut()
            .ok_or_else(|| IMessageError::Network("not connected to APNs courier".into()))?;
        let signer = IdSigningKey::Rsa {
            key: &bundle.ids_key,
            cert_der: &bundle.ids_cert,
        };
        let targets = bundle.messenger.query_devices(&query_uris, &signer)?;
        self.store.cache_peer_targets(&targets, now_unix_secs());
        if !targets.is_empty() {
            self.mark_dirty();
        }
        let mut by_uri: HashMap<String, Vec<DeviceTarget>> = HashMap::new();
        for t in &targets {
            let key = normalize_handle(&t.participant);
            if !key.is_empty() {
                by_uri.entry(key).or_default().push(t.clone());
            }
        }
        for (u, devs) in by_uri {
            cache_insert_device_targets(&mut self.device_target_cache, u, now, devs);
        }
        Ok(targets)
    }

    /// Process incoming APNs `ReceivedEvent`s. Returns the count of newly inserted messages.
    fn process_events(&mut self, events: Vec<ReceivedEvent>) -> u64 {
        let mut mutated = false;
        let mut new_msgs = 0u64;

        for ev in events {
            match ev {
                ReceivedEvent::Message {
                    msg,
                    sender,
                    verified,
                    wants_delivered,
                    timestamp_ns,
                    target_uri,
                } => {
                    let is_from_me = is_handle_in_set(&sender, &self.self_aliases);
                    let chat_id = resolve_incoming_chat_id_for_store(
                        &self.store,
                        &msg.group_id,
                        &msg.participants,
                        &sender,
                        target_uri.as_deref(),
                        &self.self_aliases,
                    );
                    let msg_guid = msg.id.to_uppercase();

                    let mut stored_attachments = Vec::with_capacity(msg.attachments.len());
                    for (idx, att) in msg.attachments.iter().enumerate() {
                        let att_guid = if att.name.is_empty() {
                            format!("att-{idx}")
                        } else {
                            att.name.clone()
                        };
                        stored_attachments.push(StoredAttachment {
                            guid: att_guid,
                            filename: Some(att.name.clone()),
                            mime_type: att.mime_type.clone(),
                            uti: att.uti_type.clone(),
                            mmcs_url: Some(att.mmcs_url.clone()),
                            mmcs_owner: Some(att.mmcs_owner.clone()),
                            size: Some(att.file_size),
                            local_path: None,
                            mmcs_signature_hex: (!att.signature.is_empty())
                                .then(|| hex_encode(&att.signature)),
                            decryption_key_hex: (att.decryption_key != [0u8; 32])
                                .then(|| hex_encode(&att.decryption_key)),
                            has_cloud_asset: None,
                        });
                    }

                    let msg_ts_ns = timestamp_ns
                        .map(normalize_timestamp_ns)
                        .unwrap_or_else(now_unix_ns);

                    let stored = StoredMessage {
                        guid: msg_guid,
                        chat_id: chat_id.clone(),
                        sender: sender.clone(),
                        text: if msg.text.is_empty() {
                            None
                        } else {
                            Some(msg.text.clone())
                        },
                        subject: msg.subject.clone(),
                        timestamp_ns: Some(msg_ts_ns),
                        is_from_me,
                        verified,
                        reply_to_guid: msg.reply_to_guid.clone(),
                        effect_id: msg.effect.clone(),
                        is_audio_message: msg.is_audio_message,
                        attachments: stored_attachments,
                        ..Default::default()
                    };
                    let is_new = self.store.upsert_message(stored.clone());
                    mutated = true;
                    if is_new {
                        new_msgs = new_msgs.saturating_add(1);
                    }

                    if msg.group_name.is_some() || msg.group_version > 0 {
                        if let Some(name) = &msg.group_name {
                            let synthetic = ReceivedEvent::Rename {
                                payload: RenamePayload {
                                    new_name: name.clone(),
                                    old_name: None,
                                    participants: msg.participants.clone(),
                                    sender_guid: Some(chat_id.clone()),
                                },
                                meta: Default::default(),
                            };
                            self.store.apply_event(&synthetic);
                        }
                    }

                    // Send delivery receipt (`c = 101`) when requested by peer (never for self sync copies).
                    if wants_delivered && !is_from_me {
                        if let Ok(targets) = self.resolve_targets(std::slice::from_ref(&sender)) {
                            if let Some(bundle) = self.bundle.as_mut() {
                                let _ = bundle
                                    .messenger
                                    .send_receipt_with_self_sync(101, &msg.id, &targets);
                            }
                        }
                    }

                    if is_new && !is_from_me {
                        self.refresh_ui_prefs_if_changed();
                        if !self.muted_chat_ids.contains(&chat_id) {
                            let title = self.contacts.display_name_for(&sender);
                            let preview = preview_for_stored_message(&stored, None);
                            self.notifier.notify_message(&title, &preview);
                        }
                    }
                }
                ReceivedEvent::Balloon { payload, meta } => {
                    let sender = meta.sender.clone().unwrap_or_default();
                    let is_from_me = is_handle_in_set(&sender, &self.self_aliases);
                    let chat_id = resolve_incoming_chat_id_for_store(
                        &self.store,
                        payload.sender_guid.as_deref().unwrap_or(""),
                        &payload.participants,
                        &sender,
                        None,
                        &self.self_aliases,
                    );
                    let guid = meta
                        .uuid
                        .clone()
                        .unwrap_or_else(|| random_uuid().1)
                        .to_uppercase();
                    let balloon_bundle_id = (!payload.app.bundle_id.trim().is_empty())
                        .then(|| payload.app.bundle_id.clone());
                    let balloon_payload_b64 = payload
                        .balloon_part
                        .as_deref()
                        .filter(|b| !b.is_empty())
                        .map(base64_encode_standard);
                    let stored = StoredMessage {
                        guid,
                        chat_id: chat_id.clone(),
                        sender: sender.clone(),
                        text: if payload.text.is_empty() {
                            None
                        } else {
                            Some(payload.text.clone())
                        },
                        timestamp_ns: Some(
                            meta.timestamp_ns
                                .map(normalize_timestamp_ns)
                                .unwrap_or_else(now_unix_ns),
                        ),
                        is_from_me,
                        verified: meta.verified,
                        balloon_bundle_id,
                        balloon_payload_b64,
                        ..Default::default()
                    };
                    let is_new = self.store.upsert_message(stored.clone());
                    mutated = true;
                    if is_new {
                        new_msgs = new_msgs.saturating_add(1);
                    }
                    if is_new && !is_from_me {
                        self.refresh_ui_prefs_if_changed();
                        if !self.muted_chat_ids.contains(&chat_id) {
                            let title = self.contacts.display_name_for(&sender);
                            let parsed = classify_balloon(&payload).ok();
                            let preview = preview_for_stored_message(&stored, parsed.as_ref());
                            self.notifier.notify_message(&title, &preview);
                        }
                    }
                }
                ReceivedEvent::Read {
                    ref uuid,
                    ref sender,
                    ..
                } => {
                    let from_self = sender
                        .as_deref()
                        .is_some_and(|s| is_handle_in_set(s, &self.self_aliases));
                    if from_self {
                        if let Some(chat_id) = uuid
                            .as_deref()
                            .and_then(|u| self.store.get_message(u))
                            .map(|m| m.chat_id.clone())
                        {
                            self.store.mark_chat_read(&chat_id);
                            mutated = true;
                        }
                    } else if self.store.apply_event(&ev) {
                        mutated = true;
                    }
                }
                ReceivedEvent::Reaction { .. }
                | ReceivedEvent::Edit { .. }
                | ReceivedEvent::Unsend { .. }
                | ReceivedEvent::Delivered { .. }
                | ReceivedEvent::Played { .. }
                | ReceivedEvent::Rename { .. }
                | ReceivedEvent::Participants { .. }
                | ReceivedEvent::GroupPhoto { .. } => {
                    if self.store.apply_event(&ev) {
                        mutated = true;
                    }
                }
                ReceivedEvent::SendConfirm { uuid, status } if status != 0 => {
                    self.device_target_cache.clear();
                    log::error!(
                        "Daemon SendConfirm delivery failed (guid={}, status={status})",
                        uuid.as_deref().map(guid_prefix).unwrap_or("-")
                    );
                }
                ReceivedEvent::Error {
                    for_uuid,
                    status,
                    error,
                    ..
                } => {
                    let detail = error.unwrap_or_else(|| format!("status={status:?}"));
                    log::error!(
                        "Daemon received wire Error (guid={}, status={status:?}): {detail}",
                        for_uuid.as_deref().map(guid_prefix).unwrap_or("-")
                    );
                }
                ReceivedEvent::DecodeError {
                    command,
                    outer_keys,
                    error,
                } => {
                    log::warn!(
                        "Daemon wire decode error (cmd={command}, keys={:?}): {error}",
                        outer_keys
                    );
                    append_redacted_wire_error(&self.state_dir, command, &outer_keys, &error);
                }
                ReceivedEvent::RegistrationRefreshRequired { command } => {
                    self.device_target_cache.clear();
                    log::warn!(
                        "Daemon received IDS registration refresh request (command={command})"
                    );
                }
                _ => {}
            }
        }

        // Persist PQ3/Tetra ratchets and EC replay windows immediately after every incoming
        // event batch (including c=100, c=101, c=120/130 eviction, and DecodeError).
        self.flush_messenger_state_now();
        if mutated {
            self.mark_dirty();
        }
        new_msgs
    }
}

/// Run the zero-GPU, zero-UI background APNs sync & desktop notification daemon.
///
/// Enforces single-instance execution via `daemon.lock`, pauses and releases APNs + in-memory
/// state seamlessly whenever the GUI holds `gui_active.lock` or sends `"PAUSE\n"` over
/// `daemon.ctl`, and exits cleanly with flushed `store.json` on `SIGTERM`/`SIGINT`.
pub fn run_sync_daemon(state_dir_override: Option<PathBuf>) -> io::Result<()> {
    let state_dir = resolve_state_dir(state_dir_override);
    install_signal_handlers();
    let stop = Arc::new(AtomicBool::new(false));
    run_sync_daemon_with_hooks(state_dir, stop, true, None)
}

fn run_sync_daemon_with_hooks(
    state_dir: PathBuf,
    stop: Arc<AtomicBool>,
    check_global_signal: bool,
    state_loaded_hook: Option<Arc<AtomicBool>>,
) -> io::Result<()> {
    ensure_dir_0700(&state_dir)?;

    let daemon_lock_path = state_dir.join(DAEMON_LOCK_FILENAME);
    let _daemon_lock = open_lock_file_0600(&daemon_lock_path)?;
    if !flock_try_ex(&_daemon_lock)? {
        log::info!(
            "enclave-messages daemon is already running for {}; exiting cleanly",
            state_dir.display()
        );
        return Ok(());
    }

    let shared = Arc::new((Mutex::new(DaemonShared::default()), Condvar::new()));

    #[cfg(unix)]
    let _ctl_guard = {
        use std::os::unix::fs::PermissionsExt as _;
        let ctl_path = state_dir.join(DAEMON_CTL_SOCKET_FILENAME);
        let _ = std::fs::remove_file(&ctl_path);
        let listener = UnixListener::bind(&ctl_path)?;
        let _ = std::fs::set_permissions(&ctl_path, std::fs::Permissions::from_mode(0o600));
        let ctl_shared = shared.clone();
        let ctl_stop = stop.clone();
        let thread = thread::Builder::new()
            .name("enclave-daemon-ctl".to_owned())
            .spawn(move || {
                for incoming in listener.incoming() {
                    let shutting_down = ctl_stop.load(Ordering::Acquire)
                        || (check_global_signal && GLOBAL_SHUTDOWN.load(Ordering::Acquire))
                        || ctl_shared
                            .0
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .shutdown;
                    if shutting_down {
                        break;
                    }
                    match incoming {
                        Ok(mut stream) => handle_ctl_client(&mut stream, &ctl_shared),
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                        Err(err) => {
                            log::debug!("daemon.ctl accept error: {err}");
                        }
                    }
                }
            })?;
        CtlSocketGuard {
            ctl_path,
            shared: shared.clone(),
            thread: Some(thread),
        }
    };

    let should_stop = || {
        stop.load(Ordering::Acquire)
            || (check_global_signal && GLOBAL_SHUTDOWN.load(Ordering::Acquire))
    };

    log::info!(
        "Enclave background sync daemon started (state_dir={})",
        state_dir.display()
    );

    let mut active: Option<ActiveDaemonState> = None;
    let mut last_unconfigured_check = Instant::now() - UNCONFIGURED_RECHECK_INTERVAL;

    while !should_stop() {
        let pause_requested = shared
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pause_requested;
        if pause_requested || is_gui_active(&state_dir) {
            if let Some(mut state) = active.take() {
                state.flush_now();
                // Drop APNs bundle, LocalStore, and ContactsStore from RAM while GUI owns the session.
                drop(state);
            }
            if let Some(hook) = &state_loaded_hook {
                hook.store(false, Ordering::Release);
            }

            {
                let (lock, cvar) = &*shared;
                let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                guard.is_paused = true;
                guard.connected = false;
                guard.pause_requested = false;
                cvar.notify_all();
            }

            log::info!("Daemon paused while GUI is active (APNs closed, state dropped from RAM)");

            // Zero-CPU paused wait loop until GUI releases `gui_active.lock` or shutdown arrives.
            loop {
                if should_stop() {
                    break;
                }
                let (lock, cvar) = &*shared;
                let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                if !guard.pause_requested && !is_gui_active(&state_dir) {
                    guard.is_paused = false;
                    cvar.notify_all();
                    log::info!("GUI released lease; daemon resuming background sync");
                    break;
                }
                let _ = cvar
                    .wait_timeout(guard, PAUSE_WAIT_SLICE)
                    .unwrap_or_else(|e| e.into_inner());
            }

            // Force immediate credential/state check after GUI closes (user may have finished setup).
            last_unconfigured_check = Instant::now() - UNCONFIGURED_RECHECK_INTERVAL;
            continue;
        }

        // Load fresh store/contacts/prefs whenever transitioning from startup or pause into active mode.
        let state = active.get_or_insert_with(|| {
            let loaded = ActiveDaemonState::load(&state_dir);
            if let Some(hook) = &state_loaded_hook {
                hook.store(true, Ordering::Release);
            }
            loaded
        });

        // Debounced atomic flush for any pending store mutations.
        state.flush_if_due();

        if state.bundle.is_none() {
            // Check whether courier credentials + handle exist before attempting APNs connect.
            if !has_courier_credentials(&state_dir) || state.self_handle.is_none() {
                if last_unconfigured_check.elapsed() >= UNCONFIGURED_RECHECK_INTERVAL {
                    last_unconfigured_check = Instant::now();
                    state.self_handle = resolve_handle_opt(&state_dir);
                    if state.self_handle.is_some() && has_courier_credentials(&state_dir) {
                        state.self_aliases =
                            load_self_aliases(&state_dir, state.self_handle.as_deref());
                        continue;
                    }
                }
                let (lock, cvar) = &*shared;
                let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                if !guard.pause_requested && !should_stop() {
                    let wait = UNCONFIGURED_RECHECK_INTERVAL
                        .saturating_sub(last_unconfigured_check.elapsed())
                        .clamp(Duration::from_millis(50), PAUSE_WAIT_SLICE);
                    let _ = cvar
                        .wait_timeout(guard, wait)
                        .unwrap_or_else(|e| e.into_inner());
                }
                continue;
            }

            if let Some(at) = state.next_reconnect_at {
                let rem = at.saturating_duration_since(Instant::now());
                if !rem.is_zero() {
                    let (lock, cvar) = &*shared;
                    let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                    if !guard.pause_requested && !should_stop() {
                        let _ = cvar
                            .wait_timeout(guard, rem.min(PAUSE_WAIT_SLICE))
                            .unwrap_or_else(|e| e.into_inner());
                    }
                    continue;
                }
            }

            let ok = state.attempt_connect();
            shared
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .connected = ok;
            continue;
        }

        // Connected: send periodic APNs keepalive every 4 minutes.
        if state.last_keepalive_at.elapsed() >= KEEPALIVE_INTERVAL {
            let ka_err = state
                .bundle
                .as_mut()
                .and_then(|b| b.messenger.courier.keepalive().err());
            if let Some(err) = ka_err {
                log::warn!("Daemon APNs keepalive failed: {err}");
                let still_connected = state.handle_transport_drop();
                shared
                    .0
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .connected = still_connected;
                continue;
            }
            state.last_keepalive_at = Instant::now();
        }

        let poll_slice = state.next_poll_slice();
        let poll_res = {
            let Some(bundle) = state.bundle.as_mut() else {
                continue;
            };
            let signer = IdSigningKey::Rsa {
                key: &bundle.ids_key,
                cert_der: &bundle.ids_cert,
            };
            let known = HashMap::new();
            bundle
                .messenger
                .poll_messages_with_signer(poll_slice, &known, Some(&signer))
        };

        match poll_res {
            Ok(events) => {
                if !events.is_empty() {
                    let new_msgs = state.process_events(events);
                    if new_msgs > 0 {
                        let mut guard = shared.0.lock().unwrap_or_else(|e| e.into_inner());
                        guard.msgs_received = guard.msgs_received.saturating_add(new_msgs);
                    }
                }
            }
            Err(e @ (IMessageError::Network(_) | IMessageError::Apns(_) | IMessageError::Io(_))) => {
                if should_stop() {
                    break;
                }
                log::warn!("Daemon APNs transport error: {e}");
                let still_connected = state.handle_transport_drop();
                shared
                    .0
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .connected = still_connected;
            }
            Err(e) => {
                log::warn!("Daemon APNs decode error (staying connected): {e}");
                // Flush any PQ3/EC ratchet steps committed on earlier packets before the error.
                state.flush_messenger_state_now();
            }
        }
    }

    if let Some(mut state) = active.take() {
        state.flush_now();
        drop(state);
    }
    if let Some(hook) = &state_loaded_hook {
        hook.store(false, Ordering::Release);
    }

    log::info!("Enclave background sync daemon stopped cleanly");
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use imsg::message_ops::{AttachmentXml, EditPayload, Reaction, ReactionPayload, UnsendPayload};
    use imsg::messages::{EventMeta, IMMessage};
    use std::os::unix::fs::PermissionsExt as _;

    fn temp_state_dir(name: &str) -> PathBuf {
        let (_, id) = random_uuid();
        let dir = std::env::temp_dir().join(format!("enclave-msg-daemon-{name}-{}", &id[..8]));
        let _ = std::fs::remove_dir_all(&dir);
        ensure_dir_0700(&dir).unwrap();
        dir
    }

    fn query_ctl(state_dir: &Path, cmd: &str) -> io::Result<String> {
        let mut stream = UnixStream::connect(state_dir.join(DAEMON_CTL_SOCKET_FILENAME))?;
        stream.set_write_timeout(Some(Duration::from_secs(1)))?;
        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        stream.write_all(cmd.as_bytes())?;
        stream.flush()?;
        read_line_bounded(&mut stream, MAX_CTL_LINE_BYTES)
    }

    fn wait_for_ctl_ready(state_dir: &Path) {
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if query_ctl(state_dir, "STATUS\n").is_ok() {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("timed out waiting for daemon.ctl at {}", state_dir.display());
    }

    fn parse_status(state_dir: &Path) -> serde_json::Value {
        let raw = query_ctl(state_dir, "STATUS\n").expect("STATUS query");
        serde_json::from_str(raw.trim()).expect("valid STATUS JSON")
    }

    #[test]
    fn daemon_lock_enforces_single_instance() {
        let dir = temp_state_dir("single");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let dir_bg = dir.clone();

        let handle = thread::spawn(move || {
            run_sync_daemon_with_hooks(dir_bg, stop_bg, false, None).unwrap();
        });
        wait_for_ctl_ready(&dir);

        // Verify 0600 permissions on daemon.lock and daemon.ctl.
        let lock_mode = std::fs::metadata(dir.join(DAEMON_LOCK_FILENAME))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let ctl_mode = std::fs::metadata(dir.join(DAEMON_CTL_SOCKET_FILENAME))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(lock_mode, 0o600);
        assert_eq!(ctl_mode, 0o600);

        // Second daemon instance must exit Ok(()) immediately without disturbing the first.
        let started = Instant::now();
        let second = run_sync_daemon_with_hooks(
            dir.clone(),
            Arc::new(AtomicBool::new(false)),
            false,
            None,
        );
        assert!(second.is_ok());
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "second daemon took too long to detect existing lock"
        );

        // First daemon is still alive and serving STATUS.
        let status = parse_status(&dir);
        assert_eq!(status["paused"], serde_json::json!(false));

        // Clean shutdown removes daemon.ctl.
        stop.store(true, Ordering::SeqCst);
        let _ = query_ctl(&dir, "RESUME\n");
        handle.join().unwrap();
        assert!(!dir.join(DAEMON_CTL_SOCKET_FILENAME).exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gui_lease_guard_pauses_and_resumes_daemon_handoff() {
        let dir = temp_state_dir("handoff");
        let stop = Arc::new(AtomicBool::new(false));
        let loaded = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let loaded_bg = loaded.clone();
        let dir_bg = dir.clone();

        let handle = thread::spawn(move || {
            run_sync_daemon_with_hooks(dir_bg, stop_bg, false, Some(loaded_bg)).unwrap();
        });
        wait_for_ctl_ready(&dir);

        // Wait briefly for active state to load.
        let load_deadline = Instant::now() + Duration::from_secs(2);
        while !loaded.load(Ordering::Acquire) && Instant::now() < load_deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(loaded.load(Ordering::Acquire), "daemon should load active state");
        assert_eq!(parse_status(&dir)["paused"], serde_json::json!(false));

        // GUI acquires GuiLeaseGuard -> daemon must pause and drop state within < 500ms.
        let pause_start = Instant::now();
        let lease = GuiLeaseGuard::acquire(&dir).expect("GuiLeaseGuard acquired");
        let pause_elapsed = pause_start.elapsed();
        assert!(
            pause_elapsed < Duration::from_millis(500),
            "GUI handoff pause took {pause_elapsed:?} (expected < 500ms)"
        );

        assert!(is_gui_active(&dir));
        let gui_lock_mode = std::fs::metadata(dir.join(GUI_ACTIVE_LOCK_FILENAME))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(gui_lock_mode, 0o600);
        assert!(
            !loaded.load(Ordering::Acquire),
            "daemon must drop in-memory store/contacts while paused"
        );
        let paused_status = parse_status(&dir);
        assert_eq!(paused_status["paused"], serde_json::json!(true));
        assert_eq!(paused_status["connected"], serde_json::json!(false));

        // Drop GuiLeaseGuard -> daemon must resume promptly and reload active state.
        let resume_start = Instant::now();
        drop(lease);
        let resume_deadline = Instant::now() + Duration::from_secs(1);
        while Instant::now() < resume_deadline {
            if parse_status(&dir)["paused"] == serde_json::json!(false)
                && loaded.load(Ordering::Acquire)
            {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(parse_status(&dir)["paused"], serde_json::json!(false));
        assert!(loaded.load(Ordering::Acquire));
        assert!(
            resume_start.elapsed() < Duration::from_millis(500),
            "daemon resume took {:?} (expected < 500ms)",
            resume_start.elapsed()
        );

        stop.store(true, Ordering::SeqCst);
        let _ = query_ctl(&dir, "RESUME\n");
        handle.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_ipc_returns_valid_secret_free_json() {
        let dir = temp_state_dir("status");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let dir_bg = dir.clone();

        let handle = thread::spawn(move || {
            run_sync_daemon_with_hooks(dir_bg, stop_bg, false, None).unwrap();
        });
        wait_for_ctl_ready(&dir);

        let status = parse_status(&dir);
        let obj = status.as_object().expect("STATUS must be a JSON object");
        assert_eq!(obj.len(), 3, "STATUS must contain only 3 non-secret fields");
        assert!(obj["paused"].is_boolean());
        assert!(obj["connected"].is_boolean());
        assert!(obj["msgs_received"].is_u64());
        assert_eq!(obj["paused"], serde_json::json!(false));
        assert_eq!(obj["connected"], serde_json::json!(false));
        assert_eq!(obj["msgs_received"], serde_json::json!(0));

        stop.store(true, Ordering::SeqCst);
        let _ = query_ctl(&dir, "RESUME\n");
        handle.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn daemon_starts_paused_when_gui_already_active() {
        let dir = temp_state_dir("gui-first");
        let lease = GuiLeaseGuard::acquire(&dir).expect("acquire GUI lease before daemon");

        let stop = Arc::new(AtomicBool::new(false));
        let loaded = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let loaded_bg = loaded.clone();
        let dir_bg = dir.clone();

        let handle = thread::spawn(move || {
            run_sync_daemon_with_hooks(dir_bg, stop_bg, false, Some(loaded_bg)).unwrap();
        });
        wait_for_ctl_ready(&dir);

        let deadline = Instant::now() + Duration::from_secs(1);
        while parse_status(&dir)["paused"] != serde_json::json!(true) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(parse_status(&dir)["paused"], serde_json::json!(true));
        assert!(!loaded.load(Ordering::Acquire));

        drop(lease);
        let resume_deadline = Instant::now() + Duration::from_secs(1);
        while Instant::now() < resume_deadline {
            if parse_status(&dir)["paused"] == serde_json::json!(false)
                && loaded.load(Ordering::Acquire)
            {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(parse_status(&dir)["paused"], serde_json::json!(false));
        assert!(loaded.load(Ordering::Acquire));

        stop.store(true, Ordering::SeqCst);
        let _ = query_ctl(&dir, "RESUME\n");
        handle.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn daemon_process_events_persists_messages_mutations_and_wire_errors() {
        let dir = temp_state_dir("events");
        let mut state = ActiveDaemonState::load(&dir);
        state.self_handle = Some("mailto:me@example.com".to_owned());
        state.self_aliases.insert("mailto:me@example.com".to_owned());
        state.notifier.update_prefs(false, false);

        let mut msg = IMMessage::new_text(
            "Hello daemon",
            vec![
                "mailto:alice@example.com".to_owned(),
                "mailto:me@example.com".to_owned(),
            ],
            "mailto:alice@example.com".to_owned(),
        );
        msg.id = "daemon-msg-1".to_owned();
        msg.attachments.push(AttachmentXml {
            name: "photo.jpg".to_owned(),
            mmcs_url: "https://example.invalid/mmcs".to_owned(),
            mmcs_owner: "owner-1".to_owned(),
            signature: vec![0xab, 0xcd],
            decryption_key: [0x11; 32],
            file_size: 4096,
            mime_type: Some("image/jpeg".to_owned()),
            uti_type: Some("public.jpeg".to_owned()),
            width: None,
            height: None,
            is_inline: false,
            audio_transcription: None,
            iris: None,
            genmoji: None,
            sticker: None,
        });

        let new_count = state.process_events(vec![
            ReceivedEvent::Message {
                msg,
                sender: "mailto:alice@example.com".to_owned(),
                verified: Some(true),
                wants_delivered: false,
                timestamp_ns: Some(1_798_062_200_000_000_000),
                target_uri: Some("mailto:me@example.com".to_owned()),
            },
            ReceivedEvent::Reaction {
                payload: ReactionPayload {
                    target_guid: "DAEMON-MSG-1".to_owned(),
                    target_part: Some(0),
                    reaction: Reaction::Heart,
                    enable: true,
                    target_text: String::new(),
                    after_guid: None,
                    participants: vec!["mailto:alice@example.com".to_owned()],
                    sender_guid: None,
                    group_name: None,
                    sticker_attachment: None,
                },
                meta: EventMeta {
                    sender: Some("mailto:alice@example.com".to_owned()),
                    ..Default::default()
                },
            },
            ReceivedEvent::Edit {
                payload: EditPayload {
                    target_guid: "DAEMON-MSG-1".to_owned(),
                    part_index: 0,
                    new_text: "Hello daemon (edited)".to_owned(),
                    new_html: None,
                },
                meta: EventMeta {
                    sender: Some("mailto:alice@example.com".to_owned()),
                    ..Default::default()
                },
            },
            ReceivedEvent::DecodeError {
                command: 140,
                outer_keys: vec!["c".to_owned(), "t".to_owned()],
                error: "unsupported test frame".to_owned(),
            },
        ]);
        assert_eq!(new_count, 1);
        assert!(state.store_dirty);
        state.flush_now();
        assert!(!state.store_dirty);

        // Reload from disk to verify atomic store persistence + attachment key/signature retention.
        let reloaded = LocalStore::open(&dir).expect("reopen store");
        let stored = reloaded
            .get_message("DAEMON-MSG-1")
            .expect("persisted message");
        assert_eq!(stored.chat_id, "mailto:alice@example.com");
        assert_eq!(stored.text.as_deref(), Some("Hello daemon (edited)"));
        assert_eq!(stored.reactions.len(), 1);
        assert_eq!(stored.attachments.len(), 1);
        assert_eq!(
            stored.attachments[0].mmcs_signature_hex.as_deref(),
            Some("abcd")
        );
        assert_eq!(
            stored.attachments[0].decryption_key_hex.as_deref(),
            Some("1111111111111111111111111111111111111111111111111111111111111111")
        );

        // Unsend mutation also persists cleanly.
        let _ = state.process_events(vec![ReceivedEvent::Unsend {
            payload: UnsendPayload {
                target_guid: "DAEMON-MSG-1".to_owned(),
                part_index: 0,
            },
            meta: EventMeta {
                sender: Some("mailto:alice@example.com".to_owned()),
                ..Default::default()
            },
        }]);
        state.flush_now();
        let reloaded2 = LocalStore::open(&dir).expect("reopen store 2");
        assert!(reloaded2.get_message("DAEMON-MSG-1").unwrap().unsent);

        // Secret-free wire error log was written.
        let wire_log = std::fs::read_to_string(dir.join("wire_errors.log")).expect("wire_errors.log");
        assert!(wire_log.contains("cmd=140"));
        assert!(wire_log.contains("keys=[c,t]"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_backend_pauses_and_resumes_daemon_end_to_end() {
        use crate::LiveImsgBackend;
        use messages_types::{BackendEvent, BackendHandle};

        let dir = temp_state_dir("live-e2e");
        // Seed store.json so LiveImsgBackend proves it reads fresh state after pausing the daemon.
        let mut seed_store = LocalStore::open(&dir).unwrap();
        seed_store.upsert_message(StoredMessage {
            guid: "E2E-1".to_owned(),
            chat_id: "mailto:sam@example.com".to_owned(),
            sender: "mailto:sam@example.com".to_owned(),
            text: Some("Synced while GUI was closed".to_owned()),
            timestamp_ns: Some(1_798_062_300_000_000_000),
            is_from_me: false,
            verified: Some(true),
            ..Default::default()
        });
        seed_store.save().unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let loaded = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let loaded_bg = loaded.clone();
        let dir_bg = dir.clone();

        let handle = thread::spawn(move || {
            run_sync_daemon_with_hooks(dir_bg, stop_bg, false, Some(loaded_bg)).unwrap();
        });
        wait_for_ctl_ready(&dir);

        let load_deadline = Instant::now() + Duration::from_secs(2);
        while !loaded.load(Ordering::Acquire) && Instant::now() < load_deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(parse_status(&dir)["paused"], serde_json::json!(false));

        // Start real GUI LiveImsgBackend -> daemon must pause automatically and GUI must load store.
        let backend = LiveImsgBackend::with_state_dir(dir.clone(), None);
        let snap_deadline = Instant::now() + Duration::from_secs(3);
        let mut saw_msg = false;
        while Instant::now() < snap_deadline {
            if let Some(BackendEvent::InitialSnapshot { chats, .. }) = backend.try_recv() {
                assert_eq!(chats.len(), 1);
                assert_eq!(chats[0].id, "mailto:sam@example.com");
                saw_msg = true;
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(saw_msg, "LiveImsgBackend should receive InitialSnapshot");
        assert_eq!(parse_status(&dir)["paused"], serde_json::json!(true));
        assert!(!loaded.load(Ordering::Acquire));

        // Drop GUI backend -> daemon must resume automatically within < 500ms.
        drop(backend);
        let resume_deadline = Instant::now() + Duration::from_secs(1);
        while Instant::now() < resume_deadline {
            if parse_status(&dir)["paused"] == serde_json::json!(false)
                && loaded.load(Ordering::Acquire)
            {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(parse_status(&dir)["paused"], serde_json::json!(false));
        assert!(loaded.load(Ordering::Acquire));

        stop.store(true, Ordering::SeqCst);
        let _ = query_ctl(&dir, "RESUME\n");
        handle.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pause_while_already_paused_does_not_deadlock_if_gui_crashes_without_resume() {
        let dir = temp_state_dir("pause-crash-recovery");

        // Hold gui_active.lock directly (without GuiLeaseGuard::drop sending RESUME)
        // to simulate a GUI process that later crashes with SIGKILL.
        let lock_file = open_lock_file_0600(&dir.join(GUI_ACTIVE_LOCK_FILENAME)).unwrap();
        flock_ex_blocking(&lock_file).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let loaded = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let loaded_bg = loaded.clone();
        let dir_bg = dir.clone();

        let handle = thread::spawn(move || {
            run_sync_daemon_with_hooks(dir_bg, stop_bg, false, Some(loaded_bg)).unwrap();
        });
        wait_for_ctl_ready(&dir);

        // Wait for daemon to observe gui_active.lock and enter paused state.
        let deadline = Instant::now() + Duration::from_secs(2);
        while parse_status(&dir)["paused"] != serde_json::json!(true) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(parse_status(&dir)["paused"], serde_json::json!(true));
        assert!(!loaded.load(Ordering::Acquire));

        // Send PAUSE while daemon is ALREADY paused (reproduces the common GuiLeaseGuard
        // race where daemon notices gui_active.lock before receiving "PAUSE\n").
        let reply = query_ctl(&dir, "PAUSE\n").expect("PAUSE reply");
        assert_eq!(reply.trim(), "PAUSED");

        // Simulate GUI SIGKILL: release gui_active.lock WITHOUT sending "RESUME\n"!
        flock_unlock(&lock_file);
        drop(lock_file);

        // Daemon must automatically recover and resume within PAUSE_WAIT_SLICE (+ margin)
        // instead of deadlocking forever on stale `pause_requested = true`.
        let resume_deadline = Instant::now() + PAUSE_WAIT_SLICE + Duration::from_secs(2);
        while Instant::now() < resume_deadline {
            if parse_status(&dir)["paused"] == serde_json::json!(false)
                && loaded.load(Ordering::Acquire)
            {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert_eq!(
            parse_status(&dir)["paused"],
            serde_json::json!(false),
            "daemon must recover automatically after GUI crash without RESUME"
        );
        assert!(loaded.load(Ordering::Acquire));

        stop.store(true, Ordering::SeqCst);
        let _ = query_ctl(&dir, "RESUME\n");
        handle.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
