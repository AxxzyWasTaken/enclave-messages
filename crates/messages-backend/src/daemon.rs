//! Zero-GPU background APNs sync & desktop notification daemon (`enclave-messages --daemon`)
//! with zero-conflict GUI handoff (`gui_active.lock`, `daemon.lock`, `daemon.ctl`).

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "linux")]
use std::sync::atomic::AtomicI32;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};

use imsg::apns::PushIdentity;
use imsg::balloons::classify_balloon_graceful;
use imsg::error::{IMessageError, Result as ImsgResult};
use imsg::message_ops::RenamePayload;
use imsg::messages::{DeviceTarget, IdSigningKey, ReceivedEvent, random_uuid};
use imsg::mmcs::resolve_media_type;
use imsg::sms_reg::SmsRelayEvent;
use imsg::store::{LocalStore, StoredAttachment, StoredMessage};
use messages_types::normalize_handle;

use crate::contacts::{ContactsStore, maybe_convert_heic_to_png};
use crate::desktop::{
    DesktopNotifier, ensure_dir_0700, load_ui_prefs, ui_prefs_path, write_atomic_0600,
};
use crate::diagnostics::guid_prefix;
use crate::live_backend::{
    APNS_BURST_POLL_SLICE, APNS_BURST_QUIET_THRESHOLD, APNS_POST_CONNECT_BURST_WINDOW,
    AUTO_REREGISTER_COOLDOWN, CLOUD_ENRICHMENT_VERSION, CourierBundle, DEVICE_TARGET_CACHE_TTL,
    KEEPALIVE_INTERVAL, MESSENGER_STATE_FILENAME, MSG_ZONE, PEER_TARGETS_CACHE_FILENAME,
    PeerTargetsCache, SleepWakeDetector, append_redacted_wire_error, base64_encode_standard,
    cache_insert_device_targets, fetch_daemon_cloudkit_delta, file_sig,
    filter_receipt_targets_for_sender, has_courier_credentials, has_ids_reregister_prereqs,
    hex_encode, ids_registration_due, is_handle_in_set, is_peer_key_verification_error,
    load_cloud_chat_aliases_map, load_self_aliases, merge_incoming_apns_with_existing,
    normalize_timestamp_ns, now_unix_ns, now_unix_secs, open_courier_bundle,
    open_local_store_resilient, pcs_messages3_path, preview_for_stored_message,
    project_message_record_into_store, refresh_ids_registration_for_dir, resolve_handle_opt,
    resolve_incoming_chat_id_for_store, resolve_state_dir,
    restore_messenger_state_with_legacy_fallback, save_downloaded_attachment,
    save_messenger_state_if_changed,
};
#[cfg(target_os = "linux")]
use crate::net_watch::{
    APNS_TCP_KEEPCNT, APNS_TCP_KEEPIDLE_SECS, APNS_TCP_KEEPINTVL_SECS, APNS_TCP_USER_TIMEOUT_MS,
    NetlinkRouteMonitor, check_tcp_health_on_fd, configure_tcp_keepalive_on_fd,
};

/// Exclusive `flock` lock file held by the GUI (`LiveImsgBackend`) for its entire lifetime.
pub const GUI_ACTIVE_LOCK_FILENAME: &str = "gui_active.lock";
/// Exclusive `flock` lock file serializing ownership of `store.json`, `messenger_state.json`,
/// and the live APNs courier session between the GUI and the background daemon.
pub const SESSION_LOCK_FILENAME: &str = "session.lock";
/// Exclusive non-blocking `flock` lock file ensuring only one daemon runs per state directory.
pub const DAEMON_LOCK_FILENAME: &str = "daemon.lock";
/// Mode-`0600` Unix domain control socket for GUI <-> daemon handoff and status queries.
pub const DAEMON_CTL_SOCKET_FILENAME: &str = "daemon.ctl";

const PAUSE_READ_TIMEOUT: Duration = Duration::from_millis(5_000);
const CTL_IO_TIMEOUT: Duration = Duration::from_millis(200);
const CTL_SERVER_IO_TIMEOUT: Duration = Duration::from_millis(500);
const PAUSE_WAIT_SLICE: Duration = Duration::from_secs(2);
/// Fallback idle APNs socket read timeout used ONLY when no OS-pollable socket fd is
/// available (e.g. non-Linux targets or if socket fd discovery falls back).
/// On Linux, steady-state idle sleeps in kernel `poll(apns_fd, eventfd, boottime_timerfd)`
/// for up to `KEEPALIVE_INTERVAL` (90s) with ~0 wakeups/sec and instant (< 1ms) wakeup on
/// incoming APNs packets, GUI `PAUSE`/`RESUME`, or `SIGTERM`/`SIGINT`.
const APNS_FALLBACK_POLL_SLICE: Duration = Duration::from_millis(200);
/// Drain slice used immediately after `poll(2)` reports the APNs TCP socket readable so
/// incoming messages deliver quickly (<= 35ms) while coalescing multi-packet bursts cleanly.
const APNS_EVENT_DRAIN_SLICE: Duration = APNS_BURST_POLL_SLICE;
const SESSION_LOCK_RETRY_INITIAL: Duration = Duration::from_millis(50);
const STORE_FLUSH_DEBOUNCE: Duration = Duration::from_millis(500);
const STORE_FLUSH_MAX_DELAY: Duration = Duration::from_secs(5);
const UNCONFIGURED_RECHECK_INTERVAL: Duration = Duration::from_secs(5);
const MAX_CTL_LINE_BYTES: usize = 256;
/// Debounce window after a `NETLINK_ROUTE` link/IP/route event so Wi-Fi association + DHCP
/// settle before probing/reconnecting APNs.
const NETLINK_RECONCILE_DEBOUNCE: Duration = Duration::from_millis(750);
/// Periodic kernel `TCP_INFO` + `SO_ERROR` socket health check interval while connected.
const SOCKET_HEALTH_CHECK_INTERVAL: Duration = Duration::from_secs(60);
/// Periodic IDS certificate / registration schedule check interval while connected.
const IDS_RENEWAL_CHECK_INTERVAL: Duration = Duration::from_secs(15 * 60);
/// Minimum interval between steady-state daemon incremental CloudKit delta catch-ups.
const DAEMON_CK_CATCHUP_MIN_INTERVAL: Duration = Duration::from_secs(120);
/// Minimum interval for CloudKit delta catch-up triggered immediately after OS sleep-wake.
const DAEMON_CK_WAKE_CATCHUP_MIN_INTERVAL: Duration = Duration::from_secs(10);
/// Debounce delay before triggering CloudKit catch-up after an APNs message decode error
/// (gives the sender's Apple device a brief window to upload to iCloud Messages).
const DAEMON_CK_DECODE_ERROR_DELAY: Duration = Duration::from_secs(12);
/// Minimum interval between CloudKit catch-ups triggered by APNs decode errors or backlog paging.
const DAEMON_CK_DECODE_ERROR_MIN_INTERVAL: Duration = Duration::from_secs(60);
/// Bounded wait during GUI PAUSE handoff to let an already-in-flight CloudKit catch-up finish
/// and flush cleanly to `store.json` before releasing `session.lock` without stalling GUI open.
const DAEMON_PAUSE_CK_WAIT: Duration = Duration::from_millis(150);

/// Global termination flag set by `SIGTERM` / `SIGINT` handlers in daemon mode.
static GLOBAL_SHUTDOWN: AtomicBool = AtomicBool::new(false);
/// Process-wide guard preventing a quick PAUSE->RESUME cycle from spawning a second
/// overlapping CloudKit delta fetch while a previous detached catch-up thread is still finishing.
static DAEMON_CK_CATCHUP_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

struct CkCatchupInFlightGuard;

impl Drop for CkCatchupInFlightGuard {
    fn drop(&mut self) {
        DAEMON_CK_CATCHUP_IN_FLIGHT.store(false, Ordering::Release);
    }
}
/// Async-signal-safe `eventfd` registered while `run_sync_daemon` is active so
/// `SIGTERM` / `SIGINT` wakes `poll(2)` immediately without polling timeouts.
#[cfg(target_os = "linux")]
static GLOBAL_WAKE_FD: AtomicI32 = AtomicI32::new(-1);

#[cfg(unix)]
extern "C" fn handle_termination_signal(_sig: libc::c_int) {
    GLOBAL_SHUTDOWN.store(true, Ordering::SeqCst);
    #[cfg(target_os = "linux")]
    {
        let fd = GLOBAL_WAKE_FD.load(Ordering::Acquire);
        if fd >= 0 {
            let one: u64 = 1;
            let _ = unsafe {
                libc::write(
                    fd,
                    (&one as *const u64).cast::<libc::c_void>(),
                    std::mem::size_of::<u64>(),
                )
            };
        }
    }
}

#[cfg(target_os = "linux")]
struct GlobalWakeFdGuard {
    active: bool,
}

#[cfg(target_os = "linux")]
impl GlobalWakeFdGuard {
    fn register(waker: &DaemonWaker, enabled: bool) -> Self {
        if enabled {
            GLOBAL_WAKE_FD.store(waker.raw_fd(), Ordering::Release);
        }
        Self { active: enabled }
    }
}

#[cfg(target_os = "linux")]
impl Drop for GlobalWakeFdGuard {
    fn drop(&mut self) {
        if self.active {
            GLOBAL_WAKE_FD.store(-1, Ordering::Release);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WaitOutcome {
    Wake,
    Timeout,
    SocketReady,
    SocketInvalid,
    NetChanged,
}

/// Event-driven wakeup primitive backed by Linux `eventfd(2)` (or a `Condvar` fallback on
/// non-Linux targets) so the daemon sleeps at ~0 wakeups/sec while waking immediately on
/// `PAUSE`/`RESUME` IPC commands and `SIGTERM`/`SIGINT`.
#[cfg(target_os = "linux")]
struct DaemonWaker {
    fd: libc::c_int,
}

#[cfg(target_os = "linux")]
impl DaemonWaker {
    fn new() -> io::Result<Self> {
        let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd })
    }

    fn raw_fd(&self) -> libc::c_int {
        self.fd
    }

    fn wake(&self) {
        let one: u64 = 1;
        loop {
            let rc = unsafe {
                libc::write(
                    self.fd,
                    (&one as *const u64).cast::<libc::c_void>(),
                    std::mem::size_of::<u64>(),
                )
            };
            if rc >= 0 {
                return;
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return;
        }
    }

    fn drain(&self) {
        let mut buf: u64 = 0;
        loop {
            let rc = unsafe {
                libc::read(
                    self.fd,
                    (&mut buf as *mut u64).cast::<libc::c_void>(),
                    std::mem::size_of::<u64>(),
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if rc == 0 {
                break;
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for DaemonWaker {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::close(self.fd);
        }
    }
}

/// Monotonic-plus-suspend (`CLOCK_BOOTTIME`) timerfd owned by the daemon main loop so
/// 90s keepalive / backoff deadlines advance across Linux S2R suspend and wake `poll(2)`
/// immediately upon resume.
#[cfg(target_os = "linux")]
struct BoottimeTimer {
    fd: Option<libc::c_int>,
}

#[cfg(target_os = "linux")]
impl BoottimeTimer {
    fn new() -> Self {
        let fd = unsafe {
            libc::timerfd_create(
                libc::CLOCK_BOOTTIME,
                libc::TFD_NONBLOCK | libc::TFD_CLOEXEC,
            )
        };
        Self {
            fd: (fd >= 0).then_some(fd),
        }
    }

    fn raw_fd(&self) -> Option<libc::c_int> {
        self.fd
    }

    fn arm(&self, dur: Duration) -> bool {
        let Some(fd) = self.fd else {
            return false;
        };
        let clamped = dur.max(Duration::from_nanos(1));
        let spec = libc::itimerspec {
            it_interval: libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
            it_value: libc::timespec {
                tv_sec: clamped.as_secs().min(i64::MAX as u64) as libc::time_t,
                tv_nsec: clamped.subsec_nanos() as libc::c_long,
            },
        };
        unsafe { libc::timerfd_settime(fd, 0, &spec, std::ptr::null_mut()) == 0 }
    }

    fn disarm(&self) {
        let Some(fd) = self.fd else {
            return;
        };
        let zero = libc::itimerspec {
            it_interval: libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
            it_value: libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
        };
        unsafe {
            let _ = libc::timerfd_settime(fd, 0, &zero, std::ptr::null_mut());
        }
    }

    fn drain(&self) {
        let Some(fd) = self.fd else {
            return;
        };
        let mut expirations: u64 = 0;
        loop {
            let rc = unsafe {
                libc::read(
                    fd,
                    (&mut expirations as *mut u64).cast::<libc::c_void>(),
                    std::mem::size_of::<u64>(),
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if rc == 0 {
                break;
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for BoottimeTimer {
    fn drop(&mut self) {
        if let Some(fd) = self.fd.take() {
            unsafe {
                let _ = libc::close(fd);
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn timeout_to_poll_ms(timeout: Duration) -> libc::c_int {
    timeout
        .as_millis()
        .clamp(1, i32::MAX as u128) as libc::c_int
}

/// Block in kernel `poll(2)` until `socket_fd` (if any) becomes readable/closed, `waker`
/// fires, or `timeout` elapses (tracked via `CLOCK_BOOTTIME` when `timer` is available).
#[cfg(target_os = "linux")]
fn wait_for_events(
    waker: &DaemonWaker,
    timer: &BoottimeTimer,
    socket_fd: Option<libc::c_int>,
    timeout: Duration,
) -> WaitOutcome {
    wait_for_events_with_netlink(waker, timer, socket_fd, None, timeout)
}

/// Block in kernel `poll(2)` across APNs socket, `eventfd` waker, optional `NETLINK_ROUTE`
/// socket, and `CLOCK_BOOTTIME` timerfd with zero busy-spin wakeups.
#[cfg(target_os = "linux")]
fn wait_for_events_with_netlink(
    waker: &DaemonWaker,
    timer: &BoottimeTimer,
    socket_fd: Option<libc::c_int>,
    netlink_fd: Option<libc::c_int>,
    timeout: Duration,
) -> WaitOutcome {
    if timeout.is_zero() {
        return WaitOutcome::Timeout;
    }

    let timer_armed = timer.arm(timeout);
    let poll_timeout_ms = if timer_armed {
        -1
    } else {
        timeout_to_poll_ms(timeout)
    };

    let mut pfds = [
        libc::pollfd {
            fd: -1,
            events: 0,
            revents: 0,
        };
        4
    ];
    let mut nfds: usize = 0;

    let sock_idx = socket_fd.map(|fd| {
        let idx = nfds;
        pfds[idx] = libc::pollfd {
            fd,
            events: libc::POLLIN | libc::POLLRDHUP,
            revents: 0,
        };
        nfds += 1;
        idx
    });

    let wake_idx = nfds;
    pfds[wake_idx] = libc::pollfd {
        fd: waker.raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    nfds += 1;

    let net_idx = netlink_fd.map(|fd| {
        let idx = nfds;
        pfds[idx] = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        nfds += 1;
        idx
    });

    let timer_idx = if timer_armed {
        timer.raw_fd().map(|fd| {
            let idx = nfds;
            pfds[idx] = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            nfds += 1;
            idx
        })
    } else {
        None
    };

    let rc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds as libc::nfds_t, poll_timeout_ms) };
    if timer_armed {
        if let Some(tidx) = timer_idx {
            if pfds[tidx].revents & libc::POLLIN != 0 {
                timer.drain();
            }
        }
        timer.disarm();
    }

    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            log::debug!("Daemon poll(2) returned error: {err}");
        }
        return WaitOutcome::Wake;
    }
    if rc == 0 {
        return WaitOutcome::Timeout;
    }

    if let Some(sidx) = sock_idx {
        if pfds[sidx].revents & libc::POLLNVAL != 0 {
            return WaitOutcome::SocketInvalid;
        }
    }
    if pfds[wake_idx].revents & libc::POLLIN != 0 {
        waker.drain();
        return WaitOutcome::Wake;
    }
    if let Some(nidx) = net_idx {
        if pfds[nidx].revents & (libc::POLLIN | libc::POLLERR) != 0 {
            return WaitOutcome::NetChanged;
        }
    }
    if let Some(sidx) = sock_idx {
        if pfds[sidx].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLRDHUP) != 0
        {
            return WaitOutcome::SocketReady;
        }
    }
    if let Some(tidx) = timer_idx {
        if pfds[tidx].revents & libc::POLLIN != 0 {
            return WaitOutcome::Timeout;
        }
    }
    WaitOutcome::Wake
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct TrackedSocket {
    fd: libc::c_int,
    ino: u64,
    peer_port: u16,
}

#[cfg(target_os = "linux")]
fn inspect_connected_tcp_socket(fd: libc::c_int) -> Option<TrackedSocket> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return None;
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
        return None;
    }

    let mut sock_type: libc::c_int = 0;
    let mut opt_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut sock_type as *mut libc::c_int).cast::<libc::c_void>(),
            &mut opt_len,
        )
    } != 0
        || sock_type != libc::SOCK_STREAM
    {
        return None;
    }

    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut addr_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    if unsafe {
        libc::getpeername(
            fd,
            (&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr>(),
            &mut addr_len,
        )
    } != 0
    {
        return None;
    }

    let peer_port = match storage.ss_family as libc::c_int {
        libc::AF_INET => {
            let sin = unsafe { &*((&storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>()) };
            u16::from_be(sin.sin_port)
        }
        libc::AF_INET6 => {
            let sin6 = unsafe { &*((&storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>()) };
            u16::from_be(sin6.sin6_port)
        }
        _ => return None,
    };

    Some(TrackedSocket {
        fd,
        ino: st.st_ino as u64,
        peer_port,
    })
}

#[cfg(all(target_os = "linux", test))]
fn snapshot_connected_tcp_sockets() -> HashSet<TrackedSocket> {
    let mut out = HashSet::new();
    let Ok(entries) = std::fs::read_dir("/proc/self/fd") else {
        return out;
    };
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Ok(fd) = name.parse::<libc::c_int>() else {
            continue;
        };
        if let Some(sock) = inspect_connected_tcp_socket(fd) {
            out.insert(sock);
        }
    }
    out
}

#[cfg(all(target_os = "linux", test))]
fn discover_new_tcp_socket(
    before: &HashSet<TrackedSocket>,
    after: &HashSet<TrackedSocket>,
    preferred_ports: &[u16],
) -> Option<TrackedSocket> {
    let new_socks: Vec<TrackedSocket> = after
        .iter()
        .copied()
        .filter(|s| !before.contains(s))
        .collect();
    for &port in preferred_ports {
        let matches: Vec<TrackedSocket> = new_socks
            .iter()
            .copied()
            .filter(|s| s.peer_port == port)
            .collect();
        if matches.len() == 1 {
            return Some(matches[0]);
        }
        if matches.len() > 1 {
            return None;
        }
    }
    if new_socks.len() == 1 {
        return Some(new_socks[0]);
    }
    None
}

#[cfg(target_os = "linux")]
fn verify_socket_inode(sock: TrackedSocket) -> bool {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let ok = unsafe { libc::fstat(sock.fd, &mut st) } == 0;
    ok && (st.st_mode & libc::S_IFMT) == libc::S_IFSOCK && (st.st_ino as u64) == sock.ino
}

#[cfg(not(target_os = "linux"))]
struct DaemonWaker {
    state: (Mutex<bool>, Condvar),
}

#[cfg(not(target_os = "linux"))]
impl DaemonWaker {
    fn new() -> io::Result<Self> {
        Ok(Self {
            state: (Mutex::new(false), Condvar::new()),
        })
    }

    fn wake(&self) {
        let (lock, cvar) = &self.state;
        let mut flag = lock.lock().unwrap_or_else(|e| e.into_inner());
        *flag = true;
        cvar.notify_all();
    }

    fn drain(&self) {
        let (lock, _) = &self.state;
        let mut flag = lock.lock().unwrap_or_else(|e| e.into_inner());
        *flag = false;
    }
}

#[cfg(not(target_os = "linux"))]
struct BoottimeTimer;

#[cfg(not(target_os = "linux"))]
impl BoottimeTimer {
    fn new() -> Self {
        Self
    }
}

#[cfg(not(target_os = "linux"))]
fn wait_for_events(
    waker: &DaemonWaker,
    _timer: &BoottimeTimer,
    _socket_fd: Option<i32>,
    timeout: Duration,
) -> WaitOutcome {
    if timeout.is_zero() {
        return WaitOutcome::Timeout;
    }
    let (lock, cvar) = &waker.state;
    let mut flag = lock.lock().unwrap_or_else(|e| e.into_inner());
    if *flag {
        *flag = false;
        return WaitOutcome::Wake;
    }
    let (mut next, res) = cvar
        .wait_timeout(flag, timeout)
        .unwrap_or_else(|e| e.into_inner());
    if *next {
        *next = false;
        WaitOutcome::Wake
    } else if res.timed_out() {
        WaitOutcome::Timeout
    } else {
        WaitOutcome::Wake
    }
}

#[cfg(not(target_os = "linux"))]
fn wait_for_events_with_netlink(
    waker: &DaemonWaker,
    timer: &BoottimeTimer,
    socket_fd: Option<i32>,
    _netlink_fd: Option<i32>,
    timeout: Duration,
) -> WaitOutcome {
    wait_for_events(waker, timer, socket_fd, timeout)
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
/// 2. If `<state_dir>/daemon.ctl` exists, sends `"PAUSE\n"` and waits up to 5s (`PAUSE_READ_TIMEOUT`)
///    for `"PAUSED\n"` so the background sync daemon flushes `store.json` + `messenger_state.json`
///    and closes its APNs socket before the GUI opens `LocalStore` or connects to APNs.
/// 3. Takes an exclusive `flock(LOCK_EX)` on `<state_dir>/session.lock` (`0600`) so even if a
///    daemon RPC overruns `PAUSE_READ_TIMEOUT`, the GUI NEVER opens `store.json` or
///    `messenger_state.json` concurrently with the daemon (strict mutual exclusion on PQ3 ratchets).
///
/// Dropping this guard releases `session.lock` and `gui_active.lock` first, then sends a
/// best-effort `"RESUME\n"` nudge to `daemon.ctl` so any paused daemon wakes immediately. If the
/// GUI crashes, the kernel automatically releases both locks and the daemon resumes cleanly.
pub struct GuiLeaseGuard {
    state_dir: PathBuf,
    session_lock: Option<File>,
    lock_file: Option<File>,
}

impl GuiLeaseGuard {
    /// Acquire the GUI lease, pause any active background daemon, and take exclusive session ownership.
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

        let session_path = state_dir.join(SESSION_LOCK_FILENAME);
        let session_lock = match open_lock_file_0600(&session_path) {
            Ok(sf) => match flock_ex_blocking(&sf) {
                Ok(()) => Some(sf),
                Err(err) => {
                    // Keep `gui_active.lock` held so the daemon stays paused rather than resuming concurrently.
                    log::warn!("Failed to lock {}: {err}", session_path.display());
                    None
                }
            },
            Err(err) => {
                // Keep `gui_active.lock` held so the daemon stays paused rather than resuming concurrently.
                log::warn!("Failed to open {}: {err}", session_path.display());
                None
            }
        };

        Some(Self {
            state_dir: state_dir.to_path_buf(),
            session_lock,
            lock_file: Some(file),
        })
    }
}

impl Drop for GuiLeaseGuard {
    fn drop(&mut self) {
        // Release session ownership and gui_active.lock FIRST so the daemon can resume immediately.
        if let Some(sf) = self.session_lock.take() {
            flock_unlock(&sf);
            drop(sf);
        }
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
#[derive(Default)]
struct DaemonShared {
    pause_requested: bool,
    is_paused: bool,
    connected: bool,
    msgs_received: u64,
    shutdown: bool,
}

#[cfg(unix)]
struct CtlSocketGuard {
    ctl_path: PathBuf,
    shared: Arc<(Mutex<DaemonShared>, Condvar)>,
    waker: Arc<DaemonWaker>,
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
        self.waker.wake();
        // Unblock `UnixListener::accept()` cleanly.
        let _ = UnixStream::connect(&self.ctl_path);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        let _ = std::fs::remove_file(&self.ctl_path);
    }
}

#[cfg(unix)]
fn handle_ctl_client(
    stream: &mut UnixStream,
    shared: &Arc<(Mutex<DaemonShared>, Condvar)>,
    waker: &DaemonWaker,
) {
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
                waker.wake();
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
            waker.wake();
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
    auto_sync_icloud: bool,
    ui_prefs_sig: Option<(Option<SystemTime>, u64)>,
    self_handle: Option<String>,
    self_aliases: HashSet<String>,
    peer_targets_cache: PeerTargetsCache,
    peer_targets_dirty: bool,
    peer_cache_seeded_from_disk: bool,
    device_target_cache: HashMap<String, (Instant, Vec<DeviceTarget>)>,
    bundle: Option<CourierBundle>,
    #[cfg(target_os = "linux")]
    apns_socket: Option<TrackedSocket>,
    apns_needs_drain: bool,
    apns_burst_until: Option<Instant>,
    apns_burst_quiet_polls: u8,
    store_dirty: bool,
    messenger_state_dirty: bool,
    first_dirty_at: Option<Instant>,
    last_mutation_at: Option<Instant>,
    reconnect_attempt: u32,
    had_transport_drop: bool,
    next_reconnect_at: Option<Instant>,
    last_keepalive_at: Instant,
    last_socket_health_check_at: Instant,
    last_ids_check_at: Instant,
    last_auto_reregister_at: Option<Instant>,
    pending_net_reconcile_at: Option<Instant>,
    pending_ck_catchup_at: Option<Instant>,
    ck_catchup_rx: Option<
        crossbeam_channel::Receiver<ImsgResult<(Vec<crate::live_backend::CloudZoneDelta>, bool)>>,
    >,
    last_ck_catchup_at: Option<Instant>,
    wake_detector: SleepWakeDetector,
}

impl Drop for ActiveDaemonState {
    fn drop(&mut self) {
        self.drain_pending_before_drop(false, None);
        let _ = self.drain_cloudkit_catchup_with_wait(Duration::ZERO, false, false);
        self.flush_now();
        self.clear_bundle();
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
        let peer_targets_cache = PeerTargetsCache::load(state_dir);
        let mut device_target_cache = HashMap::new();
        peer_targets_cache.warm_device_target_cache(&mut device_target_cache, now_unix_secs());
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
            auto_sync_icloud: ui_prefs.auto_sync_icloud,
            ui_prefs_sig,
            self_handle,
            self_aliases,
            peer_targets_cache,
            peer_targets_dirty: false,
            peer_cache_seeded_from_disk: false,
            device_target_cache,
            bundle: None,
            #[cfg(target_os = "linux")]
            apns_socket: None,
            apns_needs_drain: false,
            apns_burst_until: None,
            apns_burst_quiet_polls: APNS_BURST_QUIET_THRESHOLD,
            store_dirty: false,
            messenger_state_dirty: false,
            first_dirty_at: None,
            last_mutation_at: None,
            reconnect_attempt: 0,
            had_transport_drop: false,
            next_reconnect_at: None,
            last_keepalive_at: Instant::now(),
            last_socket_health_check_at: Instant::now(),
            last_ids_check_at: Instant::now(),
            last_auto_reregister_at: None,
            pending_net_reconcile_at: None,
            pending_ck_catchup_at: None,
            ck_catchup_rx: None,
            last_ck_catchup_at: None,
            wake_detector: SleepWakeDetector::new(),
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
            self.auto_sync_icloud = prefs.auto_sync_icloud;
        }
    }

    #[cfg(target_os = "linux")]
    fn harden_apns_socket(&self) {
        if let Some(sock) = self.apns_socket
            && verify_socket_inode(sock)
        {
            if let Err(err) = configure_tcp_keepalive_on_fd(
                sock.fd,
                APNS_TCP_KEEPIDLE_SECS,
                APNS_TCP_KEEPINTVL_SECS,
                APNS_TCP_KEEPCNT,
                APNS_TCP_USER_TIMEOUT_MS,
            ) {
                log::debug!("Daemon failed to set TCP keepalive/user-timeout on APNs fd={}: {err}", sock.fd);
            } else {
                log::debug!(
                    "Daemon hardened APNs TCP socket fd={} (keepalive {}s/{}sx{}, TCP_USER_TIMEOUT={}ms)",
                    sock.fd,
                    APNS_TCP_KEEPIDLE_SECS,
                    APNS_TCP_KEEPINTVL_SECS,
                    APNS_TCP_KEEPCNT,
                    APNS_TCP_USER_TIMEOUT_MS
                );
            }
        }
    }

    /// Rate-limited automatic IDS re-registration inside the background daemon so APNs push-token
    /// rotations, `RegistrationRefreshRequired`, or expiring IDS certs self-heal without waiting
    /// for the GUI to be opened.
    fn maybe_auto_reregister_ids(&mut self, reason: &str) -> bool {
        if self
            .last_auto_reregister_at
            .is_some_and(|t| t.elapsed() < AUTO_REREGISTER_COOLDOWN)
        {
            log::debug!("Daemon skipping auto IDS re-registration ({reason}): cooldown active");
            return false;
        }
        if !has_ids_reregister_prereqs(&self.state_dir) {
            log::warn!(
                "Daemon IDS registration refresh needed ({reason}), but auth prerequisites are missing"
            );
            return false;
        }
        self.last_auto_reregister_at = Some(Instant::now());
        log::info!("Daemon refreshing IDS registration automatically ({reason})");
        let fallback_handle = self.self_handle.clone();
        match refresh_ids_registration_for_dir(
            &self.state_dir,
            &mut self.store,
            fallback_handle.as_deref(),
        ) {
            Ok(reg) => {
                self.self_handle = Some(reg.default_handle.clone());
                self.self_aliases =
                    load_self_aliases(&self.state_dir, Some(&reg.default_handle));
                for u in &reg.registered_uris {
                    let norm = normalize_handle(u);
                    if !norm.is_empty() {
                        self.self_aliases.insert(norm);
                    }
                }
                if let Some(bundle) = self.bundle.as_mut() {
                    bundle.ids_cert = reg.cert_der.clone();
                    if let Ok(key_der) = std::fs::read(self.state_dir.join("ids_key.der"))
                        && let Ok(key) = imsg::apns::RsaPrivateKey::from_pkcs1_der(&key_der)
                    {
                        bundle.ids_key = key;
                    }
                }
                self.sync_messenger_self_aliases();
                self.mark_dirty();
                self.flush_now();
                log::info!(
                    "Daemon auto-refreshed IDS registration ({reason}): {} handle(s)",
                    reg.registered_uris.len()
                );
                true
            }
            Err(err) => {
                log::warn!("Daemon auto IDS re-registration failed ({reason}): {err}");
                false
            }
        }
    }

    /// Check static/persisted prerequisites for incremental CloudKit catch-up.
    fn can_run_cloudkit_catchup(&self) -> bool {
        self.auto_sync_icloud
            && pcs_messages3_path(&self.state_dir).exists()
            && self.store.cloud_enrichment_version() >= CLOUD_ENRICHMENT_VERSION
            && self.store.sync_token(MSG_ZONE).is_some()
    }

    /// Spawn a single non-blocking incremental CloudKit delta fetch (`messageManateeZone`)
    /// after startup, resume, sleep-wake, reconnect, or decode-error catch-up so missed
    /// messages land immediately instead of waiting for manual GUI sync.
    fn maybe_trigger_cloudkit_catchup(
        &mut self,
        waker: &Arc<DaemonWaker>,
        min_interval: Duration,
    ) -> bool {
        self.refresh_ui_prefs_if_changed();
        if !self.can_run_cloudkit_catchup() || self.ck_catchup_rx.is_some() {
            return false;
        }
        let Some(msg_token) = self.store.sync_token(MSG_ZONE).map(|t| t.to_vec()) else {
            return false;
        };
        if self
            .last_ck_catchup_at
            .is_some_and(|t| t.elapsed() < min_interval)
        {
            return false;
        }
        if DAEMON_CK_CATCHUP_IN_FLIGHT
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        self.last_ck_catchup_at = Some(Instant::now());
        let (tx, rx) = crossbeam_channel::bounded(1);
        let dir = self.state_dir.clone();
        let w = waker.clone();
        if thread::Builder::new()
            .name("enclave-daemon-ck-catchup".to_owned())
            .spawn(move || {
                let _guard = CkCatchupInFlightGuard;
                let res = fetch_daemon_cloudkit_delta(&dir, &msg_token);
                let _ = tx.send(res);
                w.wake();
            })
            .is_ok()
        {
            self.ck_catchup_rx = Some(rx);
            true
        } else {
            DAEMON_CK_CATCHUP_IN_FLIGHT.store(false, Ordering::Release);
            false
        }
    }

    /// Schedule a debounced, cooldown-respecting CloudKit delta catch-up after an APNs
    /// message/edit/chat decode error (`cmd = 100 | 118 | 190`, excluding benign duplicates/replays).
    fn schedule_decode_error_cloudkit_catchup(&mut self, command: i64, error: &str) -> bool {
        if !crate::live_backend::should_trigger_decode_error_cloudkit_catchup(command, error) {
            return false;
        }
        self.refresh_ui_prefs_if_changed();
        if !self.can_run_cloudkit_catchup() {
            return false;
        }
        let now = Instant::now();
        let after_delay = now + DAEMON_CK_DECODE_ERROR_DELAY;
        let after_cooldown = self
            .last_ck_catchup_at
            .map(|t| t + DAEMON_CK_DECODE_ERROR_MIN_INTERVAL)
            .unwrap_or(now);
        let target = after_delay.max(after_cooldown);
        self.pending_ck_catchup_at.get_or_insert(target);
        true
    }

    /// Apply any completed background incremental CloudKit catch-up delta into `self.store`,
    /// firing desktop notifications for newly caught-up unread incoming messages.
    fn drain_cloudkit_catchup(&mut self) -> u64 {
        self.drain_cloudkit_catchup_with_wait(Duration::ZERO, true, true)
    }

    /// Drain an in-flight CloudKit catch-up result (waiting up to `wait` when non-zero, e.g.
    /// during GUI PAUSE handoff so completed/nearly-finished deltas persist before releasing
    /// `session.lock`). Desktop notifications are emitted only when `notify` is `true`, and
    /// `has_more` follow-up paging is scheduled only when `schedule_followup` is `true`.
    fn drain_cloudkit_catchup_with_wait(
        &mut self,
        wait: Duration,
        notify: bool,
        schedule_followup: bool,
    ) -> u64 {
        let result = match self.ck_catchup_rx.as_ref() {
            Some(rx) => {
                if wait.is_zero() {
                    match rx.try_recv() {
                        Ok(res) => {
                            self.ck_catchup_rx = None;
                            Some(res)
                        }
                        Err(crossbeam_channel::TryRecvError::Empty) => None,
                        Err(crossbeam_channel::TryRecvError::Disconnected) => {
                            self.ck_catchup_rx = None;
                            None
                        }
                    }
                } else {
                    match rx.recv_timeout(wait) {
                        Ok(res) => {
                            self.ck_catchup_rx = None;
                            Some(res)
                        }
                        Err(crossbeam_channel::RecvTimeoutError::Timeout) => None,
                        Err(crossbeam_channel::RecvTimeoutError::Disconnected) => {
                            self.ck_catchup_rx = None;
                            None
                        }
                    }
                }
            }
            None => None,
        };
        let Some(res) = result else {
            return 0;
        };
        match res {
            Ok((deltas, has_more)) => {
                let aliases = load_cloud_chat_aliases_map(&self.state_dir);
                let mut mutated = false;
                let mut new_msgs = 0u64;
                for delta in deltas {
                    for rec in &delta.records {
                        if let Some((stored, is_new)) = project_message_record_into_store(
                            rec,
                            &mut self.store,
                            &aliases,
                            self.self_handle.as_deref(),
                        ) {
                            mutated = true;
                            if is_new {
                                new_msgs = new_msgs.saturating_add(1);
                                if notify {
                                    let is_from_me = stored.is_from_me
                                        || is_handle_in_set(&stored.sender, &self.self_aliases);
                                    if !is_from_me && stored.read_by.is_empty() && !stored.unsent {
                                        self.refresh_ui_prefs_if_changed();
                                        if !self.muted_chat_ids.contains(&stored.chat_id) {
                                            let title =
                                                self.contacts.display_name_for(&stored.sender);
                                            let preview =
                                                preview_for_stored_message(&stored, None);
                                            self.notifier.notify_message(&title, &preview);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if let Some(tok) = delta.next_token.filter(|t| !t.is_empty()) {
                        if self.store.sync_token(MSG_ZONE).as_deref() != Some(tok.as_slice()) {
                            self.store.set_sync_token(MSG_ZONE, &tok);
                            mutated = true;
                        }
                    }
                }
                if mutated {
                    self.store.resolve_pending_cloud_tapbacks();
                    self.mark_dirty();
                    self.flush_now();
                    if new_msgs > 0 {
                        log::info!(
                            "Daemon CloudKit catch-up synced {new_msgs} new message(s)"
                        );
                    }
                }
                if has_more && schedule_followup {
                    let now = Instant::now();
                    let next_at = self
                        .last_ck_catchup_at
                        .map(|t| t + DAEMON_CK_DECODE_ERROR_MIN_INTERVAL)
                        .unwrap_or(now)
                        .max(now + DAEMON_CK_DECODE_ERROR_DELAY);
                    self.pending_ck_catchup_at = Some(
                        self.pending_ck_catchup_at
                            .map_or(next_at, |existing| existing.max(next_at)),
                    );
                    log::info!(
                        "Daemon CloudKit catch-up has remaining backlog pages; scheduled follow-up delta"
                    );
                }
                new_msgs
            }
            Err(err) => {
                log::debug!("Daemon incremental CloudKit catch-up skipped: {err}");
                0
            }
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
        if self.messenger_state_dirty {
            self.flush_messenger_state_now();
        }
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
            match save_messenger_state_if_changed(
                &self.state_dir,
                &bundle.messenger,
                &mut bundle.last_persisted_state_sha256,
            ) {
                Ok(_) => {
                    self.messenger_state_dirty = false;
                }
                Err(err) => {
                    self.messenger_state_dirty = true;
                    log::warn!(
                        "Daemon failed to persist {}: {err}",
                        MESSENGER_STATE_FILENAME
                    );
                }
            }
        }
    }

    fn clear_bundle(&mut self) {
        self.bundle = None;
        #[cfg(target_os = "linux")]
        {
            self.apns_socket = None;
        }
        self.apns_needs_drain = false;
    }

    #[cfg(target_os = "linux")]
    fn valid_apns_socket(&mut self) -> Option<TrackedSocket> {
        let sock = self.apns_socket?;
        if verify_socket_inode(sock) {
            Some(sock)
        } else {
            self.apns_socket = None;
            None
        }
    }

    fn enter_apns_burst_mode(&mut self) {
        self.apns_burst_until = Some(Instant::now() + APNS_POST_CONNECT_BURST_WINDOW);
        self.apns_burst_quiet_polls = 0;
        self.apns_needs_drain = true;
    }

    fn in_apns_burst_mode(&self) -> bool {
        self.apns_burst_until
            .is_some_and(|until| Instant::now() < until)
            || self.apns_burst_quiet_polls < APNS_BURST_QUIET_THRESHOLD
    }

    fn flush_peer_targets_if_dirty(&mut self) {
        if self.peer_targets_dirty {
            if let Err(err) = self.peer_targets_cache.save(&self.state_dir) {
                log::warn!("Daemon failed to persist {PEER_TARGETS_CACHE_FILENAME}: {err}");
            } else {
                self.peer_targets_dirty = false;
            }
        }
    }

    /// Drain any already-ACKed APNs notifications still queued inside
    /// `Messenger::pending_notifications` (e.g. arrived during a `query_devices` RPC)
    /// BEFORE flushing and dropping `self.bundle` on PAUSE, transport drop, or shutdown.
    ///
    /// Uses `Duration::ZERO` (zero new socket reads) and skips optional `c=101` receipt RPCs.
    /// When `allow_network_lookup` is `false` (dead socket or Drop), or once `network_budget`
    /// elapses, passes `signer = None` so remaining queued notifications from cached peers
    /// still decrypt instantaneously without blocking on `c=96` lookups or failing on a dead socket.
    fn drain_pending_before_drop(
        &mut self,
        allow_network_lookup: bool,
        network_budget: Option<Duration>,
    ) {
        let mut use_signer = allow_network_lookup;
        let deadline = network_budget.map(|d| Instant::now() + d);
        for _ in 0..32 {
            let pending_before = self
                .bundle
                .as_ref()
                .map_or(0, |b| b.messenger.pending_notification_count());
            if pending_before == 0 {
                break;
            }
            if use_signer && deadline.is_some_and(|dl| Instant::now() >= dl) {
                use_signer = false;
            }
            let drained = {
                let Some(bundle) = self.bundle.as_mut() else {
                    break;
                };
                let signer = IdSigningKey::Rsa {
                    key: &bundle.ids_key,
                    cert_der: &bundle.ids_cert,
                };
                let known = HashMap::new();
                bundle.messenger.poll_messages_with_signer(
                    Duration::ZERO,
                    &known,
                    use_signer.then_some(&signer),
                )
            };
            match drained {
                Ok(events) if !events.is_empty() => {
                    let _ = self.process_events_with_pause_check(events, || true);
                }
                Ok(_) => {
                    let pending_after = self
                        .bundle
                        .as_ref()
                        .map_or(0, |b| b.messenger.pending_notification_count());
                    if pending_after == 0 || pending_after >= pending_before {
                        break;
                    }
                }
                Err(err) => {
                    log::warn!("Daemon failed draining pending APNs notifications before drop: {err}");
                    self.flush_messenger_state_now();
                    // Transport failed during lookup; fall back to local cached peers only
                    // so subsequent queued items from cached peers still decrypt cleanly.
                    use_signer = false;
                    let pending_after = self
                        .bundle
                        .as_ref()
                        .map_or(0, |b| b.messenger.pending_notification_count());
                    if pending_after == 0 || pending_after >= pending_before {
                        break;
                    }
                }
            }
        }
    }

    /// Persist `messenger_state.json` atomically, save dirty peer cache, and save `store.json` when dirty.
    /// Called on debounce expiry, before reconnect, before pause handoff, and on shutdown.
    fn flush_now(&mut self) {
        self.flush_messenger_state_now();
        self.flush_peer_targets_if_dirty();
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
        if self.in_apns_burst_mode() {
            return APNS_BURST_POLL_SLICE;
        }
        if !self.store_dirty {
            return APNS_FALLBACK_POLL_SLICE;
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
            .clamp(Duration::from_millis(10), APNS_FALLBACK_POLL_SLICE)
    }

    /// Next deadline for event-driven kernel `poll(2)` idle sleep:
    /// bounded by APNs keepalive (90s), periodic TCP health check (60s), any pending netlink
    /// reconcile debounce, and any pending debounced store flush.
    fn next_idle_wait(&self) -> Duration {
        let keepalive_rem = KEEPALIVE_INTERVAL.saturating_sub(self.last_keepalive_at.elapsed());
        let health_rem =
            SOCKET_HEALTH_CHECK_INTERVAL.saturating_sub(self.last_socket_health_check_at.elapsed());
        let mut wait = keepalive_rem.min(health_rem);
        if let Some(reconcile_at) = self.pending_net_reconcile_at {
            wait = wait.min(reconcile_at.saturating_duration_since(Instant::now()));
        }
        if let Some(ck_at) = self.pending_ck_catchup_at {
            wait = wait.min(ck_at.saturating_duration_since(Instant::now()));
        }
        if !self.store_dirty {
            return wait;
        }
        let rem_quiet = self
            .last_mutation_at
            .map(|t| STORE_FLUSH_DEBOUNCE.saturating_sub(t.elapsed()))
            .unwrap_or(Duration::ZERO);
        let rem_max = self
            .first_dirty_at
            .map(|t| STORE_FLUSH_MAX_DELAY.saturating_sub(t.elapsed()))
            .unwrap_or(Duration::ZERO);
        wait.min(rem_quiet.min(rem_max))
    }

    fn sync_messenger_self_aliases(&mut self) {
        if let Some(bundle) = self.bundle.as_mut() {
            let mut aliases: Vec<String> = self.self_aliases.iter().cloned().collect();
            aliases.sort();
            bundle.messenger.set_self_aliases(aliases);
        }
    }

    fn attempt_connect(&mut self, waker: &Arc<DaemonWaker>) -> bool {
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
            Ok((mut bundle, token_changed)) => {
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
                let now_s = now_unix_secs();
                let known_peers = self
                    .peer_targets_cache
                    .known_peers_map(now_s, DEVICE_TARGET_CACHE_TTL.as_secs());
                let seeded_from_disk = !known_peers.is_empty();
                if seeded_from_disk {
                    let _ = bundle
                        .messenger
                        .poll_messages_with_signer(Duration::ZERO, &known_peers, None);
                }
                #[cfg(target_os = "linux")]
                let apns_fd = bundle.messenger.courier.raw_fd();
                self.bundle = Some(bundle);
                self.sync_messenger_self_aliases();
                #[cfg(target_os = "linux")]
                {
                    self.apns_socket = inspect_connected_tcp_socket(apns_fd);
                    self.harden_apns_socket();
                }
                self.peer_cache_seeded_from_disk = seeded_from_disk;
                self.device_target_cache.clear();
                self.peer_targets_cache
                    .warm_device_target_cache(&mut self.device_target_cache, now_s);
                self.reconnect_attempt = 0;
                self.had_transport_drop = false;
                self.next_reconnect_at = None;
                self.last_keepalive_at = Instant::now();
                self.last_socket_health_check_at = Instant::now();
                self.last_ids_check_at = Instant::now();
                self.wake_detector.reset();
                self.enter_apns_burst_mode();
                #[cfg(target_os = "linux")]
                if let Some(sock) = self.apns_socket {
                    log::info!(
                        "Daemon connected to APNs courier (event-driven poll fd={}, port={})",
                        sock.fd,
                        sock.peer_port
                    );
                } else {
                    log::info!(
                        "Daemon connected to APNs courier (fallback bounded poll slice)"
                    );
                }
                #[cfg(not(target_os = "linux"))]
                log::info!("Daemon connected to APNs courier");
                if token_changed {
                    self.maybe_auto_reregister_ids("APNs push token rotated on daemon connect");
                } else if ids_registration_due(&self.state_dir, &self.store, now_s) {
                    self.maybe_auto_reregister_ids("IDS registration renewal due");
                }
                // Always attempt one cooldown-gated CloudKit delta catch-up on initial
                // startup, post-GUI resume, and post-drop reconnect so messages missed while
                // offline or across handoffs land promptly in `store.json`.
                self.maybe_trigger_cloudkit_catchup(waker, DAEMON_CK_CATCHUP_MIN_INTERVAL);
                true
            }
            Err(err) => {
                log::warn!("Daemon APNs connect failed: {err}");
                self.schedule_backoff(false);
                false
            }
        }
    }

    fn schedule_backoff(&mut self, socket_alive: bool) {
        self.drain_pending_before_drop(socket_alive, socket_alive.then(|| Duration::from_secs(2)));
        self.flush_now();
        self.clear_bundle();
        self.peer_cache_seeded_from_disk = false;
        self.device_target_cache.clear();
        self.had_transport_drop = true;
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
    /// exponential backoff. Preserves `pending_notifications` across in-place reconnect so
    /// unknown-sender messages can run live `c=96` lookups on the fresh socket instead of
    /// failing on the dead courier. Returns `true` if still connected.
    fn handle_transport_drop(&mut self, waker: &Arc<DaemonWaker>, ck_catchup_min_interval: Duration) -> bool {
        self.flush_now();
        if is_gui_active(&self.state_dir) {
            log::info!("GUI took lease before daemon APNs reconnect; dropping bundle");
            self.drain_pending_before_drop(false, None);
            self.flush_now();
            self.clear_bundle();
            self.peer_cache_seeded_from_disk = false;
            return false;
        }
        if let Some(bundle) = self.bundle.as_mut() {
            match bundle.messenger.reconnect(&mut bundle.lifecycle) {
                Ok(token_changed) => {
                    if is_gui_active(&self.state_dir) {
                        log::info!("GUI took lease during daemon APNs reconnect; draining cached peers and dropping bundle");
                        self.drain_pending_before_drop(false, None);
                        self.flush_now();
                        self.clear_bundle();
                        self.peer_cache_seeded_from_disk = false;
                        return false;
                    }
                    #[cfg(target_os = "linux")]
                    {
                        self.apns_socket =
                            inspect_connected_tcp_socket(bundle.messenger.courier.raw_fd());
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
                    #[cfg(target_os = "linux")]
                    self.harden_apns_socket();
                    self.reconnect_attempt = 0;
                    self.had_transport_drop = false;
                    self.next_reconnect_at = None;
                    self.last_keepalive_at = Instant::now();
                    self.last_socket_health_check_at = Instant::now();
                    self.wake_detector.reset();
                    self.enter_apns_burst_mode();
                    #[cfg(target_os = "linux")]
                    if let Some(sock) = self.apns_socket {
                        log::info!(
                            "Daemon reconnected APNs courier in place (event-driven poll fd={}, port={})",
                            sock.fd,
                            sock.peer_port
                        );
                    } else {
                        log::info!(
                            "Daemon reconnected APNs courier in place (fallback bounded poll slice)"
                        );
                    }
                    #[cfg(not(target_os = "linux"))]
                    log::info!("Daemon reconnected APNs courier in place");
                    if token_changed {
                        self.device_target_cache.clear();
                        self.maybe_auto_reregister_ids(
                            "APNs push token rotated on daemon reconnect",
                        );
                    }
                    self.maybe_trigger_cloudkit_catchup(waker, ck_catchup_min_interval);
                    return true;
                }
                Err(err) => {
                    log::warn!("Daemon in-place APNs reconnect failed: {err}");
                }
            }
        }
        self.schedule_backoff(false);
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

        // Reuse cached targets within TTL and query ONLY missing/expired URIs in ONE RPC.
        let now = Instant::now();
        let mut cached_targets = Vec::new();
        let mut missing_uris = Vec::new();
        for uri in &query_uris {
            if let Some((ts, devs)) = self.device_target_cache.get(uri) {
                if now.saturating_duration_since(*ts) < DEVICE_TARGET_CACHE_TTL && !devs.is_empty()
                {
                    cached_targets.extend(devs.iter().cloned());
                    continue;
                }
            }
            missing_uris.push(uri.clone());
        }
        if missing_uris.is_empty() {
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
        let targets = bundle.messenger.query_devices(&missing_uris, &signer)?;
        let now_s = now_unix_secs();
        self.store.cache_peer_targets(&targets, now_s);
        if !targets.is_empty() {
            self.peer_targets_cache.upsert_targets(&targets, now_s);
            self.peer_targets_dirty = true;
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
        let mut seen_keys: HashSet<(Vec<u8>, String)> = cached_targets
            .iter()
            .map(|t| (t.push_token.clone(), normalize_handle(&t.participant)))
            .collect();
        for t in targets {
            let key = (t.push_token.clone(), normalize_handle(&t.participant));
            if seen_keys.insert(key) {
                cached_targets.push(t);
            }
        }
        Ok(cached_targets)
    }

    /// Process incoming APNs `ReceivedEvent`s. Returns the count of newly inserted messages.
    #[cfg(test)]
    fn process_events(&mut self, events: Vec<ReceivedEvent>) -> u64 {
        self.process_events_with_pause_check(events, || false)
    }

    /// Process incoming APNs `ReceivedEvent`s with a pause-abort predicate for deferred `c=101`
    /// delivery receipts so GUI handoff is never stalled behind optional IDS queries.
    fn process_events_with_pause_check<F>(
        &mut self,
        events: Vec<ReceivedEvent>,
        mut pause_requested: F,
    ) -> u64
    where
        F: FnMut() -> bool,
    {
        // CRITICAL PQ3/Tetra/NGM-EC DURABILITY BARRIER:
        // Flush `messenger_state.json` atomically ONCE upfront before any `c=101` receipt
        // lookup or notification so every ACKed packet's ratchet state is immediately durable.
        self.flush_messenger_state_now();

        let mut mutated = false;
        let mut new_msgs = 0u64;
        let mut needs_peer_cache_purge_reconnect = false;
        let mut registration_refresh_requested = false;
        let mut pending_receipts: Vec<(String, String)> = Vec::new();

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

                    let incoming = StoredMessage {
                        guid: msg_guid.clone(),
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
                    let stored = match self.store.get_message(&msg_guid).cloned() {
                        Some(existing) => merge_incoming_apns_with_existing(incoming, existing),
                        None => incoming,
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

                    // Defer delivery receipt (`c = 101`) to a single batched lookup after the
                    // loop (and skip immediately if the GUI requested PAUSE).
                    if wants_delivered && !is_from_me {
                        pending_receipts.push((sender.clone(), msg.id.clone()));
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
                    let incoming = StoredMessage {
                        guid: guid.clone(),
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
                    let stored = match self.store.get_message(&guid).cloned() {
                        Some(existing) => merge_incoming_apns_with_existing(incoming, existing),
                        None => incoming,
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
                            let parsed = Some(classify_balloon_graceful(&payload));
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
                    if status == 5032 && self.peer_targets_cache.clear() {
                        self.peer_targets_dirty = true;
                    }
                    log::error!(
                        "Daemon SendConfirm delivery failed (guid={}, status={status})",
                        uuid.as_deref().map(guid_prefix).unwrap_or("-")
                    );
                }
                ReceivedEvent::KeyMismatch { sender, token } => {
                    if let Some(s) = sender.as_deref() {
                        let norm = normalize_handle(s);
                        if !norm.is_empty() {
                            self.device_target_cache.remove(&norm);
                        }
                    }
                    if let Some(tok) = token.as_deref() {
                        for (_, devs) in self.device_target_cache.values_mut() {
                            devs.retain(|d| d.push_token.as_slice() != tok);
                        }
                        self.device_target_cache.retain(|_, (_, devs)| !devs.is_empty());
                    }
                    if self
                        .peer_targets_cache
                        .evict(sender.as_deref(), token.as_deref())
                    {
                        self.peer_targets_dirty = true;
                    }
                }
                ReceivedEvent::Error {
                    for_uuid,
                    status,
                    error,
                    sender,
                    sender_token,
                } => {
                    if let Some(s) = sender.as_deref() {
                        let norm = normalize_handle(s);
                        if !norm.is_empty() {
                            self.device_target_cache.remove(&norm);
                        }
                    }
                    if self
                        .peer_targets_cache
                        .evict(sender.as_deref(), sender_token.as_deref())
                    {
                        self.peer_targets_dirty = true;
                    }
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
                    let safe_err = crate::live_backend::redact_wire_error_text(&error);
                    log::warn!(
                        "Daemon wire decode error (cmd={command}, keys={:?}): {safe_err}",
                        outer_keys
                    );
                    append_redacted_wire_error(&self.state_dir, command, &outer_keys, &safe_err);
                    self.schedule_decode_error_cloudkit_catchup(command, &error);
                    if matches!(command, 100 | 118 | 190) && is_peer_key_verification_error(&error)
                    {
                        self.device_target_cache.clear();
                        if self.peer_targets_cache.clear() {
                            self.peer_targets_dirty = true;
                        }
                        if self.peer_cache_seeded_from_disk {
                            needs_peer_cache_purge_reconnect = true;
                        }
                    }
                }
                ReceivedEvent::RegistrationRefreshRequired { command } => {
                    self.device_target_cache.clear();
                    if self.peer_targets_cache.clear() {
                        self.peer_targets_dirty = true;
                    }
                    log::warn!(
                        "Daemon received IDS registration refresh request (command={command})"
                    );
                    registration_refresh_requested = true;
                }
                ReceivedEvent::SmsRelay(sms_ev) => match sms_ev {
                    SmsRelayEvent::IncomingMessage(incoming) => {
                        if incoming.verified != Some(true) {
                            log::warn!(
                                "Daemon rejecting unauthenticated SMS/MMS relay incoming message (guid={}, verified={:?})",
                                guid_prefix(&incoming.guid),
                                incoming.verified
                            );
                            continue;
                        }
                        let sender = normalize_handle(&incoming.sender);
                        let is_from_me = is_handle_in_set(&sender, &self.self_aliases);
                        let participants: Vec<String> = incoming
                            .participants
                            .iter()
                            .map(|p| normalize_handle(p))
                            .filter(|p| !p.is_empty())
                            .collect();
                        let receiver = incoming
                            .receiver
                            .as_deref()
                            .map(normalize_handle)
                            .filter(|r| !r.is_empty());
                        let chat_id = resolve_incoming_chat_id_for_store(
                            &self.store,
                            "",
                            &participants,
                            &sender,
                            receiver.as_deref(),
                            &self.self_aliases,
                        );
                        let msg_guid = if incoming.guid.trim().is_empty() {
                            random_uuid().1.to_uppercase()
                        } else {
                            incoming.guid.to_uppercase()
                        };
                        if let Some(existing) = self.store.get_message(&msg_guid) {
                            let same_sender = existing.sender.is_empty()
                                || normalize_handle(&existing.sender) == sender;
                            if existing.chat_id != chat_id
                                || !same_sender
                                || existing.is_from_me != is_from_me
                            {
                                log::warn!(
                                    "Daemon rejecting SMS/MMS relay message with conflicting existing GUID={}",
                                    guid_prefix(&msg_guid)
                                );
                                continue;
                            }
                        }
                        let att_dir = self.state_dir.join("attachments");
                        const MAX_DAEMON_MMS_BYTES: usize = 5 * 1024 * 1024;
                        const MAX_DAEMON_MMS_PARTS: usize = 16;
                        let mut stored_attachments =
                            Vec::with_capacity(incoming.parts.len().min(MAX_DAEMON_MMS_PARTS));
                        let mut total_mms_bytes = 0usize;
                        for (idx, part) in incoming.parts.iter().take(MAX_DAEMON_MMS_PARTS).enumerate()
                        {
                            if total_mms_bytes.saturating_add(part.data.len()) > MAX_DAEMON_MMS_BYTES
                            {
                                log::warn!(
                                    "Daemon skipping oversized incoming MMS part idx={idx} (guid={}, bytes={})",
                                    guid_prefix(&msg_guid),
                                    part.data.len()
                                );
                                continue;
                            }
                            total_mms_bytes = total_mms_bytes.saturating_add(part.data.len());
                            let resolved = resolve_media_type(
                                (!part.data.is_empty()).then_some(part.data.as_slice()),
                                part.filename.as_deref(),
                                (!part.mime_type.is_empty()).then_some(part.mime_type.as_str()),
                                None,
                            );
                            let ext = resolved.map(|m| m.extension).unwrap_or("bin");
                            let mime = resolved
                                .map(|m| m.mime_type.to_owned())
                                .or_else(|| {
                                    (!part.mime_type.is_empty()).then(|| part.mime_type.clone())
                                });
                            let uti = resolved.map(|m| m.uti.to_owned());
                            let raw_name = part
                                .filename
                                .as_deref()
                                .filter(|s| !s.trim().is_empty())
                                .map(str::to_owned)
                                .unwrap_or_else(|| format!("mms_{idx}.{ext}"));
                            let local_path = if !part.data.is_empty() {
                                save_downloaded_attachment(
                                    &att_dir, &msg_guid, idx, &raw_name, &part.data,
                                )
                                .ok()
                                .map(|p| {
                                    maybe_convert_heic_to_png(&p, mime.as_deref(), &part.data)
                                        .to_string_lossy()
                                        .into_owned()
                                })
                            } else {
                                None
                            };
                            stored_attachments.push(StoredAttachment {
                                guid: format!("{msg_guid}-mms-{idx}"),
                                filename: Some(raw_name),
                                mime_type: mime,
                                uti,
                                size: Some(part.data.len() as u64),
                                local_path,
                                ..Default::default()
                            });
                        }
                        let msg_ts_ns = incoming
                            .timestamp_ns
                            .map(normalize_timestamp_ns)
                            .unwrap_or_else(now_unix_ns);
                        let stored = StoredMessage {
                            guid: msg_guid.clone(),
                            chat_id: chat_id.clone(),
                            sender: sender.clone(),
                            text: (!incoming.text.is_empty()).then(|| incoming.text.clone()),
                            subject: incoming.subject.clone(),
                            timestamp_ns: Some(msg_ts_ns),
                            is_from_me,
                            verified: incoming.verified,
                            attachments: stored_attachments,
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
                                let preview = preview_for_stored_message(&stored, None);
                                self.notifier.notify_message(&title, &preview);
                            }
                        }
                    }
                    SmsRelayEvent::ReadReceipt {
                        guid,
                        sender,
                        verified,
                        ..
                    } => {
                        if verified != Some(true) {
                            log::warn!(
                                "Daemon rejecting unauthenticated SMS relay ReadReceipt (guid={}, verified={:?})",
                                guid.as_deref().map(guid_prefix).unwrap_or("-"),
                                verified
                            );
                            continue;
                        }
                        let from_self = sender
                            .as_deref()
                            .is_some_and(|s| is_handle_in_set(s, &self.self_aliases));
                        if from_self {
                            if let Some(chat_id) = guid
                                .as_deref()
                                .and_then(|g| self.store.get_message(&g.to_uppercase()))
                                .map(|m| m.chat_id.clone())
                            {
                                self.store.mark_chat_read(&chat_id);
                                mutated = true;
                            }
                        }
                    }
                    SmsRelayEvent::SendConfirmed {
                        guid,
                        status,
                        verified,
                    } => {
                        if verified != Some(true) {
                            log::warn!(
                                "Daemon rejecting unauthenticated SMS relay SendConfirmed (guid={}, verified={:?})",
                                guid.as_deref().map(guid_prefix).unwrap_or("-"),
                                verified
                            );
                            continue;
                        }
                        if status != 0 {
                            log::warn!(
                                "Daemon SMS relay send rejected (guid={}, status={status})",
                                guid.as_deref().map(guid_prefix).unwrap_or("-")
                            );
                        }
                    }
                    SmsRelayEvent::SendFailed {
                        guid,
                        status,
                        error,
                        verified,
                    } => {
                        if verified != Some(true) {
                            log::warn!(
                                "Daemon rejecting unauthenticated SMS relay SendFailed (guid={}, verified={:?})",
                                guid.as_deref().map(guid_prefix).unwrap_or("-"),
                                verified
                            );
                            continue;
                        }
                        let safe_err = error
                            .as_deref()
                            .map(crate::live_backend::redact_wire_error_text)
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| "unknown error".to_owned());
                        log::warn!(
                            "Daemon SMS relay send failed (guid={}, status={status:?}): {safe_err}",
                            guid.as_deref().map(guid_prefix).unwrap_or("-"),
                        );
                    }
                    SmsRelayEvent::EnableResponse(resp) => {
                        if resp.verified != Some(true) {
                            log::warn!(
                                "Daemon rejecting unauthenticated SMS relay EnableResponse (verified={:?})",
                                resp.verified
                            );
                            continue;
                        }
                        log::info!(
                            "Daemon received SMS relay enable response (accepted={}, disabled={})",
                            resp.accepted,
                            resp.disabled
                        );
                    }
                    SmsRelayEvent::Unknown { command, .. } => {
                        log::debug!("Daemon ignoring unknown SMS relay command={command}");
                    }
                },
                _ => {}
            }
        }

        if mutated {
            self.mark_dirty();
        }

        // Send batched `c=101` delivery receipts ONLY while the GUI has NOT requested PAUSE
        // so optional receipt RPCs never stall GUI handoff.
        if !pending_receipts.is_empty()
            && self.bundle.is_some()
            && !pause_requested()
            && !is_gui_active(&self.state_dir)
        {
            let mut unique_senders: Vec<String> = pending_receipts
                .iter()
                .map(|(s, _)| normalize_handle(s))
                .filter(|s| !s.is_empty())
                .collect();
            unique_senders.sort();
            unique_senders.dedup();
            if let Ok(all_targets) = self.resolve_targets(&unique_senders) {
                for (sender, msg_id) in &pending_receipts {
                    if pause_requested() || is_gui_active(&self.state_dir) {
                        break;
                    }
                    let filtered = filter_receipt_targets_for_sender(
                        &all_targets,
                        sender,
                        &self.self_aliases,
                    );
                    if !filtered.is_empty() {
                        if let Some(bundle) = self.bundle.as_mut() {
                            let _ = bundle
                                .messenger
                                .send_receipt_with_self_sync(101, msg_id, &filtered);
                        }
                    }
                }
            }
        }

        if registration_refresh_requested && !pause_requested() && !is_gui_active(&self.state_dir) {
            self.maybe_auto_reregister_ids("IDS server sent RegistrationRefreshRequired");
        }

        if needs_peer_cache_purge_reconnect && !pause_requested() && !is_gui_active(&self.state_dir) {
            log::warn!(
                "Daemon peer-key verification failure on disk-seeded Messenger::peer_cache; rebuilding courier with empty peer_cache"
            );
            self.peer_cache_seeded_from_disk = false;
            self.drain_pending_before_drop(true, Some(Duration::from_secs(2)));
            self.flush_now();
            self.clear_bundle();
            self.next_reconnect_at = Some(Instant::now());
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
    let waker = Arc::new(DaemonWaker::new()?);
    let boottime_timer = BoottimeTimer::new();
    #[cfg(target_os = "linux")]
    let net_monitor = NetlinkRouteMonitor::new().ok();
    #[cfg(target_os = "linux")]
    let netlink_fd = net_monitor.as_ref().map(|m| m.raw_fd());
    #[cfg(not(target_os = "linux"))]
    let netlink_fd: Option<i32> = None;
    #[cfg(target_os = "linux")]
    let _global_wake_guard = GlobalWakeFdGuard::register(&waker, check_global_signal);

    #[cfg(unix)]
    let _ctl_guard = {
        use std::os::unix::fs::PermissionsExt as _;
        let ctl_path = state_dir.join(DAEMON_CTL_SOCKET_FILENAME);
        let _ = std::fs::remove_file(&ctl_path);
        let listener = UnixListener::bind(&ctl_path)?;
        let _ = std::fs::set_permissions(&ctl_path, std::fs::Permissions::from_mode(0o600));
        let ctl_shared = shared.clone();
        let ctl_waker = waker.clone();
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
                        Ok(mut stream) => handle_ctl_client(&mut stream, &ctl_shared, &ctl_waker),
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
            waker: waker.clone(),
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

    // Declare `session_lock` BEFORE `active` so reverse-order Drop (including panic unwind)
    // ALWAYS flushes and drops `active` BEFORE releasing `session.lock`.
    let mut session_lock: Option<File> = None;
    let mut session_lock_retry = SESSION_LOCK_RETRY_INITIAL;
    let mut active: Option<ActiveDaemonState> = None;
    let mut carried_last_ck_catchup_at: Option<Instant> = None;
    let mut last_unconfigured_check = Instant::now() - UNCONFIGURED_RECHECK_INTERVAL;

    while !should_stop() {
        let pause_requested = shared
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pause_requested;
        if pause_requested || is_gui_active(&state_dir) {
            if let Some(mut state) = active.take() {
                // Drain cached-peer already-ACKed `pending_notifications` locally (zero blocking
                // network `c=96` lookups so PAUSE never stalls behind a 15s RPC timeout), and give
                // any in-flight CloudKit catch-up a brief bounded window to land before flushing.
                state.drain_pending_before_drop(false, None);
                let ck_new =
                    state.drain_cloudkit_catchup_with_wait(DAEMON_PAUSE_CK_WAIT, false, false);
                if ck_new > 0 {
                    let mut guard = shared.0.lock().unwrap_or_else(|e| e.into_inner());
                    guard.msgs_received = guard.msgs_received.saturating_add(ck_new);
                }
                carried_last_ck_catchup_at = state.last_ck_catchup_at;
                state.flush_now();
                // Drop APNs bundle explicitly before `drop(state)` when both store and
                // `messenger_state.json` saved cleanly so `Drop::drop` doesn't redundantly
                // re-dump & SHA-256 hash `messenger_state` (on transient save failure, retain
                // `bundle` so `Drop::drop` gets one last retry).
                if !state.store_dirty && !state.messenger_state_dirty {
                    state.clear_bundle();
                }
                // Drop LocalStore and ContactsStore from RAM while GUI owns the session.
                drop(state);
            }
            if let Some(sf) = session_lock.take() {
                flock_unlock(&sf);
                drop(sf);
            }
            session_lock_retry = SESSION_LOCK_RETRY_INITIAL;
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

            // Event-driven paused wait loop until GUI releases `gui_active.lock` (instant via
            // `RESUME` over `daemon.ctl`, or bounded `PAUSE_WAIT_SLICE` fallback after GUI crash)
            // or shutdown arrives.
            loop {
                waker.drain();
                if should_stop() {
                    break;
                }
                {
                    let (lock, cvar) = &*shared;
                    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                    if !guard.pause_requested && !is_gui_active(&state_dir) {
                        guard.is_paused = false;
                        cvar.notify_all();
                        log::info!("GUI released lease; daemon resuming background sync");
                        break;
                    }
                }
                let _ = wait_for_events(&waker, &boottime_timer, None, PAUSE_WAIT_SLICE);
            }

            // Force immediate credential/state check after GUI closes (user may have finished setup).
            last_unconfigured_check = Instant::now() - UNCONFIGURED_RECHECK_INTERVAL;
            continue;
        }

        // Acquire exclusive session ownership BEFORE loading `store.json` / `messenger_state.json`
        // so daemon and GUI can never own the store or PQ3 ratchets concurrently.
        if session_lock.is_none() {
            let session_path = state_dir.join(SESSION_LOCK_FILENAME);
            let acquired = open_lock_file_0600(&session_path)
                .ok()
                .and_then(|sf| match flock_try_ex(&sf) {
                    Ok(true) => Some(sf),
                    _ => None,
                });
            match acquired {
                Some(sf) => {
                    session_lock = Some(sf);
                    session_lock_retry = SESSION_LOCK_RETRY_INITIAL;
                }
                None => {
                    waker.drain();
                    let pause_now = shared
                        .0
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .pause_requested;
                    if !pause_now && !should_stop() {
                        let outcome =
                            wait_for_events(&waker, &boottime_timer, None, session_lock_retry);
                        session_lock_retry = match outcome {
                            WaitOutcome::Wake => SESSION_LOCK_RETRY_INITIAL,
                            _ => (session_lock_retry * 2).min(PAUSE_WAIT_SLICE),
                        };
                    }
                    continue;
                }
            }
        }

        // Load fresh store/contacts/prefs whenever transitioning from startup or pause into active mode.
        let state = active.get_or_insert_with(|| {
            let mut loaded = ActiveDaemonState::load(&state_dir);
            loaded.last_ck_catchup_at = carried_last_ck_catchup_at;
            if let Some(hook) = &state_loaded_hook {
                hook.store(true, Ordering::Release);
            }
            loaded
        });

        // Apply any completed background incremental CloudKit catch-up delta.
        let ck_new = state.drain_cloudkit_catchup();
        if ck_new > 0 {
            let mut guard = shared.0.lock().unwrap_or_else(|e| e.into_inner());
            guard.msgs_received = guard.msgs_received.saturating_add(ck_new);
        }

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
                waker.drain();
                let pause_now = shared
                    .0
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .pause_requested;
                if !pause_now && !should_stop() {
                    let wait = UNCONFIGURED_RECHECK_INTERVAL
                        .saturating_sub(last_unconfigured_check.elapsed())
                        .max(Duration::from_millis(50));
                    let _ = wait_for_events(&waker, &boottime_timer, None, wait);
                }
                continue;
            }

            if let Some(at) = state.next_reconnect_at {
                let rem = at.saturating_duration_since(Instant::now());
                if !rem.is_zero() {
                    waker.drain();
                    let pause_now = shared
                        .0
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .pause_requested;
                    if !pause_now && !should_stop() {
                        let out = wait_for_events_with_netlink(
                            &waker,
                            &boottime_timer,
                            None,
                            netlink_fd,
                            rem,
                        );
                        #[cfg(target_os = "linux")]
                        if out == WaitOutcome::NetChanged
                            && let Some(ref mon) = net_monitor
                        {
                            let ev = mon.drain_changes();
                            if ev.changed {
                                log::info!(
                                    "Daemon detected network change while disconnected (link={}, addr={}, route={}); scheduling immediate reconnect",
                                    ev.link_events,
                                    ev.addr_events,
                                    ev.route_events
                                );
                                state.reconnect_attempt = 0;
                                state.next_reconnect_at =
                                    Some(Instant::now() + NETLINK_RECONCILE_DEBOUNCE);
                            }
                        }
                    }
                    continue;
                }
            }

            let ok = state.attempt_connect(&waker);
            shared
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .connected = ok;
            continue;
        }

        // Connected: detect OS suspend/resume (exact `CLOCK_BOOTTIME - CLOCK_MONOTONIC` on Linux)
        // and immediately reconnect APNs + run CloudKit delta catch-up.
        if let Some(sleep_gap) = state.wake_detector.check_and_update() {
            log::info!(
                "Daemon detected system wake (suspend gap {}s); reconnecting APNs courier",
                sleep_gap.as_secs()
            );
            state.pending_net_reconcile_at = None;
            let still_connected =
                state.handle_transport_drop(&waker, DAEMON_CK_WAKE_CATCHUP_MIN_INTERVAL);
            shared
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .connected = still_connected;
            continue;
        }

        // Handle debounced network/route/IP transitions (Wi-Fi roam, DHCP lease, VPN toggle).
        if state
            .pending_net_reconcile_at
            .is_some_and(|at| Instant::now() >= at)
        {
            state.pending_net_reconcile_at = None;
            #[cfg(target_os = "linux")]
            let socket_unhealthy = state
                .valid_apns_socket()
                .map(|sock| check_tcp_health_on_fd(sock.fd))
                .filter(|h| !h.is_healthy());
            #[cfg(not(target_os = "linux"))]
            let socket_unhealthy: Option<()> = None;

            if let Some(bad) = socket_unhealthy {
                log::warn!(
                    "Daemon APNs socket unhealthy after network change ({bad:?}); reconnecting immediately"
                );
                let still_connected =
                    state.handle_transport_drop(&waker, DAEMON_CK_CATCHUP_MIN_INTERVAL);
                shared
                    .0
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .connected = still_connected;
                continue;
            }
            // Socket still reports ESTABLISHED: send an immediate APNs keepalive probe (under
            // TCP_USER_TIMEOUT=20s any dead NAT/roam peer fails fast) and trigger CloudKit catchup.
            let ka_err = state
                .bundle
                .as_mut()
                .and_then(|b| b.messenger.courier.keepalive().err());
            if let Some(err) = ka_err {
                log::warn!("Daemon APNs keepalive probe failed after network change: {err}");
                let still_connected =
                    state.handle_transport_drop(&waker, DAEMON_CK_CATCHUP_MIN_INTERVAL);
                shared
                    .0
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .connected = still_connected;
                continue;
            }
            state.last_keepalive_at = Instant::now();
            state.last_socket_health_check_at = Instant::now();
            state.maybe_trigger_cloudkit_catchup(&waker, DAEMON_CK_CATCHUP_MIN_INTERVAL);
        }

        // Trigger debounced CloudKit delta catch-up scheduled after APNs decode errors or
        // truncated multi-page backlog drains. Never drop the scheduled catch-up when blocked
        // purely by cooldown or an in-flight fetch; reschedule to the exact cooldown boundary.
        if state
            .pending_ck_catchup_at
            .is_some_and(|at| Instant::now() >= at)
        {
            state.refresh_ui_prefs_if_changed();
            if !state.can_run_cloudkit_catchup() {
                state.pending_ck_catchup_at = None;
            } else if state.ck_catchup_rx.is_some()
                || DAEMON_CK_CATCHUP_IN_FLIGHT.load(Ordering::Acquire)
            {
                state.pending_ck_catchup_at =
                    Some(Instant::now() + DAEMON_CK_DECODE_ERROR_DELAY);
            } else if let Some(last) = state.last_ck_catchup_at
                && last.elapsed() < DAEMON_CK_DECODE_ERROR_MIN_INTERVAL
            {
                state.pending_ck_catchup_at = Some(last + DAEMON_CK_DECODE_ERROR_MIN_INTERVAL);
            } else {
                state.pending_ck_catchup_at = None;
                state.maybe_trigger_cloudkit_catchup(
                    &waker,
                    DAEMON_CK_DECODE_ERROR_MIN_INTERVAL,
                );
            }
        }

        // Periodic kernel TCP health check (`SO_ERROR` + `TCP_INFO`) catches dead/stalled sockets
        // even between application keepalives.
        #[cfg(target_os = "linux")]
        if state.last_socket_health_check_at.elapsed() >= SOCKET_HEALTH_CHECK_INTERVAL {
            state.last_socket_health_check_at = Instant::now();
            if let Some(sock) = state.valid_apns_socket() {
                let health = check_tcp_health_on_fd(sock.fd);
                if !health.is_healthy() {
                    log::warn!(
                        "Daemon APNs TCP socket health check failed ({health:?}); reconnecting"
                    );
                    let still_connected =
                        state.handle_transport_drop(&waker, DAEMON_CK_CATCHUP_MIN_INTERVAL);
                    shared
                        .0
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .connected = still_connected;
                    continue;
                }
            }
        }

        // Periodic IDS registration / certificate renewal check.
        if state.last_ids_check_at.elapsed() >= IDS_RENEWAL_CHECK_INTERVAL {
            state.last_ids_check_at = Instant::now();
            if ids_registration_due(&state_dir, &state.store, now_unix_secs()) {
                state.maybe_auto_reregister_ids("periodic IDS registration renewal due");
            }
        }

        if state.last_keepalive_at.elapsed() >= KEEPALIVE_INTERVAL {
            let ka_err = state
                .bundle
                .as_mut()
                .and_then(|b| b.messenger.courier.keepalive().err());
            if let Some(err) = ka_err {
                log::warn!("Daemon APNs keepalive failed: {err}");
                let still_connected =
                    state.handle_transport_drop(&waker, DAEMON_CK_CATCHUP_MIN_INTERVAL);
                shared
                    .0
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .connected = still_connected;
                continue;
            }
            state.last_keepalive_at = Instant::now();
        }

        // Event-driven idle wait: once post-connect / post-message burst draining has
        // finished and both `pending_notifications` and rustls plaintext buffers are empty,
        // sleep in kernel `poll(apns_fd, eventfd, netlink_fd, boottime_timerfd)` with ~0 wakeups/sec
        // until an APNs packet arrives, a GUI PAUSE/RESUME or SIGTERM/SIGINT wakes us, a
        // network interface/route changes, a debounced store flush becomes due, or the
        // keepalive/health/S2R deadline expires.
        let mut woke_from_socket_ready = false;
        #[cfg(target_os = "linux")]
        {
            let pending_count = state
                .bundle
                .as_ref()
                .map_or(0, |b| b.messenger.pending_notification_count());
            if !state.in_apns_burst_mode() && !state.apns_needs_drain && pending_count == 0 {
                if let Some(sock) = state.valid_apns_socket() {
                    waker.drain();
                    let pause_now = shared
                        .0
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .pause_requested;
                    if should_stop() || pause_now || is_gui_active(&state_dir) {
                        continue;
                    }
                    let idle_wait = state.next_idle_wait();
                    if idle_wait.is_zero() {
                        continue;
                    }
                    match wait_for_events_with_netlink(
                        &waker,
                        &boottime_timer,
                        Some(sock.fd),
                        netlink_fd,
                        idle_wait,
                    ) {
                        WaitOutcome::Wake | WaitOutcome::Timeout => {
                            continue;
                        }
                        WaitOutcome::NetChanged => {
                            if let Some(ref mon) = net_monitor {
                                let ev = mon.drain_changes();
                                if ev.changed {
                                    log::info!(
                                        "Daemon observed network change while connected (link={}, addr={}, route={}); scheduling reconcile",
                                        ev.link_events,
                                        ev.addr_events,
                                        ev.route_events
                                    );
                                    state.pending_net_reconcile_at =
                                        Some(Instant::now() + NETLINK_RECONCILE_DEBOUNCE);
                                }
                            }
                            continue;
                        }
                        WaitOutcome::SocketReady => {
                            woke_from_socket_ready = true;
                        }
                        WaitOutcome::SocketInvalid => {
                            log::warn!(
                                "Daemon APNs tracked socket fd={} became invalid; falling back to bounded poll slice",
                                sock.fd
                            );
                            state.apns_socket = None;
                        }
                    }
                }
            }
        }

        let poll_slice = if woke_from_socket_ready {
            APNS_EVENT_DRAIN_SLICE
        } else {
            state.next_poll_slice()
        };
        let poll_started = Instant::now();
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
        let poll_elapsed = poll_started.elapsed();

        match poll_res {
            Ok(events) => {
                if !events.is_empty() {
                    state.apns_burst_quiet_polls = 0;
                    state.apns_needs_drain = true;
                    let shared_for_pause = &shared;
                    let new_msgs = state.process_events_with_pause_check(events, || {
                        shared_for_pause
                            .0
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .pause_requested
                    });
                    if new_msgs > 0 {
                        let mut guard = shared.0.lock().unwrap_or_else(|e| e.into_inner());
                        guard.msgs_received = guard.msgs_received.saturating_add(new_msgs);
                    }
                } else {
                    let has_pending = state
                        .bundle
                        .as_ref()
                        .is_some_and(|b| b.messenger.pending_notification_count() > 0);
                    // If a non-notification frame consumed the full slice right at the deadline,
                    // drain once more before returning to kernel poll(2) sleep so no coalesced
                    // TLS plaintext packet can remain buffered inside rustls.
                    state.apns_needs_drain =
                        has_pending || poll_elapsed > poll_slice + Duration::from_millis(10);
                    if state.apns_burst_quiet_polls < APNS_BURST_QUIET_THRESHOLD {
                        state.apns_burst_quiet_polls =
                            state.apns_burst_quiet_polls.saturating_add(1);
                    }
                    if state.apns_burst_quiet_polls >= APNS_BURST_QUIET_THRESHOLD
                        && state
                            .apns_burst_until
                            .is_some_and(|until| Instant::now() >= until)
                    {
                        state.apns_burst_until = None;
                    }
                }
            }
            Err(e @ (IMessageError::Network(_) | IMessageError::Apns(_) | IMessageError::Io(_))) => {
                if should_stop() {
                    break;
                }
                let gui_taking_over = shared
                    .0
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .pause_requested
                    || is_gui_active(&state_dir);
                if gui_taking_over {
                    // Transport already failed: drain cached-peer `pending_notifications` without
                    // attempting network lookups on the dead socket and hand off immediately.
                    state.drain_pending_before_drop(false, None);
                    state.flush_now();
                    if !state.store_dirty && !state.messenger_state_dirty {
                        state.clear_bundle();
                    }
                    state.peer_cache_seeded_from_disk = false;
                    shared
                        .0
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .connected = false;
                    continue;
                }
                log::warn!("Daemon APNs transport error: {e}");
                let still_connected =
                    state.handle_transport_drop(&waker, DAEMON_CK_CATCHUP_MIN_INTERVAL);
                shared
                    .0
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .connected = still_connected;
            }
            Err(e) => {
                log::warn!("Daemon APNs decode error (staying connected): {e}");
                // Flush any PQ3/EC ratchet steps committed on earlier packets before the error,
                // and drain once more before returning to kernel poll sleep.
                state.flush_messenger_state_now();
                state.apns_needs_drain = true;
            }
        }
    }

    if let Some(mut state) = active.take() {
        state.drain_pending_before_drop(false, None);
        state.flush_now();
        if !state.store_dirty && !state.messenger_state_dirty {
            state.clear_bundle();
        }
        drop(state);
    }
    if let Some(sf) = session_lock.take() {
        flock_unlock(&sf);
        drop(sf);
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

    #[test]
    fn daemon_to_gui_handoff_latency_burst_slice_and_pause_abort() {
        let dir = temp_state_dir("handoff-latency");

        // 1. Verify APNs poll slice & event-driven idle wait bounds:
        //    - Event-driven idle wait sleeps up to KEEPALIVE_INTERVAL (90s) when store is clean
        //      and bounds tightly to STORE_FLUSH_DEBOUNCE (500ms) when dirty.
        //    - Fallback slice (non-Linux / no tracked fd) stays at 200ms, burst drain at 35ms.
        assert_eq!(APNS_FALLBACK_POLL_SLICE, Duration::from_millis(200));
        assert_eq!(APNS_EVENT_DRAIN_SLICE, APNS_BURST_POLL_SLICE);
        let mut state = ActiveDaemonState::load(&dir);
        state.self_handle = Some("mailto:me@example.com".to_owned());
        state.self_aliases.insert("mailto:me@example.com".to_owned());
        assert_eq!(state.next_poll_slice(), APNS_FALLBACK_POLL_SLICE);
        let clean_wait = state.next_idle_wait();
        let expected_clean_cap = KEEPALIVE_INTERVAL.min(SOCKET_HEALTH_CHECK_INTERVAL);
        assert!(
            clean_wait > expected_clean_cap.saturating_sub(Duration::from_secs(5))
                && clean_wait <= expected_clean_cap,
            "clean idle wait should sleep up to min(KEEPALIVE_INTERVAL, SOCKET_HEALTH_CHECK_INTERVAL) (got {clean_wait:?})"
        );
        state.enter_apns_burst_mode();
        assert_eq!(state.next_poll_slice(), APNS_BURST_POLL_SLICE);

        // 2. Verify pause-check skips optional receipt lookups and persists burst messages cleanly.
        let mut msg = IMMessage::new_text(
            "Received while GUI closed",
            vec![
                "mailto:alice@example.com".to_owned(),
                "mailto:me@example.com".to_owned(),
            ],
            "mailto:alice@example.com".to_owned(),
        );
        msg.id = "DAEMON-OFFLINE-HANDOFF-1".to_owned();
        let inserted = state.process_events_with_pause_check(
            vec![ReceivedEvent::Message {
                msg,
                sender: "mailto:alice@example.com".to_owned(),
                verified: Some(true),
                wants_delivered: true,
                timestamp_ns: Some(1_798_062_999_000_000_000),
                target_uri: Some("mailto:me@example.com".to_owned()),
            }],
            || true,
        );
        assert_eq!(inserted, 1);
        assert!(state.store_dirty);
        state.flush_now();
        assert!(!state.store_dirty);
        drop(state);

        // 3. Measure actual live daemon -> GUI `GuiLeaseGuard::acquire` handoff latency
        //    and verify immediate InitialSnapshot visibility of daemon's saved message.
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
            thread::sleep(Duration::from_millis(5));
        }
        assert!(loaded.load(Ordering::Acquire));

        let t_handoff = Instant::now();
        let lease = GuiLeaseGuard::acquire(&dir).expect("acquire GUI lease");
        let handoff_elapsed = t_handoff.elapsed();
        assert!(
            handoff_elapsed < Duration::from_millis(500),
            "daemon -> GUI PAUSE handoff must complete well under 500ms (took {handoff_elapsed:?})"
        );
        assert_eq!(parse_status(&dir)["paused"], serde_json::json!(true));
        assert!(!loaded.load(Ordering::Acquire));

        let reopened = LocalStore::open(&dir).expect("GUI opens store after PAUSED");
        let persisted = reopened
            .get_message("DAEMON-OFFLINE-HANDOFF-1")
            .expect("daemon message immediately available to GUI on Frame 1");
        assert_eq!(persisted.text.as_deref(), Some("Received while GUI closed"));

        drop(lease);
        stop.store(true, Ordering::SeqCst);
        let _ = query_ctl(&dir, "RESUME\n");
        handle.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn daemon_decode_error_distinguishes_duplicate_vs_peer_key_error_and_drains_cleanly() {
        let dir = temp_state_dir("daemon-decode-drain");
        let mut state = ActiveDaemonState::load(&dir);
        state.self_handle = Some("mailto:me@example.com".to_owned());
        state.self_aliases.insert("mailto:me@example.com".to_owned());

        let now_s = now_unix_secs();
        let dev = DeviceTarget {
            participant: "mailto:alice@example.com".to_owned(),
            push_token: vec![0xA1; 32],
            session_token: vec![0xB2; 16],
            identity: imsg::messages::IdsPublicIdentity {
                ec_public: vec![0x04; 65],
                rsa_public_der: vec![0x30; 172],
            },
            ngm: None,
            tetra: None,
            capabilities: imsg::messages::PeerCapabilities::default(),
            linked_uris: Vec::new(),
        };
        state
            .peer_targets_cache
            .upsert_targets(std::slice::from_ref(&dev), now_s);
        state.peer_cache_seeded_from_disk = true;

        let ttl = DEVICE_TARGET_CACHE_TTL.as_secs();
        // L1: Harmless duplicate Tetra message AND offline "unknown peer device" misses must NOT
        // clear peer_targets_cache or reset the disk-seeded flag.
        let _ = state.process_events(vec![
            ReceivedEvent::DecodeError {
                command: 100,
                outer_keys: vec!["P".to_owned(), "c".to_owned()],
                error: "duplicate Tetra message (key already consumed)".to_owned(),
            },
            ReceivedEvent::DecodeError {
                command: 100,
                outer_keys: vec!["P".to_owned(), "c".to_owned()],
                error: "cannot verify tetra message: unknown peer device".to_owned(),
            },
        ]);
        assert!(state
            .peer_targets_cache
            .has_valid_uri("mailto:alice@example.com", now_s, ttl));
        assert!(state.peer_cache_seeded_from_disk);

        // H3: Genuine peer-key cryptographic signature failure MUST evict cache & clear seeded flag.
        let _ = state.process_events(vec![ReceivedEvent::DecodeError {
            command: 100,
            outer_keys: vec!["P".to_owned(), "c".to_owned()],
            error: "NGM-EC signature verification failed".to_owned(),
        }]);
        assert!(!state
            .peer_targets_cache
            .has_valid_uri("mailto:alice@example.com", now_s, ttl));
        assert!(!state.peer_cache_seeded_from_disk);

        // H4: Teardown drain helper is safe and idempotent when bundle is absent.
        state.drain_pending_before_drop(false, None);
        state.drain_pending_before_drop(true, Some(Duration::from_secs(2)));
        state.flush_now();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gui_lease_waits_for_session_lock_mutual_exclusion() {
        let dir = temp_state_dir("session-lock-mutex");
        let session_path = dir.join(SESSION_LOCK_FILENAME);
        let holder = open_lock_file_0600(&session_path).unwrap();
        flock_ex_blocking(&holder).unwrap();

        let acquired = Arc::new(AtomicBool::new(false));
        let acquired_bg = acquired.clone();
        let dir_bg = dir.clone();
        let gui_thread = thread::spawn(move || {
            let lease = GuiLeaseGuard::acquire(&dir_bg).expect("acquire GUI lease");
            acquired_bg.store(true, Ordering::Release);
            drop(lease);
        });

        thread::sleep(Duration::from_millis(80));
        assert!(
            !acquired.load(Ordering::Acquire),
            "GuiLeaseGuard::acquire must block while daemon holds session.lock"
        );

        flock_unlock(&holder);
        drop(holder);
        gui_thread.join().unwrap();
        assert!(
            acquired.load(Ordering::Acquire),
            "GuiLeaseGuard::acquire must proceed immediately once session.lock is released"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn event_driven_wait_wakes_immediately_on_socket_or_command_without_polling() {
        use std::net::{TcpListener, TcpStream};
        use std::os::fd::AsRawFd as _;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");

        // 1. Verify `/proc/self/fd` socket discovery uniquely identifies the newly opened TCP fd.
        let before = snapshot_connected_tcp_sockets();
        let client = TcpStream::connect(addr).expect("connect loopback");
        let (mut server, _) = listener.accept().expect("accept loopback");
        let after = snapshot_connected_tcp_sockets();
        let discovered = discover_new_tcp_socket(&before, &after, &[addr.port()])
            .expect("should uniquely discover newly connected loopback client socket");
        assert_eq!(discovered.fd, client.as_raw_fd());
        assert_eq!(discovered.peer_port, addr.port());
        assert!(verify_socket_inode(discovered));

        let waker = Arc::new(DaemonWaker::new().expect("create eventfd waker"));
        let timer = BoottimeTimer::new();

        // 2. Command/shutdown wakeup interrupts a 5-second idle poll immediately (<< 200ms).
        let waker_bg = waker.clone();
        let wake_thread = thread::spawn(move || {
            thread::sleep(Duration::from_millis(25));
            waker_bg.wake();
        });
        let t0 = Instant::now();
        let out = wait_for_events(
            &waker,
            &timer,
            Some(discovered.fd),
            Duration::from_secs(5),
        );
        let elapsed = t0.elapsed();
        wake_thread.join().unwrap();
        assert_eq!(out, WaitOutcome::Wake);
        assert!(
            elapsed < Duration::from_millis(150),
            "command/shutdown wakeup took {elapsed:?} (expected immediate << 200ms)"
        );

        // 3. Pre-signaled waker never loses a wakeup (level-triggered eventfd).
        waker.wake();
        let t_pre = Instant::now();
        let out_pre = wait_for_events(
            &waker,
            &timer,
            Some(discovered.fd),
            Duration::from_secs(5),
        );
        assert_eq!(out_pre, WaitOutcome::Wake);
        assert!(
            t_pre.elapsed() < Duration::from_millis(50),
            "pre-signaled wakeup must return immediately"
        );

        // 4. Incoming TCP data on the APNs socket wakes a 5-second idle poll immediately.
        let send_thread = thread::spawn(move || {
            thread::sleep(Duration::from_millis(25));
            server.write_all(b"\x0a").expect("write byte to peer");
            server.flush().unwrap();
            server
        });
        let t_sock = Instant::now();
        let out_sock = wait_for_events(
            &waker,
            &timer,
            Some(discovered.fd),
            Duration::from_secs(5),
        );
        let sock_elapsed = t_sock.elapsed();
        let server = send_thread.join().unwrap();
        assert_eq!(out_sock, WaitOutcome::SocketReady);
        assert!(
            sock_elapsed < Duration::from_millis(150),
            "incoming socket byte wakeup took {sock_elapsed:?} (expected immediate << 200ms)"
        );

        // Drain the byte and verify clean deadline timeout (no busy-spin when idle).
        let mut byte = [0u8; 1];
        std::io::Read::read_exact(&mut (&client), &mut byte).unwrap();
        assert_eq!(byte[0], 0x0a);

        let t_to = Instant::now();
        let out_to = wait_for_events(
            &waker,
            &timer,
            Some(discovered.fd),
            Duration::from_millis(60),
        );
        let to_elapsed = t_to.elapsed();
        assert_eq!(out_to, WaitOutcome::Timeout);
        assert!(
            to_elapsed >= Duration::from_millis(45) && to_elapsed < Duration::from_millis(250),
            "idle timeout returned at {to_elapsed:?} (expected ~60ms)"
        );

        // 5. Closing the socket invalidates the tracked inode cleanly.
        drop(server);
        drop(client);
        assert!(!verify_socket_inode(discovered));
    }

    #[test]
    fn dirty_store_bounds_event_driven_idle_wait_to_debounce_window() {
        let dir = temp_state_dir("idle-wait-dirty");
        let mut state = ActiveDaemonState::load(&dir);
        let expected_clean_cap = KEEPALIVE_INTERVAL.min(SOCKET_HEALTH_CHECK_INTERVAL);
        let clean = state.next_idle_wait();
        assert!(
            clean > expected_clean_cap.saturating_sub(Duration::from_secs(5))
                && clean <= expected_clean_cap,
            "clean idle wait should sleep up to {expected_clean_cap:?}, got {clean:?}"
        );

        state.mark_dirty();
        let dirty = state.next_idle_wait();
        assert!(
            dirty <= STORE_FLUSH_DEBOUNCE,
            "dirty store must bound idle wait to <= {STORE_FLUSH_DEBOUNCE:?}, got {dirty:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn daemon_netlink_debounce_socket_hardening_and_ids_reregister_guard() {
        use std::net::{TcpListener, TcpStream};
        use std::os::fd::AsRawFd as _;

        let dir = temp_state_dir("netlink-harden");
        let mut state = ActiveDaemonState::load(&dir);

        // 1. Pending NETLINK_ROUTE debounce bounds idle wait tightly to <= NETLINK_RECONCILE_DEBOUNCE.
        state.pending_net_reconcile_at = Some(Instant::now() + NETLINK_RECONCILE_DEBOUNCE);
        let debounced = state.next_idle_wait();
        assert!(
            debounced <= NETLINK_RECONCILE_DEBOUNCE,
            "pending netlink reconcile must bound idle wait to <= {NETLINK_RECONCILE_DEBOUNCE:?}, got {debounced:?}"
        );
        state.pending_net_reconcile_at = None;

        // 2. harden_apns_socket configures SO_KEEPALIVE + TCP_USER_TIMEOUT on the tracked TCP socket.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let before = snapshot_connected_tcp_sockets();
        let client = TcpStream::connect(addr).expect("connect loopback");
        let (_server, _) = listener.accept().expect("accept loopback");
        let after = snapshot_connected_tcp_sockets();
        let tracked = discover_new_tcp_socket(&before, &after, &[addr.port()])
            .expect("discover tracked loopback socket");
        state.apns_socket = Some(tracked);
        state.harden_apns_socket();

        let mut keepalive: libc::c_int = 0;
        let mut ka_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let rc_ka = unsafe {
            libc::getsockopt(
                client.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_KEEPALIVE,
                (&mut keepalive as *mut libc::c_int).cast::<libc::c_void>(),
                &mut ka_len,
            )
        };
        assert_eq!(rc_ka, 0);
        assert_ne!(keepalive, 0, "SO_KEEPALIVE must be enabled on hardened APNs socket");

        let mut user_timeout: libc::c_uint = 0;
        let mut ut_len = std::mem::size_of::<libc::c_uint>() as libc::socklen_t;
        let rc_ut = unsafe {
            libc::getsockopt(
                client.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_USER_TIMEOUT,
                (&mut user_timeout as *mut libc::c_uint).cast::<libc::c_void>(),
                &mut ut_len,
            )
        };
        assert_eq!(rc_ut, 0);
        assert_eq!(
            user_timeout,
            crate::net_watch::APNS_TCP_USER_TIMEOUT_MS,
            "TCP_USER_TIMEOUT must match APNS_TCP_USER_TIMEOUT_MS"
        );

        // 3. maybe_auto_reregister_ids returns false without burning cooldown when prereqs are absent,
        //    and also returns false immediately when cooldown is active.
        assert!(state.last_auto_reregister_at.is_none());
        assert!(!state.maybe_auto_reregister_ids("test without creds"));
        assert!(
            state.last_auto_reregister_at.is_none(),
            "missing auth prerequisites must not burn the auto-reregister cooldown"
        );
        let pinned = Instant::now();
        state.last_auto_reregister_at = Some(pinned);
        assert!(!state.maybe_auto_reregister_ids("test cooldown"));
        assert_eq!(state.last_auto_reregister_at, Some(pinned));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn daemon_decode_error_schedules_cloudkit_catchup_and_bounds_idle_wait() {
        let dir = temp_state_dir("decode-err-ck");
        // Seed CloudKit catch-up prerequisites (PCS key, enrichment version, MSG_ZONE token).
        std::fs::write(dir.join("pcs_messages3.bin"), b"test-pcs").unwrap();
        let mut state = ActiveDaemonState::load(&dir);
        state.store.set_cloud_enrichment_version(CLOUD_ENRICHMENT_VERSION);
        state.store.set_sync_token(MSG_ZONE, b"tok-1");

        // Benign duplicate/replay errors and non-message control commands must NOT schedule.
        state.process_events(vec![
            ReceivedEvent::DecodeError {
                command: 100,
                outer_keys: vec!["P".into()],
                error: "Tetra error: duplicate Tetra message (key already consumed)".into(),
            },
            ReceivedEvent::DecodeError {
                command: 100,
                outer_keys: vec!["P".into()],
                error: "Crypto error: replayed NGM-EC counter 42 below replay window".into(),
            },
            ReceivedEvent::DecodeError {
                command: 102,
                outer_keys: vec!["c".into()],
                error: "malformed typing indicator".into(),
            },
        ]);
        assert!(
            state.pending_ck_catchup_at.is_none(),
            "duplicates, replays, and control frames must not schedule CloudKit catch-up"
        );

        // Genuine c=100 Tetra desync MUST schedule debounced CloudKit catch-up and bound idle wait.
        state.process_events(vec![ReceivedEvent::DecodeError {
            command: 100,
            outer_keys: vec!["P".into(), "E".into()],
            error: "Tetra ratchet desync: TetraAKE-0 missingRegisteredKeysHash (had_session=false)"
                .into(),
        }]);
        assert!(
            state.pending_ck_catchup_at.is_some(),
            "c=100 Tetra desync must schedule CloudKit catch-up"
        );
        let wait = state.next_idle_wait();
        assert!(
            wait <= DAEMON_CK_DECODE_ERROR_DELAY,
            "pending CloudKit catch-up must bound idle wait to <= {DAEMON_CK_DECODE_ERROR_DELAY:?}, got {wait:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn daemon_pause_handoff_drains_inflight_cloudkit_catchup_before_flush() {
        let dir = temp_state_dir("pause-ck-drain");
        let mut state = ActiveDaemonState::load(&dir);
        let (tx, rx) = crossbeam_channel::bounded(1);
        state.ck_catchup_rx = Some(rx);

        let expected_token = b"sync-token-after-catchup".to_vec();
        let token_clone = expected_token.clone();
        let producer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            let delta = crate::live_backend::CloudZoneDelta {
                zone_name: MSG_ZONE.to_owned(),
                records: Vec::new(),
                next_token: Some(token_clone),
            };
            let _ = tx.send(Ok((vec![delta], true)));
        });

        let _ = state.drain_cloudkit_catchup_with_wait(DAEMON_PAUSE_CK_WAIT, false, false);
        state.flush_now();
        producer.join().unwrap();

        assert!(
            state.ck_catchup_rx.is_none(),
            "in-flight CloudKit catch-up must be drained during PAUSE handoff"
        );
        assert!(
            state.pending_ck_catchup_at.is_none(),
            "PAUSE handoff drain must not schedule a wasted follow-up before drop"
        );

        // Reload store.json from disk as the GUI would after acquiring session.lock.
        let reloaded = LocalStore::open(&dir).expect("reload store");
        assert_eq!(
            reloaded.sync_token(MSG_ZONE).as_deref(),
            Some(expected_token.as_slice()),
            "GUI opening after daemon PAUSE must see the flushed CloudKit catch-up token"
        );

        // Steady-state drain with `has_more=true` and `schedule_followup=true` DOES schedule follow-up.
        let (tx2, rx2) = crossbeam_channel::bounded(1);
        state.ck_catchup_rx = Some(rx2);
        let _ = tx2.send(Ok((
            vec![crate::live_backend::CloudZoneDelta {
                zone_name: MSG_ZONE.to_owned(),
                records: Vec::new(),
                next_token: Some(b"sync-token-page-2".to_vec()),
            }],
            true,
        )));
        let _ = state.drain_cloudkit_catchup();
        assert!(
            state.pending_ck_catchup_at.is_some(),
            "steady-state has_more=true must schedule a follow-up catch-up delta"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
