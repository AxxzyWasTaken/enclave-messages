//! Shared Linux event-driven I/O, APNs TCP socket hardening, netlink route monitoring,
//! and suspend-aware `CLOCK_BOOTTIME` timers / wake detection.
//!
//! Used by both the headless sync daemon (`daemon.rs`) and the interactive GUI backend worker
//! (`live_backend.rs`) to guarantee zero idle polling waste, instant wakeup on commands or
//! network transitions, and rapid recovery from silent half-open TCP stalls after sleep/roam.

use std::collections::HashSet;
use std::io;
use std::time::{Duration, Instant, SystemTime};

#[cfg(target_os = "linux")]
use std::os::fd::RawFd;
#[cfg(target_os = "linux")]
use std::sync::Arc;

/// Apple APNs Courier TCP ports (5223 primary, 443 TLS fallback, 2197 alt).
pub const APNS_COURIER_PORTS: &[u16] = &[5223, 443, 2197];

/// Default TCP keepalive idle time (seconds) before the Linux kernel sends probes.
pub const APNS_TCP_KEEPIDLE_SECS: i32 = 30;
/// Default interval (seconds) between consecutive TCP keepalive probes.
pub const APNS_TCP_KEEPINTVL_SECS: i32 = 10;
/// Number of unanswered TCP keepalive probes before the kernel declares the peer dead.
pub const APNS_TCP_KEEPCNT: i32 = 3;
/// `TCP_USER_TIMEOUT` (ms): forces unACKed APNs keepalives or outbound pushes on a half-open
/// NAT/post-roam connection to fail with `ETIMEDOUT`/`POLLERR` in 20s instead of ~15 minutes.
pub const APNS_TCP_USER_TIMEOUT_MS: u32 = 20_000;

/// Minimum `CLOCK_BOOTTIME - CLOCK_MONOTONIC` advance treated as a genuine system suspend/resume.
pub const SUSPEND_WAKE_THRESHOLD: Duration = Duration::from_secs(2);

/// Fallback wall-clock vs monotonic drift threshold when `CLOCK_BOOTTIME` is unavailable.
pub const WALL_CLOCK_WAKE_THRESHOLD: Duration = Duration::from_secs(15);

/// Result of inspecting a tracked APNs TCP socket via `SO_ERROR` + `TCP_INFO`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpSocketHealth {
    /// Socket fd still points to the same TCP inode and is `TCP_ESTABLISHED` with no stall.
    Healthy,
    /// Socket fd was closed or replaced by another descriptor.
    Closed,
    /// Pending asynchronous socket error reported by `SO_ERROR`.
    SocketError(i32),
    /// Kernel TCP state is no longer `TCP_ESTABLISHED` (e.g. `CLOSE_WAIT`, `FIN_WAIT*`, `CLOSE`).
    NotEstablished(u8),
    /// UnACKed data is repeatedly retransmitting or keepalive probes are unanswered.
    Stalled {
        retransmits: u8,
        probes: u8,
        unacked: u32,
    },
}

impl TcpSocketHealth {
    pub fn is_healthy(self) -> bool {
        matches!(self, Self::Healthy)
    }
}

/// Summary of route/interface/address events drained from `NETLINK_ROUTE`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetChangeEvent {
    pub changed: bool,
    pub link_events: usize,
    pub addr_events: usize,
    pub route_events: usize,
    pub overflowed: bool,
}

/// Flags returned by [`poll_wait_fds`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PollWake {
    pub apns_readable: bool,
    pub apns_hup_or_err: bool,
    pub waker_signaled: bool,
    pub netlink_readable: bool,
    pub timer_fired: bool,
    pub extra_readable: bool,
}

/// Exact cumulative time the OS has spent suspended (`CLOCK_BOOTTIME - CLOCK_MONOTONIC`).
///
/// Unlike wall-clock `SystemTime`, this delta is completely immune to NTP slewing, timezone
/// changes, and manual clock edits.
#[cfg(target_os = "linux")]
pub fn boottime_suspend_offset() -> Option<Duration> {
    let mut boot = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let mut mono = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `boot` and `mono` are valid stack pointers for `clock_gettime`.
    let rc_b = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut boot) };
    let rc_m = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut mono) };
    if rc_b != 0 || rc_m != 0 || boot.tv_sec < 0 || mono.tv_sec < 0 {
        return None;
    }
    let boot_ns = (boot.tv_sec as u128)
        .saturating_mul(1_000_000_000)
        .saturating_add(boot.tv_nsec.max(0) as u128);
    let mono_ns = (mono.tv_sec as u128)
        .saturating_mul(1_000_000_000)
        .saturating_add(mono.tv_nsec.max(0) as u128);
    let diff_ns = boot_ns.saturating_sub(mono_ns);
    let secs = (diff_ns / 1_000_000_000) as u64;
    let nanos = (diff_ns % 1_000_000_000) as u32;
    Some(Duration::new(secs, nanos))
}

#[cfg(not(target_os = "linux"))]
pub fn boottime_suspend_offset() -> Option<Duration> {
    None
}

/// Detects OS suspend/resume events.
///
/// Primary signal on Linux: advances in `CLOCK_BOOTTIME - CLOCK_MONOTONIC` (exact kernel
/// suspend duration, immune to NTP wall-clock jumps). Fallback for non-Linux or tests:
/// compares wall-clock `SystemTime` advance against monotonic `Instant` advance.
pub struct SleepWakeDetector {
    last_mono: Instant,
    last_wall: SystemTime,
    last_suspend_offset: Option<Duration>,
}

impl Default for SleepWakeDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl SleepWakeDetector {
    pub fn new() -> Self {
        Self {
            last_mono: Instant::now(),
            last_wall: SystemTime::now(),
            last_suspend_offset: boottime_suspend_offset(),
        }
    }

    pub fn reset(&mut self) {
        self.last_mono = Instant::now();
        self.last_wall = SystemTime::now();
        self.last_suspend_offset = boottime_suspend_offset();
    }

    /// Returns `Some(sleep_duration)` when system suspend/resume occurred since the last check.
    pub fn check_and_update(&mut self) -> Option<Duration> {
        let now_mono = Instant::now();
        let now_wall = SystemTime::now();
        let now_suspend = boottime_suspend_offset();

        let mono_dt = now_mono.saturating_duration_since(self.last_mono);
        let wall_dt = now_wall
            .duration_since(self.last_wall)
            .unwrap_or(Duration::ZERO);
        let prev_suspend = self.last_suspend_offset;

        self.last_mono = now_mono;
        self.last_wall = now_wall;
        self.last_suspend_offset = now_suspend;

        if let (Some(prev), Some(curr)) = (prev_suspend, now_suspend) {
            let suspend_delta = curr.saturating_sub(prev);
            return (suspend_delta >= SUSPEND_WAKE_THRESHOLD).then_some(suspend_delta);
        }
        Self::detect_gap(mono_dt, wall_dt)
    }

    /// Pure wall-clock fallback gap detector (also used directly in deterministic unit tests).
    pub fn detect_gap(mono_dt: Duration, wall_dt: Duration) -> Option<Duration> {
        wall_dt
            .checked_sub(mono_dt)
            .filter(|&gap| gap >= WALL_CLOCK_WAKE_THRESHOLD)
    }
}

/// Cloneable, async-signal-safe `eventfd(2)` waker for waking `poll(2)` loops immediately.
#[cfg(target_os = "linux")]
#[derive(Clone, Debug)]
pub struct EventFdWaker {
    inner: Arc<OwnedRawFd>,
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct OwnedRawFd(RawFd);

#[cfg(target_os = "linux")]
impl Drop for OwnedRawFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: fd is exclusively owned by this `OwnedRawFd` (wrapped in `Arc` where shared).
            unsafe {
                libc::close(self.0);
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl EventFdWaker {
    pub fn new() -> io::Result<Self> {
        // SAFETY: creating a non-blocking, close-on-exec eventfd.
        let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            inner: Arc::new(OwnedRawFd(fd)),
        })
    }

    pub fn raw_fd(&self) -> RawFd {
        self.inner.0
    }

    pub fn wake(&self) {
        let val: u64 = 1;
        // SAFETY: writing an 8-byte counter increment to our owned non-blocking eventfd.
        let _ = unsafe {
            libc::write(
                self.inner.0,
                (&val as *const u64).cast::<libc::c_void>(),
                std::mem::size_of::<u64>(),
            )
        };
    }

    pub fn drain(&self) {
        let mut buf: u64 = 0;
        loop {
            // SAFETY: reading an 8-byte counter from our owned non-blocking eventfd.
            let n = unsafe {
                libc::read(
                    self.inner.0,
                    (&mut buf as *mut u64).cast::<libc::c_void>(),
                    std::mem::size_of::<u64>(),
                )
            };
            if n <= 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
#[derive(Clone, Debug)]
pub struct EventFdWaker;

#[cfg(not(target_os = "linux"))]
impl EventFdWaker {
    pub fn new() -> io::Result<Self> {
        Ok(Self)
    }

    pub fn wake(&self) {}

    pub fn drain(&self) {}
}

/// One-shot `CLOCK_BOOTTIME` `timerfd` so deadlines advance accurately across OS suspend.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct BoottimeTimer {
    fd: RawFd,
}

#[cfg(target_os = "linux")]
impl BoottimeTimer {
    pub fn new() -> io::Result<Self> {
        // SAFETY: creating a non-blocking close-on-exec `CLOCK_BOOTTIME` timerfd.
        let fd =
            unsafe { libc::timerfd_create(libc::CLOCK_BOOTTIME, libc::TFD_NONBLOCK | libc::TFD_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd })
    }

    pub fn raw_fd(&self) -> RawFd {
        self.fd
    }

    /// Arm the timer for `delay` from now (clamped to >= 1ms when `Some`), or disarm when `None`.
    pub fn arm(&self, delay: Option<Duration>) -> io::Result<()> {
        let it_value = match delay {
            Some(d) => {
                let clamped = if d.is_zero() {
                    Duration::from_millis(1)
                } else {
                    d
                };
                libc::timespec {
                    tv_sec: clamped.as_secs().min(i64::MAX as u64) as libc::time_t,
                    tv_nsec: clamped.subsec_nanos() as libc::c_long,
                }
            }
            None => libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
        };
        let spec = libc::itimerspec {
            it_interval: libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
            it_value,
        };
        // SAFETY: `self.fd` is an owned timerfd and `spec` is initialized.
        let rc = unsafe { libc::timerfd_settime(self.fd, 0, &spec, std::ptr::null_mut()) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Drain pending expiration count (returns 0 if not expired).
    pub fn drain(&self) -> u64 {
        let mut total = 0u64;
        let mut val = 0u64;
        loop {
            // SAFETY: reading 8-byte expiration counter from owned non-blocking timerfd.
            let n = unsafe {
                libc::read(
                    self.fd,
                    (&mut val as *mut u64).cast::<libc::c_void>(),
                    std::mem::size_of::<u64>(),
                )
            };
            if n == std::mem::size_of::<u64>() as isize {
                total = total.saturating_add(val);
            } else {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
        }
        total
    }
}

#[cfg(target_os = "linux")]
impl Drop for BoottimeTimer {
    fn drop(&mut self) {
        if self.fd >= 0 {
            // SAFETY: `self.fd` is uniquely owned by `BoottimeTimer`.
            unsafe {
                libc::close(self.fd);
            }
        }
    }
}

/// Zero-wakeup Linux `NETLINK_ROUTE` monitor for Wi-Fi roams, DHCP/IP changes, and route updates.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct NetlinkRouteMonitor {
    fd: RawFd,
}

#[cfg(target_os = "linux")]
impl NetlinkRouteMonitor {
    pub fn new() -> io::Result<Self> {
        // SAFETY: opening a non-blocking close-on-exec netlink route socket.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        let groups = (libc::RTMGRP_LINK
            | libc::RTMGRP_IPV4_IFADDR
            | libc::RTMGRP_IPV6_IFADDR
            | libc::RTMGRP_IPV4_ROUTE
            | libc::RTMGRP_IPV6_ROUTE) as u32;

        // SAFETY: zero-initializing POD `sockaddr_nl`.
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        addr.nl_pid = 0; // kernel assigns unique port ID per socket (safe for multiple monitors in one process)
        addr.nl_groups = groups;

        // SAFETY: `fd` is a valid AF_NETLINK socket and `addr` has exact size.
        let rc = unsafe {
            libc::bind(
                fd,
                (&addr as *const libc::sockaddr_nl).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            // SAFETY: closing failed socket fd before returning error.
            unsafe {
                libc::close(fd);
            }
            return Err(err);
        }
        Ok(Self { fd })
    }

    pub fn raw_fd(&self) -> RawFd {
        self.fd
    }

    /// Drain all queued netlink messages without blocking and classify meaningful changes.
    pub fn drain_changes(&self) -> NetChangeEvent {
        let mut summary = NetChangeEvent::default();
        let mut buf = [0u8; 8192];
        for _ in 0..64 {
            // SAFETY: reading from owned non-blocking netlink socket into stack buffer.
            let n = unsafe {
                libc::recv(
                    self.fd,
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::EINTR) => continue,
                    Some(libc::ENOBUFS) => {
                        summary.changed = true;
                        summary.overflowed = true;
                        continue;
                    }
                    _ => break,
                }
            }
            if n == 0 {
                break;
            }
            parse_netlink_datagram(&buf[..n as usize], &mut summary);
        }
        summary
    }
}

#[cfg(target_os = "linux")]
impl Drop for NetlinkRouteMonitor {
    fn drop(&mut self) {
        if self.fd >= 0 {
            // SAFETY: `self.fd` is uniquely owned by `NetlinkRouteMonitor`.
            unsafe {
                libc::close(self.fd);
            }
        }
    }
}

/// Parse one raw `NETLINK_ROUTE` datagram (one or more aligned `nlmsghdr` records).
#[cfg(target_os = "linux")]
pub(crate) fn parse_netlink_datagram(buf: &[u8], out: &mut NetChangeEvent) {
    const HDR_LEN: usize = std::mem::size_of::<libc::nlmsghdr>();
    let mut offset = 0usize;
    while offset + HDR_LEN <= buf.len() {
        // SAFETY: unaligned read of POD `libc::nlmsghdr` within `buf` bounds.
        let hdr: libc::nlmsghdr =
            unsafe { std::ptr::read_unaligned(buf.as_ptr().add(offset).cast::<libc::nlmsghdr>()) };
        let msg_len = hdr.nlmsg_len as usize;
        if msg_len < HDR_LEN || offset.saturating_add(msg_len) > buf.len() {
            break;
        }
        match hdr.nlmsg_type {
            libc::RTM_NEWLINK | libc::RTM_DELLINK => {
                out.changed = true;
                out.link_events = out.link_events.saturating_add(1);
            }
            libc::RTM_NEWADDR | libc::RTM_DELADDR => {
                out.changed = true;
                out.addr_events = out.addr_events.saturating_add(1);
            }
            libc::RTM_NEWROUTE | libc::RTM_DELROUTE => {
                out.changed = true;
                out.route_events = out.route_events.saturating_add(1);
            }
            _ => {}
        }
        // NLMSG_ALIGN(len) rounds up to 4-byte boundary.
        let step = (msg_len + 3) & !3;
        if step == 0 {
            break;
        }
        offset = offset.saturating_add(step);
    }
}

/// Verified handle to the underlying APNs TCP socket owned by `imsg::apns::Courier`.
///
/// Tracks `(fd, inode)` so every poll or `setsockopt`/`getsockopt` check first verifies the
/// descriptor has not been closed and reused by an unrelated file or socket.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrackedSocket {
    pub fd: RawFd,
    pub inode: u64,
}

#[cfg(target_os = "linux")]
impl TrackedSocket {
    /// Construct a verified [`TrackedSocket`] directly from an exact OS socket descriptor
    /// owned by `imsg::apns::Courier` (recording its `/proc/self/fd` socket inode without
    /// scanning unrelated process sockets).
    pub fn from_raw_fd(fd: RawFd) -> Option<Self> {
        let inode = fd_socket_inode(fd)?;
        Some(Self { fd, inode })
    }

    pub fn raw_fd(&self) -> RawFd {
        self.fd
    }

    /// True if `/proc/self/fd/<fd>` still points to `socket:[<inode>]`.
    pub fn is_same_socket(&self) -> bool {
        fd_socket_inode(self.fd) == Some(self.inode)
    }

    /// Enable kernel TCP keepalive + `TCP_USER_TIMEOUT` so half-open NAT/roam sockets fail
    /// in seconds instead of hanging silently for 15+ minutes.
    pub fn configure_apns_tcp_keepalive(&self) -> io::Result<()> {
        if !self.is_same_socket() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "tracked APNs TCP socket fd was closed or replaced",
            ));
        }
        configure_tcp_keepalive_on_fd(
            self.fd,
            APNS_TCP_KEEPIDLE_SECS,
            APNS_TCP_KEEPINTVL_SECS,
            APNS_TCP_KEEPCNT,
            APNS_TCP_USER_TIMEOUT_MS,
        )
    }

    /// Inspect `SO_ERROR` and Linux `TCP_INFO` without consuming any TLS stream bytes.
    pub fn check_tcp_health(&self) -> TcpSocketHealth {
        if !self.is_same_socket() {
            return TcpSocketHealth::Closed;
        }
        check_tcp_health_on_fd(self.fd)
    }
}

#[cfg(target_os = "linux")]
pub fn configure_tcp_keepalive_on_fd(
    fd: RawFd,
    keepidle_secs: i32,
    keepintvl_secs: i32,
    keepcnt: i32,
    user_timeout_ms: u32,
) -> io::Result<()> {
    let enable: libc::c_int = 1;
    // SAFETY: valid sockopt call on an open TCP socket fd.
    if unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_KEEPALIVE,
            (&enable as *const libc::c_int).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }

    let idle: libc::c_int = keepidle_secs;
    // SAFETY: valid TCP_KEEPIDLE sockopt on TCP socket.
    let _ = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPIDLE,
            (&idle as *const libc::c_int).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };

    let intvl: libc::c_int = keepintvl_secs;
    // SAFETY: valid TCP_KEEPINTVL sockopt on TCP socket.
    let _ = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPINTVL,
            (&intvl as *const libc::c_int).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };

    let cnt: libc::c_int = keepcnt;
    // SAFETY: valid TCP_KEEPCNT sockopt on TCP socket.
    let _ = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPCNT,
            (&cnt as *const libc::c_int).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };

    let uto: libc::c_uint = user_timeout_ms;
    // SAFETY: valid TCP_USER_TIMEOUT sockopt on Linux TCP socket.
    let _ = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_USER_TIMEOUT,
            (&uto as *const libc::c_uint).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
        )
    };
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn check_tcp_health_on_fd(fd: RawFd) -> TcpSocketHealth {
    let mut so_err: libc::c_int = 0;
    let mut so_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: querying pending SO_ERROR on open socket fd.
    let rc_err = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            (&mut so_err as *mut libc::c_int).cast::<libc::c_void>(),
            &mut so_len,
        )
    };
    if rc_err < 0 {
        return TcpSocketHealth::Closed;
    }
    if so_err != 0 {
        return TcpSocketHealth::SocketError(so_err);
    }

    // SAFETY: zero-initializing POD `libc::tcp_info`.
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut info_len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    // SAFETY: querying Linux `TCP_INFO` on open TCP socket fd.
    let rc_info = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&mut info as *mut libc::tcp_info).cast::<libc::c_void>(),
            &mut info_len,
        )
    };
    if rc_info < 0 || (info_len as usize) < 32 {
        return TcpSocketHealth::Healthy;
    }
    // Linux `TCP_ESTABLISHED == 1`.
    if info.tcpi_state != 1 {
        return TcpSocketHealth::NotEstablished(info.tcpi_state);
    }
    if (info.tcpi_unacked > 0 && info.tcpi_retransmits >= 4) || info.tcpi_probes >= 3 {
        return TcpSocketHealth::Stalled {
            retransmits: info.tcpi_retransmits,
            probes: info.tcpi_probes,
            unacked: info.tcpi_unacked,
        };
    }
    TcpSocketHealth::Healthy
}

#[cfg(target_os = "linux")]
fn fd_socket_inode(fd: RawFd) -> Option<u64> {
    let target = std::fs::read_link(format!("/proc/self/fd/{fd}")).ok()?;
    let s = target.to_str()?;
    s.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()
}

#[cfg(target_os = "linux")]
fn tcp_peer_port(fd: RawFd) -> Option<u16> {
    // SAFETY: zero-initializing POD `sockaddr_storage`.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: calling `getpeername` on an existing socket descriptor.
    let rc = unsafe {
        libc::getpeername(
            fd,
            (&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr>(),
            &mut len,
        )
    };
    if rc != 0 {
        return None;
    }
    match storage.ss_family as libc::c_int {
        libc::AF_INET if (len as usize) >= std::mem::size_of::<libc::sockaddr_in>() => {
            // SAFETY: `ss_family == AF_INET` and `len` covers `sockaddr_in`.
            let sin: &libc::sockaddr_in =
                unsafe { &*(&storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>() };
            Some(u16::from_be(sin.sin_port))
        }
        libc::AF_INET6 if (len as usize) >= std::mem::size_of::<libc::sockaddr_in6>() => {
            // SAFETY: `ss_family == AF_INET6` and `len` covers `sockaddr_in6`.
            let sin6: &libc::sockaddr_in6 = unsafe {
                &*(&storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>()
            };
            Some(u16::from_be(sin6.sin6_port))
        }
        _ => None,
    }
}

/// Snapshot all currently open socket inodes in `/proc/self/fd` before connecting/reconnecting APNs.
#[cfg(target_os = "linux")]
pub fn snapshot_tcp_socket_inodes() -> HashSet<u64> {
    let mut inodes = HashSet::new();
    let Ok(entries) = std::fs::read_dir("/proc/self/fd") else {
        return inodes;
    };
    for entry in entries.flatten() {
        if let Ok(fd) = entry.file_name().to_string_lossy().parse::<RawFd>()
            && let Some(inode) = fd_socket_inode(fd)
        {
            inodes.insert(inode);
        }
    }
    inodes
}

#[cfg(not(target_os = "linux"))]
pub fn snapshot_tcp_socket_inodes() -> HashSet<u64> {
    HashSet::new()
}

/// Find the newly opened TCP socket matching one of `ports` (e.g. [`APNS_COURIER_PORTS`]).
///
/// Prefers dedicated APNs courier ports (`5223` / `2197`) over port `443` and refuses an
/// ambiguous multi-socket fallback on `443` so concurrent HTTPS traffic is never hijacked.
#[cfg(target_os = "linux")]
pub fn discover_new_tcp_socket(before: &HashSet<u64>, ports: &[u16]) -> Option<TrackedSocket> {
    let entries = std::fs::read_dir("/proc/self/fd").ok()?;
    let mut dedicated_matches = Vec::new();
    let mut fallback_443_matches = Vec::new();
    for entry in entries.flatten() {
        let Ok(fd) = entry.file_name().to_string_lossy().parse::<RawFd>() else {
            continue;
        };
        let Some(inode) = fd_socket_inode(fd) else {
            continue;
        };
        if before.contains(&inode) {
            continue;
        }
        if let Some(port) = tcp_peer_port(fd)
            && ports.contains(&port)
        {
            let tracked = TrackedSocket { fd, inode };
            if port == 443 {
                fallback_443_matches.push(tracked);
            } else {
                dedicated_matches.push(tracked);
            }
        }
    }
    if dedicated_matches.len() == 1 {
        return dedicated_matches.pop();
    }
    if dedicated_matches.is_empty() && fallback_443_matches.len() == 1 {
        return fallback_443_matches.pop();
    }
    None
}

/// Block cleanly in `poll(2)` until any monitored fd becomes ready or `fallback_timeout` expires.
///
/// Loops on `EINTR` with zero busy-spin CPU wakeups.
#[cfg(target_os = "linux")]
pub fn poll_wait_fds(
    apns_fd: Option<RawFd>,
    waker_fd: Option<RawFd>,
    netlink_fd: Option<RawFd>,
    timer_fd: Option<RawFd>,
    extra_fd: Option<RawFd>,
    fallback_timeout: Option<Duration>,
) -> io::Result<PollWake> {
    let mut pfds: [libc::pollfd; 5] = [libc::pollfd {
        fd: -1,
        events: 0,
        revents: 0,
    }; 5];
    let mut count = 0usize;
    let mut idx_apns = None;
    let mut idx_waker = None;
    let mut idx_netlink = None;
    let mut idx_timer = None;
    let mut idx_extra = None;

    if let Some(fd) = apns_fd {
        idx_apns = Some(count);
        pfds[count] = libc::pollfd {
            fd,
            events: libc::POLLIN | libc::POLLRDHUP,
            revents: 0,
        };
        count += 1;
    }
    if let Some(fd) = waker_fd {
        idx_waker = Some(count);
        pfds[count] = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        count += 1;
    }
    if let Some(fd) = netlink_fd {
        idx_netlink = Some(count);
        pfds[count] = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        count += 1;
    }
    if let Some(fd) = timer_fd {
        idx_timer = Some(count);
        pfds[count] = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        count += 1;
    }
    if let Some(fd) = extra_fd {
        idx_extra = Some(count);
        pfds[count] = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        count += 1;
    }

    if count == 0 {
        if let Some(d) = fallback_timeout {
            std::thread::sleep(d);
        }
        return Ok(PollWake::default());
    }

    let deadline = fallback_timeout.map(|d| Instant::now() + d);
    loop {
        let timeout_ms: libc::c_int = match deadline {
            Some(dl) => {
                let rem = dl.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    0
                } else {
                    rem.as_millis().clamp(1, i32::MAX as u128) as libc::c_int
                }
            }
            None => -1,
        };
        // SAFETY: `pfds[..count]` contains valid `pollfd` structs.
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), count as libc::nfds_t, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        break;
    }

    let mut out = PollWake::default();
    if let Some(i) = idx_apns {
        let re = pfds[i].revents;
        out.apns_readable = (re & libc::POLLIN) != 0;
        out.apns_hup_or_err = (re & (libc::POLLERR | libc::POLLHUP | libc::POLLRDHUP | libc::POLLNVAL)) != 0;
    }
    if let Some(i) = idx_waker {
        out.waker_signaled = (pfds[i].revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP)) != 0;
    }
    if let Some(i) = idx_netlink {
        out.netlink_readable = (pfds[i].revents & (libc::POLLIN | libc::POLLERR)) != 0;
    }
    if let Some(i) = idx_timer {
        out.timer_fired = (pfds[i].revents & (libc::POLLIN | libc::POLLERR)) != 0;
    }
    if let Some(i) = idx_extra {
        out.extra_readable = (pfds[i].revents & (libc::POLLIN | libc::POLLERR)) != 0;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sleep_wake_detector_fallback_gap_threshold() {
        assert!(SleepWakeDetector::detect_gap(
            Duration::from_secs(10),
            Duration::from_secs(20)
        )
        .is_none());
        assert_eq!(
            SleepWakeDetector::detect_gap(Duration::from_secs(2), Duration::from_secs(17)),
            Some(Duration::from_secs(15))
        );
        assert!(SleepWakeDetector::detect_gap(
            Duration::from_secs(20),
            Duration::from_secs(10)
        )
        .is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn eventfd_waker_wakes_poll_immediately() {
        let waker = EventFdWaker::new().expect("eventfd");
        let w2 = waker.clone();
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(15));
            w2.wake();
        });
        let start = Instant::now();
        let wake = poll_wait_fds(
            None,
            Some(waker.raw_fd()),
            None,
            None,
            None,
            Some(Duration::from_secs(2)),
        )
        .expect("poll");
        handle.join().expect("join");
        assert!(wake.waker_signaled);
        assert!(start.elapsed() < Duration::from_millis(500));
        waker.drain();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn boottime_timer_fires_and_drains_cleanly() {
        let timer = BoottimeTimer::new().expect("timerfd");
        timer.arm(Some(Duration::from_millis(20))).expect("arm");
        let wake = poll_wait_fds(
            None,
            None,
            None,
            Some(timer.raw_fd()),
            None,
            Some(Duration::from_secs(2)),
        )
        .expect("poll");
        assert!(wake.timer_fired);
        assert!(timer.drain() >= 1);
        assert_eq!(timer.drain(), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tcp_socket_discovery_keepalive_and_health_check() {
        use std::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let before = snapshot_tcp_socket_inodes();
        let client = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        let (server, _) = listener.accept().expect("accept");

        let tracked = discover_new_tcp_socket(&before, &[port]).expect("discover socket");
        assert!(tracked.is_same_socket());
        tracked
            .configure_apns_tcp_keepalive()
            .expect("configure keepalive + TCP_USER_TIMEOUT");

        // Verify SO_KEEPALIVE and TCP_USER_TIMEOUT actually took effect on the socket.
        let mut keepalive: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        unsafe {
            assert_eq!(
                libc::getsockopt(
                    tracked.raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_KEEPALIVE,
                    (&mut keepalive as *mut libc::c_int).cast::<libc::c_void>(),
                    &mut len,
                ),
                0
            );
        }
        assert_ne!(keepalive, 0);

        let mut uto: libc::c_uint = 0;
        let mut ulen = std::mem::size_of::<libc::c_uint>() as libc::socklen_t;
        unsafe {
            assert_eq!(
                libc::getsockopt(
                    tracked.raw_fd(),
                    libc::IPPROTO_TCP,
                    libc::TCP_USER_TIMEOUT,
                    (&mut uto as *mut libc::c_uint).cast::<libc::c_void>(),
                    &mut ulen,
                ),
                0
            );
        }
        assert_eq!(uto, APNS_TCP_USER_TIMEOUT_MS);
        assert_eq!(tracked.check_tcp_health(), TcpSocketHealth::Healthy);

        // Peer closes cleanly -> poll reports POLLIN/POLLRDHUP and TCP_INFO leaves ESTABLISHED.
        drop(server);
        let wake = poll_wait_fds(
            Some(tracked.raw_fd()),
            None,
            None,
            None,
            None,
            Some(Duration::from_secs(1)),
        )
        .expect("poll peer close");
        assert!(wake.apns_readable || wake.apns_hup_or_err);

        // Close client socket -> TrackedSocket detects closed/replaced fd cleanly.
        drop(client);
        assert!(!tracked.is_same_socket());
        assert_eq!(tracked.check_tcp_health(), TcpSocketHealth::Closed);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parse_netlink_datagram_recognizes_route_link_and_addr_events() {
        let mut buf = Vec::new();
        for msg_type in [libc::RTM_NEWLINK, libc::RTM_NEWADDR, libc::RTM_DELROUTE] {
            let hdr = libc::nlmsghdr {
                nlmsg_len: std::mem::size_of::<libc::nlmsghdr>() as u32,
                nlmsg_type: msg_type,
                nlmsg_flags: 0,
                nlmsg_seq: 1,
                nlmsg_pid: 0,
            };
            let bytes = unsafe {
                std::slice::from_raw_parts(
                    (&hdr as *const libc::nlmsghdr).cast::<u8>(),
                    std::mem::size_of::<libc::nlmsghdr>(),
                )
            };
            buf.extend_from_slice(bytes);
        }
        let mut ev = NetChangeEvent::default();
        parse_netlink_datagram(&buf, &mut ev);
        assert!(ev.changed);
        assert_eq!(ev.link_events, 1);
        assert_eq!(ev.addr_events, 1);
        assert_eq!(ev.route_events, 1);
    }
}
