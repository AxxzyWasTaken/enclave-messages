//! Hardened Unix domain socket transport (`0600` + `SO_PEERCRED`) and
//! `<= 64 KiB` bounded NDJSON framing for `enclave-facetime-daemon`.
//!
//! Zero `unsafe` code (`#![forbid(unsafe_code)]` via `rustix`).

use crate::protocol::MAX_FRAME_BYTES;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

/// Maximum bytes drained when discarding an oversized frame before disconnecting.
const MAX_OVERSIZE_DRAIN_BYTES: usize = 4 * MAX_FRAME_BYTES;

#[derive(Debug)]
pub enum TransportError {
    FrameTooLarge { len: usize, max: usize },
    InvalidUtf8,
    InvalidFrame(String),
    SecurityViolation(String),
    Disconnected(String),
    Io(io::Error),
}

impl std::fmt::Display for TransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FrameTooLarge { len, max } => {
                write!(f, "NDJSON frame too large ({len} > {max} bytes)")
            }
            Self::InvalidUtf8 => write!(f, "frame contains invalid UTF-8 bytes"),
            Self::InvalidFrame(m) => write!(f, "invalid frame: {m}"),
            Self::SecurityViolation(m) => write!(f, "security violation: {m}"),
            Self::Disconnected(m) => write!(f, "disconnected: {m}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for TransportError {}

impl From<io::Error> for TransportError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl TransportError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::FrameTooLarge { .. } => "frame_too_large",
            Self::InvalidUtf8 | Self::InvalidFrame(_) => "invalid_frame",
            Self::SecurityViolation(_) => "security_violation",
            Self::Disconnected(_) => "disconnected",
            Self::Io(_) => "io_error",
        }
    }
}

/// Read a single `\n`-terminated UTF-8 NDJSON frame strictly capped to `max_bytes`
/// (inclusive of delimiter), zeroizing buffers on drop/error, with optional per-frame
/// and idle wall-clock deadlines.
pub fn read_frame_capped<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    max_frame_duration: Option<Duration>,
    max_idle_wait: Option<Duration>,
) -> Result<Option<String>, TransportError> {
    let mut buf: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    let mut total_seen = 0usize;
    let mut oversized = false;
    let wait_started = Instant::now();
    let mut frame_started: Option<Instant> = None;

    loop {
        if let (Some(limit), Some(started)) = (max_frame_duration, frame_started) {
            if started.elapsed() > limit {
                return Err(TransportError::Disconnected(
                    "NDJSON frame exceeded per-frame read deadline".into(),
                ));
            }
        } else if let Some(idle_limit) = max_idle_wait
            && total_seen == 0 && wait_started.elapsed() > idle_limit {
                return Err(TransportError::Disconnected(
                    "connection exceeded idle read deadline".into(),
                ));
            }

        let chunk = match reader.fill_buf() {
            Ok(c) => c,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                if let (Some(limit), Some(started)) = (max_frame_duration, frame_started) {
                    if started.elapsed() >= limit {
                        return Err(TransportError::Disconnected(
                            "NDJSON frame exceeded per-frame read deadline".into(),
                        ));
                    }
                    continue;
                }
                if let Some(idle_limit) = max_idle_wait {
                    if wait_started.elapsed() >= idle_limit {
                        return Err(TransportError::Disconnected(
                            "connection exceeded idle read deadline".into(),
                        ));
                    }
                    continue;
                }
                return Err(TransportError::Io(e));
            }
            Err(e) => return Err(TransportError::Io(e)),
        };

        if chunk.is_empty() {
            if total_seen == 0 {
                return Ok(None);
            }
            if oversized {
                return Err(TransportError::FrameTooLarge {
                    len: total_seen,
                    max: max_bytes,
                });
            }
            return Err(TransportError::Disconnected(
                "truncated NDJSON frame at EOF without newline".into(),
            ));
        }

        if frame_started.is_none() {
            frame_started = Some(Instant::now());
        }

        let newline_pos = chunk.iter().position(|&b| b == b'\n');
        let take = match newline_pos {
            Some(pos) => pos + 1,
            None => chunk.len(),
        };

        total_seen = total_seen.saturating_add(take);
        if !oversized {
            if buf.len().saturating_add(take) > max_bytes {
                oversized = true;
                buf.zeroize();
                buf.clear();
                buf.shrink_to_fit();
            } else {
                let cur_len = buf.len();
                let needed = cur_len.saturating_add(take);
                if needed > buf.capacity() {
                    let target_cap = needed
                        .max(buf.capacity().saturating_mul(2).max(256))
                        .min(max_bytes);
                    buf.reserve_exact(target_cap.saturating_sub(cur_len));
                }
                buf.extend_from_slice(&chunk[..take]);
            }
        }
        reader.consume(take);

        if newline_pos.is_some() {
            break;
        }
        if oversized && total_seen > MAX_OVERSIZE_DRAIN_BYTES {
            return Err(TransportError::Disconnected(
                "oversized frame exceeded drain limit".into(),
            ));
        }
    }

    if oversized {
        return Err(TransportError::FrameTooLarge {
            len: total_seen,
            max: max_bytes,
        });
    }

    if buf.ends_with(b"\n") {
        buf.pop();
    }
    if buf.ends_with(b"\r") {
        buf.pop();
    }

    let raw = std::mem::take(&mut *buf);
    match String::from_utf8(raw) {
        Ok(s) => Ok(Some(s)),
        Err(err) => {
            let mut bad = err.into_bytes();
            bad.zeroize();
            Err(TransportError::InvalidUtf8)
        }
    }
}

/// Write a single `\n`-terminated NDJSON frame enforcing `MAX_FRAME_BYTES`
/// and rejecting embedded CR/LF injection.
pub fn write_frame_capped<W: Write>(writer: &mut W, frame: &str) -> Result<(), TransportError> {
    let body = frame.strip_suffix('\n').unwrap_or(frame);
    if body.contains('\n') || body.contains('\r') {
        return Err(TransportError::InvalidFrame(
            "outbound frame contains embedded CR/LF".into(),
        ));
    }
    let needs_newline = !frame.ends_with('\n');
    let wire_len = frame.len().saturating_add(usize::from(needs_newline));
    if wire_len > MAX_FRAME_BYTES {
        return Err(TransportError::FrameTooLarge {
            len: wire_len,
            max: MAX_FRAME_BYTES,
        });
    }
    writer.write_all(frame.as_bytes())?;
    if needs_newline {
        writer.write_all(b"\n")?;
    }
    writer.flush()?;
    Ok(())
}

#[cfg(unix)]
pub mod unix_socket {
    use super::*;
    use rustix::fd::OwnedFd;
    use rustix::fs::{
        AtFlags, CWD, FileType, Mode, OFlags, fchmod, fstat, mkdirat, openat, statat, unlinkat,
    };
    use rustix::process::{geteuid, umask};
    use std::ffi::OsString;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Component;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(2);
    pub const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
    pub const DEFAULT_FRAME_TIMEOUT: Duration = Duration::from_secs(15);

    static UMASK_LOCK: Mutex<()> = Mutex::new(());

    /// One-way shutdown signal backed by a `UnixStream::pair()` self-pipe so
    /// `poll(2)` wakes cleanly on `SIGINT`/`SIGTERM` or manual trigger.
    #[derive(Clone)]
    pub struct ShutdownSignal {
        flag: Arc<AtomicBool>,
        rx: Arc<UnixStream>,
        tx: Arc<UnixStream>,
    }

    impl ShutdownSignal {
        pub fn manual() -> Result<Self, TransportError> {
            let (rx, tx) = UnixStream::pair()?;
            tx.set_nonblocking(true)?;
            Ok(Self {
                flag: Arc::new(AtomicBool::new(false)),
                rx: Arc::new(rx),
                tx: Arc::new(tx),
            })
        }

        pub fn from_termination_signals() -> Result<Self, TransportError> {
            use signal_hook::consts::{SIGINT, SIGTERM};
            let s = Self::manual()?;
            for sig in [SIGTERM, SIGINT] {
                signal_hook::flag::register(sig, Arc::clone(&s.flag))?;
                signal_hook::low_level::pipe::register(sig, s.tx.try_clone()?)?;
            }
            Ok(s)
        }

        pub fn trigger(&self) {
            self.flag.store(true, Ordering::SeqCst);
            let _ = (&*self.tx).write(&[1]);
        }

        pub fn is_set(&self) -> bool {
            self.flag.load(Ordering::SeqCst)
        }

        pub fn poll_handle(&self) -> &UnixStream {
            &self.rx
        }
    }

    /// Connect to a Unix domain socket and immediately verify via `SO_PEERCRED`
    /// that the peer runs under our own effective UID.
    pub fn connect_verified(path: &Path) -> Result<UnixStream, TransportError> {
        let stream = UnixStream::connect(path)?;
        let expected_uid = geteuid().as_raw();
        let peer_uid = peer_effective_uid(&stream)?;
        if peer_uid != expected_uid {
            return Err(TransportError::SecurityViolation(format!(
                "rejected bridge socket peer uid {peer_uid} != expected uid {expected_uid}"
            )));
        }
        stream.set_read_timeout(Some(DEFAULT_READ_TIMEOUT))?;
        stream.set_write_timeout(Some(DEFAULT_WRITE_TIMEOUT))?;
        Ok(stream)
    }

    /// Hardened mode-`0600` Unix domain socket listener enforcing `SO_PEERCRED`
    /// effective-UID equality on every accepted client.
    pub struct SecureUnixListener {
        listener: UnixListener,
        path: PathBuf,
        parent_dir_fd: OwnedFd,
        file_name: OsString,
        bound_dev: u64,
        bound_ino: u64,
        owner_uid: u32,
    }

    impl SecureUnixListener {
        pub fn bind(path: impl AsRef<Path>) -> Result<Self, TransportError> {
            let raw_path = path.as_ref();
            let my_uid = geteuid().as_raw();

            for comp in raw_path.components() {
                match comp {
                    Component::ParentDir => {
                        return Err(TransportError::SecurityViolation(
                            "Unix socket path must not contain '..' traversal".into(),
                        ));
                    }
                    Component::Prefix(_) => {
                        return Err(TransportError::SecurityViolation(
                            "unsupported path prefix in Unix socket path".into(),
                        ));
                    }
                    Component::RootDir | Component::CurDir | Component::Normal(_) => {}
                }
            }

            let file_name = raw_path
                .file_name()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    TransportError::SecurityViolation(
                        "Unix socket path must include a file name".into(),
                    )
                })?
                .to_os_string();

            let raw_parent = raw_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .ok_or_else(|| {
                    TransportError::SecurityViolation(
                        "Unix socket path must include a private parent directory".into(),
                    )
                })?;

            let abs_parent = if raw_parent.is_absolute() {
                normalize_lexical_path(raw_parent)?
            } else {
                normalize_lexical_path(&std::env::current_dir()?.join(raw_parent))?
            };
            let resolved_path = abs_parent.join(&file_name);
            if resolved_path.as_os_str().as_encoded_bytes().len() > 107 {
                return Err(TransportError::SecurityViolation(format!(
                    "Unix socket path exceeds 107-byte sun_path limit ({} bytes)",
                    resolved_path.as_os_str().as_encoded_bytes().len()
                )));
            }

            let parent_dir_fd = ensure_private_parent_dir(&abs_parent, my_uid)?;

            match statat(&parent_dir_fd, &file_name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => {
                    if FileType::from_raw_mode(st.st_mode) != FileType::Socket
                        || st.st_uid != my_uid
                    {
                        return Err(TransportError::SecurityViolation(
                            "refusing to overwrite non-socket or foreign-owned path".into(),
                        ));
                    }
                    match UnixStream::connect(&resolved_path) {
                        Ok(_) => {
                            return Err(TransportError::SecurityViolation(
                                "refusing to unlink actively bound Unix socket".into(),
                            ));
                        }
                        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                            let re_st =
                                statat(&parent_dir_fd, &file_name, AtFlags::SYMLINK_NOFOLLOW)
                                    .map_err(|err| {
                                        TransportError::SecurityViolation(format!(
                                            "statat before stale unlink: {err}"
                                        ))
                                    })?;
                            if FileType::from_raw_mode(re_st.st_mode) != FileType::Socket
                                || re_st.st_uid != my_uid
                                || re_st.st_dev != st.st_dev
                                || re_st.st_ino != st.st_ino
                            {
                                return Err(TransportError::SecurityViolation(
                                    "stale socket entry changed before unlinkat".into(),
                                ));
                            }
                            unlinkat(&parent_dir_fd, &file_name, AtFlags::empty()).map_err(
                                |err| {
                                    TransportError::SecurityViolation(format!(
                                        "unlinkat stale socket: {err}"
                                    ))
                                },
                            )?;
                        }
                        Err(e) => {
                            return Err(TransportError::SecurityViolation(format!(
                                "refusing to unlink existing socket after connect probe: {e}"
                            )));
                        }
                    }
                }
                Err(rustix::io::Errno::NOENT) => {}
                Err(err) => {
                    return Err(TransportError::SecurityViolation(format!(
                        "statat socket entry failed: {err}"
                    )));
                }
            }

            let listener = bind_atomic_0600(&resolved_path)?;
            let bound_st = match statat(&parent_dir_fd, &file_name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => st,
                Err(err) => {
                    let _ = unlinkat(&parent_dir_fd, &file_name, AtFlags::empty());
                    return Err(TransportError::SecurityViolation(format!(
                        "bound socket missing from validated parent dir: {err}"
                    )));
                }
            };
            if FileType::from_raw_mode(bound_st.st_mode) != FileType::Socket
                || bound_st.st_uid != my_uid
                || (bound_st.st_mode & 0o077) != 0
            {
                let _ = unlinkat(&parent_dir_fd, &file_name, AtFlags::empty());
                return Err(TransportError::SecurityViolation(
                    "bound socket failed 0600 / owner verification".into(),
                ));
            }

            Ok(Self {
                listener,
                path: resolved_path,
                parent_dir_fd,
                file_name,
                bound_dev: bound_st.st_dev,
                bound_ino: bound_st.st_ino,
                owner_uid: my_uid,
            })
        }

        pub fn path(&self) -> &Path {
            &self.path
        }

        pub fn accept_verified_until(
            &self,
            stop: &UnixStream,
        ) -> Result<Option<UnixStream>, TransportError> {
            use rustix::event::{PollFd, PollFlags, poll};
            loop {
                let mut fds = [
                    PollFd::new(&self.listener, PollFlags::IN),
                    PollFd::new(stop, PollFlags::IN),
                ];
                match poll(&mut fds, None) {
                    Ok(_) => {}
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(e) => {
                        return Err(TransportError::Io(io::Error::other(format!(
                            "poll listener: {e}"
                        ))));
                    }
                }
                if !fds[1].revents().is_empty() {
                    return Ok(None);
                }
                if !fds[0].revents().is_empty() {
                    return self.accept_inner().map(Some);
                }
            }
        }

        fn accept_inner(&self) -> Result<UnixStream, TransportError> {
            let stream = loop {
                match self.listener.accept() {
                    Ok((s, _)) => break s,
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::Interrupted
                                | io::ErrorKind::ConnectionAborted
                                | io::ErrorKind::ConnectionReset
                        ) =>
                    {
                        continue;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(e) => return Err(TransportError::Io(e)),
                }
            };
            let peer_uid = peer_effective_uid(&stream)?;
            if peer_uid != self.owner_uid {
                return Err(TransportError::SecurityViolation(format!(
                    "rejected peer uid {peer_uid} != expected uid {}",
                    self.owner_uid
                )));
            }
            stream.set_read_timeout(Some(DEFAULT_READ_TIMEOUT))?;
            stream.set_write_timeout(Some(DEFAULT_WRITE_TIMEOUT))?;
            Ok(stream)
        }
    }

    impl Drop for SecureUnixListener {
        fn drop(&mut self) {
            if let Ok(st) = statat(
                &self.parent_dir_fd,
                &self.file_name,
                AtFlags::SYMLINK_NOFOLLOW,
            )
                && FileType::from_raw_mode(st.st_mode) == FileType::Socket
                    && st.st_uid == self.owner_uid
                    && st.st_dev == self.bound_dev
                    && st.st_ino == self.bound_ino
                {
                    let _ = unlinkat(&self.parent_dir_fd, &self.file_name, AtFlags::empty());
                }
        }
    }

    fn normalize_lexical_path(path: &Path) -> Result<PathBuf, TransportError> {
        let mut out = PathBuf::new();
        for comp in path.components() {
            match comp {
                Component::RootDir => out.push("/"),
                Component::CurDir => {}
                Component::Normal(seg) => out.push(seg),
                Component::ParentDir => {
                    return Err(TransportError::SecurityViolation(
                        "Unix socket parent must not contain '..'".into(),
                    ));
                }
                Component::Prefix(_) => {
                    return Err(TransportError::SecurityViolation(
                        "unsupported prefix in Unix socket parent".into(),
                    ));
                }
            }
        }
        if out.as_os_str().is_empty() {
            return Err(TransportError::SecurityViolation(
                "Unix socket parent resolved to empty path".into(),
            ));
        }
        Ok(out)
    }

    fn verify_ancestor_dir_fd(
        dir_fd: &OwnedFd,
        my_uid: u32,
        label: &str,
        isolated_by_private_ancestor: &mut bool,
    ) -> Result<(), TransportError> {
        let st = fstat(dir_fd).map_err(|e| {
            TransportError::SecurityViolation(format!("fstat ancestor '{label}': {e}"))
        })?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
            return Err(TransportError::SecurityViolation(format!(
                "ancestor '{label}' is not a directory"
            )));
        }
        if st.st_uid != 0 && st.st_uid != my_uid {
            return Err(TransportError::SecurityViolation(format!(
                "ancestor '{label}' owned by foreign uid {}",
                st.st_uid
            )));
        }
        let has_sticky = (st.st_mode & 0o1000) != 0;
        let world_writable = (st.st_mode & 0o002) != 0;
        let group_writable = (st.st_mode & 0o020) != 0;
        if world_writable && !has_sticky {
            return Err(TransportError::SecurityViolation(format!(
                "ancestor '{label}' is world-writable without sticky bit"
            )));
        }
        if group_writable && !has_sticky && !(*isolated_by_private_ancestor && st.st_uid == my_uid)
        {
            return Err(TransportError::SecurityViolation(format!(
                "ancestor '{label}' is group-writable without sticky bit"
            )));
        }
        if st.st_uid == my_uid && (st.st_mode & 0o077) == 0 {
            *isolated_by_private_ancestor = true;
        }
        Ok(())
    }

    fn ensure_private_parent_dir(parent: &Path, my_uid: u32) -> Result<OwnedFd, TransportError> {
        if !parent.is_absolute()
            || parent == Path::new("/")
            || parent == Path::new("/tmp")
            || parent == Path::new("/var/tmp")
        {
            return Err(TransportError::SecurityViolation(format!(
                "refusing shared/root directory '{}' as Unix socket parent",
                parent.display()
            )));
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.is_empty()
                && let Ok(norm_home) = normalize_lexical_path(Path::new(&home))
                    && parent == norm_home {
                        return Err(TransportError::SecurityViolation(
                            "refusing to bind Unix socket directly inside $HOME".into(),
                        ));
                    }

        let open_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut dir_fd = openat(CWD, "/", open_flags, Mode::empty()).map_err(|e| {
            TransportError::SecurityViolation(format!("open root directory failed: {e}"))
        })?;
        let mut isolated = false;
        verify_ancestor_dir_fd(&dir_fd, my_uid, "/", &mut isolated)?;

        let segments: Vec<&std::ffi::OsStr> = parent
            .components()
            .filter_map(|c| match c {
                Component::Normal(seg) => Some(seg),
                _ => None,
            })
            .collect();
        let last_idx = segments.len().saturating_sub(1);
        for (idx, seg) in segments.iter().enumerate() {
            let next_fd = match openat(&dir_fd, *seg, open_flags, Mode::empty()) {
                Ok(fd) => fd,
                Err(rustix::io::Errno::NOENT) => {
                    {
                        let _lock = UMASK_LOCK.lock().map_err(|_| {
                            TransportError::Io(io::Error::other("umask lock poisoned"))
                        })?;
                        match mkdirat(&dir_fd, *seg, Mode::RUSR | Mode::WUSR | Mode::XUSR) {
                            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                            Err(e) => {
                                return Err(TransportError::SecurityViolation(format!(
                                    "mkdirat socket parent component failed: {e}"
                                )));
                            }
                        }
                    }
                    openat(&dir_fd, *seg, open_flags, Mode::empty()).map_err(|e| {
                        TransportError::SecurityViolation(format!(
                            "socket parent component must be a real non-symlink dir: {e}"
                        ))
                    })?
                }
                Err(e) => {
                    return Err(TransportError::SecurityViolation(format!(
                        "socket parent component must be a real non-symlink dir: {e}"
                    )));
                }
            };
            dir_fd = next_fd;
            if idx < last_idx {
                verify_ancestor_dir_fd(&dir_fd, my_uid, &seg.to_string_lossy(), &mut isolated)?;
            }
        }

        let st = fstat(&dir_fd).map_err(|e| {
            TransportError::SecurityViolation(format!("fstat socket parent failed: {e}"))
        })?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory || st.st_uid != my_uid {
            return Err(TransportError::SecurityViolation(
                "socket parent must be a directory owned by current user".into(),
            ));
        }
        if (st.st_mode & 0o777) != 0o700 {
            fchmod(&dir_fd, Mode::RUSR | Mode::WUSR | Mode::XUSR).map_err(|e| {
                TransportError::SecurityViolation(format!("fchmod 0700 parent failed: {e}"))
            })?;
        }
        Ok(dir_fd)
    }

    fn bind_atomic_0600(path: &Path) -> Result<UnixListener, TransportError> {
        struct UmaskGuard(Mode);
        impl Drop for UmaskGuard {
            fn drop(&mut self) {
                let _ = umask(self.0);
            }
        }
        let _lock = UMASK_LOCK
            .lock()
            .map_err(|_| TransportError::Io(io::Error::other("umask lock poisoned")))?;
        let prev = umask(Mode::from_bits_truncate(0o177));
        let _guard = UmaskGuard(prev);
        Ok(UnixListener::bind(path)?)
    }

    #[cfg(target_os = "linux")]
    pub fn peer_effective_uid(stream: &UnixStream) -> Result<u32, TransportError> {
        let cred = rustix::net::sockopt::socket_peercred(stream).map_err(|_| {
            TransportError::SecurityViolation("failed to query SO_PEERCRED on Unix socket".into())
        })?;
        Ok(cred.uid.as_raw())
    }

    #[cfg(not(target_os = "linux"))]
    pub fn peer_effective_uid(_stream: &UnixStream) -> Result<u32, TransportError> {
        Err(TransportError::SecurityViolation(
            "SO_PEERCRED is only supported on Linux".into(),
        ))
    }
}
