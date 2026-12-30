//! Bounded NDJSON framing reader/writer and hardened Unix domain socket listener.
//!
//! Security properties:
//! - Zero `unsafe` code (`#![forbid(unsafe_code)]` crate-wide via `rustix`).
//! - `read_frame_capped` / `read_frame_capped_with_deadline` /
//!   `read_frame_capped_with_deadlines` enforce `BRIDGE_MAX_FRAME_BYTES`
//!   (including line delimiter) BEFORE allocating, cap buffer capacity strictly
//!   to `max_bytes`, zeroize frame buffers on error/oversize/drop, and enforce
//!   both per-frame AND idle wall-clock deadlines against slowloris trickling.
//! - `write_frame_capped` rejects embedded CR/LF frame injection and accounts
//!   for the trailing `\n` before checking `BRIDGE_MAX_FRAME_BYTES`.
//! - Unix domain sockets canonicalize relative paths before policy checks,
//!   reject `..` before creating any directories, verify EVERY ancestor
//!   component via `openat(O_DIRECTORY | O_NOFOLLOW)` + `fstat` (owner UID and
//!   sticky-bit check on writable ancestors), pin the leaf `dir_fd: OwnedFd`
//!   for `statat`/`unlinkat` (eliminating leaf TOCTOU), refuse to unlink live
//!   listening sockets, serialize `DirBuilder` and `umask(0o177)` bind, verify
//!   `(dev, ino)` ownership via `statat`/`unlinkat` on drop, retry `accept` on
//!   transient errors, and enforce `SO_PEERCRED` effective-UID matching.

use crate::error::{BridgeError, BridgeResult};
use crate::protocol::BRIDGE_MAX_FRAME_BYTES;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

/// Maximum bytes drained when discarding the tail of an oversized frame before
/// failing the connection closed to prevent infinite-stream stalls.
const MAX_OVERSIZE_DRAIN_BYTES: usize = 4 * BRIDGE_MAX_FRAME_BYTES;

/// Read a single `\n`-terminated UTF-8 frame from `reader` without ever allocating
/// more than `max_bytes` bytes. `max_bytes` bounds the raw wire frame length
/// inclusive of any `\r\n` delimiter (matching `crypto_bridge.blood::BRIDGE_MAX_FRAME_BYTES`).
pub fn read_frame_capped<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> BridgeResult<Option<String>> {
    read_frame_capped_with_deadlines(reader, max_bytes, None, None)
}

/// Bounded NDJSON frame reader enforcing an optional total per-frame wall-clock
/// deadline (`max_duration`) so slowloris peers trickling 1 byte per read cannot
/// hold a worker slot indefinitely.
pub fn read_frame_capped_with_deadline<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    max_duration: Option<Duration>,
) -> BridgeResult<Option<String>> {
    read_frame_capped_with_deadlines(reader, max_bytes, max_duration, max_duration)
}

/// Bounded NDJSON frame reader enforcing BOTH:
/// - `max_idle_wait`: maximum time waiting for the first byte of a frame before
///   disconnecting an idle zero-byte slowloris peer, and
/// - `max_frame_duration`: maximum total wall-clock time from the first byte
///   until the terminating `\n`.
///
/// The internal byte buffer is wrapped in [`Zeroizing`] so key material carried
/// in frames is scrubbed on error, oversize discard, timeout, or drop.
pub fn read_frame_capped_with_deadlines<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    max_frame_duration: Option<Duration>,
    max_idle_wait: Option<Duration>,
) -> BridgeResult<Option<String>> {
    let mut buf: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    let mut total_seen: usize = 0;
    let mut oversized = false;
    let wait_started = Instant::now();
    let mut frame_started: Option<Instant> = None;

    loop {
        if let (Some(limit), Some(started)) = (max_frame_duration, frame_started) {
            if started.elapsed() > limit {
                return Err(BridgeError::Disconnected(
                    "NDJSON frame exceeded per-frame read deadline".into(),
                ));
            }
        } else if let Some(idle_limit) = max_idle_wait {
            if total_seen == 0 && wait_started.elapsed() > idle_limit {
                return Err(BridgeError::Disconnected(
                    "client connection exceeded idle read deadline".into(),
                ));
            }
        }
        let chunk = match reader.fill_buf() {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                if let (Some(limit), Some(started)) = (max_frame_duration, frame_started) {
                    if started.elapsed() >= limit {
                        return Err(BridgeError::Disconnected(
                            "NDJSON frame exceeded per-frame read deadline".into(),
                        ));
                    }
                    continue;
                }
                if let Some(idle_limit) = max_idle_wait {
                    if wait_started.elapsed() >= idle_limit {
                        return Err(BridgeError::Disconnected(
                            "client connection exceeded idle read deadline".into(),
                        ));
                    }
                    continue;
                }
                return Err(BridgeError::from(e));
            }
            Err(e) => return Err(BridgeError::from(e)),
        };
        if chunk.is_empty() {
            if total_seen == 0 {
                return Ok(None);
            }
            if oversized {
                return Err(BridgeError::FrameTooLarge {
                    len: total_seen,
                    max: max_bytes,
                });
            }
            return Err(BridgeError::Disconnected(
                "truncated NDJSON frame at EOF without terminating newline".into(),
            ));
        }
        if let Some(started) = frame_started {
            if let Some(limit) = max_frame_duration {
                if started.elapsed() > limit {
                    return Err(BridgeError::Disconnected(
                        "NDJSON frame exceeded per-frame read deadline".into(),
                    ));
                }
            }
        } else {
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
                // Bound allocation tightly to `<= max_bytes` (no geometric overshoot past `max_bytes`).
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
            return Err(BridgeError::Disconnected(
                "oversized frame exceeded drain limit".into(),
            ));
        }
    }

    if oversized {
        return Err(BridgeError::FrameTooLarge {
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
            Err(BridgeError::InvalidJson(
                "frame contains invalid UTF-8 bytes".into(),
            ))
        }
    }
}

/// Write a single `\n`-terminated NDJSON frame enforcing `BRIDGE_MAX_FRAME_BYTES`
/// inclusive of the terminating `\n` and rejecting embedded CR/LF frame injection.
pub fn write_frame_capped<W: Write>(writer: &mut W, frame: &str) -> BridgeResult<()> {
    write_frame_capped_with_limit(writer, frame, BRIDGE_MAX_FRAME_BYTES)
}

/// Write a single `\n`-terminated NDJSON frame enforcing an explicit `max_bytes`
/// ceiling inclusive of the terminating `\n` and rejecting embedded CR/LF injection.
pub fn write_frame_capped_with_limit<W: Write>(
    writer: &mut W,
    frame: &str,
    max_bytes: usize,
) -> BridgeResult<()> {
    let body = frame.strip_suffix('\n').unwrap_or(frame);
    if body.contains('\n') || body.contains('\r') {
        return Err(BridgeError::InvalidJson(
            "outbound NDJSON frame contains embedded newline/carriage-return".into(),
        ));
    }
    let needs_newline = !frame.ends_with('\n');
    let wire_len = frame.len().saturating_add(usize::from(needs_newline));
    if wire_len > max_bytes {
        return Err(BridgeError::FrameTooLarge {
            len: wire_len,
            max: max_bytes,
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
        fchmod, fstat, mkdirat, openat, statat, unlinkat, AtFlags, FileType, Mode, OFlags, CWD,
    };
    use rustix::process::{geteuid, umask};
    use std::ffi::OsString;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Component;
    use std::sync::Mutex;

    /// Socket-level read poll slice so slowloris deadlines are checked promptly.
    pub const DEFAULT_SOCKET_READ_TIMEOUT: Duration = Duration::from_secs(5);
    /// Total per-frame wall-clock ceiling from first byte to `\n`.
    pub const DEFAULT_SOCKET_FRAME_TIMEOUT: Duration = Duration::from_secs(15);
    /// Maximum idle wait between frames before reclaiming a client slot.
    pub const DEFAULT_SOCKET_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
    pub const DEFAULT_SOCKET_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

    /// Serialize `umask(0o177)` around `UnixListener::bind` AND `DirBuilder`
    /// directory creation so permissions never race across threads.
    static UMASK_LOCK: Mutex<()> = Mutex::new(());

    /// Hardened Unix domain socket listener owned by the current effective UID.
    ///
    /// Retains the validated leaf parent `OwnedFd` and leaf `file_name` so stale
    /// inspection, post-bind verification, and `Drop` cleanup operate strictly
    /// via `statat`/`unlinkat` against the pinned directory inode.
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
        /// Validate path syntax (rejecting `..` before any filesystem mutation),
        /// canonicalize relative paths before forbidden-directory checks, verify
        /// every ancestor directory via `openat(O_DIRECTORY | O_NOFOLLOW)` +
        /// `fstat` (owner UID and sticky bit on writable ancestors), pin the leaf
        /// parent `dir_fd`, refuse to unlink live sockets, bind atomically under
        /// `umask(0o177)` (mode `0600`), and verify the bound inode via `statat`.
        pub fn bind(path: impl AsRef<Path>) -> BridgeResult<Self> {
            let raw_path = path.as_ref();
            let my_uid = current_effective_uid();

            // 1. Reject `..` traversal or unsupported prefixes BEFORE touching the filesystem.
            for comp in raw_path.components() {
                match comp {
                    Component::ParentDir => {
                        return Err(BridgeError::SecurityViolation(
                            "Unix socket path must not contain '..' traversal".into(),
                        ));
                    }
                    Component::Prefix(_) => {
                        return Err(BridgeError::SecurityViolation(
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
                    BridgeError::SecurityViolation(
                        "Unix socket path must include a valid file name".into(),
                    )
                })?
                .to_os_string();

            let raw_parent = raw_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .ok_or_else(|| {
                    BridgeError::SecurityViolation(
                        "Unix socket path must include an explicit private parent directory".into(),
                    )
                })?;

            // 2. Resolve relative paths (`./bridge.sock`) against CWD BEFORE checking
            //    forbidden parent directories (`/`, `/tmp`, `/var/tmp`, `$HOME`).
            let abs_parent = if raw_parent.is_absolute() {
                normalize_lexical_path(raw_parent)?
            } else {
                let cwd = std::env::current_dir()?;
                normalize_lexical_path(&cwd.join(raw_parent))?
            };
            let resolved_path = abs_parent.join(&file_name);
            if resolved_path.as_os_str().as_encoded_bytes().len() > 107 {
                return Err(BridgeError::SecurityViolation(format!(
                    "Unix socket path exceeds 107-byte sun_path limit ({} bytes)",
                    resolved_path.as_os_str().as_encoded_bytes().len()
                )));
            }

            // 3. Create missing dirs (serialized with UMASK_LOCK), walk every ancestor
            //    with O_DIRECTORY | O_NOFOLLOW + fstat owner/sticky checks, and retain
            //    the pinned leaf parent dir_fd.
            let parent_dir_fd = ensure_private_parent_dir(&abs_parent, my_uid)?;

            // 4. Inspect pre-existing leaf entry via `statat(parent_dir_fd, file_name, SYMLINK_NOFOLLOW)`.
            match statat(&parent_dir_fd, &file_name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => {
                    let is_sock = FileType::from_raw_mode(st.st_mode) == FileType::Socket;
                    if !is_sock || st.st_uid != my_uid {
                        return Err(BridgeError::SecurityViolation(
                            "refusing to overwrite non-socket or foreign-owned path".into(),
                        ));
                    }
                    // Probe whether another listener is actively serving on this socket.
                    match UnixStream::connect(&resolved_path) {
                        Ok(_) => {
                            return Err(BridgeError::SecurityViolation(
                                "refusing to unlink actively bound live Unix socket".into(),
                            ));
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                            // Re-verify (dev, ino) inside pinned parent_dir_fd before unlinkat.
                            let re_st =
                                statat(&parent_dir_fd, &file_name, AtFlags::SYMLINK_NOFOLLOW)
                                    .map_err(|err| {
                                        BridgeError::Io(format!(
                                            "statat before stale unlink: {err}"
                                        ))
                                    })?;
                            if FileType::from_raw_mode(re_st.st_mode) != FileType::Socket
                                || re_st.st_uid != my_uid
                                || re_st.st_dev != st.st_dev
                                || re_st.st_ino != st.st_ino
                            {
                                return Err(BridgeError::SecurityViolation(
                                    "stale socket entry changed before unlinkat".into(),
                                ));
                            }
                            unlinkat(&parent_dir_fd, &file_name, AtFlags::empty()).map_err(
                                |err| BridgeError::Io(format!("unlinkat stale socket: {err}")),
                            )?;
                        }
                        Err(e) => {
                            return Err(BridgeError::SecurityViolation(format!(
                                "refusing to unlink existing Unix socket after non-refused connect probe: {e}"
                            )));
                        }
                    }
                }
                Err(rustix::io::Errno::NOENT) => {}
                Err(err) => {
                    return Err(BridgeError::SecurityViolation(format!(
                        "failed to statat socket entry inside parent directory: {err}"
                    )));
                }
            }

            // 5. Bind atomically under umask(0o177) and verify the bound entry directly
            //    through our pinned `parent_dir_fd` via `statat`.
            let listener = bind_atomic_0600(&resolved_path)?;
            let bound_st = match statat(&parent_dir_fd, &file_name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => st,
                Err(err) => {
                    let _ = unlinkat(&parent_dir_fd, &file_name, AtFlags::empty());
                    return Err(BridgeError::SecurityViolation(format!(
                        "bound socket not found in validated parent dir_fd: {err}"
                    )));
                }
            };
            let is_sock = FileType::from_raw_mode(bound_st.st_mode) == FileType::Socket;
            if !is_sock || bound_st.st_uid != my_uid || (bound_st.st_mode & 0o077) != 0 {
                let _ = unlinkat(&parent_dir_fd, &file_name, AtFlags::empty());
                return Err(BridgeError::SecurityViolation(
                    "bound socket metadata/permission verification failed".into(),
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

        /// Accept one client connection (retrying on `EINTR` / transient errors),
        /// fail closed if `SO_PEERCRED` UID does not match our effective UID, and
        /// configure bounded read/write timeouts.
        pub fn accept_verified(&self) -> BridgeResult<UnixStream> {
            self.accept_inner()
        }

        /// Like [`Self::accept_verified`], but returns `Ok(None)` as soon as `stop`
        /// becomes readable.
        pub fn accept_verified_until(&self, stop: &UnixStream) -> BridgeResult<Option<UnixStream>> {
            use rustix::event::{poll, PollFd, PollFlags};
            loop {
                let mut fds = [
                    PollFd::new(&self.listener, PollFlags::IN),
                    PollFd::new(stop, PollFlags::IN),
                ];
                match poll(&mut fds, None) {
                    Ok(_) => {}
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(e) => return Err(BridgeError::Io(format!("poll listener: {e}"))),
                }
                if !fds[1].revents().is_empty() {
                    return Ok(None);
                }
                if !fds[0].revents().is_empty() {
                    return self.accept_inner().map(Some);
                }
            }
        }

        fn accept_inner(&self) -> BridgeResult<UnixStream> {
            let stream = loop {
                match self.listener.accept() {
                    Ok((s, _addr)) => break s,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::Interrupted
                            || e.kind() == std::io::ErrorKind::ConnectionAborted
                            || e.kind() == std::io::ErrorKind::ConnectionReset =>
                    {
                        continue;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(e) if is_transient_fd_pressure(&e) => {
                        std::thread::sleep(Duration::from_millis(25));
                        continue;
                    }
                    Err(e) => return Err(BridgeError::from(e)),
                }
            };
            let peer_uid = peer_effective_uid(&stream)?;
            if peer_uid != self.owner_uid {
                return Err(BridgeError::SecurityViolation(format!(
                    "rejected Unix socket peer with uid {peer_uid} != expected uid {}",
                    self.owner_uid
                )));
            }
            stream.set_read_timeout(Some(DEFAULT_SOCKET_READ_TIMEOUT))?;
            stream.set_write_timeout(Some(DEFAULT_SOCKET_WRITE_TIMEOUT))?;
            Ok(stream)
        }
    }

    impl Drop for SecureUnixListener {
        fn drop(&mut self) {
            if let Ok(st) = statat(
                &self.parent_dir_fd,
                &self.file_name,
                AtFlags::SYMLINK_NOFOLLOW,
            ) {
                if FileType::from_raw_mode(st.st_mode) == FileType::Socket
                    && st.st_uid == self.owner_uid
                    && st.st_dev == self.bound_dev
                    && st.st_ino == self.bound_ino
                {
                    let _ = unlinkat(&self.parent_dir_fd, &self.file_name, AtFlags::empty());
                }
            }
        }
    }

    fn is_transient_fd_pressure(err: &std::io::Error) -> bool {
        // Linux EMFILE = 24, ENFILE = 23, ENOBUFS = 105, ENOMEM = 12
        matches!(err.raw_os_error(), Some(12 | 23 | 24 | 105))
    }

    /// Normalize out `.` and duplicate slashes lexically while rejecting any `..`
    /// or non-Unix prefix components.
    fn normalize_lexical_path(path: &Path) -> BridgeResult<PathBuf> {
        let mut out = PathBuf::new();
        for comp in path.components() {
            match comp {
                Component::RootDir => out.push("/"),
                Component::CurDir => {}
                Component::Normal(seg) => out.push(seg),
                Component::ParentDir => {
                    return Err(BridgeError::SecurityViolation(
                        "Unix socket parent directory must not contain '..' traversal".into(),
                    ));
                }
                Component::Prefix(_) => {
                    return Err(BridgeError::SecurityViolation(
                        "unsupported path prefix in Unix socket parent".into(),
                    ));
                }
            }
        }
        if out.as_os_str().is_empty() {
            return Err(BridgeError::SecurityViolation(
                "Unix socket parent directory resolved to empty path".into(),
            ));
        }
        Ok(out)
    }

    fn verify_ancestor_dir_fd(
        dir_fd: &OwnedFd,
        my_uid: u32,
        label: &str,
        isolated_by_private_ancestor: &mut bool,
    ) -> BridgeResult<()> {
        let st = fstat(dir_fd).map_err(|e| {
            BridgeError::SecurityViolation(format!(
                "failed to fstat Unix socket ancestor '{label}': {e}"
            ))
        })?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
            return Err(BridgeError::SecurityViolation(format!(
                "Unix socket ancestor '{label}' is not a directory"
            )));
        }
        if st.st_uid != 0 && st.st_uid != my_uid {
            return Err(BridgeError::SecurityViolation(format!(
                "Unix socket ancestor '{label}' owned by foreign uid {} (expected 0 or {my_uid})",
                st.st_uid
            )));
        }
        let has_sticky = (st.st_mode & 0o1000) != 0;
        let world_writable = (st.st_mode & 0o002) != 0;
        let group_writable = (st.st_mode & 0o020) != 0;
        // World-writable ancestors (e.g. /tmp, /var/tmp) MUST always carry the sticky bit.
        if world_writable && !has_sticky {
            return Err(BridgeError::SecurityViolation(format!(
                "Unix socket ancestor '{label}' is world-writable without sticky bit (mode {:o})",
                st.st_mode & 0o7777
            )));
        }
        // Group-writable ancestors without sticky bit are rejected unless already confined
        // strictly inside a mode-0700 ancestor owned by `my_uid` (e.g. Ubuntu UPG ~/.cache
        // under a 0700 $HOME).
        if group_writable && !has_sticky && !(*isolated_by_private_ancestor && st.st_uid == my_uid)
        {
            return Err(BridgeError::SecurityViolation(format!(
                "Unix socket ancestor '{label}' is group-writable without sticky bit (mode {:o})",
                st.st_mode & 0o7777
            )));
        }
        if st.st_uid == my_uid && (st.st_mode & 0o077) == 0 {
            *isolated_by_private_ancestor = true;
        }
        Ok(())
    }

    /// Create missing parent components with mode `0700`, walk EVERY path
    /// component strictly via `openat(..., O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`
    /// and `fstat` (verifying owner UID and sticky bit on every ancestor), enforce
    /// mode `0700` on the leaf directory, and return the pinned leaf `OwnedFd`.
    fn ensure_private_parent_dir(parent: &Path, my_uid: u32) -> BridgeResult<OwnedFd> {
        if !parent.is_absolute() {
            return Err(BridgeError::SecurityViolation(
                "Unix socket parent directory must be resolved to an absolute path".into(),
            ));
        }
        if parent == Path::new("/")
            || parent == Path::new("/tmp")
            || parent == Path::new("/var/tmp")
        {
            return Err(BridgeError::SecurityViolation(format!(
                "refusing shared/root directory '{}' as Unix socket parent",
                parent.display()
            )));
        }
        if let Ok(home) = std::env::var("HOME") {
            if !home.is_empty() {
                if let Ok(norm_home) = normalize_lexical_path(Path::new(&home)) {
                    if parent == norm_home {
                        return Err(BridgeError::SecurityViolation(
                            "refusing to bind Unix socket directly inside $HOME (use a dedicated 0700 subdirectory)".into(),
                        ));
                    }
                }
            }
        }

        // Walk EVERY component from `/` with O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC,
        // verifying owner UID + sticky-bit safety on every existing ancestor BEFORE
        // creating any missing component via `mkdirat` (mode 0700 under UMASK_LOCK).
        let open_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut dir_fd = openat(CWD, "/", open_flags, Mode::empty()).map_err(|e| {
            BridgeError::SecurityViolation(format!("failed to open root directory: {e}"))
        })?;
        let mut isolated_by_private_ancestor = false;
        verify_ancestor_dir_fd(&dir_fd, my_uid, "/", &mut isolated_by_private_ancestor)?;

        let segments: Vec<&std::ffi::OsStr> = parent
            .components()
            .filter_map(|c| match c {
                Component::Normal(seg) => Some(seg),
                _ => None,
            })
            .collect();
        if segments.is_empty() {
            return Err(BridgeError::SecurityViolation(
                "Unix socket parent directory cannot be '/'".into(),
            ));
        }

        let last_idx = segments.len() - 1;
        for (idx, seg) in segments.iter().enumerate() {
            let next_fd = match openat(&dir_fd, *seg, open_flags, Mode::empty()) {
                Ok(fd) => fd,
                Err(rustix::io::Errno::NOENT) => {
                    {
                        let _lock = UMASK_LOCK
                            .lock()
                            .map_err(|_| BridgeError::Io("umask lock poisoned".into()))?;
                        match mkdirat(&dir_fd, *seg, Mode::RUSR | Mode::WUSR | Mode::XUSR) {
                            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                            Err(e) => {
                                return Err(BridgeError::SecurityViolation(format!(
                                    "failed to create Unix socket parent directory component: {e}"
                                )));
                            }
                        }
                    }
                    openat(&dir_fd, *seg, open_flags, Mode::empty()).map_err(|e| {
                        BridgeError::SecurityViolation(format!(
                            "Unix socket parent component must be a real non-symlink directory: {e}"
                        ))
                    })?
                }
                Err(e) => {
                    return Err(BridgeError::SecurityViolation(format!(
                        "Unix socket parent component must be a real non-symlink directory: {e}"
                    )));
                }
            };
            dir_fd = next_fd;
            if idx < last_idx {
                verify_ancestor_dir_fd(
                    &dir_fd,
                    my_uid,
                    &seg.to_string_lossy(),
                    &mut isolated_by_private_ancestor,
                )?;
            }
        }

        let st = fstat(&dir_fd).map_err(|e| {
            BridgeError::SecurityViolation(format!("failed to fstat socket parent directory: {e}"))
        })?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
            return Err(BridgeError::SecurityViolation(
                "Unix socket parent is not a directory".into(),
            ));
        }
        if st.st_uid != my_uid {
            return Err(BridgeError::SecurityViolation(format!(
                "Unix socket parent directory owner uid {} != expected uid {my_uid}",
                st.st_uid
            )));
        }
        if (st.st_mode & 0o777) != 0o700 {
            fchmod(&dir_fd, Mode::RUSR | Mode::WUSR | Mode::XUSR).map_err(|e| {
                BridgeError::SecurityViolation(format!(
                    "failed to enforce mode 0700 on socket parent directory: {e}"
                ))
            })?;
            let verified = fstat(&dir_fd).map_err(|e| {
                BridgeError::SecurityViolation(format!(
                    "failed to re-fstat socket parent directory: {e}"
                ))
            })?;
            if (verified.st_mode & 0o777) != 0o700 {
                return Err(BridgeError::SecurityViolation(
                    "socket parent directory failed to settle at mode 0700".into(),
                ));
            }
        }
        Ok(dir_fd)
    }

    fn bind_atomic_0600(path: &Path) -> BridgeResult<UnixListener> {
        struct UmaskGuard(Mode);
        impl Drop for UmaskGuard {
            fn drop(&mut self) {
                let _ = umask(self.0);
            }
        }

        let _lock = UMASK_LOCK
            .lock()
            .map_err(|_| BridgeError::Io("umask lock poisoned".into()))?;
        let mask_0177 = Mode::from_bits_truncate(0o177);
        let prev = umask(mask_0177);
        let _guard = UmaskGuard(prev);
        let listener = UnixListener::bind(path)?;
        Ok(listener)
    }

    fn current_effective_uid() -> u32 {
        geteuid().as_raw()
    }

    #[cfg(target_os = "linux")]
    pub fn peer_effective_uid(stream: &UnixStream) -> BridgeResult<u32> {
        let cred = rustix::net::sockopt::socket_peercred(stream).map_err(|_| {
            BridgeError::SecurityViolation("failed to query SO_PEERCRED on Unix socket".into())
        })?;
        Ok(cred.uid.as_raw())
    }

    #[cfg(not(target_os = "linux"))]
    pub fn peer_effective_uid(_stream: &UnixStream) -> BridgeResult<u32> {
        Err(BridgeError::SecurityViolation(
            "safe SO_PEERCRED verification is only supported on Linux".into(),
        ))
    }
}
