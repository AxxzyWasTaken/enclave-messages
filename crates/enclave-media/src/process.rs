//! RAII subprocess lifecycle helpers and secure temporary-file utilities.
//!
//! Every external capture, playback, or codec child process spawned by
//! `enclave-media` is wrapped in [`ManagedChild`] so cancellation or `Drop`
//! always terminates and reaps the child without leaving zombies or active
//! camera/microphone handles behind.

use std::env;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Wrapper around [`Child`] that guarantees termination and reaping on [`Drop`].
pub struct ManagedChild {
    child: Option<Child>,
    label: String,
    reaped: bool,
}

impl ManagedChild {
    /// Spawns a configured [`Command`] and wraps the resulting child process.
    pub fn spawn(mut cmd: Command, label: impl Into<String>) -> io::Result<Self> {
        let label = label.into();
        let child = cmd.spawn()?;
        Ok(Self {
            child: Some(child),
            label,
            reaped: false,
        })
    }

    /// Returns the OS process ID if the child has not yet been reaped.
    #[cfg(test)]
    pub fn id(&self) -> Option<u32> {
        self.child.as_ref().map(Child::id)
    }

    /// Takes the child's stdin pipe if piped and not yet taken.
    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.child.as_mut().and_then(|c| c.stdin.take())
    }

    /// Takes the child's stdout pipe if piped and not yet taken.
    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.child.as_mut().and_then(|c| c.stdout.take())
    }

    /// Takes the child's stderr pipe if piped and not yet taken.
    pub fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.child.as_mut().and_then(|c| c.stderr.take())
    }

    /// Non-blocking exit check; if exited, marks reaped and returns `Some(ExitStatus)`.
    pub fn try_wait_status(&mut self) -> io::Result<Option<ExitStatus>> {
        if self.reaped {
            return Ok(None);
        }
        let Some(child) = self.child.as_mut() else {
            self.reaped = true;
            return Ok(None);
        };
        if let Some(status) = child.try_wait()? {
            self.reaped = true;
            self.child = None;
            return Ok(Some(status));
        }
        Ok(None)
    }

    /// Returns `true` if the child has already exited (and reaps it if so).
    #[cfg(test)]
    pub fn try_reap(&mut self) -> io::Result<bool> {
        if self.reaped {
            return Ok(true);
        }
        let Some(child) = self.child.as_mut() else {
            self.reaped = true;
            return Ok(true);
        };
        if let Some(_status) = child.try_wait()? {
            self.reaped = true;
            self.child = None;
            return Ok(true);
        }
        Ok(false)
    }

    /// Sends a Unix signal (`SIGINT` or `SIGTERM`) and waits up to `timeout`
    /// for a clean exit; falls back to `SIGKILL` + blocking `wait()` if the
    /// child does not exit in time.
    pub fn stop_graceful(&mut self, sigint: bool, timeout: Duration) {
        if self.reaped {
            return;
        }
        let Some(child) = self.child.as_mut() else {
            self.reaped = true;
            return;
        };

        // Check if child already exited before sending a signal.
        if let Ok(Some(_)) = child.try_wait() {
            self.reaped = true;
            self.child = None;
            return;
        }

        // Close stdin first so stdin-driven tools (like ffmpeg) can flush EOF cleanly.
        let _ = child.stdin.take();

        #[cfg(unix)]
        {
            if let Ok(pid) = libc::pid_t::try_from(child.id())
                && pid > 0
            {
                let sig = if sigint { libc::SIGINT } else { libc::SIGTERM };
                // SAFETY: pid came from an active Child we own and have not reaped yet.
                unsafe {
                    libc::kill(pid, sig);
                }
            }
        }

        let deadline = Instant::now() + timeout;
        let mut poll_ms = 1u64;
        loop {
            match child.try_wait() {
                Ok(Some(_)) => {
                    self.reaped = true;
                    self.child = None;
                    return;
                }
                Ok(None) => {
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    std::thread::sleep(Duration::from_millis(poll_ms).min(remaining));
                    poll_ms = (poll_ms * 2).min(5);
                }
                Err(_) => break,
            }
        }

        self.kill_and_reap();
    }

    /// Immediately sends `SIGKILL` and blocks in `wait()` so no zombie remains.
    pub fn kill_and_reap(&mut self) {
        if self.reaped {
            return;
        }
        if let Some(mut child) = self.child.take() {
            let _ = child.stdin.take();
            if let Ok(Some(_)) = child.try_wait() {
                self.reaped = true;
                return;
            }
            if let Err(err) = child.kill() {
                log::debug!("enclave-media: kill({}) returned {err}", self.label);
            }
            let _ = child.wait();
        }
        self.reaped = true;
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        self.kill_and_reap();
    }
}

/// Checks whether an executable binary exists on `$PATH` (or as an explicit path).
pub fn find_binary(name: &str) -> Option<PathBuf> {
    let candidate = Path::new(name);
    if candidate.components().count() > 1 {
        return is_executable_file(candidate).then(|| candidate.to_path_buf());
    }

    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let full = dir.join(name);
        if is_executable_file(&full) {
            return Some(full);
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Returns a private runtime scratch directory for transient audio/config files.
pub fn default_scratch_dir() -> PathBuf {
    if let Some(xdg) = env::var_os("XDG_RUNTIME_DIR") {
        let base = PathBuf::from(xdg).join("enclave-media");
        if ensure_private_dir(&base).is_ok() {
            return base;
        }
    }
    let fallback = env::temp_dir().join(format!("enclave-media-{}", std::process::id()));
    let _ = ensure_private_dir(&fallback);
    fallback
}

/// Ensures `dir` exists and restricts its permissions to `0o700` on Unix.
pub fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Generates a unique file path inside `dir` with the given prefix and extension.
pub fn unique_temp_path(dir: &Path, prefix: &str, ext: &str) -> PathBuf {
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    dir.join(format!("{prefix}-{pid}-{nanos}-{seq}.{ext}"))
}

/// Creates a brand-new file with `0o600` permissions on Unix.
pub fn create_private_file(path: &Path) -> io::Result<File> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        // Apply mode directly to the open file descriptor (avoids path-based chmod TOCTOU).
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

/// Enforces `0o600` permissions on an existing file on Unix.
pub fn enforce_private_file_mode(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_child_drop_kills_and_reaps_process() {
        let mut cmd = Command::new("sleep");
        cmd.arg("30");
        let child = ManagedChild::spawn(cmd, "test-sleep").expect("spawn sleep");
        let pid = child.id().expect("child pid");
        assert!(pid > 0);

        drop(child);

        // Verify the process is completely reaped (not alive and not a zombie).
        #[cfg(unix)]
        {
            let res = unsafe { libc::kill(pid as libc::pid_t, 0) };
            assert_eq!(res, -1, "process {pid} should not exist after Drop");
            let err = io::Error::last_os_error();
            assert_eq!(
                err.raw_os_error(),
                Some(libc::ESRCH),
                "expected ESRCH after reap, got {err}"
            );
        }
    }

    #[test]
    fn managed_child_graceful_stop_reaps_quickly() {
        let mut cmd = Command::new("sleep");
        cmd.arg("30");
        let mut child = ManagedChild::spawn(cmd, "test-graceful").expect("spawn sleep");
        let pid = child.id().expect("child pid");

        let start = Instant::now();
        child.stop_graceful(false, Duration::from_millis(500));
        assert!(
            start.elapsed() < Duration::from_millis(450),
            "SIGTERM should terminate sleep promptly"
        );
        assert!(child.try_reap().expect("try_reap"));

        #[cfg(unix)]
        {
            let res = unsafe { libc::kill(pid as libc::pid_t, 0) };
            assert_eq!(res, -1);
        }
    }

    #[test]
    fn private_file_gets_0600_permissions() {
        let dir = env::temp_dir().join(format!("enclave-media-test-{}", std::process::id()));
        ensure_private_dir(&dir).expect("create dir");
        let path = unique_temp_path(&dir, "secret", "pcm");
        {
            let _f = create_private_file(&path).expect("create private file");
        }
        #[cfg(unix)]
        {
            let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = fs::remove_file(&path);
        let _ = fs::remove_dir(&dir);
    }
}
