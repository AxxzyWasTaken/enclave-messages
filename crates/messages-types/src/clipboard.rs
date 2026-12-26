//! Cross-display-server clipboard helpers for Wayland (`wl-copy` / `wl-paste`) and X11
//! (`xclip` / `xsel`), serialized and deadline-bounded so the UI thread never blocks or races.

use std::io::{Read, Write};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{OnceLock, mpsc};
use std::time::{Duration, Instant};

/// Maximum UTF-8 clipboard text size accepted on paste (`4 MiB`).
pub const MAX_CLIPBOARD_TEXT_BYTES: usize = 4 * 1024 * 1024;
/// Hard deadline for reading from external clipboard helpers so a stalled owner cannot hang the UI.
pub const CLIPBOARD_PASTE_TIMEOUT: Duration = Duration::from_millis(500);
/// Hard deadline for reaping external clipboard copy helpers so a hung display server never stalls the worker.
const CLIPBOARD_COPY_TIMEOUT: Duration = Duration::from_secs(5);

fn wait_child_until(child: &mut Child, deadline: Instant) -> Option<ExitStatus> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) => {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(rem.min(Duration::from_millis(2)));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

/// Normalize pasted text line endings (`\r\n` and `\r` -> `\n`) and strip stray
/// non-whitespace control characters while preserving `\n` and `\t`.
pub fn normalize_pasted_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push('\n');
            }
            '\n' | '\t' => out.push(c),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Pipe `text` into `program`'s stdin (never passing user text on argv) with stdout/stderr
/// redirected to `/dev/null`, then reap the child and return `true` if it exited with success.
pub fn run_copy_command(program: &str, args: &[&str], text: &str) -> bool {
    let Ok(mut child) = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let deadline = Instant::now() + CLIPBOARD_COPY_TIMEOUT;
    if let Some(mut stdin) = child.stdin.take() {
        if stdin.write_all(text.as_bytes()).is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return false;
        }
        drop(stdin);
    }
    wait_child_until(&mut child, deadline).is_some_and(|s| s.success())
}

/// Read bounded stdout bytes from `cmd` with a hard `timeout` deadline, killing and reaping
/// the child cleanly if it stalls or exceeds `max_bytes`.
pub fn read_bounded_stdout_with_timeout(
    cmd: &mut Command,
    max_bytes: usize,
    timeout: Duration,
) -> Option<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take()?;
    let (tx, rx) = mpsc::channel();
    let _ = std::thread::Builder::new()
        .name("enclave-clip-read".to_owned())
        .spawn(move || {
            let mut buf = Vec::new();
            let ok = stdout
                .take((max_bytes.saturating_add(1)) as u64)
                .read_to_end(&mut buf)
                .is_ok();
            let _ = tx.send((ok, buf));
        });
    let wait_rem = deadline.saturating_duration_since(Instant::now());
    match rx.recv_timeout(wait_rem) {
        Ok((true, buf)) if !buf.is_empty() && buf.len() <= max_bytes => {
            let status = wait_child_until(&mut child, deadline)?;
            status.success().then_some(buf)
        }
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            None
        }
    }
}

/// Read bounded UTF-8 text from `program`'s stdout within `CLIPBOARD_PASTE_TIMEOUT`,
/// killing and reaping the child if it stalls or exceeds `max_bytes`.
pub fn run_paste_command(program: &str, args: &[&str], max_bytes: usize) -> Option<String> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    let bytes = read_bounded_stdout_with_timeout(&mut cmd, max_bytes, CLIPBOARD_PASTE_TIMEOUT)?;
    String::from_utf8(bytes).ok()
}

/// Write `text` to the Linux Wayland (`wl-copy`) or X11 (`xclip` / `xsel`) clipboard via a
/// single serialized background worker (draining to the newest request so back-to-back copies
/// never race out of order and the UI thread never blocks).
///
/// Returns `true` if a clipboard copy was enqueued (returns `false` in headless environments
/// where neither `WAYLAND_DISPLAY` nor `DISPLAY` is set).
pub fn copy_text_to_system_clipboard(text: &str) -> bool {
    if text.is_empty() {
        return false;
    }
    let has_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
    let has_x11 = std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty());
    if !has_wayland && !has_x11 {
        return false;
    }
    static TX: OnceLock<Option<mpsc::Sender<String>>> = OnceLock::new();
    let tx = TX.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<String>();
        let spawned = std::thread::Builder::new()
            .name("enclave-clip-copy".to_owned())
            .spawn(move || {
                while let Ok(mut latest) = rx.recv() {
                    while let Ok(newer) = rx.try_recv() {
                        latest = newer;
                    }
                    let wl = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
                    let candidates: &[(&str, &[&str])] = if wl {
                        &[
                            ("wl-copy", &[]),
                            ("xclip", &["-selection", "clipboard"]),
                            ("xsel", &["--clipboard", "--input"]),
                        ]
                    } else {
                        &[
                            ("xclip", &["-selection", "clipboard"]),
                            ("xsel", &["--clipboard", "--input"]),
                        ]
                    };
                    for (prog, args) in candidates {
                        if run_copy_command(prog, args, &latest) {
                            break;
                        }
                    }
                }
            });
        spawned.ok().map(|_| tx)
    });
    tx.as_ref()
        .is_some_and(|sender| sender.send(text.to_owned()).is_ok())
}

/// Read UTF-8 text from the Linux Wayland (`wl-paste --no-newline`) or X11 (`xclip` / `xsel`)
/// clipboard within a bounded timeout, returning `None` when headless or when no UTF-8 text is
/// present.
pub fn read_system_clipboard_text() -> Option<String> {
    let has_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
    let has_x11 = std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty());
    if !has_wayland && !has_x11 {
        return None;
    }
    let candidates: &[(&str, &[&str])] = if has_wayland {
        &[
            ("wl-paste", &["--no-newline"]),
            (
                "wl-paste",
                &["--no-newline", "--type", "text/plain;charset=utf-8"],
            ),
            ("xclip", &["-o", "-selection", "clipboard"]),
            ("xsel", &["--clipboard", "--output"]),
        ]
    } else {
        &[
            ("xclip", &["-o", "-selection", "clipboard"]),
            ("xsel", &["--clipboard", "--output"]),
        ]
    };
    for (prog, args) in candidates {
        if let Some(text) = run_paste_command(prog, args, MAX_CLIPBOARD_TEXT_BYTES) {
            let normalized = normalize_pasted_text(&text);
            if !normalized.is_empty() {
                return Some(normalized);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_pasted_text_preserves_multiline_and_tabs() {
        assert_eq!(
            normalize_pasted_text("line1\r\nline2\rline3\n\tindented\x00\x1b"),
            "line1\nline2\nline3\n\tindented"
        );
    }

    #[test]
    fn copy_and_paste_command_helpers_handle_utf8_flags_size_cap_and_timeout() {
        let tmp = std::env::temp_dir().join(format!(
            "enclave-clip-test-{}.txt",
            std::process::id()
        ));
        let path_str = tmp.to_string_lossy().into_owned();
        let payload = "-leading-dash\nsecond line 🚀\twith tab";

        // Verify stdin piping safely passes text starting with `-` and multibyte UTF-8.
        assert!(run_copy_command(
            "sh",
            &["-c", "cat > \"$1\"", "--", &path_str],
            payload
        ));
        let written = std::fs::read_to_string(&tmp).expect("mock copy wrote file");
        assert_eq!(written, payload);

        // Verify paste helper reads exact UTF-8 and enforces max_bytes cap.
        let read_back = run_paste_command(
            "sh",
            &["-c", "cat \"$1\"", "--", &path_str],
            MAX_CLIPBOARD_TEXT_BYTES,
        );
        assert_eq!(read_back.as_deref(), Some(payload));

        let too_big = run_paste_command("sh", &["-c", "cat \"$1\"", "--", &path_str], 4);
        assert_eq!(too_big, None);

        let failed = run_paste_command("sh", &["-c", "exit 1"], 1024);
        assert_eq!(failed, None);

        // Verify stalled clipboard helper is killed & reaped at the timeout deadline.
        let mut slow = Command::new("sh");
        slow.args(["-c", "sleep 5"]);
        let start = std::time::Instant::now();
        let timed_out =
            read_bounded_stdout_with_timeout(&mut slow, 1024, Duration::from_millis(80));
        assert_eq!(timed_out, None);
        assert!(start.elapsed() < Duration::from_secs(2));

        // Verify a child that outputs bytes, closes stdout early, then hangs is ALSO killed at deadline.
        let mut hang_after_close = Command::new("sh");
        hang_after_close.args(["-c", "printf hello; exec 1>&-; sleep 5"]);
        let start2 = std::time::Instant::now();
        let timed_out2 =
            read_bounded_stdout_with_timeout(&mut hang_after_close, 1024, Duration::from_millis(80));
        assert_eq!(timed_out2, None);
        assert!(start2.elapsed() < Duration::from_secs(2));

        let _ = std::fs::remove_file(&tmp);
    }
}
