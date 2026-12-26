//! Persistent, privacy-safe rolling diagnostic logger, panic hook, and bounded log tailer.
//!
//! Captures `enclave-messages`, `messages-backend`, and `imsg` diagnostics to
//! `<state_dir>/enclave.log` (mode `0600`, rotated at 2 MiB to `enclave.log.1`), automatically
//! redacting PII (phone numbers, email addresses, `tel:` / `mailto:` URIs) and auth tokens while
//! keeping error codes, GUIDs, hex framing dumps (`bytes=...`), offsets, and sizes intact.

use std::backtrace::{Backtrace, BacktraceStatus};
use std::borrow::Cow;
use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Primary rolling diagnostic log filename inside `<state_dir>`.
pub const ENCLAVE_LOG_FILENAME: &str = "enclave.log";
/// Rotated backup log filename inside `<state_dir>`.
pub const ENCLAVE_LOG_BACKUP_FILENAME: &str = "enclave.log.1";
/// Rotate `enclave.log` -> `enclave.log.1` when size reaches 2 MiB.
pub const MAX_LOG_FILE_BYTES: u64 = 2 * 1024 * 1024;
/// Default `RUST_LOG` filter capturing Enclave GUI/daemon and `imsg` protocol diagnostics.
pub const DEFAULT_LOG_FILTER: &str =
    "warn,enclave_messages=info,messages_backend=info,messages_timeline_composer=warn,imsg=info";

const RECENT_ERROR_CAPACITY: usize = 120;
const MIN_TAIL_READ_BYTES: u64 = 8 * 1024;
const MAX_TAIL_READ_BYTES: u64 = 256 * 1024;
const MAX_PANIC_BACKTRACE_LINES: usize = 24;

struct CachedLogFile {
    path: PathBuf,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    file: File,
}

static LOG_FILE_STATE: Mutex<Option<CachedLogFile>> = Mutex::new(None);
static RECENT_ERRORS: OnceLock<Mutex<VecDeque<String>>> = OnceLock::new();
static TOTAL_ERROR_COUNT: AtomicUsize = AtomicUsize::new(0);
static PANIC_HOOK_INSTALLED: AtomicBool = AtomicBool::new(false);
static PANIC_TARGET: OnceLock<Mutex<(Option<PathBuf>, &'static str)>> = OnceLock::new();

fn recent_errors_buf() -> &'static Mutex<VecDeque<String>> {
    RECENT_ERRORS.get_or_init(|| Mutex::new(VecDeque::with_capacity(RECENT_ERROR_CAPACITY)))
}

fn panic_target_slot() -> &'static Mutex<(Option<PathBuf>, &'static str)> {
    PANIC_TARGET.get_or_init(|| Mutex::new((None, "unknown")))
}

/// Return a concise, UTF-8 safe GUID prefix (up to 12 chars) for diagnostic logs, or `"-"` if empty.
pub(crate) fn guid_prefix(guid: &str) -> &str {
    let trimmed = guid.trim();
    if trimmed.is_empty() {
        return "-";
    }
    match trimmed.char_indices().nth(12) {
        Some((idx, _)) => &trimmed[..idx],
        None => trimmed,
    }
}

/// Return `<state_dir>/enclave.log`.
pub fn enclave_log_path(state_dir: &Path) -> PathBuf {
    state_dir.join(ENCLAVE_LOG_FILENAME)
}

/// Return the rotated backup path (`<path>.1`, e.g. `enclave.log.1`) for a log file path.
fn rotated_backup_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".1");
    PathBuf::from(os)
}

/// Return up to `max` recent `WARN`/`ERROR`/panic lines captured in memory (chronological order),
/// with zero disk I/O.
pub fn recent_error_lines(max: usize) -> Vec<String> {
    if max == 0 {
        return Vec::new();
    }
    let guard = recent_errors_buf()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let skip = guard.len().saturating_sub(max);
    guard.iter().skip(skip).cloned().collect()
}

/// Return the total count of `WARN`/`ERROR`/panic records observed during this process lifetime.
pub fn total_error_count() -> usize {
    TOTAL_ERROR_COUNT.load(Ordering::Relaxed)
}

fn push_recent_error(line: String) {
    let mut guard = recent_errors_buf()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if guard.len() >= RECENT_ERROR_CAPACITY {
        guard.pop_front();
    }
    guard.push_back(line);
    TOTAL_ERROR_COUNT.fetch_add(1, Ordering::Relaxed);
}

/// Tee logger forwarding all matching records to `env_logger` (stderr), appending redacted
/// timestamped entries to `<state_dir>/enclave.log`, and recording `WARN`/`ERROR` lines in a
/// bounded in-memory ring buffer.
struct EnclaveTeeLogger {
    inner: env_logger::Logger,
    log_path: Option<PathBuf>,
    role: &'static str,
    pid: u32,
}

impl log::Log for EnclaveTeeLogger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        self.inner.enabled(metadata)
    }

    fn log(&self, record: &log::Record<'_>) {
        if !self.inner.matches(record) {
            return;
        }

        // 1. Always forward to env_logger (stderr / journalctl).
        self.inner.log(record);

        let is_err_or_warn = matches!(record.level(), log::Level::Error | log::Level::Warn);
        if self.log_path.is_none() && !is_err_or_warn {
            return;
        }

        // 2. Format & redact once for persistent log file and/or in-memory error ring.
        let raw_msg = record.args().to_string();
        let redacted = redact_log_message_cow(&raw_msg);
        let single_line = sanitize_single_line(&redacted);
        let ts = format_utc_timestamp(SystemTime::now());
        let formatted = format!(
            "{ts} [pid={} role={}] {} {}: {}",
            self.pid,
            self.role,
            record.level(),
            record.target(),
            single_line
        );

        if let Some(path) = &self.log_path {
            if is_err_or_warn {
                push_recent_error(formatted.clone());
            }
            let _ = append_log_line_with_limit(path, &formatted, MAX_LOG_FILE_BYTES);
        } else if is_err_or_warn {
            push_recent_error(formatted);
        }
    }

    fn flush(&self) {
        self.inner.flush();
    }
}

/// Initialize process-wide logging (stderr `env_logger` + optional persistent `<state_dir>/enclave.log`
/// + panic hook).
///
/// Pass `state_dir = None` for offline `--mock`, `--qa-capture`, or `--showcase-frames` runs so
/// they never write to `~/.local/share/imsg/enclave.log`.
pub fn init_logging(state_dir: Option<&Path>, role: &'static str) {
    let log_path = state_dir.map(enclave_log_path);
    if let Some(dir) = state_dir {
        let _ = ensure_private_dir(dir);
    }

    install_panic_hook(state_dir, role);

    let env = env_logger::Env::default().default_filter_or(DEFAULT_LOG_FILTER);
    let inner = env_logger::Builder::from_env(env).build();
    let max_level = inner.filter();
    let logger = EnclaveTeeLogger {
        inner,
        log_path,
        role,
        pid: std::process::id(),
    };

    if log::set_boxed_logger(Box::new(logger)).is_ok() {
        log::set_max_level(max_level);
    }
}

/// Install a `std::panic::set_hook` wrapper that records panics (message, file:line, and bounded
/// redacted backtrace) to `<state_dir>/enclave.log` and the in-memory error ring before chaining
/// to the previous panic hook.
pub fn install_panic_hook(state_dir: Option<&Path>, role: &'static str) {
    {
        let mut slot = panic_target_slot()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *slot = (state_dir.map(enclave_log_path), role);
    }

    if PANIC_HOOK_INSTALLED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }

    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_owned()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "<non-string panic payload>".to_owned()
        };

        let location = info
            .location()
            .map(|loc| format!("{}:{}:{}", loc.file(), loc.line(), loc.column()))
            .unwrap_or_else(|| "<unknown location>".to_owned());

        let (log_path, role) = {
            let slot = panic_target_slot()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            (slot.0.clone(), slot.1)
        };

        let ts = format_utc_timestamp(SystemTime::now());
        let pid = std::process::id();
        let redacted_payload = redact_log_message(&payload);
        let redacted_msg = sanitize_single_line(&redacted_payload);
        let header_line = format!(
            "{ts} [pid={pid} role={role}] ERROR panic: {redacted_msg} at {location}"
        );
        push_recent_error(header_line.clone());

        if let Some(path) = log_path {
            let mut full_entry = header_line;
            let bt = Backtrace::capture();
            let bt_to_log = if bt.status() == BacktraceStatus::Captured {
                bt
            } else {
                Backtrace::force_capture()
            };
            if bt_to_log.status() == BacktraceStatus::Captured {
                let bt_str = redact_log_message(&bt_to_log.to_string());
                for (idx, line) in bt_str.lines().enumerate() {
                    if idx >= MAX_PANIC_BACKTRACE_LINES {
                        full_entry.push_str("\n  ... (backtrace truncated)");
                        break;
                    }
                    full_entry.push_str("\n  ");
                    full_entry.push_str(line.trim_end());
                }
            }
            let _ = append_log_line_with_limit(&path, &full_entry, MAX_LOG_FILE_BYTES);
        }

        prev_hook(info);
    }));
}

/// Read up to `max_lines` from the tail of `<state_dir>/enclave.log` using a bounded seek read
/// so multi-megabyte log files are never loaded wholesale into RAM.
pub fn tail_enclave_log(state_dir: &Path, max_lines: usize) -> String {
    tail_log_file(&enclave_log_path(state_dir), max_lines).unwrap_or_default()
}

/// Read up to `max_lines` from the tail of any log file using a bounded seek read.
pub fn tail_log_file(path: &Path, max_lines: usize) -> io::Result<String> {
    if max_lines == 0 {
        return Ok(String::new());
    }
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    if len == 0 {
        return Ok(String::new());
    }

    let window = (max_lines as u64)
        .saturating_mul(512)
        .clamp(MIN_TAIL_READ_BYTES, MAX_TAIL_READ_BYTES);
    let read_len = len.min(window);
    let seeked = len > read_len;
    file.seek(SeekFrom::End(-(read_len as i64)))?;

    let mut buf = Vec::with_capacity(read_len as usize);
    file.take(read_len).read_to_end(&mut buf)?;

    // If we seeked into the middle of the file, drop the partial leading line cleanly.
    let slice: &[u8] = if seeked {
        match buf.iter().position(|&b| b == b'\n') {
            Some(pos) => &buf[pos + 1..],
            None => &buf[..],
        }
    } else {
        &buf[..]
    };

    let text = String::from_utf8_lossy(slice);
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    Ok(lines[start..].join("\n"))
}

fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    let existed = dir.exists();
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    if !existed {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn open_append_log_file_0600(path: &Path) -> io::Result<File> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_private_dir(parent)?;
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn append_log_line_with_limit(path: &Path, line: &str, max_bytes: u64) -> io::Result<()> {
    // Assemble a single contiguous buffer so `O_APPEND` writes remain atomic across
    // concurrent GUI and background daemon processes.
    let mut record = Vec::with_capacity(line.len() + 1);
    record.extend_from_slice(line.as_bytes());
    record.push(b'\n');

    let mut slot = LOG_FILE_STATE.lock().unwrap_or_else(|e| e.into_inner());

    let path_meta = fs::metadata(path).ok();
    let should_rotate = path_meta
        .as_ref()
        .is_some_and(|m| m.len() >= max_bytes);

    if should_rotate {
        *slot = None;
        let backup = rotated_backup_path(path);
        let _ = fs::rename(path, &backup);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let reuse_cached = match (slot.as_ref(), path_meta.as_ref()) {
            (Some(cached), Some(meta)) if !should_rotate => {
                cached.path == path && cached.dev == meta.dev() && cached.ino == meta.ino()
            }
            _ => false,
        };
        if !reuse_cached {
            *slot = None;
            let file = open_append_log_file_0600(path)?;
            if let Ok(meta) = file.metadata() {
                *slot = Some(CachedLogFile {
                    path: path.to_path_buf(),
                    dev: meta.dev(),
                    ino: meta.ino(),
                    file,
                });
            } else {
                let mut f = file;
                f.write_all(&record)?;
                return f.flush();
            }
        }
        if let Some(cached) = slot.as_mut() {
            cached.file.write_all(&record)?;
            return cached.file.flush();
        }
        Ok(())
    }

    #[cfg(not(unix))]
    {
        *slot = None;
        let mut file = open_append_log_file_0600(path)?;
        file.write_all(&record)?;
        file.flush()
    }
}

fn sanitize_single_line(s: &str) -> Cow<'_, str> {
    if !s.as_bytes().iter().any(|&b| b == b'\r' || b == b'\n') {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\r' => {}
            '\n' => out.push_str(" | "),
            _ => out.push(ch),
        }
    }
    Cow::Owned(out)
}

/// Format a `SystemTime` as `YYYY-MM-DDTHH:MM:SS.mmmZ` in UTC without external crate dependencies.
pub(crate) fn format_utc_timestamp(now: SystemTime) -> String {
    let dur = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    let total_secs = dur.as_secs();
    let millis = dur.subsec_millis();
    let days = (total_secs / 86_400) as i64;
    let rem = total_secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Howard Hinnant's proleptic Gregorian `civil_from_days` (days since 1970-01-01).
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

/// Redact PII and auth secrets from a log message while preserving error codes, GUIDs,
/// hex framing dumps (`bytes=...`), file sizes, byte offsets, counts, and Rust module paths.
pub fn redact_log_message(msg: &str) -> String {
    redact_log_message_cow(msg).into_owned()
}

fn redact_log_message_cow(msg: &str) -> Cow<'_, str> {
    let s1 = redact_auth_secrets(msg);
    let s2 = match s1 {
        Cow::Borrowed(b) => redact_uri_handles(b),
        Cow::Owned(o) => match redact_uri_handles(&o) {
            Cow::Borrowed(_) => Cow::Owned(o),
            Cow::Owned(o2) => Cow::Owned(o2),
        },
    };
    let s3 = match s2 {
        Cow::Borrowed(b) => redact_standalone_emails(b),
        Cow::Owned(o) => match redact_standalone_emails(&o) {
            Cow::Borrowed(_) => Cow::Owned(o),
            Cow::Owned(o3) => Cow::Owned(o3),
        },
    };
    match s3 {
        Cow::Borrowed(b) => redact_international_phones(b),
        Cow::Owned(o) => match redact_international_phones(&o) {
            Cow::Borrowed(_) => Cow::Owned(o),
            Cow::Owned(o4) => Cow::Owned(o4),
        },
    }
}

fn is_token_value_stop(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b',' | b';' | b')' | b'}' | b']' | b'&'
    )
}

fn is_word_boundary_before(bytes: &[u8], idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    let prev = bytes[idx - 1];
    !(prev.is_ascii_alphanumeric() || prev == b'_')
}

fn is_header_boundary_before(bytes: &[u8], idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    let prev = bytes[idx - 1];
    !(prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'-')
}

fn starts_with_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && haystack[..needle.len()].eq_ignore_ascii_case(needle)
}

fn contains_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    let first = needle[0];
    let first_alt = if first.is_ascii_alphabetic() {
        first ^ 0x20
    } else {
        first
    };
    let limit = haystack.len() - needle.len();
    for i in 0..=limit {
        let b = haystack[i];
        if (b == first || b == first_alt) && haystack[i..i + needle.len()].eq_ignore_ascii_case(needle)
        {
            return true;
        }
    }
    false
}

fn redact_auth_secrets(input: &str) -> Cow<'_, str> {
    const AUTH_HEADERS: &[&[u8]] = &[
        b"authorization:",
        b"x-mobileme-authtoken:",
        b"x-mme-authtoken:",
        b"x-apple-gs-token:",
        b"cookie:",
        b"set-cookie:",
    ];
    const AUTH_SCHEMES: &[&[u8]] = &[b"bearer", b"basic", b"digest", b"token", b"mac"];
    const LONG_TOKEN_KEYS: &[&[u8]] = &[
        b"token=",
        b"auth_token=",
        b"authtoken=",
        b"access_token=",
        b"refresh_token=",
        b"id_token=",
        b"session_token=",
        b"mme_token=",
        b"gs_token=",
        b"push_token=",
        b"pet=",
    ];
    const SECRET_KEYS: &[&[u8]] = &[b"password=", b"passwd=", b"secret="];

    let bytes = input.as_bytes();
    let has_colon = bytes.contains(&b':');
    let has_eq = bytes.contains(&b'=');
    let has_bearer = contains_ascii_case_insensitive(bytes, b"bearer ");
    if !has_colon && !has_eq && !has_bearer {
        return Cow::Borrowed(input);
    }

    let mut out: Option<String> = None;
    let mut emitted = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if !b.is_ascii_alphabetic() {
            i += 1;
            continue;
        }
        let rest = &bytes[i..];

        // 1. Sensitive HTTP headers (e.g. `Authorization: Bearer ...`, `X-MobileMe-AuthToken: ...`).
        if has_colon
            && matches!(b, b'a' | b'A' | b'x' | b'X' | b'c' | b'C' | b's' | b'S')
            && is_header_boundary_before(bytes, i)
            && let Some(hdr) = AUTH_HEADERS
                .iter()
                .copied()
                .find(|h| starts_with_ignore_ascii_case(rest, h))
        {
            let mut j = i + hdr.len();
            let had_space = j < bytes.len() && matches!(bytes[j], b' ' | b'\t');
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                j += 1;
            }
            let val_start = j;
            while j < bytes.len() && !is_token_value_stop(bytes[j]) {
                j += 1;
            }
            let first_tok = &bytes[val_start..j];
            if AUTH_SCHEMES
                .iter()
                .any(|s| first_tok.eq_ignore_ascii_case(s))
            {
                let mut k = j;
                while k < bytes.len() && matches!(bytes[k], b' ' | b'\t') {
                    k += 1;
                }
                let tok2_start = k;
                while k < bytes.len() && !is_token_value_stop(bytes[k]) {
                    k += 1;
                }
                if k > tok2_start {
                    j = k;
                }
            }
            if hdr.eq_ignore_ascii_case(b"cookie:") || hdr.eq_ignore_ascii_case(b"set-cookie:") {
                while j < bytes.len()
                    && !matches!(bytes[j], b'\r' | b'\n' | b'"' | b'\'' | b'}' | b']')
                {
                    j += 1;
                }
            }
            let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
            buf.push_str(&input[emitted..i + hdr.len()]);
            if had_space {
                buf.push(' ');
            }
            if j > val_start {
                buf.push_str("<redacted>");
                emitted = j;
                i = j;
                continue;
            }
            emitted = val_start;
            i = val_start;
            continue;
        }

        // 2. Standalone `Bearer <long-token>` outside an Authorization header.
        if has_bearer
            && matches!(b, b'b' | b'B')
            && is_word_boundary_before(bytes, i)
            && starts_with_ignore_ascii_case(rest, b"bearer ")
        {
            let mut j = i + b"bearer ".len();
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                j += 1;
            }
            let val_start = j;
            while j < bytes.len() && !is_token_value_stop(bytes[j]) {
                j += 1;
            }
            let val = &bytes[val_start..j];
            if val.len() >= 8 && !starts_with_ignore_ascii_case(val, b"<redacted") {
                let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
                buf.push_str(&input[emitted..i + b"bearer ".len()]);
                buf.push_str("<redacted>");
                emitted = j;
                i = j;
                continue;
            }
        }

        // 3. `token=<long>` / `auth_token=<long>` / `password=<val>` query/log fields.
        if has_eq
            && matches!(
                b,
                b't' | b'T'
                    | b'a'
                    | b'A'
                    | b'r'
                    | b'R'
                    | b'i'
                    | b'I'
                    | b's'
                    | b'S'
                    | b'm'
                    | b'M'
                    | b'g'
                    | b'G'
                    | b'p'
                    | b'P'
            )
            && is_word_boundary_before(bytes, i)
        {
            if let Some(key) = LONG_TOKEN_KEYS
                .iter()
                .copied()
                .find(|k| starts_with_ignore_ascii_case(rest, k))
            {
                let val_start = i + key.len();
                let mut j = val_start;
                while j < bytes.len() && !is_token_value_stop(bytes[j]) {
                    j += 1;
                }
                let val = &bytes[val_start..j];
                if val.len() >= 12 && !starts_with_ignore_ascii_case(val, b"<redacted") {
                    let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
                    buf.push_str(&input[emitted..val_start]);
                    buf.push_str("<redacted>");
                    emitted = j;
                    i = j;
                    continue;
                }
            }
            if let Some(key) = SECRET_KEYS
                .iter()
                .copied()
                .find(|k| starts_with_ignore_ascii_case(rest, k))
            {
                let val_start = i + key.len();
                let mut j = val_start;
                while j < bytes.len() && !is_token_value_stop(bytes[j]) {
                    j += 1;
                }
                let val = &bytes[val_start..j];
                if !val.is_empty() && !starts_with_ignore_ascii_case(val, b"<redacted") {
                    let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
                    buf.push_str(&input[emitted..val_start]);
                    buf.push_str("<redacted>");
                    emitted = j;
                    i = j;
                    continue;
                }
            }
        }

        i += 1;
    }

    match out {
        Some(mut buf) => {
            buf.push_str(&input[emitted..]);
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(input),
    }
}

fn redact_uri_handles(input: &str) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    if !bytes.contains(&b':') {
        return Cow::Borrowed(input);
    }

    let mut out: Option<String> = None;
    let mut emitted = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if matches!(b, b't' | b'T')
            && is_header_boundary_before(bytes, i)
            && starts_with_ignore_ascii_case(&bytes[i..], b"tel:")
        {
            let val_start = i + 4;
            let mut j = val_start;
            while j < bytes.len()
                && (bytes[j].is_ascii_digit()
                    || matches!(bytes[j], b'+' | b'-' | b'.' | b'(' | b')' | b'*' | b'#' | b'%')
                    || (j > val_start
                        && bytes[j - 1] == b'%'
                        && bytes[j].is_ascii_hexdigit())
                    || (j > val_start + 1
                        && bytes[j - 2] == b'%'
                        && bytes[j - 1].is_ascii_hexdigit()
                        && bytes[j].is_ascii_hexdigit()))
            {
                j += 1;
            }
            while j > val_start && matches!(bytes[j - 1], b'.' | b')' | b'-') {
                if bytes[j - 1] == b')' && bytes[val_start..j - 1].contains(&b'(') {
                    break;
                }
                j -= 1;
            }
            if j > val_start {
                let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
                buf.push_str(&input[emitted..i]);
                buf.push_str("tel:<redacted>");
                emitted = j;
                i = j;
                continue;
            }
        } else if matches!(b, b'm' | b'M')
            && is_header_boundary_before(bytes, i)
            && starts_with_ignore_ascii_case(&bytes[i..], b"mailto:")
        {
            let val_start = i + 7;
            let mut j = val_start;
            while j < bytes.len() && is_email_uri_char(bytes[j]) {
                j += 1;
            }
            while j > val_start && matches!(bytes[j - 1], b'.' | b'-' | b'+') {
                j -= 1;
            }
            if j > val_start {
                let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
                buf.push_str(&input[emitted..i]);
                buf.push_str("mailto:<redacted>");
                emitted = j;
                i = j;
                continue;
            }
        }

        i += 1;
    }

    match out {
        Some(mut buf) => {
            buf.push_str(&input[emitted..]);
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(input),
    }
}

fn is_email_local_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn is_email_domain_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
}

fn is_email_uri_char(b: u8) -> bool {
    is_email_local_char(b) || b == b'@'
}

fn is_valid_email_domain(domain: &[u8]) -> bool {
    if domain.len() < 4 || !domain.contains(&b'.') {
        return false;
    }
    let mut last_label: &[u8] = b"";
    for label in domain.split(|&b| b == b'.') {
        if label.is_empty() || label.starts_with(b"-") || label.ends_with(b"-") {
            return false;
        }
        last_label = label;
    }
    (2..=24).contains(&last_label.len()) && last_label.iter().all(u8::is_ascii_alphabetic)
}

fn redact_standalone_emails(input: &str) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    if !bytes.contains(&b'@') {
        return Cow::Borrowed(input);
    }

    let mut out: Option<String> = None;
    let mut emitted = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'@' {
            let mut local_start = i;
            while local_start > emitted && is_email_local_char(bytes[local_start - 1]) {
                local_start -= 1;
            }
            while local_start < i && bytes[local_start] == b'.' {
                local_start += 1;
            }

            let mut dom_end = i + 1;
            while dom_end < bytes.len() && is_email_domain_char(bytes[dom_end]) {
                dom_end += 1;
            }
            while dom_end > i + 1 && matches!(bytes[dom_end - 1], b'.' | b'-') {
                dom_end -= 1;
            }

            let local = &bytes[local_start..i];
            let domain = &bytes[i + 1..dom_end];
            if !local.is_empty() && !local.ends_with(b".") && is_valid_email_domain(domain) {
                let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
                buf.push_str(&input[emitted..local_start]);
                buf.push_str("<redacted-email>");
                emitted = dom_end;
                i = dom_end;
                continue;
            }
        }
        i += 1;
    }

    match out {
        Some(mut buf) => {
            buf.push_str(&input[emitted..]);
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(input),
    }
}

fn redact_international_phones(input: &str) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    if !bytes.contains(&b'+') {
        return Cow::Borrowed(input);
    }

    let mut out: Option<String> = None;
    let mut emitted = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'+'
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
            && i + 1 < bytes.len()
            && bytes[i + 1].is_ascii_digit()
            && let Some(end) = match_international_phone(bytes, i)
        {
            let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
            buf.push_str(&input[emitted..i]);
            buf.push_str("<redacted-phone>");
            emitted = end;
            i = end;
            continue;
        }
        i += 1;
    }

    match out {
        Some(mut buf) => {
            buf.push_str(&input[emitted..]);
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(input),
    }
}

/// Match an international phone number starting at `+` (`bytes[start] == b'+'`) with 7..=15 digits
/// (either compact `+14085550199` or formatted `+1 (408) 555-0199` / `+49 151 23456789`).
fn match_international_phone(bytes: &[u8], start: usize) -> Option<usize> {
    let mut j = start + 1;
    let mut digits = 0usize;
    let mut last_digit_end = start;

    while j < bytes.len() {
        let b = bytes[j];
        if b.is_ascii_digit() {
            digits += 1;
            j += 1;
            last_digit_end = j;
            if digits > 15 {
                return None;
            }
            continue;
        }
        // Allow single separator `-`, `.`, or space if followed by digits or `(digits)`.
        if matches!(b, b'-' | b'.' | b' ') && j + 1 < bytes.len() {
            let next = bytes[j + 1];
            if next.is_ascii_digit() {
                // Only keep consuming space-separated groups if we still look like a phone number.
                j += 1;
                continue;
            }
            if next == b'(' {
                let mut k = j + 2;
                let mut group_digits = 0usize;
                while k < bytes.len() && bytes[k].is_ascii_digit() {
                    group_digits += 1;
                    k += 1;
                }
                if group_digits > 0 && group_digits <= 5 && k < bytes.len() && bytes[k] == b')' {
                    digits += group_digits;
                    if digits > 15 {
                        return None;
                    }
                    j = k + 1;
                    last_digit_end = j;
                    continue;
                }
            }
        }
        break;
    }

    if !(7..=15).contains(&digits) {
        return None;
    }
    // Reject if immediately followed by an ASCII letter or digit (e.g. hex/identifier).
    if last_digit_end < bytes.len() && bytes[last_digit_end].is_ascii_alphanumeric() {
        return None;
    }
    Some(last_digit_end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "enclave-diag-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn utc_timestamp_formatting_matches_rfc3339() {
        assert_eq!(format_utc_timestamp(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
        // 2024-02-29T23:59:59.999Z (leap day) = 1_709_251_199 s + 999 ms
        let leap = UNIX_EPOCH + Duration::from_secs(1_709_251_199) + Duration::from_millis(999);
        assert_eq!(format_utc_timestamp(leap), "2024-02-29T23:59:59.999Z");
        // 2026-12-24T13:52:02.045Z = 1_798_120_322 s + 45 ms
        let t2026 = UNIX_EPOCH + Duration::from_secs(1_798_120_322) + Duration::from_millis(45);
        assert_eq!(format_utc_timestamp(t2026), "2026-12-24T13:52:02.045Z");
    }

    #[test]
    fn redacts_pii_and_auth_tokens_while_preserving_diagnostics() {
        assert_eq!(
            redact_log_message("SendMessage to tel:+14085550199 and mailto:alice@example.com failed"),
            "SendMessage to tel:<redacted> and mailto:<redacted> failed"
        );
        assert_eq!(
            redact_log_message("Peer alice.smith@icloud.com (+14085550199) or +49 151 23456789 and +1 (408) 555-0199"),
            "Peer <redacted-email> (<redacted-phone>) or <redacted-phone> and <redacted-phone>"
        );
        assert_eq!(
            redact_log_message(
                "HTTP 401 Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc123.def456 X-MobileMe-AuthToken: MTIzNDU6YWJjZGVmZ2hpamts status=401"
            ),
            "HTTP 401 Authorization: <redacted> X-MobileMe-AuthToken: <redacted> status=401"
        );
        assert_eq!(
            redact_log_message("refresh failed token=0123456789abcdef0123456789abcdef token=ok password=hunter2"),
            "refresh failed token=<redacted> token=ok password=<redacted>"
        );
        // Technical diagnostic fields MUST stay intact.
        let diag = "imsg::apns::courier: kcache decode error cmd=151 status=5032 err=-3001 guid=A1B2C3D4-E5F6-4789-ABCD-0123456789EF bytes=0a1b2c3d4e5f00112233445566778899 size=1048576 offset=4096 count=12 delta=+42ms";
        assert_eq!(redact_log_message(diag), diag);
    }

    #[test]
    fn log_file_created_0600_and_rotates_at_2mib() {
        let dir = temp_test_dir("rotate");
        let log_path = enclave_log_path(&dir);
        let backup_path = dir.join(ENCLAVE_LOG_BACKUP_FILENAME);

        // Seed enclave.log just below 2 MiB, then exceed 2 MiB to trigger rotation.
        append_log_line_with_limit(&log_path, "first-line", MAX_LOG_FILE_BYTES)
            .expect("write initial line");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&log_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "enclave.log must be created with mode 0600");
        }

        // Write a 2 MiB payload so the next write rotates enclave.log -> enclave.log.1.
        let big = vec![b'X'; MAX_LOG_FILE_BYTES as usize];
        fs::write(&log_path, &big).expect("seed 2 MiB file");
        assert!(!backup_path.exists());

        append_log_line_with_limit(&log_path, "post-rotation-entry", MAX_LOG_FILE_BYTES)
            .expect("write post-rotation line");

        assert!(backup_path.exists(), "enclave.log.1 must exist after rotation");
        assert_eq!(
            fs::metadata(&backup_path).unwrap().len(),
            MAX_LOG_FILE_BYTES,
            "rotated backup should preserve prior 2 MiB log"
        );
        let current = fs::read_to_string(&log_path).expect("read rotated enclave.log");
        assert_eq!(current, "post-rotation-entry\n");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&log_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "rotated enclave.log must remain mode 0600");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tail_enclave_log_returns_bounded_last_n_lines() {
        let dir = temp_test_dir("tail");
        assert_eq!(tail_enclave_log(&dir, 10), "");

        let log_path = enclave_log_path(&dir);
        let mut content = String::new();
        for idx in 1..=250 {
            content.push_str(&format!("2026-12-24T12:00:00.000Z [pid=1 role=gui] INFO test: line-{idx:04} payload=0123456789abcdef\n"));
        }
        fs::write(&log_path, &content).expect("write test log");

        let tail5 = tail_enclave_log(&dir, 5);
        let lines: Vec<&str> = tail5.lines().collect();
        assert_eq!(lines.len(), 5);
        assert!(lines[0].contains("line-0246"));
        assert!(lines[4].contains("line-0250"));

        // Large file > MAX_TAIL_READ_BYTES still cleanly tails without partial leading line.
        let mut big_file = File::create(&log_path).expect("create large log");
        let pad_line = "2026-12-24T12:00:00.000Z [pid=1 role=gui] INFO pad: xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n";
        for _ in 0..4_500 {
            big_file.write_all(pad_line.as_bytes()).unwrap();
        }
        big_file
            .write_all(b"2026-12-24T12:00:01.000Z [pid=1 role=gui] WARN end: final-marker\n")
            .unwrap();
        drop(big_file);

        let tail2 = tail_enclave_log(&dir, 2);
        let tail2_lines: Vec<&str> = tail2.lines().collect();
        assert_eq!(tail2_lines.len(), 2);
        assert!(tail2_lines[0].starts_with("2026-12-24T12:00:00.000Z"));
        assert!(tail2_lines[1].contains("final-marker"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recent_error_ring_buffer_tracks_count_and_bounds_capacity() {
        let before = total_error_count();
        for idx in 0..135 {
            push_recent_error(format!("err-ring-test-{idx}"));
        }
        let after = total_error_count();
        assert!(after >= before + 135);

        let last4 = recent_error_lines(4);
        assert_eq!(last4.len(), 4);
        assert_eq!(last4[3], "err-ring-test-134");
        assert_eq!(last4[0], "err-ring-test-131");

        let all = recent_error_lines(500);
        assert!(all.len() <= RECENT_ERROR_CAPACITY);
    }

    #[test]
    fn redact_log_message_handles_multibyte_utf8_and_malformed_inputs_without_panicking() {
        // Clean multibyte UTF-8 with emoji & CJK must pass through unchanged.
        let clean = "INFO sync: 🚀 こんにちは café status=ok guid=A1B2C3D4-1111-2222-3333-444455556666";
        assert_eq!(redact_log_message(clean), clean);

        // Multibyte chars immediately adjacent to PII tokens must never split UTF-8 boundaries.
        let mixed = "🚀mailto:alice@example.com🔥 +1-408-555-0199 Bearer tok_secret_1234567890 中文bob@icloud.com";
        let redacted = redact_log_message(mixed);
        assert!(!redacted.contains("alice@example.com"));
        assert!(!redacted.contains("408-555-0199"));
        assert!(!redacted.contains("tok_secret_1234567890"));
        assert!(!redacted.contains("bob@icloud.com"));
        assert!(redacted.contains("🚀"));
        assert!(redacted.contains("🔥"));
        assert!(redacted.contains("中文"));
        let unspaced = redact_log_message("—Bearer tok_secret_1234567890—中文");
        assert!(!unspaced.contains("tok_secret_1234567890"));

        // Edge-case short/empty/delimiter-only strings must never panic.
        for edge in ["", "@", "mailto:", "tel:", "Bearer ", "+++++", "1234567", "password="] {
            let _ = redact_log_message(edge);
            let _ = sanitize_single_line(edge);
        }
    }

    #[test]
    fn concurrent_log_appends_and_rotation_preserve_integrity() {
        let dir = temp_test_dir("concurrent-log");
        let log_path = enclave_log_path(&dir);

        let mut handles = Vec::new();
        for tid in 0..6usize {
            let path = log_path.clone();
            handles.push(std::thread::spawn(move || {
                for i in 0..80usize {
                    let line = format!(
                        "2026-12-26T12:00:00.000Z [pid=1 role=gui] INFO worker{tid}: seq={i:04} payload=0123456789abcdef0123456789abcdef"
                    );
                    let _ = append_log_line_with_limit(&path, &line, 4096);
                }
            }));
        }
        for h in handles {
            h.join().expect("log worker completed");
        }

        assert!(log_path.exists());
        let contents = fs::read_to_string(&log_path).expect("read active log");
        assert!(!contents.is_empty());
        for line in contents.lines() {
            assert!(
                line.starts_with("2026-12-26T12:00:00.000Z [pid=1 role=gui] INFO worker"),
                "corrupted/interleaved log line detected: {line:?}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
