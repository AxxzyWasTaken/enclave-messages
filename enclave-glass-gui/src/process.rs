use std::collections::VecDeque;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use enclave_glass_host::{decode_encl_scene, DecodedEnclScene, MAX_ENCL_FILE_BYTES};
use rust_glass::Waker;
use serde::{Deserialize, Serialize};

use crate::cli::{CliConfig, RunMode};
use crate::live::{resolve_state_dir, start_live, utc_offset_table, LiveDaemons};
use crate::media::MediaDirs;

const MAX_PENDING_CONTROL_CMDS: usize = 64;

/// Host-side action emitted by `enclave-ui-client` over stdout as `"HOST<json>"`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::enum_variant_names)]
pub enum HostControlCmd {
    StartVoiceRecord,
    StopVoiceRecord,
    CancelVoiceRecord,
}

#[derive(Deserialize)]
struct RawHostControlCmd {
    cmd: String,
}

pub fn parse_host_control_cmd(json_bytes: &[u8]) -> Result<HostControlCmd, String> {
    let raw: RawHostControlCmd =
        serde_json::from_slice(json_bytes).map_err(|e| format!("invalid host cmd JSON: {e}"))?;
    match raw.cmd.as_str() {
        "start_voice_record" => Ok(HostControlCmd::StartVoiceRecord),
        "stop_voice_record" => Ok(HostControlCmd::StopVoiceRecord),
        "cancel_voice_record" => Ok(HostControlCmd::CancelVoiceRecord),
        other => Err(format!("unknown host cmd: {other}")),
    }
}

/// Bounded UI event serialized as a single JSON line to `enclave-ui-client --host-stdio`.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HostEventMsg {
    Resize {
        w: f64,
        h: f64,
    },
    Click {
        x: f64,
        y: f64,
        button: u8,
    },
    Scroll {
        x: f64,
        y: f64,
        dx: f64,
        dy: f64,
    },
    Key {
        key: String,
        ctrl: bool,
        alt: bool,
        shift: bool,
    },
    Text {
        s: String,
    },
    AttachFile {
        path: String,
    },
    Focus {
        focused: bool,
    },
    VoiceRecordTick {
        elapsed_ms: u64,
    },
    VoiceRecorded {
        path: String,
        duration_ms: u64,
        peaks: Vec<u8>,
    },
    VoiceRecordError {
        reason: String,
    },
    AudioPlayed {
        attachment_name: String,
    },
    /// Text size and appearance of the desktop, and whether the compositor draws the glass.
    DisplayMetrics {
        text_scale: f64,
        dark: bool,
        compositor_glass: bool,
    },
    /// Text an input method is composing, with its cursor in bytes. Empty text ends it.
    ImePreedit {
        text: String,
        cursor_begin: usize,
        cursor_end: usize,
    },
    Tick,
    Quit,
}

/// Host request emitted by `enclave-ui-client --host-stdio` as `[u32 LE len][HREQ + JSON]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HostRequestMsg {
    PickAttachment,
}

/// Maximum accepted `HREQ` JSON payload size from `enclave-ui-client`.
const MAX_HOST_REQUEST_BYTES: usize = 65_536;

/// Maximum pasted clipboard image size accepted from `wl-paste` (50 MiB).
const MAX_CLIPBOARD_IMAGE_BYTES: usize = 50 * 1024 * 1024;

static CLIPBOARD_PASTE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Parse an `HREQ`-prefixed frame from `enclave-ui-client`, returning `None` for normal `ENCL` frames.
pub fn parse_host_request(payload: &[u8]) -> Option<Result<HostRequestMsg, String>> {
    let json = payload.strip_prefix(b"HREQ")?;
    if json.is_empty() || json.len() > MAX_HOST_REQUEST_BYTES {
        return Some(Err("host request frame out of bounds".into()));
    }
    Some(
        serde_json::from_slice::<HostRequestMsg>(json)
            .map_err(|e| format!("invalid host request json: {e}")),
    )
}

/// Validate a local attachment path before forwarding it to `enclave-ui-client`.
/// Rejects empty paths, NUL bytes, `..` traversal, symlinks, and non-regular files.
pub fn validate_attachment_path(path: &Path) -> Option<String> {
    let raw = path.to_str()?.trim();
    if raw.is_empty() || raw.len() > 4096 || raw.contains('\0') {
        return None;
    }
    let clean = Path::new(raw);
    if clean
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return None;
    }
    let meta = fs::symlink_metadata(clean).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 {
        return None;
    }
    Some(raw.to_owned())
}

/// Parse stdout from `kdialog --getopenfilename` or `zenity --file-selection`.
pub fn parse_picker_output(stdout: &[u8]) -> Option<PathBuf> {
    let text = std::str::from_utf8(stdout).ok()?;
    let first = text.lines().next()?.trim();
    if first.is_empty() || first.contains('\0') {
        return None;
    }
    Some(PathBuf::from(first))
}

/// Pick the preferred image MIME type from `wl-paste --list-types` output.
pub fn select_clipboard_image_mime(list_output: &str) -> Option<(&'static str, &'static str)> {
    let mut has_jpeg = false;
    let mut has_webp = false;
    for raw_line in list_output.lines() {
        let mime = raw_line.trim();
        if mime.eq_ignore_ascii_case("image/png") {
            return Some(("image/png", "png"));
        }
        if mime.eq_ignore_ascii_case("image/jpeg") {
            has_jpeg = true;
        } else if mime.eq_ignore_ascii_case("image/webp") {
            has_webp = true;
        }
    }
    if has_jpeg {
        Some(("image/jpeg", "jpg"))
    } else if has_webp {
        Some(("image/webp", "webp"))
    } else {
        None
    }
}

/// Write clipboard image bytes atomically with mode `0600` into a private `0700` directory.
pub fn write_clipboard_image_0600(dir: &Path, ext: &str, bytes: &[u8]) -> io::Result<PathBuf> {
    if bytes.is_empty() || bytes.len() > MAX_CLIPBOARD_IMAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "clipboard image size out of bounds",
        ));
    }
    ensure_private_dir_0700(dir)?;
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let pid = std::process::id();
    for _ in 0..8 {
        let seq = CLIPBOARD_PASTE_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!("clipboard_{now_ms}_{pid}_{seq}.{ext}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        match opts.open(&path) {
            Ok(mut file) => {
                if let Err(err) = file.write_all(bytes).and_then(|()| file.flush()) {
                    let _ = fs::remove_file(&path);
                    return Err(err);
                }
                return Ok(path);
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate unique clipboard image path",
    ))
}

fn ensure_private_dir_0700(dir: &Path) -> io::Result<()> {
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    builder.mode(0o700);
    builder.create(dir)?;
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "clipboard attachment directory is not a real directory",
        ));
    }
    Ok(())
}

struct AtomicFlagReset(Arc<AtomicBool>);

impl Drop for AtomicFlagReset {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn wake_window(waker: &Mutex<Option<Waker>>) {
    if let Ok(guard) = waker.lock() {
        if let Some(w) = guard.as_ref() {
            w.wake();
        }
    }
}

fn write_all_and_flush_retry_eintr<W: Write>(writer: &mut W, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        match writer.write(buf) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole line to ui-client stdin",
                ));
            }
            Ok(n) => buf = &buf[n..],
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    loop {
        match writer.flush() {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

fn write_line_to_stdin(stdin: &Mutex<Option<BufWriter<ChildStdin>>>, line: &str) -> bool {
    if let Ok(mut guard) = stdin.lock() {
        if let Some(writer) = guard.as_mut() {
            if let Err(err) = write_all_and_flush_retry_eintr(writer, line.as_bytes()) {
                eprintln!("enclave-glass-gui: closing enclave-ui-client stdin after write/flush error: {err}");
                *guard = None;
                return false;
            }
            return true;
        }
    }
    false
}

fn send_event_to_stdin(stdin: &Mutex<Option<BufWriter<ChildStdin>>>, event: &HostEventMsg) {
    if let Ok(mut line) = serde_json::to_string(event) {
        line.push('\n');
        let _ = write_line_to_stdin(stdin, &line);
    }
}

fn pick_file_native() -> Option<String> {
    let start_dir = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    match Command::new("kdialog")
        .args(["--getopenfilename", &start_dir, "--title", "Attach File"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    {
        Ok(out) => {
            if out.status.success() {
                return parse_picker_output(&out.stdout)
                    .and_then(|p| validate_attachment_path(&p));
            }
            return None;
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return None,
    }
    match Command::new("zenity")
        .args(["--file-selection", "--title=Attach File"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    {
        Ok(out) if out.status.success() => {
            parse_picker_output(&out.stdout).and_then(|p| validate_attachment_path(&p))
        }
        _ => None,
    }
}

fn spawn_file_picker_worker(
    stdin: Arc<Mutex<Option<BufWriter<ChildStdin>>>>,
    picker_active: Arc<AtomicBool>,
) {
    if picker_active
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let picker_flag = Arc::clone(&picker_active);
    let spawn_res = thread::Builder::new()
        .name("encl-file-picker".into())
        .spawn(move || {
            let _guard = AtomicFlagReset(picker_flag);
            if let Some(path) = pick_file_native() {
                send_event_to_stdin(&stdin, &HostEventMsg::AttachFile { path });
            }
        });
    if spawn_res.is_err() {
        picker_active.store(false, Ordering::Release);
    }
}

fn paste_clipboard_image_native(paste_dir: &Path) -> Option<String> {
    let list_out = Command::new("wl-paste")
        .arg("--list-types")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !list_out.status.success() {
        return None;
    }
    let list_str = std::str::from_utf8(&list_out.stdout).ok()?;
    let (mime, ext) = select_clipboard_image_mime(list_str)?;
    let data_out = Command::new("wl-paste")
        .args(["--type", mime])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !data_out.status.success() || data_out.stdout.is_empty() {
        return None;
    }
    if data_out.stdout.len() > MAX_CLIPBOARD_IMAGE_BYTES {
        return None;
    }
    let saved = write_clipboard_image_0600(paste_dir, ext, &data_out.stdout).ok()?;
    validate_attachment_path(&saved)
}

#[derive(Default)]
struct SceneSlot {
    latest: Option<Arc<DecodedEnclScene>>,
    last_error: Option<String>,
    count: u64,
    eof: bool,
}

/// Active stdio bridge to `enclave-ui-client --host-stdio` (plus optional `--live` daemons).
pub struct UiClientBridge {
    stdin: Arc<Mutex<Option<BufWriter<ChildStdin>>>>,
    slot: Arc<(Mutex<SceneSlot>, Condvar)>,
    control_cmds: Arc<Mutex<VecDeque<HostControlCmd>>>,
    waker: Arc<Mutex<Option<Waker>>>,
    ui_child: Mutex<Option<Child>>,
    reader_thread: Mutex<Option<JoinHandle<()>>>,
    _live_daemons: Mutex<Option<LiveDaemons>>,
    media_dirs: Option<MediaDirs>,
    state_dir: Option<PathBuf>,
    runtime_dir: Option<PathBuf>,
    clipboard_paste_dir: PathBuf,
    paste_active: Arc<AtomicBool>,
}

impl UiClientBridge {
    fn binary_candidates(
        bin_dir: Option<&Path>,
        current_exe: Option<&Path>,
        name: &str,
        include_relative_dev_fallbacks: bool,
    ) -> Vec<PathBuf> {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Some(dir) = bin_dir {
            candidates.push(dir.join(name));
        }
        if let Some(exe) = current_exe {
            if let Some(parent) = exe.parent() {
                candidates.push(parent.join(name));
                if let Some(gp) = parent.parent() {
                    candidates.push(gp.join(name));
                    if let Some(ggp) = gp.parent() {
                        candidates.push(ggp.join("build").join(name));
                    }
                }
            }
        }
        if include_relative_dev_fallbacks {
            candidates.push(PathBuf::from("build").join(name));
            candidates.push(PathBuf::from("../build").join(name));
        }
        candidates
    }

    /// Locate a sibling Enclave binary using `--bin-dir`, current exe dir, or
    /// (in debug builds only) relative `./build` / `../build` fallbacks.
    pub fn resolve_binary(bin_dir: Option<&Path>, name: &str) -> Result<PathBuf, String> {
        let exe = std::env::current_exe().ok();
        let candidates = Self::binary_candidates(
            bin_dir,
            exe.as_deref(),
            name,
            cfg!(debug_assertions),
        );

        for cand in &candidates {
            if cand.is_file() {
                return Ok(cand.clone());
            }
        }
        Err(format!(
            "could not locate binary '{name}' (pass --bin-dir <dir>; checked {:?})",
            candidates
        ))
    }

    /// Launch `enclave-ui-client --host-stdio` (and `--live` daemons when requested).
    pub fn start(cfg: &CliConfig) -> Result<Arc<Self>, String> {
        let bin_dir = cfg.bin_dir.as_deref();
        let mut notice = "";
        let mut media_dirs = None;
        let mut state_dir_resolved = None;
        let (connect_sock, live_daemons): (Option<PathBuf>, Option<LiveDaemons>) = match &cfg.mode {
            RunMode::Demo | RunMode::Daemon { .. } | RunMode::ImportStage1 { .. } => (None, None),
            RunMode::Connect(sock) => {
                if let Ok(dir) = resolve_state_dir(None) {
                    media_dirs = Some(MediaDirs::in_state_dir(&dir));
                    state_dir_resolved = Some(dir);
                }
                (Some(sock.clone()), None)
            }
            RunMode::Live { state_dir } => {
                let live = start_live(bin_dir, state_dir.as_deref())?;
                notice = live.notice;
                media_dirs = Some(MediaDirs::in_state_dir(&live.state_dir));
                state_dir_resolved = Some(live.state_dir.clone());
                (Some(live.socket), live.daemons)
            }
        };

        let ui_bin = Self::resolve_binary(bin_dir, "enclave-ui-client")?;
        let mut cmd = Command::new(&ui_bin);
        cmd.arg("--host-stdio");
        if let Some(sock) = &connect_sock {
            cmd.arg("--connect").arg(sock).arg("--utc-offsets").arg(utc_offset_table());
        } else {
            cmd.arg("--demo");
        }
        if cfg.flat {
            cmd.arg("--flat");
        }
        if cfg.light {
            cmd.arg("--light");
        }
        if cfg.details {
            cmd.arg("--details");
        }
        if !notice.is_empty() {
            cmd.arg("--notice").arg(notice);
        }
        cmd.arg("--width")
            .arg(cfg.width.to_string())
            .arg("--height")
            .arg(cfg.height.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to spawn {}: {e}", ui_bin.display()))?;

        let child_stdin = child
            .stdin
            .take()
            .ok_or_else(|| "enclave-ui-client stdin pipe unavailable".to_string())?;
        let child_stdout = child
            .stdout
            .take()
            .ok_or_else(|| "enclave-ui-client stdout pipe unavailable".to_string())?;

        let slot = Arc::new((Mutex::new(SceneSlot::default()), Condvar::new()));
        let control_cmds: Arc<Mutex<VecDeque<HostControlCmd>>> = Arc::new(Mutex::new(VecDeque::new()));
        let waker: Arc<Mutex<Option<Waker>>> = Arc::new(Mutex::new(None));
        let stdin = Arc::new(Mutex::new(Some(BufWriter::new(child_stdin))));
        let picker_active = Arc::new(AtomicBool::new(false));
        let clipboard_paste_dir = media_dirs
            .as_ref()
            .map(|d| d.attachments.clone())
            .or_else(|| resolve_state_dir(None).ok().map(|d| d.join("attachments")))
            .unwrap_or_else(|| std::env::temp_dir().join("enclave-attachments"));

        let slot_bg = Arc::clone(&slot);
        let cmds_bg = Arc::clone(&control_cmds);
        let waker_bg = Arc::clone(&waker);
        let stdin_bg = Arc::clone(&stdin);
        let picker_bg = Arc::clone(&picker_active);
        let reader_handle = thread::Builder::new()
            .name("encl-scene-reader".into())
            .spawn(move || {
                read_scene_loop(child_stdout, slot_bg, cmds_bg, waker_bg, stdin_bg, picker_bg);
            })
            .map_err(|e| format!("failed to spawn scene reader thread: {e}"))?;

        Ok(Arc::new(Self {
            stdin,
            slot,
            control_cmds,
            waker,
            ui_child: Mutex::new(Some(child)),
            reader_thread: Mutex::new(Some(reader_handle)),
            _live_daemons: Mutex::new(live_daemons),
            runtime_dir: media_dirs.as_ref().and(connect_sock.as_deref()).and_then(Path::parent).map(Path::to_path_buf),
            media_dirs,
            clipboard_paste_dir,
            paste_active: Arc::new(AtomicBool::new(false)),
            state_dir: state_dir_resolved,
        }))
    }

    /// Folders with the pictures of a live session.
    pub fn media_dirs(&self) -> Option<MediaDirs> {
        self.media_dirs.clone()
    }

    /// State directory of a live session, if known.
    pub fn state_dir(&self) -> Option<&Path> {
        self.state_dir.as_deref()
    }

    /// Drain pending host control commands emitted by `enclave-ui-client`.
    pub fn drain_control_cmds(&self) -> Vec<HostControlCmd> {
        self.control_cmds
            .lock()
            .map(|mut q| q.drain(..).collect())
            .unwrap_or_default()
    }

    /// Runtime directory of a live session.
    pub fn runtime_dir(&self) -> Option<&Path> {
        self.runtime_dir.as_deref()
    }

    /// Install the `rust-glass` window waker so incoming frames trigger immediate repaints.
    /// If a scene already arrived before the waker was installed, wake immediately so the
    /// initial frame cannot sit unrendered until the next heartbeat tick.
    pub fn set_waker(&self, waker: Option<Waker>) {
        let installed = waker.is_some();
        if let Ok(mut guard) = self.waker.lock() {
            *guard = waker;
        }
        if installed && self.scene_count() > 0 {
            wake_window(&self.waker);
        }
    }

    /// Return the latest validated `ENCL` v1 display list frame, if received.
    pub fn latest_scene(&self) -> Option<Arc<DecodedEnclScene>> {
        self.slot
            .0
            .lock()
            .ok()
            .and_then(|g| g.latest.as_ref().map(Arc::clone))
    }

    /// Return the last frame decode/protocol error, if any.
    pub fn last_error(&self) -> Option<String> {
        self.slot.0.lock().ok().and_then(|g| g.last_error.clone())
    }

    /// Block until at least one valid `ENCL` scene arrives or `timeout` elapses.
    pub fn wait_for_first_scene(&self, timeout: Duration) -> Result<Arc<DecodedEnclScene>, String> {
        let deadline = Instant::now() + timeout;
        let mut guard = self
            .slot
            .0
            .lock()
            .map_err(|_| "scene mutex poisoned".to_string())?;
        loop {
            if let Some(scene) = &guard.latest {
                return Ok(Arc::clone(scene));
            }
            if guard.eof {
                let err = guard
                    .last_error
                    .clone()
                    .unwrap_or_else(|| "enclave-ui-client exited before emitting a scene".into());
                return Err(err);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(format!(
                    "timed out waiting {}ms for initial ENCL scene",
                    timeout.as_millis()
                ));
            }
            let rem = deadline.saturating_duration_since(now);
            let (next_guard, _) = self
                .slot
                .1
                .wait_timeout(guard, rem)
                .map_err(|_| "scene condvar wait failed".to_string())?;
            guard = next_guard;
        }
    }

    /// Send one bounded JSON-line UI event to `enclave-ui-client`.
    pub fn send_event(&self, event: &HostEventMsg) {
        send_event_to_stdin(&self.stdin, event);
    }

    /// Validate a local regular file path and forward it as `AttachFile` to `enclave-ui-client`.
    pub fn send_attach_file(&self, path: &Path) {
        if let Some(valid) = validate_attachment_path(path) {
            self.send_event(&HostEventMsg::AttachFile { path: valid });
        }
    }

    /// Non-blocking clipboard image paste via `wl-paste` -> mode-`0600` temp file -> `AttachFile`.
    pub fn try_paste_clipboard_image(&self) {
        if self
            .paste_active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let stdin = Arc::clone(&self.stdin);
        let paste_dir = self.clipboard_paste_dir.clone();
        let active = Arc::clone(&self.paste_active);
        let spawn_res = thread::Builder::new()
            .name("encl-clip-paste".into())
            .spawn(move || {
                let _guard = AtomicFlagReset(active);
                if let Some(path) = paste_clipboard_image_native(&paste_dir) {
                    send_event_to_stdin(&stdin, &HostEventMsg::AttachFile { path });
                }
            });
        if spawn_res.is_err() {
            self.paste_active.store(false, Ordering::Release);
        }
    }

    /// Number of valid scenes received so far.
    pub fn scene_count(&self) -> u64 {
        self.slot.0.lock().map(|g| g.count).unwrap_or(0)
    }

    /// Replay a file of JSON-line events, waiting briefly for the frame each one may cause.
    pub fn replay_events(&self, path: &Path) -> Result<(), String> {
        let text = fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let before = self.scene_count();
            self.send_line(line.to_string());
            let deadline = Instant::now() + Duration::from_millis(400);
            while self.scene_count() == before && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(2));
            }
        }
        Ok(())
    }

    fn send_line(&self, mut line: String) {
        line.push('\n');
        let _ = write_line_to_stdin(&self.stdin, &line);
    }

    /// Gracefully stop `enclave-ui-client`, join the reader thread, and stop `--live` daemons.
    pub fn shutdown(&self) {
        self.send_event(&HostEventMsg::Quit);
        if let Ok(mut guard) = self.stdin.lock() {
            *guard = None;
        }
        if let Ok(mut guard) = self.ui_child.lock() {
            if let Some(mut child) = guard.take() {
                let deadline = Instant::now() + Duration::from_millis(600);
                loop {
                    match child.try_wait() {
                        Ok(Some(_)) => break,
                        Ok(None) if Instant::now() < deadline => {
                            thread::sleep(Duration::from_millis(15));
                        }
                        _ => {
                            let _ = child.kill();
                            let _ = child.wait();
                            break;
                        }
                    }
                }
            }
        }
        if let Ok(mut guard) = self.reader_thread.lock() {
            if let Some(handle) = guard.take() {
                let _ = handle.join();
            }
        }
        if let Ok(mut guard) = self._live_daemons.lock() {
            if let Some(mut daemons) = guard.take() {
                daemons.terminate_all();
            }
        }
    }
}

impl Drop for UiClientBridge {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Read one `[u32 LE len][ENCL payload]` frame from a reader, enforcing `MAX_ENCL_FILE_BYTES`.
pub fn read_framed_encl<R: Read>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    let mut read_so_far = 0usize;
    while read_so_far < 4 {
        let n = reader.read(&mut len_buf[read_so_far..])?;
        if n == 0 {
            if read_so_far == 0 {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated 4-byte ENCL frame length prefix",
            ));
        }
        read_so_far += n;
    }
    let frame_len = u32::from_le_bytes(len_buf) as u64;
    if frame_len == 0 || frame_len > MAX_ENCL_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("ENCL frame length {frame_len} out of bounds (1..={MAX_ENCL_FILE_BYTES})"),
        ));
    }
    let len_usize = usize::try_from(frame_len).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidData, "ENCL frame length exceeds usize")
    })?;
    let mut payload = vec![0u8; len_usize];
    reader.read_exact(&mut payload)?;
    Ok(Some(payload))
}

/// 4-byte magic prefix for clipboard copy sideband frames from `enclave-ui-client`.
pub const CLIP_FRAME_MAGIC: &[u8; 4] = b"CLIP";

/// Maximum clipboard copy payload accepted from `enclave-ui-client` (`64 KiB`).
pub const MAX_CLIPBOARD_BYTES: usize = 65_536;

/// Decode a `CLIP` sideband frame payload (`"CLIP"` + bounded UTF-8 text).
/// Returns `None` if the frame is not a clipboard sideband frame or is malformed/oversized.
pub fn decode_clipboard_frame(payload: &[u8]) -> Option<&str> {
    if payload.len() < 4 || &payload[..4] != CLIP_FRAME_MAGIC {
        return None;
    }
    let body = &payload[4..];
    if body.is_empty() || body.len() > MAX_CLIPBOARD_BYTES {
        return None;
    }
    std::str::from_utf8(body).ok()
}

/// Copy UTF-8 text to the Wayland clipboard via `wl-copy` with `/dev/null` stdout/stderr
/// so its background selection daemon never blocks the reader thread.
pub fn copy_to_wayland_clipboard(text: &str) -> Result<(), String> {
    if text.is_empty() || text.len() > MAX_CLIPBOARD_BYTES {
        return Err("clipboard text empty or oversized".into());
    }
    let mut child = Command::new("wl-copy")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("failed to spawn wl-copy: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        if let Err(e) = stdin.write_all(text.as_bytes()) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("failed writing to wl-copy stdin: {e}"));
        }
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return if status.success() {
                    Ok(())
                } else {
                    Err(format!("wl-copy exited with status {status}"))
                };
            }
            Ok(None) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(10));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("wl-copy timed out".into());
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("failed waiting on wl-copy: {e}"));
            }
        }
    }
}

fn read_scene_loop<R: Read>(
    mut stdout: R,
    slot: Arc<(Mutex<SceneSlot>, Condvar)>,
    control_cmds: Arc<Mutex<VecDeque<HostControlCmd>>>,
    waker: Arc<Mutex<Option<Waker>>>,
    stdin: Arc<Mutex<Option<BufWriter<ChildStdin>>>>,
    picker_active: Arc<AtomicBool>,
) {
    loop {
        match read_framed_encl(&mut stdout) {
            Ok(Some(payload)) => {
                if let Some(req_res) = parse_host_request(&payload) {
                    match req_res {
                        Ok(HostRequestMsg::PickAttachment) => {
                            spawn_file_picker_worker(
                                Arc::clone(&stdin),
                                Arc::clone(&picker_active),
                            );
                        }
                        Err(err) => {
                            log::warn!("dropping invalid host request from ui-client: {err}");
                        }
                    }
                    continue;
                }
                if let Some(json_bytes) = payload.strip_prefix(b"HOST") {
                    match parse_host_control_cmd(json_bytes) {
                        Ok(cmd) => {
                            if let Ok(mut queue) = control_cmds.lock() {
                                if queue.len() < MAX_PENDING_CONTROL_CMDS {
                                    queue.push_back(cmd);
                                }
                            }
                            wake_window(&waker);
                        }
                        Err(err) => {
                            log::warn!("dropping invalid HOST control frame from ui-client: {err}");
                        }
                    }
                    continue;
                }
                if payload.starts_with(CLIP_FRAME_MAGIC) {
                    if let Some(clip_text) = decode_clipboard_frame(&payload) {
                        let owned = clip_text.to_owned();
                        if let Err(err) = thread::Builder::new()
                            .name("encl-wl-copy".into())
                            .spawn(move || {
                                if let Err(e) = copy_to_wayland_clipboard(&owned) {
                                    log::warn!("clipboard copy failed: {e}");
                                }
                            })
                        {
                            log::warn!("failed to spawn clipboard copy worker: {err}");
                        }
                    } else {
                        log::warn!("dropping malformed/oversized CLIP sideband frame");
                    }
                    continue;
                }
                match decode_encl_scene(&payload) {
                    Ok(scene) => {
                        if let Ok(mut guard) = slot.0.lock() {
                            guard.latest = Some(Arc::new(scene));
                            guard.count += 1;
                            guard.last_error = None;
                        }
                        slot.1.notify_all();
                        wake_window(&waker);
                    }
                    Err(err) => {
                        eprintln!("enclave-glass-gui: dropping invalid ENCL frame from ui-client: {err}");
                        if let Ok(mut guard) = slot.0.lock() {
                            guard.last_error = Some(err.to_string());
                        }
                        slot.1.notify_all();
                        wake_window(&waker);
                    }
                }
            }
            Ok(None) => {
                if let Ok(mut guard) = slot.0.lock() {
                    guard.eof = true;
                }
                slot.1.notify_all();
                wake_window(&waker);
                break;
            }
            Err(err) => {
                if let Ok(mut guard) = slot.0.lock() {
                    guard.last_error = Some(err.to_string());
                    guard.eof = true;
                }
                slot.1.notify_all();
                wake_window(&waker);
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn read_framed_encl_handles_valid_eof_and_bounds() {
        let payload = b"ENCL_TEST_BYTES";
        let mut framed = Vec::new();
        framed.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        framed.extend_from_slice(payload);

        let mut cursor = Cursor::new(framed);
        let got = read_framed_encl(&mut cursor)
            .expect("first frame")
            .expect("some payload");
        assert_eq!(got, payload);
        assert!(read_framed_encl(&mut cursor).expect("clean eof").is_none());

        // Oversized length prefix rejected fail-closed
        let mut bad = Cursor::new((u32::MAX).to_le_bytes().to_vec());
        assert!(read_framed_encl(&mut bad).is_err());

        // Zero-length frame rejected
        let mut zero = Cursor::new(0u32.to_le_bytes().to_vec());
        assert!(read_framed_encl(&mut zero).is_err());
    }

    #[test]
    fn host_request_parsing_and_attach_file_serialization() {
        assert!(parse_host_request(b"ENCL\x01\x00").is_none());
        let parsed = parse_host_request(br#"HREQ{"type":"pick_attachment"}"#)
            .expect("some host request")
            .expect("valid json");
        assert_eq!(parsed, HostRequestMsg::PickAttachment);
        assert!(parse_host_request(b"HREQ{bad").expect("some").is_err());

        let ev = HostEventMsg::AttachFile {
            path: "/tmp/photo.png".into(),
        };
        let encoded = serde_json::to_string(&ev).expect("serialize");
        assert_eq!(encoded, r#"{"type":"attach_file","path":"/tmp/photo.png"}"#);
    }

    #[test]
    fn clipboard_mime_selection_and_0600_write_and_path_validation() {
        assert_eq!(
            select_clipboard_image_mime("text/plain\nimage/png\nimage/jpeg\n"),
            Some(("image/png", "png"))
        );
        assert_eq!(
            select_clipboard_image_mime("text/html\nimage/webp\n"),
            Some(("image/webp", "webp"))
        );
        assert_eq!(
            select_clipboard_image_mime("text/plain;charset=utf-8\nUTF8_STRING\n"),
            None
        );

        let dir = std::env::temp_dir().join(format!("encl-clip-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let saved = write_clipboard_image_0600(&dir, "png", b"\x89PNG\r\n\x1a\n1234")
            .expect("write 0600 png");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(&saved)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert!(validate_attachment_path(&saved).is_some());
        // Symlink and parent traversal rejected
        #[cfg(unix)]
        {
            let link = dir.join("sym.png");
            std::os::unix::fs::symlink(&saved, &link).expect("symlink");
            assert!(validate_attachment_path(&link).is_none());
        }
        let trav = dir.join("..").join("etc").join("passwd");
        assert!(validate_attachment_path(&trav).is_none());
        assert_eq!(
            parse_picker_output(b"/tmp/chosen.png\n"),
            Some(PathBuf::from("/tmp/chosen.png"))
        );
        assert_eq!(parse_picker_output(b"\n"), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_scene_loop_routes_host_control_cmds_without_touching_scene_slot() {
        let mut stream = Vec::new();
        for msg in [
            b"HOST{\"cmd\":\"start_voice_record\"}".as_slice(),
            b"HOST{\"cmd\":\"stop_voice_record\"}".as_slice(),
            b"HOST{\"cmd\":\"cancel_voice_record\"}".as_slice(),
            b"HOST{\"cmd\":\"unknown\"}".as_slice(),
        ] {
            stream.extend_from_slice(&(msg.len() as u32).to_le_bytes());
            stream.extend_from_slice(msg);
        }
        let slot = Arc::new((Mutex::new(SceneSlot::default()), Condvar::new()));
        let cmds = Arc::new(Mutex::new(VecDeque::new()));
        let waker = Arc::new(Mutex::new(None));
        let stdin = Arc::new(Mutex::new(None));
        let picker_active = Arc::new(AtomicBool::new(false));
        read_scene_loop(
            Cursor::new(stream),
            Arc::clone(&slot),
            Arc::clone(&cmds),
            waker,
            stdin,
            picker_active,
        );

        let drained: Vec<HostControlCmd> = cmds.lock().expect("lock").drain(..).collect();
        assert_eq!(
            drained,
            vec![
                HostControlCmd::StartVoiceRecord,
                HostControlCmd::StopVoiceRecord,
                HostControlCmd::CancelVoiceRecord,
            ]
        );
        assert_eq!(slot.0.lock().expect("slot").count, 0);
        assert!(slot.0.lock().expect("slot").last_error.is_none());
    }

    #[test]
    fn secondary_click_event_serializes_with_button_two() {
        let ev = HostEventMsg::Click {
            x: 412.5,
            y: 288.0,
            button: 2,
        };
        let json = serde_json::to_string(&ev).expect("serialize click");
        assert!(json.contains("\"type\":\"click\""));
        assert!(json.contains("\"button\":2"));
    }

    #[test]
    fn audio_played_event_serializes_for_ui_client_schema() {
        let ev = HostEventMsg::AudioPlayed {
            attachment_name: "aud-in_0_voice.caf".into(),
        };
        let json = serde_json::to_string(&ev).expect("serialize audio_played");
        assert_eq!(
            json,
            r#"{"type":"audio_played","attachment_name":"aud-in_0_voice.caf"}"#
        );
    }

    #[test]
    fn decode_clipboard_frame_validates_magic_utf8_and_bounds() {
        assert_eq!(decode_clipboard_frame(b"CLIPHello Wayland"), Some("Hello Wayland"));
        assert_eq!(decode_clipboard_frame(b"ENCLHello"), None);
        assert_eq!(decode_clipboard_frame(b"CLIP"), None);
        assert_eq!(decode_clipboard_frame(&[b'C', b'L', b'I', b'P', 0xFF, 0xFE]), None);
        let mut oversized = b"CLIP".to_vec();
        oversized.resize(4 + MAX_CLIPBOARD_BYTES + 1, b'a');
        assert_eq!(decode_clipboard_frame(&oversized), None);
    }

    #[test]
    fn relative_build_fallbacks_are_restricted_to_debug_builds() {
        let release_cands = UiClientBridge::binary_candidates(
            None,
            Some(Path::new("/usr/local/bin/enclave-glass-gui")),
            "enclave-imagent",
            false,
        );
        assert!(
            release_cands.iter().all(|p| p.is_absolute()),
            "release lookup must never include relative paths: {release_cands:?}"
        );
        assert!(!release_cands.contains(&PathBuf::from("build/enclave-imagent")));
        assert!(!release_cands.contains(&PathBuf::from("../build/enclave-imagent")));

        let debug_cands = UiClientBridge::binary_candidates(
            None,
            Some(Path::new("/usr/local/bin/enclave-glass-gui")),
            "enclave-imagent",
            true,
        );
        assert!(debug_cands.contains(&PathBuf::from("build/enclave-imagent")));
        assert!(debug_cands.contains(&PathBuf::from("../build/enclave-imagent")));
    }

    #[test]
    fn write_all_and_flush_retries_eintr_and_surfaces_broken_pipe() {
        struct FlakyWriter {
            eintr_writes: usize,
            eintr_flushes: usize,
            fail_write: bool,
            written: Vec<u8>,
            flushed: bool,
        }
        impl Write for FlakyWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                if self.eintr_writes > 0 {
                    self.eintr_writes -= 1;
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "EINTR"));
                }
                if self.fail_write {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "EPIPE"));
                }
                let take = buf.len().min(4);
                self.written.extend_from_slice(&buf[..take]);
                Ok(take)
            }
            fn flush(&mut self) -> io::Result<()> {
                if self.eintr_flushes > 0 {
                    self.eintr_flushes -= 1;
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "EINTR"));
                }
                self.flushed = true;
                Ok(())
            }
        }

        let mut ok_writer = FlakyWriter {
            eintr_writes: 2,
            eintr_flushes: 2,
            fail_write: false,
            written: Vec::new(),
            flushed: false,
        };
        write_all_and_flush_retry_eintr(&mut ok_writer, b"{\"type\":\"tick\"}\n")
            .expect("EINTR retries must succeed");
        assert_eq!(ok_writer.written, b"{\"type\":\"tick\"}\n");
        assert!(ok_writer.flushed);

        let mut broken = FlakyWriter {
            eintr_writes: 0,
            eintr_flushes: 0,
            fail_write: true,
            written: Vec::new(),
            flushed: false,
        };
        let err = write_all_and_flush_retry_eintr(&mut broken, b"{\"type\":\"tick\"}\n")
            .expect_err("broken pipe must return error");
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }
}
