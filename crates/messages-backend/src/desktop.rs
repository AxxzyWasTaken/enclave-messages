//! Wayland desktop notifications (`notify-rust` / `notify-send`) and atomic `0600`
//! persistence for `ui_state.json`.

use std::collections::{HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use crossbeam_channel::{Sender, bounded};
use messages_types::{AppearanceMode, DraftState, QualityPreset, UiState};
use serde::{Deserialize, Serialize};

/// Filename inside the state directory storing persisted UI preferences and drafts.
pub const UI_STATE_FILENAME: &str = "ui_state.json";
/// Hard deadline for fallback `notify-send` subprocess execution.
const NOTIFY_SEND_TIMEOUT: Duration = Duration::from_secs(5);
/// Bounded async notification queue capacity so a hung DBus daemon can never accumulate memory or stall callers.
const NOTIFY_QUEUE_CAPACITY: usize = 32;

/// Ensure `dir` exists with mode `0700` on Unix (skipping redundant `chmod` when already `0700`).
pub(crate) fn ensure_dir_0700(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
        match std::fs::metadata(dir) {
            Ok(meta) => {
                if (meta.permissions().mode() & 0o777) != 0o700 {
                    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(dir)?;
                let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
            }
            Err(err) => return Err(err),
        }
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)?;
    }
    Ok(())
}

/// Best-effort `fsync` on `path`'s parent directory after an atomic rename so directory
/// entry updates survive sudden power loss on Linux filesystems.
#[cfg(unix)]
pub(crate) fn sync_parent_dir(path: &Path) {
    if let Some(parent) = path.parent() {
        let dir = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        if let Ok(dir_fd) = std::fs::File::open(dir) {
            let _ = dir_fd.sync_all();
        }
    }
}

#[cfg(not(unix))]
pub(crate) fn sync_parent_dir(_path: &Path) {}

/// Atomically write `bytes` to `path` using an `O_EXCL` mode-`0600` temp file,
/// `sync_all`, atomic rename, and parent-directory `fsync`.
pub(crate) fn write_atomic_0600(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_atomic_0600_inner(path, bytes, true)
}

/// Atomically write a regenerable cache file (such as a link-preview thumbnail) to `path`
/// using an `O_EXCL` mode-`0600` temp file and atomic rename without synchronous NVMe `fsync`
/// barriers. NEVER use this for durable state (`store.json`, `messenger_state.json`, keys,
/// tokens, or preferences); use [`write_atomic_0600`] for those.
pub(crate) fn write_atomic_cache_0600(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_atomic_0600_inner(path, bytes, false)
}

fn write_atomic_0600_inner(path: &Path, bytes: &[u8], durable_fsync: bool) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_dir_0700(parent)?;
        }
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state");

    let mut tmp = PathBuf::new();
    let mut created_file: Option<std::fs::File> = None;
    for attempt in 0..4u8 {
        let (_, uuid) = imsg::messages::random_uuid();
        let suffix = &uuid[..8];
        let tmp_name = format!(".{file_name}.tmp-{}-{suffix}", std::process::id());
        tmp = path.with_file_name(tmp_name);

        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        match opts.open(&tmp) {
            Ok(f) => {
                created_file = Some(f);
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists && attempt < 3 => continue,
            Err(err) => return Err(err),
        }
    }

    let Some(mut file) = created_file else {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "failed to create unique atomic temp file",
        ));
    };

    let write_res: io::Result<()> = (|| {
        use std::io::Write as _;
        file.write_all(bytes)?;
        if durable_fsync {
            file.sync_all()?;
        }
        drop(file);
        std::fs::rename(&tmp, path)?;
        if durable_fsync {
            sync_parent_dir(path);
        }
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    write_res
}

/// Spawn `cmd` with stdin/stdout/stderr redirected to `/dev/null` and wait up to `timeout`,
/// forcefully killing and reaping the child if it exceeds the deadline.
pub(crate) fn run_command_with_timeout(cmd: &mut Command, timeout: Duration) -> io::Result<ExitStatus> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait()? {
            Some(status) => return Ok(status),
            None => {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "subprocess exceeded timeout deadline",
                    ));
                }
                std::thread::sleep(rem.min(Duration::from_millis(5)));
            }
        }
    }
}

fn default_sidebar_width() -> f32 {
    300.0
}

fn default_glass_tint() -> f32 {
    0.35
}

fn default_true() -> bool {
    true
}

/// Persisted UI preferences, layout metrics, pin/mute lists, and unsent drafts.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PersistedUiPrefs {
    #[serde(default)]
    pub window_size: Option<(f32, f32)>,
    #[serde(default = "default_sidebar_width")]
    pub sidebar_width: f32,
    #[serde(default)]
    pub pinned_chat_ids: Vec<String>,
    #[serde(default)]
    pub muted_chat_ids: HashSet<String>,
    #[serde(default)]
    pub appearance: AppearanceMode,
    #[serde(default)]
    pub quality_preset: QualityPreset,
    #[serde(default = "default_glass_tint")]
    pub glass_tint: f32,
    #[serde(default = "default_true")]
    pub send_read_receipts: bool,
    #[serde(default = "default_true")]
    pub notifications_enabled: bool,
    #[serde(default = "default_true")]
    pub show_notification_previews: bool,
    #[serde(default = "default_true")]
    pub auto_sync_icloud: bool,
    #[serde(default)]
    pub drafts: HashMap<String, DraftState>,
}

impl Default for PersistedUiPrefs {
    fn default() -> Self {
        Self {
            window_size: None,
            sidebar_width: default_sidebar_width(),
            pinned_chat_ids: Vec::new(),
            muted_chat_ids: HashSet::new(),
            appearance: AppearanceMode::Auto,
            quality_preset: QualityPreset::Balanced,
            glass_tint: default_glass_tint(),
            send_read_receipts: true,
            notifications_enabled: true,
            show_notification_previews: true,
            auto_sync_icloud: true,
            drafts: HashMap::new(),
        }
    }
}

impl PersistedUiPrefs {
    /// Capture persisted preferences from live [`UiState`].
    pub fn from_ui_state(state: &UiState, window_size: Option<(f32, f32)>) -> Self {
        let non_empty_drafts = state
            .drafts
            .iter()
            .filter(|(_, d)| !d.is_empty() || d.reply_to_guid.is_some() || d.editing_guid.is_some())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        Self {
            window_size,
            sidebar_width: state.sidebar_width.clamp(260.0, 380.0),
            pinned_chat_ids: state.pinned_chat_ids.iter().take(9).cloned().collect(),
            muted_chat_ids: state.muted_chat_ids.clone(),
            appearance: state.appearance,
            quality_preset: state.quality_preset,
            glass_tint: state.glass_tint.clamp(0.0, 1.0),
            send_read_receipts: state.send_read_receipts,
            notifications_enabled: state.notifications_enabled,
            show_notification_previews: state.show_notification_previews,
            auto_sync_icloud: state.auto_sync_icloud,
            drafts: non_empty_drafts,
        }
    }

    /// Hydrate [`UiState`] with loaded preferences.
    pub fn apply_to_ui_state(&self, state: &mut UiState) {
        state.sidebar_width = self.sidebar_width.clamp(260.0, 380.0);
        state.pinned_chat_ids = self.pinned_chat_ids.iter().take(9).cloned().collect();
        state.muted_chat_ids = self.muted_chat_ids.clone();
        state.appearance = self.appearance;
        state.quality_preset = self.quality_preset;
        state.glass_tint = self.glass_tint.clamp(0.0, 1.0);
        state.send_read_receipts = self.send_read_receipts;
        state.notifications_enabled = self.notifications_enabled;
        state.show_notification_previews = self.show_notification_previews;
        state.auto_sync_icloud = self.auto_sync_icloud;
        state.drafts = self.drafts.clone();
    }
}

/// Path to `ui_state.json` inside `state_dir`.
pub fn ui_prefs_path(state_dir: &Path) -> PathBuf {
    state_dir.join(UI_STATE_FILENAME)
}

/// Load `ui_state.json` from `state_dir`, falling back cleanly to defaults if missing or corrupt.
pub fn load_ui_prefs(state_dir: &Path) -> PersistedUiPrefs {
    let path = ui_prefs_path(state_dir);
    match std::fs::read_to_string(&path) {
        Ok(raw) => match serde_json::from_str::<PersistedUiPrefs>(&raw) {
            Ok(mut prefs) => {
                prefs.sidebar_width = prefs.sidebar_width.clamp(260.0, 380.0);
                prefs.glass_tint = prefs.glass_tint.clamp(0.0, 1.0);
                prefs.pinned_chat_ids.truncate(9);
                prefs
            }
            Err(err) => {
                log::warn!("Failed to parse {}: {err}; using defaults", path.display());
                PersistedUiPrefs::default()
            }
        },
        Err(err) if err.kind() == io::ErrorKind::NotFound => PersistedUiPrefs::default(),
        Err(err) => {
            log::warn!("Failed to read {}: {err}; using defaults", path.display());
            PersistedUiPrefs::default()
        }
    }
}

/// Persist `prefs` atomically (`0600`) into `state_dir/ui_state.json`.
pub fn save_ui_prefs(state_dir: &Path, prefs: &PersistedUiPrefs) -> io::Result<()> {
    ensure_dir_0700(state_dir)?;
    let body = serde_json::to_string_pretty(prefs)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    write_atomic_0600(&ui_prefs_path(state_dir), body.as_bytes())
}

/// Wayland desktop notifier using pure-Rust `notify-rust` (`zbus`) with graceful
/// `notify-send` CLI fallback and silent no-op when headless or no DBus session is active.
#[derive(Clone, Debug)]
pub struct DesktopNotifier {
    pub notifications_enabled: bool,
    pub show_notification_previews: bool,
}

impl Default for DesktopNotifier {
    fn default() -> Self {
        Self {
            notifications_enabled: true,
            show_notification_previews: true,
        }
    }
}

impl DesktopNotifier {
    /// Construct a notifier with explicit privacy settings.
    pub fn new(notifications_enabled: bool, show_notification_previews: bool) -> Self {
        Self {
            notifications_enabled,
            show_notification_previews,
        }
    }

    /// Construct a notifier initialized from persisted UI preferences.
    pub fn from_prefs(prefs: &PersistedUiPrefs) -> Self {
        Self {
            notifications_enabled: prefs.notifications_enabled,
            show_notification_previews: prefs.show_notification_previews,
        }
    }

    /// Update live notification toggle and preview-privacy preferences.
    pub fn update_prefs(&mut self, notifications_enabled: bool, show_notification_previews: bool) {
        self.notifications_enabled = notifications_enabled;
        self.show_notification_previews = show_notification_previews;
    }

    /// Format the notification body according to `show_notification_previews`.
    pub fn format_body(&self, preview: &str) -> String {
        if !self.show_notification_previews {
            return "New Message".to_owned();
        }
        let cleaned = preview
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if cleaned.is_empty() {
            return "New Message".to_owned();
        }
        const MAX_CHARS: usize = 160;
        let mut out = String::new();
        for (idx, ch) in cleaned.chars().enumerate() {
            if idx >= MAX_CHARS {
                out.push('…');
                break;
            }
            out.push(ch);
        }
        out
    }

    /// Returns `true` if a user DBus session appears reachable in this environment.
    pub fn has_dbus_session() -> bool {
        if let Ok(addr) = std::env::var("DBUS_SESSION_BUS_ADDRESS") {
            if !addr.trim().is_empty() {
                return true;
            }
        }
        if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR") {
            if !runtime_dir.trim().is_empty() && Path::new(&runtime_dir).join("bus").exists() {
                return true;
            }
        }
        false
    }

    /// Dispatch a silent (no-audio) desktop notification for an incoming message asynchronously
    /// via a bounded background worker so stalled D-Bus / notification daemons never block
    /// the UI thread, APNs loop, or sync daemon.
    ///
    /// Returns `true` if the notification was enqueued for delivery, or `false` if suppressed
    /// by preferences, running in a headless/non-DBus environment, or queue saturated.
    pub fn notify_message(&self, title: &str, preview: &str) -> bool {
        if !self.notifications_enabled {
            return false;
        }
        if !Self::has_dbus_session() {
            log::debug!("DesktopNotifier: no DBus session detected; skipping notification");
            return false;
        }

        let summary = if title.trim().is_empty() {
            "Enclave".to_owned()
        } else {
            title.trim().to_owned()
        };
        let body = self.format_body(preview);
        Self::enqueue_notification(NotifyJob {
            summary,
            body,
            timeout_ms: 5_000,
        })
    }

    /// Dispatch a silent (no-audio) desktop notification for an incoming FaceTime Audio/Video call
    /// asynchronously via the bounded notification worker.
    ///
    /// Returns `true` if the notification was enqueued for delivery, or `false` if suppressed
    /// by preferences, running in a headless/non-DBus environment, or queue saturated.
    pub fn notify_incoming_facetime(&self, caller: &str, is_video: bool) -> bool {
        if !self.notifications_enabled {
            return false;
        }
        if !Self::has_dbus_session() {
            log::debug!("DesktopNotifier: no DBus session detected; skipping FaceTime notification");
            return false;
        }

        let summary = if caller.trim().is_empty() {
            "FaceTime".to_owned()
        } else {
            caller.trim().to_owned()
        };
        let body = if is_video {
            "Incoming FaceTime Video Call".to_owned()
        } else {
            "Incoming FaceTime Audio Call".to_owned()
        };
        Self::enqueue_notification(NotifyJob {
            summary,
            body,
            timeout_ms: 10_000,
        })
    }

    fn enqueue_notification(job: NotifyJob) -> bool {
        static TX: OnceLock<Option<Sender<NotifyJob>>> = OnceLock::new();
        let sender = TX.get_or_init(|| {
            let (tx, rx) = bounded::<NotifyJob>(NOTIFY_QUEUE_CAPACITY);
            let spawned = std::thread::Builder::new()
                .name("enclave-notify".to_owned())
                .spawn(move || {
                    while let Ok(item) = rx.recv() {
                        Self::deliver_notification(&item);
                    }
                });
            spawned.ok().map(|_| tx)
        });
        match sender.as_ref() {
            Some(tx) => match tx.try_send(job) {
                Ok(()) => true,
                Err(err) => {
                    log::debug!("DesktopNotifier queue full or disconnected ({err}); dropping notification");
                    false
                }
            },
            None => false,
        }
    }

    fn deliver_notification(job: &NotifyJob) {
        // Primary: pure-Rust zbus D-Bus notification (no audio hints).
        let zbus_res = notify_rust::Notification::new()
            .appname("Enclave")
            .summary(&job.summary)
            .body(&job.body)
            .timeout(notify_rust::Timeout::Milliseconds(job.timeout_ms))
            .show();

        if let Err(err) = zbus_res {
            log::debug!("notify-rust (zbus) failed ({err}); falling back to notify-send");
            Self::fallback_notify_send(&job.summary, &job.body, job.timeout_ms);
        }
    }

    fn fallback_notify_send(summary: &str, body: &str, timeout_ms: u32) -> bool {
        let mut cmd = Command::new("notify-send");
        cmd.arg("--app-name=Enclave")
            .arg(format!("--expire-time={timeout_ms}"))
            .arg("--")
            .arg(summary)
            .arg(body);
        match run_command_with_timeout(&mut cmd, NOTIFY_SEND_TIMEOUT) {
            Ok(status) => status.success(),
            Err(err) => {
                log::debug!("notify-send unavailable or timed out ({err}); ignoring silently");
                false
            }
        }
    }
}

struct NotifyJob {
    summary: String,
    body: String,
    timeout_ms: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let (_, id) = imsg::messages::random_uuid();
        let dir = std::env::temp_dir().join(format!("enclave-msg-desktop-{name}-{}", &id[..8]));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn ui_prefs_round_trip_and_0600_permissions() {
        let dir = temp_dir("prefs");
        let mut prefs = PersistedUiPrefs {
            window_size: Some((1280.0, 840.0)),
            sidebar_width: 324.0,
            pinned_chat_ids: vec![
                "mailto:alice@example.com".to_owned(),
                "tel:+14085550199".to_owned(),
            ],
            muted_chat_ids: HashSet::from(["mailto:bob@example.com".to_owned()]),
            appearance: AppearanceMode::Dark,
            quality_preset: QualityPreset::Ultra,
            glass_tint: 0.42,
            send_read_receipts: false,
            notifications_enabled: true,
            show_notification_previews: false,
            auto_sync_icloud: true,
            drafts: HashMap::from([(
                "mailto:alice@example.com".to_owned(),
                DraftState {
                    text: "Still typing...".to_owned(),
                    subject: Some("Status".to_owned()),
                    show_subject: true,
                    ..Default::default()
                },
            )]),
        };

        save_ui_prefs(&dir, &prefs).expect("save ui_state.json");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            let file_mode = std::fs::metadata(ui_prefs_path(&dir))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }

        let loaded = load_ui_prefs(&dir);
        assert_eq!(loaded.window_size, Some((1280.0, 840.0)));
        assert_eq!(loaded.sidebar_width, 324.0);
        assert_eq!(loaded.pinned_chat_ids, prefs.pinned_chat_ids);
        assert!(loaded.muted_chat_ids.contains("mailto:bob@example.com"));
        assert_eq!(loaded.appearance, AppearanceMode::Dark);
        assert_eq!(loaded.quality_preset, QualityPreset::Ultra);
        assert!((loaded.glass_tint - 0.42).abs() < 1e-5);
        assert!(!loaded.send_read_receipts);
        assert!(loaded.notifications_enabled);
        assert!(!loaded.show_notification_previews);
        assert_eq!(
            loaded
                .drafts
                .get("mailto:alice@example.com")
                .map(|d| d.text.as_str()),
            Some("Still typing...")
        );

        let mut ui = UiState::new();
        loaded.apply_to_ui_state(&mut ui);
        assert_eq!(ui.sidebar_width, 324.0);
        assert_eq!(ui.appearance, AppearanceMode::Dark);
        assert!(!ui.show_notification_previews);

        // Confirm from_ui_state clamps out-of-range values
        ui.sidebar_width = 900.0;
        prefs = PersistedUiPrefs::from_ui_state(&ui, Some((1180.0, 800.0)));
        assert_eq!(prefs.sidebar_width, 380.0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn desktop_notifier_respects_preview_privacy_and_toggle() {
        let hidden = DesktopNotifier::new(true, false);
        assert_eq!(hidden.format_body("Secret OTP 123456"), "New Message");

        let shown = DesktopNotifier::new(true, true);
        assert_eq!(shown.format_body("  Hello\n  world  "), "Hello world");
        assert_eq!(shown.format_body("   "), "New Message");

        let disabled = DesktopNotifier::new(false, true);
        assert!(!disabled.notify_message("Alice", "Hello"));
    }

    #[test]
    fn write_atomic_0600_concurrent_stress_leaves_valid_0600_file_and_no_temps() {
        let dir = temp_dir("atomic-stress");
        ensure_dir_0700(&dir).unwrap();
        let target = dir.join("state.json");

        let mut handles = Vec::new();
        for tid in 0..6usize {
            let path = target.clone();
            handles.push(std::thread::spawn(move || {
                for iter in 0..40usize {
                    let payload = format!(r#"{{"tid":{tid},"iter":{iter},"pad":"aaaaaaaaaaaa"}}"#);
                    write_atomic_0600(&path, payload.as_bytes()).expect("atomic write");
                }
            }));
        }
        for h in handles {
            h.join().expect("writer finished");
        }

        let final_raw = std::fs::read_to_string(&target).expect("read final state");
        let parsed: serde_json::Value =
            serde_json::from_str(&final_raw).expect("final file must be complete valid JSON");
        assert!(parsed.get("tid").is_some());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // No leftover .tmp- / .tmp. files in directory.
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                name.contains(".tmp-") || name.contains(".tmp.")
            })
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_command_with_timeout_kills_hung_subprocess_and_passes_fast_one() {
        let mut fast = std::process::Command::new("sh");
        fast.args(["-c", "exit 0"]);
        let ok = run_command_with_timeout(&mut fast, Duration::from_secs(2))
            .expect("fast command runs");
        assert!(ok.success());

        let mut hung = std::process::Command::new("sh");
        hung.args(["-c", "sleep 5"]);
        let start = Instant::now();
        let err = run_command_with_timeout(&mut hung, Duration::from_millis(80))
            .expect_err("hung command must time out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}
