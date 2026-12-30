//! Text size and light or dark appearance of the desktop.
//!
//! Both come from `org.freedesktop.portal.Settings` on the session bus, which also reports changes.
//! A desktop whose portal does not have a value is asked through `gsettings` or the files of
//! KDE Plasma. All of it runs on one thread, which sleeps on the bus and writes to
//! `enclave-ui-client` itself, so the window never waits for it.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use zbus::blocking::{connection, Proxy};
use zbus::zvariant::{OwnedValue, Value};

use crate::process::HostEventMsg;

const PORTAL_NAME: &str = "org.freedesktop.portal.Desktop";
const PORTAL_PATH: &str = "/org/freedesktop/portal/desktop";
const PORTAL_IFACE: &str = "org.freedesktop.portal.Settings";
const GNOME_IFACE: &str = "org.gnome.desktop.interface";
const APPEARANCE: &str = "org.freedesktop.appearance";
const TEXT_SCALE_KEY: &str = "text-scaling-factor";
const COLOR_SCHEME_KEY: &str = "color-scheme";

/// Longest wait for one answer, which may have to start the portal first.
const PORTAL_TIMEOUT: Duration = Duration::from_secs(4);
const GSETTINGS_TIMEOUT: Duration = Duration::from_secs(2);
/// Waits before the bus is tried again. After the last one the values stay as they are.
const RECONNECT: [Duration; 4] =
    [Duration::from_secs(2), Duration::from_secs(15), Duration::from_secs(60), Duration::from_secs(300)];
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DesktopSettings {
    pub text_scale: f64,
    pub dark: bool,
}

impl Default for DesktopSettings {
    fn default() -> Self {
        Self { text_scale: 1.0, dark: true }
    }
}

/// Text scale within what the layout supports, and `1.0` for nonsense.
pub fn clamp_text_scale(raw: f64) -> f64 {
    if !raw.is_finite() || raw <= 0.0 {
        return 1.0;
    }
    // Four digits: a slider must not cause an update for the last bit.
    (raw.clamp(0.75, 2.0) * 10_000.0).round() / 10_000.0
}

/// `color-scheme` of the portal: 1 is dark, 2 is light, 0 is no preference.
fn is_dark(color_scheme: u32) -> bool {
    color_scheme != 2
}

#[derive(Default)]
struct HubState {
    desktop: Option<DesktopSettings>,
    compositor_glass: Option<bool>,
    sent: Option<(DesktopSettings, bool)>,
}

/// Joins the settings of the desktop with the state of the compositor glass, and sends a
/// `display_metrics` event when the result changed.
pub struct DisplayMetrics {
    state: Mutex<HubState>,
    force_light: bool,
    send: Box<dyn Fn(&HostEventMsg) + Send + Sync>,
}

impl DisplayMetrics {
    /// `force_light` keeps the light appearance the user asked for on the command line.
    pub fn new(force_light: bool, send: impl Fn(&HostEventMsg) + Send + Sync + 'static) -> Self {
        Self { state: Mutex::default(), force_light, send: Box::new(send) }
    }

    pub fn set_desktop(&self, mut desktop: DesktopSettings) {
        desktop.text_scale = clamp_text_scale(desktop.text_scale);
        desktop.dark &= !self.force_light;
        self.change(|s| s.desktop = Some(desktop));
    }

    pub fn set_compositor_glass(&self, on: bool) {
        self.change(|s| s.compositor_glass = Some(on));
    }

    fn change(&self, f: impl FnOnce(&mut HubState)) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        f(&mut state);
        // Both parts first, so the start needs one event and does not flash.
        let (Some(desktop), Some(glass)) = (state.desktop, state.compositor_glass) else { return };
        if state.sent != Some((desktop, glass)) {
            state.sent = Some((desktop, glass));
            // Sent under the lock, so two threads cannot swap their events.
            (self.send)(&HostEventMsg::DisplayMetrics {
                text_scale: desktop.text_scale,
                dark: desktop.dark,
                compositor_glass: glass,
            });
        }
    }
}

/// Reads the settings and follows them until the process ends.
pub fn watch(metrics: Arc<DisplayMetrics>) {
    let worker = Arc::clone(&metrics);
    let spawned = thread::Builder::new().name("encl-settings".into()).spawn(move || {
        for (attempt, pause) in RECONNECT.iter().enumerate() {
            match follow_portal(&worker) {
                Ok(()) => log::debug!("the settings portal went away"),
                Err(e) => log::debug!("settings portal: {e}"),
            }
            if attempt == 0 {
                // A desktop without the portal still gets its settings once.
                let no_portal = Resolved::default();
                worker.set_desktop(no_portal.or_fallback());
            }
            thread::sleep(*pause);
        }
    });
    if let Err(e) = spawned {
        log::warn!("no settings thread: {e}");
        metrics.set_desktop(DesktopSettings::default());
    }
}

/// Values the portal had an answer for.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Resolved {
    text_scale: Option<f64>,
    dark: Option<bool>,
}

impl Resolved {
    fn or_fallback(self) -> DesktopSettings {
        DesktopSettings {
            text_scale: self.text_scale.or_else(fallback_text_scale).unwrap_or(1.0),
            dark: self.dark.or_else(fallback_dark).unwrap_or(true),
        }
    }

    /// Takes a changed value. Returns `false` for settings that do not matter here.
    fn apply(&mut self, namespace: &str, key: &str, value: &Value<'_>) -> bool {
        match (namespace, key) {
            (GNOME_IFACE, TEXT_SCALE_KEY) => {
                let Some(v) = as_f64(value) else { return false };
                self.text_scale = Some(v);
            }
            (APPEARANCE, COLOR_SCHEME_KEY) => {
                let Some(v) = as_u32(value) else { return false };
                self.dark = Some(is_dark(v));
            }
            _ => return false,
        }
        true
    }
}

/// The old `Read` method wraps the value in a second variant.
fn unwrap_variant<'a>(mut v: &'a Value<'a>) -> &'a Value<'a> {
    while let Value::Value(inner) = v {
        v = inner;
    }
    v
}

fn as_f64(v: &Value<'_>) -> Option<f64> {
    match unwrap_variant(v) {
        Value::F64(f) => Some(*f),
        _ => None,
    }
}

fn as_u32(v: &Value<'_>) -> Option<u32> {
    match unwrap_variant(v) {
        Value::U32(n) => Some(*n),
        _ => None,
    }
}

fn read_setting(portal: &Proxy<'_>, namespace: &str, key: &str) -> Option<OwnedValue> {
    let args = (namespace, key);
    portal.call("ReadOne", &args).or_else(|_| portal.call("Read", &args)).ok()
}

/// Returns when the connection to the bus is gone.
fn follow_portal(metrics: &DisplayMetrics) -> zbus::Result<()> {
    let bus = connection::Builder::session()?.method_timeout(PORTAL_TIMEOUT).build()?;
    let portal = Proxy::new(&bus, PORTAL_NAME, PORTAL_PATH, PORTAL_IFACE)?;
    // Listen before reading, so no change falls in between.
    let changes = portal.receive_signal("SettingChanged")?;
    let mut now = Resolved::default();
    for (namespace, key) in [(GNOME_IFACE, TEXT_SCALE_KEY), (APPEARANCE, COLOR_SCHEME_KEY)] {
        if let Some(v) = read_setting(&portal, namespace, key) {
            now.apply(namespace, key, &v);
        }
    }
    metrics.set_desktop(now.or_fallback());
    for change in changes {
        let body = change.body();
        let Ok((namespace, key, value)) = body.deserialize::<(&str, &str, Value<'_>)>() else { continue };
        // Plasma reports its own groups. The font settings behind the fallback may be among them.
        if now.apply(namespace, key, &value) || namespace.starts_with("org.kde.") {
            metrics.set_desktop(now.or_fallback());
        }
    }
    Ok(())
}

fn on_kde() -> bool {
    std::env::var("XDG_CURRENT_DESKTOP").is_ok_and(|v| v.split(':').any(|d| d.eq_ignore_ascii_case("KDE")))
}

fn fallback_text_scale() -> Option<f64> {
    let kde = || kde_config("kcmfonts").as_deref().and_then(kde_text_scale);
    let gnome = || gsettings(TEXT_SCALE_KEY).and_then(|v| v.parse::<f64>().ok());
    // `gsettings` always answers where its schema is installed, so Plasma goes first on Plasma.
    if on_kde() { kde().or_else(gnome) } else { gnome().or_else(kde) }
}

fn fallback_dark() -> Option<bool> {
    let kde = || kde_config("kdeglobals").as_deref().and_then(kde_dark);
    let gnome = || match gsettings(COLOR_SCHEME_KEY)?.as_str() {
        "prefer-dark" => Some(true),
        "prefer-light" => Some(false),
        _ => None,
    };
    if on_kde() { kde().or_else(gnome) } else { gnome().or_else(kde) }
}

/// One key of the GNOME interface settings, without quotes.
fn gsettings(key: &str) -> Option<String> {
    let mut child = Command::new("gsettings")
        .args(["get", GNOME_IFACE, key])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + GSETTINGS_TIMEOUT;
    let ok = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.success(),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
        }
    };
    if !ok {
        return None;
    }
    let mut out = String::new();
    child.stdout.take()?.take(256).read_to_string(&mut out).ok()?;
    let out = out.trim().trim_matches('\'');
    (!out.is_empty()).then(|| out.to_owned())
}

fn kde_config(file: &str) -> Option<String> {
    let dir = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| Path::new(&h).join(".config")))?;
    let mut text = String::new();
    std::fs::File::open(dir.join(format!("{file}rc")))
        .or_else(|_| std::fs::File::open(dir.join(file)))
        .ok()?
        .take(MAX_CONFIG_BYTES)
        .read_to_string(&mut text)
        .ok()?;
    Some(text)
}

fn ini_value<'a>(text: &'a str, group: &str, key: &str) -> Option<&'a str> {
    let mut inside = false;
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            inside = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) == Some(group);
        } else if inside {
            if let Some((k, v)) = line.split_once('=') {
                if k.trim() == key {
                    return Some(v.trim());
                }
            }
        }
    }
    None
}

/// Plasma stores the text size as the resolution fonts are made for, 96 being normal.
fn kde_text_scale(kcmfonts: &str) -> Option<f64> {
    let dpi: f64 = ini_value(kcmfonts, "General", "forceFontDPI")?.parse().ok()?;
    (dpi > 0.0).then(|| dpi / 96.0)
}

/// Dark if the background of windows is.
fn kde_dark(kdeglobals: &str) -> Option<bool> {
    let rgb: Vec<f32> = ini_value(kdeglobals, "Colors:Window", "BackgroundNormal")?
        .split(',')
        .map(|c| c.trim().parse().ok())
        .collect::<Option<_>>()?;
    let [r, g, b, ..] = rgb[..] else { return None };
    Some(0.299 * r + 0.587 * g + 0.114 * b < 128.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recorder(force_light: bool) -> (DisplayMetrics, Arc<Mutex<Vec<String>>>) {
        let log: Arc<Mutex<Vec<String>>> = Arc::default();
        let l = Arc::clone(&log);
        let hub = DisplayMetrics::new(force_light, move |ev| {
            l.lock().unwrap().push(serde_json::to_string(ev).expect("json"));
        });
        (hub, log)
    }

    #[test]
    fn metrics_are_sent_once_complete_and_then_on_change() {
        let (hub, log) = recorder(false);
        hub.set_compositor_glass(true);
        assert!(log.lock().unwrap().is_empty(), "waits for the desktop");
        hub.set_desktop(DesktopSettings::default());
        assert_eq!(
            log.lock().unwrap().as_slice(),
            [r#"{"type":"display_metrics","text_scale":1.0,"dark":true,"compositor_glass":true}"#]
        );
        hub.set_desktop(DesktopSettings::default());
        hub.set_compositor_glass(true);
        hub.set_desktop(DesktopSettings { text_scale: f64::NAN, dark: true });
        assert_eq!(log.lock().unwrap().len(), 1, "nothing changed");
        hub.set_desktop(DesktopSettings { text_scale: 7.0, dark: false });
        hub.set_compositor_glass(false);
        assert_eq!(
            log.lock().unwrap()[1..],
            [
                r#"{"type":"display_metrics","text_scale":2.0,"dark":false,"compositor_glass":true}"#,
                r#"{"type":"display_metrics","text_scale":2.0,"dark":false,"compositor_glass":false}"#,
            ]
        );
    }

    #[test]
    fn light_from_the_command_line_wins() {
        let (hub, log) = recorder(true);
        hub.set_desktop(DesktopSettings { text_scale: 1.25, dark: true });
        hub.set_compositor_glass(false);
        assert_eq!(
            log.lock().unwrap().as_slice(),
            [r#"{"type":"display_metrics","text_scale":1.25,"dark":false,"compositor_glass":false}"#]
        );
    }

    #[test]
    fn text_scale_is_clamped() {
        for (raw, want) in [
            (1.0, 1.0),
            (0.1, 0.75),
            (0.75, 0.75),
            (1.25, 1.25),
            (2.0, 2.0),
            (9.0, 2.0),
            (0.0, 1.0),
            (-1.0, 1.0),
            (f64::NAN, 1.0),
            (f64::INFINITY, 1.0),
            (1.100_000_023_8, 1.1),
        ] {
            assert_eq!(clamp_text_scale(raw), want, "{raw}");
        }
    }

    #[test]
    fn portal_values_are_understood_wrapped_or_not() {
        let mut r = Resolved::default();
        assert!(r.apply(GNOME_IFACE, TEXT_SCALE_KEY, &Value::F64(1.5)));
        let wrapped = Value::Value(Box::new(Value::Value(Box::new(Value::U32(2)))));
        assert!(r.apply(APPEARANCE, COLOR_SCHEME_KEY, &wrapped));
        assert_eq!(r, Resolved { text_scale: Some(1.5), dark: Some(false) });
        for (scheme, dark) in [(0, true), (1, true), (2, false), (9, true)] {
            r.apply(APPEARANCE, COLOR_SCHEME_KEY, &Value::U32(scheme));
            assert_eq!(r.dark, Some(dark), "{scheme}");
        }
        // Other settings and wrong types change nothing.
        let before = r;
        assert!(!r.apply(APPEARANCE, "accent-color", &Value::U32(2)));
        assert!(!r.apply(APPEARANCE, COLOR_SCHEME_KEY, &Value::from("dark")));
        assert!(!r.apply(GNOME_IFACE, TEXT_SCALE_KEY, &Value::U32(2)));
        assert_eq!(r, before);
    }

    #[test]
    fn plasma_files_are_read() {
        let fonts = "[Other]\nforceFontDPI=1\n\n[General]\nforceFontDPI=120\n";
        assert_eq!(kde_text_scale(fonts), Some(1.25));
        assert_eq!(kde_text_scale("[General]\nforceFontDPI=0\n"), None);
        assert_eq!(kde_text_scale(""), None);
        let globals = |rgb: &str| {
            format!("[Colors:View]\nBackgroundNormal=255,255,255\n[Colors:Window]\nBackgroundNormal={rgb}\n")
        };
        assert_eq!(kde_dark(&globals("32,35,38")), Some(true));
        assert_eq!(kde_dark(&globals("239,240,241")), Some(false));
        assert_eq!(kde_dark(&globals("oops")), None);
    }
}
