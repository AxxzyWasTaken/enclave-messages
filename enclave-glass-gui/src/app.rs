use std::fs::File;
use std::io::BufWriter;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use enclave_glass_host::DecodedEnclScene;
use image::codecs::png::PngEncoder;
use image::{ExtendedColorType, ImageEncoder};
use rust_glass::headless::Headless;
use rust_glass::input::Key;
use rust_glass::prelude::{App, Color, Context, Corner, FrameInfo, Id, Order, Rect, TextStyle, Vec2};

use crate::chrome::{is_control, ChromeCommand, ChromeInput, WindowChrome};
use crate::compositor_glass::{CompositorGlass, GlassLayout};
use crate::desktop_settings::DisplayMetrics;
use crate::ime::ImeTracker;
use crate::media::MediaLibrary;
use crate::notify::FocusLock;
use crate::power::{redraw_wait, ActivityTracker, Heartbeat, WindowActivity, HIDDEN_TICK, TICK};
use crate::process::{HostControlCmd, HostEventMsg, UiClientBridge};
use crate::renderer::SceneRenderer;
use crate::voice_recorder::VoiceRecorder;

/// Live Wayland + Vulkan `rust_glass::App` driving `enclave-ui-client --host-stdio`.
pub struct EnclaveGuiApp {
    bridge: Arc<UiClientBridge>,
    last_size: (u32, u32),
    /// Connected to the daemon, not a demo or a screenshot.
    live: bool,
    last_record_tick: Instant,
    renderer: SceneRenderer,
    voice_recorder: VoiceRecorder,
    focus: Option<bool>,
    focus_lock: Option<FocusLock>,
    chrome: WindowChrome,
    ime: ImeTracker,
    ime_area: Option<Rect>,
    glass: CompositorGlass,
    /// Compositor glass as last reported.
    glass_reported: Option<bool>,
    /// Missing in a screenshot, which does not follow the desktop.
    metrics: Option<Arc<DisplayMetrics>>,
    tracker: ActivityTracker,
    heartbeat: Option<Heartbeat>,
    /// True after clicking/scrubbing an inline video until the user clicks outside or types.
    video_focused: bool,
}

impl EnclaveGuiApp {
    pub fn new(bridge: Arc<UiClientBridge>, initial_size: (u32, u32), poll_live: bool) -> Self {
        let media = bridge.media_dirs().and_then(|dirs| {
            MediaLibrary::new(dirs).map_err(|e| eprintln!("enclave-glass-gui: no pictures: {e}")).ok()
        });
        let focus_lock = bridge.runtime_dir().map(FocusLock::new);
        let recordings_dir = bridge.state_dir().map(|d| d.join("recordings"));
        Self {
            bridge,
            last_size: initial_size,
            live: poll_live,
            last_record_tick: Instant::now(),
            renderer: SceneRenderer::with_media(media),
            voice_recorder: VoiceRecorder::new(recordings_dir),
            focus: None,
            focus_lock,
            chrome: WindowChrome::default(),
            ime: ImeTracker::default(),
            ime_area: None,
            glass: CompositorGlass::off(),
            glass_reported: None,
            metrics: None,
            tracker: ActivityTracker::default(),
            heartbeat: None,
            video_focused: false,
        }
    }

    /// Follow the desktop: glass drawn by the compositor, text size and appearance.
    pub fn with_desktop(mut self, glass: CompositorGlass, metrics: Arc<DisplayMetrics>) -> Self {
        self.glass = glass;
        self.metrics = Some(metrics);
        self
    }

    fn pictures_loading(&self) -> bool {
        self.renderer.media().is_some_and(MediaLibrary::is_loading)
    }

    /// Polls the daemon through `enclave-ui-client`, and notices a glass plugin that comes or goes.
    /// Runs beside the window, which is only woken when there is something to draw.
    fn start_heartbeat(&mut self, ctx: &Context) {
        if !self.live || self.heartbeat.is_some() {
            return;
        }
        let ui = Arc::downgrade(&self.bridge);
        let waker = ctx.waker();
        let sink = self.glass.sink();
        let mut glass_was = self.glass.alive();
        let started = Heartbeat::start(TICK, move || {
            if let Some(ui) = ui.upgrade() {
                ui.send_event(&HostEventMsg::Tick);
            }
            let glass_is = sink.as_ref().is_some_and(|s| s.is_plugin_alive());
            if glass_is != glass_was {
                glass_was = glass_is;
                if let Some(w) = &waker {
                    w.wake();
                }
            }
        });
        match started {
            Ok(h) => self.heartbeat = Some(h),
            Err(e) => eprintln!("enclave-glass-gui: no updates from the daemon: {e}"),
        }
    }

    /// Everything that must end before the window does.
    fn prepare_close(&mut self, ctx: &mut Context) {
        self.heartbeat = None;
        self.video_focused = false;
        self.renderer.stop_video(Some(ctx));
        self.renderer.stop_audio();
        self.voice_recorder.cancel();
        self.glass.clear();
        self.bridge.send_event(&HostEventMsg::Quit);
    }

    /// Runs the window controls. Returns `true` if they took the press of this frame.
    fn update_chrome(&mut self, ctx: &mut Context, scene: Option<&DecodedEnclScene>, lost_focus: bool) -> bool {
        let input = ChromeInput {
            pointer: ctx.input.pointer,
            pressed: ctx.input.pressed,
            // The toolkit reports a release when the focus goes. That is not a click.
            released: ctx.input.released && !lost_focus,
            down: ctx.input.down,
            double_clicked: ctx.input.double_clicked,
            size: ctx.screen.size(),
            resizable: !ctx.window.maximized && !ctx.window.fullscreen,
        };
        let out = self.chrome.update(input, |p| scene.is_some_and(|s| is_control(s, p)));
        if let Some(cursor) = out.cursor {
            ctx.cursor = cursor;
        }
        match out.command {
            Some(ChromeCommand::Close) => {
                self.prepare_close(ctx);
                ctx.close_window();
            }
            Some(ChromeCommand::Minimize) => {
                self.tracker.minimized(Instant::now());
                self.renderer.pause_video();
                ctx.minimize_window();
            }
            Some(ChromeCommand::ToggleMaximize) => ctx.toggle_maximized(),
            Some(ChromeCommand::Move) => ctx.move_window(),
            Some(ChromeCommand::Resize(edge)) => ctx.resize_window(edge),
            None => {}
        }
        out.captured
    }

    /// Hands the docked panes of `scene` to the compositor if it can draw them.
    fn update_glass(&mut self, ctx: &mut Context, scene: Option<&DecodedEnclScene>) {
        let available = self.glass.alive() && ctx.window.transparency;
        if self.glass_reported != Some(available) {
            self.glass_reported = Some(available);
            if let Some(metrics) = &self.metrics {
                metrics.set_compositor_glass(available);
            }
        }
        let scene = scene.filter(|s| available && s.header.tahoe_glass);
        let wanted = scene.map(GlassLayout::of).unwrap_or_default();
        let light = scene.is_some_and(|s| !s.header.dark);
        let size = ctx.screen.size();
        self.renderer.set_compositor_glass(self.glass.sync([size.x, size.y], &wanted, light));
        ctx.transparent = scene.is_some();
        ctx.clear_color = if scene.is_some() { Color::TRANSPARENT } else { Color::gray(0.85) };
    }
}

fn map_key_name(key: Key) -> Option<String> {
    match key {
        Key::Enter => Some("Enter".into()),
        Key::Escape => Some("Escape".into()),
        Key::Tab => Some("Tab".into()),
        Key::Backspace => Some("Backspace".into()),
        Key::Delete => Some("Delete".into()),
        Key::Up => Some("Up".into()),
        Key::Down => Some("Down".into()),
        Key::Left => Some("Left".into()),
        Key::Right => Some("Right".into()),
        Key::Home => Some("Home".into()),
        Key::End => Some("End".into()),
        Key::PageUp => Some("PageUp".into()),
        Key::PageDown => Some("PageDown".into()),
        Key::Space => Some(" ".into()),
        Key::Char(c) => Some(c.to_string()),
    }
}

/// Most text accepted from one paste.
const MAX_INPUT_BYTES: usize = 16 * 1024;

/// Keep line breaks, turn tabs into spaces, drop other control characters.
fn sanitize_input_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_INPUT_BYTES));
    for c in raw.replace("\r\n", "\n").chars() {
        let c = match c {
            '\t' => ' ',
            '\r' => '\n',
            c => c,
        };
        if c.is_control() && c != '\n' {
            continue;
        }
        if out.len() + c.len_utf8() > MAX_INPUT_BYTES {
            break;
        }
        out.push(c);
    }
    out
}

impl App for EnclaveGuiApp {
    fn setup(&mut self, ctx: &mut Context) {
        self.bridge.set_waker(ctx.waker());
        self.renderer.set_waker(ctx.waker());
        self.start_heartbeat(ctx);
    }

    fn update(&mut self, ctx: &mut Context, _info: &FrameInfo) {
        // 1. Viewport resize sync
        let sz = ctx.screen.size();
        let w = sz.x.round().max(1.0) as u32;
        let h = sz.y.round().max(1.0) as u32;
        if (w, h) != self.last_size {
            self.last_size = (w, h);
            self.bridge.send_event(&HostEventMsg::Resize {
                w: f64::from(w),
                h: f64::from(h),
            });
        }

        // Messages are marked read, and notifications held back, only while the window is in use.
        // A screenshot does neither.
        let lost_focus = self.focus == Some(true) && !ctx.input.focused;
        let focus_changed = self.focus != Some(ctx.input.focused);
        self.focus = Some(ctx.input.focused);
        if self.live && focus_changed {
            if let Some(lock) = self.focus_lock.as_mut() {
                lock.set(ctx.input.focused);
            }
            self.bridge.send_event(&HostEventMsg::Focus { focused: ctx.input.focused });
        }

        let used = ctx.input.delta != Vec2::ZERO || ctx.input.pressed || ctx.input.secondary_clicked;
        let activity = self.tracker.frame(Instant::now(), ctx.input.focused, used);
        self.renderer.set_activity(activity);

        // 2. Window controls, pointer clicks, waveform/video drag-scrubbing & scroll wheel
        let scene = self.bridge.latest_scene();
        let captured = self.update_chrome(ctx, scene.as_deref(), lost_focus);
        if ctx.input.pressed && !captured {
            if let Some(p) = ctx.input.pointer {
                if self.renderer.handle_media_click(p.x, p.y, ctx) {
                    self.video_focused = self.renderer.has_active_video();
                } else {
                    self.video_focused = false;
                    self.bridge.send_event(&HostEventMsg::Click {
                        x: f64::from(p.x),
                        y: f64::from(p.y),
                        button: 0,
                    });
                }
            }
        }
        self.renderer.handle_media_pointer(ctx);
        if !self.renderer.has_active_video() {
            self.video_focused = false;
        }
        if let Some(attachment_name) = self.renderer.take_audio_played() {
            self.bridge.send_event(&HostEventMsg::AudioPlayed { attachment_name });
        }
        if ctx.input.secondary_clicked {
            if let Some(p) = ctx.input.pointer {
                self.bridge.send_event(&HostEventMsg::Click {
                    x: f64::from(p.x),
                    y: f64::from(p.y),
                    button: 2,
                });
            }
        }
        if ctx.input.scroll.x.abs() > 0.01 || ctx.input.scroll.y.abs() > 0.01 {
            let p = ctx.input.pointer.unwrap_or_default();
            self.bridge.send_event(&HostEventMsg::Scroll {
                x: f64::from(p.x),
                y: f64::from(p.y),
                dx: f64::from(ctx.input.scroll.x) / 28.0,
                dy: f64::from(ctx.input.scroll.y) / 28.0,
            });
        }

        // 3. Keyboard shortcuts & editing keys
        if !ctx.input.text.is_empty() || self.ime.composing() {
            self.video_focused = false;
        }
        let keys = ctx.input.keys.clone();
        let mut paste_image_triggered = false;
        for (key, mods) in &keys {
            let ctrl = mods.ctrl || mods.command;
            let alt = mods.alt;
            let shift = mods.shift;
            if !ctrl
                && !alt
                && !self.ime.composing()
                && matches!(key, Key::Left | Key::Right)
                && self.renderer.has_active_video()
                && (shift || self.video_focused)
            {
                let delta = if matches!(key, Key::Left) { -5.0 } else { 5.0 };
                if self.renderer.seek_video_relative(delta, ctx) {
                    continue;
                }
            }
            if ctrl && !alt && !shift && matches!(key, Key::Char('v' | 'V')) && ctx.input.text.is_empty() {
                paste_image_triggered = true;
                continue;
            }
            // Plain printable characters are delivered via `ctx.input.text`; skip unmodified Char/Space here.
            if matches!(key, Key::Char(_) | Key::Space) && !ctrl && !alt {
                continue;
            }
            if let Some(name) = map_key_name(*key) {
                self.bridge.send_event(&HostEventMsg::Key {
                    key: name,
                    ctrl,
                    alt,
                    shift,
                });
            }
        }

        // 4. Typed and pasted text, and text an input method is composing. The toolkit sends no text
        // for Ctrl chords, but a paste arrives while Ctrl is still held.
        let (preedit, focused) = (ctx.input.preedit.clone(), ctx.input.focused);
        if let Some(ended) = self.ime.before_text(preedit.as_ref(), !ctx.input.text.is_empty(), focused) {
            self.bridge.send_event(&ended);
        }
        if !ctx.input.text.is_empty() && !ctx.input.modifiers.alt {
            let s = sanitize_input_text(&ctx.input.text);
            if !s.is_empty() {
                self.bridge.send_event(&HostEventMsg::Text { s });
            }
        }

        if let Some(changed) = self.ime.after_text(preedit.as_ref(), focused) {
            self.bridge.send_event(&changed);
        }
        if paste_image_triggered {
            self.bridge.try_paste_clipboard_image();
        }

        // 5. Voice recorder control commands & periodic recording elapsed ticks
        for cmd in self.bridge.drain_control_cmds() {
            match cmd {
                HostControlCmd::StartVoiceRecord => {
                    self.video_focused = false;
                    self.renderer.stop_video(Some(ctx));
                    self.renderer.stop_audio();
                    match self.voice_recorder.start() {
                        Ok(()) => {
                            self.last_record_tick = Instant::now();
                            self.bridge.send_event(&HostEventMsg::VoiceRecordTick { elapsed_ms: 0 });
                        }
                        Err(reason) => {
                            self.bridge.send_event(&HostEventMsg::VoiceRecordError { reason });
                        }
                    }
                }
                HostControlCmd::StopVoiceRecord => match self.voice_recorder.stop() {
                    Ok(rec) => {
                        self.bridge.send_event(&HostEventMsg::VoiceRecorded {
                            path: rec.path.to_string_lossy().into_owned(),
                            duration_ms: rec.duration_ms,
                            peaks: rec.peaks,
                        });
                    }
                    Err(reason) => {
                        self.bridge.send_event(&HostEventMsg::VoiceRecordError { reason });
                    }
                },
                HostControlCmd::CancelVoiceRecord => {
                    self.voice_recorder.cancel();
                }
            }
        }
        if self.voice_recorder.is_recording() {
            if let Some(reason) = self.voice_recorder.poll_error() {
                self.bridge.send_event(&HostEventMsg::VoiceRecordError { reason });
            } else if let Some(elapsed_ms) = self.voice_recorder.elapsed_ms() {
                if self.last_record_tick.elapsed() >= Duration::from_millis(200) {
                    self.last_record_tick = Instant::now();
                    self.bridge.send_event(&HostEventMsg::VoiceRecordTick { elapsed_ms });
                }
                if let Some(wait) = redraw_wait(activity, Duration::from_millis(120)) {
                    ctx.request_repaint_after(wait);
                }
            }
        }

        // 6. Render latest ENCL v1 scene
        self.update_glass(ctx, scene.as_deref());
        if let Some(scene) = scene {
            self.renderer.render(ctx, &scene);
            // A frame without a caret must not end a composition.
            let caret = self.renderer.caret_rect();
            if caret.is_some() || !self.ime.composing() {
                self.ime_area = caret;
            }
            ctx.ime_area = self.ime_area;
        } else {
            let screen = ctx.screen;
            let msg = self
                .bridge
                .last_error()
                .unwrap_or_else(|| "Starting Enclave UI...".into());
            let layout = ctx.text.layout(&msg, &TextStyle::new(15.0));
            let layer = ctx.layer(Id::new("encl_loading"), Order::Content);
            let mut p = ctx.painter(layer, screen);
            p.fill(screen, Corner::Radius(0.0), Color::rgba(0.06, 0.08, 0.13, 1.0));
            p.text(
                rust_glass::prelude::vec2(24.0, 60.0),
                &layout,
                Color::rgba(0.85, 0.88, 0.94, 1.0),
            );
            ctx.theme.dark = true;
        }
        let (dark, focused, maximized) = (ctx.theme.dark, ctx.input.focused, ctx.window.maximized);
        self.chrome.draw(ctx, dark, focused, maximized);

        // A press on the minimize button counts from this frame on.
        if let Some(heartbeat) = &self.heartbeat {
            let hidden = activity == WindowActivity::Hidden || self.tracker.is_minimized();
            heartbeat.set_interval(if hidden { HIDDEN_TICK } else { TICK });
        }
    }

    fn file_dropped(&mut self, _ctx: &mut Context, path: &Path) {
        self.bridge.send_attach_file(path);
    }

    fn close_requested(&mut self, ctx: &mut Context) -> bool {
        self.prepare_close(ctx);
        true
    }
}

/// Render a headless Vulkan PNG screenshot of the live `enclave-ui-client --host-stdio` frame.
pub fn run_headless_screenshot(
    bridge: Arc<UiClientBridge>,
    width: u32,
    height: u32,
    events: Option<&Path>,
    out_path: &Path,
) -> Result<(), String> {
    let _first = bridge.wait_for_first_scene(Duration::from_secs(5))?;
    if let Some(path) = events {
        bridge.replay_events(path)?;
    }
    let mut headless = Headless::new(width, height, 1.0)?;
    let mut app = EnclaveGuiApp::new(Arc::clone(&bridge), (width, height), false);
    headless.step(&mut app, 1.0 / 60.0, &[]);
    headless.settle(&mut app, 0.25);
    let deadline = Instant::now() + Duration::from_secs(5);
    while app.pictures_loading() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
        headless.step(&mut app, 1.0 / 60.0, &[]);
    }
    headless.settle(&mut app, 0.05);

    let pixels = headless.pixels();
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| "screenshot pixel buffer overflow".to_string())?;
    if pixels.len() != expected {
        return Err(format!(
            "unexpected headless RGBA buffer size: got {}, expected {expected}",
            pixels.len()
        ));
    }

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
    }
    let file = File::create(out_path)
        .map_err(|e| format!("failed to create {}: {e}", out_path.display()))?;
    let writer = BufWriter::new(file);
    let encoder = PngEncoder::new(writer);
    encoder
        .write_image(&pixels, width, height, ExtendedColorType::Rgba8)
        .map_err(|e| format!("failed to encode PNG {}: {e}", out_path.display()))?;

    bridge.shutdown();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gpu_test::GpuTest;
    use crate::media::MediaDirs;
    use enclave_glass_host::{
        EnclAlign, EnclDrawCmd, EnclHeader, EnclIcon, EnclImageSource, EnclWeight, GlassPanelCmd, RectF32,
        ENCL_SCHEMA_VERSION, FLAG_DARK, FLAG_TAHOE_GLASS,
    };

    #[test]
    fn pasted_text_keeps_lines_and_is_bounded() {
        assert_eq!(sanitize_input_text("a\tb\r\nc\rd\u{7}\u{1b}"), "a b\nc\nd");
        let long = sanitize_input_text(&"é".repeat(MAX_INPUT_BYTES));
        assert_eq!(long.len(), MAX_INPUT_BYTES);
    }

    struct StaticSceneApp(DecodedEnclScene, SceneRenderer);

    impl App for StaticSceneApp {
        fn update(&mut self, ctx: &mut Context, _info: &FrameInfo) {
            self.1.render(ctx, &self.0);
        }
    }

    #[test]
    fn headless_renders_all_18_encl_opcodes_to_nonempty_rgba() {
        let scene = DecodedEnclScene {
            header: EnclHeader {
                version: ENCL_SCHEMA_VERSION,
                flags: FLAG_DARK | FLAG_TAHOE_GLASS,
                dark: true,
                tahoe_glass: true,
                viewport_w_tenths: 6400,
                viewport_h_tenths: 4000,
                glass_pass_count: 1,
                command_count: 20,
            },
            commands: vec![
                EnclDrawCmd::BackdropGradient {
                    rect: RectF32 { x: 0.0, y: 0.0, w: 640.0, h: 400.0 },
                    top_rgba8: 0x0E1B38FF,
                    bottom_rgba8: 0x091020FF,
                },
                EnclDrawCmd::GlassPanel(GlassPanelCmd {
                    rect: RectF32 { x: 16.0, y: 16.0, w: 200.0, h: 368.0 },
                    corner_radius: 20.0,
                    corner_power: 2.83,
                    refraction: 17.0,
                    depth: 13.0,
                    dispersion: 0.1,
                    blur_radius: 4.2,
                    saturation: 1.45,
                    rim_strength: 0.75,
                    shadow_opacity: 0.16,
                    tint_rgba8: 0x16223840,
                    layer_z: 1,
                }),
                EnclDrawCmd::FlatPanel {
                    rect: RectF32 { x: 24.0, y: 24.0, w: 184.0, h: 30.0 },
                    corner_radius: 12.0,
                    fill_rgba8: 0x0A84FFFF,
                    stroke_rgba8: 0xFFFFFF30,
                    stroke_width: 1.0,
                    layer_z: 2,
                },
                EnclDrawCmd::MessageBubble {
                    rect: RectF32 { x: 240.0, y: 40.0, w: 240.0, h: 44.0 },
                    top_left: 18.0,
                    top_right: 18.0,
                    bottom_left: 18.0,
                    bottom_right: 6.0,
                    has_tail: true,
                    dashed_stroke: true,
                    grad_top_rgba8: 0x0A84FFFF,
                    grad_bottom_rgba8: 0x0066E5FF,
                    stroke_rgba8: 0x66B2FFFF,
                    dash_len: 5.0,
                    dash_gap: 4.0,
                    dissolve_alpha: 1.0,
                },
                EnclDrawCmd::PhotoCard {
                    rect: RectF32 { x: 240.0, y: 96.0, w: 120.0, h: 80.0 },
                    rotation_deg: 0.0,
                    corner_radius: 12.0,
                    z_order: 1,
                },
                EnclDrawCmd::AudioCard {
                    rect: RectF32 { x: 240.0, y: 186.0, w: 240.0, h: 52.0 },
                    bar_count: 16,
                    kept: true,
                    transcript_expanded: false,
                    fill_rgba8: 0x1E3A5FFF,
                },
                EnclDrawCmd::AudioSource {
                    source: EnclImageSource::Attachments,
                    name: "voice.caf".into(),
                    rect: RectF32 { x: 240.0, y: 186.0, w: 240.0, h: 52.0 },
                    duration_ms: 4200,
                },
                EnclDrawCmd::PollCard {
                    rect: RectF32 { x: 240.0, y: 248.0, w: 240.0, h: 110.0 },
                    option_count: 2,
                    total_votes: 4,
                    fill_rgba8: 0x182230E0,
                    accent_rgba8: 0x0A84FFFF,
                },
                EnclDrawCmd::Avatar {
                    rect: RectF32 { x: 30.0, y: 76.0, w: 40.0, h: 40.0 },
                    grad_top_rgba8: 0x5AC8FAFF,
                    grad_bottom_rgba8: 0x007AFFFF,
                    has_unread_dot: true,
                    has_typing_badge: true,
                },
                EnclDrawCmd::TapbackBadge {
                    rect: RectF32 { x: 452.0, y: 30.0, w: 26.0, h: 26.0 },
                    count: 2,
                    is_mine: true,
                    fill_rgba8: 0x0A84FFFF,
                    cutout_pt: 2.0,
                },
                EnclDrawCmd::Scrim {
                    rect: RectF32 { x: 0.0, y: 0.0, w: 10.0, h: 10.0 },
                    color_rgba8: 0x00000020,
                    layer_z: 5,
                },
                EnclDrawCmd::DividerLine {
                    x0: 24.0,
                    y0: 132.0,
                    x1: 204.0,
                    y1: 132.0,
                    thickness: 1.0,
                    color_rgba8: 0xFFFFFF24,
                },
                EnclDrawCmd::TextRun {
                    x: 254.0,
                    y: 52.0,
                    max_w: 212.0,
                    font_pt: 14.0,
                    bold: false,
                    color_rgba8: 0xFFFFFFFF,
                    text: "Hello Enclave Stage 3!".into(),
                },
                EnclDrawCmd::PushClip {
                    rect: RectF32 { x: 500.0, y: 40.0, w: 100.0, h: 100.0 },
                    feather_top: 0.0,
                    feather_bottom: 0.0,
                },
                // Far larger than its clip: nothing outside may change.
                EnclDrawCmd::FlatPanel {
                    rect: RectF32 { x: 490.0, y: 20.0, w: 140.0, h: 360.0 },
                    corner_radius: 0.0,
                    fill_rgba8: 0xFF0000FF,
                    stroke_rgba8: 0,
                    stroke_width: 0.0,
                    layer_z: 2,
                },
                EnclDrawCmd::Artwork {
                    rect: RectF32 { x: 510.0, y: 80.0, w: 80.0, h: 50.0 },
                    rotation_deg: 4.0,
                    corner_radius: 8.0,
                    style: 1,
                },
                EnclDrawCmd::PopClip,
                EnclDrawCmd::Icon { cx: 550.0, cy: 200.0, size: 40.0, icon: EnclIcon::SendArrow, color_rgba8: 0x00FF00FF },
                EnclDrawCmd::StyledText {
                    x: 500.0,
                    y: 240.0,
                    box_w: 100.0,
                    font_pt: 24.0,
                    weight: EnclWeight::Bold,
                    align: EnclAlign::Center,
                    ellipsis: true,
                    caret: true,
                    color_rgba8: 0xFFFF00FF,
                    text: "Much too long for this box".into(),
                },
                EnclDrawCmd::Image {
                    source: EnclImageSource::Attachments,
                    name: "photo.png".into(),
                    rect: RectF32 { x: 300.0, y: 40.0, w: 120.0, h: 90.0 },
                    rotation_deg: 0.0,
                    corner_radius: 12.0,
                },
            ],
        };
        let state = std::env::temp_dir().join(format!("encl-opcodes-{}", std::process::id()));
        std::fs::create_dir_all(state.join("attachments")).expect("dir");
        image::RgbImage::from_pixel(40, 30, image::Rgb([255, 0, 255]))
            .save(state.join("attachments/photo.png"))
            .expect("photo");
        let media = MediaLibrary::new(MediaDirs::in_state_dir(&state)).expect("media");

        let mut headless = GpuTest::new(640, 400, 1.0);
        let mut app = StaticSceneApp(scene, SceneRenderer::with_media(Some(media)));
        headless.step(&mut app, 1.0 / 60.0, &[]);
        let deadline = Instant::now() + Duration::from_secs(5);
        while app.1.media().is_some_and(MediaLibrary::is_loading) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
            headless.step(&mut app, 1.0 / 60.0, &[]);
        }
        headless.settle(&mut app, 0.15);
        let px = headless.pixels();
        assert_eq!(px.len(), 640 * 400 * 4);
        let non_black = px
            .as_chunks::<4>()
            .0
            .iter()
            .filter(|rgba| rgba[0] > 20 || rgba[1] > 20 || rgba[2] > 20)
            .count();
        std::fs::remove_dir_all(&state).expect("cleanup");
        assert!(non_black > 50_000, "expected rendered pixels, got {non_black}");

        let count = |x: std::ops::Range<usize>, y: std::ops::Range<usize>, hit: fn(&[u8]) -> bool| {
            y.flat_map(|y| x.clone().map(move |x| (y * 640 + x) * 4)).filter(|&i| hit(&px[i..i + 4])).count()
        };
        let red = |p: &[u8]| p[0] > 200 && p[1] < 60 && p[2] < 60;
        assert!(count(500..600, 40..140, red) > 4_000, "clipped panel is drawn");
        assert_eq!(count(484..640, 0..38, red) + count(484..640, 142..400, red), 0, "clip holds");
        assert!(count(505..595, 75..135, |p| p[2] > 90) > 1_000, "artwork is drawn");
        let magenta = |p: &[u8]| p[0] > 200 && p[1] < 60 && p[2] > 200;
        assert!(count(300..420, 40..130, magenta) > 9_500, "picture fills its box");
        assert!(!magenta(&px[(41 * 640 + 301) * 4..][..4]), "its corners are round");
        assert!(count(530..570, 180..220, |p| p[1] > 200 && p[0] < 90) > 60, "icon is drawn");
        let yellow = |p: &[u8]| p[0] > 180 && p[1] > 180 && p[2] < 90;
        assert!(count(500..600, 236..280, yellow) > 60, "text is drawn");
        assert_eq!(count(604..640, 230..290, yellow), 0, "long text is cut to its box");
    }
}
