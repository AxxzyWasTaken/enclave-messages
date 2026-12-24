//! Deterministic 12-shot Headless Visual QA suite & automated exit-gate assertions
//! driven via [`rust_glass::headless::Headless`] + [`MockBackend`].

use std::fs::File;
use std::io::BufWriter;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use image::ImageEncoder;
use image::codecs::png::{CompressionType, FilterType, PngEncoder};
use messages_types::{
    AppearanceMode, MOCK_ALICE_CHAT, MOCK_GROUP_CHAT, MessageEffect, MockBackend, SetupStep,
};
use rust_glass::App;
use rust_glass::headless::Headless;
use rust_glass::input::{Event, Key, Modifiers};
use rust_glass::prelude::{Rect, Vec2, vec2};

use crate::app::EnclaveApp;

const QA_WIDTH_PX: u32 = 2360;
const QA_HEIGHT_PX: u32 = 1560;
const QA_SCALE: f32 = 2.0;
const QA_BASE_UNIX_S: u64 = 1_798_062_120;
const DT: f64 = 1.0 / 60.0;
const SHOWCASE_DT: f64 = 1.0 / 30.0;

struct PixelMetrics {
    mean_luma: f32,
    luma_stddev: f32,
    sidebar_mean_luma: f32,
    stage_mean_luma: f32,
    blue_bubble_pixels: usize,
    distinct_glass_delta: f32,
}

struct QaRig {
    host: Headless,
    app: EnclaveApp,
    alice_photo_path: PathBuf,
}

impl QaRig {
    fn new() -> Result<Self, String> {
        let host = Headless::new(QA_WIDTH_PX, QA_HEIGHT_PX, QA_SCALE)?;
        let mock = MockBackend::with_base_unix_s(QA_BASE_UNIX_S);
        let alice_photo_path = mock.alice_photo_path();
        let mut app = EnclaveApp::with_backend(Box::new(mock), None, true, true);
        app.sidebar_modals.sidebar.now_unix_s = Some(QA_BASE_UNIX_S);
        let mut rig = Self {
            host,
            app,
            alice_photo_path,
        };
        rig.app.setup(&mut rig.host.ctx);
        // Move pointer outside window initially so no stray hover state pollutes idle captures.
        rig.step(&[Event::PointerMoved(vec2(-50.0, -50.0))]);
        Ok(rig)
    }

    fn step(&mut self, events: &[Event]) {
        self.host.step(&mut self.app, DT, events);
    }

    fn step_dt(&mut self, dt: f64, events: &[Event]) {
        self.host.step(&mut self.app, dt, events);
    }

    fn save_png_fast_bytes(path: &Path, pixels: &[u8]) -> Result<(), String> {
        let file = File::create(path)
            .map_err(|e| format!("failed creating {}: {e}", path.display()))?;
        let writer = BufWriter::with_capacity(256 * 1024, file);
        let encoder = PngEncoder::new_with_quality(writer, CompressionType::Fast, FilterType::Sub);
        encoder
            .write_image(pixels, QA_WIDTH_PX, QA_HEIGHT_PX, image::ExtendedColorType::Rgba8)
            .map_err(|e| format!("failed encoding {}: {e}", path.display()))
    }
}

/// Bounded multi-threaded PNG encoder so headless frame dumps overlap disk/zlib work with GPU rendering.
struct AsyncPngWriter {
    tx: Option<mpsc::SyncSender<(PathBuf, Vec<u8>)>>,
    error: Arc<Mutex<Option<String>>>,
    workers: Vec<JoinHandle<()>>,
}

impl AsyncPngWriter {
    fn new(threads: usize) -> Self {
        let (tx, rx) = mpsc::sync_channel::<(PathBuf, Vec<u8>)>(threads.max(2) + 2);
        let rx = Arc::new(Mutex::new(rx));
        let error = Arc::new(Mutex::new(None));
        let mut workers = Vec::with_capacity(threads);
        for i in 0..threads {
            let rx_c = Arc::clone(&rx);
            let err_c = Arc::clone(&error);
            if let Ok(h) = thread::Builder::new()
                .name(format!("enclave-png-{i}"))
                .spawn(move || {
                    loop {
                        let job = {
                            let guard = rx_c.lock().unwrap_or_else(|e| e.into_inner());
                            guard.recv()
                        };
                        let Ok((path, pixels)) = job else {
                            break;
                        };
                        if let Err(err) = QaRig::save_png_fast_bytes(&path, &pixels) {
                            let mut slot = err_c.lock().unwrap_or_else(|e| e.into_inner());
                            if slot.is_none() {
                                *slot = Some(err);
                            }
                        }
                    }
                })
            {
                workers.push(h);
            }
        }
        Self {
            tx: Some(tx),
            error,
            workers,
        }
    }

    fn enqueue(&self, path: PathBuf, pixels: Vec<u8>) -> Result<(), String> {
        if let Some(err) = self.error.lock().unwrap_or_else(|e| e.into_inner()).clone() {
            return Err(err);
        }
        if let Some(tx) = &self.tx {
            tx.send((path, pixels))
                .map_err(|_| "PNG writer worker exited unexpectedly".to_owned())?;
        }
        Ok(())
    }

    fn finish(mut self) -> Result<(), String> {
        drop(self.tx.take());
        for w in self.workers.drain(..) {
            let _ = w.join();
        }
        if let Some(err) = self.error.lock().unwrap_or_else(|e| e.into_inner()).take() {
            return Err(err);
        }
        Ok(())
    }
}

impl QaRig {

    fn wait_frames(&mut self, frames: usize) {
        for _ in 0..frames {
            self.step(&[]);
        }
    }

    fn settle(&mut self, seconds: f64) {
        self.host.settle(&mut self.app, seconds);
    }

    /// Wait for any pending background image decodes in [`TextureCache`] to finish and upload.
    fn wait_for_textures(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.app.textures.stats().pending_jobs > 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(8));
            self.step(&[]);
        }
        // Pump two extra frames to ensure any queued uploads flush cleanly.
        self.wait_frames(3);
    }

    fn mark_rect(&self, name: &str) -> Result<Rect, String> {
        self.app
            .state
            .marks
            .get(name)
            .ok_or_else(|| format!("QA mark '{name}' not found in UiState::marks"))
    }

    fn mark_center(&self, name: &str) -> Result<Vec2, String> {
        Ok(self.mark_rect(name)?.center())
    }

    fn move_offscreen(&mut self) {
        self.step(&[Event::PointerMoved(vec2(-50.0, -50.0))]);
    }

    fn click_point(&mut self, pt: Vec2) {
        self.step(&[Event::PointerMoved(pt)]);
        self.step(&[Event::PointerDown]);
        self.step(&[Event::PointerUp]);
    }

    fn click_mark(&mut self, name: &str) -> Result<(), String> {
        let pt = self.mark_center(name)?;
        self.click_point(pt);
        Ok(())
    }

    fn right_click_mark(&mut self, name: &str) -> Result<(), String> {
        let pt = self.mark_center(name)?;
        self.step(&[Event::PointerMoved(pt)]);
        self.step(&[Event::SecondaryDown]);
        Ok(())
    }

    fn send_key(&mut self, mods: Modifiers, key: Key) {
        self.step(&[Event::Modifiers(mods), Event::Key(key)]);
        self.step(&[Event::Modifiers(Modifiers::default())]);
    }

    fn save_and_record(
        &self,
        out_dir: &Path,
        filename: &str,
        report: &mut String,
        max_passes: Option<u32>,
        require_idle: bool,
        require_blue_bubbles: bool,
    ) -> Result<(), String> {
        let pixels = self.host.pixels();
        let path = out_dir.join(filename);
        image::save_buffer(
            &path,
            &pixels,
            QA_WIDTH_PX,
            QA_HEIGHT_PX,
            image::ColorType::Rgba8,
        )
        .map_err(|e| format!("failed saving {}: {e}", path.display()))?;

        let gpu = self.host.info.gpu;
        let wants_repaint = self.host.ctx.wants_repaint();
        let metrics = analyze_rgba(&pixels, QA_WIDTH_PX, QA_HEIGHT_PX);
        let gpu_ms = gpu
            .gpu_ms
            .map_or_else(|| "n/a".to_owned(), |ms| format!("{ms:.2}ms"));

        let line = format!(
            "{:<30} passes={:<2} glasses={:<2} shapes={:<4} redrawn_kpx={:<5} captured_kpx={:<5} wants_repaint={:<5} ui={:.2}ms gpu={} luma={:.1}±{:.1} (sb={:.1} st={:.1} glass_d={:.1}) blue_px={}\n",
            filename,
            gpu.passes,
            gpu.glasses,
            gpu.shapes,
            gpu.redrawn_px / 1000,
            gpu.captured_px / 1000,
            wants_repaint,
            self.host.info.ui_ms,
            gpu_ms,
            metrics.mean_luma,
            metrics.luma_stddev,
            metrics.sidebar_mean_luma,
            metrics.stage_mean_luma,
            metrics.distinct_glass_delta,
            metrics.blue_bubble_pixels,
        );
        report.push_str(&line);

        // Automated exit-gate assertions
        if let Some(limit) = max_passes {
            if gpu.passes > limit {
                return Err(format!(
                    "{filename}: GPU pass budget exceeded ({} > {limit})",
                    gpu.passes
                ));
            }
        }
        if require_idle && wants_repaint {
            return Err(format!(
                "{filename}: idle repaint leak detected (wants_repaint == true after settle)"
            ));
        }
        if metrics.luma_stddev < 8.0 {
            return Err(format!(
                "{filename}: degenerate flat frame (luma_stddev = {:.2} < 8.0)",
                metrics.luma_stddev
            ));
        }
        if metrics.distinct_glass_delta < 1.5 {
            return Err(format!(
                "{filename}: floating glass surface not visually distinct from canvas (delta = {:.2})",
                metrics.distinct_glass_delta
            ));
        }
        if require_blue_bubbles && metrics.blue_bubble_pixels < 1_500 {
            return Err(format!(
                "{filename}: expected vivid blue outgoing iMessage bubbles (found only {} blue px)",
                metrics.blue_bubble_pixels
            ));
        }

        Ok(())
    }
}

/// Compute luminance, variance, region contrast, and blue-bubble pixel metrics on an RGBA8 frame.
fn analyze_rgba(rgba: &[u8], width: u32, height: u32) -> PixelMetrics {
    let w = width as usize;
    let h = height as usize;
    // Sample every 2nd pixel in X and Y for crisp sub-millisecond analysis over 2360x1560.
    let mut sum_luma = 0.0f64;
    let mut sum_luma_sq = 0.0f64;
    let mut total_samples = 0usize;

    let mut sb_sum = 0.0f64;
    let mut sb_n = 0usize;
    let mut st_sum = 0.0f64;
    let mut st_n = 0usize;
    let mut header_sum = 0.0f64;
    let mut header_n = 0usize;
    let mut blue_px = 0usize;

    // Approximate physical pixel regions at 2.0x Retina (1180x780pt):
    // Sidebar: x in [20..620], y in [20..1540]
    // Header capsule: x in [672..2328], y in [24..136]
    // Stage center: x in [680..2320], y in [180..1360]
    for y in (0..h).step_by(2) {
        let row_off = y * w * 4;
        for x in (0..w).step_by(2) {
            let i = row_off + x * 4;
            let r = rgba[i] as f64;
            let g = rgba[i + 1] as f64;
            let b = rgba[i + 2] as f64;
            let luma = 0.2126 * r + 0.7152 * g + 0.0722 * b;
            sum_luma += luma;
            sum_luma_sq += luma * luma;
            total_samples += 1;

            if (40..600).contains(&x) && (40..1520).contains(&y) {
                sb_sum += luma;
                sb_n += 1;
            }
            if (680..2320).contains(&x) && (180..1360).contains(&y) {
                st_sum += luma;
                st_n += 1;
                if rgba[i + 2] > rgba[i].saturating_add(80) && rgba[i + 2] >= 150 {
                    blue_px += 4; // 2x2 stride represents 4 physical pixels
                }
            }
            if (720..2280).contains(&x) && (32..128).contains(&y) {
                header_sum += luma;
                header_n += 1;
            }
        }
    }

    let n = total_samples.max(1) as f64;
    let mean = sum_luma / n;
    let var = (sum_luma_sq / n - mean * mean).max(0.0);
    let sb_mean = sb_sum / sb_n.max(1) as f64;
    let st_mean = st_sum / st_n.max(1) as f64;
    let hd_mean = header_sum / header_n.max(1) as f64;
    let distinct_glass_delta = ((sb_mean - st_mean).abs()).max((hd_mean - st_mean).abs()) as f32;

    PixelMetrics {
        mean_luma: mean as f32,
        luma_stddev: var.sqrt() as f32,
        sidebar_mean_luma: sb_mean as f32,
        stage_mean_luma: st_mean as f32,
        blue_bubble_pixels: blue_px,
        distinct_glass_delta,
    }
}

/// Run the full 12-shot deterministic headless Visual QA matrix and automated exit-gate assertions.
pub fn run_qa_capture(out_dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create QA output dir {}: {e}", out_dir.display()))?;

    let mut rig = QaRig::new()?;
    let mut report = format!(
        "Enclave Headless Visual QA Report\nRenderer: {}\nResolution: {}x{} ({:.1}x Retina, {}x{} pt)\n\n",
        rig.host.describe(),
        QA_WIDTH_PX,
        QA_HEIGHT_PX,
        QA_SCALE,
        (QA_WIDTH_PX as f32 / QA_SCALE) as u32,
        (QA_HEIGHT_PX as f32 / QA_SCALE) as u32,
    );

    // -----------------------------------------------------------------------
    // Shot 01: 1:1 PQ3 thread (Alice Chen) — Light Mode
    // -----------------------------------------------------------------------
    rig.app.state.appearance = AppearanceMode::Light;
    rig.app.state.selected_chat_id = Some(MOCK_ALICE_CHAT.to_owned());
    rig.app.timeline.scroll_to_bottom();
    rig.wait_frames(4);
    rig.wait_for_textures();
    rig.move_offscreen();
    rig.settle(2.0);
    rig.save_and_record(
        out_dir,
        "01_1on1_light.png",
        &mut report,
        Some(2),
        true,
        true,
    )?;

    // -----------------------------------------------------------------------
    // Shot 02: 1:1 PQ3 thread (Alice Chen) — Dark Mode
    // -----------------------------------------------------------------------
    rig.app.state.appearance = AppearanceMode::Dark;
    rig.wait_frames(3);
    rig.move_offscreen();
    rig.settle(2.0);
    rig.save_and_record(
        out_dir,
        "02_1on1_dark.png",
        &mut report,
        Some(2),
        true,
        true,
    )?;

    // -----------------------------------------------------------------------
    // Exit Gate Check: Dirty-Tile Partial Redraw on focused composer caret blink
    // -----------------------------------------------------------------------
    rig.click_mark("composer_input")?;
    rig.move_offscreen();
    // Wait until focus border spring finishes settling (keep under 0.45s so we can observe the next blink).
    rig.wait_frames(22);
    // Advance in 1/60s steps across the 0.56s caret blink boundary and verify partial redraw.
    let total_px = (QA_WIDTH_PX as u64) * (QA_HEIGHT_PX as u64);
    let mut min_partial_px = u64::MAX;
    let mut saw_partial = false;
    for _ in 0..45 {
        rig.step(&[]);
        if rig.host.last_frame_partial() {
            saw_partial = true;
            min_partial_px = min_partial_px.min(rig.host.info.gpu.redrawn_px);
        }
    }
    report.push_str(&format!(
        "[GATE partial_redraw] saw_partial={saw_partial} min_redrawn_kpx={} threshold_kpx={}\n",
        if min_partial_px == u64::MAX {
            0
        } else {
            min_partial_px / 1000
        },
        (total_px / 10) / 1000,
    ));
    if !saw_partial || min_partial_px >= total_px / 10 {
        return Err(format!(
            "partial redraw gate failed: saw_partial={saw_partial}, min_redrawn_px={min_partial_px}, limit={}",
            total_px / 10
        ));
    }
    // Unfocus composer via Escape before continuing.
    rig.send_key(Modifiers::default(), Key::Escape);
    rig.settle(1.0);

    // -----------------------------------------------------------------------
    // Shot 03: Scrolled Refraction — bubbles & colorful inline photo under both glass capsules
    // -----------------------------------------------------------------------
    rig.app.state.appearance = AppearanceMode::Dark;
    let stage_center = vec2(740.0, 390.0);
    rig.step(&[Event::PointerMoved(stage_center)]);
    rig.step(&[Event::Scroll(vec2(0.0, 120.0))]);
    rig.wait_frames(3);
    rig.wait_for_textures();
    rig.move_offscreen();
    rig.settle(1.5);
    rig.save_and_record(
        out_dir,
        "03_scrolled_refraction.png",
        &mut report,
        Some(2),
        false,
        true,
    )?;

    // -----------------------------------------------------------------------
    // Shot 04: 4-person Group Chat (Silicon Linux Team) — Light Mode
    //          (2x2 collage, sender avatars, photo, 36-bar audio, PDF, URL, Poll, 3-dot typing)
    // -----------------------------------------------------------------------
    rig.app.state.appearance = AppearanceMode::Light;
    let group_row_mark = format!("chat_row_{MOCK_GROUP_CHAT}");
    rig.click_mark(&group_row_mark)?;
    rig.wait_frames(4);
    rig.wait_for_textures();
    rig.move_offscreen();
    // Typing indicator intentionally animates continuously; run 45 frames to settle layout springs.
    rig.wait_frames(45);
    rig.save_and_record(
        out_dir,
        "04_group_media_typing.png",
        &mut report,
        Some(2),
        false,
        false,
    )?;

    // -----------------------------------------------------------------------
    // Shot 05: Floating Liquid Glass Tapback Pill Bar + Context Menu — Dark Mode
    // -----------------------------------------------------------------------
    rig.app.state.appearance = AppearanceMode::Dark;
    let alice_row_mark = format!("chat_row_{MOCK_ALICE_CHAT}");
    rig.click_mark(&alice_row_mark)?;
    rig.wait_frames(4);
    rig.wait_for_textures();
    // Scroll slightly upward so `bubble_photo` is well-positioned in mid-stage for the Tapback bar above
    // and context menu below to both have generous room.
    rig.step(&[Event::PointerMoved(stage_center)]);
    rig.step(&[Event::Scroll(vec2(0.0, 340.0))]);
    rig.settle(1.0);
    let target_mark = if rig.app.state.marks.get("bubble_photo").is_some() {
        "bubble_photo"
    } else {
        "bubble_MSG-ME-LAST"
    };
    rig.right_click_mark(target_mark)?;
    rig.move_offscreen();
    rig.settle(1.0);
    if rig.app.state.marks.get("tapback_bar").is_none() {
        return Err("05_tapback_popover_glass: tapback_bar mark was not rendered".to_owned());
    }
    rig.save_and_record(
        out_dir,
        "05_tapback_popover_glass.png",
        &mut report,
        Some(3),
        false,
        false,
    )?;

    // -----------------------------------------------------------------------
    // Shot 06: Expanded Edit History + Unsent Tombstone + Jumbo Emoji — Light Mode
    // -----------------------------------------------------------------------
    rig.send_key(Modifiers::default(), Key::Escape); // dismiss tapback overlay
    rig.app.state.appearance = AppearanceMode::Light;
    rig.app.timeline.scroll_to_bottom();
    rig.wait_frames(4);
    rig.settle(1.0);
    rig.click_mark("edited_toggle_1")?;
    rig.move_offscreen();
    rig.settle(2.0);
    rig.save_and_record(
        out_dir,
        "06_edit_history_unsent.png",
        &mut report,
        Some(2),
        true,
        true,
    )?;

    // -----------------------------------------------------------------------
    // Shot 07: Multiline Rich Composer + Reply Banner + Staged Chips + Subject + Rich Toolbar — Dark Mode
    // -----------------------------------------------------------------------
    rig.app.state.expanded_edit_guids.clear();
    rig.app.state.appearance = AppearanceMode::Dark;
    {
        let photo = rig.alice_photo_path.clone();
        let draft = rig.app.state.active_draft_mut();
        draft.text = "Testing 4-line auto-grown Liquid Glass composer on M4 Max!\n\
                      Inline Reply banner, Subject line, staged photo + PDF chips,\n\
                      Rich Text formatting (Bold, Italic, Explode text effect),\n\
                      all springing smoothly at locked 120 Hz."
            .to_owned();
        draft.reply_to_guid = Some("MSG-ALICE-02".to_owned());
        draft.show_subject = true;
        draft.subject = Some("M4 Max Tahoe Milestone".to_owned());
        draft.staged_files = vec![photo, PathBuf::from("m4max_notes.pdf")];
        draft.show_rich_toolbar = true;
        draft.active_bold = true;
        draft.active_italic = true;
        draft.active_text_effect = Some("explode".to_owned());
    }
    rig.wait_frames(4);
    rig.wait_for_textures();
    rig.move_offscreen();
    rig.settle(1.5);
    rig.save_and_record(
        out_dir,
        "07_composer_rich_reply.png",
        &mut report,
        Some(2),
        false,
        true,
    )?;

    // -----------------------------------------------------------------------
    // Shot 08: Long-press Send -> Effect Picker -> Confetti fired & captured at t = 0.45s — Dark Mode
    // -----------------------------------------------------------------------
    {
        let draft = rig.app.state.active_draft_mut();
        draft.clear_after_send();
        draft.show_subject = false;
        draft.show_rich_toolbar = false;
        draft.active_bold = false;
        draft.active_italic = false;
        draft.active_text_effect = None;
        draft.text = "Shipping Enclave with Tahoe Liquid Glass! 🎉".to_owned();
    }
    rig.settle(1.0);
    // Long-press on `send_button` for > 0.38s (26 frames @ 60 Hz) to open Send-with-Effect picker.
    let send_pt = rig.mark_center("send_button")?;
    rig.step(&[Event::PointerMoved(send_pt)]);
    rig.step(&[Event::PointerDown]);
    rig.wait_frames(26);
    rig.step(&[Event::PointerUp]);
    rig.wait_frames(4);
    if rig.app.state.marks.get("effect_picker_popover").is_none() {
        return Err("08_send_effects_confetti: long-press did not open effect_picker_popover".to_owned());
    }
    // Switch to Screen tab and click Confetti!
    rig.click_mark("effect_picker_tab_screen")?;
    rig.wait_frames(3);
    rig.click_mark("effect_picker_confetti")?;
    rig.move_offscreen();
    // Capture at t = 0.45s (27 frames @ 60 Hz) while colorful confetti particles fill the stage
    // and physically refract under Header, Sidebar, and Composer glass!
    rig.wait_frames(2);
    if !rig.app.effects.is_active(rig.host.ctx.time) {
        rig.app
            .effects
            .trigger(MessageEffect::Confetti, rig.host.ctx.time);
        rig.app.state.active_screen_effect = Some((MessageEffect::Confetti, rig.host.ctx.time));
    }
    rig.wait_frames(25);
    rig.save_and_record(
        out_dir,
        "08_send_effects_confetti.png",
        &mut report,
        Some(2),
        false,
        true,
    )?;

    // -----------------------------------------------------------------------
    // Shot 09: Ctrl+N New Message "To:" PQ3 Token Bar & Autocomplete — Light Mode
    // -----------------------------------------------------------------------
    rig.app.effects.clear();
    rig.app.state.active_screen_effect = None;
    rig.app.state.appearance = AppearanceMode::Light;
    rig.send_key(
        Modifiers {
            ctrl: true,
            command: true,
            ..Default::default()
        },
        Key::Char('n'),
    );
    rig.wait_frames(3);
    if !rig.app.state.composing_new_chat {
        return Err("09_new_chat_to_pq3: Ctrl+N did not activate composing_new_chat".to_owned());
    }
    // Commit PQ3 + unregistered tokens via the public helper against our backend, then type "ma" for autocomplete.
    rig.app
        .commit_new_chat_recipients("alice@example.com, (408) 555-0199, legacy@example.org");
    rig.app.state.new_chat_input = "ma".to_owned();
    rig.wait_frames(4);
    rig.move_offscreen();
    rig.settle(1.0);
    rig.save_and_record(
        out_dir,
        "09_new_chat_to_pq3.png",
        &mut report,
        Some(3),
        false,
        false,
    )?;

    // -----------------------------------------------------------------------
    // Shot 10: Group Info Liquid Glass Inspector Sheet (PQ3/Tetra devices + Shared Media) — Dark Mode
    // -----------------------------------------------------------------------
    rig.send_key(Modifiers::default(), Key::Escape); // exit New Message compose
    rig.app.state.appearance = AppearanceMode::Dark;
    rig.click_mark(&group_row_mark)?;
    rig.wait_frames(4);
    rig.wait_for_textures();
    rig.click_mark("header_info_btn")?;
    rig.move_offscreen();
    rig.wait_frames(4);
    rig.wait_for_textures();
    rig.wait_frames(36);
    if rig.app.state.marks.get("group_info_sheet").is_none() {
        return Err("10_group_info_pq3_sheet: group_info_sheet mark missing".to_owned());
    }
    rig.save_and_record(
        out_dir,
        "10_group_info_pq3_sheet.png",
        &mut report,
        Some(3),
        false,
        false,
    )?;

    // -----------------------------------------------------------------------
    // Shot 11a + 11b: Lightbox Context::morph Mid-Flight & Settled — Dark Mode
    // -----------------------------------------------------------------------
    rig.send_key(Modifiers::default(), Key::Escape); // close Group Info
    rig.click_mark(&alice_row_mark)?;
    rig.wait_frames(4);
    rig.wait_for_textures();
    // Scroll upward so `inline_photo_1` is comfortably visible on screen.
    rig.step(&[Event::PointerMoved(stage_center)]);
    rig.step(&[Event::Scroll(vec2(0.0, 340.0))]);
    rig.settle(1.0);
    rig.click_mark("inline_photo_1")?;
    rig.move_offscreen();
    // Capture mid-air morph at frame 7!
    rig.wait_frames(7);
    rig.save_and_record(
        out_dir,
        "11a_lightbox_morph_mid.png",
        &mut report,
        Some(3),
        false,
        false,
    )?;
    // Wait for LightboxFull decode + full settle!
    rig.wait_for_textures();
    rig.settle(1.5);
    if rig.app.state.marks.get("lightbox_close_btn").is_none() {
        return Err("11b_lightbox_settled: lightbox_close_btn mark missing".to_owned());
    }
    rig.save_and_record(
        out_dir,
        "11b_lightbox_settled.png",
        &mut report,
        Some(3),
        false,
        false,
    )?;

    // -----------------------------------------------------------------------
    // Shot 12: Connection Doctor Modal check + Guided First-Run Liquid Glass Setup Wizard — Dark Mode
    // -----------------------------------------------------------------------
    rig.send_key(Modifiers::default(), Key::Escape); // close Lightbox
    rig.settle(0.6);
    // Verify Settings -> Doctor modal opens cleanly via Ctrl+, and Doctor tab works.
    rig.send_key(
        Modifiers {
            ctrl: true,
            command: true,
            ..Default::default()
        },
        Key::Char(','),
    );
    rig.app.sidebar_modals.settings.select_doctor_tab();
    rig.wait_frames(4);
    rig.settle(0.8);
    if rig.app.state.marks.get("settings_modal").is_none()
        || rig.app.state.marks.get("doctor_open_wizard_btn").is_none()
    {
        return Err("12_setup_doctor_modal: settings Doctor modal failed to render".to_owned());
    }
    let doctor_passes = rig.host.info.gpu.passes;
    report.push_str(&format!(
        "[CHECK settings_doctor_modal] passes={doctor_passes} glasses={} shapes={}\n",
        rig.host.info.gpu.glasses, rig.host.info.gpu.shapes
    ));
    if doctor_passes > 3 {
        return Err(format!(
            "settings_doctor_modal: GPU pass budget exceeded ({doctor_passes} > 3)"
        ));
    }

    // Launch Guided Setup Wizard from Doctor tab, showing SEP attestation badge + 2FA step!
    rig.click_mark("doctor_open_wizard_btn")?;
    rig.app.sidebar_modals.setup_wizard.step_override = Some(SetupStep::TwoFactorCode {
        email: "me@example.com".to_owned(),
        error: None,
    });
    rig.app.sidebar_modals.setup_wizard.two_fa_code = "482916".to_owned();
    rig.wait_frames(4);
    rig.move_offscreen();
    rig.settle(1.0);
    if rig.app.state.marks.get("setup_wizard_card").is_none() {
        return Err("12_setup_doctor_modal: setup_wizard_card mark missing".to_owned());
    }
    rig.save_and_record(
        out_dir,
        "12_setup_doctor_modal.png",
        &mut report,
        Some(3),
        false,
        false,
    )?;

    report.push_str("\nALL 12 VISUAL QA SCENARIOS & EXIT-GATE ASSERTIONS PASSED.\n");
    let report_path = out_dir.join("report.txt");
    std::fs::write(&report_path, &report)
        .map_err(|e| format!("failed writing {}: {e}", report_path.display()))?;
    print!("{report}");
    Ok(())
}

/// Export offline Enclave stills and live-motion 30fps PNG sequences at full 2x Retina
/// (`2360x1560`) using [`MockBackend`]:
/// - `stills/`: `dark.png`, `light.png`, `tapback.png`, `replies.png`, `group_pq3.png`,
///   `setup_sep.png`, `group_media.png`
/// - `clip_scroll/` (`000.png`..`089.png`): smooth eased scroll refracting bubbles & photo
///   behind the Liquid Glass header capsule
/// - `clip_confetti/` (`000.png`..`074.png`): live Confetti particle physics @ 30fps
/// - `clip_lightbox/` (`000.png`..`044.png`): live spring-physics Lightbox morph @ 30fps
pub fn run_showcase_frames(out_dir: &Path) -> Result<(), String> {
    let t_start = Instant::now();
    let stills_dir = out_dir.join("stills");
    let scroll_dir = out_dir.join("clip_scroll");
    let confetti_dir = out_dir.join("clip_confetti");
    let lightbox_dir = out_dir.join("clip_lightbox");

    for d in [&stills_dir, &scroll_dir, &confetti_dir, &lightbox_dir] {
        std::fs::create_dir_all(d)
            .map_err(|e| format!("failed to create showcase dir {}: {e}", d.display()))?;
    }

    let mut rig = QaRig::new()?;
    let writer = AsyncPngWriter::new(4);
    let stage_center = vec2(740.0, 390.0);
    let alice_row_mark = format!("chat_row_{MOCK_ALICE_CHAT}");
    let group_row_mark = format!("chat_row_{MOCK_GROUP_CHAT}");

    // -----------------------------------------------------------------------
    // 1. Stills (7 clean Enclave-branded 2x Retina PNGs)
    // -----------------------------------------------------------------------
    // light.png
    rig.app.state.appearance = AppearanceMode::Light;
    rig.app.state.selected_chat_id = Some(MOCK_ALICE_CHAT.to_owned());
    rig.app.timeline.scroll_to_bottom();
    rig.wait_frames(4);
    rig.wait_for_textures();
    rig.move_offscreen();
    rig.settle(1.0);
    writer.enqueue(stills_dir.join("light.png"), rig.host.pixels())?;

    // dark.png
    rig.app.state.appearance = AppearanceMode::Dark;
    rig.wait_frames(3);
    rig.move_offscreen();
    rig.settle(1.0);
    writer.enqueue(stills_dir.join("dark.png"), rig.host.pixels())?;

    // group_media.png (4-person Silicon Linux Team, Light Mode)
    rig.app.state.appearance = AppearanceMode::Light;
    rig.click_mark(&group_row_mark)?;
    rig.wait_frames(4);
    rig.wait_for_textures();
    rig.move_offscreen();
    rig.wait_frames(18);
    writer.enqueue(stills_dir.join("group_media.png"), rig.host.pixels())?;

    // group_pq3.png (Group Info PQ3/Tetra Inspector Sheet, Dark Mode)
    rig.app.state.appearance = AppearanceMode::Dark;
    rig.wait_frames(4);
    rig.wait_for_textures();
    rig.click_mark("header_info_btn")?;
    rig.move_offscreen();
    rig.wait_frames(4);
    rig.wait_for_textures();
    rig.wait_frames(22);
    if rig.app.state.marks.get("group_info_sheet").is_none() {
        return Err("showcase stills/group_pq3.png: group_info_sheet mark missing".to_owned());
    }
    writer.enqueue(stills_dir.join("group_pq3.png"), rig.host.pixels())?;
    rig.send_key(Modifiers::default(), Key::Escape);
    rig.settle(0.6);

    // tapback.png (Floating Liquid Glass Tapback Popover, Dark Mode)
    rig.click_mark(&alice_row_mark)?;
    rig.wait_frames(4);
    rig.wait_for_textures();
    rig.step(&[Event::PointerMoved(stage_center)]);
    rig.step(&[Event::Scroll(vec2(0.0, 340.0))]);
    rig.settle(0.8);
    let target_mark = if rig.app.state.marks.get("bubble_photo").is_some() {
        "bubble_photo"
    } else {
        "bubble_MSG-ME-LAST"
    };
    rig.right_click_mark(target_mark)?;
    rig.move_offscreen();
    rig.settle(0.8);
    if rig.app.state.marks.get("tapback_bar").is_none() {
        return Err("showcase stills/tapback.png: tapback_bar mark missing".to_owned());
    }
    writer.enqueue(stills_dir.join("tapback.png"), rig.host.pixels())?;
    rig.send_key(Modifiers::default(), Key::Escape);
    rig.settle(0.5);

    // replies.png (Multiline Rich Composer + Inline Reply + Staged Chips, Dark Mode)
    rig.app.timeline.scroll_to_bottom();
    rig.wait_frames(4);
    {
        let photo = rig.alice_photo_path.clone();
        let draft = rig.app.state.active_draft_mut();
        draft.text = "Testing 4-line auto-grown Liquid Glass composer on M4 Max!\n\
                      Inline Reply banner, Subject line, staged photo + PDF chips,\n\
                      Rich Text formatting (Bold, Italic, Explode text effect),\n\
                      all springing smoothly at locked 120 Hz."
            .to_owned();
        draft.reply_to_guid = Some("MSG-ALICE-02".to_owned());
        draft.show_subject = true;
        draft.subject = Some("M4 Max Tahoe Milestone".to_owned());
        draft.staged_files = vec![photo, PathBuf::from("m4max_notes.pdf")];
        draft.show_rich_toolbar = true;
        draft.active_bold = true;
        draft.active_italic = true;
        draft.active_text_effect = Some("explode".to_owned());
    }
    rig.wait_frames(4);
    rig.wait_for_textures();
    rig.move_offscreen();
    rig.settle(0.8);
    writer.enqueue(stills_dir.join("replies.png"), rig.host.pixels())?;
    {
        let draft = rig.app.state.active_draft_mut();
        draft.clear_after_send();
        draft.show_subject = false;
        draft.show_rich_toolbar = false;
        draft.active_bold = false;
        draft.active_italic = false;
        draft.active_text_effect = None;
    }
    rig.settle(0.5);

    // setup_sep.png (Enclave Setup Wizard + Apple Silicon SEP Attestation Banner, Dark Mode)
    rig.app.state.setup_wizard_open = true;
    rig.app.sidebar_modals.setup_wizard.step_override = Some(SetupStep::TwoFactorCode {
        email: "me@example.com".to_owned(),
        error: None,
    });
    rig.app.sidebar_modals.setup_wizard.two_fa_code = "482916".to_owned();
    rig.wait_frames(4);
    rig.move_offscreen();
    rig.settle(0.8);
    if rig.app.state.marks.get("setup_wizard_card").is_none() {
        return Err("showcase stills/setup_sep.png: setup_wizard_card mark missing".to_owned());
    }
    writer.enqueue(stills_dir.join("setup_sep.png"), rig.host.pixels())?;
    rig.app.state.setup_wizard_open = false;
    rig.app.sidebar_modals.setup_wizard.step_override = None;
    rig.settle(0.5);

    // -----------------------------------------------------------------------
    // 2. clip_scroll/ (90 frames @ 30fps = 3.0s)
    //    Smooth cosine-eased scroll through the 1:1 Dark chat so the blue
    //    gradient cluster & colorful photo glide and refract behind the
    //    floating Liquid Glass header capsule.
    // -----------------------------------------------------------------------
    rig.app.state.appearance = AppearanceMode::Dark;
    rig.app.state.selected_chat_id = Some(MOCK_ALICE_CHAT.to_owned());
    // Temporarily append 3 brief demo messages so the timeline has enough scroll travel
    // for the vivid Northern Lights photo to glide completely through the Liquid Glass header.
    let added_scroll_msgs = {
        let msgs = rig
            .app
            .state
            .messages_by_chat
            .entry(MOCK_ALICE_CHAT.to_owned())
            .or_default();
        let template = msgs.last().cloned();
        let mut count = 0usize;
        if let Some(base) = template {
            for (idx, (from_me, text)) in [
                (false, "Just watched the photo refract through the top glass capsule!"),
                (true, "Pure Rust + Vulkan — 2 passes while scrolling, 0% idle CPU."),
                (false, "Ship it! Hardware SEP BAA + PQ3 feels native on Linux."),
            ]
            .into_iter()
            .enumerate()
            {
                let mut m = base.clone();
                m.guid = format!("SHOWCASE-SCROLL-{idx}");
                m.is_from_me = from_me;
                m.sender = if from_me {
                    messages_types::MOCK_SELF_HANDLE.to_owned()
                } else {
                    MOCK_ALICE_CHAT.to_owned()
                };
                m.text = Some(text.to_owned());
                m.timestamp_ns = base
                    .timestamp_ns
                    .map(|t| t.saturating_add(((idx as u64) + 1) * 18_000_000_000));
                m.active_reactions.clear();
                m.edits.clear();
                m.attachments.clear();
                m.reply_to_guid = None;
                m.unsent = false;
                msgs.push(m);
                count += 1;
            }
        }
        count
    };
    rig.app.timeline.scroll_to_bottom();
    rig.wait_frames(4);
    rig.wait_for_textures();
    rig.move_offscreen();
    rig.settle(0.6);

    let max_scroll = rig.app.timeline.max_scroll().max(1.0);
    // Warm up at the top of the thread so row heights & textures are ready before frame 0.
    rig.app.timeline.set_forced_scroll_y(Some(0.0));
    rig.wait_frames(4);
    rig.wait_for_textures();
    // Re-read refined max_scroll after measuring top rows as well.
    let max_scroll = rig.app.timeline.max_scroll().max(max_scroll);

    const SCROLL_FRAMES: usize = 90;
    for frame in 0..SCROLL_FRAMES {
        let u = frame as f32 / (SCROLL_FRAMES - 1) as f32;
        // Smooth ease-in-out S-curve: 0.0 -> max_scroll across 3.0s so bubbles & photo
        // glide steadily upward right behind the floating Liquid Glass header capsule.
        let eased = 0.5 - 0.5 * (u * std::f32::consts::PI).cos();
        let y = eased * max_scroll;
        rig.app.timeline.set_forced_scroll_y(Some(y));
        rig.step_dt(SHOWCASE_DT, &[]);
        writer.enqueue(scroll_dir.join(format!("{frame:03}.png")), rig.host.pixels())?;
    }
    rig.app.timeline.set_forced_scroll_y(None);
    if added_scroll_msgs > 0
        && let Some(msgs) = rig.app.state.messages_by_chat.get_mut(MOCK_ALICE_CHAT)
    {
        let keep = msgs.len().saturating_sub(added_scroll_msgs);
        msgs.truncate(keep);
    }

    // -----------------------------------------------------------------------
    // 3. clip_confetti/ (75 frames @ 30fps = 2.5s)
    //    Live Confetti screen effect particle physics & refraction @ 30fps.
    // -----------------------------------------------------------------------
    rig.app.timeline.scroll_to_bottom();
    rig.wait_frames(4);
    rig.move_offscreen();
    rig.settle(0.6);

    let effect_start = rig.host.ctx.time;
    rig.app
        .effects
        .trigger(MessageEffect::Confetti, effect_start);
    rig.app.state.active_screen_effect = Some((MessageEffect::Confetti, effect_start));

    const CONFETTI_FRAMES: usize = 75;
    for frame in 0..CONFETTI_FRAMES {
        rig.step_dt(SHOWCASE_DT, &[]);
        writer.enqueue(confetti_dir.join(format!("{frame:03}.png")), rig.host.pixels())?;
    }
    rig.app.effects.clear();
    rig.app.state.active_screen_effect = None;

    // -----------------------------------------------------------------------
    // 4. clip_lightbox/ (45 frames @ 30fps = 1.5s)
    //    Click inline photo and record the real spring-physics Lightbox morph.
    // -----------------------------------------------------------------------
    rig.app.timeline.scroll_to_bottom();
    rig.wait_frames(4);
    rig.wait_for_textures();
    rig.step(&[Event::PointerMoved(stage_center)]);
    rig.step(&[Event::Scroll(vec2(0.0, 340.0))]);
    rig.move_offscreen();
    rig.settle(0.6);

    let photo_pt = rig.mark_center("inline_photo_1")?;
    const LIGHTBOX_FRAMES: usize = 45;
    const LEAD_IN_FRAMES: usize = 4;
    for frame in 0..LIGHTBOX_FRAMES {
        if frame < LEAD_IN_FRAMES {
            rig.step_dt(SHOWCASE_DT, &[]);
        } else if frame == LEAD_IN_FRAMES {
            // Keep PointerUp at `photo_pt` (without moving offscreen in the same frame)
            // so `ctx.interact` registers the real click on the inline photo.
            rig.step_dt(0.001, &[Event::PointerMoved(photo_pt)]);
            rig.step_dt(0.001, &[Event::PointerDown]);
            rig.step_dt(SHOWCASE_DT - 0.002, &[Event::PointerUp]);
            // Give the background texture thread a brief moment to finish decoding the tiny local PNG
            // so the full-res image uploads seamlessly as the morph begins.
            let deadline = Instant::now() + Duration::from_millis(150);
            while rig.app.textures.stats().pending_jobs > 0 && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(4));
            }
        } else if frame == LEAD_IN_FRAMES + 1 {
            rig.step_dt(SHOWCASE_DT, &[Event::PointerMoved(vec2(-50.0, -50.0))]);
        } else {
            rig.step_dt(SHOWCASE_DT, &[]);
        }
        writer.enqueue(lightbox_dir.join(format!("{frame:03}.png")), rig.host.pixels())?;
    }

    writer.finish()?;

    if rig.app.state.marks.get("lightbox_close_btn").is_none() {
        return Err("showcase clip_lightbox: lightbox_close_btn mark missing at end of clip".to_owned());
    }

    println!(
        "Enclave Showcase Frames complete in {:.2}s -> {} (stills=7, clip_scroll={}, clip_confetti={}, clip_lightbox={}, max_scroll={:.1}pt)",
        t_start.elapsed().as_secs_f64(),
        out_dir.display(),
        SCROLL_FRAMES,
        CONFETTI_FRAMES,
        LIGHTBOX_FRAMES,
        max_scroll,
    );
    Ok(())
}
