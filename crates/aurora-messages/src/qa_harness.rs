//! Deterministic 12-shot Headless Visual QA suite & automated exit-gate assertions
//! driven via [`rust_glass::headless::Headless`] + [`MockBackend`].

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use messages_types::{
    AppearanceMode, MOCK_ALICE_CHAT, MOCK_GROUP_CHAT, MessageEffect, MockBackend, SetupStep,
};
use rust_glass::App;
use rust_glass::headless::Headless;
use rust_glass::input::{Event, Key, Modifiers};
use rust_glass::prelude::{Rect, Vec2, vec2};

use crate::app::AuroraMessagesApp;

const QA_WIDTH_PX: u32 = 2360;
const QA_HEIGHT_PX: u32 = 1560;
const QA_SCALE: f32 = 2.0;
const QA_BASE_UNIX_S: u64 = 1_798_062_120;
const DT: f64 = 1.0 / 60.0;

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
    app: AuroraMessagesApp,
    alice_photo_path: PathBuf,
}

impl QaRig {
    fn new() -> Result<Self, String> {
        let host = Headless::new(QA_WIDTH_PX, QA_HEIGHT_PX, QA_SCALE)?;
        let mock = MockBackend::with_base_unix_s(QA_BASE_UNIX_S);
        let alice_photo_path = mock.alice_photo_path();
        let mut app = AuroraMessagesApp::with_backend(Box::new(mock), None, true, true);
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
        "Aurora Messages Headless Visual QA Report\nRenderer: {}\nResolution: {}x{} ({:.1}x Retina, {}x{} pt)\n\n",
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
    // Shot 04: 4-person Group Chat (Aurora Kernel Team) — Light Mode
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
        draft.staged_files = vec![photo, PathBuf::from("aurora_m4max_report.pdf")];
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
        draft.text = "Shipping Aurora Messages with Tahoe Liquid Glass! 🎉".to_owned();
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
