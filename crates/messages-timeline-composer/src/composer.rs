//! Floating Liquid Glass Compose Capsule (`Order::Bar`, `glass.compose_capsule`).
//!
//! Includes:
//! - Smooth spring-animated height expansion (`1..=8` lines + Reply/Edit banner + staged files
//!   + optional Subject line + Rich Text & iOS 18 `TextEffect` toolbar + pending effect badge)
//! - Left `+` circular button (rotates `45°` when open) -> Floating Liquid Glass popover menu
//!   with `rfd` background file picker, Subject toggle, Rich Text toolbar toggle, Effect picker
//! - Center auto-growing multiline [`ComposerEditState`] well
//! - Right circular Send button (springs active blue, click sends, right-click or `>= 0.38s`
//!   long-press opens Floating Liquid Glass "Send with Effect" Bubble / Screen picker)
//! - Debounced outgoing typing indicator (`SetTyping { is_typing: true/false }` with `4.0s` idle
//!   deadline and `45s` refresh cap, 0% idle CPU)

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use enclave_media::{
    VOICE_CAF_MIME, VOICE_CAF_UTI, VoiceMeterUpdate, VoiceRecorder, VoiceRecorderConfig,
    WAVEFORM_BARS,
};
use messages_theme::{ImageRole, MsgIcon, TextureCache, TextureState, paint_icon};
use messages_types::{
    BackendCommand, BackendHandle, DraftState, GlassPresets, MessageEffect, OutgoingAttachment,
    ReachabilityState, RichTextRun, SendMessageReq, SmsForwardingStatus, TextEffect, ThemeTokens,
    UiState,
};
use rust_glass::Waker;
use rust_glass::animation::{Spring, Tuning};
use rust_glass::context::Cursor;
use rust_glass::input::Key;
use rust_glass::prelude::{
    Color, Corner, Glass, Icon, Id, Order, Panel, Rect, Sense, Spinner, TextEdit, TextStyle, Ui,
    Weight, rect, vec2,
};

use crate::composer_edit::ComposerEditState;
use crate::media_cards::{PathStatusCache, format_bytes, format_duration_secs, truncate_ellipsis};
use crate::message_row::{effect_display_name, is_screen_effect};

/// Stable widget ID for the floating multiline composer input field.
pub const COMPOSER_INPUT_ID: &str = "composer_multiline_edit";

/// Maximum image payload read from the system clipboard on `Ctrl+V` (`32 MiB`).
pub const MAX_CLIPBOARD_IMAGE_BYTES: usize = 32 * 1024 * 1024;
static CLIPBOARD_PASTE_SEQ: AtomicU64 = AtomicU64::new(1);

const LONG_PRESS_THRESHOLD_S: f64 = 0.38;
const TYPING_IDLE_TIMEOUT_S: f64 = 4.0;
const TYPING_REFRESH_INTERVAL_S: f64 = 45.0;

/// Available bubble effects in the Send-with-Effect picker.
const BUBBLE_EFFECTS: [MessageEffect; 4] = [
    MessageEffect::Slam,
    MessageEffect::Loud,
    MessageEffect::Gentle,
    MessageEffect::InvisibleInk,
];

/// Available full-screen effects in the Send-with-Effect picker.
const SCREEN_EFFECTS: [MessageEffect; 9] = [
    MessageEffect::Confetti,
    MessageEffect::Balloons,
    MessageEffect::Fireworks,
    MessageEffect::Lasers,
    MessageEffect::Echo,
    MessageEffect::Spotlight,
    MessageEffect::Love,
    MessageEffect::ShootingStar,
    MessageEffect::Celebration,
];

/// Curated iOS 18 `TextEffect` chips for the Rich Text toolbar.
const TEXT_EFFECT_CHIPS: [(&str, Option<&str>); 9] = [
    ("Normal", None),
    ("Big", Some("big")),
    ("Small", Some("small")),
    ("Shake", Some("shake")),
    ("Nod", Some("nod")),
    ("Explode", Some("explode")),
    ("Ripple", Some("ripple")),
    ("Bloom", Some("bloom")),
    ("Jitter", Some("jitter")),
];

/// Voice message recorder UI lifecycle state inside the composer capsule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VoiceRecorderPhase {
    Idle,
    Recording,
    Encoding,
}

enum VoiceCaptureSource {
    Live(VoiceRecorder),
    #[cfg(test)]
    Mock {
        caf_bytes: Vec<u8>,
        duration_secs: f32,
        peaks: Vec<f32>,
        cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
        encode_gate: Option<crossbeam_channel::Receiver<()>>,
    },
}

struct VoiceRecordSession {
    source: VoiceCaptureSource,
    meter_rx: crossbeam_channel::Receiver<VoiceMeterUpdate>,
    waveform: [f32; WAVEFORM_BARS],
    elapsed_secs: f32,
    started_at_s: f64,
    reply_to_guid: Option<String>,
}

enum VoiceEncodeResult {
    Ready {
        caf_bytes: Vec<u8>,
        local_path: Option<PathBuf>,
        duration_secs: f32,
        waveform_peaks: Vec<f32>,
        reply_to_guid: Option<String>,
        chat_id: String,
        recipients: Vec<String>,
        group_id: Option<String>,
        group_name: Option<String>,
    },
    Failed(String),
}

/// Persistent UI state for the Floating Liquid Glass Compose Capsule.
pub struct ComposerState {
    pub edit: ComposerEditState,
    capsule_height: Spring,
    pub plus_menu_open: bool,
    plus_menu_born: u64,
    pub effect_picker_open: bool,
    effect_picker_born: u64,
    effect_picker_tab: usize, // 0 = Bubble, 1 = Screen
    send_press_started: Option<f64>,
    send_long_press_fired: bool,
    focus_requested: bool,
    input_focused: bool,
    last_chat_key: Option<String>,
    typing_active: bool,
    typing_last_keystroke_s: f64,
    typing_last_sent_s: f64,
    typing_chat_id: Option<String>,
    next_temp_seq: u64,
    picker_tx: Sender<Vec<PathBuf>>,
    picker_rx: Receiver<Vec<PathBuf>>,
    voice_recording: Option<VoiceRecordSession>,
    voice_encoding: bool,
    voice_encode_tx: Sender<VoiceEncodeResult>,
    voice_encode_rx: Receiver<VoiceEncodeResult>,
    /// Memoized reply-banner `(author, snippet)` keyed by `(chat_id, reply_to_guid, chat_rev, contacts_rev)`.
    cached_reply_key: Option<(String, String, u64, u64)>,
    cached_reply_preview: Option<(String, String)>,
    /// Bounded TTL cache for staged file byte sizes (eliminates per-frame `fs::metadata` syscalls).
    staged_path_cache: PathStatusCache,
}

impl Default for ComposerState {
    fn default() -> Self {
        let (picker_tx, picker_rx) = mpsc::channel();
        let (voice_encode_tx, voice_encode_rx) = mpsc::channel();
        Self {
            edit: ComposerEditState::new(),
            capsule_height: Spring::new(52.0),
            plus_menu_open: false,
            plus_menu_born: 0,
            effect_picker_open: false,
            effect_picker_born: 0,
            effect_picker_tab: 0,
            send_press_started: None,
            send_long_press_fired: false,
            focus_requested: false,
            input_focused: false,
            last_chat_key: None,
            typing_active: false,
            typing_last_keystroke_s: 0.0,
            typing_last_sent_s: 0.0,
            typing_chat_id: None,
            next_temp_seq: 1,
            picker_tx,
            picker_rx,
            voice_recording: None,
            voice_encoding: false,
            voice_encode_tx,
            voice_encode_rx,
            cached_reply_key: None,
            cached_reply_preview: None,
            staged_path_cache: PathStatusCache::default(),
        }
    }
}

impl ComposerState {
    /// Create a new [`ComposerState`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Programmatically focus the multiline composer input on the next frame.
    pub fn request_focus(&mut self) {
        self.focus_requested = true;
    }

    /// Returns `true` when the multiline composer input currently holds keyboard focus.
    pub fn is_focused(&self) -> bool {
        self.input_focused
    }

    /// Current animated height of the floating compose capsule (in points).
    pub fn current_height(&self) -> f32 {
        self.capsule_height.value.max(52.0)
    }

    /// Close any open composer popovers (`+` menu or Send-with-Effect picker).
    /// Returns `true` if a popover was closed (useful for `Escape` priority stacks).
    pub fn close_popovers(&mut self) -> bool {
        let had = self.plus_menu_open || self.effect_picker_open;
        self.plus_menu_open = false;
        self.effect_picker_open = false;
        had
    }

    /// Current voice message recorder phase (`Idle`, `Recording`, or `Encoding`).
    pub fn voice_phase(&self) -> VoiceRecorderPhase {
        if self.voice_recording.is_some() {
            VoiceRecorderPhase::Recording
        } else if self.voice_encoding {
            VoiceRecorderPhase::Encoding
        } else {
            VoiceRecorderPhase::Idle
        }
    }

    /// Returns `true` while actively recording a voice message from the microphone.
    pub fn is_recording_voice(&self) -> bool {
        self.voice_recording.is_some()
    }

    /// Returns `true` while encoding a finished voice recording on a background thread.
    pub fn is_encoding_voice(&self) -> bool {
        self.voice_encoding
    }

    /// Current scrolling 36-bar voice recorder waveform (`0.0..=1.0`).
    pub fn voice_waveform(&self) -> [f32; WAVEFORM_BARS] {
        self.voice_recording
            .as_ref()
            .map(|s| s.waveform)
            .unwrap_or([0.0; WAVEFORM_BARS])
    }

    /// Current elapsed recording duration in seconds (`0.0` when idle).
    pub fn voice_elapsed_secs(&self) -> f32 {
        self.voice_recording
            .as_ref()
            .map(|s| s.elapsed_secs)
            .unwrap_or(0.0)
    }

    /// Cancel an active voice recording immediately, dropping [`VoiceRecorder`] and
    /// reaping its capture subprocess without sending.
    /// Returns `true` if an active recording was cancelled.
    pub fn cancel_voice_recording(&mut self) -> bool {
        let Some(session) = self.voice_recording.take() else {
            return false;
        };
        match session.source {
            VoiceCaptureSource::Live(recorder) => recorder.cancel(),
            #[cfg(test)]
            VoiceCaptureSource::Mock { cancelled, .. } => {
                cancelled.store(true, Ordering::Release);
            }
        }
        true
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_mock_voice_recording(
        &mut self,
        meter_rx: crossbeam_channel::Receiver<VoiceMeterUpdate>,
        reply_to_guid: Option<String>,
        started_at_s: f64,
        caf_bytes: Vec<u8>,
        duration_secs: f32,
        peaks: Vec<f32>,
        cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
        encode_gate: Option<crossbeam_channel::Receiver<()>>,
    ) {
        self.plus_menu_open = false;
        self.effect_picker_open = false;
        self.voice_encoding = false;
        self.voice_recording = Some(VoiceRecordSession {
            source: VoiceCaptureSource::Mock {
                caf_bytes,
                duration_secs,
                peaks,
                cancelled,
                encode_gate,
            },
            meter_rx,
            waveform: [0.0; WAVEFORM_BARS],
            elapsed_secs: 0.0,
            started_at_s,
            reply_to_guid,
        });
    }

    /// Enter Edit Mode on the latest outgoing non-unsent message in the active chat.
    /// Returns `true` if an editable message was found.
    pub fn begin_edit_last_outgoing(&mut self, state: &mut UiState) -> bool {
        let target = state
            .active_messages()
            .iter()
            .rev()
            .find(|m| m.is_from_me && !m.unsent && m.text.is_some())
            .cloned();
        if let Some(msg) = target {
            let text = msg.text.unwrap_or_default();
            let draft = state.active_draft_mut();
            draft.reply_to_guid = None;
            draft.editing_guid = Some(msg.guid);
            draft.text = text.clone();
            self.edit.move_to_end(&text);
            self.focus_requested = true;
            return true;
        }
        false
    }

    /// Paint the floating Liquid Glass Compose Capsule and return its animated height.
    #[allow(clippy::too_many_arguments)]
    pub fn paint(
        &mut self,
        ui: &mut Ui,
        state: &mut UiState,
        backend: &dyn BackendHandle,
        textures: &mut TextureCache,
        tokens: &ThemeTokens,
        glass: &GlassPresets,
        stage_rect: Rect,
    ) -> f32 {
        paint_composer_capsule(ui, self, state, backend, textures, tokens, glass, stage_rect)
    }

    fn spawn_file_dialog(&self, images_only: bool, waker: Option<Waker>) {
        let tx = self.picker_tx.clone();
        std::thread::spawn(move || {
            let mut dialog = rfd::FileDialog::new();
            if images_only {
                dialog = dialog.add_filter(
                    "Photos & Videos",
                    &["png", "jpg", "jpeg", "webp", "gif", "heic", "mp4", "mov"],
                );
            }
            if let Some(files) = dialog.pick_files() {
                if !files.is_empty() {
                    let _ = tx.send(files);
                    if let Some(w) = waker {
                        w.wake();
                    }
                }
            }
        });
    }

    fn stop_typing_if_needed(&mut self, state: &UiState, backend: &dyn BackendHandle) {
        if !self.typing_active {
            return;
        }
        self.typing_active = false;
        if let Some(chat_id) = self.typing_chat_id.take() {
            let (recipients, group_id) = state
                .chats
                .iter()
                .find(|c| c.id == chat_id)
                .map(|c| (c.participants.clone(), c.group_id.clone()))
                .unwrap_or_else(|| (vec![chat_id.clone()], None));
            backend.send(BackendCommand::SetTyping {
                chat_id,
                recipients,
                group_id,
                is_typing: false,
            });
        }
    }
}

/// Render the floating Liquid Glass Compose Capsule anchored at the bottom of `stage_rect`
/// in `Order::Bar`, plus its `+` popover and Send-with-Effect picker in `Order::Popup`.
///
/// Returns the current spring-animated height of the capsule so the timeline can match its
/// bottom scroll inset seamlessly.
#[allow(clippy::too_many_arguments)]
pub fn paint_composer_capsule(
    ui: &mut Ui,
    composer: &mut ComposerState,
    state: &mut UiState,
    backend: &dyn BackendHandle,
    textures: &mut TextureCache,
    tokens: &ThemeTokens,
    glass: &GlassPresets,
    stage_rect: Rect,
) -> f32 {
    let now = ui.ctx.time;

    // Drain any files chosen asynchronously from `rfd::FileDialog`.
    while let Ok(paths) = composer.picker_rx.try_recv() {
        let draft = state.active_draft_mut();
        for p in paths {
            if !draft.staged_files.contains(&p) {
                draft.staged_files.push(p);
            }
        }
        ui.ctx.request_repaint();
    }

    // Drain any background voice-message encode completion results.
    while let Ok(res) = composer.voice_encode_rx.try_recv() {
        composer.voice_encoding = false;
        match res {
            VoiceEncodeResult::Ready {
                caf_bytes,
                local_path,
                duration_secs,
                waveform_peaks,
                reply_to_guid,
                chat_id,
                recipients,
                group_id,
                group_name,
            } => {
                dispatch_voice_message_send(
                    ui,
                    composer,
                    state,
                    backend,
                    chat_id,
                    recipients,
                    group_id,
                    group_name,
                    caf_bytes,
                    local_path,
                    duration_secs,
                    waveform_peaks,
                    reply_to_guid,
                );
            }
            VoiceEncodeResult::Failed(err) => {
                log::warn!("Voice message encode failed: {err}");
                ui.ctx
                    .toast(Some(Icon::Warning), format!("Voice message failed: {err}"));
                ui.ctx.request_repaint();
            }
        }
    }

    // Stop outgoing typing indicator and cancel active voice recording on conversation switch.
    let draft_key = state.active_draft_key();
    if composer.last_chat_key.as_deref() != Some(draft_key.as_str()) {
        composer.stop_typing_if_needed(state, backend);
        if composer.cancel_voice_recording() {
            ui.ctx.request_repaint();
        }
        composer.last_chat_key = Some(draft_key.clone());
        composer.plus_menu_open = false;
        composer.effect_picker_open = false;
        if let Some(d) = state.drafts.get(&draft_key) {
            composer.edit.move_to_end(&d.text);
        }
    }

    // Poll live voice-recorder meter updates & handle Escape cancel cleanly (0 idle repaints when not recording).
    if composer.voice_recording.is_some() {
        if ui.ctx.input.take_key(Key::Escape) {
            composer.cancel_voice_recording();
            ui.ctx.request_repaint();
        } else if let Some(session) = composer.voice_recording.as_mut() {
            while let Ok(update) = session.meter_rx.try_recv() {
                session.waveform = update.waveform;
                session.elapsed_secs = update.elapsed.as_secs_f32();
            }
            let wall_elapsed = (now - session.started_at_s).max(0.0) as f32;
            if wall_elapsed > session.elapsed_secs {
                session.elapsed_secs = wall_elapsed;
            }
            ui.ctx.request_repaint_after(Duration::from_millis(33));
        }
    }

    // Check debounced typing idle timeout (`4.0s` without keystrokes).
    if composer.typing_active {
        let idle = now - composer.typing_last_keystroke_s;
        if idle >= TYPING_IDLE_TIMEOUT_S {
            composer.stop_typing_if_needed(state, backend);
        } else {
            let rem = (TYPING_IDLE_TIMEOUT_S - idle).max(0.05);
            ui.ctx.request_repaint_after(Duration::from_secs_f64(rem));
        }
    }

    // Ensure draft exists and inspect expandable shelves without cloning `DraftState` every frame.
    let _ = state.active_draft_mut();
    let voice_phase = composer.voice_phase();
    let in_voice_bar = voice_phase != VoiceRecorderPhase::Idle;
    let is_flat = tokens.is_flat();
    let pill_corner = tokens.pill_corner();
    let capsule_margin = tokens.composer_margin;
    let capsule_w = if is_flat {
        stage_rect.width().max(260.0)
    } else {
        (stage_rect.width() - (capsule_margin * 2.0 + 4.0)).max(260.0)
    };
    let capsule_pad_x = 10.0f32;
    let capsule_pad_y = 9.0f32;
    let inner_w = (capsule_w - capsule_pad_x * 2.0).max(200.0);

    let (
        draft_is_empty,
        is_edit,
        has_reply,
        has_files,
        has_subject,
        has_rich_bar,
        has_pending_fx,
        can_send_now,
        show_mic_btn,
        input_w,
        input_h,
    ) = {
        let draft = state.active_draft().expect("active draft ensured above");
        let empty = draft.is_empty();
        let editing = draft.editing_guid.is_some();
        let reply = draft.reply_to_guid.is_some();
        let files = !in_voice_bar && !draft.staged_files.is_empty();
        let subject = !in_voice_bar && draft.show_subject;
        let rich = !in_voice_bar && draft.show_rich_toolbar;
        let pending_fx = !in_voice_bar && draft.pending_effect.is_some();
        let can_send = !empty || (editing && !draft.text.trim().is_empty());
        let mic = !in_voice_bar && empty && !editing;
        let in_w = if mic {
            (inner_w - 34.0 - 34.0 - 34.0 - 22.0).max(120.0)
        } else {
            (inner_w - 34.0 - 34.0 - 16.0).max(120.0)
        };
        let in_h = if in_voice_bar {
            34.0
        } else {
            ComposerEditState::measure_box_height(ui, &draft.text, in_w)
        };
        (
            empty, editing, reply, files, subject, rich, pending_fx, can_send, mic, in_w, in_h,
        )
    };
    let _ = draft_is_empty;

    let active_is_sms = if state.composing_new_chat {
        !state.new_chat_recipients.is_empty()
            && state.new_chat_recipients.iter().all(|uri| {
                let norm = messages_types::normalize_handle(uri);
                norm.starts_with("tel:")
                    && matches!(
                        state
                            .reachability_cache
                            .get(uri)
                            .or_else(|| state.reachability_cache.get(&norm)),
                        Some(ReachabilityState::Unregistered)
                    )
            })
    } else {
        state
            .selected_chat_id
            .as_deref()
            .is_some_and(|cid| state.service_type_for_chat(cid).is_sms())
    };
    let accent_color = if active_is_sms {
        tokens.sms_green_solid
    } else {
        tokens.imessage_blue_solid
    };
    let sms_unavail_reason: Option<String> = if active_is_sms {
        match &state.sms_forwarding {
            SmsForwardingStatus::Unavailable { reason } => Some(reason.clone()),
            _ => None,
        }
    } else {
        None
    };

    let has_banner = if in_voice_bar {
        has_reply
    } else {
        has_reply || is_edit
    };

    let sms_banner_h = if sms_unavail_reason.is_some() { 34.0 } else { 0.0 };
    let banner_h = if has_banner { 36.0 } else { 0.0 };
    let files_h = if has_files { 64.0 } else { 0.0 };
    let subject_h = if has_subject { 34.0 } else { 0.0 };
    let rich_h = if has_rich_bar { 36.0 } else { 0.0 };
    let fx_badge_h = if has_pending_fx { 28.0 } else { 0.0 };

    let target_h = capsule_pad_y * 2.0
        + sms_banner_h
        + banner_h
        + files_h
        + subject_h
        + rich_h
        + fx_badge_h
        + input_h;

    if composer.capsule_height.step_within(
        target_h,
        ui.ctx.tuning(Tuning::new(0.26, 0.88)),
        ui.ctx.dt,
        0.1,
    ) {
        ui.ctx.request_repaint();
    }
    let anim_h = composer.capsule_height.value.max(52.0);

    let capsule_rect = if is_flat {
        Rect::from_min_size(
            vec2(stage_rect.min.x, stage_rect.max.y - anim_h),
            vec2(capsule_w, anim_h),
        )
    } else {
        Rect::from_min_size(
            vec2(
                stage_rect.min.x + capsule_margin,
                stage_rect.max.y - capsule_margin - anim_h,
            ),
            vec2(capsule_w, anim_h),
        )
    };
    state.marks.set("composer_capsule", capsule_rect);

    let mut plus_rect = Rect::NOTHING;
    let mut send_rect = Rect::NOTHING;
    let mut should_send_with: Option<Option<MessageEffect>> = None;
    let mut trigger_edit_last = false;
    let mut text_changed_this_frame = false;
    let mut trigger_start_voice = false;
    let mut trigger_cancel_voice = false;
    let mut trigger_send_voice = false;
    let mut trigger_check_sms_forwarding = false;

    // Resolve reply banner metadata with memoization (avoids O(N) scan per scroll frame and
    // ignores unrelated background-chat activity).
    if has_reply {
        let chat_id = state.selected_chat_id.as_deref().unwrap_or("");
        let reply_guid = state
            .active_draft()
            .and_then(|d| d.reply_to_guid.as_deref())
            .unwrap_or("");
        let chat_rev = state.chat_revision(chat_id);
        let contacts_rev = state.contacts_revision;
        let cache_hit = composer.cached_reply_key.as_ref().is_some_and(|(cid, g, crev, krev)| {
            cid == chat_id && g == reply_guid && *crev == chat_rev && *krev == contacts_rev
        });
        if !cache_hit {
            let preview = match state.message_by_guid(chat_id, reply_guid) {
                Some(m) => {
                    let author = if m.is_from_me {
                        "You".to_owned()
                    } else {
                        state.display_name_for(&m.sender)
                    };
                    let cleaned = m.text.as_deref().map(|s| s.replace('\u{FFFC}', ""));
                    let body = cleaned
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("Attachment");
                    (author, truncate_ellipsis(body, 54))
                }
                None => ("Message".to_owned(), "…".to_owned()),
            };
            composer.cached_reply_key = Some((
                chat_id.to_owned(),
                reply_guid.to_owned(),
                chat_rev,
                contacts_rev,
            ));
            composer.cached_reply_preview = Some(preview);
        }
    } else if composer.cached_reply_key.is_some() {
        composer.cached_reply_key = None;
        composer.cached_reply_preview = None;
    }

    let request_focus = std::mem::take(&mut composer.focus_requested);

    Panel::new("compose_capsule", capsule_rect)
        .order(Order::Bar)
        .material(glass.compose_capsule)
        .corner(tokens.composer_corner())
        .padding(0.0)
        .show(ui.ctx, |ui| {
            if is_flat {
                ui.painter().fill(
                    Rect::from_min_size(capsule_rect.min, vec2(capsule_rect.width(), 1.0)),
                    0.0,
                    tokens.chrome_divider,
                );
            }
            let content = Rect {
                min: capsule_rect.min + vec2(capsule_pad_x, capsule_pad_y),
                max: capsule_rect.max - vec2(capsule_pad_x, capsule_pad_y),
            };
            let mut y = content.min.y;

            // 0. Inline SMS Text Message Forwarding warning banner when unavailable on an SMS chat.
            if let Some(reason) = sms_unavail_reason.as_deref() {
                let srect = Rect::from_min_size(vec2(content.min.x, y), vec2(content.width(), 28.0));
                state.marks.set("composer_sms_warning", srect);
                ui.painter().fill(
                    srect,
                    tokens.row_corner(),
                    tokens
                        .status_warning
                        .alpha(if tokens.dark { 0.18 } else { 0.14 }),
                );

                let check_lbl =
                    ui.layout_text("Check Again", &TextStyle::new(11.5).weight(Weight::Semibold));
                let check_w = (check_lbl.size.x + 18.0).min((srect.width() * 0.42).max(64.0));
                let check_r = Rect::from_min_size(
                    vec2(srect.max.x - check_w - 4.0, srect.center().y - 11.0),
                    vec2(check_w, 22.0),
                );
                let ckid = ui.make_id("sms_forwarding_recheck");
                let ckresp = ui.interact(ckid, check_r, Sense::Click);
                if ckresp.hovered {
                    ui.ctx.cursor = Cursor::Pointer;
                }
                ui.painter().fill(
                    check_r,
                    Corner::Capsule,
                    tokens
                        .status_warning
                        .alpha(if ckresp.hovered { 0.28 } else { 0.18 }),
                );
                ui.painter()
                    .text_centered(check_r, &check_lbl, tokens.status_warning, 1.0);
                if ckresp.clicked {
                    trigger_check_sms_forwarding = true;
                }

                let text_avail_w = (check_r.min.x - srect.min.x - 16.0).max(20.0);
                let max_chars = ((text_avail_w / 6.5).floor() as usize).max(12);
                let clean_reason: String = reason
                    .chars()
                    .filter(|c| {
                        !c.is_control()
                            && !matches!(
                                c,
                                '\u{200E}'
                                    | '\u{200F}'
                                    | '\u{202A}'..='\u{202E}'
                                    | '\u{2066}'..='\u{2069}'
                                    | '\u{061C}'
                            )
                    })
                    .collect();
                let msg_str = if clean_reason.trim().is_empty() {
                    "SMS Forwarding unavailable — enable on iPhone".to_owned()
                } else {
                    truncate_ellipsis(&format!("SMS Forwarding: {}", clean_reason.trim()), max_chars)
                };
                let ml = ui.layout_text(&msg_str, &TextStyle::new(11.5).weight(Weight::Medium));
                let old_clip = ui.clip;
                ui.clip = old_clip.intersect(Rect::from_min_size(
                    srect.min,
                    vec2((check_r.min.x - srect.min.x - 6.0).max(0.0), srect.height()),
                ));
                ui.painter().text(
                    vec2(srect.min.x + 10.0, srect.center().y - ml.size.y * 0.5),
                    &ml,
                    tokens.status_warning,
                );
                ui.clip = old_clip;
                y += sms_banner_h;
            }

            // 1. Reply or Edit Banner strip.
            if has_banner {
                let brect = Rect::from_min_size(vec2(content.min.x, y), vec2(content.width(), 30.0));
                let banner_bg = if is_edit {
                    tokens.imessage_blue_solid.alpha(0.16)
                } else {
                    tokens.compose_well_fill
                };
                ui.painter().fill(brect, tokens.row_corner(), banner_bg);

                let (icon, title_str) = if is_edit {
                    (MsgIcon::ComposeSquarePencil, "Editing message".to_owned())
                } else if let Some((author, snippet)) = &composer.cached_reply_preview {
                    (
                        MsgIcon::ReplyCurve,
                        format!("Replying to {author}: “{snippet}”"),
                    )
                } else {
                    (MsgIcon::ReplyCurve, "Replying…".to_owned())
                };
                paint_icon(
                    ui,
                    vec2(brect.min.x + 16.0, brect.center().y),
                    13.0,
                    icon,
                    tokens.imessage_blue_solid,
                );
                let bl = ui.layout_text(&title_str, &TextStyle::new(12.5).weight(Weight::Medium));
                let txt_col = ui.surface.text_color();
                ui.painter().text(
                    vec2(brect.min.x + 28.0, brect.center().y - bl.size.y * 0.5),
                    &bl,
                    txt_col,
                );

                // Close `×` button on banner.
                let close_r = Rect::from_center_size(
                    vec2(brect.max.x - 16.0, brect.center().y),
                    vec2(22.0, 22.0),
                );
                let cid = ui.make_id("banner_close");
                let cresp = ui.interact(cid, close_r, Sense::Click);
                if cresp.hovered {
                    ui.ctx.cursor = Cursor::Pointer;
                    let fill = ui.surface.fill_color();
                    ui.painter().fill(close_r, Corner::Capsule, fill);
                }
                let sec_col = ui.surface.secondary_color();
                ui.painter().icon(close_r.center(), 11.0, Icon::Close, sec_col);
                if cresp.clicked {
                    let draft = state.active_draft_mut();
                    draft.reply_to_guid = None;
                    if draft.editing_guid.take().is_some() {
                        draft.text.clear();
                    }
                    ui.ctx.request_repaint();
                }

                y += banner_h;
            }

            // 2. Staged Attachment Preview Chips (`56x56` image thumbs + file chips with `×` remove).
            if has_files {
                let mut cx = content.min.x;
                let mut remove_idx: Option<usize> = None;
                if let Some(staged) = state.active_draft().map(|d| d.staged_files.as_slice()) {
                    for (idx, path) in staged.iter().enumerate() {
                        let filename = path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("file");
                        let is_img = is_image_path(filename);
                        let chip_size = if is_img {
                            vec2(56.0, 56.0)
                        } else {
                            vec2(168.0, 46.0)
                        };
                        if cx + chip_size.x > content.max.x {
                            break;
                        }
                        let cy = y + (56.0 - chip_size.y) * 0.5;
                        let chip_rect = Rect::from_min_size(vec2(cx, cy), chip_size);

                        if is_img {
                            match textures.get_or_request(ui.ctx, path, ImageRole::Avatar) {
                                TextureState::Ready(entry) => {
                                    ui.painter().image(
                                        chip_rect,
                                        Corner::Radius(12.0),
                                        entry.image_id,
                                        rect(0.0, 0.0, 1.0, 1.0),
                                        Color::WHITE,
                                    );
                                }
                                _ => {
                                    let sec_col = ui.surface.secondary_color();
                                    ui.painter().fill(
                                        chip_rect,
                                        Corner::Radius(12.0),
                                        tokens.compose_well_fill,
                                    );
                                    ui.painter().icon(
                                        chip_rect.center(),
                                        20.0,
                                        Icon::Photo,
                                        sec_col,
                                    );
                                }
                            }
                        } else {
                            ui.painter()
                                .fill(chip_rect, Corner::Radius(12.0), tokens.compose_well_fill);
                            ui.painter().stroke(
                                chip_rect,
                                Corner::Radius(12.0),
                                0.75,
                                tokens.compose_well_stroke,
                            );
                            ui.painter().icon(
                                vec2(chip_rect.min.x + 18.0, chip_rect.center().y),
                                16.0,
                                Icon::Folder,
                                tokens.imessage_blue_solid,
                            );
                            let nl = ui.layout_text(
                                &truncate_ellipsis(filename, 16),
                                &TextStyle::new(12.0).weight(Weight::Semibold),
                            );
                            let txt_col = ui.surface.text_color();
                            ui.painter().text(
                                vec2(chip_rect.min.x + 32.0, chip_rect.min.y + 8.0),
                                &nl,
                                txt_col,
                            );
                            let sz = composer.staged_path_cache.file_len(path, ui.ctx.time);
                            let sl = ui.layout_text(&format_bytes(sz), &TextStyle::new(10.5));
                            let sec_col = ui.surface.secondary_color();
                            ui.painter().text(
                                vec2(chip_rect.min.x + 32.0, chip_rect.min.y + 24.0),
                                &sl,
                                sec_col,
                            );
                        }

                        // Top-right `×` remove badge on staged chip.
                        let x_rect = Rect::from_center_size(
                            vec2(chip_rect.max.x - 4.0, chip_rect.min.y + 4.0),
                            vec2(18.0, 18.0),
                        );
                        let xid = ui.make_id(("remove_staged", idx));
                        let xresp = ui.interact(xid, x_rect, Sense::Click);
                        if xresp.hovered {
                            ui.ctx.cursor = Cursor::Pointer;
                        }
                        ui.painter().fill(
                            x_rect,
                            Corner::Capsule,
                            Color::hex(0x3A3A3C).alpha(if xresp.hovered { 0.98 } else { 0.85 }),
                        );
                        ui.painter()
                            .icon(x_rect.center(), 9.0, Icon::Close, Color::WHITE);
                        if xresp.clicked {
                            remove_idx = Some(idx);
                        }

                        cx += chip_size.x + 10.0;
                    }
                }
                if let Some(rm) = remove_idx {
                    let draft = state.active_draft_mut();
                    if rm < draft.staged_files.len() {
                        draft.staged_files.remove(rm);
                    }
                    ui.ctx.request_repaint();
                }
                y += files_h;
            }

            // 3. Optional Subject Line input field.
            if has_subject {
                let srect = Rect::from_min_size(vec2(content.min.x, y), vec2(content.width(), 28.0));
                let mut subj_val = state
                    .active_draft_mut()
                    .subject
                    .clone()
                    .unwrap_or_default();
                ui.in_rect("subject_field", srect, |ui| {
                    let r = ui.add(
                        TextEdit::new(&mut subj_val)
                            .hint("Subject")
                            .width(srect.width()),
                    );
                    if r.changed {
                        let draft = state.active_draft_mut();
                        draft.subject = if subj_val.is_empty() {
                            None
                        } else {
                            Some(subj_val)
                        };
                    }
                });
                y += subject_h;
            }

            // 4. Optional Rich Text & iOS 18 `TextEffect` formatting strip.
            if has_rich_bar {
                let rrect = Rect::from_min_size(vec2(content.min.x, y), vec2(content.width(), 30.0));
                paint_rich_text_toolbar(ui, rrect, state.active_draft_mut(), tokens);
                y += rich_h;
            }

            // 5. Pending Send-with-Effect badge (if chosen from Effect Picker).
            if has_pending_fx
                && let Some(fx_name) = state.active_draft().and_then(|d| d.pending_effect.clone())
            {
                let label = format!("✨ Send with {fx_name}");
                let ll = ui.layout_text(&label, &TextStyle::new(11.5).weight(Weight::Semibold));
                let pw = ll.size.x + 30.0;
                let prect = Rect::from_min_size(vec2(content.min.x, y), vec2(pw, 22.0));
                ui.painter().fill(
                    prect,
                    Corner::Capsule,
                    tokens.imessage_blue_solid.alpha(0.18),
                );
                ui.painter().text(
                    vec2(prect.min.x + 10.0, prect.center().y - ll.size.y * 0.5),
                    &ll,
                    tokens.imessage_blue_solid,
                );
                let x_r = Rect::from_center_size(
                    vec2(prect.max.x - 11.0, prect.center().y),
                    vec2(16.0, 16.0),
                );
                let xid = ui.make_id("clear_pending_fx");
                let xresp = ui.interact(xid, x_r, Sense::Click);
                if xresp.hovered {
                    ui.ctx.cursor = Cursor::Pointer;
                }
                ui.painter()
                    .icon(x_r.center(), 9.0, Icon::Close, tokens.imessage_blue_solid);
                if xresp.clicked {
                    state.active_draft_mut().pending_effect = None;
                    ui.ctx.request_repaint();
                }
                y += fx_badge_h;
            }

            // 6. Bottom Control Row: Recording Bar OR `[ + ] [ Multiline ComposerEdit ] [ Mic? ] [ ↑ Send ]`
            let row_bottom = content.max.y;
            let row_h = (row_bottom - y).max(34.0);
            let btn_y = row_bottom - 34.0;

            if voice_phase == VoiceRecorderPhase::Recording {
                composer.input_focused = false;
                let rec_red = Color::hex(0xFF3B30);

                // Left Trash / Cancel circular button.
                let cancel_rect =
                    Rect::from_min_size(vec2(content.min.x, btn_y), vec2(34.0, 34.0));
                state.marks.set("voice_cancel_btn", cancel_rect);
                let cancel_id = ui.make_id("voice_cancel");
                let cancel_resp = ui.interact(cancel_id, cancel_rect, Sense::Click);
                if cancel_resp.hovered {
                    ui.ctx.cursor = Cursor::Pointer;
                }
                ui.painter().fill(
                    cancel_rect,
                    Corner::Capsule,
                    rec_red.alpha(if cancel_resp.hovered { 0.24 } else { 0.14 }),
                );
                paint_icon(ui, cancel_rect.center(), 16.0, MsgIcon::TrashCan, rec_red);
                if cancel_resp.clicked {
                    trigger_cancel_voice = true;
                }

                // Right Stop & Send circular button.
                send_rect =
                    Rect::from_min_size(vec2(content.max.x - 34.0, btn_y), vec2(34.0, 34.0));
                state.marks.set("voice_send_btn", send_rect);
                let vsend_id = ui.make_id("voice_send");
                let vsend_resp = ui.interact(vsend_id, send_rect, Sense::Click);
                if vsend_resp.hovered {
                    ui.ctx.cursor = Cursor::Pointer;
                }
                ui.painter().fill(
                    send_rect,
                    Corner::Capsule,
                    if vsend_resp.hovered {
                        accent_color.fade(0.92)
                    } else {
                        accent_color
                    },
                );
                paint_icon(
                    ui,
                    send_rect.center(),
                    17.0,
                    MsgIcon::SendArrow,
                    Color::WHITE,
                );
                if vsend_resp.clicked {
                    trigger_send_voice = true;
                }

                // Pulsing red record dot + live `M:SS` elapsed timer.
                let (elapsed_secs, started_at, waveform) = composer
                    .voice_recording
                    .as_ref()
                    .map(|s| (s.elapsed_secs, s.started_at_s, s.waveform))
                    .unwrap_or((0.0, now, [0.0; WAVEFORM_BARS]));
                let pulse = 0.5 + 0.5 * ((now - started_at) * 4.5).sin() as f32;
                let dot_center = vec2(cancel_rect.max.x + 15.0, btn_y + 17.0);
                let halo_r = Rect::from_center_size(dot_center, vec2(14.0, 14.0));
                ui.painter()
                    .fill(halo_r, Corner::Capsule, rec_red.alpha(0.16 + 0.18 * pulse));
                let dot_r = Rect::from_center_size(dot_center, vec2(8.0, 8.0));
                ui.painter()
                    .fill(dot_r, Corner::Capsule, rec_red.alpha(0.65 + 0.35 * pulse));

                let time_label = format_duration_secs(elapsed_secs);
                let time_layout = ui.layout_text(
                    &time_label,
                    &TextStyle::new(13.0).weight(Weight::Semibold),
                );
                let time_x = dot_center.x + 11.0;
                let time_col = ui.surface.text_color();
                ui.painter().text(
                    vec2(time_x, btn_y + 17.0 - time_layout.size.y * 0.5),
                    &time_layout,
                    time_col,
                );

                // Live scrolling 36-bar waveform track inside rounded Liquid Glass well.
                let wave_left = (time_x + time_layout.size.x.max(32.0) + 10.0)
                    .min(send_rect.min.x - 40.0);
                let wave_w = (send_rect.min.x - 10.0 - wave_left).max(32.0);
                let well_rect = Rect::from_min_size(vec2(wave_left, btn_y), vec2(wave_w, 34.0));
                state.marks.set("voice_waveform", well_rect);
                ui.painter()
                    .fill(well_rect, Corner::Capsule, tokens.compose_well_fill);
                ui.painter().stroke(
                    well_rect,
                    Corner::Capsule,
                    0.75,
                    tokens.compose_well_stroke,
                );

                let pad_x = 12.0f32;
                let inner_wave_w = (well_rect.width() - pad_x * 2.0).max(16.0);
                let slot = inner_wave_w / WAVEFORM_BARS as f32;
                let bar_w = (slot * 0.56).clamp(1.8, 3.2);
                let cy = well_rect.center().y;
                for (i, &lvl) in waveform.iter().enumerate() {
                    let level = lvl.clamp(0.0, 1.0);
                    let bh = (3.5 + level * 20.5).min(24.0);
                    let bx = well_rect.min.x + pad_x + i as f32 * slot + (slot - bar_w) * 0.5;
                    let br = Rect::from_min_size(vec2(bx, cy - bh * 0.5), vec2(bar_w, bh));
                    let col = if level > 0.04 {
                        rec_red.alpha(0.55 + 0.45 * level)
                    } else {
                        ui.surface.tertiary_color().fade(0.55)
                    };
                    ui.painter().fill(br, Corner::Capsule, col);
                }
            } else if voice_phase == VoiceRecorderPhase::Encoding {
                composer.input_focused = false;
                let well_rect = Rect::from_min_size(
                    vec2(content.min.x, btn_y),
                    vec2((content.width() - 42.0).max(120.0), 34.0),
                );
                state.marks.set("voice_encoding_bar", well_rect);
                ui.painter()
                    .fill(well_rect, Corner::Capsule, tokens.compose_well_fill);
                let spin_rect = Rect::from_center_size(
                    vec2(well_rect.min.x + 19.0, well_rect.center().y),
                    vec2(16.0, 16.0),
                );
                ui.in_rect("voice_encode_spin", spin_rect, |ui| {
                    ui.add(Spinner::new().size(15.0));
                });
                let el = ui.layout_text(
                    "Encoding voice message…",
                    &TextStyle::new(13.0).weight(Weight::Medium),
                );
                let sec_col = ui.surface.secondary_color();
                ui.painter().text(
                    vec2(well_rect.min.x + 34.0, well_rect.center().y - el.size.y * 0.5),
                    &el,
                    sec_col,
                );

                // Disabled trailing send badge while encoding finishes.
                send_rect =
                    Rect::from_min_size(vec2(content.max.x - 34.0, btn_y), vec2(34.0, 34.0));
                ui.painter().fill(
                    send_rect,
                    Corner::Capsule,
                    tokens.imessage_blue_solid.alpha(0.35),
                );
                paint_icon(
                    ui,
                    send_rect.center(),
                    17.0,
                    MsgIcon::SendArrow,
                    Color::white(0.75),
                );
            } else {
                // Left `+` circular button.
                plus_rect = Rect::from_min_size(vec2(content.min.x, btn_y), vec2(34.0, 34.0));
                state.marks.set("composer_plus_btn", plus_rect);
                let plus_id = ui.make_id("composer_plus");
                let plus_resp = ui.interact(plus_id, plus_rect, Sense::Click);
                if plus_resp.hovered {
                    ui.ctx.cursor = Cursor::Pointer;
                }
                let plus_rot = ui.ctx.animate_bool(
                    plus_id.with("rot"),
                    composer.plus_menu_open,
                    Tuning::BOUNCY,
                );
                let plus_bg = if composer.plus_menu_open {
                    tokens.imessage_blue_solid
                } else {
                    ui.surface
                        .fill_color()
                        .fade(if plus_resp.hovered { 1.35 } else { 1.0 })
                };
                let plus_fg = if composer.plus_menu_open {
                    Color::WHITE
                } else {
                    ui.surface.text_color()
                };
                ui.painter().fill(plus_rect, pill_corner, plus_bg);
                // Draw crisp rotating `+` -> `×` cross lines.
                let c = plus_rect.center();
                let base_angle = plus_rot * std::f32::consts::FRAC_PI_4;
                for k in 0..2 {
                    let a = base_angle + k as f32 * std::f32::consts::FRAC_PI_2;
                    let v = vec2(a.cos(), a.sin()) * 6.5;
                    ui.painter().line(c - v, c + v, 2.0, plus_fg);
                }
                if plus_resp.clicked {
                    composer.plus_menu_open = !composer.plus_menu_open;
                    composer.plus_menu_born = ui.ctx.frame;
                    if composer.plus_menu_open {
                        composer.effect_picker_open = false;
                    }
                    ui.ctx.request_repaint();
                }

                // Center multiline auto-growing input well.
                let input_rect = Rect::from_min_size(
                    vec2(plus_rect.max.x + 8.0, y),
                    vec2(input_w, row_h),
                );
                state.marks.set("composer_input", input_rect);
                let input_id = Id::new(COMPOSER_INPUT_ID);
                let hint = if is_edit {
                    "Edit message…"
                } else if active_is_sms {
                    "Text Message · SMS"
                } else if state.composing_new_chat {
                    "iMessage"
                } else if let Some(cid) = state.selected_chat_id.as_deref() {
                    state.service_type_for_chat(cid).label()
                } else {
                    "iMessage"
                };

                // On `Ctrl+V` / `Super+V` while the composer input is focused, attempt clipboard
                // image paste ONLY when no pasted text was already delivered (so apps offering
                // both text and PNG paste text cleanly and never run image probes twice).
                let has_ctrl_v = ui.ctx.input.keys.iter().any(|(k, m)| {
                    *k == Key::Char('v') && (m.command || m.ctrl || m.super_key) && !m.alt
                });
                let had_pasted_text = !ui.ctx.input.text.is_empty();
                let mut tried_image_paste = false;
                if has_ctrl_v && !had_pasted_text && (composer.input_focused || request_focus) {
                    tried_image_paste = true;
                    if let Some(att) = try_paste_clipboard_image() {
                        let draft = state.active_draft_mut();
                        if !draft.staged_files.contains(&att.path) {
                            draft.staged_files.push(att.path);
                        }
                        ui.ctx.input.keys.retain(|(k, m)| {
                            !(*k == Key::Char('v')
                                && (m.command || m.ctrl || m.super_key)
                                && !m.alt)
                        });
                        ui.ctx.request_repaint();
                    }
                }

                let edit_out = {
                    let draft = state.active_draft_mut();
                    composer.edit.show(
                        ui,
                        input_id,
                        input_rect,
                        &mut draft.text,
                        hint,
                        has_banner,
                        request_focus,
                        tokens,
                    )
                };
                composer.input_focused = edit_out.focused;
                if has_ctrl_v
                    && !had_pasted_text
                    && !tried_image_paste
                    && edit_out.focused
                    && let Some(att) = try_paste_clipboard_image()
                {
                    let draft = state.active_draft_mut();
                    if !draft.staged_files.contains(&att.path) {
                        draft.staged_files.push(att.path);
                    }
                    ui.ctx.input.keys.retain(|(k, m)| {
                        !(*k == Key::Char('v') && (m.command || m.ctrl || m.super_key) && !m.alt)
                    });
                    ui.ctx.request_repaint();
                }

                text_changed_this_frame = edit_out.changed;
                if edit_out.toggle_bold {
                    let d = state.active_draft_mut();
                    d.active_bold = !d.active_bold;
                    d.show_rich_toolbar = true;
                }
                if edit_out.toggle_italic {
                    let d = state.active_draft_mut();
                    d.active_italic = !d.active_italic;
                    d.show_rich_toolbar = true;
                }
                if edit_out.toggle_underline {
                    let d = state.active_draft_mut();
                    d.active_underline = !d.active_underline;
                    d.show_rich_toolbar = true;
                }
                if edit_out.cancel_banner {
                    let d = state.active_draft_mut();
                    d.reply_to_guid = None;
                    if d.editing_guid.take().is_some() {
                        d.text.clear();
                    }
                }
                if edit_out.edit_last_outgoing {
                    trigger_edit_last = true;
                }
                if edit_out.open_effect_picker {
                    composer.effect_picker_open = true;
                    composer.effect_picker_born = ui.ctx.frame;
                    composer.plus_menu_open = false;
                    ui.ctx.request_repaint();
                }
                if edit_out.submitted && can_send_now {
                    should_send_with = Some(None);
                }

                // Voice Message Mic button (shown beside Send when composer text & attachments are empty).
                if show_mic_btn {
                    let mic_rect = Rect::from_min_size(
                        vec2(content.max.x - 34.0 - 6.0 - 34.0, btn_y),
                        vec2(34.0, 34.0),
                    );
                    state.marks.set("composer_mic_btn", mic_rect);
                    let mic_id = ui.make_id("composer_mic");
                    let mic_resp = ui.interact(mic_id, mic_rect, Sense::Click);
                    if mic_resp.hovered {
                        ui.ctx.cursor = Cursor::Pointer;
                    }
                    let mic_bg = ui
                        .surface
                        .fill_color()
                        .fade(if mic_resp.hovered { 1.35 } else { 1.0 });
                    let mic_fg = if mic_resp.hovered {
                        accent_color
                    } else {
                        ui.surface.secondary_color()
                    };
                    ui.painter().fill(mic_rect, pill_corner, mic_bg);
                    paint_icon(ui, mic_rect.center(), 16.5, MsgIcon::Microphone, mic_fg);
                    if mic_resp.clicked {
                        trigger_start_voice = true;
                    }
                }

                // Right Send button (click sends; right-click or >= 0.38s long-press opens Effect Picker).
                send_rect =
                    Rect::from_min_size(vec2(content.max.x - 34.0, btn_y), vec2(34.0, 34.0));
                state.marks.set("send_button", send_rect);
                let send_id = ui.make_id("composer_send");
                let send_resp = ui.interact(send_id, send_rect, Sense::Click);
                if send_resp.hovered && can_send_now {
                    ui.ctx.cursor = Cursor::Pointer;
                }

                let ready_t = ui
                    .ctx
                    .animate_bool(send_id.with("ready"), can_send_now, Tuning::BOUNCY);
                let btn_scale = 0.90 + 0.10 * ready_t;
                let draw_send = send_rect.scale_from_center(btn_scale, btn_scale);
                let send_bg = ui
                    .surface
                    .fill_color()
                    .lerp(accent_color, ready_t.clamp(0.0, 1.0));
                let send_fg = ui
                    .surface
                    .tertiary_color()
                    .lerp(Color::WHITE, ready_t.clamp(0.0, 1.0));
                ui.painter().fill(draw_send, pill_corner, send_bg);
                if is_edit {
                    ui.painter()
                        .icon(draw_send.center(), 16.0, Icon::Check, send_fg);
                } else {
                    paint_icon(ui, draw_send.center(), 17.0, MsgIcon::SendArrow, send_fg);
                }

                // Detect long-press (`>= 0.38s` held) or secondary-click on Send button -> Effect Picker!
                if send_resp.pressed {
                    composer.send_press_started = Some(now);
                    composer.send_long_press_fired = false;
                }
                if send_resp.held
                    && let Some(t0) = composer.send_press_started
                {
                    let held_for = now - t0;
                    if held_for >= LONG_PRESS_THRESHOLD_S && !composer.send_long_press_fired {
                        composer.send_long_press_fired = true;
                        composer.effect_picker_open = true;
                        composer.effect_picker_born = ui.ctx.frame;
                        composer.plus_menu_open = false;
                        ui.ctx.request_repaint();
                    } else if !composer.send_long_press_fired {
                        ui.ctx.request_repaint_after(Duration::from_secs_f64(
                            (LONG_PRESS_THRESHOLD_S - held_for).max(0.01),
                        ));
                    }
                }
                if send_resp.released {
                    composer.send_press_started = None;
                }
                if send_resp.secondary_clicked {
                    composer.effect_picker_open = !composer.effect_picker_open;
                    composer.effect_picker_born = ui.ctx.frame;
                    composer.plus_menu_open = false;
                    ui.ctx.request_repaint();
                } else if send_resp.clicked && !composer.send_long_press_fired && can_send_now {
                    should_send_with = Some(None);
                }
            }
        });

    if trigger_check_sms_forwarding {
        backend.send(BackendCommand::CheckSmsForwarding);
        ui.ctx.request_repaint();
    }

    if trigger_start_voice {
        start_live_voice_recording(ui, composer, state, backend, now);
    } else if trigger_cancel_voice {
        composer.cancel_voice_recording();
        ui.ctx.request_repaint();
    } else if trigger_send_voice {
        stop_and_encode_voice_recording(ui, composer, state);
    }

    if trigger_edit_last {
        composer.begin_edit_last_outgoing(state);
    }

    // Debounced outgoing typing indicator state machine.
    if text_changed_this_frame {
        let now_non_empty = state
            .active_draft()
            .is_some_and(|d| !d.text.trim().is_empty());
        if now_non_empty {
            composer.typing_last_keystroke_s = now;
            if let Some(chat) = state.active_chat().cloned() {
                let needs_wire = !composer.typing_active
                    || composer.typing_chat_id.as_deref() != Some(chat.id.as_str())
                    || (now - composer.typing_last_sent_s) >= TYPING_REFRESH_INTERVAL_S;
                if needs_wire {
                    composer.typing_active = true;
                    composer.typing_last_sent_s = now;
                    composer.typing_chat_id = Some(chat.id.clone());
                    backend.send(BackendCommand::SetTyping {
                        chat_id: chat.id,
                        recipients: chat.participants,
                        group_id: chat.group_id,
                        is_typing: true,
                    });
                }
            }
        } else {
            composer.stop_typing_if_needed(state, backend);
        }
    }

    // Paint Floating Liquid Glass `+` Popover Menu (`Order::Popup`).
    if composer.plus_menu_open {
        paint_plus_popover(ui, composer, state, glass, tokens, plus_rect, ui.ctx.screen);
    }

    // Paint Floating Liquid Glass "Send with Effect" Picker (`Order::Popup`).
    if composer.effect_picker_open {
        if let Some(chosen_fx) =
            paint_effect_picker_popover(ui, composer, state, glass, tokens, send_rect, ui.ctx.screen)
        {
            if can_send_now {
                should_send_with = Some(Some(chosen_fx));
            } else {
                state.active_draft_mut().pending_effect =
                    Some(effect_display_name(&chosen_fx).to_owned());
            }
            composer.effect_picker_open = false;
            ui.ctx.request_repaint();
        }
    }

    // Execute message send or edit commit if triggered.
    if let Some(override_effect) = should_send_with {
        dispatch_composer_submit(ui, composer, state, backend, override_effect);
    }

    anim_h
}

fn paint_rich_text_toolbar(
    ui: &mut Ui,
    rect: Rect,
    draft: &mut DraftState,
    tokens: &ThemeTokens,
) {
    let mut x = rect.min.x;
    let h = 24.0;
    let y = rect.min.y + 2.0;

    let style_toggles = [
        ("B", draft.active_bold, 0usize),
        ("I", draft.active_italic, 1),
        ("U", draft.active_underline, 2),
        ("S", draft.active_strikethrough, 3),
    ];
    for (label, active, idx) in style_toggles {
        let r = Rect::from_min_size(vec2(x, y), vec2(26.0, h));
        let id = ui.make_id(("rich_style", idx));
        let resp = ui.interact(id, r, Sense::Click);
        if resp.hovered {
            ui.ctx.cursor = Cursor::Pointer;
        }
        let bg = if active {
            tokens.imessage_blue_solid
        } else {
            tokens.compose_well_fill
        };
        let fg = if active {
            Color::WHITE
        } else {
            ui.surface.text_color()
        };
        ui.painter().fill(r, Corner::Radius(8.0), bg);
        let l = ui.layout_text(label, &TextStyle::new(12.0).weight(Weight::Bold));
        ui.painter().text_centered(r, &l, fg, 1.0);
        if resp.clicked {
            match idx {
                0 => draft.active_bold = !draft.active_bold,
                1 => draft.active_italic = !draft.active_italic,
                2 => draft.active_underline = !draft.active_underline,
                3 => draft.active_strikethrough = !draft.active_strikethrough,
                _ => {}
            }
            ui.ctx.request_repaint();
        }
        x += 30.0;
    }

    // Separator tick.
    let sep_col = ui.surface.separator_color();
    ui.painter().line(
        vec2(x + 2.0, y + 4.0),
        vec2(x + 2.0, y + h - 4.0),
        1.0,
        sep_col,
    );
    x += 10.0;

    // iOS 18 TextEffect chips (`Normal`, `Big`, `Small`, `Shake`, `Nod`, `Explode`, ...).
    for (idx, (label, fx_key)) in TEXT_EFFECT_CHIPS.iter().enumerate() {
        let l = ui.layout_text(label, &TextStyle::new(11.5).weight(Weight::Semibold));
        let w = l.size.x + 16.0;
        if x + w > rect.max.x {
            break;
        }
        let r = Rect::from_min_size(vec2(x, y), vec2(w, h));
        let id = ui.make_id(("text_fx_chip", idx));
        let resp = ui.interact(id, r, Sense::Click);
        if resp.hovered {
            ui.ctx.cursor = Cursor::Pointer;
        }
        let active = match (draft.active_text_effect.as_deref(), fx_key) {
            (None, None) => true,
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
            _ => false,
        };
        let bg = if active {
            tokens.imessage_blue_solid
        } else {
            tokens.compose_well_fill
        };
        let fg = if active {
            Color::WHITE
        } else {
            ui.surface.secondary_color()
        };
        ui.painter().fill(r, Corner::Capsule, bg);
        ui.painter().text_centered(r, &l, fg, 1.0);
        if resp.clicked {
            draft.active_text_effect = fx_key.map(str::to_owned);
            ui.ctx.request_repaint();
        }
        x += w + 5.0;
    }
}

fn paint_plus_popover(
    ui: &mut Ui,
    composer: &mut ComposerState,
    state: &mut UiState,
    glass: &GlassPresets,
    tokens: &ThemeTokens,
    anchor: Rect,
    viewport: Rect,
) {
    let items: [(&str, Icon, usize); 6] = [
        ("Photos & Videos…", Icon::Photo, 0),
        ("Attach File…", Icon::Folder, 1),
        ("Paste Image", Icon::Copy, 5),
        ("Send with Effect…", Icon::Star, 2),
        ("Rich Text & Effects", Icon::Pencil, 3),
        ("Toggle Subject Line", Icon::Layers, 4),
    ];

    let pop_w = 220.0f32;
    let row_h = 34.0f32;
    let pop_h = 14.0 + items.len() as f32 * row_h;
    let pop_rect = Rect::from_min_size(
        vec2(anchor.min.x, (anchor.min.y - pop_h - 10.0).max(viewport.min.y + 12.0)),
        vec2(pop_w, pop_h),
    )
    .clamp_inside(viewport.shrink(10.0));

    let pop_id = Id::new("composer_plus_popover");
    let layer = ui.ctx.layer(pop_id, Order::Popup);
    ui.ctx
        .interact(pop_id.with("block"), pop_rect, Rect::EVERYTHING, layer, Sense::Hover);

    let card_corner = tokens.card_corner();
    let row_corner = tokens.row_corner();
    let mut g = Glass::new(pop_rect, card_corner, glass.modal_sheet);
    let surf = ui.ctx.prepare_glass(pop_id.with("glass"), &mut g, false);
    {
        let mut p = ui.ctx.painter(layer, Rect::EVERYTHING);
        p.glass(&g);
        if tokens.is_flat() {
            p.fill(pop_rect, card_corner, tokens.elevated_scrim);
            p.stroke(pop_rect, card_corner, 1.0, tokens.card_stroke);
        }
    }

    let mut close = false;
    {
        let mut pui = Ui::new(ui.ctx, layer, pop_id.with("ui"), pop_rect.shrink(7.0));
        pui.surface = surf.surface();
        pui.spacing = 0.0;

        let subject_on = state.active_draft().is_some_and(|d| d.show_subject);
        let rich_on = state.active_draft().is_some_and(|d| d.show_rich_toolbar);

        for (label, icon, action) in items {
            let r = pui.allocate(vec2(pui.available_width(), row_h));
            let iid = pop_id.with(("item", action));
            let resp = pui.interact(iid, r, Sense::Click);
            if resp.hovered {
                pui.ctx.cursor = Cursor::Pointer;
                let fill = pui.surface.fill_color();
                pui.painter().fill(r, row_corner, fill);
            }
            let fg = pui.surface.text_color();
            pui.painter()
                .icon(vec2(r.min.x + 18.0, r.center().y), 15.0, icon, tokens.imessage_blue_solid);
            let l = pui.layout_text(label, &TextStyle::new(13.5).weight(Weight::Medium));
            pui.painter()
                .text(vec2(r.min.x + 34.0, r.center().y - l.size.y * 0.5), &l, fg);

            let checked = (action == 3 && rich_on) || (action == 4 && subject_on);
            if checked {
                pui.painter().icon(
                    vec2(r.max.x - 16.0, r.center().y),
                    14.0,
                    Icon::Check,
                    tokens.imessage_blue_solid,
                );
            }

            if resp.clicked {
                match action {
                    0 => composer.spawn_file_dialog(true, pui.ctx.waker()),
                    1 => composer.spawn_file_dialog(false, pui.ctx.waker()),
                    2 => {
                        composer.effect_picker_open = true;
                        composer.effect_picker_born = pui.ctx.frame;
                    }
                    3 => {
                        let d = state.active_draft_mut();
                        d.show_rich_toolbar = !d.show_rich_toolbar;
                    }
                    4 => {
                        let d = state.active_draft_mut();
                        d.show_subject = !d.show_subject;
                    }
                    5 => {
                        if let Some(att) = try_paste_clipboard_image() {
                            let d = state.active_draft_mut();
                            if !d.staged_files.contains(&att.path) {
                                d.staged_files.push(att.path);
                            }
                        } else {
                            pui.ctx.toast(Some(Icon::Photo), "No image on clipboard");
                        }
                    }
                    _ => {}
                }
                close = true;
            }
        }
    }

    let young = ui.ctx.frame <= composer.plus_menu_born + 1;
    if !young
        && (ui.ctx.input.take_key(rust_glass::input::Key::Escape)
            || ui.ctx.pressed_outside(pop_rect.union(anchor)))
    {
        close = true;
    }
    if close {
        composer.plus_menu_open = false;
        ui.ctx.request_repaint();
    }
}

fn paint_effect_picker_popover(
    ui: &mut Ui,
    composer: &mut ComposerState,
    state: &mut UiState,
    glass: &GlassPresets,
    tokens: &ThemeTokens,
    anchor: Rect,
    viewport: Rect,
) -> Option<MessageEffect> {
    let pop_w = 276.0f32;
    let is_screen = composer.effect_picker_tab == 1;
    let list_len = if is_screen {
        SCREEN_EFFECTS.len()
    } else {
        BUBBLE_EFFECTS.len()
    };
    let row_h = 32.0f32;
    let pop_h = 68.0 + list_len as f32 * row_h;
    let pop_rect = Rect::from_min_size(
        vec2(
            anchor.max.x - pop_w,
            (anchor.min.y - pop_h - 10.0).max(viewport.min.y + 12.0),
        ),
        vec2(pop_w, pop_h),
    )
    .clamp_inside(viewport.shrink(10.0));

    state.marks.set("effect_picker_popover", pop_rect);

    let pop_id = Id::new("composer_effect_picker");
    let layer = ui.ctx.layer(pop_id, Order::Popup);
    ui.ctx
        .interact(pop_id.with("block"), pop_rect, Rect::EVERYTHING, layer, Sense::Hover);

    let card_corner = tokens.card_corner();
    let pill_corner = tokens.pill_corner();
    let mut g = Glass::new(pop_rect, card_corner, glass.modal_sheet);
    let surf = ui.ctx.prepare_glass(pop_id.with("glass"), &mut g, false);
    {
        let mut p = ui.ctx.painter(layer, Rect::EVERYTHING);
        p.glass(&g);
        if tokens.is_flat() {
            p.fill(pop_rect, card_corner, tokens.elevated_scrim);
            p.stroke(pop_rect, card_corner, 1.0, tokens.card_stroke);
        }
    }

    let mut chosen: Option<MessageEffect> = None;
    {
        let mut pui = Ui::new(ui.ctx, layer, pop_id.with("ui"), pop_rect.shrink(10.0));
        pui.surface = surf.surface();
        pui.spacing = 4.0;

        // Title + Bubble | Screen segmented tabs.
        let title_r = pui.allocate(vec2(pui.available_width(), 18.0));
        let tl = pui.layout_text("Send with Effect", &TextStyle::new(12.5).weight(Weight::Bold));
        let title_col = pui.surface.text_color();
        pui.painter().text_centered(title_r, &tl, title_col, 1.0);

        let seg_r = pui.allocate(vec2(pui.available_width(), 28.0));
        pui.painter()
            .fill(seg_r, pill_corner, tokens.compose_well_fill);
        let half_w = seg_r.width() * 0.5;
        for (idx, label) in ["Bubble", "Screen"].iter().enumerate() {
            let tab_r = Rect::from_min_size(
                vec2(seg_r.min.x + idx as f32 * half_w + 2.0, seg_r.min.y + 2.0),
                vec2(half_w - 4.0, seg_r.height() - 4.0),
            );
            state.marks.set(
                if idx == 0 {
                    "effect_picker_tab_bubble"
                } else {
                    "effect_picker_tab_screen"
                },
                tab_r,
            );
            let tid = pop_id.with(("tab", idx));
            let resp = pui.interact(tid, tab_r, Sense::Click);
            if resp.hovered {
                pui.ctx.cursor = Cursor::Pointer;
            }
            let sel = composer.effect_picker_tab == idx;
            if sel {
                pui.painter()
                    .fill(tab_r, Corner::Capsule, tokens.imessage_blue_solid);
            }
            let ll = pui.layout_text(label, &TextStyle::new(12.0).weight(Weight::Semibold));
            let tab_fg = if sel {
                Color::WHITE
            } else {
                pui.surface.text_color()
            };
            pui.painter().text_centered(tab_r, &ll, tab_fg, 1.0);
            if resp.clicked {
                composer.effect_picker_tab = idx;
                pui.ctx.request_repaint();
            }
        }

        let effects_slice: &[MessageEffect] = if composer.effect_picker_tab == 1 {
            &SCREEN_EFFECTS
        } else {
            &BUBBLE_EFFECTS
        };

        pui.spacing = 0.0;
        for (idx, fx) in effects_slice.iter().enumerate() {
            let r = pui.allocate(vec2(pui.available_width(), row_h));
            let fid = pop_id.with(("fx", composer.effect_picker_tab, idx));
            let resp = pui.interact(fid, r, Sense::Click);
            if resp.hovered {
                pui.ctx.cursor = Cursor::Pointer;
                let hover_fill = pui.surface.fill_color();
                pui.painter().fill(r, Corner::Radius(11.0), hover_fill);
            }
            let name = effect_display_name(fx);
            state.marks.set(
                format!(
                    "effect_picker_{}",
                    name.to_ascii_lowercase().replace(' ', "_")
                ),
                r,
            );
            paint_icon(
                &mut pui,
                vec2(r.min.x + 16.0, r.center().y),
                13.5,
                MsgIcon::Sparkles,
                tokens.imessage_blue_solid,
            );
            let nl = pui.layout_text(name, &TextStyle::new(13.0).weight(Weight::Medium));
            let text_col = pui.surface.text_color();
            pui.painter().text(
                vec2(r.min.x + 30.0, r.center().y - nl.size.y * 0.5),
                &nl,
                text_col,
            );
            let arrow_l = pui.layout_text("Send ›", &TextStyle::new(11.5).weight(Weight::Semibold));
            pui.painter().text(
                vec2(r.max.x - arrow_l.size.x - 8.0, r.center().y - arrow_l.size.y * 0.5),
                &arrow_l,
                tokens.imessage_blue_solid,
            );

            if resp.clicked {
                chosen = Some(fx.clone());
            }
        }
    }

    let young = ui.ctx.frame <= composer.effect_picker_born + 1;
    if chosen.is_none()
        && !young
        && (ui.ctx.input.take_key(rust_glass::input::Key::Escape)
            || ui.ctx.pressed_outside(pop_rect.union(anchor)))
    {
        composer.effect_picker_open = false;
        ui.ctx.request_repaint();
    }

    chosen
}

fn dispatch_composer_submit(
    ui: &mut Ui,
    composer: &mut ComposerState,
    state: &mut UiState,
    backend: &dyn BackendHandle,
    override_effect: Option<MessageEffect>,
) {
    composer.stop_typing_if_needed(state, backend);

    let draft = state.active_draft_mut().clone();
    let trimmed = draft.text.trim().to_owned();

    // Edit commit path (`c = 118, et = 1`).
    if let Some(target_guid) = draft.editing_guid.clone() {
        if trimmed.is_empty() {
            return;
        }
        let chat_id = state.selected_chat_id.clone().unwrap_or_default();
        let recipients = state
            .active_chat()
            .map(|c| c.participants.clone())
            .unwrap_or_else(|| vec![chat_id.clone()]);
        backend.send(BackendCommand::EditMessage {
            chat_id,
            recipients,
            target_guid,
            part_index: 0,
            new_text: trimmed,
        });
        state.active_draft_mut().clear_after_send();
        composer.edit.move_to_end("");
        ui.ctx.request_repaint();
        return;
    }

    if draft.is_empty() {
        return;
    }

    // Resolve target chat_id and recipients (handles both active chat and `NewChat` mode).
    let (chat_id, recipients, group_id, group_name) = if state.composing_new_chat {
        if state.new_chat_recipients.is_empty() {
            ui.ctx
                .toast(Some(Icon::Warning), "Add at least one recipient first");
            return;
        }
        let recips = state.new_chat_recipients.clone();
        let cid = if recips.len() == 1 {
            recips[0].clone()
        } else {
            format!("group:{}", recips.join(","))
        };
        let gid = (recips.len() > 1).then(|| cid.clone());
        (cid, recips, gid, None)
    } else if let Some(chat) = state.active_chat() {
        (
            chat.id.clone(),
            chat.participants.clone(),
            chat.group_id.clone(),
            chat.is_group.then(|| chat.display_title.clone()),
        )
    } else {
        return;
    };

    // Resolve MessageEffect from override or draft pending_effect.
    let effect = override_effect.or_else(|| {
        draft
            .pending_effect
            .as_deref()
            .and_then(parse_effect_name)
    });

    // Build rich-text run if any rich style or iOS 18 text effect is toggled on.
    let text_effect = draft
        .active_text_effect
        .as_deref()
        .and_then(TextEffect::from_name);
    let rich_runs = if !trimmed.is_empty()
        && (draft.active_bold
            || draft.active_italic
            || draft.active_underline
            || draft.active_strikethrough
            || text_effect.is_some())
    {
        vec![RichTextRun {
            text: trimmed.clone(),
            bold: draft.active_bold,
            italic: draft.active_italic,
            underline: draft.active_underline,
            strikethrough: draft.active_strikethrough,
            effect: text_effect,
            mention_uri: None,
        }]
    } else {
        Vec::new()
    };

    // Build outgoing attachments from staged files.
    let attachments: Vec<OutgoingAttachment> = draft
        .staged_files
        .iter()
        .map(|p| {
            let filename = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("attachment")
                .to_owned();
            let size_bytes = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
            let mime_type = guess_mime_type(&filename).map(str::to_owned);
            OutgoingAttachment {
                path: p.clone(),
                filename,
                mime_type,
                size_bytes,
            }
        })
        .collect();

    // Auto-detect standalone URL for rich URL preview payload.
    let url_preview = if (trimmed.starts_with("https://") || trimmed.starts_with("http://"))
        && !trimmed.contains(char::is_whitespace)
    {
        Some(trimmed.clone())
    } else {
        None
    };

    composer.next_temp_seq += 1;
    let client_temp_guid = format!("TEMP-LOCAL-{:06}", composer.next_temp_seq);

    // Insert an immediate optimistic outgoing bubble (`Sending`) so the user sees zero latency on Enter.
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let optimistic_atts: Vec<messages_types::StoredAttachment> = attachments
        .iter()
        .enumerate()
        .map(|(i, a)| messages_types::StoredAttachment {
            guid: format!("{client_temp_guid}-att-{i}"),
            filename: Some(a.filename.clone()),
            mime_type: a.mime_type.clone(),
            uti: None,
            mmcs_url: None,
            mmcs_owner: None,
            size: Some(a.size_bytes),
            local_path: Some(a.path.to_string_lossy().into_owned()),
            ..Default::default()
        })
        .collect();
    let optimistic_msg = messages_types::MessageItem {
        guid: client_temp_guid.clone(),
        chat_id: chat_id.clone(),
        sender: state.self_handle.clone().unwrap_or_default(),
        is_from_me: true,
        timestamp_ns: Some(now_ns),
        text: if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.clone())
        },
        subject: draft.subject.clone(),
        rich_runs: rich_runs.clone(),
        reply_to_guid: draft.reply_to_guid.clone(),
        effect: effect.clone(),
        balloon: None,
        link_preview_image_path: None,
        attachments: optimistic_atts,
        is_audio_message: false,
        audio_peaks: None,
        active_reactions: Vec::new(),
        edits: Vec::new(),
        unsent: false,
        delivery: messages_types::DeliveryStatus::Sending,
        verified_pq3: true,
        read_by: Vec::new(),
    };
    state
        .messages_by_chat
        .entry(chat_id.clone())
        .or_default()
        .push(optimistic_msg);
    let rev = state.chat_revisions.entry(chat_id.clone()).or_insert(0);
    *rev = rev.wrapping_add(1);
    state.data_revision = state.data_revision.wrapping_add(1);

    // Trigger immediate local full-screen effect preview when sending with a Screen Effect.
    if let Some(fx) = &effect
        && is_screen_effect(fx)
    {
        state.active_screen_effect = Some((fx.clone(), ui.ctx.time));
    }

    backend.send(BackendCommand::SendMessage(SendMessageReq {
        client_temp_guid,
        chat_id: chat_id.clone(),
        recipients,
        group_id,
        group_name,
        text: trimmed,
        subject: draft.subject,
        reply_to_guid: draft.reply_to_guid.clone(),
        reply_to_part: draft.reply_to_guid.as_ref().map(|_| 0),
        effect,
        rich_runs,
        attachments,
        url_preview,
    }));

    state.active_draft_mut().clear_after_send();
    if state.composing_new_chat {
        state.composing_new_chat = false;
        state.selected_chat_id = Some(chat_id);
        state.new_chat_recipients.clear();
        state.new_chat_input.clear();
    }
    composer.edit.move_to_end("");
    ui.ctx.request_repaint();
}

fn resolve_composer_target(
    state: &UiState,
) -> Result<(String, Vec<String>, Option<String>, Option<String>), &'static str> {
    if state.composing_new_chat {
        if state.new_chat_recipients.is_empty() {
            return Err("Add at least one recipient first");
        }
        let recips = state.new_chat_recipients.clone();
        let cid = if recips.len() == 1 {
            recips[0].clone()
        } else {
            format!("group:{}", recips.join(","))
        };
        let gid = (recips.len() > 1).then(|| cid.clone());
        Ok((cid, recips, gid, None))
    } else if let Some(chat) = state.active_chat() {
        Ok((
            chat.id.clone(),
            chat.participants.clone(),
            chat.group_id.clone(),
            chat.is_group.then(|| chat.display_title.clone()),
        ))
    } else {
        Err("Select a conversation first")
    }
}

fn start_live_voice_recording(
    ui: &mut Ui,
    composer: &mut ComposerState,
    state: &UiState,
    backend: &dyn BackendHandle,
    now: f64,
) {
    if composer.voice_recording.is_some() || composer.voice_encoding {
        return;
    }
    if let Err(msg) = resolve_composer_target(state) {
        ui.ctx.toast(Some(Icon::Warning), msg);
        return;
    }
    composer.plus_menu_open = false;
    composer.effect_picker_open = false;
    composer.stop_typing_if_needed(state, backend);

    match VoiceRecorder::start(VoiceRecorderConfig::default()) {
        Ok(recorder) => {
            let meter_rx = recorder.meter_receiver().clone();
            let reply_to_guid = state
                .active_draft()
                .and_then(|d| d.reply_to_guid.clone());
            composer.voice_recording = Some(VoiceRecordSession {
                source: VoiceCaptureSource::Live(recorder),
                meter_rx,
                waveform: [0.0; WAVEFORM_BARS],
                elapsed_secs: 0.0,
                started_at_s: now,
                reply_to_guid,
            });
            ui.ctx.request_repaint();
        }
        Err(err) => {
            log::warn!("Failed to start voice recording: {err}");
            ui.ctx
                .toast(Some(Icon::Warning), format!("Microphone unavailable: {err}"));
            ui.ctx.request_repaint();
        }
    }
}

fn stop_and_encode_voice_recording(
    ui: &mut Ui,
    composer: &mut ComposerState,
    state: &UiState,
) {
    let Some(session) = composer.voice_recording.take() else {
        return;
    };
    let (chat_id, recipients, group_id, group_name) = match resolve_composer_target(state) {
        Ok(target) => target,
        Err(msg) => {
            match session.source {
                VoiceCaptureSource::Live(recorder) => recorder.cancel(),
                #[cfg(test)]
                VoiceCaptureSource::Mock { cancelled, .. } => {
                    cancelled.store(true, Ordering::Release);
                }
            }
            ui.ctx.toast(Some(Icon::Warning), msg);
            ui.ctx.request_repaint();
            return;
        }
    };

    let reply_to_guid = state
        .active_draft()
        .and_then(|d| d.reply_to_guid.clone())
        .or(session.reply_to_guid);
    let tx = composer.voice_encode_tx.clone();
    let waker = ui.ctx.waker();
    composer.voice_encoding = true;

    let spawn_res = std::thread::Builder::new()
        .name("enclave-voice-encode".to_owned())
        .spawn(move || {
            let result = match session.source {
                VoiceCaptureSource::Live(recorder) => match recorder.stop_and_encode() {
                    Ok(rec) => match std::fs::read(&rec.path) {
                        Ok(caf_bytes) if !caf_bytes.is_empty() => VoiceEncodeResult::Ready {
                            caf_bytes,
                            local_path: Some(rec.path),
                            duration_secs: rec.duration.as_secs_f32(),
                            waveform_peaks: rec.peaks,
                            reply_to_guid,
                            chat_id,
                            recipients,
                            group_id,
                            group_name,
                        },
                        Ok(_) => VoiceEncodeResult::Failed("encoded audio file is empty".into()),
                        Err(err) => {
                            VoiceEncodeResult::Failed(format!("failed reading audio file: {err}"))
                        }
                    },
                    Err(err) => VoiceEncodeResult::Failed(err.to_string()),
                },
                #[cfg(test)]
                VoiceCaptureSource::Mock {
                    caf_bytes,
                    duration_secs,
                    peaks,
                    encode_gate,
                    ..
                } => {
                    if let Some(gate) = encode_gate {
                        let _ = gate.recv();
                    }
                    VoiceEncodeResult::Ready {
                        caf_bytes,
                        local_path: None,
                        duration_secs,
                        waveform_peaks: peaks,
                        reply_to_guid,
                        chat_id,
                        recipients,
                        group_id,
                        group_name,
                    }
                }
            };
            let _ = tx.send(result);
            if let Some(w) = waker {
                w.wake();
            }
        });

    if let Err(err) = spawn_res {
        composer.voice_encoding = false;
        log::warn!("Failed to spawn voice encode thread: {err}");
        ui.ctx
            .toast(Some(Icon::Warning), "Voice message encode unavailable");
    }
    ui.ctx.request_repaint();
}

#[allow(clippy::too_many_arguments)]
fn dispatch_voice_message_send(
    ui: &mut Ui,
    composer: &mut ComposerState,
    state: &mut UiState,
    backend: &dyn BackendHandle,
    chat_id: String,
    recipients: Vec<String>,
    group_id: Option<String>,
    group_name: Option<String>,
    caf_bytes: Vec<u8>,
    local_path: Option<PathBuf>,
    duration_secs: f32,
    waveform_peaks: Vec<f32>,
    reply_to_guid: Option<String>,
) {
    composer.next_temp_seq += 1;
    let client_temp_guid = format!("TEMP-LOCAL-{:06}", composer.next_temp_seq);
    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);

    let peaks = if waveform_peaks.is_empty() {
        vec![0.25; WAVEFORM_BARS]
    } else {
        waveform_peaks
    };

    let optimistic_att = messages_types::StoredAttachment {
        guid: format!("{client_temp_guid}-att-0"),
        filename: Some("Audio Message.caf".to_owned()),
        mime_type: Some(VOICE_CAF_MIME.to_owned()),
        uti: Some(VOICE_CAF_UTI.to_owned()),
        mmcs_url: None,
        mmcs_owner: None,
        size: Some(caf_bytes.len() as u64),
        local_path: local_path.map(|p| p.to_string_lossy().into_owned()),
        ..Default::default()
    };

    let optimistic_msg = messages_types::MessageItem {
        guid: client_temp_guid.clone(),
        chat_id: chat_id.clone(),
        sender: state.self_handle.clone().unwrap_or_default(),
        is_from_me: true,
        timestamp_ns: Some(now_ns),
        text: Some(format_duration_secs(duration_secs)),
        subject: None,
        rich_runs: Vec::new(),
        reply_to_guid: reply_to_guid.clone(),
        effect: None,
        balloon: None,
        link_preview_image_path: None,
        attachments: vec![optimistic_att],
        is_audio_message: true,
        audio_peaks: Some(peaks.clone()),
        active_reactions: Vec::new(),
        edits: Vec::new(),
        unsent: false,
        delivery: messages_types::DeliveryStatus::Sending,
        verified_pq3: true,
        read_by: Vec::new(),
    };
    state
        .messages_by_chat
        .entry(chat_id.clone())
        .or_default()
        .push(optimistic_msg);
    let rev = state.chat_revisions.entry(chat_id.clone()).or_insert(0);
    *rev = rev.wrapping_add(1);
    state.data_revision = state.data_revision.wrapping_add(1);

    backend.send(BackendCommand::SendVoiceMessage {
        client_temp_guid,
        chat_id: chat_id.clone(),
        recipients,
        group_id,
        group_name,
        caf_bytes,
        duration_secs,
        waveform_peaks: peaks,
        reply_to_guid,
    });

    state.active_draft_mut().reply_to_guid = None;
    if state.composing_new_chat {
        state.composing_new_chat = false;
        state.selected_chat_id = Some(chat_id);
        state.new_chat_recipients.clear();
        state.new_chat_input.clear();
    }
    ui.ctx.request_repaint();
}

fn parse_effect_name(name: &str) -> Option<MessageEffect> {
    match name.trim().to_ascii_lowercase().as_str() {
        "slam" => Some(MessageEffect::Slam),
        "loud" => Some(MessageEffect::Loud),
        "gentle" => Some(MessageEffect::Gentle),
        "invisible ink" | "invisibleink" => Some(MessageEffect::InvisibleInk),
        "echo" => Some(MessageEffect::Echo),
        "spotlight" => Some(MessageEffect::Spotlight),
        "balloons" => Some(MessageEffect::Balloons),
        "confetti" => Some(MessageEffect::Confetti),
        "love" | "hearts" => Some(MessageEffect::Love),
        "lasers" => Some(MessageEffect::Lasers),
        "fireworks" => Some(MessageEffect::Fireworks),
        "shooting star" | "shootingstar" => Some(MessageEffect::ShootingStar),
        "celebration" => Some(MessageEffect::Celebration),
        other if other.starts_with("com.apple.") => Some(MessageEffect::from_id(name)),
        _ => None,
    }
}

fn is_image_path(filename: &str) -> bool {
    let b = filename.as_bytes();
    let ends = |suf: &[u8]| b.len() >= suf.len() && b[b.len() - suf.len()..].eq_ignore_ascii_case(suf);
    ends(b".png")
        || ends(b".jpg")
        || ends(b".jpeg")
        || ends(b".webp")
        || ends(b".gif")
        || ends(b".heic")
}

fn guess_mime_type(filename: &str) -> Option<&'static str> {
    let ext = filename.rsplit('.').next()?.to_ascii_lowercase();
    match ext.as_str() {
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "gif" => Some("image/gif"),
        "webp" => Some("image/webp"),
        "heic" => Some("image/heic"),
        "pdf" => Some("application/pdf"),
        "zip" => Some("application/zip"),
        "txt" | "md" | "rs" => Some("text/plain"),
        "mp4" => Some("video/mp4"),
        "mov" => Some("video/quicktime"),
        "caf" => Some("audio/x-caf"),
        "m4a" => Some("audio/mp4"),
        _ => Some("application/octet-stream"),
    }
}

/// Select the preferred image MIME type from `wl-paste --list-types` output.
pub fn select_clipboard_image_mime(list_types: &str) -> Option<&'static str> {
    let mut has_jpeg = false;
    let mut has_webp = false;
    for raw in list_types.lines() {
        let mime = raw.trim();
        if mime.eq_ignore_ascii_case("image/png") {
            return Some("image/png");
        }
        if mime.eq_ignore_ascii_case("image/jpeg") {
            has_jpeg = true;
        } else if mime.eq_ignore_ascii_case("image/webp") {
            has_webp = true;
        }
    }
    if has_jpeg {
        Some("image/jpeg")
    } else if has_webp {
        Some("image/webp")
    } else {
        None
    }
}

fn is_valid_image_magic(mime_type: &str, bytes: &[u8]) -> bool {
    match mime_type {
        "image/png" => bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]),
        "image/jpeg" => bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF,
        "image/webp" => bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP",
        _ => !bytes.is_empty(),
    }
}

fn read_bounded_stdout(cmd: &mut Command, max_bytes: usize) -> Option<Vec<u8>> {
    messages_types::read_bounded_stdout_with_timeout(
        cmd,
        max_bytes,
        messages_types::CLIPBOARD_PASTE_TIMEOUT,
    )
}

fn read_clipboard_image_bytes() -> Option<(&'static str, Vec<u8>)> {
    let has_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
    if has_wayland {
        let list_bytes = read_bounded_stdout(
            Command::new("wl-paste").arg("--list-types"),
            64 * 1024,
        )?;
        let mime = select_clipboard_image_mime(&String::from_utf8_lossy(&list_bytes))?;
        let bytes = read_bounded_stdout(
            Command::new("wl-paste").args(["--type", mime]),
            MAX_CLIPBOARD_IMAGE_BYTES,
        )?;
        if !is_valid_image_magic(mime, &bytes) {
            return None;
        }
        Some((mime, bytes))
    } else {
        let bytes = read_bounded_stdout(
            Command::new("xclip").args(["-selection", "clipboard", "-t", "image/png", "-o"]),
            MAX_CLIPBOARD_IMAGE_BYTES,
        )?;
        if !is_valid_image_magic("image/png", &bytes) {
            return None;
        }
        Some(("image/png", bytes))
    }
}

/// Private staging directory for clipboard-pasted images (`$XDG_CACHE_HOME/enclave-messages/clipboard`
/// or `~/.cache/enclave-messages/clipboard`).
pub fn clipboard_staging_dir() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME")
        && !xdg.is_empty()
    {
        return Some(PathBuf::from(xdg).join("enclave-messages").join("clipboard"));
    }
    let home = std::env::var_os("HOME")?;
    if home.is_empty() {
        return None;
    }
    Some(
        PathBuf::from(home)
            .join(".cache")
            .join("enclave-messages")
            .join("clipboard"),
    )
}

/// Write captured clipboard image bytes into `dir` (`0700` on Unix) as `pasted_<unix_ms>.<ext>`
/// with `0600` Unix permissions and construct an [`OutgoingAttachment`].
pub fn stage_clipboard_image_bytes(
    dir: &Path,
    mime_type: &str,
    bytes: &[u8],
) -> std::io::Result<OutgoingAttachment> {
    if bytes.is_empty() || bytes.len() > MAX_CLIPBOARD_IMAGE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "clipboard image payload is empty or exceeds 32 MiB limit",
        ));
    }
    if !is_valid_image_magic(mime_type, bytes) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "clipboard payload does not match image signature",
        ));
    }

    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }

    let ext = match mime_type {
        "image/jpeg" => "jpg",
        "image/webp" => "webp",
        _ => "png",
    };
    let unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);

    let mut attempt = 0u64;
    let (path, filename, mut file) = loop {
        let filename = if attempt == 0 {
            format!("pasted_{unix_ms}.{ext}")
        } else {
            let seq = CLIPBOARD_PASTE_SEQ.fetch_add(1, Ordering::Relaxed);
            format!("pasted_{unix_ms}_{seq}.{ext}")
        };
        let path = dir.join(&filename);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&path) {
            Ok(f) => break (path, filename, f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt < 16 => {
                attempt += 1;
            }
            Err(e) => return Err(e),
        }
    };

    file.write_all(bytes)?;
    file.flush()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    }

    Ok(OutgoingAttachment {
        path,
        filename,
        mime_type: Some(mime_type.to_owned()),
        size_bytes: bytes.len() as u64,
    })
}

/// Attempt to read an image from the Wayland (`wl-paste`) or X11 (`xclip`) clipboard,
/// write it into the private `0700` staging directory as a `0600` file, and return the
/// resulting [`OutgoingAttachment`].
pub fn try_paste_clipboard_image() -> Option<OutgoingAttachment> {
    let (mime, bytes) = read_clipboard_image_bytes()?;
    let dir = clipboard_staging_dir()?;
    match stage_clipboard_image_bytes(&dir, mime, &bytes) {
        Ok(att) => Some(att),
        Err(err) => {
            log::warn!("Failed to stage pasted clipboard image: {err}");
            None
        }
    }
}
