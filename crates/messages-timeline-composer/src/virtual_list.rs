//! Variable-height prefix-sum virtualized timeline (`VirtualTimeline`).
//!
//! - Maintains `O(log N)` visible-slice lookup over variable-height rows so 50,000-message chats
//!   only measure and paint rows intersecting the visible viewport (+ overscan buffer).
//! - Anchors new chats cleanly at the bottom without frame-1 rubber-band artifacts.
//! - Auto-scrolls when pinned to bottom; displays a floating Liquid Glass `"↓ New Messages"` pill
//!   when scrolled up in history.
//! - Supports smooth spring-animated `scroll_to_guid` jump with a highlight pulse.

use std::collections::HashMap;
use std::ops::Range;

use messages_theme::{BubblePainter, ScreenEffectsEngine, TextureCache};
use messages_types::{
    BackendCommand, BackendHandle, ConnectionState, GlassPresets, ParsedBalloon, ReceiptKind,
    ThemeTokens, TimelineRow, UiState, extract_core_guid,
};
use rust_glass::animation::{Spring, Tuning};
use rust_glass::context::Cursor;
use rust_glass::input::Key;
use rust_glass::prelude::{
    Align, Button, Color, Corner, Glass, Icon, Id, Order, Rect, ScrollArea, Sense, Spinner,
    TextStyle, Ui, Vec2, Weight, vec2,
};
use rust_glass::widgets::scroll::{scroll_offset, set_scroll_offset};

use crate::clustering::{build_timeline_rows, vertical_gap_after_cluster};
use crate::composer::COMPOSER_INPUT_ID;
use crate::media_cards::AudioPlaybackState;
use crate::message_row::{MessageRowContext, paint_timeline_row};
use crate::video_player::InlineVideoState;

/// Maximum readable content column width on ultrawide monitors.
pub const TIMELINE_MAX_COLUMN_W: f32 = 860.0;
/// Overscan above and below the viewport (in points) for seamless 120 Hz scrolling.
const OVERSCAN_PT: f32 = 280.0;
/// Distance from the bottom edge considered "pinned to bottom".
const PIN_BOTTOM_THRESHOLD_PT: f32 = 38.0;
/// Duration (seconds) of the jump-to-message highlight halo pulse.
pub const HIGHLIGHT_PULSE_DURATION_S: f64 = 1.4;
/// ScrollArea identifier inside the timeline stage.
pub const TIMELINE_SCROLL_ID: &str = "timeline";
/// Minimum horizontal pointer movement (points) in the reply direction to engage drag-to-reply.
pub const DRAG_REPLY_ENGAGE_PT: f32 = 10.0;
/// Horizontal bubble translation (points) at which drag-to-reply arms and triggers on release.
pub const DRAG_REPLY_THRESHOLD_PT: f32 = 42.0;
/// Maximum rubber-banded horizontal bubble translation (points) during drag-to-reply.
pub const DRAG_REPLY_MAX_OFFSET_PT: f32 = 58.0;
/// Rubber-band damping slope applied past [`DRAG_REPLY_THRESHOLD_PT`].
pub const DRAG_REPLY_RUBBER_FACTOR: f32 = 0.28;
/// Snap-back settle threshold (points); below this offset the spring snaps strictly to `0.0`.
pub const DRAG_REPLY_SETTLE_EPS_PT: f32 = 0.25;

/// Compute the rubber-banded horizontal drag-to-reply offset for a raw pointer X delta.
///
/// Incoming bubbles (`!is_from_me`) pull right (`> 0`), outgoing bubbles (`is_from_me`) pull
/// left (`< 0`). Past `42 pt`, motion damps by `0.28` and caps at `±58 pt`.
pub fn drag_reply_damped_offset(raw_dx: f32, is_from_me: bool) -> f32 {
    let directed = if is_from_me { -raw_dx } else { raw_dx };
    if directed <= 0.0 {
        return 0.0;
    }
    let mag = if directed <= DRAG_REPLY_THRESHOLD_PT {
        directed
    } else {
        (DRAG_REPLY_THRESHOLD_PT + (directed - DRAG_REPLY_THRESHOLD_PT) * DRAG_REPLY_RUBBER_FACTOR)
            .min(DRAG_REPLY_MAX_OFFSET_PT)
    };
    if is_from_me { -mag } else { mag }
}

/// Active or snapping-back horizontal drag-to-reply state for message bubbles.
#[derive(Clone, Debug, Default)]
pub struct DragReplyState {
    active: Option<ActiveDragReply>,
    snap_back: Option<SnapBackDragReply>,
}

#[derive(Clone, Debug)]
struct ActiveDragReply {
    guid: String,
    is_from_me: bool,
    start_pointer: Vec2,
    engaged: bool,
    offset_x: f32,
}

#[derive(Clone, Debug)]
struct SnapBackDragReply {
    guid: String,
    spring: Spring,
}

impl DragReplyState {
    /// Record a primary-press drag candidate on a non-unsent message bubble.
    pub fn begin_candidate(&mut self, guid: String, is_from_me: bool, start_pointer: Vec2) {
        self.active = Some(ActiveDragReply {
            guid,
            is_from_me,
            start_pointer,
            engaged: false,
            offset_x: 0.0,
        });
    }

    /// Immediately clear all active drag and snap-back state (e.g. on chat switch).
    pub fn cancel(&mut self) {
        self.active = None;
        self.snap_back = None;
    }

    /// Cancel an active drag without triggering reply, smoothly snapping back if displaced.
    pub fn cancel_with_snap_back(&mut self) {
        if let Some(a) = self.active.take()
            && a.engaged
            && a.offset_x.abs() > DRAG_REPLY_SETTLE_EPS_PT
        {
            self.snap_back = Some(SnapBackDragReply {
                guid: a.guid,
                spring: Spring::new(a.offset_x),
            });
        }
    }

    /// Current horizontal translation offset in points for `guid` (`0.0` when idle).
    pub fn offset_for(&self, guid: &str) -> f32 {
        if let Some(a) = &self.active
            && a.engaged
            && a.guid == guid
        {
            return a.offset_x;
        }
        if let Some(sb) = &self.snap_back
            && sb.guid == guid
        {
            return sb.spring.value;
        }
        0.0
    }

    /// Returns `true` while a horizontal drag-to-reply gesture is actively engaged.
    pub fn is_engaged(&self) -> bool {
        self.active.as_ref().is_some_and(|a| a.engaged)
    }

    /// Returns `true` when the currently engaged drag has crossed the `42 pt` reply threshold.
    pub fn is_armed(&self) -> bool {
        self.active
            .as_ref()
            .is_some_and(|a| a.engaged && a.offset_x.abs() >= DRAG_REPLY_THRESHOLD_PT)
    }

    /// Returns `true` while a post-release snap-back spring is still settling.
    pub fn is_animating(&self) -> bool {
        self.snap_back.is_some()
    }

    /// Advance drag detection, armed reply trigger on release, Escape cancellation,
    /// and critically-damped `~140 ms` snap-back animation (0 idle repaints once settled).
    pub(crate) fn update(&mut self, ui: &mut Ui, state: &mut UiState) {
        let modal_open = state.active_tapback_target.is_some()
            || state.lightbox_target.is_some()
            || state.group_info_open
            || state.settings_open
            || state.setup_wizard_open
            || state.icloud_unlock_open;

        // Cancel cleanly on Escape, modal appearance, or window focus loss.
        if self.active.is_some()
            && (modal_open
                || !ui.ctx.input.focused
                || ui.ctx.input.take_key(Key::Escape))
        {
            let was_engaged = self.is_engaged();
            self.cancel_with_snap_back();
            if was_engaged || self.snap_back.is_some() {
                ui.ctx.request_repaint();
            }
        }

        // Advance active drag candidate / engaged gesture.
        if let Some(mut active) = self.active.take() {
            let wheeled = ui.ctx.input.scroll.y.abs() > 0.01;
            if !active.engaged && wheeled {
                // Wheel scroll cancels an unengaged drag candidate immediately.
            } else {
                let mut cancelled_vertical = false;
                if let Some(ptr) = ui.ctx.input.pointer {
                    let delta = ptr - active.start_pointer;
                    let directed_dx = if active.is_from_me { -delta.x } else { delta.x };
                    if !active.engaged {
                        if directed_dx >= DRAG_REPLY_ENGAGE_PT && delta.x.abs() > 1.5 * delta.y.abs()
                        {
                            active.engaged = true;
                            active.offset_x = drag_reply_damped_offset(delta.x, active.is_from_me);
                            if self
                                .snap_back
                                .as_ref()
                                .is_some_and(|sb| sb.guid == active.guid)
                            {
                                self.snap_back = None;
                            }
                            ui.ctx.grab(Id::new("timeline_drag_reply"));
                            ui.ctx.request_repaint();
                        } else if delta.y.abs() >= DRAG_REPLY_ENGAGE_PT
                            && delta.x.abs() <= 1.5 * delta.y.abs()
                        {
                            // Directional lock: vertical scroll/drag never morphs into horizontal reply.
                            cancelled_vertical = true;
                        }
                    } else {
                        let next_off = drag_reply_damped_offset(delta.x, active.is_from_me);
                        if (next_off - active.offset_x).abs() > 0.01 {
                            ui.ctx.request_repaint();
                        }
                        active.offset_x = next_off;
                    }
                }

                if !cancelled_vertical {
                    if ui.ctx.input.released || !ui.ctx.input.down {
                        if active.engaged {
                            if active.offset_x.abs() >= DRAG_REPLY_THRESHOLD_PT {
                                let draft = state.active_draft_mut();
                                draft.editing_guid = None;
                                draft.reply_to_guid = Some(active.guid.clone());
                                ui.ctx.set_focus(Some(Id::new(COMPOSER_INPUT_ID)));
                            }
                            if active.offset_x.abs() > DRAG_REPLY_SETTLE_EPS_PT {
                                self.snap_back = Some(SnapBackDragReply {
                                    guid: active.guid,
                                    spring: Spring::new(active.offset_x),
                                });
                            }
                            ui.ctx.request_repaint();
                        }
                    } else {
                        if active.engaged {
                            ui.ctx.cursor = Cursor::Grab;
                        }
                        self.active = Some(active);
                    }
                }
            }
        }

        // Critically-damped ~140ms return spring; requests repaint ONLY while |offset| > 0.25pt.
        if let Some(sb) = &mut self.snap_back {
            let moving = sb.spring.step_within(
                0.0,
                ui.ctx.tuning(Tuning::new(0.115, 1.0)),
                ui.ctx.dt,
                DRAG_REPLY_SETTLE_EPS_PT,
            );
            if moving && sb.spring.value.abs() > DRAG_REPLY_SETTLE_EPS_PT {
                ui.ctx.request_repaint();
            } else {
                self.snap_back = None;
            }
        }
    }
}

/// Prefix-sum variable-height index enabling `O(log N)` visible-window slicing.
#[derive(Clone, Debug, Default)]
pub struct HeightIndex {
    heights: Vec<f32>,
    prefix_y: Vec<f32>,
    edited_prefix: Vec<usize>,
    photo_prefix: Vec<usize>,
    guid_to_index: HashMap<String, usize>,
}

impl HeightIndex {
    /// Rebuild the index with initial analytical height estimates for `rows`.
    pub fn reset(&mut self, rows: &[TimelineRow], column_width: f32) {
        self.reset_with_preserved(rows, column_width, None);
    }

    /// Rebuild the index in a single `O(N)` pass while preserving previously measured
    /// heights for matching message GUIDs (avoids `O(N^2)` prefix shifts on large chats).
    pub fn reset_with_preserved(
        &mut self,
        rows: &[TimelineRow],
        column_width: f32,
        prev_heights: Option<&HashMap<String, f32>>,
    ) {
        self.heights.clear();
        self.prefix_y.clear();
        self.edited_prefix.clear();
        self.photo_prefix.clear();
        self.guid_to_index.clear();
        self.heights.reserve(rows.len());
        self.prefix_y.reserve(rows.len() + 1);
        self.edited_prefix.reserve(rows.len() + 1);
        self.photo_prefix.reserve(rows.len() + 1);

        let mut acc = 0.0f32;
        let mut edited_acc = 0usize;
        let mut photo_acc = 0usize;
        self.prefix_y.push(0.0);
        self.edited_prefix.push(0);
        self.photo_prefix.push(0);
        for (idx, row) in rows.iter().enumerate() {
            let mut preserved_h = None;
            if let TimelineRow::Message { item, .. } = row {
                self.guid_to_index
                    .insert(extract_core_guid(&item.guid).to_ascii_lowercase(), idx);
                if let Some(map) = prev_heights {
                    preserved_h = map.get(&item.guid).copied();
                }
                if !item.edits.is_empty() && !item.unsent {
                    edited_acc += 1;
                }
                photo_acc += item
                    .attachments
                    .iter()
                    .filter(|a| crate::media_cards::is_image_attachment(a))
                    .count();
            }
            let h = preserved_h
                .unwrap_or_else(|| estimate_row_height(row, column_width))
                .max(1.0);
            self.heights.push(h);
            acc += h;
            self.prefix_y.push(acc);
            self.edited_prefix.push(edited_acc);
            self.photo_prefix.push(photo_acc);
        }
    }

    /// Number of edited messages strictly before row `idx` (`O(1)`).
    pub fn edited_before(&self, idx: usize) -> usize {
        self.edited_prefix.get(idx).copied().unwrap_or(0)
    }

    /// Number of image attachments strictly before row `idx` (`O(1)`).
    pub fn photos_before(&self, idx: usize) -> usize {
        self.photo_prefix.get(idx).copied().unwrap_or(0)
    }

    /// Number of indexed rows.
    pub fn len(&self) -> usize {
        self.heights.len()
    }

    /// Returns `true` when empty.
    pub fn is_empty(&self) -> bool {
        self.heights.is_empty()
    }

    /// Total accumulated height of all rows in points.
    pub fn total_height(&self) -> f32 {
        self.prefix_y.last().copied().unwrap_or(0.0)
    }

    /// Top Y offset of row `idx` in content coordinates.
    pub fn row_top(&self, idx: usize) -> f32 {
        self.prefix_y.get(idx).copied().unwrap_or(0.0)
    }

    /// Cached height of row `idx`.
    pub fn row_height(&self, idx: usize) -> f32 {
        self.heights.get(idx).copied().unwrap_or(0.0)
    }

    /// Look up the row index for a message GUID (case-insensitive, stripping Apple reply prefixes).
    pub fn index_of_guid(&self, guid: &str) -> Option<usize> {
        self.guid_to_index
            .get(&extract_core_guid(guid).to_ascii_lowercase())
            .copied()
    }

    /// Return the visible `[first..last)` row range intersecting `[vis_top, vis_bottom]`.
    pub fn visible_range(&self, vis_top: f32, vis_bottom: f32) -> Range<usize> {
        let n = self.heights.len();
        if n == 0 {
            return 0..0;
        }
        // First row whose bottom (`prefix_y[i + 1]`) is >= vis_top.
        let first = self.prefix_y[1..].partition_point(|&bot| bot < vis_top);
        // First row whose top (`prefix_y[i]`) is > vis_bottom.
        let last = self.prefix_y[..n].partition_point(|&top| top <= vis_bottom);
        first.min(n)..last.min(n)
    }

    /// Update row `idx`'s height if it differs by `> 0.5 pt`, returning `(changed, delta)`.
    pub fn update_height(&mut self, idx: usize, actual_h: f32) -> (bool, f32) {
        let Some(slot) = self.heights.get_mut(idx) else {
            return (false, 0.0);
        };
        let clamped = actual_h.max(1.0);
        let delta = clamped - *slot;
        if delta.abs() <= 0.5 {
            return (false, 0.0);
        }
        *slot = clamped;
        // Shift subsequent prefix sums in-place (`O(N)` over f32 = < 2 us for 10k rows).
        for y in &mut self.prefix_y[(idx + 1)..] {
            *y += delta;
        }
        (true, delta)
    }
}

/// Fast analytical height estimate used before a row enters the visible viewport.
pub fn estimate_row_height(row: &TimelineRow, column_width: f32) -> f32 {
    match row {
        TimelineRow::DateDivider { .. } => 34.0,
        TimelineRow::SystemEvent { .. } => 28.0,
        TimelineRow::TypingIndicator { .. } => 48.0,
        TimelineRow::Message {
            item,
            cluster,
            show_sender_label,
            ..
        } => {
            if item.unsent {
                return 34.0 + vertical_gap_after_cluster(*cluster);
            }
            let mut h = 0.0f32;
            if *show_sender_label {
                h += 18.0;
            }
            if !item.active_reactions.is_empty() {
                h += 12.0;
            }
            if item.reply_to_guid.is_some() {
                h += 48.0;
            }

            let bubble_max_w = (column_width * 0.66).clamp(220.0, 520.0);
            let chars_per_line = ((bubble_max_w - 26.0) / 8.2).max(12.0);

            if item.is_audio_message {
                h += 54.0;
            } else {
                let mut body_h = 0.0f32;
                if item.subject.as_deref().is_some_and(|s| !s.trim().is_empty()) {
                    body_h += 24.0;
                }
                if let Some(text) = item.text.as_deref().filter(|s| !s.is_empty()) {
                    if let Some(count) = messages_theme::is_jumbo_emoji(text) {
                        body_h += if count <= 1 { 48.0 } else { 36.0 };
                    } else {
                        let lines = text
                            .split('\n')
                            .map(|seg| ((seg.chars().count() as f32) / chars_per_line).ceil().max(1.0))
                            .sum::<f32>();
                        body_h += (lines * 19.5 + 16.0).max(34.0);
                    }
                }
                for att in &item.attachments {
                    if crate::media_cards::is_image_attachment(att) {
                        body_h += 206.0;
                    } else if crate::media_cards::is_video_attachment(att) {
                        body_h += 280.0;
                    } else {
                        body_h += 66.0;
                    }
                }
                if let Some(balloon) = &item.balloon {
                    body_h += match balloon {
                        ParsedBalloon::UrlPreview(_) => 104.0,
                        ParsedBalloon::Poll(p) => 56.0 + p.options.len() as f32 * 40.0,
                        _ => 84.0,
                    };
                }
                h += body_h.max(34.0);
            }

            if !item.edits.is_empty() || item.effect.is_some() {
                h += 20.0;
            }
            h + vertical_gap_after_cluster(*cluster)
        }
    }
}

/// Persistent UI controller state for the virtualized message timeline.
#[derive(Default)]
pub struct TimelineState {
    pub index: HeightIndex,
    rows: Vec<TimelineRow>,
    active_chat_id: Option<String>,
    last_message_count: usize,
    last_typers_key: String,
    last_column_w: f32,
    last_content_fingerprint: u64,
    last_total_content_h: f32,
    last_max_scroll: f32,
    forced_scroll_y: Option<f32>,
    pinned_to_bottom: bool,
    scroll_initialized: bool,
    pending_scroll_to_bottom: bool,
    unread_while_scrolled_up: usize,
    jump_spring: Option<(Spring, f32)>,
    /// Per-bubble effect replay timestamps (`guid -> ctx.time`).
    pub bubble_effect_replays: HashMap<String, f64>,
    /// Local interactive state for audio waveform playback & scrubbing.
    pub audio: AudioPlaybackState,
    /// Local interactive state for inline video card playback.
    pub video: InlineVideoState,
    /// Local interactive poll vote overrides (`(msg_guid, option_id) -> voted`).
    pub local_poll_votes: HashMap<String, String>,
    /// Last screen rect of the bubble that triggered a screen effect (for Lasers/Spotlight origin).
    pub last_effect_origin: Option<Rect>,
    /// Tracks hover start time per bubble guid for delayed reaction trigger reveal.
    hover_since: Option<(String, f64)>,
    /// Horizontal mouse drag-to-reply gesture & spring snap-back state.
    pub drag_reply: DragReplyState,
}

impl TimelineState {
    /// Create a fresh [`TimelineState`].
    pub fn new() -> Self {
        Self {
            pinned_to_bottom: true,
            pending_scroll_to_bottom: true,
            ..Default::default()
        }
    }

    /// Returns `true` when the timeline is currently pinned near the bottom.
    pub fn is_pinned_to_bottom(&self) -> bool {
        self.pinned_to_bottom
    }

    /// Number of newly arrived messages while the user is scrolled up in history.
    pub fn unseen_count(&self) -> usize {
        self.unread_while_scrolled_up
    }

    /// Request scrolling smoothly to the latest message on the next frame.
    pub fn scroll_to_bottom(&mut self) {
        self.forced_scroll_y = None;
        self.pinned_to_bottom = true;
        self.pending_scroll_to_bottom = true;
        self.unread_while_scrolled_up = 0;
        self.jump_spring = None;
    }

    /// Drain newly triggered incoming voice-message `(chat_id, guid)` Played receipts.
    pub fn take_pending_played_receipts(&mut self) -> Vec<(String, String)> {
        self.audio.take_pending_played_receipts()
    }

    /// Most recently computed maximum vertical scroll offset in points.
    pub fn max_scroll(&self) -> f32 {
        self.last_max_scroll
    }

    /// Lock the timeline's vertical scroll offset to an exact value in points (`None` releases it).
    pub fn set_forced_scroll_y(&mut self, y: Option<f32>) {
        self.forced_scroll_y = y;
        if y.is_some() {
            self.pinned_to_bottom = false;
            self.pending_scroll_to_bottom = false;
            self.jump_spring = None;
        }
    }

    /// Trigger a bubble-scoped expressive effect replay (`Slam`, `Loud`, `Gentle`, etc.) for `guid`.
    pub fn trigger_bubble_effect(&mut self, guid: impl Into<String>, now_s: f64) {
        self.bubble_effect_replays.insert(guid.into(), now_s);
    }

    /// Access the currently cached flattened [`TimelineRow`] slice.
    pub fn rows(&self) -> &[TimelineRow] {
        &self.rows
    }

    /// Current horizontal drag-to-reply offset in points for `guid` (`0.0` when idle).
    pub fn drag_reply_offset(&self, guid: &str) -> f32 {
        self.drag_reply.offset_for(guid)
    }

    /// Returns `true` while a horizontal drag-to-reply gesture is actively engaged.
    pub fn is_drag_reply_engaged(&self) -> bool {
        self.drag_reply.is_engaged()
    }

    /// Returns `true` when the currently engaged drag-to-reply has passed the `42 pt` arming threshold.
    pub fn is_drag_reply_armed(&self) -> bool {
        self.drag_reply.is_armed()
    }

    /// Paint the virtualized chat timeline inside `stage_rect`.
    #[allow(clippy::too_many_arguments)]
    pub fn paint(
        &mut self,
        ui: &mut Ui,
        state: &mut UiState,
        backend: &dyn BackendHandle,
        textures: &mut TextureCache,
        bubbles: &mut BubblePainter,
        effects: &mut ScreenEffectsEngine,
        tokens: &ThemeTokens,
        glass: &GlassPresets,
        stage_rect: Rect,
        header_inset: f32,
        compose_inset: f32,
    ) {
        paint_timeline(
            ui,
            self,
            state,
            backend,
            textures,
            bubbles,
            effects,
            tokens,
            glass,
            stage_rect,
            header_inset,
            compose_inset,
        );
    }

    /// Synchronize rows & prefix-sum index with the active chat's messages and typers.
    fn sync_rows(
        &mut self,
        state: &UiState,
        column_width: f32,
        ctx: Option<&mut rust_glass::prelude::Context>,
    ) {
        let chat_id = state.selected_chat_id.as_deref();
        let chat_changed = self.active_chat_id.as_deref() != chat_id;

        let active_chat = state.active_chat();
        let messages = state.active_messages();
        let typers: Vec<String> = chat_id
            .and_then(|cid| state.active_typers.get(cid))
            .map(|entries| entries.iter().map(|(s, _)| s.clone()).collect())
            .unwrap_or_default();
        let typers_key = typers.join("|");

        let width_changed = (self.last_column_w - column_width).abs() > 2.0;

        // Lightweight O(1)+tail fingerprint so huge chats (10k–100k+ messages)
        // never rebuild all `TimelineRow`s every frame at 120 Hz.
        let mut fp: u64 = 0xcbf2_9ce4_8422_2325;
        let mix = |h: &mut u64, v: u64| {
            *h ^= v;
            *h = h.wrapping_mul(0x0000_0100_0000_01b3);
        };
        mix(&mut fp, messages.len() as u64);
        mix(&mut fp, (column_width * 0.5) as u64);
        if let Some(c) = active_chat {
            mix(&mut fp, u64::from(c.is_group));
            mix(&mut fp, c.display_title.len() as u64);
        }
        for b in typers_key.bytes() {
            mix(&mut fp, u64::from(b));
        }
        // Sample first message + last 128 messages (covers live edits, reactions,
        // delivery/read receipts, retractions, and new messages in O(1)).
        let sample_start = messages.len().saturating_sub(128);
        let first_iter = if sample_start > 0 { &messages[..1] } else { &messages[..0] };
        for m in first_iter.iter().chain(messages[sample_start..].iter()) {
            mix(&mut fp, m.timestamp_ns.unwrap_or(0));
            mix(&mut fp, u64::from(m.is_from_me));
            mix(&mut fp, u64::from(m.unsent));
            mix(&mut fp, m.text.as_ref().map_or(0, |s| s.len() as u64));
            mix(&mut fp, m.edits.len() as u64);
            mix(&mut fp, m.active_reactions.len() as u64);
            mix(&mut fp, m.read_by.len() as u64);
            mix(&mut fp, m.attachments.len() as u64);
            for a in &m.attachments {
                mix(&mut fp, u64::from(a.local_path.is_some()));
                mix(&mut fp, u64::from(a.has_cloud_asset == Some(false)));
            }
            let deliv_tag = match m.delivery {
                messages_types::DeliveryStatus::Sending => 1,
                messages_types::DeliveryStatus::Sent => 2,
                messages_types::DeliveryStatus::Delivered => 3,
                messages_types::DeliveryStatus::Read { .. } => 4,
                messages_types::DeliveryStatus::Played { .. } => 5,
                messages_types::DeliveryStatus::Failed => 6,
            };
            mix(&mut fp, deliv_tag);
            for b in m.guid.bytes().take(8) {
                mix(&mut fp, u64::from(b));
            }
        }

        if chat_changed {
            self.video.stop(ctx);
            self.active_chat_id = chat_id.map(str::to_owned);
            self.forced_scroll_y = None;
            self.pinned_to_bottom = true;
            self.scroll_initialized = false;
            self.pending_scroll_to_bottom = true;
            self.unread_while_scrolled_up = 0;
            self.jump_spring = None;
            self.hover_since = None;
            self.drag_reply.cancel();
            self.last_message_count = messages.len();
            self.last_typers_key = typers_key;
            self.last_column_w = column_width;
            self.last_content_fingerprint = fp;
            self.rows = build_timeline_rows(active_chat, messages, &typers);
            self.index.reset(&self.rows, column_width);
            return;
        }

        if fp == self.last_content_fingerprint && !width_changed {
            return;
        }
        self.last_content_fingerprint = fp;

        let prev_msg_count = self.last_message_count;
        let msg_grew = messages.len() > prev_msg_count;
        let msg_changed = messages.len() != prev_msg_count;
        let typers_changed = typers_key != self.last_typers_key;

        // Always rebuild lightweight row wrappers so edits/reactions/delivery status stay live,
        // while preserving refined heights when structure & width are unchanged!
        let new_rows = build_timeline_rows(active_chat, messages, &typers);
        let structural_change =
            new_rows.len() != self.rows.len() || msg_changed || typers_changed || width_changed;

        if structural_change {
            // Preserve measured heights for matching message GUIDs across rebuilds.
            let mut prev_heights: HashMap<String, f32> = HashMap::new();
            if !width_changed {
                for (i, row) in self.rows.iter().enumerate() {
                    if let TimelineRow::Message { item, .. } = row {
                        prev_heights.insert(item.guid.clone(), self.index.row_height(i));
                    }
                }
            }
            self.rows = new_rows;
            let preserved = (!width_changed).then_some(&prev_heights);
            self.index
                .reset_with_preserved(&self.rows, column_width, preserved);
            self.last_message_count = messages.len();
            self.last_typers_key = typers_key;
            self.last_column_w = column_width;

            if msg_grew {
                if self.pinned_to_bottom {
                    self.pending_scroll_to_bottom = true;
                } else {
                    let added = messages.len().saturating_sub(prev_msg_count);
                    let latest_is_mine = messages.last().is_some_and(|m| m.is_from_me);
                    if latest_is_mine {
                        self.scroll_to_bottom();
                    } else {
                        self.unread_while_scrolled_up =
                            self.unread_while_scrolled_up.saturating_add(added);
                    }
                }
            } else if typers_changed && self.pinned_to_bottom {
                self.pending_scroll_to_bottom = true;
            }
        } else {
            self.rows = new_rows;
        }
    }
}

/// Render the virtualized chat timeline inside `stage_rect`, including message clustering,
/// inline media & balloons, Tapback badges, `"Edited"` history expansion, screen effects,
/// and the floating `"↓ New Messages"` jump pill.
#[allow(clippy::too_many_arguments)]
pub fn paint_timeline(
    ui: &mut Ui,
    timeline: &mut TimelineState,
    state: &mut UiState,
    backend: &dyn BackendHandle,
    textures: &mut TextureCache,
    bubbles: &mut BubblePainter,
    effects: &mut ScreenEffectsEngine,
    tokens: &ThemeTokens,
    glass: &GlassPresets,
    stage_rect: Rect,
    header_inset: f32,
    compose_inset: f32,
) {
    let now_s = ui.ctx.time;

    // Reap any finished audio playback subprocess even if the user scrolled its row off-screen.
    timeline.audio.poll_child();

    // Sync any newly requested screen effect from UiState into ScreenEffectsEngine.
    if let Some((fx, started)) = state.active_screen_effect.clone() {
        if (now_s - started) < 0.05 && !effects.is_active(now_s) {
            effects.trigger(fx, started);
        }
        if now_s - started >= 3.0 {
            state.active_screen_effect = None;
        }
    }

    // Clear expired jump highlight pulse.
    if let Some((_, started)) = &state.highlighted_guid {
        if now_s - *started > HIGHLIGHT_PULSE_DURATION_S {
            state.highlighted_guid = None;
        } else {
            ui.ctx.request_repaint();
        }
    }

    // Subtle full-stage ambient vertical gradient + screen-effect backdrop.
    ui.painter().gradient(
        stage_rect,
        0.0,
        tokens.stage_ambient_top,
        tokens.stage_ambient_bottom,
        vec2(0.0, 1.0),
    );
    effects.paint_backdrop(ui, stage_rect, now_s, tokens);

    // Compute centered readable column width.
    let column_width = stage_rect.width().min(TIMELINE_MAX_COLUMN_W).max(260.0);

    // Sync timeline rows & prefix-sum index with active conversation (stops inline video on chat change).
    timeline.sync_rows(state, column_width, Some(ui.ctx));

    // Upload new decoded video frames (freeing previous GPU texture) and reap finished processes.
    timeline.video.poll_texture(ui.ctx);

    // Empty / new-chat placeholder when no messages exist yet.
    if timeline.rows.is_empty() {
        timeline.drag_reply.cancel();
        let signed_in = !matches!(state.connection, ConnectionState::NeedsSetup(_));
        if !state.composing_new_chat
            && signed_in
            && state.chats.is_empty()
            && !state.doctor.pcs_messages3_present
        {
            paint_empty_icloud_sync_card(ui, state, backend, tokens, glass, stage_rect);
            return;
        }
        if !state.composing_new_chat
            && signed_in
            && state.chats.is_empty()
            && state.doctor.pcs_messages3_present
            && state.cloudkit_sync_status.1
        {
            let card_w = 380.0_f32.min((stage_rect.width() - 48.0).max(260.0));
            let card_r = Rect::from_center_size(stage_rect.center(), vec2(card_w, 120.0));
            let id = Id::new("empty_icloud_syncing_card");
            let mut g = Glass::new(card_r, Corner::Radius(24.0), glass.header_capsule);
            let backdrop = ui.ctx.prepare_glass(id, &mut g, false);
            ui.painter().glass(&g);
            let status = state.cloudkit_sync_status.2.clone();
            let mut card_ui = Ui::new(ui.ctx, ui.layer, id, card_r.shrink(20.0));
            card_ui.surface = backdrop.surface();
            card_ui.align = Align::Center;
            card_ui.spacing = 10.0;
            card_ui.add(Spinner::new().size(20.0));
            card_ui.strong("Syncing Past Chats from iCloud");
            card_ui.secondary(&status);
            return;
        }
        let msg = if state.composing_new_chat {
            "New iMessage — enter a recipient above and start typing"
        } else if state.selected_chat_id.is_none() {
            "Select a conversation or press Ctrl+N to start a new message"
        } else {
            "No messages yet. Say hello!"
        };
        let layout = ui.layout_text(msg, &TextStyle::new(14.0).weight(Weight::Medium));
        ui.painter()
            .text_centered(stage_rect, &layout, tokens.text_tertiary, 1.0);
        return;
    }

    // Handle explicit scroll-to-GUID jump requests (e.g. from reply quote click or search hit).
    let view_h = stage_rect.height().max(1.0);
    if let Some(target_guid) = state.scroll_to_guid_req.take() {
        if let Some(row_idx) = timeline.index.index_of_guid(&target_guid) {
            let row_y = timeline.index.row_top(row_idx);
            let total_content = timeline.index.total_height() + header_inset + compose_inset;
            let max_scroll = (total_content - view_h).max(0.0);
            let target_y = (row_y + header_inset - view_h * 0.38).clamp(0.0, max_scroll);
            let cur_y = scroll_offset_in_stage(ui, stage_rect);
            timeline.jump_spring = Some((Spring::new(cur_y), target_y));
            timeline.pinned_to_bottom = target_y >= max_scroll - PIN_BOTTOM_THRESHOLD_PT;
            timeline.pending_scroll_to_bottom = false;
            state.highlighted_guid = Some((target_guid, now_s));
            ui.ctx.request_repaint();
        }
    }

    // Advance horizontal drag-to-reply gesture & snap-back spring before painting rows
    // so bubble offsets and reply badge feedback update with zero 1-frame lag.
    timeline.drag_reply.update(ui, state);

    // Check Slam camera-shake offset for active bubble slam replays.
    let shake_y = compute_slam_shake(timeline, now_s, ui.ctx.theme.reduce_motion);
    if shake_y.abs() > 0.01 {
        ui.ctx.request_repaint();
    }

    // Paint the scrollable stage inside `stage_rect`.
    let stage_shifted = stage_rect.translate(vec2(0.0, shake_y));
    let viewport_grad = BubblePainter::viewport_blue_gradient(tokens, stage_rect);

    let mut scroll_delta_adjust = 0.0f32;
    let mut current_scroll_y = 0.0f32;
    let mut current_max_scroll = 0.0f32;

    ui.in_rect("timeline_stage", stage_shifted, |ui| {
        let total_h = timeline.index.total_height();
        let total_content_h = total_h + header_inset + compose_inset;
        let max_scroll = (total_content_h - view_h).max(0.0);

        // Read existing scroll offset before applying any jump/pin adjustments.
        let mut cur_y = scroll_offset(ui, TIMELINE_SCROLL_ID).y;
        let user_wheeled = ui.ctx.input.scroll.y.abs() > 0.01;
        let user_scrolling =
            user_wheeled || (ui.ctx.input.down && !timeline.drag_reply.is_engaged());
        if user_wheeled {
            timeline.jump_spring = None;
            timeline.pending_scroll_to_bottom = false;
        }

        // Frame-2 safe bottom anchoring: wait until ScrollArea has recorded content height once,
        // then snap cleanly to `max_scroll` without rubber-band overshoot.
        if let Some(forced_y) = timeline.forced_scroll_y {
            let clamped = forced_y.clamp(0.0, max_scroll);
            set_scroll_offset(ui, TIMELINE_SCROLL_ID, vec2(0.0, clamped));
            cur_y = clamped;
            timeline.scroll_initialized = true;
            timeline.pinned_to_bottom = false;
            timeline.pending_scroll_to_bottom = false;
        } else if timeline.pending_scroll_to_bottom {
            if timeline.scroll_initialized {
                set_scroll_offset(ui, TIMELINE_SCROLL_ID, vec2(0.0, max_scroll));
                cur_y = max_scroll;
                timeline.pinned_to_bottom = true;
            } else {
                // Frame 1 for a newly opened chat: let ScrollArea record content height first,
                // then snap cleanly on Frame 2.
                timeline.scroll_initialized = true;
                ui.ctx.request_repaint();
            }
        } else if let Some((mut spring, target_y)) = timeline.jump_spring {
            let moving = spring.step_within(
                target_y.clamp(0.0, max_scroll),
                ui.ctx.tuning(Tuning::new(0.32, 0.92)),
                ui.ctx.dt,
                0.5,
            );
            set_scroll_offset(ui, TIMELINE_SCROLL_ID, vec2(0.0, spring.value));
            cur_y = spring.value;
            if moving {
                timeline.jump_spring = Some((spring, target_y));
                ui.ctx.request_repaint();
            } else {
                timeline.jump_spring = None;
            }
        } else if timeline.pinned_to_bottom
            && !user_scrolling
            && ((total_content_h - timeline.last_total_content_h).abs() > 0.5
                || (max_scroll - cur_y).abs() > 0.5)
        {
            // Keep anchored to bottom when new messages arrive, images expand, or composer grows.
            set_scroll_offset(ui, TIMELINE_SCROLL_ID, vec2(0.0, max_scroll));
            cur_y = max_scroll;
        }
        timeline.last_total_content_h = total_content_h;

        // Compute O(log N) visible range with overscan.
        let vis_top = (cur_y - header_inset - OVERSCAN_PT).max(0.0);
        let vis_bottom = (cur_y - header_inset + view_h + OVERSCAN_PT).max(0.0);
        let visible_rows = timeline.index.visible_range(vis_top, vis_bottom);

        // Identify the last outgoing message GUID so delivery/read receipt renders beneath it.
        let last_outgoing_guid = timeline
            .rows
            .iter()
            .rev()
            .find_map(|r| match r {
                TimelineRow::Message { item, .. } if item.is_from_me && !item.unsent => {
                    Some(item.guid.clone())
                }
                _ => None,
            });
        let editing_guid = state
            .active_draft()
            .and_then(|d| d.editing_guid.clone());
        let is_group = state.active_chat().is_some_and(|c| c.is_group);

        // O(1) prefix lookup for deterministic QA marks (`edited_toggle_1`, `inline_photo_1`, `bubble_photo`).
        let mut edited_counter = timeline.index.edited_before(visible_rows.start);
        let mut photo_counter = timeline.index.photos_before(visible_rows.start);
        let mut marked_first_photo_bubble = photo_counter > 0;

        // Snapshot rows slice length and clone only the visible slice (`~15..30` items)
        // so `timeline` can be mutably accessed for height/audio/replay updates.
        let visible_slice: Vec<TimelineRow> = timeline.rows[visible_rows.clone()].to_vec();
        let first_idx = visible_rows.start;
        let leading_space = timeline.index.row_top(first_idx);

        let mut updated_total = total_h;
        ScrollArea::new()
            .id(TIMELINE_SCROLL_ID)
            .content_width(TIMELINE_MAX_COLUMN_W)
            .insets(header_inset, compose_inset)
            .fade(22.0, 22.0)
            .bar_inset(4.0)
            .show(ui, |ui| {
                ui.spacing = 0.0;
                if leading_space > 0.0 {
                    ui.space(leading_space);
                }

                let mut row_ctx = MessageRowContext {
                    state,
                    backend,
                    textures,
                    bubbles,
                    effects,
                    tokens,
                    viewport_grad,
                    is_group,
                    last_outgoing_guid: last_outgoing_guid.as_deref(),
                    editing_guid: editing_guid.as_deref(),
                    edited_counter: &mut edited_counter,
                    photo_counter: &mut photo_counter,
                    marked_first_photo_bubble: &mut marked_first_photo_bubble,
                    audio: &mut timeline.audio,
                    video: &mut timeline.video,
                    local_poll_votes: &mut timeline.local_poll_votes,
                    bubble_effect_replays: &mut timeline.bubble_effect_replays,
                    hover_since: &mut timeline.hover_since,
                    last_effect_origin: &mut timeline.last_effect_origin,
                    drag_reply: &mut timeline.drag_reply,
                    unoccluded_top_y: stage_rect.min.y + header_inset,
                    unoccluded_bottom_y: stage_rect.max.y - compose_inset,
                };

                for (offset, row) in visible_slice.iter().enumerate() {
                    let row_idx = first_idx + offset;
                    let y_before = ui.cursor.y;
                    paint_timeline_row(ui, row_idx, row, &mut row_ctx);
                    let actual_h = (ui.cursor.y - y_before).max(1.0);

                    let old_top = timeline.index.row_top(row_idx);
                    let (changed, delta) = timeline.index.update_height(row_idx, actual_h);
                    if changed {
                        // Preserve viewport stability when a row above the top edge refines its height.
                        if old_top < cur_y - header_inset && !timeline.pinned_to_bottom {
                            scroll_delta_adjust += delta;
                        }
                        ui.ctx.request_repaint();
                    }
                }

                updated_total = timeline.index.total_height();
                ui.reserve(vec2(ui.available_width(), updated_total));
            });

        let updated_content_h = updated_total + header_inset + compose_inset;
        let updated_max_scroll = (updated_content_h - view_h).max(0.0);
        timeline.last_max_scroll = updated_max_scroll;
        current_max_scroll = updated_max_scroll;
        let after_y = scroll_offset(ui, TIMELINE_SCROLL_ID).y;
        current_scroll_y = after_y;

        if timeline.forced_scroll_y.is_none() {
            // Only allow explicit user wheel/drag interactions to unpin the bottom camera.
            // Incoming messages or refined row heights MUST keep `pinned_to_bottom = true`.
            if user_scrolling && timeline.jump_spring.is_none() {
                let near_bottom = after_y >= updated_max_scroll - PIN_BOTTOM_THRESHOLD_PT
                    || updated_max_scroll <= 1.0;
                timeline.pinned_to_bottom = near_bottom;
                if near_bottom {
                    timeline.unread_while_scrolled_up = 0;
                }
            }

            if (timeline.pinned_to_bottom || timeline.pending_scroll_to_bottom)
                && timeline.scroll_initialized
                && !user_scrolling
                && timeline.jump_spring.is_none()
            {
                if (after_y - updated_max_scroll).abs() > 0.5 || (updated_total - total_h).abs() > 0.5
                {
                    set_scroll_offset(ui, TIMELINE_SCROLL_ID, vec2(0.0, updated_max_scroll));
                    current_scroll_y = updated_max_scroll;
                    timeline.last_total_content_h = updated_content_h;
                    ui.ctx.request_repaint();
                } else {
                    timeline.pending_scroll_to_bottom = false;
                    timeline.unread_while_scrolled_up = 0;
                }
            } else if scroll_delta_adjust.abs() > 0.5 {
                let next_y = (after_y + scroll_delta_adjust).max(0.0);
                set_scroll_offset(ui, TIMELINE_SCROLL_ID, vec2(0.0, next_y));
                current_scroll_y = next_y;
            }
        }
    });

    // Paint foreground full-screen effects on `Order::Content` ABOVE bubbles and BELOW `Order::Bar`
    // so confetti/balloons/fireworks/lasers physically refract through floating Liquid Glass chrome!
    effects.paint_foreground(ui, stage_rect, timeline.last_effect_origin, now_s, tokens);

    // Floating Liquid Glass "↓ New Messages" / Scroll-to-Bottom pill on `Order::Bar`
    // when scrolled meaningfully up in history.
    let show_jump_pill =
        !timeline.pinned_to_bottom && current_max_scroll > 80.0 && current_scroll_y < current_max_scroll - 96.0;
    let pill_t = ui.ctx.animate_bool(
        Id::new("timeline_jump_pill_show"),
        show_jump_pill,
        Tuning::new(0.28, 0.84),
    );
    if pill_t > 0.02 {
        paint_scroll_to_bottom_pill(
            ui,
            timeline,
            state,
            backend,
            tokens,
            glass,
            stage_rect,
            compose_inset,
            pill_t,
        );
    }
}

/// Read the timeline ScrollArea's current Y offset using the exact same Id derivation.
fn scroll_offset_in_stage(ui: &mut Ui, stage_rect: Rect) -> f32 {
    let mut y = 0.0;
    ui.in_rect("timeline_stage", stage_rect, |ui| {
        y = scroll_offset(ui, TIMELINE_SCROLL_ID).y;
    });
    y
}

/// Compute damped vertical camera shake for active `MessageEffect::Slam` replays.
fn compute_slam_shake(timeline: &TimelineState, now_s: f64, reduce_motion: bool) -> f32 {
    if reduce_motion {
        return 0.0;
    }
    let mut best = 0.0f32;
    for &started in timeline.bubble_effect_replays.values() {
        let elapsed = (now_s - started) as f32;
        if (0.12..0.52).contains(&elapsed) {
            let t = elapsed - 0.12;
            let amp = 4.0 * (-t * 10.0).exp();
            let dy = amp * (t * 48.0).sin();
            if dy.abs() > best.abs() {
                best = dy;
            }
        }
    }
    best
}

/// Floating Liquid Glass `"↓ New Messages"` / jump-to-bottom pill rendered on `Order::Bar`.
#[allow(clippy::too_many_arguments)]
fn paint_scroll_to_bottom_pill(
    ui: &mut Ui,
    timeline: &mut TimelineState,
    state: &mut UiState,
    backend: &dyn BackendHandle,
    tokens: &ThemeTokens,
    glass: &GlassPresets,
    stage_rect: Rect,
    compose_inset: f32,
    presence: f32,
) {
    let unseen = timeline.unread_while_scrolled_up;
    let label = if unseen > 0 {
        format!("{unseen} New Message{}", if unseen == 1 { "" } else { "s" })
    } else {
        "Jump to Latest".to_owned()
    };

    let layout = ui.layout_text(&label, &TextStyle::new(12.5).weight(Weight::Semibold));
    let pill_w = (layout.size.x + 42.0).max(122.0);
    let pill_h = 32.0;
    let cy = stage_rect.max.y - compose_inset - 14.0 + (1.0 - presence) * 14.0;
    let pill_rect = Rect::from_center_size(vec2(stage_rect.center().x, cy), vec2(pill_w, pill_h));

    state.marks.set("scroll_to_bottom_pill", pill_rect);

    let layer = ui.ctx.layer(Id::new("timeline_jump_pill_layer"), Order::Bar);
    let id = Id::new("timeline_jump_pill_btn");
    let resp = ui
        .ctx
        .interact(id, pill_rect, Rect::EVERYTHING, layer, Sense::Click);
    if resp.hovered {
        ui.ctx.cursor = Cursor::Pointer;
    }

    let mut mat = glass.header_capsule;
    if unseen > 0 {
        mat.tint = Some(tokens.imessage_blue_solid.alpha(0.84));
        mat.rim = 0.85;
    }
    let mut g = Glass::new(pill_rect, Corner::Capsule, mat).presence(presence);
    let backdrop = ui.ctx.prepare_glass(id, &mut g, true);
    let fg = if unseen > 0 {
        Color::WHITE
    } else {
        backdrop.surface().text_color()
    };

    let mut p = ui.ctx.painter(layer, Rect::EVERYTHING);
    p.opacity = presence;
    p.glass(&g);
    p.icon(
        vec2(pill_rect.min.x + 17.0, pill_rect.center().y),
        13.0,
        Icon::ChevronDown,
        fg,
    );
    p.text(
        vec2(
            pill_rect.min.x + 30.0,
            pill_rect.center().y - layout.size.y * 0.5,
        ),
        &layout,
        fg,
    );

    if resp.clicked {
        timeline.scroll_to_bottom();
        if let Some(chat) = state.active_chat().cloned() {
            if let Some(last_msg) = state.active_messages().last() {
                backend.send(BackendCommand::SendReceipt {
                    chat_id: chat.id,
                    recipients: chat.participants,
                    latest_guid: last_msg.guid.clone(),
                    kind: ReceiptKind::Read,
                    emit_wire_receipt: state.send_read_receipts,
                });
            }
        }
    }
}

/// Sleek macOS 26 Liquid Glass empty-state card shown when signed in with no local
/// chats yet and `pcs_messages3.bin` is not yet unlocked.
fn paint_empty_icloud_sync_card(
    ui: &mut Ui,
    state: &mut UiState,
    backend: &dyn BackendHandle,
    tokens: &ThemeTokens,
    glass: &GlassPresets,
    stage_rect: Rect,
) {
    let card_w = 430.0_f32.min((stage_rect.width() - 48.0).max(280.0));
    let card_h = 268.0_f32;
    let card_rect = Rect::from_center_size(stage_rect.center(), vec2(card_w, card_h))
        .snap(ui.ctx.pixels_per_point);
    state.marks.set("empty_icloud_sync_card", card_rect);

    let id = Id::new("empty_icloud_sync_card");
    let mut g = Glass::new(card_rect, Corner::Radius(28.0), glass.modal_sheet);
    let backdrop = ui.ctx.prepare_glass(id, &mut g, false);
    ui.painter().glass(&g);

    let mut open_unlock = false;
    let mut start_new_msg = false;

    let mut card_ui = Ui::new(ui.ctx, ui.layer, id, card_rect.shrink(24.0));
    card_ui.surface = backdrop.surface();
    card_ui.align = Align::Center;
    card_ui.spacing = 10.0;

    // Hero blue gradient badge
    let badge_slot = card_ui.allocate(vec2(card_ui.available_width(), 48.0));
    let badge_r = Rect::from_center_size(badge_slot.center(), Vec2::splat(46.0));
    card_ui.painter().gradient(
        badge_r,
        Corner::Radius(14.0),
        tokens.imessage_grad_top,
        tokens.imessage_grad_bottom,
        vec2(0.0, 1.0),
    );
    card_ui
        .painter()
        .icon(badge_r.center(), 22.0, Icon::Download, Color::WHITE);

    card_ui.subheading("Sync Past Chats from iCloud");
    card_ui.secondary(
        "Unlock your encrypted Messages in iCloud history with your device passcode or Apple Recovery Key.",
    );
    card_ui.space(6.0);

    let sync_btn = card_ui.add(
        Button::new("Sync Past Chats from iCloud")
            .icon(Icon::Download)
            .prominent()
            .width(card_ui.available_width()),
    );
    state.marks.set("empty_sync_icloud_btn", sync_btn.rect);
    if sync_btn.clicked {
        open_unlock = true;
    }

    let new_btn = card_ui.add(
        Button::new("New Message (Ctrl+N)")
            .icon(Icon::Pencil)
            .width(card_ui.available_width()),
    );
    state.marks.set("empty_new_msg_btn", new_btn.rect);
    if new_btn.clicked {
        start_new_msg = true;
    }

    if open_unlock {
        state.icloud_unlock_open = true;
        state.escrow_loading = true;
        state.escrow_error = None;
        state.pcs_recovery_result = None;
        backend.send(BackendCommand::ListEscrowDevices);
        ui.ctx.request_repaint();
    } else if start_new_msg {
        state.composing_new_chat = true;
        ui.ctx.request_repaint();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use messages_types::{ClusterPos, DeliveryStatus, MessageItem};

    fn make_row(idx: usize) -> TimelineRow {
        TimelineRow::Message {
            item: MessageItem {
                guid: format!("MSG-{idx:05}"),
                chat_id: "chat".to_owned(),
                sender: "alice".to_owned(),
                is_from_me: idx % 2 == 0,
                text: Some(format!("Message number {idx} with some body text")),
                subject: None,
                rich_runs: Vec::new(),
                timestamp_ns: Some((1_798_000_000 + idx as u64 * 10) * 1_000_000_000),
                verified_pq3: true,
                reply_to_guid: None,
                effect: None,
                is_audio_message: false,
                audio_peaks: None,
                attachments: Vec::new(),
                balloon: None,
                link_preview_image_path: None,
                active_reactions: Vec::new(),
                edits: Vec::new(),
                unsent: false,
                delivery: DeliveryStatus::Delivered,
                read_by: Vec::new(),
            },
            cluster: ClusterPos::Solo,
            show_sender_label: false,
            show_avatar: false,
        }
    }

    #[test]
    fn prefix_sum_virtual_index_lookup_and_updates_work_at_scale() {
        let rows: Vec<TimelineRow> = (0..5_000).map(make_row).collect();
        let mut idx = HeightIndex::default();
        idx.reset(&rows, 760.0);

        assert_eq!(idx.len(), 5_000);
        assert!(idx.total_height() > 100_000.0);
        assert_eq!(idx.index_of_guid("msg-04999"), Some(4999));

        // Check visible window near middle of 5,000 rows only returns a tight slice.
        let mid_y = idx.row_top(2500);
        let vis = idx.visible_range(mid_y - 200.0, mid_y + 800.0);
        assert!(vis.contains(&2500));
        assert!(vis.len() < 40, "expected tight virtual slice, got {}", vis.len());

        // Refine a row height and verify prefix sums update accurately.
        let before_total = idx.total_height();
        let before_next = idx.row_top(2501);
        let (changed, delta) = idx.update_height(2500, idx.row_height(2500) + 42.0);
        assert!(changed);
        assert!((delta - 42.0).abs() < 0.01);
        assert!((idx.row_top(2501) - (before_next + 42.0)).abs() < 0.01);
        assert!((idx.total_height() - (before_total + 42.0)).abs() < 0.01);
    }

    #[test]
    fn height_index_matches_prefixed_apple_reply_guids() {
        let uuid = "A1B2C3D4-E5F6-7890-ABCD-EF1234567890";
        let mut row = make_row(0);
        if let TimelineRow::Message { ref mut item, .. } = row {
            item.guid = uuid.to_owned();
        }
        let mut idx = HeightIndex::default();
        idx.reset(&[row], 760.0);
        assert_eq!(idx.index_of_guid(uuid), Some(0));
        assert_eq!(idx.index_of_guid(&format!("r:0:0:39:{uuid}")), Some(0));
        assert_eq!(idx.index_of_guid(&format!("p:0/{}", uuid.to_ascii_lowercase())), Some(0));
        assert_eq!(idx.index_of_guid(&format!("bp:{uuid}")), Some(0));
    }
}
