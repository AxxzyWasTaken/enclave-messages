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
use std::time::{SystemTime, UNIX_EPOCH};

use messages_theme::{BubblePainter, ScreenEffectsEngine, TextureCache};
use messages_types::{
    BackendCommand, BackendHandle, ClusterPos, ConnectionState, GlassPresets, MessageEffect,
    MessageItem, ParsedBalloon, ReceiptKind, ThemeTokens, TimelineRow, UiState, extract_core_guid,
};
use rust_glass::animation::{Spring, Tuning};
use rust_glass::context::Cursor;
use rust_glass::input::Key;
use rust_glass::prelude::{
    Align, Button, Color, Corner, Glass, Icon, Id, Order, Rect, ScrollArea, Sense, Spinner,
    TextStyle, Ui, Vec2, Weight, vec2,
};
use rust_glass::widgets::scroll::{scroll_offset, set_scroll_offset};

use crate::clustering::{
    build_timeline_rows_at, format_divider_labels, needs_date_divider, same_cluster,
    vertical_gap_after_cluster,
};
use crate::composer::COMPOSER_INPUT_ID;
use crate::media_cards::{AudioPlaybackState, PathStatusCache};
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

/// Maximum cached measured row heights retained across rebuilds & chat switches.
const MEASURED_HEIGHT_CACHE_LIMIT: usize = 32_768;

/// Fenwick-tree (Binary Indexed Tree) variable-height index enabling `O(log N)` height
/// updates, `O(log N)` row top queries, `O(log N)` visible-window slicing, and `O(1)` total height
/// without cumulative floating-point drift on 50k–100k+ message conversations.
#[derive(Clone, Debug, Default)]
pub struct HeightIndex {
    heights: Vec<f32>,
    /// 1-indexed `f64` Fenwick tree (`len == heights.len() + 1`).
    bit: Vec<f64>,
    total_h: f64,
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
        let n = rows.len();
        self.heights.clear();
        self.bit.clear();
        self.edited_prefix.clear();
        self.photo_prefix.clear();
        self.guid_to_index.clear();
        self.heights.reserve(n);
        self.bit.resize(n + 1, 0.0);
        self.edited_prefix.reserve(n + 1);
        self.photo_prefix.reserve(n + 1);

        let mut acc = 0.0f64;
        let mut edited_acc = 0usize;
        let mut photo_acc = 0usize;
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
            let hf = h as f64;
            acc += hf;
            // O(N) bottom-up Fenwick tree construction.
            let i = idx + 1;
            self.bit[i] += hf;
            let parent = i + (i & i.wrapping_neg());
            if parent <= n {
                self.bit[parent] += self.bit[i];
            }
            self.edited_prefix.push(edited_acc);
            self.photo_prefix.push(photo_acc);
        }
        self.total_h = acc;
    }

    /// Rebuild using a persistent `guid -> (width_bucket, shape_sig, height)` map with zero
    /// per-row `String` allocations on lookup.
    fn reset_with_bucket_cache(
        &mut self,
        rows: &[TimelineRow],
        column_width: f32,
        bucket: u16,
        measured_cache: &HashMap<String, (u16, u64, f32)>,
    ) {
        let n = rows.len();
        self.heights.clear();
        self.bit.clear();
        self.edited_prefix.clear();
        self.photo_prefix.clear();
        self.guid_to_index.clear();
        self.heights.reserve(n);
        self.bit.resize(n + 1, 0.0);
        self.edited_prefix.reserve(n + 1);
        self.photo_prefix.reserve(n + 1);

        let mut acc = 0.0f64;
        let mut edited_acc = 0usize;
        let mut photo_acc = 0usize;
        self.edited_prefix.push(0);
        self.photo_prefix.push(0);
        for (idx, row) in rows.iter().enumerate() {
            let mut preserved_h = None;
            if let TimelineRow::Message {
                item,
                cluster,
                show_sender_label,
                ..
            } = row
            {
                self.guid_to_index
                    .insert(extract_core_guid(&item.guid).to_ascii_lowercase(), idx);
                if !measured_cache.is_empty()
                    && let Some(&(b, sig, h)) = measured_cache.get(item.guid.as_str())
                    && b == bucket
                    && sig == row_shape_signature(item, *cluster, *show_sender_label)
                {
                    preserved_h = Some(h);
                }
                if !item.edits.is_empty() && !item.unsent {
                    edited_acc += 1;
                }
                photo_acc += row_photo_count(item);
            }
            let h = preserved_h
                .unwrap_or_else(|| estimate_row_height(row, column_width))
                .max(1.0);
            self.heights.push(h);
            let hf = h as f64;
            acc += hf;
            let i = idx + 1;
            self.bit[i] += hf;
            let parent = i + (i & i.wrapping_neg());
            if parent <= n {
                self.bit[parent] += self.bit[i];
            }
            self.edited_prefix.push(edited_acc);
            self.photo_prefix.push(photo_acc);
        }
        self.total_h = acc;
    }

    /// Append a single row at the tail in `O(log N)` without rebuilding the Fenwick tree.
    pub(crate) fn push_row(&mut self, row: &TimelineRow, height: f32) {
        let idx = self.heights.len();
        let h = height.max(1.0);
        let hf = h as f64;
        self.heights.push(h);

        // Compute exact Fenwick bucket sum for 1-indexed `k = idx + 1` covering `(k - lowbit(k), k]`
        // by summing disjoint left-sibling buckets (zero floating-point subtraction drift).
        let k = idx + 1;
        let low = k & k.wrapping_neg();
        let stop = k - low;
        let mut bucket_sum = hf;
        let mut j = k - 1;
        while j > stop {
            bucket_sum += self.bit[j];
            j &= j - 1;
        }
        if self.bit.is_empty() {
            self.bit.push(0.0);
        }
        self.bit.push(bucket_sum);
        self.total_h += hf;

        let mut edited_acc = self.edited_prefix.last().copied().unwrap_or(0);
        let mut photo_acc = self.photo_prefix.last().copied().unwrap_or(0);
        if self.edited_prefix.is_empty() {
            self.edited_prefix.push(0);
        }
        if self.photo_prefix.is_empty() {
            self.photo_prefix.push(0);
        }
        if let TimelineRow::Message { item, .. } = row {
            self.guid_to_index
                .insert(extract_core_guid(&item.guid).to_ascii_lowercase(), idx);
            if !item.edits.is_empty() && !item.unsent {
                edited_acc += 1;
            }
            photo_acc += row_photo_count(item);
        }
        self.edited_prefix.push(edited_acc);
        self.photo_prefix.push(photo_acc);
    }

    /// Remove the tail row in `O(log N)` with exact `total_h` recomputation (zero float drift).
    pub(crate) fn pop_row(&mut self, popped_row: Option<&TimelineRow>) {
        let Some(idx) = self.heights.len().checked_sub(1) else {
            return;
        };
        self.heights.pop();
        self.bit.pop();
        self.edited_prefix.pop();
        self.photo_prefix.pop();
        if let Some(TimelineRow::Message { item, .. }) = popped_row {
            let core = extract_core_guid(&item.guid);
            let remove_key = lookup_guid_index(&self.guid_to_index, core) == Some(idx);
            if remove_key {
                self.guid_to_index.remove(&core.to_ascii_lowercase());
            }
        }
        self.total_h = self.prefix_sum_f64(self.heights.len());
    }

    /// Adjust `edited_prefix` and `photo_prefix` suffixes after an in-place message update at `idx`.
    pub(crate) fn adjust_counters(
        &mut self,
        idx: usize,
        old_edited: usize,
        new_edited: usize,
        old_photos: usize,
        new_photos: usize,
    ) {
        let start = idx + 1;
        if old_edited != new_edited && start < self.edited_prefix.len() {
            let delta = new_edited as isize - old_edited as isize;
            for v in &mut self.edited_prefix[start..] {
                *v = v.saturating_add_signed(delta);
            }
        }
        if old_photos != new_photos && start < self.photo_prefix.len() {
            let delta = new_photos as isize - old_photos as isize;
            for v in &mut self.photo_prefix[start..] {
                *v = v.saturating_add_signed(delta);
            }
        }
    }

    #[inline]
    fn prefix_sum_f64(&self, idx: usize) -> f64 {
        let mut i = idx.min(self.heights.len());
        let mut sum = 0.0f64;
        while i > 0 {
            sum += self.bit[i];
            i &= i - 1;
        }
        sum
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

    /// Total accumulated height of all rows in points (`O(1)`).
    pub fn total_height(&self) -> f32 {
        self.total_h as f32
    }

    /// Top Y offset of row `idx` in content coordinates (`O(log N)`).
    pub fn row_top(&self, idx: usize) -> f32 {
        self.prefix_sum_f64(idx) as f32
    }

    /// Cached height of row `idx` (`O(1)`).
    pub fn row_height(&self, idx: usize) -> f32 {
        self.heights.get(idx).copied().unwrap_or(0.0)
    }

    /// Look up the row index for a message GUID (case-insensitive, stripping Apple reply prefixes,
    /// zero heap allocations for standard UUIDs).
    pub fn index_of_guid(&self, guid: &str) -> Option<usize> {
        lookup_guid_index(&self.guid_to_index, extract_core_guid(guid))
    }

    /// Largest `pos` in `0..=n` with `prefix(pos) < target` (`O(log N)` binary lifting).
    fn count_prefix_lt(&self, target: f64) -> usize {
        let n = self.heights.len();
        if n == 0 || target <= 0.0 {
            return 0;
        }
        let mut pos = 0usize;
        let mut acc = 0.0f64;
        let mut step = n.next_power_of_two();
        while step > 0 {
            let next = pos + step;
            if next <= n && acc + self.bit[next] < target {
                acc += self.bit[next];
                pos = next;
            }
            step >>= 1;
        }
        pos
    }

    /// Largest `pos` in `0..=n` with `prefix(pos) <= target` (`O(log N)` binary lifting).
    fn count_prefix_le(&self, target: f64) -> usize {
        let n = self.heights.len();
        if n == 0 || target < 0.0 {
            return 0;
        }
        let mut pos = 0usize;
        let mut acc = 0.0f64;
        let mut step = n.next_power_of_two();
        while step > 0 {
            let next = pos + step;
            if next <= n && acc + self.bit[next] <= target {
                acc += self.bit[next];
                pos = next;
            }
            step >>= 1;
        }
        pos
    }

    /// Return the visible `[first..last)` row range intersecting `[vis_top, vis_bottom]` (`O(log N)`).
    pub fn visible_range(&self, vis_top: f32, vis_bottom: f32) -> Range<usize> {
        let n = self.heights.len();
        if n == 0 {
            return 0..0;
        }
        // First row whose bottom (`prefix(i + 1)`) is >= vis_top.
        let first = self.count_prefix_lt(vis_top as f64).min(n);
        // First row whose top (`prefix(i)`) is > vis_bottom.
        let last = if vis_bottom < 0.0 {
            0
        } else {
            (self.count_prefix_le(vis_bottom as f64) + 1).min(n)
        };
        first..last.max(first)
    }

    /// Update row `idx`'s height if it differs by `> 0.5 pt`, returning `(changed, delta)` in `O(log N)`.
    pub fn update_height(&mut self, idx: usize, actual_h: f32) -> (bool, f32) {
        let n = self.heights.len();
        let Some(slot) = self.heights.get_mut(idx) else {
            return (false, 0.0);
        };
        let clamped = actual_h.max(1.0);
        let delta = clamped - *slot;
        if delta.abs() <= 0.5 {
            return (false, 0.0);
        }
        *slot = clamped;
        let delta_f64 = delta as f64;
        self.total_h += delta_f64;
        let mut i = idx + 1;
        while i <= n {
            self.bit[i] += delta_f64;
            i += i & i.wrapping_neg();
        }
        (true, delta)
    }
}

/// Fast analytical height estimate used before a row enters the visible viewport.
pub fn estimate_row_height(row: &TimelineRow, column_width: f32) -> f32 {
    match row {
        TimelineRow::DateDivider { .. } => 34.0,
        TimelineRow::SystemEvent { .. } => 28.0,
        TimelineRow::TypingIndicator { .. } => 46.0,
        TimelineRow::Message {
            item,
            cluster,
            show_sender_label,
            ..
        } => {
            if item.unsent {
                return 30.0 + vertical_gap_after_cluster(*cluster);
            }
            let mut h = 0.0f32;
            if *show_sender_label {
                h += 17.0;
            }
            if !item.active_reactions.is_empty() {
                h += 12.0;
            }
            if item.reply_to_guid.is_some() {
                h += 50.0;
            }

            let content_w = (column_width - 36.0).max(120.0);
            let bubble_max_w = (content_w * 0.66).clamp(220.0, 520.0);
            let chars_per_line = ((bubble_max_w - 26.0) / 8.0).max(12.0);

            if item.is_audio_message {
                h += 48.0;
            } else {
                let mut body_h = 0.0f32;
                let mut media_h = 0.0f32;
                if item.subject.as_deref().is_some_and(|s| !s.trim().is_empty()) {
                    body_h += 23.0;
                }
                if let Some(text) = item.text.as_deref().filter(|s| !s.is_empty()) {
                    if let Some(count) = messages_theme::is_jumbo_emoji(text) {
                        body_h += if count <= 1 { 42.0 } else { 30.0 };
                    } else {
                        let lines = text
                            .split('\n')
                            .map(|seg| ((seg.chars().count() as f32) / chars_per_line).ceil().max(1.0))
                            .sum::<f32>();
                        body_h += (lines * 19.2 + 16.0).max(34.0);
                    }
                }
                for att in &item.attachments {
                    if crate::media_cards::is_image_attachment(att) {
                        media_h += 192.0;
                    } else if crate::media_cards::is_video_attachment(att) {
                        media_h += 194.0;
                    } else {
                        body_h += 64.0;
                    }
                }
                if let Some(balloon) = &item.balloon {
                    media_h += match balloon {
                        ParsedBalloon::UrlPreview(_) => 104.0,
                        ParsedBalloon::Poll(p) => 56.0 + p.options.len() as f32 * 40.0,
                        _ => 84.0,
                    };
                }
                h += (media_h + body_h).max(34.0);
            }

            if !item.edits.is_empty() || item.effect.is_some() {
                h += 18.0;
            }
            h + vertical_gap_after_cluster(*cluster)
        }
    }
}

#[inline]
fn column_width_bucket(column_width: f32) -> u16 {
    (column_width.max(0.0) / 4.0).round() as u16
}

/// Zero-allocation case-insensitive GUID lookup using a stack buffer for standard GUID lengths.
#[inline]
fn lookup_guid_index(map: &HashMap<String, usize>, core: &str) -> Option<usize> {
    let bytes = core.as_bytes();
    if bytes.len() <= 96 {
        let mut buf = [0u8; 96];
        for (dst, &b) in buf.iter_mut().zip(bytes) {
            *dst = b.to_ascii_lowercase();
        }
        if let Ok(key) = std::str::from_utf8(&buf[..bytes.len()]) {
            return map.get(key).copied();
        }
    }
    map.get(&core.to_ascii_lowercase()).copied()
}

#[inline]
fn row_photo_count(item: &MessageItem) -> usize {
    item.attachments
        .iter()
        .filter(|a| crate::media_cards::is_image_attachment(a))
        .count()
}

/// Compact shape signature for a message row so measured-height cache entries automatically
/// invalidate when a message is edited, unsent, re-clustered, or receives reactions.
#[inline]
fn row_shape_signature(
    item: &MessageItem,
    cluster: ClusterPos,
    show_sender_label: bool,
) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mix = |acc: &mut u64, v: u64| {
        *acc ^= v;
        *acc = acc.wrapping_mul(0x0000_0100_0000_01b3);
    };
    let cluster_tag = match cluster {
        ClusterPos::Solo => 0,
        ClusterPos::First => 1,
        ClusterPos::Middle => 2,
        ClusterPos::Last => 3,
    };
    mix(&mut h, cluster_tag);
    mix(&mut h, u64::from(show_sender_label));
    mix(&mut h, u64::from(item.unsent));
    mix(&mut h, u64::from(item.is_audio_message));
    mix(&mut h, u64::from(item.reply_to_guid.is_some()));
    mix(&mut h, u64::from(item.effect.is_some()));
    mix(&mut h, u64::from(item.balloon.is_some()));
    mix(&mut h, item.text.as_ref().map_or(0, |s| s.len() as u64));
    if let Some(s) = item.text.as_deref() {
        let b = s.as_bytes();
        for &byte in b.iter().take(16) {
            mix(&mut h, u64::from(byte));
        }
        if b.len() > 16 {
            for &byte in b[b.len() - 16..].iter() {
                mix(&mut h, u64::from(byte));
            }
        }
    }
    mix(&mut h, item.rich_runs.len() as u64);
    mix(&mut h, item.subject.as_ref().map_or(0, |s| s.len() as u64));
    mix(&mut h, item.edits.len() as u64);
    mix(&mut h, item.active_reactions.len() as u64);
    mix(&mut h, item.attachments.len() as u64);
    let downloaded_atts = item
        .attachments
        .iter()
        .filter(|a| a.local_path.is_some())
        .count();
    mix(&mut h, downloaded_atts as u64);
    h
}

/// Returns `true` when two [`MessageItem`]s share every field that affects date dividers or
/// bubble clustering (`guid`, `timestamp_ns`, `is_from_me`, `sender`, `unsent`, `reply_to_guid`).
#[inline]
fn message_structural_eq(a: &MessageItem, b: &MessageItem) -> bool {
    a.guid == b.guid
        && a.timestamp_ns == b.timestamp_ns
        && a.is_from_me == b.is_from_me
        && a.sender == b.sender
        && a.unsent == b.unsent
        && a.reply_to_guid == b.reply_to_guid
}

/// Returns `true` when two structurally identical [`MessageItem`]s also have identical rendered
/// content and metadata (text, attachments, reactions, edits, delivery status, etc.).
#[inline]
fn message_metadata_eq(a: &MessageItem, b: &MessageItem) -> bool {
    let peaks_eq = match (&a.audio_peaks, &b.audio_peaks) {
        (None, None) => true,
        (Some(pa), Some(pb)) => {
            pa.len() == pb.len() && pa.iter().zip(pb).all(|(x, y)| x.to_bits() == y.to_bits())
        }
        _ => false,
    };
    a.chat_id == b.chat_id
        && a.text == b.text
        && a.subject == b.subject
        && a.rich_runs == b.rich_runs
        && a.verified_pq3 == b.verified_pq3
        && a.effect == b.effect
        && a.is_audio_message == b.is_audio_message
        && peaks_eq
        && a.attachments == b.attachments
        && a.balloon == b.balloon
        && a.link_preview_image_path == b.link_preview_image_path
        && a.active_reactions == b.active_reactions
        && a.edits == b.edits
        && a.delivery == b.delivery
        && a.read_by == b.read_by
}

/// Persistent UI controller state for the virtualized message timeline.
#[derive(Default)]
pub struct TimelineState {
    pub index: HeightIndex,
    rows: Vec<TimelineRow>,
    /// Mapping from `messages[msg_idx]` -> `rows[row_idx]` enabling O(1)/O(log N) incremental
    /// typing toggles, tail appends, and in-place delivery/reaction/edit updates.
    msg_row_indices: Vec<usize>,
    active_chat_id: Option<String>,
    last_message_count: usize,
    last_is_group: bool,
    last_typers_key: String,
    last_column_w: f32,
    last_msg_fingerprint: u64,
    last_typers_fingerprint: u64,
    last_divider_day: u64,
    last_total_content_h: f32,
    last_max_scroll: f32,
    last_rendered_scroll_y: f32,
    /// Temporary visual anchor offset accumulated when off-screen rows above the viewport
    /// refine their height mid-fling; keeps visible bubbles anchored without killing spring
    /// velocity, and folds atomically into `set_scroll_offset` once the scroll spring settles.
    fling_anchor_bias: f32,
    last_outgoing_guid: Option<String>,
    forced_scroll_y: Option<f32>,
    pinned_to_bottom: bool,
    scroll_initialized: bool,
    pending_scroll_to_bottom: bool,
    unread_while_scrolled_up: usize,
    jump_spring: Option<(Spring, f32)>,
    jump_target_guid: Option<String>,
    jump_is_continuation: bool,
    /// Number of full `build_timeline_rows` rebuilds executed (diagnostic/test metric).
    rebuild_count: u64,
    /// Persistent measured heights `msg_guid -> (width_bucket, shape_sig, actual_h)`.
    measured_heights: HashMap<String, (u16, u64, f32)>,
    /// Reused per-frame scratch buffer for `(row_idx, screen_y_before, actual_h)` updates.
    measured_scratch: Vec<(usize, f32, f32)>,
    /// Bounded TTL cache for local attachment path existence (0 syscalls during scroll).
    pub path_cache: PathStatusCache,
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
        self.jump_target_guid = None;
        self.jump_is_continuation = false;
        self.fling_anchor_bias = 0.0;
    }

    /// Number of full `build_timeline_rows` rebuilds performed so far.
    pub fn rebuild_count(&self) -> u64 {
        self.rebuild_count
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
            self.jump_target_guid = None;
            self.jump_is_continuation = false;
            self.fling_anchor_bias = 0.0;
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
        let now_unix_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(1_798_062_120);
        self.sync_rows_at(state, column_width, ctx, now_unix_s);
    }

    /// Deterministic variant of [`Self::sync_rows`] anchored at `now_unix_s` (handles midnight
    /// `"Today"`/`"Yesterday"` rollover cleanly and enables exact unit testing).
    fn sync_rows_at(
        &mut self,
        state: &UiState,
        column_width: f32,
        ctx: Option<&mut rust_glass::prelude::Context>,
        now_unix_s: u64,
    ) {
        let chat_id = state.selected_chat_id.as_deref();
        let chat_changed = self.active_chat_id.as_deref() != chat_id;
        let now_day = now_unix_s / 86_400;
        let day_changed = self.last_divider_day != now_day;

        let active_chat = state.active_chat();
        let is_group = active_chat.is_some_and(|c| c.is_group);
        let messages = state.active_messages();
        let raw_typers = chat_id.and_then(|cid| state.active_typers.get(cid));
        let has_typers = raw_typers.is_some_and(|v| !v.is_empty());

        let width_changed = (self.last_column_w - column_width).abs() > 2.0;

        // Separate message fingerprint from typing-indicator fingerprint so typing toggles
        // always take the O(1)/O(log N) fast path without touching message rows.
        let mut msg_fp: u64 = 0xcbf2_9ce4_8422_2325;
        let mix = |h: &mut u64, v: u64| {
            *h ^= v;
            *h = h.wrapping_mul(0x0000_0100_0000_01b3);
        };
        let active_chat_rev = chat_id.map_or(0, |cid| state.chat_revision(cid));
        mix(&mut msg_fp, active_chat_rev);
        mix(&mut msg_fp, messages.len() as u64);
        if let Some(c) = active_chat {
            mix(&mut msg_fp, u64::from(c.is_group));
            mix(&mut msg_fp, c.display_title.len() as u64);
        }
        // Sample first message + last 128 messages (covers direct mutations in tests/QA as well).
        let sample_start = messages.len().saturating_sub(128);
        let first_iter = if sample_start > 0 { &messages[..1] } else { &messages[..0] };
        for m in first_iter.iter().chain(messages[sample_start..].iter()) {
            mix(&mut msg_fp, m.timestamp_ns.unwrap_or(0));
            mix(&mut msg_fp, u64::from(m.is_from_me));
            mix(&mut msg_fp, u64::from(m.unsent));
            mix(&mut msg_fp, m.text.as_ref().map_or(0, |s| s.len() as u64));
            mix(&mut msg_fp, m.edits.len() as u64);
            mix(&mut msg_fp, m.active_reactions.len() as u64);
            mix(&mut msg_fp, m.read_by.len() as u64);
            mix(&mut msg_fp, m.attachments.len() as u64);
            for a in &m.attachments {
                mix(&mut msg_fp, u64::from(a.local_path.is_some()));
                mix(&mut msg_fp, u64::from(a.has_cloud_asset == Some(false)));
            }
            let deliv_tag = match m.delivery {
                messages_types::DeliveryStatus::Sending => 1,
                messages_types::DeliveryStatus::Sent => 2,
                messages_types::DeliveryStatus::Delivered => 3,
                messages_types::DeliveryStatus::Read { .. } => 4,
                messages_types::DeliveryStatus::Played { .. } => 5,
                messages_types::DeliveryStatus::Failed => 6,
            };
            mix(&mut msg_fp, deliv_tag);
            for b in m.guid.bytes().take(8) {
                mix(&mut msg_fp, u64::from(b));
            }
        }

        let mut typers_fp: u64 = 0xcbf2_9ce4_8422_2325;
        if let Some(entries) = raw_typers {
            for (s, _) in entries {
                mix(&mut typers_fp, b'|' as u64);
                for b in s.bytes() {
                    mix(&mut typers_fp, u64::from(b));
                }
            }
        }

        if !chat_changed
            && !day_changed
            && msg_fp == self.last_msg_fingerprint
            && typers_fp == self.last_typers_fingerprint
            && !width_changed
        {
            return;
        }

        let (typers, typers_key) = if has_typers {
            let list: Vec<String> = raw_typers
                .into_iter()
                .flatten()
                .map(|(s, _)| s.clone())
                .collect();
            let key = list.join("|");
            (list, key)
        } else {
            (Vec::new(), String::new())
        };
        let bucket = column_width_bucket(column_width);

        if chat_changed {
            self.video.stop(ctx);
            self.active_chat_id = chat_id.map(str::to_owned);
            self.forced_scroll_y = None;
            self.pinned_to_bottom = true;
            self.scroll_initialized = false;
            self.pending_scroll_to_bottom = true;
            self.unread_while_scrolled_up = 0;
            self.jump_spring = None;
            self.jump_target_guid = None;
            self.jump_is_continuation = false;
            self.fling_anchor_bias = 0.0;
            self.hover_since = None;
            self.drag_reply.cancel();
            self.last_message_count = messages.len();
            self.last_is_group = is_group;
            self.last_typers_key = typers_key;
            self.last_column_w = column_width;
            self.last_msg_fingerprint = msg_fp;
            self.last_typers_fingerprint = typers_fp;
            self.last_divider_day = now_day;
            self.rows = build_timeline_rows_at(active_chat, messages, &typers, now_unix_s);
            self.rebuild_msg_row_indices();
            self.rebuild_count = self.rebuild_count.wrapping_add(1);
            self.refresh_last_outgoing_guid();
            self.index
                .reset_with_bucket_cache(&self.rows, column_width, bucket, &self.measured_heights);
            return;
        }

        // Fast Path 1: Typing-indicator-only change (O(log N), zero message clones, zero rebuilds).
        if !width_changed && !day_changed && msg_fp == self.last_msg_fingerprint {
            self.sync_trailing_typing_row(typers, column_width);
            let typers_changed = typers_key != self.last_typers_key;
            self.last_typers_key = typers_key;
            self.last_typers_fingerprint = typers_fp;
            if typers_changed && self.pinned_to_bottom {
                self.pending_scroll_to_bottom = true;
            }
            return;
        }

        let prev_msg_count = self.last_message_count;
        let msg_grew = messages.len() > prev_msg_count;
        let msg_changed = messages.len() != prev_msg_count;
        let typers_changed = typers_key != self.last_typers_key;

        // Fast Path 2: Incremental tail append and/or in-place metadata updates (delivery receipts,
        // Tapbacks, edits, downloaded attachments) without cloning the entire chat history or
        // rebuilding the Fenwick tree & GUID map. Skipped on UTC day rollover so "Today"/"Yesterday"
        // dividers stay accurate across midnight.
        if !width_changed
            && !day_changed
            && is_group == self.last_is_group
            && prev_msg_count > 0
            && messages.len() >= prev_msg_count
            && messages.len() - prev_msg_count <= 64
            && self.msg_row_indices.len() == prev_msg_count
            && self.try_apply_incremental_sync(
                messages,
                is_group,
                &typers,
                typers_changed,
                column_width,
                bucket,
                now_unix_s,
            )
        {
            self.last_msg_fingerprint = msg_fp;
            self.last_typers_fingerprint = typers_fp;
            self.last_message_count = messages.len();
            self.last_typers_key = typers_key;
            self.apply_post_sync_scroll(msg_grew, prev_msg_count, messages, typers_changed);
            return;
        }

        let prev_msg_fp = self.last_msg_fingerprint;
        let prev_is_group = self.last_is_group;
        self.last_msg_fingerprint = msg_fp;
        self.last_typers_fingerprint = typers_fp;
        self.last_divider_day = now_day;

        // Full rebuild fallback (initial population, history reload, unsend/delete, reorder, resize, or day rollover).
        let new_rows = build_timeline_rows_at(active_chat, messages, &typers, now_unix_s);
        self.rebuild_count = self.rebuild_count.wrapping_add(1);
        let guid_order_changed = new_rows.len() == self.rows.len()
            && new_rows.iter().zip(self.rows.iter()).any(|(a, b)| match (a, b) {
                (TimelineRow::Message { item: ma, .. }, TimelineRow::Message { item: mb, .. }) => {
                    !ma.guid.eq_ignore_ascii_case(&mb.guid)
                }
                (TimelineRow::DateDivider { .. }, TimelineRow::DateDivider { .. })
                | (TimelineRow::SystemEvent { .. }, TimelineRow::SystemEvent { .. })
                | (TimelineRow::TypingIndicator { .. }, TimelineRow::TypingIndicator { .. }) => {
                    false
                }
                _ => true,
            });
        let structural_change = new_rows.len() != self.rows.len()
            || msg_changed
            || typers_changed
            || width_changed
            || guid_order_changed;
        let needs_index_reset =
            structural_change || is_group != prev_is_group || msg_fp != prev_msg_fp;

        self.rows = new_rows;
        self.rebuild_msg_row_indices();
        self.refresh_last_outgoing_guid();
        self.last_is_group = is_group;

        if needs_index_reset {
            if width_changed {
                self.fling_anchor_bias = 0.0;
            }
            self.index
                .reset_with_bucket_cache(&self.rows, column_width, bucket, &self.measured_heights);
            self.last_message_count = messages.len();
            self.last_typers_key = typers_key;
            self.last_column_w = column_width;
            self.apply_post_sync_scroll(msg_grew, prev_msg_count, messages, typers_changed);
        }
    }

    fn apply_post_sync_scroll(
        &mut self,
        msg_grew: bool,
        prev_msg_count: usize,
        messages: &[MessageItem],
        typers_changed: bool,
    ) {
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
    }

    fn rebuild_msg_row_indices(&mut self) {
        self.msg_row_indices.clear();
        for (idx, row) in self.rows.iter().enumerate() {
            if matches!(row, TimelineRow::Message { .. }) {
                self.msg_row_indices.push(idx);
            }
        }
    }

    fn sync_trailing_typing_row(&mut self, typers: Vec<String>, column_width: f32) {
        if matches!(self.rows.last(), Some(TimelineRow::TypingIndicator { .. })) {
            let popped = self.rows.pop();
            self.index.pop_row(popped.as_ref());
        }
        if !typers.is_empty() {
            let row = TimelineRow::TypingIndicator { senders: typers };
            let h = estimate_row_height(&row, column_width);
            self.index.push_row(&row, h);
            self.rows.push(row);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn try_apply_incremental_sync(
        &mut self,
        messages: &[MessageItem],
        is_group: bool,
        typers: &[String],
        typers_changed: bool,
        column_width: f32,
        bucket: u16,
        now_unix_s: u64,
    ) -> bool {
        let prev_count = self.msg_row_indices.len();
        let mut changed_indices: Vec<usize> = Vec::new();
        for (msg_idx, &row_idx) in self.msg_row_indices.iter().enumerate() {
            let Some(TimelineRow::Message { item: existing, .. }) = self.rows.get(row_idx) else {
                return false;
            };
            let next_msg = &messages[msg_idx];
            if !message_structural_eq(existing, next_msg) {
                return false;
            }
            if !message_metadata_eq(existing, next_msg) {
                changed_indices.push(msg_idx);
                if changed_indices.len() > 64 {
                    return false;
                }
            }
        }

        let need_typing_sync = messages.len() > prev_count || typers_changed;
        if need_typing_sync && matches!(self.rows.last(), Some(TimelineRow::TypingIndicator { .. })) {
            let popped = self.rows.pop();
            self.index.pop_row(popped.as_ref());
        }

        // 1. Apply in-place metadata updates (delivery receipts, reactions, edits, attachment paths).
        // Leave `self.index` heights untouched here so `paint_timeline` measures any actual delta
        // with proper viewport scroll-anchor compensation (preventing permanent jump on off-screen
        // reactions/downloads or transient 1-frame jump when pinned to bottom).
        for msg_idx in changed_indices {
            let row_idx = self.msg_row_indices[msg_idx];
            let new_msg = &messages[msg_idx];
            let (old_edited, new_edited, old_photos, new_photos) = {
                let TimelineRow::Message { item, .. } = &mut self.rows[row_idx] else {
                    continue;
                };
                let old_ed = usize::from(!item.edits.is_empty() && !item.unsent);
                let old_ph = row_photo_count(item);

                *item = new_msg.clone();

                let new_ed = usize::from(!item.edits.is_empty() && !item.unsent);
                let new_ph = row_photo_count(item);
                (old_ed, new_ed, old_ph, new_ph)
            };
            self.index
                .adjust_counters(row_idx, old_edited, new_edited, old_photos, new_photos);
        }

        // 2. Append newly arrived tail messages, updating the previous last message's cluster edge.
        if messages.len() > prev_count {
            let prev_last = prev_count - 1;
            let prev_row_idx = self.msg_row_indices[prev_last];
            let div_after_prev =
                needs_date_divider(messages[prev_last].timestamp_ns, messages[prev_count].timestamp_ns);
            if !div_after_prev && same_cluster(&messages[prev_last], &messages[prev_count]) {
                let mut cluster_update: Option<(u64, u64, f32)> = None;
                if let TimelineRow::Message {
                    item,
                    cluster,
                    show_sender_label,
                    show_avatar,
                } = &mut self.rows[prev_row_idx]
                {
                    let old_cluster = *cluster;
                    let new_cluster = match old_cluster {
                        ClusterPos::Solo => ClusterPos::First,
                        ClusterPos::Last => ClusterPos::Middle,
                        other => other,
                    };
                    if new_cluster != old_cluster {
                        let old_sig = row_shape_signature(item, old_cluster, *show_sender_label);
                        *cluster = new_cluster;
                        *show_avatar = false;
                        let new_sig = row_shape_signature(item, new_cluster, *show_sender_label);
                        let gap_delta = vertical_gap_after_cluster(new_cluster)
                            - vertical_gap_after_cluster(old_cluster);
                        cluster_update = Some((old_sig, new_sig, gap_delta));
                    }
                }
                if let Some((old_sig, new_sig, gap_delta)) = cluster_update
                    && gap_delta.abs() > 0.01
                {
                    let cur_h = self.index.row_height(prev_row_idx);
                    let updated_h = (cur_h + gap_delta).max(1.0);
                    let _ = self.index.update_height(prev_row_idx, updated_h);
                    // Refresh cached measured height signature in place so subsequent chat switches
                    // retain the exact measured height instead of falling back to an estimate.
                    if let Some(entry) =
                        self.measured_heights.get_mut(messages[prev_last].guid.as_str())
                        && entry.0 == bucket
                        && entry.1 == old_sig
                    {
                        entry.1 = new_sig;
                        entry.2 = updated_h;
                    }
                }
            }

            for j in prev_count..messages.len() {
                let msg = &messages[j];
                let div_curr = needs_date_divider(messages[j - 1].timestamp_ns, msg.timestamp_ns);
                if div_curr
                    && let Some(ts_ns) = msg.timestamp_ns
                {
                    let (label_bold, label_time) = format_divider_labels(ts_ns, now_unix_s);
                    let div_row = TimelineRow::DateDivider {
                        label_bold,
                        label_time,
                    };
                    let dh = estimate_row_height(&div_row, column_width);
                    self.index.push_row(&div_row, dh);
                    self.rows.push(div_row);
                }

                let div_next = j + 1 < messages.len()
                    && needs_date_divider(msg.timestamp_ns, messages[j + 1].timestamp_ns);
                let prev_linked = !div_curr && same_cluster(&messages[j - 1], msg);
                let next_linked =
                    j + 1 < messages.len() && !div_next && same_cluster(msg, &messages[j + 1]);
                let cluster = match (prev_linked, next_linked) {
                    (false, false) => ClusterPos::Solo,
                    (false, true) => ClusterPos::First,
                    (true, true) => ClusterPos::Middle,
                    (true, false) => ClusterPos::Last,
                };
                let show_sender_label = is_group
                    && !msg.is_from_me
                    && !msg.unsent
                    && matches!(cluster, ClusterPos::Solo | ClusterPos::First);
                let show_avatar = is_group
                    && !msg.is_from_me
                    && !msg.unsent
                    && matches!(cluster, ClusterPos::Solo | ClusterPos::Last);

                let row = TimelineRow::Message {
                    item: msg.clone(),
                    cluster,
                    show_sender_label,
                    show_avatar,
                };
                let sig = row_shape_signature(msg, cluster, show_sender_label);
                let h = self
                    .measured_heights
                    .get(msg.guid.as_str())
                    .and_then(|&(b, s, ch)| (b == bucket && s == sig).then_some(ch))
                    .unwrap_or_else(|| estimate_row_height(&row, column_width));
                let row_idx = self.rows.len();
                self.index.push_row(&row, h);
                self.rows.push(row);
                self.msg_row_indices.push(row_idx);
            }
        }

        // 3. Re-append trailing typing indicator if active and touched.
        if need_typing_sync && !typers.is_empty() {
            let row = TimelineRow::TypingIndicator {
                senders: typers.to_vec(),
            };
            let h = estimate_row_height(&row, column_width);
            self.index.push_row(&row, h);
            self.rows.push(row);
        }

        self.refresh_last_outgoing_guid();
        true
    }

    fn refresh_last_outgoing_guid(&mut self) {
        self.last_outgoing_guid = self.rows.iter().rev().find_map(|r| match r {
            TimelineRow::Message { item, .. } if item.is_from_me && !item.unsent => {
                Some(item.guid.clone())
            }
            _ => None,
        });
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

    // Prune expired bubble-effect replay timestamps so settled bubbles never keep checking.
    if !timeline.bubble_effect_replays.is_empty() {
        timeline
            .bubble_effect_replays
            .retain(|_, started| (now_s - *started) <= 3.5);
    }

    // Clear expired jump highlight pulse (schedule one-shot expiry wakeup when unfocused
    // so a highlight never remains stuck lit in a side-by-side window).
    if let Some((_, started)) = &state.highlighted_guid {
        let elapsed = now_s - *started;
        if elapsed > HIGHLIGHT_PULSE_DURATION_S {
            state.highlighted_guid = None;
        } else if ui.ctx.input.focused {
            ui.ctx.request_repaint();
        } else {
            let rem = (HIGHLIGHT_PULSE_DURATION_S - elapsed + 0.02).max(0.02);
            ui.ctx
                .request_repaint_after(std::time::Duration::from_secs_f64(rem));
        }
    }

    // Screen-effect backdrop (`Order::Background` already paints the opaque ambient stage gradient).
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
            let cur_y = if timeline.scroll_initialized {
                timeline.last_rendered_scroll_y
            } else {
                scroll_offset_in_stage(ui, stage_rect)
            };
            timeline.jump_spring = Some((Spring::new(cur_y), target_y));
            timeline.jump_target_guid = Some(target_guid.clone());
            timeline.jump_is_continuation = false;
            timeline.fling_anchor_bias = 0.0;
            timeline.pinned_to_bottom = target_y >= max_scroll - PIN_BOTTOM_THRESHOLD_PT;
            timeline.pending_scroll_to_bottom = false;
            state.highlighted_guid = Some((target_guid, now_s));
            ui.ctx.request_repaint();
        }
    }

    // Advance horizontal drag-to-reply gesture & snap-back spring before painting rows
    // so bubble offsets and reply badge feedback update with zero 1-frame lag.
    timeline.drag_reply.update(ui, state);

    // Check Slam camera-shake offset strictly for active `MessageEffect::Slam` replays while focused.
    let shake_y = compute_slam_shake(
        timeline,
        now_s,
        ui.ctx.theme.reduce_motion,
        ui.ctx.input.focused,
    );
    if shake_y.abs() > 0.01 {
        ui.ctx.request_repaint();
    }

    // Paint the scrollable stage inside `stage_rect`.
    let stage_shifted = stage_rect.translate(vec2(0.0, shake_y));
    let viewport_grad = BubblePainter::viewport_blue_gradient(tokens, stage_rect);
    let viewport_sms_grad = BubblePainter::viewport_green_gradient(tokens, stage_rect);

    let mut scroll_delta_adjust = 0.0f32;
    let mut current_scroll_y = 0.0f32;
    let mut current_max_scroll = 0.0f32;

    ui.in_rect("timeline_stage", stage_shifted, |ui| {
        let total_h = timeline.index.total_height();
        let total_content_h = total_h + header_inset + compose_inset;
        let max_scroll = (total_content_h - view_h).max(0.0);

        // Read existing scroll offset before applying any jump/pin adjustments.
        let mut cur_y = scroll_offset(ui, TIMELINE_SCROLL_ID).y;
        let pointer_in_stage = ui
            .ctx
            .input
            .pointer
            .is_none_or(|p| stage_shifted.contains(p));
        let user_wheeled = ui.ctx.input.scroll.y.abs() > 0.01 && pointer_in_stage;
        let pointer_dragging = ui.ctx.input.down && !timeline.drag_reply.is_engaged();
        let user_scrolling = user_wheeled || pointer_dragging;
        if user_wheeled {
            if timeline.jump_is_continuation {
                if let Some((_, ref mut target_y)) = timeline.jump_spring {
                    *target_y = (*target_y - ui.ctx.input.scroll.y).clamp(0.0, max_scroll);
                }
            } else {
                timeline.jump_spring = None;
                timeline.jump_target_guid = None;
            }
            timeline.pending_scroll_to_bottom = false;
        } else if pointer_dragging && timeline.jump_is_continuation {
            // Stop scroll continuation immediately if the user grabs the scrollbar or interacts.
            timeline.jump_spring = None;
            timeline.jump_target_guid = None;
            timeline.jump_is_continuation = false;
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
            timeline.jump_spring = None;
            timeline.jump_target_guid = None;
            timeline.jump_is_continuation = false;
            timeline.fling_anchor_bias = 0.0;
        } else if timeline.pending_scroll_to_bottom {
            timeline.jump_spring = None;
            timeline.jump_target_guid = None;
            timeline.jump_is_continuation = false;
            timeline.fling_anchor_bias = 0.0;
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
        } else if let Some((mut spring, mut target_y)) = timeline.jump_spring {
            // For GUID jumps, recompute `target_y` from live `row_top` each frame so height
            // refinements above OR below the target never drift its landing position.
            if !timeline.jump_is_continuation
                && let Some(ref guid) = timeline.jump_target_guid
                && let Some(row_idx) = timeline.index.index_of_guid(guid)
            {
                target_y = (timeline.index.row_top(row_idx) + header_inset - view_h * 0.38)
                    .clamp(0.0, max_scroll);
            }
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
                timeline.jump_target_guid = None;
                timeline.jump_is_continuation = false;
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

        let editing_guid = state.active_draft().and_then(|d| d.editing_guid.clone());
        let is_group = state.active_chat().is_some_and(|c| c.is_group);
        let width_bucket = column_width_bucket(timeline.last_column_w);

        let mut updated_total = total_h;
        let mut rendered_y = cur_y;
        let mut effective_scroll_y = cur_y;
        let mut last_raw_leading = 0.0f32;
        let mut fold_near_top = false;
        let scroll_fade = if tokens.is_flat() { 0.0 } else { 22.0 };
        ScrollArea::new()
            .id(TIMELINE_SCROLL_ID)
            .content_width(TIMELINE_MAX_COLUMN_W)
            .insets(header_inset, compose_inset)
            .fade(scroll_fade, scroll_fade)
            .bar_inset(4.0)
            .show(ui, |ui| {
                ui.spacing = 0.0;
                // Read exact live spring-interpolated scroll offset from `ScrollArea`'s positioned
                // content rect (`ui.max_rect.min.y == stage_shifted.min.y - shown_y + header_inset`),
                // eliminating blank flashes during rapid flings when `target` jumps ahead of `offset`.
                rendered_y = (stage_shifted.min.y + header_inset - ui.max_rect.min.y).max(0.0);

                // Clamp positive bias to `rendered_y` so row 0 can never be pushed downward into a
                // blank top gap when flinging into over-estimated history.
                let raw_bias = timeline.fling_anchor_bias;
                let clamped_bias = if raw_bias > 0.0 {
                    if raw_bias >= rendered_y - 1.0 {
                        fold_near_top = true;
                    }
                    raw_bias.min(rendered_y)
                } else {
                    raw_bias
                };
                effective_scroll_y = (rendered_y - clamped_bias).max(0.0);

                // Compute O(log N) visible range with overscan around live rendered viewport.
                let vis_top = (effective_scroll_y - header_inset - OVERSCAN_PT).max(0.0);
                let vis_bottom = (effective_scroll_y - header_inset + view_h + OVERSCAN_PT).max(0.0);
                let visible_rows = timeline.index.visible_range(vis_top, vis_bottom);

                // O(1) prefix lookup for deterministic QA marks (`edited_toggle_1`, `inline_photo_1`, `bubble_photo`).
                let mut edited_counter = timeline.index.edited_before(visible_rows.start);
                let mut photo_counter = timeline.index.photos_before(visible_rows.start);
                let mut marked_first_photo_bubble = photo_counter > 0;

                let raw_leading = timeline.index.row_top(visible_rows.start);
                last_raw_leading = raw_leading;
                // If negative bias is approaching `raw_leading` near row 0, schedule a zero-jump
                // fold before `raw_leading + bias` can ever go negative and skip content.
                if clamped_bias < -0.5 && raw_leading + clamped_bias <= 128.0 {
                    fold_near_top = true;
                }
                let applied_bias = if clamped_bias < 0.0 {
                    clamped_bias.max(-raw_leading)
                } else {
                    clamped_bias
                };
                let leading_space = (raw_leading + applied_bias).max(0.0);
                if leading_space > 0.0 {
                    ui.space(leading_space);
                }

                // Borrow `&timeline.rows` & `&timeline.index` directly with zero row cloning;
                // record measured row heights into a reused scratch buffer and commit after painting.
                timeline.measured_scratch.clear();
                {
                    let rows_slice = timeline.rows.as_slice();
                    let height_index = &timeline.index;
                    let last_outgoing_guid = timeline.last_outgoing_guid.as_deref();
                    let mut row_ctx = MessageRowContext {
                        state,
                        backend,
                        textures,
                        bubbles,
                        effects,
                        tokens,
                        viewport_grad,
                        viewport_sms_grad,
                        is_group,
                        rows: rows_slice,
                        index: height_index,
                        last_outgoing_guid,
                        editing_guid: editing_guid.as_deref(),
                        edited_counter: &mut edited_counter,
                        photo_counter: &mut photo_counter,
                        marked_first_photo_bubble: &mut marked_first_photo_bubble,
                        audio: &mut timeline.audio,
                        video: &mut timeline.video,
                        path_cache: &mut timeline.path_cache,
                        local_poll_votes: &mut timeline.local_poll_votes,
                        bubble_effect_replays: &mut timeline.bubble_effect_replays,
                        hover_since: &mut timeline.hover_since,
                        last_effect_origin: &mut timeline.last_effect_origin,
                        drag_reply: &mut timeline.drag_reply,
                        unoccluded_top_y: stage_rect.min.y + header_inset,
                        unoccluded_bottom_y: stage_rect.max.y - compose_inset,
                    };

                    for row_idx in visible_rows {
                        let row = &rows_slice[row_idx];
                        let y_before = ui.cursor.y;
                        paint_timeline_row(ui, row_idx, row, &mut row_ctx);
                        let actual_h = (ui.cursor.y - y_before).max(1.0);
                        timeline.measured_scratch.push((row_idx, y_before, actual_h));
                    }
                }

                let mut any_height_changed = false;
                for &(row_idx, y_before, actual_h) in &timeline.measured_scratch {
                    let (changed, delta) = timeline.index.update_height(row_idx, actual_h);
                    if changed {
                        any_height_changed = true;
                        if let Some(TimelineRow::Message {
                            item,
                            cluster,
                            show_sender_label,
                            ..
                        }) = timeline.rows.get(row_idx)
                        {
                            if timeline.measured_heights.len() >= MEASURED_HEIGHT_CACHE_LIMIT
                                && !timeline.measured_heights.contains_key(item.guid.as_str())
                            {
                                timeline
                                    .measured_heights
                                    .retain(|_, (b, _, _)| *b == width_bucket);
                                if timeline.measured_heights.len() >= MEASURED_HEIGHT_CACHE_LIMIT {
                                    timeline.measured_heights.clear();
                                }
                            }
                            let sig = row_shape_signature(item, *cluster, *show_sender_label);
                            timeline
                                .measured_heights
                                .insert(item.guid.clone(), (width_bucket, sig, actual_h));
                        }
                        // Preserve viewport stability when a row above the visible top refines height.
                        if y_before < stage_shifted.min.y && !timeline.pinned_to_bottom {
                            scroll_delta_adjust += delta;
                        }
                    }
                }
                if any_height_changed {
                    ui.ctx.request_repaint();
                }

                updated_total = timeline.index.total_height();
                // Never reserve less than `updated_total` so `ScrollArea`'s recorded max_scroll
                // never clips a folded offset near the bottom edge.
                let reserved_h = updated_total.max(updated_total + applied_bias).max(1.0);
                ui.reserve(vec2(ui.available_width(), reserved_h));
            });

        let updated_content_h = updated_total + header_inset + compose_inset;
        let updated_max_scroll = (updated_content_h - view_h).max(0.0);
        timeline.last_max_scroll = updated_max_scroll;
        timeline.last_rendered_scroll_y = effective_scroll_y;
        current_max_scroll = updated_max_scroll;
        let after_y = scroll_offset(ui, TIMELINE_SCROLL_ID).y;
        current_scroll_y = effective_scroll_y;

        if timeline.forced_scroll_y.is_none() {
            // Only allow explicit user wheel/drag interactions to unpin/repin the bottom camera.
            // Incoming messages or refined row heights MUST keep `pinned_to_bottom = true`.
            if user_scrolling && (timeline.jump_spring.is_none() || timeline.jump_is_continuation) {
                let effective_target_y = if timeline.jump_is_continuation {
                    timeline
                        .jump_spring
                        .map_or(after_y, |(_, tgt)| tgt)
                        .max(0.0)
                } else {
                    (after_y - timeline.fling_anchor_bias).max(0.0)
                };
                let near_bottom = effective_target_y >= updated_max_scroll - PIN_BOTTOM_THRESHOLD_PT
                    || updated_max_scroll <= 1.0;
                timeline.pinned_to_bottom = near_bottom;
                if near_bottom {
                    timeline.unread_while_scrolled_up = 0;
                }
            }

            let spring_settled = (after_y - rendered_y).abs() <= 1.5 && !user_wheeled;

            if (timeline.pinned_to_bottom || timeline.pending_scroll_to_bottom)
                && timeline.scroll_initialized
                && !user_scrolling
                && timeline.jump_spring.is_none()
            {
                timeline.fling_anchor_bias = 0.0;
                if (after_y - updated_max_scroll).abs() > 0.5 || (updated_total - total_h).abs() > 0.5
                {
                    set_scroll_offset(ui, TIMELINE_SCROLL_ID, vec2(0.0, updated_max_scroll));
                    current_scroll_y = updated_max_scroll;
                    timeline.last_rendered_scroll_y = updated_max_scroll;
                    timeline.last_total_content_h = updated_content_h;
                    ui.ctx.request_repaint();
                } else {
                    timeline.pending_scroll_to_bottom = false;
                    timeline.unread_while_scrolled_up = 0;
                }
            } else {
                // Accumulate height refinements above the viewport without killing scroll spring
                // velocity mid-fling; fold accumulated bias atomically into `set_scroll_offset`
                // once the spring settles OR before approaching row 0 (preventing top gaps/skips).
                if scroll_delta_adjust.abs() > 0.5 {
                    timeline.fling_anchor_bias -= scroll_delta_adjust;
                }
                if timeline.fling_anchor_bias < -0.5
                    && last_raw_leading + timeline.fling_anchor_bias <= 128.0
                {
                    fold_near_top = true;
                } else if timeline.fling_anchor_bias > 0.5
                    && timeline.fling_anchor_bias >= rendered_y - 1.0
                {
                    fold_near_top = true;
                }
                if timeline.fling_anchor_bias.abs() > 0.5 && (spring_settled || fold_near_top) {
                    let bias = timeline.fling_anchor_bias;
                    timeline.fling_anchor_bias = 0.0;
                    if let Some((spring, target)) = timeline.jump_spring.as_mut() {
                        // Rebase `spring.value` in-place (preserving velocity). For continuations,
                        // rebase `*target` by the same delta; for GUID jumps, recompute `*target`
                        // from the target row's true `row_top` so rows between target and viewport
                        // never push the jump off-target.
                        spring.value = (spring.value - bias).clamp(0.0, updated_max_scroll);
                        if timeline.jump_is_continuation {
                            *target = (*target - bias).clamp(0.0, updated_max_scroll);
                        } else if let Some(ref guid) = timeline.jump_target_guid
                            && let Some(row_idx) = timeline.index.index_of_guid(guid)
                        {
                            *target = (timeline.index.row_top(row_idx) + header_inset
                                - view_h * 0.38)
                                .clamp(0.0, updated_max_scroll);
                        }
                        let next_y = spring.value;
                        set_scroll_offset(ui, TIMELINE_SCROLL_ID, vec2(0.0, next_y));
                        current_scroll_y = next_y;
                        timeline.last_rendered_scroll_y = next_y;
                    } else {
                        let next_y = if spring_settled {
                            (after_y - bias).clamp(0.0, updated_max_scroll)
                        } else {
                            (rendered_y - bias).clamp(0.0, updated_max_scroll)
                        };
                        set_scroll_offset(ui, TIMELINE_SCROLL_ID, vec2(0.0, next_y));
                        current_scroll_y = next_y;
                        timeline.last_rendered_scroll_y = next_y;
                        // Preserve remaining coast/wheel travel smoothly when folding mid-motion
                        // near the top edge instead of dropping pending travel, unless dragging.
                        if !spring_settled && !(pointer_dragging && !user_wheeled) {
                            let target_y = (after_y - bias).clamp(0.0, updated_max_scroll);
                            if (target_y - next_y).abs() > 4.0 {
                                timeline.jump_spring = Some((Spring::new(next_y), target_y));
                                timeline.jump_is_continuation = true;
                            }
                        }
                    }
                    ui.ctx.request_repaint();
                }
            }
        }

        // Progressive top/bottom edge scrims in Tahoe Glass mode so scrolled bubbles dissolve
        // cleanly above the floating header capsule and below the floating composer without
        // leaving clipped bubble slivers at the top edge, while keeping content visible behind
        // the glass capsule itself for live backdrop refraction.
        if !tokens.is_flat() {
            let top_fade_h = (header_inset * 0.36).clamp(16.0, 28.0);
            let top_fade_rect = Rect::from_min_size(
                stage_shifted.min,
                vec2(stage_shifted.width(), top_fade_h),
            );
            let bot_fade_h = 18.0_f32;
            let bot_fade_rect = Rect::from_min_size(
                vec2(stage_shifted.min.x, stage_shifted.max.y - bot_fade_h),
                vec2(stage_shifted.width(), bot_fade_h),
            );
            let mut p = ui.painter();
            p.gradient(
                top_fade_rect,
                0.0,
                tokens.stage_ambient_top,
                tokens.stage_ambient_top.alpha(0.0),
                vec2(0.0, 1.0),
            );
            p.gradient(
                bot_fade_rect,
                0.0,
                tokens.stage_ambient_bottom.alpha(0.0),
                tokens.stage_ambient_bottom,
                vec2(0.0, 1.0),
            );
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

/// Compute damped vertical camera shake strictly for active `MessageEffect::Slam` replays.
fn compute_slam_shake(
    timeline: &TimelineState,
    now_s: f64,
    reduce_motion: bool,
    focused: bool,
) -> f32 {
    if reduce_motion || !focused || timeline.bubble_effect_replays.is_empty() {
        return 0.0;
    }
    let mut best = 0.0f32;
    for (guid, &started) in &timeline.bubble_effect_replays {
        let is_slam = timeline
            .index
            .index_of_guid(guid)
            .and_then(|idx| timeline.rows.get(idx))
            .is_some_and(|row| {
                matches!(
                    row,
                    TimelineRow::Message { item, .. }
                        if matches!(item.effect, Some(MessageEffect::Slam))
                )
            });
        if !is_slam {
            continue;
        }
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

    let pill_corner = tokens.pill_corner();
    let mut mat = glass.header_capsule;
    if unseen > 0 {
        mat.tint = Some(tokens.imessage_blue_solid.alpha(if tokens.is_flat() { 0.98 } else { 0.84 }));
        mat.rim = if tokens.is_flat() { 0.0 } else { 0.85 };
    }
    let mut g = Glass::new(pill_rect, pill_corner, mat).presence(presence);
    let backdrop = ui.ctx.prepare_glass(id, &mut g, true);
    let fg = if unseen > 0 {
        Color::WHITE
    } else {
        backdrop.surface().text_color()
    };

    let mut p = ui.ctx.painter(layer, Rect::EVERYTHING);
    p.opacity = presence;
    p.glass(&g);
    if tokens.is_flat() && unseen == 0 {
        p.stroke(pill_rect, pill_corner, 0.75, tokens.card_stroke);
    }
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
    let modal_corner = tokens.modal_corner();
    let mut g = Glass::new(card_rect, modal_corner, glass.modal_sheet);
    let backdrop = ui.ctx.prepare_glass(id, &mut g, false);
    ui.painter().glass(&g);
    if tokens.is_flat() {
        ui.painter()
            .stroke(card_rect, modal_corner, 1.0, tokens.card_stroke);
    }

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

    #[test]
    fn fenwick_height_index_matches_naive_prefix_reference() {
        let rows: Vec<TimelineRow> = (0..1_024).map(make_row).collect();
        let mut idx = HeightIndex::default();
        idx.reset(&rows, 760.0);

        let mut naive_h: Vec<f32> = (0..rows.len()).map(|i| idx.row_height(i)).collect();
        let naive_prefix = |hs: &[f32]| -> Vec<f64> {
            let mut p = Vec::with_capacity(hs.len() + 1);
            p.push(0.0);
            let mut acc = 0.0f64;
            for &h in hs {
                acc += h as f64;
                p.push(acc);
            }
            p
        };

        let mut seed: u64 = 0x1234_5678_9abc_def0;
        let mut next_u64 = || -> u64 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            seed
        };

        for step in 0..400 {
            let i = (next_u64() as usize) % rows.len();
            let new_h = 20.0 + ((next_u64() % 320) as f32) + ((step % 5) as f32) * 0.25;
            let (changed, delta) = idx.update_height(i, new_h);
            if (new_h.max(1.0) - naive_h[i]).abs() > 0.5 {
                assert!(changed);
                assert!((delta - (new_h.max(1.0) - naive_h[i])).abs() < 1e-4);
                naive_h[i] = new_h.max(1.0);
            } else {
                assert!(!changed);
            }

            if step % 20 == 0 {
                let pref = naive_prefix(&naive_h);
                assert!((idx.total_height() as f64 - *pref.last().unwrap()).abs() < 1e-2);
                for probe in [0, 1, 7, 63, 64, 511, 512, 1023] {
                    assert!(
                        (idx.row_top(probe) as f64 - pref[probe]).abs() < 1e-2,
                        "row_top({probe}) mismatch"
                    );
                }
                let total = *pref.last().unwrap() as f32;
                for (vt, vb) in [
                    (0.0, 0.0),
                    (0.0, 400.0),
                    (pref[10] as f32, pref[25] as f32),
                    (pref[500] as f32 - 0.01, pref[520] as f32 + 0.01),
                    (total - 500.0, total + 200.0),
                    (total + 50.0, total + 100.0),
                    (500.0, 100.0),
                    (-10.0, -5.0),
                ] {
                    let got = idx.visible_range(vt, vb);
                    let exp_first = pref[1..].partition_point(|&b| b < vt as f64);
                    let exp_last = pref[..rows.len()].partition_point(|&t| t <= vb as f64);
                    let exp = exp_first.min(rows.len())..exp_last.min(rows.len()).max(exp_first.min(rows.len()));
                    assert_eq!(got, exp, "visible_range({vt}, {vb}) mismatch");
                }
            }
        }
    }

    #[test]
    fn virtual_timeline_handles_scroll_edges_fling_resize_auto_scroll_and_old_attachment_ready() {
        use messages_theme::{glass_presets, tokens};
        use messages_types::{
            BackendEvent, ChatSummary, EncryptionTier, MockBackend, QualityPreset, StoredAttachment,
        };
        use rust_glass::input::Event;
        use rust_glass::prelude::{Context, Order, Ui, rect};

        let backend = MockBackend::with_base_unix_s(1_798_062_120);
        let mut state = UiState::new();
        let chat_id = "chat:virt-edge".to_owned();
        let base_ns = 1_798_000_000_000_000_000u64;
        state.chats.push(ChatSummary {
            id: chat_id.clone(),
            display_title: "Edge Test".to_owned(),
            participants: vec!["mailto:peer@example.com".to_owned()],
            is_group: false,
            group_id: None,
            group_version: 0,
            group_photo_path: None,
            last_message_ns: Some(base_ns + 400 * 60_000_000_000),
            last_preview: "Latest".to_owned(),
            unread_count: 0,
            encryption: EncryptionTier::Pq3Tetra,
            peer_devices: Vec::new(),
        });

        let mut msgs = Vec::with_capacity(300);
        for i in 0..300usize {
            let mut attachments = Vec::new();
            if i == 5 {
                attachments.push(StoredAttachment {
                    guid: "ATT-OLD-5".to_owned(),
                    filename: Some("old_doc.pdf".to_owned()),
                    mime_type: Some("application/pdf".to_owned()),
                    size: Some(12_345),
                    local_path: None,
                    mmcs_url: Some("cloudkit:old-doc".to_owned()),
                    ..Default::default()
                });
            }
            let text = if i % 9 == 0 {
                format!("Line 1 of tall bubble #{i}\nLine 2 with extra details\nLine 3 wrapping nicely across the column width.")
            } else if i % 11 == 0 {
                "🔥".to_owned()
            } else {
                format!("Message #{i}")
            };
            msgs.push(MessageItem {
                guid: format!("EDGE-MSG-{i:04}"),
                chat_id: chat_id.clone(),
                sender: if i % 2 == 0 {
                    "mailto:me@example.com".to_owned()
                } else {
                    "mailto:peer@example.com".to_owned()
                },
                is_from_me: i % 2 == 0,
                text: Some(text),
                subject: None,
                rich_runs: Vec::new(),
                timestamp_ns: Some(base_ns + (i as u64) * 60_000_000_000),
                verified_pq3: true,
                reply_to_guid: (i > 10 && i % 13 == 0).then(|| format!("EDGE-MSG-{:04}", i - 3)),
                effect: None,
                is_audio_message: false,
                audio_peaks: None,
                attachments,
                balloon: None,
                link_preview_image_path: None,
                active_reactions: Vec::new(),
                edits: Vec::new(),
                unsent: false,
                delivery: DeliveryStatus::Delivered,
                read_by: Vec::new(),
            });
        }
        state.messages_by_chat.insert(chat_id.clone(), msgs);
        state.selected_chat_id = Some(chat_id.clone());

        let mut ctx = Context::new();
        let mut timeline = TimelineState::new();
        let mut textures = TextureCache::new(None);
        let mut bubbles = BubblePainter::new();
        let mut effects = ScreenEffectsEngine::new();
        let tok = tokens(true);
        let gl = glass_presets(true, QualityPreset::Balanced, 0.35);

        let mut t = 0.0;
        let step = |ctx: &mut Context,
                    timeline: &mut TimelineState,
                    state: &mut UiState,
                    textures: &mut TextureCache,
                    bubbles: &mut BubblePainter,
                    effects: &mut ScreenEffectsEngine,
                    size: (f32, f32),
                    time: f64,
                    ev: &[Event]| {
            ctx.begin_frame(vec2(size.0, size.1), 2.0, time, ev);
            let layer = ctx.layer(Id::new("edge_stage"), Order::Content);
            let stage = rect(0.0, 0.0, size.0, size.1);
            let mut ui = Ui::new(ctx, layer, Id::new("edge_ui"), stage);
            paint_timeline(
                &mut ui, timeline, state, &backend, textures, bubbles, effects, &tok, &gl, stage,
                80.0, 96.0,
            );
            ctx.end_frame();
        };

        // 1. Initial bottom pin settles cleanly with latest message visible.
        for _ in 0..8 {
            t += 0.016;
            step(&mut ctx, &mut timeline, &mut state, &mut textures, &mut bubbles, &mut effects, (900.0, 760.0), t, &[]);
        }
        assert!(timeline.is_pinned_to_bottom());
        assert!(state.marks.get("bubble_EDGE-MSG-0299").is_some());

        // 2. Incoming message while pinned stays pinned with unseen_count == 0.
        state.apply_backend_event(BackendEvent::MessageUpserted {
            chat_id: chat_id.clone(),
            message: MessageItem {
                guid: "EDGE-MSG-0300".to_owned(),
                chat_id: chat_id.clone(),
                sender: "mailto:peer@example.com".to_owned(),
                is_from_me: false,
                text: Some("New incoming while pinned".to_owned()),
                subject: None,
                rich_runs: Vec::new(),
                timestamp_ns: Some(base_ns + 301 * 60_000_000_000),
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
            is_new_incoming: true,
        });
        for _ in 0..6 {
            t += 0.016;
            step(&mut ctx, &mut timeline, &mut state, &mut textures, &mut bubbles, &mut effects, (900.0, 760.0), t, &[]);
        }
        assert!(timeline.is_pinned_to_bottom());
        assert_eq!(timeline.unseen_count(), 0);
        assert!(state.marks.get("bubble_EDGE-MSG-0300").is_some());

        // 3. Large upward fling unpins bottom without ANY blank viewport frame!
        let center = vec2(450.0, 380.0);
        t += 0.008;
        state.marks.0.clear();
        step(
            &mut ctx,
            &mut timeline,
            &mut state,
            &mut textures,
            &mut bubbles,
            &mut effects,
            (900.0, 760.0),
            t,
            &[Event::PointerMoved(center), Event::Scroll(vec2(0.0, 2600.0))],
        );
        let vis_on_fling = state
            .marks
            .0
            .iter()
            .filter(|(k, r)| k.starts_with("bubble_EDGE-MSG-") && r.max.y > 80.0 && r.min.y < 660.0)
            .count();
        assert!(
            vis_on_fling > 0,
            "rapid fling frame must render visible bubbles at live offset (0 blanking)"
        );
        for _ in 0..30 {
            t += 0.008;
            state.marks.0.clear();
            step(
                &mut ctx,
                &mut timeline,
                &mut state,
                &mut textures,
                &mut bubbles,
                &mut effects,
                (900.0, 760.0),
                t,
                &[Event::PointerMoved(center)],
            );
            let vis = state
                .marks
                .0
                .iter()
                .filter(|(k, r)| k.starts_with("bubble_EDGE-MSG-") && r.max.y > 80.0 && r.min.y < 660.0)
                .count();
            assert!(vis > 0, "coast frame must never go blank");
        }
        assert!(!timeline.is_pinned_to_bottom());

        // 4. Incoming message while scrolled up increments unseen_count and stays unpinned.
        state.apply_backend_event(BackendEvent::MessageUpserted {
            chat_id: chat_id.clone(),
            message: MessageItem {
                guid: "EDGE-MSG-0301".to_owned(),
                chat_id: chat_id.clone(),
                sender: "mailto:peer@example.com".to_owned(),
                is_from_me: false,
                text: Some("Unread while scrolled up".to_owned()),
                subject: None,
                rich_runs: Vec::new(),
                timestamp_ns: Some(base_ns + 302 * 60_000_000_000),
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
            is_new_incoming: true,
        });
        t += 0.016;
        step(&mut ctx, &mut timeline, &mut state, &mut textures, &mut bubbles, &mut effects, (900.0, 760.0), t, &[]);
        assert!(!timeline.is_pinned_to_bottom());
        assert_eq!(timeline.unseen_count(), 1);

        // 5. Dynamic resize rebuilds height estimates smoothly across width buckets.
        for sz in [(620.0, 580.0), (1240.0, 860.0), (900.0, 760.0)] {
            t += 0.016;
            step(&mut ctx, &mut timeline, &mut state, &mut textures, &mut bubbles, &mut effects, sz, t, &[]);
        }
        assert!(timeline.index.total_height() > 1000.0);

        // 6. Scroll-to-GUID jump reaches an old message (#5, >128 msgs back) and highlights it.
        state.scroll_to_guid_req = Some("EDGE-MSG-0005".to_owned());
        for _ in 0..90 {
            t += 0.016;
            step(&mut ctx, &mut timeline, &mut state, &mut textures, &mut bubbles, &mut effects, (900.0, 760.0), t, &[]);
        }
        assert!(
            state.marks.get("bubble_EDGE-MSG-0005").is_some(),
            "scroll_to_guid_req must navigate to old message #5"
        );

        // 7. AttachmentReady on message #5 (>128 messages back) MUST refresh TimelineState rows via data_revision!
        state.apply_backend_event(BackendEvent::AttachmentReady {
            msg_guid: "EDGE-MSG-0005".to_owned(),
            attachment_guid: "ATT-OLD-5".to_owned(),
            local_path: std::path::PathBuf::from("/tmp/downloaded_old_doc.pdf"),
        });
        t += 0.016;
        step(&mut ctx, &mut timeline, &mut state, &mut textures, &mut bubbles, &mut effects, (900.0, 760.0), t, &[]);
        let row5_path = timeline.rows().iter().find_map(|r| match r {
            TimelineRow::Message { item, .. } if item.guid == "EDGE-MSG-0005" => {
                item.attachments.first().and_then(|a| a.local_path.clone())
            }
            _ => None,
        });
        assert_eq!(
            row5_path.as_deref(),
            Some("/tmp/downloaded_old_doc.pdf"),
            "AttachmentReady on messages >128 rows back must propagate into cached TimelineRows"
        );

        // 8. Sending own message while scrolled up snaps cleanly back to bottom & clears unseen_count.
        state.apply_backend_event(BackendEvent::MessageUpserted {
            chat_id: chat_id.clone(),
            message: MessageItem {
                guid: "EDGE-MSG-0302".to_owned(),
                chat_id: chat_id.clone(),
                sender: "mailto:me@example.com".to_owned(),
                is_from_me: true,
                text: Some("My outgoing reply".to_owned()),
                subject: None,
                rich_runs: Vec::new(),
                timestamp_ns: Some(base_ns + 303 * 60_000_000_000),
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
                delivery: DeliveryStatus::Sent,
                read_by: Vec::new(),
            },
            is_new_incoming: false,
        });
        for _ in 0..8 {
            t += 0.016;
            step(&mut ctx, &mut timeline, &mut state, &mut textures, &mut bubbles, &mut effects, (900.0, 760.0), t, &[]);
        }
        assert!(timeline.is_pinned_to_bottom());
        assert_eq!(timeline.unseen_count(), 0);
        assert!(state.marks.get("bubble_EDGE-MSG-0302").is_some());
    }

    #[test]
    fn equal_length_guid_reorder_updates_index_and_reply_quote_target() {
        use messages_theme::{glass_presets, tokens};
        use messages_types::{BackendEvent, ChatSummary, EncryptionTier, MockBackend, QualityPreset};
        use rust_glass::prelude::{Context, Order, Ui, rect};

        let backend = MockBackend::with_base_unix_s(1_798_062_120);
        let mut state = UiState::new();
        let chat_id = "chat:reorder".to_owned();
        let base_ns = 1_798_000_000_000_000_000u64;
        state.chats.push(ChatSummary {
            id: chat_id.clone(),
            display_title: "Reorder Test".to_owned(),
            participants: vec!["mailto:peer@example.com".to_owned()],
            is_group: false,
            group_id: None,
            group_version: 0,
            group_photo_path: None,
            last_message_ns: Some(base_ns + 50_000_000_000),
            last_preview: "Latest".to_owned(),
            unread_count: 0,
            encryption: EncryptionTier::Pq3Tetra,
            peer_devices: Vec::new(),
        });

        let make_msg = |guid: &str, ts_off: u64, text: &str, reply_to: Option<&str>| MessageItem {
            guid: guid.to_owned(),
            chat_id: chat_id.clone(),
            sender: "mailto:me@example.com".to_owned(),
            is_from_me: true,
            text: Some(text.to_owned()),
            subject: None,
            rich_runs: Vec::new(),
            timestamp_ns: Some(base_ns + ts_off * 1_000_000_000),
            verified_pq3: true,
            reply_to_guid: reply_to.map(str::to_owned),
            effect: None,
            is_audio_message: false,
            audio_peaks: None,
            attachments: Vec::new(),
            balloon: None,
            link_preview_image_path: None,
            active_reactions: Vec::new(),
            edits: Vec::new(),
            unsent: false,
            delivery: DeliveryStatus::Sent,
            read_by: Vec::new(),
        };

        // Initial list: [TEMP-1, MSG-X, MSG-REPLY-TO-X]
        state.messages_by_chat.insert(
            chat_id.clone(),
            vec![
                make_msg("TEMP-1", 10, "Optimistic send", None),
                make_msg("MSG-X", 20, "Quoted original X", None),
                make_msg("MSG-REPLY", 30, "Reply referencing X", Some("MSG-X")),
            ],
        );
        state.selected_chat_id = Some(chat_id.clone());

        let mut ctx = Context::new();
        let mut timeline = TimelineState::new();
        let mut textures = TextureCache::new(None);
        let mut bubbles = BubblePainter::new();
        let mut effects = ScreenEffectsEngine::new();
        let tok = tokens(true);
        let gl = glass_presets(true, QualityPreset::Balanced, 0.35);

        let mut paint_once = |time: f64, state: &mut UiState, timeline: &mut TimelineState| {
            ctx.begin_frame(vec2(900.0, 760.0), 2.0, time, &[]);
            let layer = ctx.layer(Id::new("reorder_stage"), Order::Content);
            let stage = rect(0.0, 0.0, 900.0, 760.0);
            let mut ui = Ui::new(&mut ctx, layer, Id::new("reorder_ui"), stage);
            paint_timeline(
                &mut ui, timeline, state, &backend, &mut textures, &mut bubbles, &mut effects,
                &tok, &gl, stage, 80.0, 96.0,
            );
            ctx.end_frame();
        };

        paint_once(0.016, &mut state, &mut timeline);
        let idx_before = timeline.index.index_of_guid("MSG-X").expect("MSG-X indexed");
        assert!(matches!(
            &timeline.rows()[idx_before],
            TimelineRow::Message { item, .. } if item.guid == "MSG-X"
        ));

        // Same-frame upsert of WIRE-1 at end + confirmation removing TEMP-1 ->
        // equal total message count (3), but order is now [MSG-X, MSG-REPLY, WIRE-1]!
        state.apply_backend_event(BackendEvent::MessageUpserted {
            chat_id: chat_id.clone(),
            message: make_msg("WIRE-1", 40, "Confirmed wire message", None),
            is_new_incoming: false,
        });
        state.apply_backend_event(BackendEvent::MessageSendConfirmed {
            chat_id: chat_id.clone(),
            client_temp_guid: "TEMP-1".to_owned(),
            wire_guid: "WIRE-1".to_owned(),
        });

        paint_once(0.032, &mut state, &mut timeline);
        let idx_after = timeline.index.index_of_guid("MSG-X").expect("MSG-X still indexed");
        assert_ne!(idx_before, idx_after, "MSG-X shifted row index after equal-length reorder");
        assert!(
            matches!(
                &timeline.rows()[idx_after],
                TimelineRow::Message { item, .. } if item.guid == "MSG-X"
            ),
            "HeightIndex::guid_to_index must point to MSG-X after equal-length GUID reorder"
        );
    }

    #[test]
    fn upward_scroll_height_refinement_preserves_anchor_without_losing_compensation() {
        use messages_theme::{glass_presets, tokens};
        use messages_types::{ChatSummary, EncryptionTier, MockBackend, QualityPreset};
        use rust_glass::input::Event;
        use rust_glass::prelude::{Context, Order, Ui, rect};

        let backend = MockBackend::with_base_unix_s(1_798_062_120);
        let mut state = UiState::new();
        let chat_id = "chat:anchor-stability".to_owned();
        let base_ns = 1_798_000_000_000_000_000u64;
        state.chats.push(ChatSummary {
            id: chat_id.clone(),
            display_title: "Anchor Stability".to_owned(),
            participants: vec!["mailto:peer@example.com".to_owned()],
            is_group: false,
            group_id: None,
            group_version: 0,
            group_photo_path: None,
            last_message_ns: Some(base_ns + 200 * 60_000_000_000),
            last_preview: "Latest".to_owned(),
            unread_count: 0,
            encryption: EncryptionTier::Pq3Tetra,
            peer_devices: Vec::new(),
        });

        // Mix short messages near bottom with tall multi-line messages above so upward scrolling
        // triggers substantial above-viewport height refinements mid-fling.
        let mut msgs = Vec::with_capacity(120);
        for i in 0..120usize {
            let text = if i < 95 && i % 2 == 0 {
                format!("Tall unmeasured row #{i}\nline two\nline three\nline four\nline five\nline six\nline seven")
            } else {
                format!("Short message #{i}")
            };
            msgs.push(MessageItem {
                guid: format!("ANC-{i:03}"),
                chat_id: chat_id.clone(),
                sender: if i % 2 == 0 {
                    "mailto:me@example.com".to_owned()
                } else {
                    "mailto:peer@example.com".to_owned()
                },
                is_from_me: i % 2 == 0,
                text: Some(text),
                subject: None,
                rich_runs: Vec::new(),
                timestamp_ns: Some(base_ns + (i as u64) * 60_000_000_000),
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
            });
        }
        state.messages_by_chat.insert(chat_id.clone(), msgs);
        state.selected_chat_id = Some(chat_id.clone());

        let mut ctx = Context::new();
        let mut timeline = TimelineState::new();
        let mut textures = TextureCache::new(None);
        let mut bubbles = BubblePainter::new();
        let mut effects = ScreenEffectsEngine::new();
        let tok = tokens(true);
        let gl = glass_presets(true, QualityPreset::Balanced, 0.35);

        let mut t = 0.0;
        let step = |ctx: &mut Context,
                    timeline: &mut TimelineState,
                    state: &mut UiState,
                    textures: &mut TextureCache,
                    bubbles: &mut BubblePainter,
                    effects: &mut ScreenEffectsEngine,
                    time: f64,
                    ev: &[Event]| {
            ctx.begin_frame(vec2(900.0, 760.0), 2.0, time, ev);
            let layer = ctx.layer(Id::new("anchor_stage"), Order::Content);
            let stage = rect(0.0, 0.0, 900.0, 760.0);
            let mut ui = Ui::new(ctx, layer, Id::new("anchor_ui"), stage);
            paint_timeline(
                &mut ui, timeline, state, &backend, textures, bubbles, effects, &tok, &gl, stage,
                80.0, 96.0,
            );
            ctx.end_frame();
        };

        for _ in 0..8 {
            t += 0.016;
            step(&mut ctx, &mut timeline, &mut state, &mut textures, &mut bubbles, &mut effects, t, &[]);
        }

        // Scroll upward smoothly into unmeasured tall rows; track an on-screen anchor bubble
        // during the settle handoff to verify zero jump when `fling_anchor_bias` folds in.
        let center = vec2(450.0, 380.0);
        for _ in 0..10 {
            t += 0.008;
            step(
                &mut ctx,
                &mut timeline,
                &mut state,
                &mut textures,
                &mut bubbles,
                &mut effects,
                t,
                &[Event::PointerMoved(center), Event::Scroll(vec2(0.0, 120.0))],
            );
        }

        // Coast to full settle and verify the bias folds seamlessly with zero big jump on the
        // settle frame and settles to 0 Hz!
        let mut prev_anchor: Option<(String, f32)> = None;
        let mut max_settle_jump = 0.0f32;
        for f in 0..140 {
            t += 0.016;
            state.marks.0.clear();
            step(
                &mut ctx,
                &mut timeline,
                &mut state,
                &mut textures,
                &mut bubbles,
                &mut effects,
                t,
                &[Event::PointerMoved(center)],
            );
            if f >= 40 {
                // Once coasting has nearly stopped, any bias fold-in must cause <= 2.5pt visual shift.
                if let Some((ref key, prev_y)) = prev_anchor {
                    if let Some(r) = state.marks.get(key) {
                        max_settle_jump = max_settle_jump.max((r.min.y - prev_y).abs());
                        prev_anchor = Some((key.clone(), r.min.y));
                    }
                } else if let Some((k, r)) = state
                    .marks
                    .0
                    .iter()
                    .find(|(k, r)| k.starts_with("bubble_ANC-") && r.min.y > 200.0 && r.max.y < 560.0)
                {
                    prev_anchor = Some((k.clone(), r.min.y));
                }
            }
        }
        assert!(prev_anchor.is_some(), "expected a visible anchor bubble after upward scroll");
        assert!(
            timeline.fling_anchor_bias.abs() < 0.01,
            "fling_anchor_bias must fold cleanly to 0 on settle, got {}",
            timeline.fling_anchor_bias
        );
        assert!(
            max_settle_jump <= 2.5,
            "folding height-refinement bias on settle must not cause a visual jump (got {max_settle_jump:.2}pt)"
        );
        assert!(
            !ctx.wants_repaint() && ctx.repaint_deadline().is_none(),
            "settled timeline after upward scroll must reach 0 Hz idle"
        );
    }

    #[test]
    fn sustained_fling_to_row0_and_bottom_edge_tall_reveal_have_zero_blank_gaps_or_drift() {
        use messages_theme::{glass_presets, tokens};
        use messages_types::{
            ChatSummary, EncryptionTier, MockBackend, QualityPreset, StoredAttachment,
        };
        use rust_glass::input::Event;
        use rust_glass::prelude::{Context, Order, Ui, rect};

        let backend = MockBackend::with_base_unix_s(1_798_062_120);
        let tok = tokens(true);
        let gl = glass_presets(true, QualityPreset::Balanced, 0.35);

        // Part A: Sustained fling all the way to row 0 with BOTH over-estimated (short/jumbo)
        // and under-estimated (tall multiline/file) histories must never show blank frames or a
        // gap above row 0!
        for (case_name, under_estimate) in [("under_estimated", true), ("over_estimated", false)] {
            let mut state = UiState::new();
            let chat_id = format!("chat:edge-top-{case_name}");
            let base_ns = 1_798_000_000_000_000_000u64;
            state.chats.push(ChatSummary {
                id: chat_id.clone(),
                display_title: case_name.to_owned(),
                participants: vec!["mailto:peer@example.com".to_owned()],
                is_group: false,
                group_id: None,
                group_version: 0,
                group_photo_path: None,
                last_message_ns: Some(base_ns + 400 * 60_000_000_000),
                last_preview: "Latest".to_owned(),
                unread_count: 0,
                encryption: EncryptionTier::Pq3Tetra,
                peer_devices: Vec::new(),
            });

            let mut msgs = Vec::with_capacity(200);
            for i in 0..200usize {
                let text = if under_estimate && i % 3 == 0 {
                    // Long unbroken wrapping + explicit newlines tends to grow taller than estimate
                    format!("Row {i}\nwrapped line 1 with content\nwrapped line 2 with content\nwrapped line 3\nwrapped line 4\nwrapped line 5")
                } else if !under_estimate && i % 3 == 0 {
                    // Short narrow-glyph text that measures slightly shorter than conservative char width estimate
                    "iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiii".to_owned()
                } else {
                    format!("Normal message {i}")
                };
                msgs.push(MessageItem {
                    guid: format!("TOP-{i:04}"),
                    chat_id: chat_id.clone(),
                    sender: if i % 2 == 0 {
                        "mailto:me@example.com".to_owned()
                    } else {
                        "mailto:peer@example.com".to_owned()
                    },
                    is_from_me: i % 2 == 0,
                    text: Some(text),
                    subject: None,
                    rich_runs: Vec::new(),
                    timestamp_ns: Some(base_ns + (i as u64) * 60_000_000_000),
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
                });
            }
            state.messages_by_chat.insert(chat_id.clone(), msgs);
            state.selected_chat_id = Some(chat_id.clone());

            let mut ctx = Context::new();
            let mut timeline = TimelineState::new();
            let mut textures = TextureCache::new(None);
            let mut bubbles = BubblePainter::new();
            let mut effects = ScreenEffectsEngine::new();
            let mut t = 0.0;
            let center = vec2(450.0, 380.0);

            for _ in 0..6 {
                t += 0.016;
                ctx.begin_frame(vec2(900.0, 760.0), 2.0, t, &[]);
                let layer = ctx.layer(Id::new("top_stage"), Order::Content);
                let stage = rect(0.0, 0.0, 900.0, 760.0);
                let mut ui = Ui::new(&mut ctx, layer, Id::new("top_ui"), stage);
                paint_timeline(
                    &mut ui, &mut timeline, &mut state, &backend, &mut textures, &mut bubbles,
                    &mut effects, &tok, &gl, stage, 80.0, 96.0,
                );
                ctx.end_frame();
            }
            if under_estimate {
                // Force large negative bias on off-screen tall rows (like CJK/rich-wrapped text).
                for r in 1..120usize {
                    if timeline.index.row_height(r) > 90.0 {
                        let _ = timeline.index.update_height(r, 24.0);
                    }
                }
                for _ in 0..2 {
                    t += 0.016;
                    ctx.begin_frame(vec2(900.0, 760.0), 2.0, t, &[]);
                    let layer = ctx.layer(Id::new("top_stage"), Order::Content);
                    let stage = rect(0.0, 0.0, 900.0, 760.0);
                    let mut ui = Ui::new(&mut ctx, layer, Id::new("top_ui"), stage);
                    paint_timeline(
                        &mut ui, &mut timeline, &mut state, &backend, &mut textures, &mut bubbles,
                        &mut effects, &tok, &gl, stage, 80.0, 96.0,
                    );
                    ctx.end_frame();
                }
            }

            // Sustained rapid fling all the way up to row 0!
            let mut blank_frames = 0usize;
            for f in 0..160usize {
                t += 0.008;
                state.marks.0.clear();
                let ev: Vec<Event> = if f < 90 {
                    vec![Event::PointerMoved(center), Event::Scroll(vec2(0.0, 420.0))]
                } else {
                    vec![Event::PointerMoved(center)]
                };
                ctx.begin_frame(vec2(900.0, 760.0), 2.0, t, &ev);
                let layer = ctx.layer(Id::new("top_stage"), Order::Content);
                let stage = rect(0.0, 0.0, 900.0, 760.0);
                let mut ui = Ui::new(&mut ctx, layer, Id::new("top_ui"), stage);
                paint_timeline(
                    &mut ui, &mut timeline, &mut state, &backend, &mut textures, &mut bubbles,
                    &mut effects, &tok, &gl, stage, 80.0, 96.0,
                );
                ctx.end_frame();

                let vis = state
                    .marks
                    .0
                    .iter()
                    .filter(|(k, r)| k.starts_with("bubble_TOP-") && r.max.y > 80.0 && r.min.y < 664.0)
                    .count();
                if vis == 0 {
                    blank_frames += 1;
                }
                if let Some(r0) = state.marks.get("bubble_TOP-0000") {
                    assert!(
                        r0.min.y <= 150.0,
                        "{case_name}: row 0 must not sit in a blank gap below header (got min.y={:.1})",
                        r0.min.y
                    );
                }
            }
            assert_eq!(blank_frames, 0, "{case_name}: sustained fling to row 0 had {blank_frames} blank frames");
            assert!(
                state.marks.get("bubble_TOP-0000").is_some(),
                "{case_name}: sustained fling must reach row 0 cleanly"
            );
            assert!(
                timeline.fling_anchor_bias.abs() < 0.01,
                "{case_name}: bias must fold cleanly to 0 at row 0 (got {})",
                timeline.fling_anchor_bias
            );
        }

        // Part B: Small scroll up from bottom revealing a tall attachment row must not drift
        // backward when `fling_anchor_bias` folds near the bottom edge.
        let mut state = UiState::new();
        let chat_id = "chat:edge-bottom".to_owned();
        let base_ns = 1_798_000_000_000_000_000u64;
        state.chats.push(ChatSummary {
            id: chat_id.clone(),
            display_title: "Bottom Edge".to_owned(),
            participants: vec!["mailto:peer@example.com".to_owned()],
            is_group: false,
            group_id: None,
            group_version: 0,
            group_photo_path: None,
            last_message_ns: Some(base_ns + 100 * 60_000_000_000),
            last_preview: "Latest".to_owned(),
            unread_count: 0,
            encryption: EncryptionTier::Pq3Tetra,
            peer_devices: Vec::new(),
        });
        let mut msgs = Vec::with_capacity(40);
        for i in 0..40usize {
            let mut atts = Vec::new();
            if i == 24 {
                // Multiple stacked file attachments that expand row #24 well above initial estimate
                for j in 0..4 {
                    atts.push(StoredAttachment {
                        guid: format!("BOT-ATT-{j}"),
                        filename: Some(format!("doc_{j}.pdf")),
                        mime_type: Some("application/pdf".to_owned()),
                        size: Some(4096),
                        ..Default::default()
                    });
                }
            }
            msgs.push(MessageItem {
                guid: format!("BOT-{i:03}"),
                chat_id: chat_id.clone(),
                sender: if i % 2 == 0 { "mailto:me@example.com".to_owned() } else { "mailto:peer@example.com".to_owned() },
                is_from_me: i % 2 == 0,
                text: Some(format!("Bottom edge test #{i}")),
                subject: None,
                rich_runs: Vec::new(),
                timestamp_ns: Some(base_ns + (i as u64) * 60_000_000_000),
                verified_pq3: true,
                reply_to_guid: None,
                effect: None,
                is_audio_message: false,
                audio_peaks: None,
                attachments: atts,
                balloon: None,
                link_preview_image_path: None,
                active_reactions: Vec::new(),
                edits: Vec::new(),
                unsent: false,
                delivery: DeliveryStatus::Delivered,
                read_by: Vec::new(),
            });
        }
        state.messages_by_chat.insert(chat_id.clone(), msgs);
        state.selected_chat_id = Some(chat_id.clone());

        let mut ctx = Context::new();
        let mut timeline = TimelineState::new();
        let mut textures = TextureCache::new(None);
        let mut bubbles = BubblePainter::new();
        let mut effects = ScreenEffectsEngine::new();
        let mut t = 0.0;
        let center = vec2(450.0, 380.0);

        for _ in 0..8 {
            t += 0.016;
            ctx.begin_frame(vec2(900.0, 760.0), 2.0, t, &[]);
            let layer = ctx.layer(Id::new("bot_stage"), Order::Content);
            let stage = rect(0.0, 0.0, 900.0, 760.0);
            let mut ui = Ui::new(&mut ctx, layer, Id::new("bot_ui"), stage);
            paint_timeline(
                &mut ui, &mut timeline, &mut state, &backend, &mut textures, &mut bubbles,
                &mut effects, &tok, &gl, stage, 80.0, 96.0,
            );
            ctx.end_frame();
        }

        // One small upward notch (120pt) near bottom to reveal tall row #24
        t += 0.016;
        ctx.begin_frame(
            vec2(900.0, 760.0),
            2.0,
            t,
            &[Event::PointerMoved(center), Event::Scroll(vec2(0.0, 120.0))],
        );
        {
            let layer = ctx.layer(Id::new("bot_stage"), Order::Content);
            let stage = rect(0.0, 0.0, 900.0, 760.0);
            let mut ui = Ui::new(&mut ctx, layer, Id::new("bot_ui"), stage);
            paint_timeline(
                &mut ui, &mut timeline, &mut state, &backend, &mut textures, &mut bubbles,
                &mut effects, &tok, &gl, stage, 80.0, 96.0,
            );
        }
        ctx.end_frame();

        let mut y_after_settle: Option<f32> = None;
        let mut drift_after_fold = 0.0f32;
        for f in 0..100usize {
            t += 0.016;
            state.marks.0.clear();
            ctx.begin_frame(vec2(900.0, 760.0), 2.0, t, &[Event::PointerMoved(center)]);
            let layer = ctx.layer(Id::new("bot_stage"), Order::Content);
            let stage = rect(0.0, 0.0, 900.0, 760.0);
            let mut ui = Ui::new(&mut ctx, layer, Id::new("bot_ui"), stage);
            paint_timeline(
                &mut ui, &mut timeline, &mut state, &backend, &mut textures, &mut bubbles,
                &mut effects, &tok, &gl, stage, 80.0, 96.0,
            );
            ctx.end_frame();
            if f >= 50 && let Some(r) = state.marks.get("bubble_BOT-035") {
                if let Some(prev) = y_after_settle {
                    drift_after_fold = drift_after_fold.max((r.min.y - prev).abs());
                }
                y_after_settle = Some(r.min.y);
            }
        }
        assert!(y_after_settle.is_some());
        assert!(
            drift_after_fold <= 1.0,
            "bottom-edge settle must not drift back to a stale max_scroll (drift={drift_after_fold:.2}pt)"
        );
        assert!(timeline.fling_anchor_bias.abs() < 0.01);

        // Part C: Single flick near top with under-estimated rows that stops short of row 0
        // must preserve exact net bubble travel (no lost anchor during continuation rebase).
        let mut state_c = UiState::new();
        let chat_c = "chat:flick-travel".to_owned();
        state_c.chats.push(ChatSummary {
            id: chat_c.clone(),
            display_title: "Flick Travel".to_owned(),
            participants: vec!["mailto:peer@example.com".to_owned()],
            is_group: false,
            group_id: None,
            group_version: 0,
            group_photo_path: None,
            last_message_ns: Some(base_ns + 100 * 60_000_000_000),
            last_preview: "Latest".to_owned(),
            unread_count: 0,
            encryption: EncryptionTier::Pq3Tetra,
            peer_devices: Vec::new(),
        });
        let mut msgs_c = Vec::with_capacity(60);
        for i in 0..60usize {
            let text = if i < 42 && i % 3 == 0 {
                format!("Row {i}\nline two\nline three\nline four\nline five\nline six")
            } else {
                format!("Short {i}")
            };
            msgs_c.push(MessageItem {
                guid: format!("FLK-{i:03}"),
                chat_id: chat_c.clone(),
                sender: if i % 2 == 0 { "mailto:me@example.com".to_owned() } else { "mailto:peer@example.com".to_owned() },
                is_from_me: i % 2 == 0,
                text: Some(text),
                subject: None,
                rich_runs: Vec::new(),
                timestamp_ns: Some(base_ns + (i as u64) * 60_000_000_000),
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
            });
        }
        state_c.messages_by_chat.insert(chat_c.clone(), msgs_c);
        state_c.selected_chat_id = Some(chat_c.clone());

        let mut ctx_c = Context::new();
        let mut tl_c = TimelineState::new();
        let mut tex_c = TextureCache::new(None);
        let mut bub_c = BubblePainter::new();
        let mut fx_c = ScreenEffectsEngine::new();
        let mut tc = 0.0;

        for _ in 0..8 {
            tc += 0.016;
            ctx_c.begin_frame(vec2(900.0, 760.0), 2.0, tc, &[]);
            let layer = ctx_c.layer(Id::new("flk_stage"), Order::Content);
            let stage = rect(0.0, 0.0, 900.0, 760.0);
            let mut ui = Ui::new(&mut ctx_c, layer, Id::new("flk_ui"), stage);
            paint_timeline(
                &mut ui, &mut tl_c, &mut state_c, &backend, &mut tex_c, &mut bub_c, &mut fx_c,
                &tok, &gl, stage, 80.0, 96.0,
            );
            ctx_c.end_frame();
        }
        // Under-estimate off-screen tall rows above overscan so the 320pt flick accumulates
        // substantial negative bias (>300pt) while refining rows above the viewport.
        for r in 25..42usize {
            if tl_c.index.row_height(r) > 90.0 {
                let _ = tl_c.index.update_height(r, 24.0);
            }
        }
        for _ in 0..2 {
            tc += 0.016;
            ctx_c.begin_frame(vec2(900.0, 760.0), 2.0, tc, &[]);
            let layer = ctx_c.layer(Id::new("flk_stage"), Order::Content);
            let stage = rect(0.0, 0.0, 900.0, 760.0);
            let mut ui = Ui::new(&mut ctx_c, layer, Id::new("flk_ui"), stage);
            paint_timeline(
                &mut ui, &mut tl_c, &mut state_c, &backend, &mut tex_c, &mut bub_c, &mut fx_c,
                &tok, &gl, stage, 80.0, 96.0,
            );
            ctx_c.end_frame();
        }
        let anchor_y_before = state_c
            .marks
            .get("bubble_FLK-050")
            .expect("anchor bubble visible before flick")
            .min
            .y;

        // Single 320pt upward flick (stops well short of row 0, refining tall rows above).
        tc += 0.008;
        ctx_c.begin_frame(
            vec2(900.0, 760.0),
            2.0,
            tc,
            &[Event::PointerMoved(center), Event::Scroll(vec2(0.0, 320.0))],
        );
        {
            let layer = ctx_c.layer(Id::new("flk_stage"), Order::Content);
            let stage = rect(0.0, 0.0, 900.0, 760.0);
            let mut ui = Ui::new(&mut ctx_c, layer, Id::new("flk_ui"), stage);
            paint_timeline(
                &mut ui, &mut tl_c, &mut state_c, &backend, &mut tex_c, &mut bub_c, &mut fx_c,
                &tok, &gl, stage, 80.0, 96.0,
            );
        }
        ctx_c.end_frame();

        for _ in 0..140 {
            tc += 0.016;
            state_c.marks.0.clear();
            ctx_c.begin_frame(vec2(900.0, 760.0), 2.0, tc, &[Event::PointerMoved(center)]);
            let layer = ctx_c.layer(Id::new("flk_stage"), Order::Content);
            let stage = rect(0.0, 0.0, 900.0, 760.0);
            let mut ui = Ui::new(&mut ctx_c, layer, Id::new("flk_ui"), stage);
            paint_timeline(
                &mut ui, &mut tl_c, &mut state_c, &backend, &mut tex_c, &mut bub_c, &mut fx_c,
                &tok, &gl, stage, 80.0, 96.0,
            );
            ctx_c.end_frame();
        }
        let anchor_y_after = state_c
            .marks
            .get("bubble_FLK-050")
            .expect("anchor bubble still visible after 320pt flick")
            .min
            .y;
        let net_travel = anchor_y_after - anchor_y_before;
        assert!(
            (net_travel - 320.0).abs() <= 6.0,
            "320pt upward flick with unmeasured rows above must produce ~320pt net bubble travel (got {net_travel:.1}pt)"
        );
        assert!(tl_c.fling_anchor_bias.abs() < 0.01);
        assert!(tl_c.jump_spring.is_none());

        // Part D: Top-edge continuation fold + mid-continuation wheel tick preserves net travel,
        // AND scroll-to-GUID jump across unmeasured tall rows lands accurately at ~38% of view.
        let mut state_d = UiState::new();
        let chat_d = "chat:top-continuation-and-guid-jump".to_owned();
        state_d.chats.push(ChatSummary {
            id: chat_d.clone(),
            display_title: "Continuation & Jump".to_owned(),
            participants: vec!["mailto:peer@example.com".to_owned()],
            is_group: false,
            group_id: None,
            group_version: 0,
            group_photo_path: None,
            last_message_ns: Some(base_ns + 100 * 60_000_000_000),
            last_preview: "Latest".to_owned(),
            unread_count: 0,
            encryption: EncryptionTier::Pq3Tetra,
            peer_devices: Vec::new(),
        });
        let mut msgs_d = Vec::with_capacity(70);
        for i in 0..70usize {
            let text = if i % 2 == 0 {
                format!("Tall row {i}\nline 2\nline 3\nline 4\nline 5\nline 6\nline 7")
            } else {
                format!("Short row {i}")
            };
            msgs_d.push(MessageItem {
                guid: format!("DJMP-{i:03}"),
                chat_id: chat_d.clone(),
                sender: if i % 2 == 0 { "mailto:me@example.com".to_owned() } else { "mailto:peer@example.com".to_owned() },
                is_from_me: i % 2 == 0,
                text: Some(text),
                subject: None,
                rich_runs: Vec::new(),
                timestamp_ns: Some(base_ns + (i as u64) * 60_000_000_000),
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
            });
        }
        state_d.messages_by_chat.insert(chat_d.clone(), msgs_d);
        state_d.selected_chat_id = Some(chat_d.clone());

        let mut ctx_d = Context::new();
        let mut tl_d = TimelineState::new();
        let mut tex_d = TextureCache::new(None);
        let mut bub_d = BubblePainter::new();
        let mut fx_d = ScreenEffectsEngine::new();
        let mut td = 0.0;

        let step_d = |ctx: &mut Context,
                      tl: &mut TimelineState,
                      st: &mut UiState,
                      tex: &mut TextureCache,
                      bub: &mut BubblePainter,
                      fx: &mut ScreenEffectsEngine,
                      time: f64,
                      ev: &[Event]| {
            st.marks.0.clear();
            ctx.begin_frame(vec2(900.0, 760.0), 2.0, time, ev);
            let layer = ctx.layer(Id::new("d_stage"), Order::Content);
            let stage = rect(0.0, 0.0, 900.0, 760.0);
            let mut ui = Ui::new(ctx, layer, Id::new("d_ui"), stage);
            paint_timeline(
                &mut ui, tl, st, &backend, tex, bub, fx, &tok, &gl, stage, 80.0, 96.0,
            );
            ctx.end_frame();
        };

        for _ in 0..8 {
            td += 0.016;
            step_d(&mut ctx_d, &mut tl_d, &mut state_d, &mut tex_d, &mut bub_d, &mut fx_d, td, &[]);
        }

        // 1. Scroll-to-GUID jump upward across heavily mis-estimated off-screen tall rows
        // (both above AND between DJMP-025 and the bottom) so naive `-bias` shifting would drift
        // off-target by hundreds of points, while live `row_top` recomputation lands within ~2pt.
        let target_row_idx = tl_d
            .index
            .index_of_guid("DJMP-025")
            .expect("DJMP-025 row present");
        let mut shrunk_below = 0usize;
        let mut shrunk_above = 0usize;
        for r in 1..tl_d.index.len().saturating_sub(20) {
            if tl_d.index.row_height(r) > 90.0 {
                let _ = tl_d.index.update_height(r, 24.0);
                if r < target_row_idx {
                    shrunk_above += 1;
                } else if r > target_row_idx {
                    shrunk_below += 1;
                }
            }
        }
        assert!(
            shrunk_above >= 8 && shrunk_below >= 8,
            "D.1 must inject large errors both above ({shrunk_above}) and below ({shrunk_below}) DJMP-025"
        );
        for _ in 0..3 {
            td += 0.016;
            step_d(&mut ctx_d, &mut tl_d, &mut state_d, &mut tex_d, &mut bub_d, &mut fx_d, td, &[]);
        }
        state_d.scroll_to_guid_req = Some("DJMP-025".to_owned());
        for _ in 0..160 {
            td += 0.016;
            step_d(&mut ctx_d, &mut tl_d, &mut state_d, &mut tex_d, &mut bub_d, &mut fx_d, td, &[]);
        }
        let landed_r = state_d
            .marks
            .get("bubble_DJMP-025")
            .expect("GUID jump target DJMP-025 must be visible after jump settles");
        let expected_y = 760.0 * 0.38;
        assert!(
            (landed_r.min.y - expected_y).abs() <= 2.5,
            "GUID jump across heavily mis-estimated tall rows must land at ~38% of view (~{expected_y:.1}pt, got {:.1}pt)",
            landed_r.min.y
        );
        assert!(tl_d.jump_spring.is_none());

        // 2. Fresh chat where tall top rows 1..5 are under-estimated and stay strictly above top
        // overscan while settled at bottom, then enter overscan mid-flick near row 0, directly
        // exercising `fold_near_top` -> `jump_is_continuation` + a mid-continuation wheel tick!
        let mut state_e = UiState::new();
        let chat_e = "chat:cont-exercise".to_owned();
        state_e.chats.push(ChatSummary {
            id: chat_e.clone(),
            display_title: "Cont Exercise".to_owned(),
            participants: vec!["mailto:peer@example.com".to_owned()],
            is_group: false,
            group_id: None,
            group_version: 0,
            group_photo_path: None,
            last_message_ns: Some(base_ns + 100 * 60_000_000_000),
            last_preview: "Latest".to_owned(),
            unread_count: 0,
            encryption: EncryptionTier::Pq3Tetra,
            peer_devices: Vec::new(),
        });
        let mut msgs_e = Vec::with_capacity(26);
        for i in 0..26usize {
            let text = if i < 4 {
                format!("Very tall top row {i}\nL2\nL3\nL4\nL5\nL6\nL7\nL8\nL9")
            } else {
                format!("Bottom row {i}")
            };
            msgs_e.push(MessageItem {
                guid: format!("CNT-{i:02}"),
                chat_id: chat_e.clone(),
                sender: if i % 2 == 0 { "mailto:me@example.com".to_owned() } else { "mailto:peer@example.com".to_owned() },
                is_from_me: i % 2 == 0,
                text: Some(text),
                subject: None,
                rich_runs: Vec::new(),
                timestamp_ns: Some(base_ns + (i as u64) * 60_000_000_000),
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
            });
        }
        state_e.messages_by_chat.insert(chat_e.clone(), msgs_e);
        state_e.selected_chat_id = Some(chat_e.clone());

        let mut ctx_e = Context::new();
        let mut tl_e = TimelineState::new();
        let mut te = 0.0;
        for _ in 0..8 {
            te += 0.016;
            step_d(&mut ctx_e, &mut tl_e, &mut state_e, &mut tex_d, &mut bub_d, &mut fx_d, te, &[]);
        }
        // Under-estimate off-screen tall rows 1..5 (row 0 is DatePill) to 24pt while keeping them
        // strictly above top overscan (`vis_top > row_top(5)`), then settle bottom pin.
        for r in 1..5usize {
            let _ = tl_e.index.update_height(r, 24.0);
        }
        for _ in 0..4 {
            te += 0.016;
            step_d(&mut ctx_e, &mut tl_e, &mut state_e, &mut tex_d, &mut bub_d, &mut fx_d, te, &[]);
        }
        assert!(
            tl_e.index.row_height(1) < 30.0,
            "tall row 1 must remain unmeasured above overscan prior to upward flick (got {:.1})",
            tl_e.index.row_height(1)
        );
        let anchor_e_before = state_e
            .marks
            .get("bubble_CNT-20")
            .expect("CNT-20 visible at bottom")
            .min
            .y;

        // Flick upward 240pt + send a second 80pt tick while continuation is active (total 320pt).
        te += 0.008;
        step_d(
            &mut ctx_e,
            &mut tl_e,
            &mut state_e,
            &mut tex_d,
            &mut bub_d,
            &mut fx_d,
            te,
            &[Event::PointerMoved(center), Event::Scroll(vec2(0.0, 240.0))],
        );
        let mut saw_continuation = tl_e.jump_is_continuation;
        let mut sent_second_tick = false;
        for _ in 0..140 {
            te += 0.016;
            if tl_e.jump_is_continuation {
                saw_continuation = true;
            }
            let ev: Vec<Event> = if saw_continuation && !sent_second_tick {
                sent_second_tick = true;
                vec![Event::PointerMoved(center), Event::Scroll(vec2(0.0, 80.0))]
            } else {
                vec![Event::PointerMoved(center)]
            };
            step_d(&mut ctx_e, &mut tl_e, &mut state_e, &mut tex_d, &mut bub_d, &mut fx_d, te, &ev);
        }
        assert!(
            saw_continuation,
            "near-top upward flick with under-estimated rows must exercise jump_is_continuation"
        );
        let anchor_e_after = state_e
            .marks
            .get("bubble_CNT-20")
            .expect("CNT-20 visible after 240+80pt flick")
            .min
            .y;
        let net_e_travel = anchor_e_after - anchor_e_before;
        assert!(
            (net_e_travel - 320.0).abs() <= 8.0,
            "near-top continuation + mid-continuation wheel tick must preserve full ~320pt travel (got {net_e_travel:.1}pt)"
        );

        // 3. Regression: continuation -> wheel hard to bottom (`pinned_to_bottom = true`) ->
        // incoming message sets `pending_scroll_to_bottom` -> settle -> small upward wheel tick
        // MUST clear stale continuation and scroll cleanly from bottom without teleporting up.
        let mut state_f = UiState::new();
        let chat_f = "chat:cont-pending-bottom".to_owned();
        state_f.chats.push(ChatSummary {
            id: chat_f.clone(),
            display_title: "Cont Pending Bottom".to_owned(),
            participants: vec!["mailto:peer@example.com".to_owned()],
            is_group: false,
            group_id: None,
            group_version: 0,
            group_photo_path: None,
            last_message_ns: Some(base_ns + 100 * 60_000_000_000),
            last_preview: "Latest".to_owned(),
            unread_count: 0,
            encryption: EncryptionTier::Pq3Tetra,
            peer_devices: Vec::new(),
        });
        let mut msgs_f = Vec::with_capacity(26);
        for i in 0..26usize {
            let text = if i < 4 {
                format!("Very tall top row {i}\nL2\nL3\nL4\nL5\nL6\nL7\nL8\nL9")
            } else {
                format!("Bottom row {i}")
            };
            msgs_f.push(MessageItem {
                guid: format!("CPB-{i:02}"),
                chat_id: chat_f.clone(),
                sender: if i % 2 == 0 { "mailto:me@example.com".to_owned() } else { "mailto:peer@example.com".to_owned() },
                is_from_me: i % 2 == 0,
                text: Some(text),
                subject: None,
                rich_runs: Vec::new(),
                timestamp_ns: Some(base_ns + (i as u64) * 60_000_000_000),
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
            });
        }
        state_f.messages_by_chat.insert(chat_f.clone(), msgs_f);
        state_f.selected_chat_id = Some(chat_f.clone());

        let mut ctx_f = Context::new();
        let mut tl_f = TimelineState::new();
        let mut tf = 0.0;
        for _ in 0..8 {
            tf += 0.016;
            step_d(&mut ctx_f, &mut tl_f, &mut state_f, &mut tex_d, &mut bub_d, &mut fx_d, tf, &[]);
        }
        for r in 1..5usize {
            let _ = tl_f.index.update_height(r, 24.0);
        }
        for _ in 0..4 {
            tf += 0.016;
            step_d(&mut ctx_f, &mut tl_f, &mut state_f, &mut tex_d, &mut bub_d, &mut fx_d, tf, &[]);
        }
        // Trigger upward flick -> near-top fold -> active continuation spring.
        tf += 0.008;
        step_d(
            &mut ctx_f,
            &mut tl_f,
            &mut state_f,
            &mut tex_d,
            &mut bub_d,
            &mut fx_d,
            tf,
            &[Event::PointerMoved(center), Event::Scroll(vec2(0.0, 240.0))],
        );
        let mut triggered_cont = tl_f.jump_is_continuation;
        for _ in 0..30 {
            if triggered_cont {
                break;
            }
            tf += 0.016;
            step_d(&mut ctx_f, &mut tl_f, &mut state_f, &mut tex_d, &mut bub_d, &mut fx_d, tf, &[Event::PointerMoved(center)]);
            if tl_f.jump_is_continuation {
                triggered_cont = true;
            }
        }
        assert!(triggered_cont, "D.3 must trigger an active continuation spring first");

        // Wheel down hard to bottom while continuation is still active (`pinned_to_bottom = true`).
        tf += 0.016;
        step_d(
            &mut ctx_f,
            &mut tl_f,
            &mut state_f,
            &mut tex_d,
            &mut bub_d,
            &mut fx_d,
            tf,
            &[Event::PointerMoved(center), Event::Scroll(vec2(0.0, -800.0))],
        );
        assert!(tl_f.pinned_to_bottom, "hard wheel down during continuation must pin to bottom");

        // Incoming message arrives immediately while spring is still mid-travel -> pending bottom snap.
        state_f.apply_backend_event(messages_types::BackendEvent::MessageUpserted {
            chat_id: chat_f.clone(),
            message: MessageItem {
                guid: "CPB-NEW".to_owned(),
                chat_id: chat_f.clone(),
                sender: "mailto:peer@example.com".to_owned(),
                is_from_me: false,
                text: Some("Incoming right during continuation".to_owned()),
                subject: None,
                rich_runs: Vec::new(),
                timestamp_ns: Some(base_ns + 200 * 60_000_000_000),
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
            is_new_incoming: true,
        });
        for _ in 0..10 {
            tf += 0.016;
            step_d(&mut ctx_f, &mut tl_f, &mut state_f, &mut tex_d, &mut bub_d, &mut fx_d, tf, &[Event::PointerMoved(center)]);
        }
        assert!(
            tl_f.jump_spring.is_none() && !tl_f.jump_is_continuation && !tl_f.pending_scroll_to_bottom,
            "pending bottom snap must clear stale continuation spring and settle cleanly"
        );
        let newest_y_before = state_f
            .marks
            .get("bubble_CPB-NEW")
            .expect("incoming CPB-NEW visible at bottom")
            .min
            .y;

        // Now deliver a small 60pt upward wheel tick: must NOT teleport up to old spring value!
        tf += 0.016;
        step_d(
            &mut ctx_f,
            &mut tl_f,
            &mut state_f,
            &mut tex_d,
            &mut bub_d,
            &mut fx_d,
            tf,
            &[Event::PointerMoved(center), Event::Scroll(vec2(0.0, 60.0))],
        );
        for _ in 0..60 {
            tf += 0.016;
            step_d(&mut ctx_f, &mut tl_f, &mut state_f, &mut tex_d, &mut bub_d, &mut fx_d, tf, &[Event::PointerMoved(center)]);
        }
        let newest_y_after = state_f
            .marks
            .get("bubble_CPB-NEW")
            .expect("CPB-NEW still visible after small 60pt upward scroll")
            .min
            .y;
        let delta_f = newest_y_after - newest_y_before;
        assert!(
            (delta_f - 60.0).abs() <= 4.0,
            "small upward wheel after pending bottom snap must travel ~60pt without stale continuation teleport (got {delta_f:.1}pt)"
        );
    }

    fn test_msg(guid: &str, is_from_me: bool, ts_ns: u64, text: &str) -> MessageItem {
        MessageItem {
            guid: guid.to_owned(),
            chat_id: "chat:test".to_owned(),
            sender: if is_from_me {
                "mailto:me@example.com".to_owned()
            } else {
                "mailto:peer@example.com".to_owned()
            },
            is_from_me,
            text: Some(text.to_owned()),
            subject: None,
            rich_runs: Vec::new(),
            timestamp_ns: Some(ts_ns),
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
            delivery: messages_types::DeliveryStatus::Delivered,
            read_by: Vec::new(),
        }
    }

    #[test]
    fn fenwick_push_pop_matches_naive_prefix_without_float_drift() {
        let base_ns = 1_798_000_000_000_000_000u64;
        let mut idx = HeightIndex::default();
        let mut ref_heights: Vec<f32> = Vec::new();
        let mut ref_edited: Vec<usize> = Vec::new();
        let mut ref_photos: Vec<usize> = Vec::new();

        let make_row = |i: usize, edited: bool, photos: usize| -> TimelineRow {
            let mut m = test_msg(&format!("FP-{i}"), false, base_ns + i as u64 * 1_000_000_000, "hi");
            if edited {
                m.edits.push(messages_types::StoredEdit {
                    part_index: 0,
                    text: "edited".to_owned(),
                    timestamp_ns: Some(base_ns + i as u64 * 1_000_000_000 + 5),
                });
            }
            for p in 0..photos {
                m.attachments.push(messages_types::StoredAttachment {
                    guid: format!("ATT-{i}-{p}"),
                    filename: Some("pic.png".to_owned()),
                    mime_type: Some("image/png".to_owned()),
                    ..Default::default()
                });
            }
            TimelineRow::Message {
                item: m,
                cluster: ClusterPos::Solo,
                show_sender_label: false,
                show_avatar: false,
            }
        };

        let mut rows_store: Vec<TimelineRow> = Vec::new();
        for step in 0..1000usize {
            let h = 28.0 + ((step * 37) % 190) as f32 + 0.37;
            let ed = step % 7 == 0;
            let ph = step % 3;
            let row = make_row(step, ed, ph);
            idx.push_row(&row, h);
            rows_store.push(row);
            ref_heights.push(h);
            ref_edited.push(usize::from(ed));
            ref_photos.push(ph);

            if step % 5 == 2 && !ref_heights.is_empty() {
                let u = (step * 13) % ref_heights.len();
                let new_h = 44.0 + ((step * 19) % 140) as f32 + 0.13;
                idx.update_height(u, new_h);
                ref_heights[u] = new_h;
                let old_e = ref_edited[u];
                let new_e = 1 - old_e;
                let old_p = ref_photos[u];
                let new_p = (old_p + 1) % 4;
                idx.adjust_counters(u, old_e, new_e, old_p, new_p);
                ref_edited[u] = new_e;
                ref_photos[u] = new_p;
            }
            if step % 9 == 4 && !ref_heights.is_empty() {
                let popped = rows_store.pop();
                idx.pop_row(popped.as_ref());
                ref_heights.pop();
                ref_edited.pop();
                ref_photos.pop();
            }
        }

        assert_eq!(idx.len(), ref_heights.len());
        let mut acc_h = 0.0f64;
        let mut acc_e = 0usize;
        let mut acc_p = 0usize;
        for i in 0..ref_heights.len() {
            assert!(
                (idx.row_top(i) as f64 - acc_h).abs() < 1e-2,
                "row_top drift at {i}: got {}, expected {acc_h}",
                idx.row_top(i)
            );
            assert_eq!(idx.edited_before(i), acc_e, "edited_before mismatch at {i}");
            assert_eq!(idx.photos_before(i), acc_p, "photos_before mismatch at {i}");
            acc_h += ref_heights[i] as f64;
            acc_e += ref_edited[i];
            acc_p += ref_photos[i];
        }
        assert!(
            (idx.total_height() as f64 - acc_h).abs() < 1e-2,
            "total_height drift: got {}, expected {acc_h}",
            idx.total_height()
        );
    }

    #[test]
    fn incremental_sync_handles_typing_tail_append_delivery_reaction_and_edit_with_zero_full_rebuilds() {
        use messages_types::{ActiveReaction, ChatSummary, DeliveryStatus, EncryptionTier, Reaction, StoredAttachment, StoredEdit};

        let base_ns = 1_798_000_000_000_000_000u64;
        let chat_id = "chat:inc-10k".to_owned();
        let mut state = UiState::new();
        state.chats.push(ChatSummary {
            id: chat_id.clone(),
            display_title: "Inc 10k Group".to_owned(),
            participants: vec!["mailto:alice@example.com".into(), "mailto:bob@example.com".into()],
            is_group: true,
            group_id: Some("GRP-INC".into()),
            group_version: 1,
            group_photo_path: None,
            last_message_ns: Some(base_ns + 10_000 * 10_000_000_000),
            last_preview: String::new(),
            unread_count: 0,
            encryption: EncryptionTier::Pq3Tetra,
            peer_devices: Vec::new(),
        });
        let mut msgs = Vec::with_capacity(10_000);
        for i in 0..10_000usize {
            let mut m = test_msg(
                &format!("INC-{i}"),
                i % 3 == 0,
                base_ns + i as u64 * 10_000_000_000,
                "message body",
            );
            m.chat_id = chat_id.clone();
            m.sender = if m.is_from_me {
                "mailto:me@example.com".to_owned()
            } else {
                "mailto:alice@example.com".to_owned()
            };
            msgs.push(m);
        }
        state.messages_by_chat.insert(chat_id.clone(), msgs);
        state.selected_chat_id = Some(chat_id.clone());

        let mut tl = TimelineState::new();
        tl.sync_rows(&state, 640.0, None);
        let base_rebuilds = tl.rebuild_count();
        assert_eq!(base_rebuilds, 1);

        let assert_parity = |tl: &TimelineState, state: &UiState, label: &str| {
            let typers: Vec<String> = state
                .active_typers
                .get(&chat_id)
                .into_iter()
                .flatten()
                .map(|(s, _)| s.clone())
                .collect();
            let expected = crate::clustering::build_timeline_rows(
                state.active_chat(),
                state.active_messages(),
                &typers,
            );
            assert_eq!(
                tl.rows().len(),
                expected.len(),
                "{label}: row count mismatch"
            );
            assert_eq!(tl.index.len(), expected.len(), "{label}: index len mismatch");
            for (i, (got, exp)) in tl.rows().iter().zip(expected.iter()).enumerate() {
                match (got, exp) {
                    (
                        TimelineRow::Message {
                            item: ga,
                            cluster: gc,
                            show_sender_label: gs,
                            show_avatar: gav,
                        },
                        TimelineRow::Message {
                            item: ea,
                            cluster: ec,
                            show_sender_label: es,
                            show_avatar: eav,
                        },
                    ) => {
                        assert_eq!(ga.guid, ea.guid, "{label}: guid mismatch at {i}");
                        assert_eq!(ga.text, ea.text, "{label}: text mismatch at {i}");
                        assert_eq!(ga.delivery, ea.delivery, "{label}: delivery mismatch at {i}");
                        assert_eq!(ga.active_reactions, ea.active_reactions, "{label}: reactions mismatch at {i}");
                        assert_eq!(ga.edits, ea.edits, "{label}: edits mismatch at {i}");
                        assert_eq!(ga.unsent, ea.unsent, "{label}: unsent mismatch at {i}");
                        assert_eq!(gc, ec, "{label}: cluster mismatch at {i} ({})", ga.guid);
                        assert_eq!(gs, es, "{label}: show_sender_label mismatch at {i}");
                        assert_eq!(gav, eav, "{label}: show_avatar mismatch at {i}");
                        assert_eq!(tl.index.index_of_guid(&ga.guid), Some(i), "{label}: guid map mismatch at {i}");
                    }
                    (TimelineRow::DateDivider { .. }, TimelineRow::DateDivider { .. }) => {}
                    (
                        TimelineRow::TypingIndicator { senders: gs },
                        TimelineRow::TypingIndicator { senders: es },
                    ) => assert_eq!(gs, es, "{label}: typers mismatch"),
                    _ => panic!("{label}: row variant mismatch at {i}"),
                }
            }
        };

        // 1. Typing indicator on -> change -> off: 0 full rebuilds.
        state.active_typers.insert(chat_id.clone(), vec![("mailto:alice@example.com".into(), u64::MAX)]);
        tl.sync_rows(&state, 640.0, None);
        assert_eq!(tl.rebuild_count(), base_rebuilds);
        assert_parity(&tl, &state, "typing-on");

        state.active_typers.insert(
            chat_id.clone(),
            vec![("mailto:alice@example.com".into(), u64::MAX), ("mailto:bob@example.com".into(), u64::MAX)],
        );
        tl.sync_rows(&state, 640.0, None);
        assert_eq!(tl.rebuild_count(), base_rebuilds);
        assert_parity(&tl, &state, "typing-change");

        state.active_typers.remove(&chat_id);
        tl.sync_rows(&state, 640.0, None);
        assert_eq!(tl.rebuild_count(), base_rebuilds);
        assert_parity(&tl, &state, "typing-off");

        // 2. Clustered tail append (same sender as INC-9999 = outgoing/me -> Wait: 9999 % 3 == 0 -> is_from_me=true!).
        let last_ts = state.active_messages().last().unwrap().timestamp_ns.unwrap();
        let mut clustered_tail = test_msg("INC-10000", true, last_ts + 20_000_000_000, "same cluster follow-up");
        clustered_tail.chat_id = chat_id.clone();
        clustered_tail.sender = "mailto:me@example.com".to_owned();
        state.messages_by_chat.get_mut(&chat_id).unwrap().push(clustered_tail);
        tl.sync_rows(&state, 640.0, None);
        assert_eq!(tl.rebuild_count(), base_rebuilds, "clustered tail append must be incremental");
        assert_parity(&tl, &state, "clustered-tail-append");

        // 3. Tail append across >15min gap (inserts DateDivider + Solo incoming).
        let mut new_div_msg = test_msg("INC-10001", false, last_ts + 2_000_000_000_000, "after 30min gap");
        new_div_msg.chat_id = chat_id.clone();
        new_div_msg.sender = "mailto:alice@example.com".to_owned();
        state.messages_by_chat.get_mut(&chat_id).unwrap().push(new_div_msg);
        tl.sync_rows(&state, 640.0, None);
        assert_eq!(tl.rebuild_count(), base_rebuilds, "divider tail append must be incremental");
        assert_parity(&tl, &state, "divider-tail-append");

        // 4. In-place delivery receipt + Tapback reaction + Edit + Attachment ready: 0 full rebuilds!
        {
            let list = state.messages_by_chat.get_mut(&chat_id).unwrap();
            list[10_000].delivery = DeliveryStatus::Read { timestamp_ns: Some(last_ts + 50_000_000_000) };
            list[9_995].active_reactions.push(ActiveReaction {
                sender: "mailto:alice@example.com".to_owned(),
                is_from_me: false,
                reaction: Reaction::Heart,
            });
            list[9_990].text = Some("edited body text".to_owned());
            list[9_990].edits.push(StoredEdit {
                part_index: 0,
                text: "edited body text".to_owned(),
                timestamp_ns: Some(last_ts + 60_000_000_000),
            });
            list[9_985].attachments.push(StoredAttachment {
                guid: "ATT-INC-PHOTO".to_owned(),
                filename: Some("photo.png".to_owned()),
                mime_type: Some("image/png".to_owned()),
                local_path: Some("/tmp/photo.png".to_owned()),
                ..Default::default()
            });
        }
        *state.chat_revisions.entry(chat_id.clone()).or_insert(0) += 1;
        tl.sync_rows(&state, 640.0, None);
        assert_eq!(tl.rebuild_count(), base_rebuilds, "metadata updates must be incremental");
        assert_parity(&tl, &state, "metadata-updates");
        let last_row = tl.rows().len() - 1;
        assert_eq!(tl.index.edited_before(last_row), 1);
        assert_eq!(tl.index.photos_before(last_row), 1);

        // 5. Structural unsend cleanly falls back to full rebuild with exact parity.
        state.messages_by_chat.get_mut(&chat_id).unwrap()[9_998].unsent = true;
        *state.chat_revisions.entry(chat_id.clone()).or_insert(0) += 1;
        tl.sync_rows(&state, 640.0, None);
        assert_eq!(tl.rebuild_count(), base_rebuilds + 1, "unsend should safely full-rebuild");
        assert_parity(&tl, &state, "unsend-fallback");
    }

    #[test]
    fn slam_camera_shake_only_triggers_for_slam_and_never_when_unfocused() {
        let base_ns = 1_798_000_000_000_000_000u64;
        let mut state = UiState::new();
        let mut m_gentle = test_msg("FX-GENTLE", true, base_ns, "whisper");
        m_gentle.effect = Some(MessageEffect::Gentle);
        let mut m_slam = test_msg("FX-SLAM", true, base_ns + 5_000_000_000, "BAM!");
        m_slam.effect = Some(MessageEffect::Slam);
        state.messages_by_chat.insert("chat:fx".to_owned(), vec![m_gentle, m_slam]);
        state.selected_chat_id = Some("chat:fx".to_owned());

        let mut tl = TimelineState::new();
        tl.sync_rows(&state, 600.0, None);

        // Gentle replay must NEVER shake the viewport camera.
        tl.trigger_bubble_effect("FX-GENTLE".to_owned(), 1.0);
        assert_eq!(compute_slam_shake(&tl, 1.22, false, true), 0.0);

        // Slam replay shakes when focused & motion enabled, but returns 0 when unfocused or reduce_motion.
        tl.trigger_bubble_effect("FX-SLAM".to_owned(), 1.0);
        assert!(
            compute_slam_shake(&tl, 1.22, false, true).abs() > 0.5,
            "active Slam replay while focused should shake viewport"
        );
        assert_eq!(
            compute_slam_shake(&tl, 1.22, false, false),
            0.0,
            "unfocused Slam replay must not shake or request repaints"
        );
        assert_eq!(
            compute_slam_shake(&tl, 1.22, true, true),
            0.0,
            "reduce_motion Slam replay must not shake"
        );
    }

    #[test]
    fn incremental_metadata_update_never_jumps_scrolled_up_or_bottom_pinned_viewport() {
        use messages_types::{
            ActiveReaction, ChatSummary, EncryptionTier, MockBackend, QualityPreset, Reaction,
        };
        use rust_glass::input::Event;
        use rust_glass::prelude::{Context, rect};

        let base_ns = 1_798_000_000_000_000_000u64;
        let chat_id = "chat:jump-reg".to_owned();
        let backend = MockBackend::with_base_unix_s(1_798_062_120);
        let mut state = UiState::new();
        state.chats.push(ChatSummary {
            id: chat_id.clone(),
            display_title: "Jump Regression".to_owned(),
            participants: vec!["mailto:peer@example.com".into()],
            is_group: false,
            group_id: None,
            group_version: 0,
            group_photo_path: None,
            last_message_ns: Some(base_ns + 60 * 60_000_000_000),
            last_preview: String::new(),
            unread_count: 0,
            encryption: EncryptionTier::Pq3Tetra,
            peer_devices: Vec::new(),
        });

        // Create 40 long messages whose estimate differs substantially from actual measured height.
        let long_body = "iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiii \
            iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiii \
            iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiii \
            iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiii";
        let mut msgs = Vec::with_capacity(40);
        for i in 0..40usize {
            let mut m = test_msg(
                &format!("JMP-{i}"),
                i % 2 == 0,
                base_ns + i as u64 * 60_000_000_000,
                if i == 10 || i == 38 { long_body } else { "short message" },
            );
            m.chat_id = chat_id.clone();
            msgs.push(m);
        }
        state.messages_by_chat.insert(chat_id.clone(), msgs);
        state.selected_chat_id = Some(chat_id.clone());

        let mut ctx = Context::new();
        let mut tl = TimelineState::new();
        let mut textures = TextureCache::new(None);
        let mut bubbles = BubblePainter::new();
        let mut effects = ScreenEffectsEngine::new();
        let tok = messages_theme::tokens(true);
        let gl = messages_theme::glass_presets(true, QualityPreset::Balanced, 0.35);
        let stage = rect(324.0, 0.0, 1180.0, 780.0);
        let center = stage.center();

        let step = |ctx: &mut Context,
                    tl: &mut TimelineState,
                    state: &mut UiState,
                    textures: &mut TextureCache,
                    bubbles: &mut BubblePainter,
                    effects: &mut ScreenEffectsEngine,
                    t: f64,
                    evs: &[Event]| {
            state.marks.0.clear();
            ctx.begin_frame(vec2(1180.0, 780.0), 2.0, t, evs);
            let layer = ctx.layer(Id::new("jmp_stage"), Order::Content);
            let mut ui = Ui::new(ctx, layer, Id::new("jmp_ui"), stage);
            paint_timeline(
                &mut ui,
                tl,
                state,
                &backend,
                textures,
                bubbles,
                effects,
                &tok,
                &gl,
                stage,
                80.0,
                76.0,
            );
            ctx.end_frame();
        };

        // Settle pinned to bottom so JMP-38 is measured on screen.
        let mut t = 0.0;
        for _ in 0..40 {
            t += 0.016;
            step(&mut ctx, &mut tl, &mut state, &mut textures, &mut bubbles, &mut effects, t, &[Event::PointerMoved(center)]);
        }
        assert!(tl.is_pinned_to_bottom());
        let y38_before = state
            .marks
            .get("bubble_JMP-38")
            .expect("JMP-38 visible at bottom")
            .min
            .y;

        // Scenario B: Pinned to bottom, add a Tapback to long visible JMP-38.
        // The VERY NEXT frame must not jump wildly by -100pt due to reverting measured -> estimate!
        state.messages_by_chat.get_mut(&chat_id).unwrap()[38]
            .active_reactions
            .push(ActiveReaction {
                sender: "mailto:peer@example.com".to_owned(),
                is_from_me: false,
                reaction: Reaction::Heart,
            });
        *state.chat_revisions.entry(chat_id.clone()).or_insert(0) += 1;
        t += 0.016;
        step(&mut ctx, &mut tl, &mut state, &mut textures, &mut bubbles, &mut effects, t, &[Event::PointerMoved(center)]);
        let y38_after_1 = state
            .marks
            .get("bubble_JMP-38")
            .expect("JMP-38 still visible")
            .min
            .y;
        assert!(
            (y38_after_1 - y38_before).abs() <= 24.0,
            "bottom-pinned Tapback update must not spike by estimate delta (before={y38_before:.1}, after={y38_after_1:.1})"
        );

        // Scenario A: Scroll up past JMP-10 so JMP-10 is measured, then scroll down slightly so
        // JMP-10 sits strictly ABOVE the viewport while JMP-22 is visible in viewport.
        for _ in 0..25 {
            t += 0.016;
            step(&mut ctx, &mut tl, &mut state, &mut textures, &mut bubbles, &mut effects, t, &[Event::PointerMoved(center), Event::Scroll(vec2(0.0, 120.0))]);
        }
        for _ in 0..40 {
            t += 0.016;
            step(&mut ctx, &mut tl, &mut state, &mut textures, &mut bubbles, &mut effects, t, &[Event::PointerMoved(center)]);
        }
        // Now scroll back down until JMP-10 is above the viewport and we're still unpinned.
        for _ in 0..10 {
            t += 0.016;
            step(&mut ctx, &mut tl, &mut state, &mut textures, &mut bubbles, &mut effects, t, &[Event::PointerMoved(center), Event::Scroll(vec2(0.0, -110.0))]);
        }
        for _ in 0..60 {
            t += 0.016;
            step(&mut ctx, &mut tl, &mut state, &mut textures, &mut bubbles, &mut effects, t, &[Event::PointerMoved(center)]);
        }
        assert!(!tl.is_pinned_to_bottom(), "should be scrolled up for Scenario A");
        assert!(
            state.marks.get("bubble_JMP-10").is_none_or(|r| r.max.y < stage.min.y + 80.0),
            "JMP-10 should be strictly above the visible viewport"
        );
        // Pick a currently visible anchor bubble in the middle of the stage.
        let (anchor_key, anchor_y_before) = state
            .marks
            .0
            .iter()
            .filter(|(k, r)| k.starts_with("bubble_JMP-") && r.min.y > 140.0 && r.max.y < 640.0)
            .map(|(k, r)| (k.clone(), r.min.y))
            .next()
            .expect("visible anchor bubble");

        // Add a Tapback to off-screen above-viewport JMP-10 -> visible anchor must move by 0 pt!
        state.messages_by_chat.get_mut(&chat_id).unwrap()[10]
            .active_reactions
            .push(ActiveReaction {
                sender: "mailto:peer@example.com".to_owned(),
                is_from_me: false,
                reaction: Reaction::Heart,
            });
        *state.chat_revisions.entry(chat_id.clone()).or_insert(0) += 1;
        for _ in 0..5 {
            t += 0.016;
            step(&mut ctx, &mut tl, &mut state, &mut textures, &mut bubbles, &mut effects, t, &[Event::PointerMoved(center)]);
        }
        let anchor_y_after = state
            .marks
            .get(&anchor_key)
            .expect("anchor bubble still visible")
            .min
            .y;
        assert!(
            (anchor_y_after - anchor_y_before).abs() < 0.5,
            "off-screen above-viewport reaction must cause 0pt jump (before={anchor_y_before:.1}, after={anchor_y_after:.1})"
        );
    }

    #[test]
    fn midnight_rollover_updates_today_divider_to_yesterday_and_cluster_preserves_measured_height() {
        let day1_s = 20_810u64 * 86_400 + 23 * 3600 + 58 * 60; // 23:58 UTC
        let day2_s = day1_s + 5 * 60; // 00:03 UTC next day
        let chat_a = "chat:midnight-a".to_owned();
        let chat_b = "chat:midnight-b".to_owned();

        let mut state = UiState::new();
        let mut m1 = test_msg("MID-1", true, day1_s * 1_000_000_000, "before midnight");
        m1.chat_id = chat_a.clone();
        state.messages_by_chat.insert(chat_a.clone(), vec![m1]);
        state.messages_by_chat.insert(chat_b.clone(), vec![]);
        state.selected_chat_id = Some(chat_a.clone());

        let mut tl = TimelineState::new();
        tl.sync_rows_at(&state, 600.0, None, day1_s);
        assert!(matches!(
            tl.rows().first(),
            Some(TimelineRow::DateDivider { label_bold, .. }) if label_bold == "Today"
        ));

        // Simulate real measured height for MID-1 (Solo) before clustering.
        let bucket = column_width_bucket(600.0);
        let row_idx = tl.index.index_of_guid("MID-1").unwrap();
        let solo_sig = match &tl.rows()[row_idx] {
            TimelineRow::Message {
                item,
                cluster,
                show_sender_label,
                ..
            } => row_shape_signature(item, *cluster, *show_sender_label),
            _ => unreachable!(),
        };
        tl.index.update_height(row_idx, 110.0);
        tl.measured_heights
            .insert("MID-1".to_owned(), (bucket, solo_sig, 110.0));

        // Append a clustered follow-up within 30s on the SAME day -> Solo -> First (-10pt gap)
        // must update both the index AND measured_heights in place.
        let mut m2 = test_msg("MID-2", true, (day1_s + 30) * 1_000_000_000, "same cluster");
        m2.chat_id = chat_a.clone();
        state.messages_by_chat.get_mut(&chat_a).unwrap().push(m2);
        tl.sync_rows_at(&state, 600.0, None, day1_s + 30);
        assert!(
            (tl.index.row_height(row_idx) - 100.0).abs() < 0.01,
            "clustered prev_last height should decrease by 10pt to 100.0, got {}",
            tl.index.row_height(row_idx)
        );
        // Switch away to chat_b and back to chat_a: MID-1 must STILL restore 100.0pt from cache!
        state.selected_chat_id = Some(chat_b);
        tl.sync_rows_at(&state, 600.0, None, day1_s + 35);
        state.selected_chat_id = Some(chat_a.clone());
        tl.sync_rows_at(&state, 600.0, None, day1_s + 40);
        let row_idx_back = tl.index.index_of_guid("MID-1").unwrap();
        assert!(
            (tl.index.row_height(row_idx_back) - 100.0).abs() < 0.01,
            "measured_heights must retain updated cluster height 100.0 across chat switch, got {}",
            tl.index.row_height(row_idx_back)
        );

        // Now cross UTC midnight and append a message on day2:
        // Day 1 divider MUST flip from "Today" to "Yesterday", and Day 2 divider must say "Today"!
        let mut m3 = test_msg("MID-3", true, day2_s * 1_000_000_000, "after midnight");
        m3.chat_id = chat_a.clone();
        state.messages_by_chat.get_mut(&chat_a).unwrap().push(m3);
        tl.sync_rows_at(&state, 600.0, None, day2_s);
        let dividers: Vec<&str> = tl
            .rows()
            .iter()
            .filter_map(|r| match r {
                TimelineRow::DateDivider { label_bold, .. } => Some(label_bold.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(
            dividers,
            vec!["Yesterday", "Today"],
            "midnight rollover must refresh stale 'Today' divider to 'Yesterday'"
        );
    }

    #[test]
    fn unsend_and_large_batch_metadata_updates_refresh_height_index_and_counters() {
        let base_ns = 1_798_000_000_000_000_000u64;
        let chat_id = "mailto:unsend-batch@example.com".to_owned();
        let mut msgs: Vec<MessageItem> = (0..100)
            .map(|i| {
                let mut m = test_msg(
                    &format!("UB-{i:03}"),
                    i % 2 == 0,
                    base_ns + (i as u64) * 5_000_000_000,
                    &format!("message body {i}"),
                );
                m.chat_id = chat_id.clone();
                m
            })
            .collect();
        msgs[20].edits.push(messages_types::StoredEdit {
            part_index: 0,
            text: "edited text".to_owned(),
            timestamp_ns: Some(base_ns + 1_000),
        });
        msgs[30].attachments.push(messages_types::StoredAttachment {
            guid: "ATT-UNSEND-PHOTO".to_owned(),
            filename: Some("pic.jpg".to_owned()),
            mime_type: Some("image/jpeg".to_owned()),
            local_path: Some("/tmp/pic.jpg".to_owned()),
            ..Default::default()
        });

        let mut state = UiState::new();
        state.messages_by_chat.insert(chat_id.clone(), msgs);
        state.selected_chat_id = Some(chat_id.clone());

        let mut tl = TimelineState::new();
        tl.sync_rows(&state, 640.0, None);
        let last_row = tl.rows().len() - 1;
        let photo_row = tl.index.index_of_guid("UB-030").unwrap();
        let photo_h_before = tl.index.row_height(photo_row);
        assert_eq!(tl.index.edited_before(last_row), 1);
        assert_eq!(tl.index.photos_before(last_row), 1);
        assert!(photo_h_before > 180.0, "photo row should start tall");

        // Unsend the edited message and photo message in-place (same row count & GUID order).
        {
            let list = state.messages_by_chat.get_mut(&chat_id).unwrap();
            list[20].unsent = true;
            list[30].unsent = true;
        }
        *state.chat_revisions.entry(chat_id.clone()).or_insert(0) += 1;
        tl.sync_rows(&state, 640.0, None);
        assert_eq!(
            tl.index.edited_before(last_row),
            0,
            "unsending an edited message must refresh HeightIndex::edited_prefix"
        );
        let photo_h_after = tl.index.row_height(photo_row);
        assert!(
            photo_h_after < 60.0,
            "unsending a photo message must collapse its HeightIndex height (got {photo_h_after})"
        );

        // Batch-edit 70 messages at once (exceeds the 64-message incremental cap, hitting full rebuild).
        {
            let list = state.messages_by_chat.get_mut(&chat_id).unwrap();
            for item in list.iter_mut().take(70) {
                if !item.unsent {
                    item.edits.push(messages_types::StoredEdit {
                        part_index: 0,
                        text: "batch synced edit".to_owned(),
                        timestamp_ns: Some(base_ns + 2_000),
                    });
                }
            }
        }
        *state.chat_revisions.entry(chat_id.clone()).or_insert(0) += 1;
        tl.sync_rows(&state, 640.0, None);
        assert_eq!(
            tl.index.edited_before(last_row),
            68,
            "full rebuild after >64 batch metadata updates must refresh HeightIndex::edited_prefix"
        );
    }
}
