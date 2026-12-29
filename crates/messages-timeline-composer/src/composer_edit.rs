//! Auto-growing multiline `ComposerEdit` built exclusively on `rust-glass` public APIs.
//!
//! Features:
//! - Smooth spring-animated height across `1..=8` wrapped lines (internally scrollable thereafter)
//! - Exact Apple Messages keyboard contract:
//!   - `Enter` sends (`submitted = true`)
//!   - `Shift+Enter` inserts newline (`"\n"`)
//!   - `Ctrl+Enter` opens Send-with-Effect picker (`open_effect_picker = true`)
//!   - `Up` on empty composer enters Edit Mode for last outgoing message (`edit_last_outgoing = true`)
//!   - `Escape` cancels active Reply/Edit banner without dropping keyboard focus
//!   - `Ctrl+B / I / U` toggles rich-text styles
//! - Grapheme-safe cursor & word movement, selection highlight via public `TextLayout::caret`,
//!   undo/redo history, clipboard copy/cut (`HostCommand::Copy`), IME preedit, and 0%-idle caret blink.

use std::collections::VecDeque;
use std::time::Duration;

use messages_types::{ThemeTokens, normalize_pasted_text, read_system_clipboard_text};
use rust_glass::accessibility::Role;
use rust_glass::animation::Tuning;
use rust_glass::context::{Cursor, HostCommand, Id, Sense};
use rust_glass::input::{Key, Modifiers};
use rust_glass::prelude::{Corner, Rect, TextStyle, Ui, vec2};
use rust_glass::text::TextLayout;
use unicode_segmentation::UnicodeSegmentation;

const FONT_SIZE: f32 = 15.0;
const LINE_HEIGHT: f32 = 20.0; // (15.0 * 1.28).ceil()
const MAX_VISIBLE_LINES: usize = 8;
const PAD_X: f32 = 13.0;
const PAD_Y: f32 = 7.0;
const UNDO_LIMIT: usize = 200;
const UNDO_PAUSE_S: f64 = 1.2;

/// Outcome flags returned each frame by [`ComposerEditState::show`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ComposerEditOutput {
    pub changed: bool,
    pub submitted: bool,
    pub open_effect_picker: bool,
    pub edit_last_outgoing: bool,
    pub cancel_banner: bool,
    pub toggle_bold: bool,
    pub toggle_italic: bool,
    pub toggle_underline: bool,
    pub focused: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum EditKind {
    #[default]
    None,
    Insert,
    Delete,
    Other,
}

#[derive(Clone, Debug)]
struct EditSnap {
    text: String,
    cursor: usize,
    anchor: usize,
}

/// Stateful multiline text editor backing the floating Liquid Glass Compose Capsule.
#[derive(Clone, Debug, Default)]
pub struct ComposerEditState {
    pub cursor: usize,
    pub anchor: usize,
    pub scroll_y: f32,
    blink_at: f64,
    undo: VecDeque<EditSnap>,
    redo: Vec<EditSnap>,
    known_text: Option<String>,
    last_kind: EditKind,
    last_edit_at: f64,
    last_caret: usize,
}

impl ComposerEditState {
    /// Create a fresh [`ComposerEditState`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Return ordered byte selection range `(start, end)`.
    pub fn selection_range(&self) -> (usize, usize) {
        (self.cursor.min(self.anchor), self.cursor.max(self.anchor))
    }

    /// Move caret to the end of `text` and collapse selection.
    pub fn move_to_end(&mut self, text: &str) {
        self.cursor = text.len();
        self.anchor = text.len();
    }

    /// Ensure `cursor` and `anchor` sit on valid UTF-8 char boundaries inside `text`.
    pub fn clamp_indices(&mut self, text: &str) {
        let fix = |i: usize| {
            let mut i = i.min(text.len());
            while !text.is_char_boundary(i) {
                i -= 1;
            }
            i
        };
        self.cursor = fix(self.cursor);
        self.anchor = fix(self.anchor);
    }

    /// Measure the desired clamped height of the editor box for `text` wrapped at `width`.
    pub fn measure_box_height(ui: &mut Ui, text: &str, width: f32) -> f32 {
        let inner_w = (width - PAD_X * 2.0).max(40.0);
        let st = TextStyle::new(FONT_SIZE).wrap(inner_w);
        let l = ui.layout_text(if text.is_empty() { " " } else { text }, &st);
        let clamped_text_h = l
            .size
            .y
            .clamp(LINE_HEIGHT, LINE_HEIGHT * MAX_VISIBLE_LINES as f32);
        (clamped_text_h + PAD_Y * 2.0).max(34.0)
    }

    /// Record an undo snapshot before mutating `text`.
    fn record_undo(&mut self, kind: EditKind, text: &str, now: f64) {
        let merge = kind != EditKind::Other
            && kind == self.last_kind
            && now - self.last_edit_at < UNDO_PAUSE_S
            && self.cursor == self.last_caret
            && !self.undo.is_empty();
        if !merge {
            self.undo.push_back(EditSnap {
                text: text.to_owned(),
                cursor: self.cursor,
                anchor: self.anchor,
            });
            if self.undo.len() > UNDO_LIMIT {
                self.undo.pop_front();
            }
        }
        self.redo.clear();
        self.last_kind = kind;
        self.last_edit_at = now;
    }

    /// Step undo (`redo = false`) or redo (`redo = true`).
    pub fn step_history(&mut self, redo: bool, text: &mut String) -> bool {
        let snap = if redo {
            self.redo.pop()
        } else {
            self.undo.pop_back()
        };
        let Some(snap) = snap else {
            return false;
        };
        let pushed = EditSnap {
            text: std::mem::replace(text, snap.text),
            cursor: self.cursor,
            anchor: self.anchor,
        };
        if redo {
            self.undo.push_back(pushed);
            if self.undo.len() > UNDO_LIMIT {
                self.undo.pop_front();
            }
        } else {
            self.redo.push(pushed);
        }
        self.cursor = snap.cursor;
        self.anchor = snap.anchor;
        self.clamp_indices(text);
        self.last_kind = EditKind::None;
        true
    }

    /// Replace current selection with `replacement`.
    fn replace_selection(&mut self, text: &mut String, replacement: &str) {
        self.clamp_indices(text);
        let (a, b) = self.selection_range();
        text.replace_range(a..b, replacement);
        self.cursor = a + replacement.len();
        self.anchor = self.cursor;
    }

    /// Insert typed/pasted UTF-8 text at the current cursor/selection.
    pub fn insert_text(&mut self, text: &mut String, typed: &str, now: f64) {
        if typed.is_empty() {
            return;
        }
        self.clamp_indices(text);
        let one_grapheme = typed.graphemes(true).count() == 1 && self.cursor == self.anchor;
        let kind = if one_grapheme {
            EditKind::Insert
        } else {
            EditKind::Other
        };
        self.record_undo(kind, text, now);
        self.replace_selection(text, typed);
        if typed.chars().all(char::is_whitespace) {
            self.last_kind = EditKind::None;
        }
        self.last_caret = self.cursor;
        self.blink_at = now;
    }

    /// Apply a single key press to `text` (pure logic, also directly unit-tested).
    /// Returns `(output, copied_text, drop_focus)`.
    pub fn apply_key(
        &mut self,
        text: &mut String,
        key: Key,
        mods: Modifiers,
        now: f64,
        has_banner: bool,
        layout_for_vertical: Option<&TextLayout>,
    ) -> (ComposerEditOutput, Option<String>, bool) {
        let mut out = ComposerEditOutput::default();
        let mut copied: Option<String> = None;
        let mut drop_focus = false;

        self.clamp_indices(text);
        self.blink_at = now;
        let word = mods.ctrl || mods.alt;

        // Horizontal & vertical caret navigation.
        let moved = match key {
            Key::Left if !mods.shift && self.cursor != self.anchor => {
                Some(self.selection_range().0)
            }
            Key::Right if !mods.shift && self.cursor != self.anchor => {
                Some(self.selection_range().1)
            }
            Key::Left => Some(if word {
                prev_word(text, self.cursor)
            } else {
                prev_grapheme(text, self.cursor)
            }),
            Key::Right => Some(if word {
                next_word(text, self.cursor)
            } else {
                next_grapheme(text, self.cursor)
            }),
            Key::Up if text.is_empty() => {
                out.edit_last_outgoing = true;
                return (out, None, false);
            }
            Key::Up | Key::Down => {
                if let Some(l) = layout_for_vertical {
                    let (x, y, lh) = l.caret(self.cursor);
                    let target_y = y + lh * if key == Key::Up { -0.5 } else { 1.5 };
                    Some(if target_y < 0.0 {
                        0
                    } else if target_y > l.size.y {
                        text.len()
                    } else {
                        clamp_char_boundary(text, l.hit(vec2(x, target_y)))
                    })
                } else if key == Key::Up {
                    Some(line_start(text, self.cursor))
                } else {
                    Some(line_end(text, self.cursor))
                }
            }
            Key::Home => Some(line_start(text, self.cursor)),
            Key::End => Some(line_end(text, self.cursor)),
            _ => None,
        };

        if let Some(to) = moved {
            self.cursor = to;
            if !mods.shift {
                self.anchor = to;
            }
            return (out, None, false);
        }

        let cmd = (mods.command || mods.super_key) && !mods.alt;
        match key {
            Key::Backspace | Key::Delete => {
                if self.cursor == self.anchor {
                    self.anchor = match (key == Key::Backspace, word) {
                        (true, true) => prev_word(text, self.cursor),
                        (true, false) => prev_grapheme(text, self.cursor),
                        (false, true) => next_word(text, self.cursor),
                        (false, false) => next_grapheme(text, self.cursor),
                    };
                }
                if self.cursor != self.anchor {
                    let (a, b) = self.selection_range();
                    let kind = if b - a > 4 {
                        EditKind::Other
                    } else {
                        EditKind::Delete
                    };
                    self.record_undo(kind, text, now);
                    self.replace_selection(text, "");
                    self.last_caret = self.cursor;
                    out.changed = true;
                }
            }
            Key::Enter if mods.shift => {
                self.record_undo(EditKind::Other, text, now);
                self.replace_selection(text, "\n");
                self.last_caret = self.cursor;
                out.changed = true;
            }
            Key::Enter if cmd => {
                out.open_effect_picker = true;
            }
            Key::Enter => {
                out.submitted = true;
            }
            Key::Escape => {
                if has_banner {
                    out.cancel_banner = true;
                } else {
                    drop_focus = true;
                }
            }
            Key::Char('a') if cmd => {
                self.anchor = 0;
                self.cursor = text.len();
            }
            Key::Char('z') if cmd => {
                if self.step_history(mods.shift, text) {
                    out.changed = true;
                }
            }
            Key::Char('y') if cmd => {
                if self.step_history(true, text) {
                    out.changed = true;
                }
            }
            Key::Char(c @ ('c' | 'x')) if cmd => {
                let (a, b) = self.selection_range();
                if a != b {
                    copied = Some(text[a..b].to_owned());
                    if c == 'x' {
                        self.record_undo(EditKind::Other, text, now);
                        self.replace_selection(text, "");
                        self.last_caret = self.cursor;
                        out.changed = true;
                    }
                }
            }
            Key::Char('b') if cmd => out.toggle_bold = true,
            Key::Char('i') if cmd => out.toggle_italic = true,
            Key::Char('u') if cmd => out.toggle_underline = true,
            _ => {}
        }

        (out, copied, drop_focus)
    }

    /// Render and handle input for the multiline composer well inside `rect`.
    #[allow(clippy::too_many_arguments)]
    pub fn show(
        &mut self,
        ui: &mut Ui,
        id: Id,
        rect: Rect,
        text: &mut String,
        hint: &str,
        has_banner: bool,
        request_focus: bool,
        tokens: &ThemeTokens,
    ) -> ComposerEditOutput {
        let mut out = ComposerEditOutput::default();
        let now = ui.ctx.time;

        if self.known_text.as_deref() != Some(text.as_str()) {
            self.undo.clear();
            self.redo.clear();
            self.known_text = Some(text.clone());
            self.clamp_indices(text);
        }

        let mut resp = ui.interact(id, rect, Sense::Drag);
        ui.ctx.focusable(id);
        if resp.hovered {
            ui.ctx.cursor = Cursor::Text;
        }
        if resp.pressed || request_focus {
            ui.ctx.set_focus(Some(id));
            resp.focused = true;
            self.blink_at = now;
        }
        out.focused = resp.focused;

        let inner = Rect {
            min: rect.min + vec2(PAD_X, PAD_Y),
            max: rect.max - vec2(PAD_X, PAD_Y),
        };
        let style = TextStyle::new(FONT_SIZE).wrap(inner.width().max(40.0));
        self.clamp_indices(text);

        if let Some(v) = ui.ctx.take_access_text(id)
            && v != *text
        {
            self.record_undo(EditKind::Other, text, now);
            *text = v;
            self.move_to_end(text);
            out.changed = true;
        }

        let preedit = if resp.focused {
            ui.ctx.input.preedit.clone()
        } else {
            None
        };

        if resp.focused && preedit.is_none() {
            let keys = ui.ctx.input.keys.clone();
            let raw_text = std::mem::take(&mut ui.ctx.input.text);
            // Filter stray '\r'/'\n' only on plain Enter so winit's Event::Text never injects a
            // newline when submitting, while preserving multiline newlines from clipboard paste.
            let has_plain_enter = keys.iter().any(|(k, m)| *k == Key::Enter && !m.shift);
            let typed = if has_plain_enter {
                raw_text
                    .chars()
                    .filter(|c| !c.is_control())
                    .collect::<String>()
            } else {
                normalize_pasted_text(&raw_text)
            };
            let has_paste_key = keys.iter().any(|(k, m)| {
                *k == Key::Char('v') && (m.command || m.ctrl || m.super_key) && !m.alt
            });

            // Compute `nav_layout` lazily and invalidate immediately after any text mutation so
            // multi-key frames (e.g. `[Backspace, Down]`) can never query a stale layout or produce
            // out-of-bounds / mid-UTF-8 byte offsets.
            let mut nav_layout = None;

            let mut consume_enter = false;
            let mut consume_escape = false;
            for (k, m) in keys {
                if matches!(k, Key::Up | Key::Down) && nav_layout.is_none() && !text.is_empty() {
                    nav_layout = Some(ui.layout_text(text, &style));
                }
                let (kout, copied, drop_focus) = self.apply_key(
                    text,
                    k,
                    m,
                    now,
                    has_banner,
                    nav_layout.as_deref(),
                );
                if kout.changed {
                    nav_layout = None;
                }
                if k == Key::Enter {
                    consume_enter = true;
                }
                if k == Key::Escape {
                    consume_escape = true;
                }
                out.changed |= kout.changed;
                out.submitted |= kout.submitted;
                out.open_effect_picker |= kout.open_effect_picker;
                out.edit_last_outgoing |= kout.edit_last_outgoing;
                out.cancel_banner |= kout.cancel_banner;
                out.toggle_bold |= kout.toggle_bold;
                out.toggle_italic |= kout.toggle_italic;
                out.toggle_underline |= kout.toggle_underline;
                if let Some(clip) = copied {
                    ui.ctx.host_commands.push(HostCommand::Copy(clip));
                }
                if drop_focus {
                    ui.ctx.set_focus(None);
                    resp.focused = false;
                    out.focused = false;
                }
            }
            if consume_enter {
                ui.ctx.input.take_key(Key::Enter);
            }
            if consume_escape {
                ui.ctx.input.take_key(Key::Escape);
            }
            if !typed.is_empty() && !out.submitted {
                self.insert_text(text, &typed, now);
                out.changed = true;
            } else if has_paste_key && !out.submitted {
                // Fallback for Wayland/X11 when rust-glass did not already emit Event::Paste.
                if let Some(pasted) = read_system_clipboard_text() {
                    self.insert_text(text, &pasted, now);
                    out.changed = true;
                }
            }
        }

        // Layout text & handle mouse click/drag/double-click selection.
        self.clamp_indices(text);
        let layout = ui.layout_text(text, &style);
        if resp.held
            && preedit.is_none()
            && let Some(p) = resp.pointer
        {
            let q = p - inner.min + vec2(0.0, self.scroll_y);
            self.cursor = clamp_char_boundary(text, layout.hit(q));
            if resp.pressed && !ui.ctx.input.modifiers.shift {
                self.anchor = self.cursor;
            }
        }
        if resp.double_clicked {
            self.anchor = prev_word(text, next_grapheme(text, self.cursor).max(self.cursor));
            self.cursor = next_word(text, self.anchor);
        }
        self.clamp_indices(text);

        let (sel_a, sel_b) = self.selection_range();
        let (draw_layout, caret_idx, composing_range) = match &preedit {
            Some(p) => {
                let composed = format!("{}{}{}", &text[..sel_a], p.text, &text[sel_b..]);
                let p_cur = p
                    .cursor
                    .map_or(p.text.len(), |c| clamp_char_boundary(&p.text, c.1));
                let at = sel_a + p_cur;
                (
                    ui.layout_text(&composed, &style),
                    at,
                    Some((sel_a, sel_a + p.text.len())),
                )
            }
            None => (layout, self.cursor, None),
        };

        // Keep caret inside the inner scroll viewport (when > 8 lines).
        let (cx, cy, ch) = draw_layout.caret(caret_idx);
        let view_h = inner.height().max(LINE_HEIGHT);
        if cy < self.scroll_y {
            self.scroll_y = cy;
        }
        if cy + ch > self.scroll_y + view_h {
            self.scroll_y = cy + ch - view_h;
        }
        self.scroll_y = self
            .scroll_y
            .clamp(0.0, (draw_layout.size.y - view_h).max(0.0));

        if out.changed {
            self.known_text = Some(text.clone());
        }
        self.last_caret = self.cursor;

        // Paint input well (translucent pill on Tahoe Glass, crisp flat rounded input on NativeFlat).
        let focus_t = ui.ctx.animate_bool(id.with("focus"), resp.focused, Tuning::SNAP);
        let corner = if tokens.is_flat() {
            Corner::Radius(6.0)
        } else if rect.height() <= 38.0 {
            Corner::Capsule
        } else {
            Corner::Radius(17.0)
        };
        ui.painter().fill(rect, corner, tokens.compose_well_fill);
        let stroke_col = if focus_t > 0.05 {
            tokens
                .compose_well_stroke
                .lerp(tokens.imessage_blue_solid.alpha(0.55), focus_t)
        } else {
            tokens.compose_well_stroke
        };
        ui.painter().stroke(rect, corner, 1.0, stroke_col);

        // Zero-idle-CPU caret blink: schedule a single timer wakeup ONLY when both widget and
        // OS window are focused (0 Hz GPU/CPU idle in background).
        let active_focus = resp.focused && ui.ctx.input.focused;
        let blink_phase = (now - self.blink_at).max(0.0) % 1.06;
        let caret_on = active_focus && (composing_range.is_some() || blink_phase < 0.56);
        let origin = inner.min - vec2(0.0, self.scroll_y);
        if active_focus {
            if resp.held {
                ui.ctx.request_repaint();
            } else if composing_range.is_none() {
                let next = if blink_phase < 0.56 {
                    0.56 - blink_phase
                } else {
                    1.06 - blink_phase
                };
                ui.ctx
                    .request_repaint_after(Duration::from_secs_f64(next.max(0.001)));
            }
            let caret_pt = origin + vec2(cx, cy);
            ui.ctx.ime_area = Some(Rect {
                min: caret_pt,
                max: caret_pt + vec2(1.0, ch),
            });
        }

        let show_hint = text.is_empty() && composing_range.is_none();
        let hint_layout = show_hint.then(|| ui.layout_text(hint, &style));
        let old_clip = ui.clip;
        ui.clip = ui.clip.intersect(inner.expand(2.0));
        let text_color = ui.surface.text_color();
        let mut p = ui.painter();

        if composing_range.is_none() && sel_a != sel_b && focus_t > 0.01 {
            for srect in selection_rects(text, &draw_layout, sel_a, sel_b) {
                let moved = srect.translate(origin);
                p.fill(moved, 3.0, tokens.selection_highlight.fade(focus_t));
            }
        }
        if let Some((c0, c1)) = composing_range {
            let (x0, top0, h0) = draw_layout.caret(c0);
            let (x1, _, _) = draw_layout.caret(c1);
            let uy = origin.y + top0 + h0 - 2.0;
            p.line(
                vec2(origin.x + x0, uy),
                vec2(origin.x + x1, uy),
                1.4,
                text_color.fade(0.8),
            );
        }
        if let Some(ref hl) = hint_layout {
            p.text(origin, hl, tokens.text_tertiary);
        } else {
            p.text(origin, &draw_layout, text_color);
        }
        if caret_on {
            let cpos = origin + vec2(cx, cy);
            p.fill(
                Rect {
                    min: cpos + vec2(-0.9, 1.0),
                    max: cpos + vec2(0.9, ch - 1.0),
                },
                1.0,
                tokens.imessage_blue_solid,
            );
        }
        ui.clip = old_clip;

        if let Some(node) = ui.access(id, Role::MultilineTextInput, rect) {
            node.label(hint).value(text.as_str());
        }

        out
    }
}

/// Clamp `idx` downward to a valid UTF-8 character boundary inside `text`.
#[inline]
fn clamp_char_boundary(text: &str, idx: usize) -> usize {
    let mut i = idx.min(text.len());
    while i > 0 && !text.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// Reconstruct exact per-line selection rectangles using ONLY public [`TextLayout::caret`].
pub fn selection_rects(text: &str, layout: &TextLayout, start: usize, end: usize) -> Vec<Rect> {
    let start = clamp_char_boundary(text, start);
    let end = clamp_char_boundary(text, end);
    if start >= end {
        return Vec::new();
    }
    let (x0, mut cur_top, mut cur_h) = layout.caret(start);
    let mut seg_x0 = x0;
    let mut prev_idx = start;
    let mut rects = Vec::new();
    for (offset, g) in text[start..end].grapheme_indices(true) {
        let next_idx = start + offset + g.len();
        let (_nx, ntop, nh) = layout.caret(next_idx);
        if (ntop - cur_top).abs() > 1.0 {
            let (end_x, _, _) = layout.caret(prev_idx);
            let right_x = if text.as_bytes().get(prev_idx) == Some(&b'\n') {
                end_x + 6.0
            } else {
                layout.size.x.max(end_x)
            };
            rects.push(Rect::from_min_size(
                vec2(seg_x0, cur_top),
                vec2((right_x - seg_x0).max(4.0), cur_h),
            ));
            seg_x0 = 0.0;
            cur_top = ntop;
            cur_h = nh;
        }
        prev_idx = next_idx;
    }
    let (last_x, ltop, lh) = layout.caret(end);
    rects.push(Rect::from_min_size(
        vec2(seg_x0, ltop),
        vec2((last_x - seg_x0).max(2.0), lh),
    ));
    rects
}

fn prev_grapheme(s: &str, i: usize) -> usize {
    s[..i].grapheme_indices(true).next_back().map_or(0, |g| g.0)
}

fn next_grapheme(s: &str, i: usize) -> usize {
    s[i..]
        .graphemes(true)
        .next()
        .map_or(s.len(), |g| i + g.len())
}

fn prev_word(s: &str, i: usize) -> usize {
    s[..i]
        .unicode_word_indices()
        .next_back()
        .map_or(0, |w| w.0)
}

fn next_word(s: &str, i: usize) -> usize {
    s[i..]
        .unicode_word_indices()
        .next()
        .map_or(s.len(), |w| i + w.0 + w.1.len())
}

fn line_start(s: &str, i: usize) -> usize {
    s[..i].rfind('\n').map_or(0, |p| p + 1)
}

fn line_end(s: &str, i: usize) -> usize {
    s[i..].find('\n').map_or(s.len(), |p| i + p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enter_submits_while_shift_enter_inserts_newline() {
        let mut edit = ComposerEditState::new();
        let mut text = String::new();
        edit.insert_text(&mut text, "Hello", 0.1);
        assert_eq!(text, "Hello");

        // Shift+Enter inserts newline.
        let shift = Modifiers {
            shift: true,
            ..Default::default()
        };
        let (out1, _, _) = edit.apply_key(&mut text, Key::Enter, shift, 0.2, false, None);
        assert!(!out1.submitted);
        assert!(out1.changed);
        assert_eq!(text, "Hello\n");

        edit.insert_text(&mut text, "World", 0.3);
        assert_eq!(text, "Hello\nWorld");

        // Plain Enter submits without adding another newline.
        let (out2, _, _) =
            edit.apply_key(&mut text, Key::Enter, Modifiers::default(), 0.4, false, None);
        assert!(out2.submitted);
        assert_eq!(text, "Hello\nWorld");

        // Ctrl+Enter opens Send-with-Effect picker.
        let cmd = Modifiers {
            command: true,
            ..Default::default()
        };
        let (out3, _, _) = edit.apply_key(&mut text, Key::Enter, cmd, 0.5, false, None);
        assert!(out3.open_effect_picker);
    }

    #[test]
    fn up_on_empty_triggers_edit_last_and_undo_redo_works() {
        let mut edit = ComposerEditState::new();
        let mut text = String::new();

        // Up on empty composer enters edit mode for last outgoing message.
        let (out, _, _) = edit.apply_key(&mut text, Key::Up, Modifiers::default(), 0.1, false, None);
        assert!(out.edit_last_outgoing);

        // Escape cancels banner without dropping focus.
        let (esc, _, drop_focus) =
            edit.apply_key(&mut text, Key::Escape, Modifiers::default(), 0.2, true, None);
        assert!(esc.cancel_banner);
        assert!(!drop_focus);

        // Typing, undo, redo.
        edit.insert_text(&mut text, "first", 1.0);
        edit.insert_text(&mut text, " second", 3.0);
        assert_eq!(text, "first second");
        let cmd = Modifiers {
            command: true,
            ..Default::default()
        };
        let (u1, _, _) = edit.apply_key(&mut text, Key::Char('z'), cmd, 3.1, false, None);
        assert!(u1.changed);
        assert_eq!(text, "first");
        let (r1, _, _) = edit.apply_key(&mut text, Key::Char('y'), cmd, 3.2, false, None);
        assert!(r1.changed);
        assert_eq!(text, "first second");
    }

    #[test]
    fn selection_rects_splits_across_multiline_text() {
        let mut ctx = rust_glass::Context::new();
        let text = "Hello\nWorld";
        let layout = ctx
            .text
            .layout(text, &TextStyle::new(15.0).wrap(240.0));
        let rects = selection_rects(text, &layout, 0, text.len());
        assert_eq!(rects.len(), 2, "expected 2 line highlight spans, got {rects:?}");
        assert!(rects[0].width() > 4.0 && rects[0].height() > 10.0);
        assert!(rects[1].width() > 4.0 && rects[1].height() > 10.0);
        assert!(rects[1].min.y > rects[0].min.y);
    }

    #[test]
    fn super_key_shortcuts_select_copy_cut_undo_redo() {
        let mut edit = ComposerEditState::new();
        let mut text = String::new();
        edit.insert_text(&mut text, "hello wayland", 1.0);

        let super_mod = Modifiers {
            super_key: true,
            ..Default::default()
        };

        // Super+A selects all.
        let _ = edit.apply_key(&mut text, Key::Char('a'), super_mod, 1.1, false, None);
        assert_eq!(edit.selection_range(), (0, text.len()));

        // Super+C copies selected text without modifying buffer.
        let (out_c, copied_c, _) =
            edit.apply_key(&mut text, Key::Char('c'), super_mod, 1.2, false, None);
        assert!(!out_c.changed);
        assert_eq!(copied_c.as_deref(), Some("hello wayland"));
        assert_eq!(text, "hello wayland");

        // Super+X cuts selected text.
        let (out_x, copied_x, _) =
            edit.apply_key(&mut text, Key::Char('x'), super_mod, 1.3, false, None);
        assert!(out_x.changed);
        assert_eq!(copied_x.as_deref(), Some("hello wayland"));
        assert_eq!(text, "");

        // Super+Z undoes the cut, Super+Y redoes it.
        let (out_z, _, _) = edit.apply_key(&mut text, Key::Char('z'), super_mod, 1.4, false, None);
        assert!(out_z.changed);
        assert_eq!(text, "hello wayland");
        let (out_y, _, _) = edit.apply_key(&mut text, Key::Char('y'), super_mod, 1.5, false, None);
        assert!(out_y.changed);
        assert_eq!(text, "");
    }

    #[test]
    fn multiline_paste_preserves_newlines_in_composer_show() {
        use rust_glass::input::Event;
        use rust_glass::prelude::{Order, rect};

        let mut ctx = rust_glass::Context::new();
        let mut edit = ComposerEditState::new();
        let mut text = String::new();
        let tok = messages_theme::tokens(true);
        let id = Id::new("test_composer_paste");
        let box_rect = rect(10.0, 10.0, 320.0, 60.0);

        // Focus composer and paste multiline text with CRLF.
        ctx.begin_frame(
            vec2(400.0, 200.0),
            1.0,
            0.1,
            &[Event::Paste("line one\r\nline two\nline three".into())],
        );
        let out_paste = {
            let layer = ctx.layer(Id::new("paste_layer"), Order::Content);
            let mut ui = Ui::new(&mut ctx, layer, Id::new("paste_ui"), box_rect);
            edit.show(&mut ui, id, box_rect, &mut text, "iMessage", false, true, &tok)
        };
        ctx.end_frame();
        assert!(out_paste.changed);
        assert_eq!(text, "line one\nline two\nline three");

        // Plain Enter with stray '\n' text submits without appending an extra newline.
        ctx.begin_frame(
            vec2(400.0, 200.0),
            1.0,
            0.2,
            &[
                Event::Modifiers(Modifiers::default()),
                Event::Key(Key::Enter),
                Event::Text("\n".into()),
            ],
        );
        let out_enter = {
            let layer = ctx.layer(Id::new("paste_layer"), Order::Content);
            let mut ui = Ui::new(&mut ctx, layer, Id::new("paste_ui"), box_rect);
            edit.show(&mut ui, id, box_rect, &mut text, "iMessage", false, false, &tok)
        };
        ctx.end_frame();
        assert!(out_enter.submitted);
        assert_eq!(text, "line one\nline two\nline three");
    }

    #[test]
    fn adversarial_multibyte_utf8_emoji_multi_key_and_ime_preedit_never_panic() {
        use rust_glass::input::Event;
        use rust_glass::prelude::{Order, rect};

        let mut ctx = rust_glass::Context::new();
        let mut edit = ComposerEditState::new();
        let mut text = "Hello 👨‍👩‍👧‍👦 🇺🇸\n日本語テスト e\u{0301} line2\n🔥🎉✨".to_owned();
        let tok = messages_theme::tokens(true);
        let id = Id::new("test_composer_utf8_stress");
        let box_rect = rect(10.0, 10.0, 220.0, 84.0);

        // 1. Focus & run multi-key `[Backspace, Down]` and `[Delete, Up]` in the same frame!
        edit.move_to_end(&text);
        ctx.begin_frame(
            vec2(400.0, 200.0),
            2.0,
            0.5,
            &[
                Event::Modifiers(Modifiers::default()),
                Event::Key(Key::Backspace),
                Event::Key(Key::Down),
                Event::Key(Key::Up),
                Event::Key(Key::Delete),
                Event::Key(Key::Up),
                Event::Key(Key::Backspace),
                Event::Key(Key::Down),
            ],
        );
        {
            let layer = ctx.layer(Id::new("utf8_layer"), Order::Content);
            let mut ui = Ui::new(&mut ctx, layer, Id::new("utf8_ui"), box_rect);
            let _ = edit.show(&mut ui, id, box_rect, &mut text, "iMessage", false, true, &tok);
        }
        ctx.end_frame();
        assert!(text.is_char_boundary(edit.cursor));
        assert!(text.is_char_boundary(edit.anchor));

        // 2. Misaligned mid-UTF-8 offsets passed to `selection_rects` and IME Preedit cursor!
        let layout = ctx.text.layout(&text, &TextStyle::new(FONT_SIZE).wrap(200.0));
        let rects = selection_rects(&text, &layout, 1, text.len() + 99);
        assert!(!rects.is_empty());

        // IME preedit with mid-codepoint cursor offset inside 4-byte emoji + negative clock skew (`now < blink_at`).
        ctx.begin_frame(
            vec2(400.0, 200.0),
            2.0,
            0.1, // intentionally earlier than prior blink_at = 0.5
            &[Event::Preedit("🚀日本".to_owned(), Some((1, 2)))],
        );
        {
            let layer = ctx.layer(Id::new("utf8_ime_layer"), Order::Content);
            let mut ui = Ui::new(&mut ctx, layer, Id::new("utf8_ime_ui"), box_rect);
            let _ = edit.show(&mut ui, id, box_rect, &mut text, "iMessage", false, false, &tok);
        }
        ctx.end_frame();
        assert!(text.is_char_boundary(edit.cursor));

        // 3. Undo ring buffer stays strictly bounded at UNDO_LIMIT across 250 distinct edits.
        let mut ring_text = String::new();
        let mut ring_edit = ComposerEditState::new();
        for i in 0..250usize {
            ring_edit.insert_text(&mut ring_text, &format!("w{i} "), i as f64 * 2.0);
        }
        assert_eq!(ring_edit.undo.len(), UNDO_LIMIT);
        let final_text = ring_text.clone();
        let mut undone = 0usize;
        while ring_edit.step_history(false, &mut ring_text) {
            undone += 1;
        }
        assert_eq!(undone, UNDO_LIMIT);
        let mut redone = 0usize;
        while ring_edit.step_history(true, &mut ring_text) {
            redone += 1;
        }
        assert_eq!(redone, UNDO_LIMIT);
        assert_eq!(ring_text, final_text);
    }
}
