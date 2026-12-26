//! Run-level rich text and iOS 18 `TextEffect` measurement & painting.

use std::f32::consts::PI;
use std::rc::Rc;

use messages_types::{RichTextRun, TextEffect, ThemeTokens};
use rust_glass::prelude::{Color, Corner, Rect, TextStyle, Ui, Vec2, Weight, vec2};
use rust_glass::text::TextLayout;

/// Active duration of an iOS 18 `TextEffect` animation before settling to static rest (`0%` CPU).
pub const TEXT_EFFECT_DURATION_S: f32 = 2.4;

/// Measures and paints plain or `ati` [`RichTextRun`] message bodies.
pub struct RichTextPainter;

#[derive(Clone)]
struct PositionedFragment {
    layout: Rc<TextLayout>,
    pos: Vec2,
    size: Vec2,
    line_idx: usize,
    word_idx: usize,
    is_whitespace: bool,
    italic: bool,
    underline: bool,
    strikethrough: bool,
    effect: Option<TextEffect>,
    has_mention: bool,
}

fn needs_rich_flow(runs: &[RichTextRun]) -> bool {
    runs.iter().any(|r| {
        r.bold
            || r.italic
            || r.underline
            || r.strikethrough
            || r.effect.is_some()
            || r.mention_uri.is_some()
    })
}

struct TokenIter<'a> {
    rest: &'a str,
}

impl<'a> Iterator for TokenIter<'a> {
    type Item = (&'a str, bool);

    fn next(&mut self) -> Option<Self::Item> {
        let first = self.rest.chars().next()?;
        let is_ws = first.is_whitespace();
        let mut split_at = self.rest.len();
        for (off, ch) in self.rest.char_indices() {
            if ch.is_whitespace() != is_ws {
                split_at = off;
                break;
            }
        }
        let (tok, tail) = self.rest.split_at(split_at);
        self.rest = tail;
        Some((tok, is_ws))
    }
}

fn split_tokens(segment: &str) -> TokenIter<'_> {
    TokenIter { rest: segment }
}

fn run_font_size(base_size: f32, effect: Option<TextEffect>) -> f32 {
    match effect {
        Some(TextEffect::Big) => (base_size * 1.22).min(28.0),
        Some(TextEffect::Small) => (base_size * 0.80).max(10.0),
        _ => base_size,
    }
}

fn layout_rich_runs(
    ui: &mut Ui,
    runs: &[RichTextRun],
    max_width: f32,
    font_size: f32,
) -> (Vec<PositionedFragment>, Vec2) {
    let limit = max_width.max(16.0);
    let default_line_h = (font_size * 1.28).ceil();

    let mut fragments: Vec<PositionedFragment> = Vec::new();
    let mut line_heights: Vec<f32> = vec![default_line_h];
    let mut line_idx = 0usize;
    let mut cursor_x = 0.0f32;
    let mut max_line_w = 0.0f32;
    let mut word_idx = 0usize;

    for run in runs {
        let weight = if run.bold {
            Weight::Bold
        } else if run.mention_uri.is_some() {
            Weight::Semibold
        } else {
            Weight::Regular
        };
        let eff_size = run_font_size(font_size, run.effect);
        let style_single = TextStyle::new(eff_size).weight(weight);
        let style_wrapped = TextStyle::new(eff_size).weight(weight).wrap(limit);

        let mut parts = run.text.split('\n').peekable();
        while let Some(line_seg) = parts.next() {
            for (tok, is_ws) in split_tokens(line_seg) {
                // Drop leading whitespace after an automatic soft line wrap.
                if is_ws && cursor_x == 0.0 {
                    continue;
                }
                let mut layout = ui.layout_text(tok, &style_single);
                if layout.size.x > limit && !is_ws {
                    if cursor_x > 0.0 {
                        max_line_w = max_line_w.max(cursor_x);
                        cursor_x = 0.0;
                        line_idx += 1;
                        line_heights.push(default_line_h);
                    }
                    layout = ui.layout_text(tok, &style_wrapped);
                } else if cursor_x > 0.0 && cursor_x + layout.size.x > limit && !is_ws {
                    max_line_w = max_line_w.max(cursor_x);
                    cursor_x = 0.0;
                    line_idx += 1;
                    line_heights.push(default_line_h);
                }

                let frag_size = layout.size;
                line_heights[line_idx] = line_heights[line_idx].max(frag_size.y);
                let cur_word_idx = word_idx;
                if !is_ws {
                    word_idx += 1;
                }
                fragments.push(PositionedFragment {
                    layout,
                    pos: vec2(cursor_x, 0.0),
                    size: frag_size,
                    line_idx,
                    word_idx: cur_word_idx,
                    is_whitespace: is_ws,
                    italic: run.italic,
                    underline: run.underline,
                    strikethrough: run.strikethrough,
                    effect: run.effect,
                    has_mention: run.mention_uri.is_some(),
                });
                cursor_x += frag_size.x;
                max_line_w = max_line_w.max(cursor_x);
            }

            if parts.peek().is_some() {
                max_line_w = max_line_w.max(cursor_x);
                cursor_x = 0.0;
                line_idx += 1;
                line_heights.push(default_line_h);
            }
        }
    }

    // Compute cumulative y per visual line and baseline-align shorter fragments on taller lines.
    let mut line_tops = Vec::with_capacity(line_heights.len());
    let mut y = 0.0f32;
    for &lh in &line_heights {
        line_tops.push(y);
        y += lh;
    }

    for frag in &mut fragments {
        let lh = line_heights[frag.line_idx];
        let baseline_pad = (lh - frag.size.y).max(0.0) * 0.78;
        frag.pos.y = line_tops[frag.line_idx] + baseline_pad;
    }

    let total_size = vec2(max_line_w.min(limit), y.max(default_line_h));
    (fragments, total_size)
}

/// Deterministic hash in `[-1.0, 1.0]` for jitter/explode text effects without external RNG.
fn signed_noise(seed: u32) -> f32 {
    let mut x = seed.wrapping_mul(0x9E37_79B9);
    x ^= x >> 16;
    x = x.wrapping_mul(0x85EB_CA6B);
    x ^= x >> 13;
    x = x.wrapping_mul(0xC2B2_AE35);
    x ^= x >> 16;
    ((x as f32) / (u32::MAX as f32)) * 2.0 - 1.0
}

/// Compute per-word `(offset, scale)` for an iOS 18 [`TextEffect`] at `elapsed_s`.
///
/// Returns `(Vec2::ZERO, 1.0)` once `elapsed_s >= TEXT_EFFECT_DURATION_S` or `< 0.0`.
pub fn effect_word_transform(
    effect: TextEffect,
    elapsed_s: f32,
    word_idx: usize,
    word_center: Vec2,
    block_center: Vec2,
) -> (Vec2, f32) {
    if elapsed_s < 0.0 || elapsed_s >= TEXT_EFFECT_DURATION_S {
        return (Vec2::ZERO, 1.0);
    }
    let t = elapsed_s;
    let u = (t / TEXT_EFFECT_DURATION_S).clamp(0.0, 1.0);
    let decay = (1.0 - u) * (1.0 - u * 0.25);
    let idx = word_idx as f32;

    match effect {
        TextEffect::ScaleRipple => {
            let wave = (t * 6.5 - idx * 0.55).sin().max(0.0);
            (vec2(0.0, -1.6 * wave * decay), 1.0 + 0.28 * wave * decay)
        }
        TextEffect::Stretch => {
            let s = (t * 7.2 - idx * 0.3).sin();
            (vec2(0.0, -2.2 * s.abs() * decay), 1.0 + 0.22 * s.abs() * decay)
        }
        TextEffect::Squish => {
            let s = (t * 8.0 - idx * 0.3).sin().abs();
            (vec2(0.0, 2.2 * s * decay), (1.0 - 0.18 * s * decay).max(0.75))
        }
        TextEffect::Bounce => {
            let hop = (t * 9.5 - idx * 0.45).sin().abs();
            (vec2(0.0, -5.8 * hop * decay), 1.0 + 0.08 * hop * decay)
        }
        TextEffect::Big => {
            let pop = (1.0 - (-t * 8.5).exp()) * decay;
            (Vec2::ZERO, 1.0 + 0.24 * pop)
        }
        TextEffect::Bloom => {
            let wave = (t * 5.2 - idx * 0.38).sin().max(0.0);
            (vec2(0.0, -2.6 * wave * decay), 1.0 + 0.30 * wave * decay)
        }
        TextEffect::Somersault => {
            let angle = t * 7.5 - idx * 0.4;
            let hop = angle.sin().abs();
            (
                vec2(angle.cos() * 2.2 * decay, -5.5 * hop * decay),
                1.0 + 0.16 * hop * decay,
            )
        }
        TextEffect::ShakeVertical => {
            let dy = (t * 22.0).sin() * 3.0 * decay;
            (vec2(0.0, dy), 1.0)
        }
        TextEffect::ShakeHorizontal => {
            let dx = (t * 28.0).sin() * 3.2 * decay;
            (vec2(dx, 0.0), 1.0)
        }
        TextEffect::Jitter => {
            let tick = (t * 30.0) as u32;
            let s0 = (word_idx as u32).wrapping_mul(37).wrapping_add(tick.wrapping_mul(131));
            let dx = signed_noise(s0) * 1.8 * decay;
            let dy = signed_noise(s0 ^ 0x5A5A_1234) * 1.8 * decay;
            (vec2(dx, dy), 1.0)
        }
        TextEffect::Small => {
            let pulse = (t * 5.0).sin().abs() * decay;
            (Vec2::ZERO, (1.0 - 0.18 * pulse).max(0.76))
        }
        TextEffect::Explode => {
            let burst = (u * PI).sin() * decay;
            let mut dir = word_center - block_center;
            if dir.length() < 1.0 {
                let a = idx * 1.37 + 0.4;
                dir = vec2(a.cos(), a.sin());
            } else {
                dir = dir.normalized();
            }
            (dir * (11.0 * burst), 1.0 + 0.22 * burst)
        }
    }
}

enum PreparedTextInner {
    Plain(Rc<TextLayout>),
    Rich(Vec<PositionedFragment>),
}

/// Pre-shaped message text ready for zero-recomputation sizing and painting in the same frame.
pub struct PreparedMessageText {
    inner: PreparedTextInner,
    size: Vec2,
}

impl PreparedMessageText {
    /// Measured bounding box of the prepared text in points.
    pub fn size(&self) -> Vec2 {
        self.size
    }

    /// Paint the already-shaped plain or rich text at `origin`.
    #[allow(clippy::too_many_arguments)]
    pub fn paint(
        &self,
        ui: &mut Ui,
        origin: Vec2,
        color: Color,
        is_from_me: bool,
        tokens: &ThemeTokens,
        anim_elapsed_s: Option<f32>,
    ) {
        match &self.inner {
            PreparedTextInner::Plain(layout) => {
                ui.painter().text(origin, layout, color);
            }
            PreparedTextInner::Rich(fragments) => {
                let block_rect = Rect::from_min_size(origin, self.size);
                let visible = block_rect.intersects(&ui.clip);
                let block_center = origin + self.size * 0.5;
                let reduce_motion = ui.ctx.theme.reduce_motion;
                let active_t = if reduce_motion || !ui.ctx.input.focused || !visible {
                    None
                } else {
                    anim_elapsed_s.filter(|&t| (0.0..TEXT_EFFECT_DURATION_S).contains(&t))
                };

                let mut animated_any = false;
                for frag in fragments {
                    let base_pos = origin + frag.pos;
                    let word_center = base_pos + frag.size * 0.5;

                    let (offset, scale) = match (frag.effect, active_t) {
                        (Some(fx), Some(t)) if !frag.is_whitespace => {
                            animated_any = true;
                            effect_word_transform(fx, t, frag.word_idx, word_center, block_center)
                        }
                        _ => (Vec2::ZERO, 1.0),
                    };

                    let draw_pos = base_pos + offset;
                    let frag_color = if frag.has_mention {
                        if is_from_me {
                            Color::WHITE
                        } else {
                            tokens.imessage_blue_solid
                        }
                    } else if frag.italic {
                        color.fade(0.90)
                    } else {
                        color
                    };

                    if frag.has_mention && !frag.is_whitespace {
                        let pill_bg = if is_from_me {
                            Color::white(0.22)
                        } else {
                            tokens.imessage_blue_solid.alpha(0.14)
                        };
                        let pill =
                            Rect::from_min_size(draw_pos, frag.size).expand2(vec2(2.5, 0.5));
                        ui.painter().fill(pill, Corner::Radius(5.0), pill_bg);
                    }

                    if (scale - 1.0).abs() > 0.002 {
                        ui.painter().text_scaled(
                            draw_pos,
                            &frag.layout,
                            frag_color,
                            scale,
                            word_center + offset,
                        );
                    } else {
                        ui.painter().text(draw_pos, &frag.layout, frag_color);
                    }

                    if !frag.is_whitespace {
                        let w = frag.size.x * scale;
                        let h = frag.size.y * scale;
                        let line_x0 = draw_pos.x;
                        let line_x1 = line_x0 + w;
                        if frag.underline {
                            let y = draw_pos.y + h - 1.5;
                            ui.painter()
                                .line(vec2(line_x0, y), vec2(line_x1, y), 1.2, frag_color);
                        }
                        if frag.strikethrough {
                            let y = draw_pos.y + h * 0.54;
                            ui.painter()
                                .line(vec2(line_x0, y), vec2(line_x1, y), 1.2, frag_color);
                        }
                    }
                }

                if animated_any {
                    ui.ctx.request_repaint();
                }
            }
        }
    }
}

impl RichTextPainter {
    /// Shape plain or rich-text runs once into a [`PreparedMessageText`] that provides both
    /// bounding size and immediate painting without shaping twice in one frame.
    pub fn prepare_message_text(
        ui: &mut Ui,
        text: &str,
        runs: &[RichTextRun],
        max_width: f32,
        font_size: f32,
    ) -> PreparedMessageText {
        if !runs.is_empty() && needs_rich_flow(runs) {
            let (fragments, size) = layout_rich_runs(ui, runs, max_width, font_size);
            return PreparedMessageText {
                inner: PreparedTextInner::Rich(fragments),
                size,
            };
        }
        let combined;
        let display = if !text.is_empty() {
            text
        } else {
            combined = runs.iter().map(|r| r.text.as_str()).collect::<String>();
            &combined
        };
        let style = TextStyle::new(font_size).wrap(max_width.max(16.0));
        let layout = ui.layout_text(display, &style);
        let size = layout.size;
        PreparedMessageText {
            inner: PreparedTextInner::Plain(layout),
            size,
        }
    }

    /// Measure wrapped text dimensions within `max_width` points at `font_size`.
    pub fn measure_message_text(
        ui: &mut Ui,
        text: &str,
        runs: &[RichTextRun],
        max_width: f32,
        font_size: f32,
    ) -> Vec2 {
        Self::prepare_message_text(ui, text, runs, max_width, font_size).size()
    }

    /// Paint plain or rich-text runs at `origin`, optionally animating iOS 18 `TextEffect`s.
    #[allow(clippy::too_many_arguments)]
    pub fn paint_message_text(
        ui: &mut Ui,
        origin: Vec2,
        max_width: f32,
        text: &str,
        runs: &[RichTextRun],
        font_size: f32,
        color: Color,
        is_from_me: bool,
        tokens: &ThemeTokens,
        anim_elapsed_s: Option<f32>,
    ) {
        let prepared = Self::prepare_message_text(ui, text, runs, max_width, font_size);
        prepared.paint(ui, origin, color, is_from_me, tokens, anim_elapsed_s);
    }
}
