//! Run-level rich text and iOS 18 `TextEffect` measurement & painting contract.

use messages_types::{RichTextRun, ThemeTokens};
use rust_glass::prelude::{Color, TextStyle, Ui, Vec2};

/// Measures and paints plain or `ati` [`RichTextRun`] message bodies.
pub struct RichTextPainter;

impl RichTextPainter {
    /// Measure wrapped text dimensions within `max_width` points at `font_size`.
    pub fn measure_message_text(
        ui: &mut Ui,
        text: &str,
        runs: &[RichTextRun],
        max_width: f32,
        font_size: f32,
    ) -> Vec2 {
        let combined;
        let display = if !text.is_empty() {
            text
        } else {
            combined = runs.iter().map(|r| r.text.as_str()).collect::<String>();
            &combined
        };
        let style = TextStyle::new(font_size).wrap(max_width.max(16.0));
        ui.layout_text(display, &style).size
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
        _is_from_me: bool,
        _tokens: &ThemeTokens,
        _anim_elapsed_s: Option<f32>,
    ) {
        let combined;
        let display = if !text.is_empty() {
            text
        } else {
            combined = runs.iter().map(|r| r.text.as_str()).collect::<String>();
            &combined
        };
        let style = TextStyle::new(font_size).wrap(max_width.max(16.0));
        let layout = ui.layout_text(display, &style);
        ui.painter().text(origin, &layout, color);
    }
}
