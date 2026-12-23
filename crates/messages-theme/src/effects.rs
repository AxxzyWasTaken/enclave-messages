//! Full-screen (`Confetti`..`Celebration`) and bubble (`Slam`..`InvisibleInk`) message effects contract.

use messages_types::{MessageEffect, ThemeTokens};
use rust_glass::prelude::{Rect, Ui, Vec2};

const EFFECT_DURATION_S: f64 = 3.0;

/// Lightweight procedural effect engine that runs for `3.0s` and sleeps at `0%` CPU once settled.
#[derive(Default)]
pub struct ScreenEffectsEngine {
    active: Option<(MessageEffect, f64)>,
}

impl ScreenEffectsEngine {
    /// Create a new idle [`ScreenEffectsEngine`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Start (or restart) a full-screen effect anchored at `now_s = ctx.time`.
    pub fn trigger(&mut self, effect: MessageEffect, now_s: f64) {
        self.active = Some((effect, now_s));
    }

    /// Immediately stop any running screen effect.
    pub fn clear(&mut self) {
        self.active = None;
    }

    /// Returns `true` while an effect is still within its active duration at `now_s`.
    pub fn is_active(&self, now_s: f64) -> bool {
        self.active
            .as_ref()
            .is_some_and(|(_, started)| now_s >= *started && (now_s - *started) < EFFECT_DURATION_S)
    }

    /// Return the currently active [`MessageEffect`], if still running.
    pub fn active_effect(&self, now_s: f64) -> Option<&MessageEffect> {
        if self.is_active(now_s) {
            self.active.as_ref().map(|(fx, _)| fx)
        } else {
            None
        }
    }

    /// Paint any backdrop tint/dimming beneath timeline bubbles (e.g. Fireworks / Spotlight).
    pub fn paint_backdrop(
        &mut self,
        _ui: &mut Ui,
        _stage_rect: Rect,
        now_s: f64,
        _tokens: &ThemeTokens,
    ) {
        if !self.is_active(now_s) {
            self.active = None;
        }
    }

    /// Paint foreground screen-effect particles on `Order::Content` so they refract under floating glass.
    pub fn paint_foreground(
        &mut self,
        ui: &mut Ui,
        _stage_rect: Rect,
        _origin_bubble: Option<Rect>,
        now_s: f64,
        _tokens: &ThemeTokens,
    ) {
        if self.is_active(now_s) {
            ui.ctx.request_repaint();
        } else {
            self.active = None;
        }
    }

    /// Paint bubble-scoped expressive overlays (`InvisibleInk` shimmer/brush, `Slam` dust, etc.).
    pub fn paint_bubble_effect_overlay(
        &mut self,
        _ui: &mut Ui,
        _bubble_rect: Rect,
        _effect: &MessageEffect,
        _elapsed_s: f32,
        _pointer: Option<Vec2>,
        _tokens: &ThemeTokens,
    ) {
    }
}
