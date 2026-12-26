//! Full-screen (`Confetti`..`Celebration`) and bubble (`Slam`..`InvisibleInk`) message effects.

use std::f32::consts::{PI, TAU};
use std::time::Duration;

use messages_types::{MessageEffect, ThemeTokens};
use rust_glass::prelude::{Color, Corner, Rect, Ui, Vec2, vec2};

use crate::icons::{MsgIcon, paint_icon};

/// Total playback duration for full-screen effects before auto-expiring to `0%` idle CPU.
pub const EFFECT_DURATION_S: f64 = 3.0;

/// Deterministic hash in `[0.0, 1.0]` for reproducible GPU particle layouts (zero RNG dependency).
fn hash01(seed: u32) -> f32 {
    let mut x = seed.wrapping_mul(0x9E37_79B9).wrapping_add(0x7F4A_7C15);
    x ^= x >> 16;
    x = x.wrapping_mul(0x85EB_CA6B);
    x ^= x >> 13;
    x = x.wrapping_mul(0xC2B2_AE35);
    x ^= x >> 16;
    (x as f32) / (u32::MAX as f32)
}

/// Smooth fade-in and fade-out envelope over `u in [0.0, 1.0]`.
fn effect_envelope(u: f32) -> f32 {
    let fade_in = (u / 0.10).clamp(0.0, 1.0);
    let fade_out = (1.0 - ((u - 0.78) / 0.22).clamp(0.0, 1.0)).clamp(0.0, 1.0);
    fade_in * fade_out
}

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

    /// Paint any backdrop tint/dimming beneath timeline bubbles (e.g. Fireworks, Lasers, Spotlight, ShootingStar).
    pub fn paint_backdrop(
        &mut self,
        ui: &mut Ui,
        stage_rect: Rect,
        now_s: f64,
        _tokens: &ThemeTokens,
    ) {
        if !self.is_active(now_s) {
            self.active = None;
            return;
        }
        if ui.ctx.theme.reduce_motion {
            return;
        }
        let Some((effect, started)) = self.active.clone() else {
            return;
        };
        let t = (now_s - started) as f32;
        let u = (t / EFFECT_DURATION_S as f32).clamp(0.0, 1.0);
        let env = effect_envelope(u);

        match effect {
            MessageEffect::Fireworks => {
                ui.painter().gradient(
                    stage_rect,
                    0.0,
                    Color::rgba(0.02, 0.03, 0.11, 0.66 * env),
                    Color::rgba(0.05, 0.03, 0.16, 0.52 * env),
                    vec2(0.0, 1.0),
                );
            }
            MessageEffect::Lasers => {
                ui.painter().gradient(
                    stage_rect,
                    0.0,
                    Color::rgba(0.03, 0.02, 0.10, 0.56 * env),
                    Color::rgba(0.08, 0.02, 0.14, 0.44 * env),
                    vec2(0.0, 1.0),
                );
            }
            MessageEffect::Spotlight => {
                ui.painter()
                    .fill(stage_rect, 0.0, Color::black(0.54 * env));
            }
            MessageEffect::ShootingStar => {
                ui.painter().gradient(
                    stage_rect,
                    0.0,
                    Color::rgba(0.02, 0.04, 0.14, 0.54 * env),
                    Color::rgba(0.04, 0.07, 0.20, 0.36 * env),
                    vec2(0.0, 1.0),
                );
                // Twinkling ambient night-sky stars
                for i in 0..24u32 {
                    let sx = stage_rect.min.x + hash01(i * 17 + 1) * stage_rect.width();
                    let sy = stage_rect.min.y + hash01(i * 29 + 3) * stage_rect.height() * 0.78;
                    let twinkle = 0.35 + 0.65 * (t * (4.0 + hash01(i * 7) * 5.0) + i as f32).sin().abs();
                    let sz = 1.8 + hash01(i * 11) * 2.2;
                    ui.painter().fill(
                        Rect::from_center_size(vec2(sx, sy), Vec2::splat(sz)),
                        Corner::Capsule,
                        Color::white(0.75 * twinkle * env),
                    );
                }
            }
            MessageEffect::Celebration => {
                ui.painter().gradient(
                    stage_rect,
                    0.0,
                    Color::rgba(0.22, 0.14, 0.02, 0.22 * env),
                    Color::rgba(0.08, 0.04, 0.01, 0.08 * env),
                    vec2(0.0, 1.0),
                );
            }
            MessageEffect::Love => {
                ui.painter()
                    .fill(stage_rect, 0.0, Color::rgba(0.95, 0.16, 0.36, 0.10 * env));
            }
            _ => {}
        }
    }

    /// Paint foreground screen-effect particles on `Order::Content` so they refract under floating glass.
    pub fn paint_foreground(
        &mut self,
        ui: &mut Ui,
        stage_rect: Rect,
        origin_bubble: Option<Rect>,
        now_s: f64,
        tokens: &ThemeTokens,
    ) {
        if !self.is_active(now_s) {
            self.active = None;
            return;
        }
        if ui.ctx.theme.reduce_motion {
            return;
        }
        let Some((effect, started)) = self.active.clone() else {
            return;
        };

        let t = (now_s - started) as f32;
        let u = (t / EFFECT_DURATION_S as f32).clamp(0.0, 1.0);
        let env = effect_envelope(u);
        let origin = origin_bubble
            .map(|r| r.center())
            .unwrap_or_else(|| vec2(stage_rect.center().x, stage_rect.max.y - 120.0));

        match effect {
            MessageEffect::Confetti => Self::paint_confetti(ui, stage_rect, t, u),
            MessageEffect::Balloons => Self::paint_balloons(ui, stage_rect, t, u),
            MessageEffect::Fireworks => Self::paint_fireworks(ui, stage_rect, t, env),
            MessageEffect::Lasers => Self::paint_lasers(ui, stage_rect, origin, t, env),
            MessageEffect::Echo => Self::paint_echo(ui, stage_rect, origin_bubble, t, env, tokens),
            MessageEffect::Spotlight => Self::paint_spotlight(ui, stage_rect, origin, origin_bubble, t, env),
            MessageEffect::Love => Self::paint_love(ui, stage_rect, origin, t, u, env, tokens),
            MessageEffect::ShootingStar => Self::paint_shooting_star(ui, stage_rect, t, u, env),
            MessageEffect::Celebration => Self::paint_celebration(ui, stage_rect, t, u, env),
            _ => Self::paint_celebration(ui, stage_rect, t, u, env * 0.7),
        }

        if ui.ctx.input.focused {
            ui.ctx.request_repaint();
        } else {
            // Schedule a single expiry wakeup when unfocused so the effect clears cleanly
            // without burning 120 Hz GPU frames in the background.
            let rem = (EFFECT_DURATION_S - (now_s - started) + 0.02).clamp(0.02, EFFECT_DURATION_S);
            ui.ctx
                .request_repaint_after(Duration::from_secs_f64(rem));
        }
    }

    fn paint_confetti(ui: &mut Ui, stage: Rect, t: f32, u: f32) {
        const COLORS: [u32; 8] = [
            0xFF3B30, 0xFF9500, 0xFFCC00, 0x34C759, 0x5AC8FA, 0x007AFF, 0xAF52DE, 0xFF2D55,
        ];
        let fade = (1.0 - ((u - 0.76) / 0.24).clamp(0.0, 1.0)).clamp(0.0, 1.0);
        let w = stage.width().max(1.0);
        let h = stage.height().max(1.0);

        for i in 0..90u32 {
            let x0 = stage.min.x + hash01(i * 13 + 5) * w;
            let delay = hash01(i * 19 + 11) * 0.65;
            let local_t = (t - delay).max(0.0);
            if local_t <= 0.0 {
                continue;
            }
            let fall_speed = 190.0 + hash01(i * 23 + 7) * 240.0;
            // Gentle air drag softens downward acceleration after initial burst.
            let y = stage.min.y - 24.0 + local_t * fall_speed * (1.0 - 0.14 * local_t.min(2.0));
            if y > stage.max.y + 30.0 || y < stage.min.y - 36.0 {
                continue;
            }
            let sway_amp = 16.0 + hash01(i * 31 + 2) * 32.0;
            let sway_freq = 2.4 + hash01(i * 37 + 9) * 3.0;
            let phase = hash01(i * 41 + 17) * TAU;
            let x = x0 + (local_t * sway_freq + phase).sin() * sway_amp;

            let rw = 6.0 + hash01(i * 43 + 3) * 6.5;
            let rh_base = 10.0 + hash01(i * 47 + 8) * 8.0;
            let spin = (local_t * (5.0 + hash01(i * 53) * 6.0) + phase).cos().abs().max(0.22);
            let rh = (rh_base * spin).max(2.4);

            let color = Color::hex(COLORS[(i as usize) % COLORS.len()]).alpha(0.92 * fade);
            let rect = Rect::from_center_size(vec2(x, y), vec2(rw, rh));
            let _ = h;
            ui.painter().fill(rect, Corner::Radius(2.0), color);
        }
    }

    fn paint_balloons(ui: &mut Ui, stage: Rect, t: f32, u: f32) {
        const PALETTE: [(u32, u32); 6] = [
            (0xFF6482, 0xFF2D55),
            (0x5AC8FA, 0x007AFF),
            (0xFFD60A, 0xFF9500),
            (0x63E686, 0x28CD41),
            (0xDA8FFF, 0xAF52DE),
            (0xFF7B6B, 0xFF3B30),
        ];
        let fade = (1.0 - ((u - 0.80) / 0.20).clamp(0.0, 1.0)).clamp(0.0, 1.0);
        let w = stage.width().max(1.0);
        let h = stage.height().max(1.0);

        for i in 0..10u32 {
            let lane = (i as f32 + 0.5) / 10.0;
            let jitter_x = (hash01(i * 17 + 4) - 0.5) * 0.08;
            let base_x = stage.min.x + (lane + jitter_x).clamp(0.06, 0.94) * w;
            let delay = hash01(i * 29 + 1) * 0.45;
            let lt = (t - delay).max(0.0);
            let speed = (h + 240.0) / (2.1 + hash01(i * 31) * 0.7);
            let cy = stage.max.y + 70.0 - lt * speed;
            let cx = base_x + (lt * 2.2 + i as f32 * 1.1).sin() * 18.0;

            let bw = 48.0 + hash01(i * 13 + 2) * 20.0;
            let bh = bw * 1.24;
            let body = Rect::from_center_size(vec2(cx, cy), vec2(bw, bh));
            if !body.expand(80.0).intersects(&stage) {
                continue;
            }

            // Gently swaying balloon string
            let string_top = vec2(cx, body.max.y);
            let string_mid = vec2(cx + (lt * 3.0 + i as f32).sin() * 7.0, body.max.y + 28.0);
            let string_bot = vec2(cx - (lt * 2.6 + i as f32).cos() * 8.0, body.max.y + 58.0);
            let string_col = Color::gray(0.65).alpha(0.55 * fade);
            ui.painter().line(string_top, string_mid, 1.2, string_col);
            ui.painter().line(string_mid, string_bot, 1.2, string_col);

            // Glossy gradient oval balloon body
            let (top_hex, bot_hex) = PALETTE[(i as usize) % PALETTE.len()];
            ui.painter().gradient(
                body,
                Corner::Capsule,
                Color::hex(top_hex).alpha(0.92 * fade),
                Color::hex(bot_hex).alpha(0.92 * fade),
                vec2(0.0, 1.0),
            );
            // Soft specular highlight reflection on upper-left shoulder
            let shine = Rect::from_center_size(
                vec2(cx - bw * 0.20, cy - bh * 0.22),
                vec2(bw * 0.22, bh * 0.28),
            );
            ui.painter()
                .fill(shine, Corner::Capsule, Color::white(0.32 * fade));
        }
    }

    fn paint_fireworks(ui: &mut Ui, stage: Rect, t: f32, env: f32) {
        struct Burst {
            fx: f32,
            fy: f32,
            start: f32,
            color: u32,
            radius: f32,
        }
        const BURSTS: [Burst; 4] = [
            Burst { fx: 0.30, fy: 0.32, start: 0.12, color: 0xFFD60A, radius: 135.0 },
            Burst { fx: 0.72, fy: 0.28, start: 0.62, color: 0xFF375F, radius: 145.0 },
            Burst { fx: 0.50, fy: 0.48, start: 1.18, color: 0x5AC8FA, radius: 155.0 },
            Burst { fx: 0.34, fy: 0.56, start: 1.72, color: 0x30D158, radius: 125.0 },
        ];

        for (bi, b) in BURSTS.iter().enumerate() {
            let lt = t - b.start;
            if !(0.0..1.35).contains(&lt) {
                continue;
            }
            let p = (lt / 1.35).clamp(0.0, 1.0);
            let ease = 1.0 - (1.0 - p).powi(3);
            let alpha = (1.0 - p).powf(1.4) * env;
            let center = vec2(
                stage.min.x + stage.width() * b.fx,
                stage.min.y + stage.height() * b.fy + p * p * 26.0,
            );
            let base_col = Color::hex(b.color);

            // Soft core flash at detonation
            if p < 0.25 {
                let flash = (1.0 - p / 0.25) * env;
                let glow = Rect::from_center_size(center, Vec2::splat(44.0 * (0.5 + p * 3.0)));
                ui.painter()
                    .fill(glow, Corner::Capsule, Color::white(0.55 * flash));
            }

            // 18 radial spark rays + ember tips
            for ray in 0..18u32 {
                let seed = (bi as u32) * 100 + ray;
                let angle = (ray as f32 / 18.0) * TAU + (hash01(seed) - 0.5) * 0.18;
                let ray_r = b.radius * (0.72 + hash01(seed + 50) * 0.36);
                let dist = ray_r * ease;
                let tail_dist = (dist - 22.0 * (1.0 - p * 0.6)).max(0.0);
                let dir = vec2(angle.cos(), angle.sin());
                let from = center + dir * tail_dist;
                let to = center + dir * dist;

                ui.painter()
                    .line(from, to, 2.2 * (1.0 - p * 0.5), base_col.alpha(0.85 * alpha));
                let tip = Rect::from_center_size(to, Vec2::splat(4.2 * (1.0 - p * 0.4)));
                ui.painter()
                    .fill(tip, Corner::Capsule, Color::white(0.90 * alpha));
            }
        }
    }

    fn paint_lasers(ui: &mut Ui, stage: Rect, origin: Vec2, t: f32, env: f32) {
        const BEAM_COLORS: [u32; 5] = [0x00F5FF, 0x0A84FF, 0xBF5AF2, 0xFF2D55, 0x5AC8FA];
        let emitter = vec2(origin.x.clamp(stage.min.x + 60.0, stage.max.x - 60.0), origin.y);
        let reach = stage.width().hypot(stage.height()) * 1.1;

        for i in 0..14u32 {
            let spread = ((i as f32 / 13.0) - 0.5) * 2.1;
            let sweep = (t * (2.6 + (i % 3) as f32 * 0.7) + i as f32 * 0.65).sin() * 0.55;
            let angle = -PI * 0.5 + spread + sweep;
            let dir = vec2(angle.cos(), angle.sin());
            let target = emitter + dir * reach;
            let col = Color::hex(BEAM_COLORS[(i as usize) % BEAM_COLORS.len()]);
            let flicker = 0.72 + 0.28 * (t * 14.0 + i as f32 * 1.7).sin().abs();

            // Outer neon halo beam + crisp bright core
            ui.painter()
                .line(emitter, target, 9.0, col.alpha(0.22 * flicker * env));
            ui.painter()
                .line(emitter, target, 3.0, col.alpha(0.78 * flicker * env));
            ui.painter()
                .line(emitter, target, 1.2, Color::white(0.85 * flicker * env));
        }

        // Emitter flare glow
        let flare = Rect::from_center_size(emitter, Vec2::splat(46.0 + 10.0 * (t * 8.0).sin().abs()));
        ui.painter()
            .fill(flare, Corner::Capsule, Color::hex(0x5AC8FA).alpha(0.32 * env));
        let core = Rect::from_center_size(emitter, Vec2::splat(16.0));
        ui.painter()
            .fill(core, Corner::Capsule, Color::white(0.75 * env));
    }

    fn paint_echo(
        ui: &mut Ui,
        stage: Rect,
        origin_bubble: Option<Rect>,
        t: f32,
        env: f32,
        tokens: &ThemeTokens,
    ) {
        let base_sz = origin_bubble
            .map(|r| vec2(r.width().clamp(72.0, 180.0), r.height().clamp(30.0, 56.0)))
            .unwrap_or_else(|| vec2(118.0, 36.0));

        for i in 0..14u32 {
            let scale = 0.38 + hash01(i * 19 + 3) * 0.52;
            let sz = base_sz * scale;
            let cx_base = stage.min.x + (0.12 + hash01(i * 23 + 7) * 0.76) * stage.width();
            let cy_base = stage.min.y + (0.14 + hash01(i * 29 + 11) * 0.72) * stage.height();
            let fx = 1.4 + hash01(i * 31) * 1.6;
            let fy = 1.2 + hash01(i * 37) * 1.4;
            let ph = hash01(i * 41) * TAU;
            let cx = cx_base + (t * fx + ph).sin() * 44.0;
            let cy = cy_base + (t * fy + ph * 1.3).cos() * 34.0 - t * 14.0;
            let r = Rect::from_center_size(vec2(cx, cy), sz);
            let alpha = (0.28 + 0.42 * scale) * env;
            ui.painter().gradient(
                r,
                Corner::Radius(16.0 * scale),
                tokens.imessage_grad_top.alpha(alpha),
                tokens.imessage_grad_bottom.alpha(alpha),
                vec2(0.0, 1.0),
            );
            ui.painter().stroke(
                r,
                Corner::Radius(16.0 * scale),
                1.0,
                Color::white(0.28 * alpha),
            );
        }
    }

    fn paint_spotlight(
        ui: &mut Ui,
        stage: Rect,
        origin: Vec2,
        origin_bubble: Option<Rect>,
        t: f32,
        env: f32,
    ) {
        let focus_r = origin_bubble
            .map(|r| r.width().max(r.height()) * 0.72)
            .unwrap_or(110.0)
            .clamp(85.0, 210.0);
        let sway = (t * 2.2).sin() * 14.0;
        let target = vec2(origin.x + sway * (1.0 - (t / 1.8).clamp(0.0, 1.0)), origin.y);
        let lamp = vec2(stage.center().x, stage.min.y - 20.0);

        // Soft volumetric beam from top lamp to target bubble
        ui.painter()
            .line(lamp, target, focus_r * 1.35, Color::rgba(1.0, 0.97, 0.86, 0.08 * env));
        ui.painter()
            .line(lamp, target, focus_r * 0.75, Color::rgba(1.0, 0.98, 0.90, 0.10 * env));

        // Concentric soft feathered spotlight halo around target bubble
        for (mult, a) in [(1.55, 0.07), (1.20, 0.11), (0.92, 0.14)] {
            let halo = Rect::from_center_size(target, Vec2::splat(focus_r * 2.0 * mult));
            ui.painter()
                .fill(halo, Corner::Capsule, Color::rgba(1.0, 0.98, 0.90, a * env));
        }
        let rim = Rect::from_center_size(target, Vec2::splat(focus_r * 1.9));
        ui.painter()
            .stroke(rim, Corner::Capsule, 1.6, Color::white(0.32 * env));
    }

    fn paint_love(
        ui: &mut Ui,
        stage: Rect,
        origin: Vec2,
        t: f32,
        u: f32,
        env: f32,
        tokens: &ThemeTokens,
    ) {
        let rise = u.powf(0.85) * (stage.height() * 0.58 + 120.0);
        let sway = (t * 3.2).sin() * 24.0;
        let heart_pos = vec2(origin.x + sway, origin.y - rise + 40.0);
        let pulse = 1.0 + 0.08 * (t * 6.5).sin();
        let heart_sz = (116.0 * (0.45 + 0.55 * (t * 2.8).min(1.0)) * pulse).clamp(40.0, 140.0);

        // Soft luminous rose halo behind main heart
        let halo = Rect::from_center_size(heart_pos, Vec2::splat(heart_sz * 1.45));
        ui.painter().fill(
            halo,
            Corner::Capsule,
            tokens.tapback_heart_accent.alpha(0.24 * env),
        );
        paint_icon(
            ui,
            heart_pos,
            heart_sz,
            MsgIcon::TapbackHeart,
            tokens.tapback_heart_accent.alpha(0.95 * env),
        );

        // Floating companion mini-hearts & sparkles
        for i in 0..14u32 {
            let ang = hash01(i * 19 + 2) * TAU;
            let dist = 48.0 + hash01(i * 23 + 9) * 145.0 * u;
            let mini_pos = vec2(
                heart_pos.x + ang.cos() * dist,
                heart_pos.y + ang.sin() * dist * 0.7 - t * (16.0 + hash01(i * 31) * 28.0),
            );
            let mini_sz = 12.0 + hash01(i * 13 + 5) * 14.0;
            let col = if i % 2 == 0 {
                tokens.tapback_heart_accent.alpha(0.75 * env)
            } else {
                Color::hex(0xFF85A1).alpha(0.75 * env)
            };
            paint_icon(ui, mini_pos, mini_sz, MsgIcon::TapbackHeart, col);
        }
    }

    fn paint_shooting_star(ui: &mut Ui, stage: Rect, t: f32, u: f32, env: f32) {
        let travel = (u * 1.25).clamp(0.0, 1.0);
        let start = vec2(stage.min.x - 40.0, stage.min.y + stage.height() * 0.72);
        let end = vec2(stage.max.x + 60.0, stage.min.y + stage.height() * 0.16);
        let head = start.lerp(end, travel);
        let dir = (end - start).normalized();

        // Tapered multi-segment comet tail
        let tail_len = 220.0 * (1.0 - (u - 0.7).max(0.0) * 2.5).clamp(0.2, 1.0);
        for seg in 0..8u32 {
            let f0 = seg as f32 / 8.0;
            let f1 = (seg + 1) as f32 / 8.0;
            let p0 = head - dir * (f0 * tail_len);
            let p1 = head - dir * (f1 * tail_len);
            let thickness = (1.0 - f0) * 10.0 + 1.2;
            let a = (1.0 - f0).powi(2) * 0.85 * env;
            ui.painter()
                .line(p0, p1, thickness, Color::hex(0x7CC8FF).alpha(a * 0.55));
            ui.painter()
                .line(p0, p1, thickness * 0.45, Color::white(a));
        }

        // Bright star head + sparkling wake particles
        let glow = Rect::from_center_size(head, Vec2::splat(34.0));
        ui.painter()
            .fill(glow, Corner::Capsule, Color::hex(0xFFE680).alpha(0.38 * env));
        paint_icon(ui, head, 26.0, MsgIcon::Sparkles, Color::white(0.96 * env));

        for i in 0..20u32 {
            let back = hash01(i * 17 + 4) * tail_len * 1.15;
            let perp = vec2(-dir.y, dir.x);
            let lateral = (hash01(i * 29 + 9) - 0.5) * 44.0 * (back / tail_len.max(1.0));
            let sp = head - dir * back + perp * lateral + vec2(0.0, (t * 8.0 + i as f32).sin() * 3.0);
            let sz = 2.4 + hash01(i * 11) * 3.6;
            let twinkle = 0.4 + 0.6 * (t * 10.0 + i as f32).sin().abs();
            ui.painter().fill(
                Rect::from_center_size(sp, Vec2::splat(sz)),
                Corner::Capsule,
                Color::hex(0xFFF3B0).alpha(0.85 * twinkle * env),
            );
        }
    }

    fn paint_celebration(ui: &mut Ui, stage: Rect, t: f32, u: f32, env: f32) {
        let emitter = vec2(stage.max.x - 24.0, stage.min.y + 24.0);
        const GOLD_COLORS: [u32; 4] = [0xFFD60A, 0xFF9F0A, 0xFFF3B0, 0xFFCC00];

        for i in 0..76u32 {
            let delay = hash01(i * 13 + 7) * 0.55;
            let lt = (t - delay).max(0.0);
            if lt <= 0.0 {
                continue;
            }
            // Fan downward-left from top-right corner
            let ang = PI * 0.52 + hash01(i * 19 + 3) * (PI * 0.46);
            let speed = 180.0 + hash01(i * 23 + 11) * 380.0;
            let gravity = 140.0 * lt * lt;
            let pos = vec2(
                emitter.x + ang.cos() * speed * lt,
                emitter.y + ang.sin() * speed * lt + gravity,
            );
            if !stage.expand(24.0).contains(pos) {
                continue;
            }
            let twinkle = 0.45 + 0.55 * (t * 12.0 + i as f32 * 1.9).sin().abs();
            let sz = 3.0 + hash01(i * 31 + 5) * 5.2;
            let col = Color::hex(GOLD_COLORS[(i as usize) % GOLD_COLORS.len()])
                .alpha(0.92 * twinkle * env);

            if i % 4 == 0 {
                let tail = pos - vec2(ang.cos(), ang.sin()) * (14.0 * (1.0 - u * 0.4));
                ui.painter().line(tail, pos, 2.0, col.alpha(0.65 * env));
            }
            ui.painter()
                .fill(Rect::from_center_size(pos, Vec2::splat(sz)), Corner::Capsule, col);
        }
    }

    /// Paint bubble-scoped expressive overlays (`InvisibleInk` shimmer/brush, `Slam` dust, `Loud` pulse, `Gentle` bloom).
    pub fn paint_bubble_effect_overlay(
        &mut self,
        ui: &mut Ui,
        bubble_rect: Rect,
        effect: &MessageEffect,
        elapsed_s: f32,
        pointer: Option<Vec2>,
        tokens: &ThemeTokens,
    ) {
        let reduce_motion = ui.ctx.theme.reduce_motion;
        match effect {
            MessageEffect::InvisibleInk => {
                let reveal_radius = 56.0f32;
                let pointer_near = pointer.filter(|p| bubble_rect.expand(reveal_radius).contains(*p));

                // Soft frosted particle veil hiding the underlying text until brushed.
                let veil_alpha = if pointer_near.is_some() { 0.42 } else { 0.84 };
                let veil_color = if tokens.dark {
                    Color::hex(0x2E3138).alpha(veil_alpha)
                } else {
                    Color::hex(0xD8DAE2).alpha(veil_alpha)
                };
                ui.painter()
                    .fill(bubble_rect, Corner::Radius(18.0), veil_color);

                let t = if reduce_motion { 0.0 } else { elapsed_s };
                let w = bubble_rect.width().max(1.0);
                let h = bubble_rect.height().max(1.0);
                for i in 0..64u32 {
                    let fx = 0.06 + hash01(i * 17 + 3) * 0.88;
                    let fy = 0.10 + hash01(i * 29 + 7) * 0.80;
                    let ph = hash01(i * 41 + 11) * TAU;
                    let drift = vec2(
                        (t * 2.1 + ph).sin() * 2.4,
                        (t * 1.7 + ph * 1.3).cos() * 2.0,
                    );
                    let mut p = vec2(bubble_rect.min.x + fx * w, bubble_rect.min.y + fy * h) + drift;
                    let mut alpha = (0.38 + 0.56 * (t * 3.4 + ph).sin().abs()).clamp(0.0, 1.0);

                    if let Some(ptr) = pointer_near {
                        let delta = p - ptr;
                        let dist = delta.length();
                        if dist < reveal_radius {
                            let k = (1.0 - dist / reveal_radius).clamp(0.0, 1.0);
                            let push = if dist > 0.5 {
                                delta / dist
                            } else {
                                vec2(ph.cos(), ph.sin())
                            };
                            p += push * (k * 26.0);
                            alpha *= (1.0 - k * 1.25).max(0.0);
                        }
                    }

                    if alpha <= 0.02 || !bubble_rect.contains(p) {
                        continue;
                    }
                    let sz = 2.4 + hash01(i * 53 + 1) * 2.2;
                    let dot_col = if i % 3 == 0 {
                        Color::white(0.92 * alpha)
                    } else if tokens.dark {
                        Color::hex(0x98A2B3).alpha(0.75 * alpha)
                    } else {
                        Color::hex(0x6E7685).alpha(0.65 * alpha)
                    };
                    ui.painter().fill(
                        Rect::from_center_size(p, Vec2::splat(sz)),
                        Corner::Capsule,
                        dot_col,
                    );
                }

                if let Some(ptr) = pointer_near
                    && bubble_rect.expand(14.0).contains(ptr)
                {
                    let ring = Rect::from_center_size(ptr, Vec2::splat(reveal_radius * 1.1));
                    ui.painter()
                        .stroke(ring, Corner::Capsule, 1.0, Color::white(0.24));
                }

                // Zero-idle power gate: particles are static at `elapsed_s == 0.0` (and pointer
                // motion itself drives brushing frames). Only pace a 30fps shimmer timer during an
                // active replay while visible and focused.
                if !reduce_motion
                    && ui.ctx.input.focused
                    && bubble_rect.intersects(&ui.clip)
                    && (0.001..3.0).contains(&elapsed_s)
                {
                    ui.ctx.request_repaint_after(Duration::from_millis(33));
                }
            }
            MessageEffect::Slam => {
                if reduce_motion || !ui.ctx.input.focused || !(0.08..0.80).contains(&elapsed_s) {
                    return;
                }
                let p = ((elapsed_s - 0.08) / 0.72).clamp(0.0, 1.0);
                let ease = 1.0 - (1.0 - p).powi(3);
                let alpha = (1.0 - p).powi(2);

                // Expanding shockwave ring around impacted bubble
                let wave = bubble_rect.expand(ease * 22.0);
                ui.painter().stroke(
                    wave,
                    Corner::Radius(18.0 + ease * 8.0),
                    2.2 * (1.0 - p * 0.6),
                    tokens.imessage_blue_solid.alpha(0.35 * alpha),
                );

                // 12 radial impact dust puffs
                let center = bubble_rect.center();
                let rx = bubble_rect.width() * 0.52;
                let ry = bubble_rect.height() * 0.52;
                for i in 0..12u32 {
                    let ang = (i as f32 / 12.0) * TAU + 0.18;
                    let start = vec2(center.x + ang.cos() * rx, center.y + ang.sin() * ry);
                    let pos = start + vec2(ang.cos(), ang.sin()) * (ease * 28.0);
                    let diam = 5.0 + (1.0 - p) * 6.0;
                    let dust_col = if tokens.dark {
                        Color::white(0.32 * alpha)
                    } else {
                        Color::gray(0.55).alpha(0.38 * alpha)
                    };
                    ui.painter().fill(
                        Rect::from_center_size(pos, Vec2::splat(diam)),
                        Corner::Capsule,
                        dust_col,
                    );
                }
                if ui.ctx.input.focused && bubble_rect.intersects(&ui.clip) {
                    ui.ctx.request_repaint();
                }
            }
            MessageEffect::Loud => {
                if reduce_motion || !ui.ctx.input.focused || !(0.0..0.85).contains(&elapsed_s) {
                    return;
                }
                let p = (elapsed_s / 0.85).clamp(0.0, 1.0);
                for ring_idx in 0..2 {
                    let rp = (p - ring_idx as f32 * 0.16).clamp(0.0, 1.0);
                    if rp <= 0.0 || rp >= 1.0 {
                        continue;
                    }
                    let grow = rp * 26.0;
                    let alpha = (1.0 - rp).powi(2) * 0.42;
                    ui.painter().stroke(
                        bubble_rect.expand(grow),
                        Corner::Radius(18.0 + grow * 0.35),
                        2.0 * (1.0 - rp * 0.5),
                        tokens.imessage_blue_solid.alpha(alpha),
                    );
                }
                if ui.ctx.input.focused && bubble_rect.intersects(&ui.clip) {
                    ui.ctx.request_repaint();
                }
            }
            MessageEffect::Gentle => {
                if reduce_motion || !ui.ctx.input.focused || !(0.0..1.15).contains(&elapsed_s) {
                    return;
                }
                let p = (elapsed_s / 1.15).clamp(0.0, 1.0);
                let halo_alpha = (p * PI).sin() * 0.24;
                let glow = bubble_rect.expand(4.0 + p * 10.0);
                ui.painter().stroke(
                    glow,
                    Corner::Radius(20.0 + p * 4.0),
                    3.0,
                    tokens.imessage_grad_top.alpha(halo_alpha),
                );
                if ui.ctx.input.focused && bubble_rect.intersects(&ui.clip) {
                    ui.ctx.request_repaint();
                }
            }
            _ => {}
        }
    }
}
