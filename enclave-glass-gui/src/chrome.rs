//! Window controls of the frameless window: the traffic lights in the header of the sidebar,
//! dragging by the title strip, and resizing by the borders.

use enclave_glass_host::{DecodedEnclScene, EnclDrawCmd};
use rust_glass::context::Cursor;
use rust_glass::prelude::{vec2, Color, Context, Corner, Id, Order, Rect, Vec2};
use rust_glass::ResizeEdge;

use crate::compositor_glass::to_rect;

/// Height of the strip at the top that moves the window.
pub const TITLE_STRIP_H_PT: f32 = 52.0;
/// Width of the border that resizes the window.
const RESIZE_BORDER_PT: f32 = 6.0;
/// Length of a corner along each border.
const RESIZE_CORNER_PT: f32 = 16.0;

const LIGHT_Y_PT: f32 = 26.0;
const LIGHT_DIAMETER_PT: f32 = 12.0;
/// A little more than the circle, and still less than half the distance to the next one.
const LIGHT_HIT_RADIUS_PT: f32 = 8.0;
/// The glyphs show while the pointer is in this area around the three lights.
const CLUSTER_PAD_PT: f32 = 4.0;

/// Pointer movement that turns a press on the title strip into a drag.
const DRAG_THRESHOLD_PT: f32 = 4.0;
/// Panels up to this height are buttons and fields, taller ones are bars and panes.
const CONTROL_MAX_H_PT: f32 = 44.0;
/// Panels at or above this layer are menus and sheets.
const POPOVER_LAYER_Z: u32 = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrafficLight {
    Close,
    Minimize,
    Zoom,
}

impl TrafficLight {
    pub const ALL: [Self; 3] = [Self::Close, Self::Minimize, Self::Zoom];

    pub fn center(self) -> Vec2 {
        let x = match self {
            Self::Close => 20.0,
            Self::Minimize => 40.0,
            Self::Zoom => 60.0,
        };
        vec2(x, LIGHT_Y_PT)
    }

    /// Fill, ring and glyph while the window is in use.
    fn colors(self) -> (Color, Color, Color) {
        let (fill, ring, glyph) = match self {
            Self::Close => (0xFF5F57, 0xE0443E, 0x4D0000),
            Self::Minimize => (0xFEBC2E, 0xD89E24, 0x634000),
            Self::Zoom => (0x28C840, 0x1AAB29, 0x004B0D),
        };
        (Color::hex(fill), Color::hex(ring), Color::hex(glyph).alpha(0.85))
    }

    pub fn hit(p: Vec2) -> Option<Self> {
        Self::ALL.into_iter().find(|l| (p - l.center()).length() <= LIGHT_HIT_RADIUS_PT)
    }
}

/// The area that shows the glyphs of all three lights.
fn cluster_rect() -> Rect {
    let first = TrafficLight::Close.center();
    let last = TrafficLight::Zoom.center();
    Rect { min: first, max: last }.expand(LIGHT_DIAMETER_PT * 0.5 + CLUSTER_PAD_PT)
}

/// The border or corner of a window of `size` under `p`.
pub fn resize_edge(p: Vec2, size: Vec2) -> Option<ResizeEdge> {
    if p.x < 0.0 || p.y < 0.0 || p.x > size.x || p.y > size.y {
        return None;
    }
    let near = |v: f32, len: f32, reach: f32| (v < reach, v > len - reach);
    let (l, r) = near(p.x, size.x, RESIZE_BORDER_PT);
    let (t, b) = near(p.y, size.y, RESIZE_BORDER_PT);
    if !(l || r || t || b) {
        return None;
    }
    // On a border, the last part before the corner resizes both ways.
    let (cl, cr) = near(p.x, size.x, RESIZE_CORNER_PT);
    let (ct, cb) = near(p.y, size.y, RESIZE_CORNER_PT);
    Some(match (cl, cr, ct, cb) {
        (true, _, true, _) => ResizeEdge::TopLeft,
        (_, true, true, _) => ResizeEdge::TopRight,
        (true, _, _, true) => ResizeEdge::BottomLeft,
        (_, true, _, true) => ResizeEdge::BottomRight,
        _ if l => ResizeEdge::Left,
        _ if r => ResizeEdge::Right,
        _ if t => ResizeEdge::Top,
        _ => ResizeEdge::Bottom,
    })
}

fn edge_cursor(edge: ResizeEdge) -> Cursor {
    match edge {
        ResizeEdge::Left | ResizeEdge::Right => Cursor::ResizeHorizontal,
        ResizeEdge::Top | ResizeEdge::Bottom => Cursor::ResizeVertical,
        ResizeEdge::TopLeft | ResizeEdge::BottomRight => Cursor::ResizeNwSe,
        ResizeEdge::TopRight | ResizeEdge::BottomLeft => Cursor::ResizeNeSw,
    }
}

/// Whether `p` is on a button, a field, a menu or a sheet of `scene`, where a press must not move
/// the window. The scene has no list of controls, so they are told by their shape.
pub fn is_control(scene: &DecodedEnclScene, p: Vec2) -> bool {
    let mut clips: Vec<Rect> = Vec::new();
    let mut control = false;
    for cmd in &scene.commands {
        match cmd {
            EnclDrawCmd::PushClip { rect, .. } => {
                let r = to_rect(*rect);
                clips.push(clips.last().map_or(r, |c| c.intersect(r)));
                continue;
            }
            EnclDrawCmd::PopClip => {
                clips.pop();
                continue;
            }
            _ => {}
        }
        if clips.last().is_some_and(|c| !c.contains(p)) {
            continue;
        }
        match cmd {
            EnclDrawCmd::GlassPanel(panel) if to_rect(panel.rect).contains(p) => {
                // A bar or pane hides the messages that scroll behind it.
                control = panel.layer_z >= POPOVER_LAYER_Z || panel.rect.h <= CONTROL_MAX_H_PT;
            }
            EnclDrawCmd::FlatPanel { rect, layer_z, .. } if to_rect(*rect).contains(p) => {
                control = *layer_z >= POPOVER_LAYER_Z || rect.h <= CONTROL_MAX_H_PT;
            }
            EnclDrawCmd::Icon { cx, cy, size, .. } => {
                let side = size.max(20.0);
                control |= Rect::from_center_size(vec2(*cx, *cy), vec2(side, side)).contains(p);
            }
            EnclDrawCmd::Image { rect, .. } | EnclDrawCmd::AudioSource { rect, .. } => {
                control |= to_rect(*rect).contains(p);
            }
            _ => {}
        }
    }
    control
}

/// What the window has to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChromeCommand {
    Close,
    Minimize,
    ToggleMaximize,
    Move,
    Resize(ResizeEdge),
}

/// Pointer and window state of one frame.
#[derive(Clone, Copy, Debug, Default)]
pub struct ChromeInput {
    pub pointer: Option<Vec2>,
    pub pressed: bool,
    pub released: bool,
    pub down: bool,
    pub double_clicked: bool,
    pub size: Vec2,
    /// The window floats: neither maximized nor full screen.
    pub resizable: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChromeOutcome {
    pub command: Option<ChromeCommand>,
    /// The press belongs to the window controls and must not reach the UI.
    pub captured: bool,
    pub cursor: Option<Cursor>,
}

/// State of the window controls between frames.
#[derive(Debug, Default)]
pub struct WindowChrome {
    held: Option<TrafficLight>,
    /// Where the button went down on the title strip.
    drag_from: Option<Vec2>,
    hover: Option<TrafficLight>,
    cluster_hover: bool,
}

impl WindowChrome {
    /// `is_control` tells whether a point of the title strip belongs to a widget.
    pub fn update(&mut self, input: ChromeInput, is_control: impl Fn(Vec2) -> bool) -> ChromeOutcome {
        let mut out = ChromeOutcome::default();
        let p = input.pointer;
        self.hover = p.and_then(TrafficLight::hit);
        self.cluster_hover = p.is_some_and(|p| cluster_rect().contains(p)) || self.held.is_some();
        let edge = p.filter(|_| input.resizable && self.hover.is_none()).and_then(|p| resize_edge(p, input.size));
        if !input.down || input.pressed {
            out.cursor = edge.map(edge_cursor);
        }

        if input.pressed {
            self.held = None;
            self.drag_from = None;
            if let Some(light) = self.hover {
                self.held = Some(light);
                out.captured = true;
            } else if let Some(edge) = edge {
                out.command = Some(ChromeCommand::Resize(edge));
                out.captured = true;
            } else if let Some(p) = p.filter(|p| p.y >= 0.0 && p.y < TITLE_STRIP_H_PT && !is_control(*p)) {
                if input.double_clicked {
                    out.command = Some(ChromeCommand::ToggleMaximize);
                    out.captured = true;
                } else {
                    // The UI still gets the press, for example to close a menu.
                    self.drag_from = Some(p);
                }
            }
            return out;
        }
        if input.released || !input.down {
            self.drag_from = None;
            // Like on macOS, moving off the button before the release cancels.
            if let Some(light) = self.held.take() {
                if input.released && self.hover == Some(light) {
                    out.command = Some(match light {
                        TrafficLight::Close => ChromeCommand::Close,
                        TrafficLight::Minimize => ChromeCommand::Minimize,
                        TrafficLight::Zoom => ChromeCommand::ToggleMaximize,
                    });
                }
            }
            return out;
        }
        if let (Some(from), Some(p)) = (self.drag_from, p) {
            if (p - from).length() >= DRAG_THRESHOLD_PT {
                self.drag_from = None;
                out.command = Some(ChromeCommand::Move);
            }
        }
        out
    }

    /// Paints the three lights over the scene.
    pub fn draw(&self, ctx: &mut Context, dark: bool, focused: bool, maximized: bool) {
        let layer = ctx.layer(Id::new("encl_window_controls"), Order::Bar);
        let screen = ctx.screen;
        let mut p = ctx.painter(layer, screen);
        let ink = if dark { Color::WHITE } else { Color::BLACK };
        for light in TrafficLight::ALL {
            let (mut fill, mut ring, glyph) = light.colors();
            // The colors come back while the pointer is on the lights of an unused window.
            if !focused && !self.cluster_hover {
                fill = ink.alpha(if dark { 0.18 } else { 0.14 });
                ring = ink.alpha(if dark { 0.24 } else { 0.18 });
            }
            let held = self.held == Some(light) && self.hover == Some(light);
            if held || (self.held.is_none() && self.hover == Some(light)) {
                let k = if held { 0.80 } else { 0.92 };
                fill = Color::rgba(fill.r * k, fill.g * k, fill.b * k, fill.a);
            }
            let c = light.center();
            let circle = Rect::from_center_size(c, vec2(LIGHT_DIAMETER_PT, LIGHT_DIAMETER_PT));
            let round = Corner::Circular(LIGHT_DIAMETER_PT * 0.5);
            p.fill(circle, round, fill);
            p.stroke(circle, round, 0.75, ring);
            if !self.cluster_hover {
                continue;
            }
            const ARM: f32 = 2.4;
            const WIDTH: f32 = 1.15;
            let mut stroke = |a: Vec2, b: Vec2| p.line(c + a, c + b, WIDTH, glyph);
            match light {
                TrafficLight::Close => {
                    let d = ARM * 0.8;
                    stroke(vec2(-d, -d), vec2(d, d));
                    stroke(vec2(d, -d), vec2(-d, d));
                }
                TrafficLight::Minimize => stroke(vec2(-ARM, 0.0), vec2(ARM, 0.0)),
                TrafficLight::Zoom => {
                    stroke(vec2(-ARM, 0.0), vec2(ARM, 0.0));
                    // Restoring a maximized window makes it smaller.
                    if !maximized {
                        stroke(vec2(0.0, -ARM), vec2(0.0, ARM));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compositor_glass::tests::{backdrop, panel, scene};
    use enclave_glass_host::{EnclIcon, RectF32};
    use crate::gpu_test::GpuTest;
    use rust_glass::prelude::{App, FrameInfo};

    const SIZE: Vec2 = vec2(1280.0, 800.0);

    fn at(x: f32, y: f32) -> ChromeInput {
        ChromeInput { pointer: Some(vec2(x, y)), size: SIZE, resizable: true, ..ChromeInput::default() }
    }

    fn press(x: f32, y: f32) -> ChromeInput {
        ChromeInput { pressed: true, down: true, ..at(x, y) }
    }

    fn release(x: f32, y: f32) -> ChromeInput {
        ChromeInput { released: true, ..at(x, y) }
    }

    fn drag(x: f32, y: f32) -> ChromeInput {
        ChromeInput { down: true, ..at(x, y) }
    }

    #[test]
    fn lights_are_where_macos_puts_them_and_do_not_overlap() {
        for (light, x) in TrafficLight::ALL.into_iter().zip([20.0, 40.0, 60.0]) {
            assert_eq!(light.center(), vec2(x, 26.0));
            assert_eq!(TrafficLight::hit(vec2(x, 26.0)), Some(light));
            assert_eq!(TrafficLight::hit(vec2(x + 5.9, 26.0)), Some(light));
            assert_eq!(TrafficLight::hit(vec2(x, 20.1)), Some(light));
            assert_eq!(TrafficLight::hit(vec2(x + 6.5, 32.5)), None, "outside the circle, inside its box");
        }
        assert_eq!(TrafficLight::hit(vec2(30.0, 26.0)), None);
        assert_eq!(TrafficLight::hit(vec2(20.0, 40.0)), None);
        assert!(cluster_rect().contains(vec2(30.0, 26.0)), "the gap between two lights shows the glyphs");
        assert!(!cluster_rect().contains(vec2(90.0, 26.0)));
    }

    #[test]
    fn a_light_acts_on_release_over_the_same_light() {
        let mut c = WindowChrome::default();
        for (x, cmd) in [
            (20.0, ChromeCommand::Close),
            (40.0, ChromeCommand::Minimize),
            (60.0, ChromeCommand::ToggleMaximize),
        ] {
            let out = c.update(press(x, 26.0), |_| false);
            assert_eq!(out, ChromeOutcome { captured: true, ..ChromeOutcome::default() });
            assert_eq!(c.update(release(x, 27.0), |_| false).command, Some(cmd));
            assert_eq!(c.update(release(x, 27.0), |_| false).command, None);
        }
        // Moved off, or onto another light, before the release.
        c.update(press(20.0, 26.0), |_| false);
        assert_eq!(c.update(drag(200.0, 26.0), |_| false).command, None, "a held light does not move the window");
        assert_eq!(c.update(release(40.0, 26.0), |_| false).command, None);
    }

    #[test]
    fn title_strip_moves_after_a_few_points_and_double_click_zooms() {
        let mut c = WindowChrome::default();
        let out = c.update(press(500.0, 20.0), |_| false);
        assert!(!out.captured && out.command.is_none(), "a plain press reaches the UI");
        assert_eq!(c.update(drag(502.0, 21.0), |_| false).command, None);
        assert_eq!(c.update(drag(505.0, 21.0), |_| false).command, Some(ChromeCommand::Move));
        assert_eq!(c.update(drag(540.0, 21.0), |_| false).command, None, "asked once");

        let double = ChromeInput { double_clicked: true, ..press(500.0, 20.0) };
        let out = c.update(double, |_| false);
        assert_eq!((out.command, out.captured), (Some(ChromeCommand::ToggleMaximize), true));

        // On a widget, or below the strip, neither happens.
        assert_eq!(c.update(double, |_| true), ChromeOutcome::default());
        c.update(press(500.0, 20.0), |_| true);
        assert_eq!(c.update(drag(560.0, 20.0), |_| true).command, None);
        assert_eq!(c.update(ChromeInput { double_clicked: true, ..press(500.0, 52.0) }, |_| false).command, None);
        c.update(press(500.0, 60.0), |_| false);
        assert_eq!(c.update(drag(500.0, 20.0), |_| false).command, None);
    }

    #[test]
    fn borders_and_corners_resize_a_floating_window() {
        let cases = [
            (vec2(2.0, 400.0), Some(ResizeEdge::Left)),
            (vec2(1277.0, 400.0), Some(ResizeEdge::Right)),
            (vec2(600.0, 5.9), Some(ResizeEdge::Top)),
            (vec2(600.0, 798.0), Some(ResizeEdge::Bottom)),
            (vec2(1.0, 1.0), Some(ResizeEdge::TopLeft)),
            (vec2(12.0, 3.0), Some(ResizeEdge::TopLeft)),
            (vec2(1279.0, 10.0), Some(ResizeEdge::TopRight)),
            (vec2(3.0, 790.0), Some(ResizeEdge::BottomLeft)),
            (vec2(1270.0, 797.0), Some(ResizeEdge::BottomRight)),
            (vec2(6.5, 400.0), None),
            (vec2(10.0, 10.0), None),
            (vec2(-1.0, 400.0), None),
        ];
        for (p, want) in cases {
            assert_eq!(resize_edge(p, SIZE), want, "{p:?}");
        }
        for light in TrafficLight::ALL {
            assert_eq!(resize_edge(light.center(), SIZE), None);
        }

        let mut c = WindowChrome::default();
        assert_eq!(c.update(at(2.0, 400.0), |_| false).cursor, Some(Cursor::ResizeHorizontal));
        assert_eq!(c.update(at(1.0, 1.0), |_| false).cursor, Some(Cursor::ResizeNwSe));
        let out = c.update(press(2.0, 400.0), |_| false);
        assert_eq!((out.command, out.captured), (Some(ChromeCommand::Resize(ResizeEdge::Left)), true));
        // A maximized window has no borders, and its top edge still moves it.
        let maximized = ChromeInput { resizable: false, ..press(600.0, 1.0) };
        assert_eq!(c.update(maximized, |_| false), ChromeOutcome::default());
        assert_eq!(c.drag_from, Some(vec2(600.0, 1.0)));
    }

    #[test]
    fn controls_in_the_title_strip_are_told_from_bars_and_scrolled_messages() {
        let button = EnclDrawCmd::FlatPanel {
            rect: RectF32 { x: 264.0, y: 20.0, w: 32.0, h: 32.0 },
            corner_radius: 16.0,
            fill_rgba8: 0xFFFF_FF20,
            stroke_rgba8: 0,
            stroke_width: 0.0,
            layer_z: 2,
        };
        let icon = |cx: f32, cy: f32| EnclDrawCmd::Icon { cx, cy, size: 17.0, icon: EnclIcon::Search, color_rgba8: !0 };
        let mut commands = vec![
            backdrop(1280.0, 800.0),
            icon(600.0, 30.0), // in a message, scrolled behind the header
            EnclDrawCmd::GlassPanel(panel(8.0, 8.0, 300.0, 784.0, 1)),
            button,
            EnclDrawCmd::GlassPanel(panel(316.0, 8.0, 900.0, 58.0, 3)),
            icon(1180.0, 37.0),
        ];
        let s = scene(commands.clone());
        assert!(is_control(&s, vec2(280.0, 36.0)), "button");
        assert!(is_control(&s, vec2(1180.0, 37.0)), "icon");
        assert!(!is_control(&s, vec2(150.0, 30.0)), "sidebar header");
        assert!(!is_control(&s, vec2(600.0, 30.0)), "header over a message");
        assert!(!is_control(&s, vec2(700.0, 30.0)), "header");
        commands.push(EnclDrawCmd::GlassPanel(panel(500.0, 20.0, 300.0, 400.0, 7)));
        assert!(is_control(&scene(commands), vec2(700.0, 30.0)), "menu over the header");
    }

    struct Lights(WindowChrome, bool);

    impl App for Lights {
        fn update(&mut self, ctx: &mut Context, _: &FrameInfo) {
            self.0.draw(ctx, true, self.1, false);
        }
    }

    #[test]
    fn lights_are_drawn_gray_without_focus_and_with_glyphs_under_the_pointer() {
        let mut h = GpuTest::new(160, 104, 2.0);
        h.ctx.clear_color = Color::BLACK;
        let mut pixel = |app: &mut Lights, x: f32, y: f32| {
            h.step(app, 1.0 / 60.0, &[]);
            let i = ((y * 2.0) as usize * 160 + (x * 2.0) as usize) * 4;
            let px = h.pixels();
            [px[i], px[i + 1], px[i + 2]]
        };
        let close = |a: [u8; 3], b: [u8; 3]| a.iter().zip(b).all(|(a, b)| a.abs_diff(b) <= 3);

        let mut app = Lights(WindowChrome::default(), true);
        assert!(close(pixel(&mut app, 20.0, 26.0), [0xFF, 0x5F, 0x57]));
        assert!(close(pixel(&mut app, 40.0, 26.0), [0xFE, 0xBC, 0x2E]));
        assert!(close(pixel(&mut app, 60.0, 26.0), [0x28, 0xC8, 0x40]));
        assert!(close(pixel(&mut app, 30.0, 26.0), [0, 0, 0]), "nothing between the lights");

        app.1 = false;
        let gray = pixel(&mut app, 20.0, 26.0);
        assert!(gray[0].abs_diff(gray[2]) <= 2 && gray[0] < 0x60, "{gray:?}");

        app.1 = true;
        app.0.cluster_hover = true;
        assert!(pixel(&mut app, 20.0, 26.0)[0] < 0xB0, "the glyph is dark");
        assert!(pixel(&mut app, 60.0, 24.5)[1] < 0x90, "a plus");
        assert!(close(pixel(&mut app, 40.0, 23.5), [0xFE, 0xBC, 0x2E]), "a minus");
    }
}
