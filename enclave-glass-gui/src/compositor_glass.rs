//! Liquid Glass drawn by the compositor, through the `libglass` shared memory protocol.
//!
//! The `libglass` plugins for Hyprland and KDE Plasma 6 blur and refract the desktop behind
//! regions a window publishes. Only panes with nothing but the backdrop of the window behind them
//! can use it: the sidebar and the docked details pane. Everything that floats over the
//! conversation keeps the glass of `rust-glass`, which refracts the content of the window.
//!
//! When `enclave-ui-client` knows about the plugin it makes the backdrop itself see-through. The
//! whole window then lies on one large region, so that no part of the desktop is seen sharp, and
//! the panes are regions on top of it.
//!
//! Regions are written only when they change. Without a plugin, or with
//! `ENCLAVE_DISABLE_LIBGLASS=1`, no pane is taken and the window looks as it does without this
//! module.

use std::sync::Arc;

use enclave_glass_host::{DecodedEnclScene, EnclDrawCmd, RectF32, RustGlassCorner};
use libglass::{GlassBridge, GlassRegion, Material, FLAG_EDGE_EXPAND, FLAG_NO_RIM};
use rust_glass::prelude::{vec2, Rect};

/// Set to `1` to keep the glass of the window.
pub const DISABLE_ENV: &str = "ENCLAVE_DISABLE_LIBGLASS";

/// Panes published at once. The protocol has 64 regions for all windows together.
pub const MAX_PANES: usize = 4;

/// Region ids of this process, "EN" in the upper half.
const SURFACE_ID_BASE: u32 = 0x454E_0000;

/// Glass at or above this layer floats over the scrim or the conversation.
const FLOATING_LAYER_Z: u32 = 5;
const MIN_PANE_W_PT: f32 = 160.0;
/// Part of the window height a docked pane covers at least.
const MIN_PANE_H_FRACTION: f32 = 0.6;

/// The region reaches this far under the opaque part of the window, so the two outlines, which
/// round their corners a little differently, never leave a gap.
const REGION_BLEED_PT: f32 = 1.0;

/// Part of its tint that a pane keeps on top of the region of the window, which has one already.
const TINT_OVER_BASE: f32 = 0.25;

/// A `GlassPanel` command that the compositor can draw.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GlassPane {
    /// Index of the command in the scene.
    pub index: usize,
    pub rect: RectF32,
    pub radius: f32,
}

/// Reasons not to use the compositor that hold for the whole process.
fn disabled_by(env: Option<&str>) -> bool {
    env.is_some_and(|v| !matches!(v.trim(), "" | "0" | "false" | "no"))
}

pub fn to_rect(r: RectF32) -> Rect {
    Rect::from_min_size(vec2(r.x, r.y), vec2(r.w.max(0.0), r.h.max(0.0)))
}

/// Everything a command may paint. `None` for commands that paint nothing.
fn painted_area(cmd: &EnclDrawCmd) -> Option<Rect> {
    let turned = |r: RectF32, deg: f32| {
        let r = to_rect(r);
        if deg == 0.0 { r } else { r.expand(r.width().max(r.height()) * 0.5) }
    };
    Some(match cmd {
        EnclDrawCmd::BackdropGradient { .. } | EnclDrawCmd::PushClip { .. } | EnclDrawCmd::PopClip => return None,
        EnclDrawCmd::GlassPanel(p) => to_rect(p.rect),
        EnclDrawCmd::FlatPanel { rect, .. }
        | EnclDrawCmd::MessageBubble { rect, .. }
        | EnclDrawCmd::AudioCard { rect, .. }
        | EnclDrawCmd::AudioSource { rect, .. }
        | EnclDrawCmd::PollCard { rect, .. }
        | EnclDrawCmd::Avatar { rect, .. }
        | EnclDrawCmd::TapbackBadge { rect, .. }
        | EnclDrawCmd::Scrim { rect, .. } => to_rect(*rect),
        EnclDrawCmd::PhotoCard { rect, rotation_deg, .. }
        | EnclDrawCmd::Artwork { rect, rotation_deg, .. }
        | EnclDrawCmd::Image { rect, rotation_deg, .. } => turned(*rect, *rotation_deg),
        EnclDrawCmd::DividerLine { x0, y0, x1, y1, thickness, .. } => {
            Rect { min: vec2(x0.min(*x1), y0.min(*y1)), max: vec2(x0.max(*x1), y0.max(*y1)) }.expand(thickness * 0.5)
        }
        EnclDrawCmd::TextRun { x, y, max_w, font_pt, .. } => {
            Rect::from_min_size(vec2(*x, *y), vec2(max_w.max(1.0), font_pt * 1.6))
        }
        EnclDrawCmd::StyledText { x, y, box_w, font_pt, .. } => {
            Rect::from_min_size(vec2(*x, *y), vec2(box_w.max(1.0), font_pt * 1.6))
        }
        EnclDrawCmd::Icon { cx, cy, size, .. } => Rect::from_center_size(vec2(*cx, *cy), vec2(*size, *size)),
    })
}

/// Whether the first thing in `scene` is a backdrop that lets the desktop through.
fn has_see_through_backdrop(scene: &DecodedEnclScene) -> bool {
    scene.header.tahoe_glass
        && matches!(scene.commands.first(), Some(EnclDrawCmd::BackdropGradient { top_rgba8, bottom_rgba8, .. })
            if top_rgba8 & 0xFF < 0xFF || bottom_rgba8 & 0xFF < 0xFF)
}

/// What the compositor draws, or is asked to draw, for a scene.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct GlassLayout {
    /// The whole window lies on glass.
    pub base: bool,
    pub panes: Vec<GlassPane>,
}

impl GlassLayout {
    pub fn of(scene: &DecodedEnclScene) -> Self {
        Self { base: has_see_through_backdrop(scene), panes: docked_panes(scene) }
    }
}

/// Panes of `scene` with nothing but the backdrop behind them, in drawing order.
fn docked_panes(scene: &DecodedEnclScene) -> Vec<GlassPane> {
    let mut panes: Vec<GlassPane> = Vec::new();
    if !scene.header.tahoe_glass {
        return panes;
    }
    let min_h = scene.header.viewport_h_tenths as f32 / 10.0 * MIN_PANE_H_FRACTION;
    for (index, cmd) in scene.commands.iter().enumerate() {
        let EnclDrawCmd::GlassPanel(p) = cmd else { continue };
        let sub = p.to_rust_glass_submission(scene.header.dark);
        // Glass that does not refract is the solid sheet of reduced transparency.
        let docked = p.layer_z < FLOATING_LAYER_Z
            && p.refraction >= 0.5
            && !matches!(sub.corner, RustGlassCorner::Capsule)
            && p.rect.w >= MIN_PANE_W_PT
            && p.rect.h >= min_h;
        if docked && panes.len() < MAX_PANES && !covers_content(scene, index, to_rect(p.rect)) {
            panes.push(GlassPane { index, rect: p.rect, radius: p.corner_radius });
        }
    }
    panes
}

/// Whether a command before `index` shows inside `pane`.
fn covers_content(scene: &DecodedEnclScene, index: usize, pane: Rect) -> bool {
    let inner = pane.shrink(REGION_BLEED_PT);
    let mut clips: Vec<Rect> = Vec::new();
    for cmd in &scene.commands[..index] {
        match cmd {
            EnclDrawCmd::PushClip { rect, .. } => {
                let r = to_rect(*rect);
                clips.push(clips.last().map_or(r, |c| c.intersect(r)));
            }
            EnclDrawCmd::PopClip => {
                clips.pop();
            }
            _ => {
                if let Some(mut area) = painted_area(cmd) {
                    if let Some(c) = clips.last() {
                        area = area.intersect(*c);
                    }
                    if area.is_positive() && area.intersects(&inner) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// What was published for a region. Equal values are not written again.
#[derive(Clone, Copy, Debug, PartialEq)]
struct PaneRegion {
    window: [f32; 2],
    rect: [f32; 4],
    /// Negative for the corners the compositor gives the window.
    radius: f32,
    light: bool,
    kind: RegionKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RegionKind {
    Base,
    Pane,
    PaneOverBase,
}

impl PaneRegion {
    fn base(window: [f32; 2], light: bool) -> Self {
        Self { window, rect: [0.0, 0.0, window[0], window[1]], radius: -1.0, light, kind: RegionKind::Base }
    }

    fn pane(window: [f32; 2], pane: &GlassPane, light: bool, over_base: bool) -> Self {
        let r = to_rect(pane.rect).expand(REGION_BLEED_PT);
        Self {
            window,
            rect: [r.min.x, r.min.y, r.width(), r.height()],
            radius: pane.radius + REGION_BLEED_PT,
            light,
            kind: if over_base { RegionKind::PaneOverBase } else { RegionKind::Pane },
        }
    }

    fn glass(self) -> GlassRegion {
        let [x, y, w, h] = self.rect;
        let material = if self.kind == RegionKind::Base { Material::Window } else { Material::Sidebar };
        let mut region = GlassRegion::preset(material, self.light)
            .with_window_size(self.window[0], self.window[1])
            .with_rect(x, y, w, h)
            .with_radius(self.radius);
        // A floating pane, not one flush with the window edge. The window draws the rim itself.
        region.flags = (region.flags & !FLAG_EDGE_EXPAND) | FLAG_NO_RIM;
        if self.kind == RegionKind::PaneOverBase {
            region.tint[3] *= TINT_OVER_BASE;
        }
        region
    }
}

/// The part of [`GlassBridge`] used here.
pub trait RegionSink {
    fn alive(&self) -> bool;
    fn alloc(&self, id: u32) -> Option<usize>;
    fn update(&self, slot: usize, id: u32, region: &GlassRegion);
    fn clear(&self, slot: usize);
}

impl RegionSink for GlassBridge {
    fn alive(&self) -> bool {
        self.is_plugin_alive()
    }
    fn alloc(&self, id: u32) -> Option<usize> {
        self.alloc_slot(id)
    }
    fn update(&self, slot: usize, id: u32, region: &GlassRegion) {
        self.update_slot(slot, id, region);
    }
    fn clear(&self, slot: usize) {
        self.clear_slot(slot);
    }
}

/// Publishes the docked panes of one window.
pub struct CompositorGlass<S: RegionSink = GlassBridge> {
    sink: Option<Arc<S>>,
    /// The region of the window, then the panes. Regions are drawn in the order of their slots.
    slots: [Option<(usize, PaneRegion)>; MAX_PANES + 1],
}

impl CompositorGlass<GlassBridge> {
    /// Connects to the plugin. The plugin may be loaded later, or never.
    pub fn open() -> Self {
        let off = disabled_by(std::env::var(DISABLE_ENV).ok().as_deref())
            || std::env::var_os("WAYLAND_DISPLAY").is_none_or(|v| v.is_empty());
        Self::with_sink(if off { None } else { GlassBridge::open().map(Arc::new) })
    }

    /// Never uses the compositor, for windows that are not on a screen.
    pub fn off() -> Self {
        Self::with_sink(None)
    }
}

impl<S: RegionSink> CompositorGlass<S> {
    fn with_sink(sink: Option<Arc<S>>) -> Self {
        Self { sink, slots: [None; MAX_PANES + 1] }
    }

    /// The window may get compositor glass at some point.
    pub fn possible(&self) -> bool {
        self.sink.is_some()
    }

    /// The plugin is loaded now. Two atomic reads, so it is fine to ask every frame.
    pub fn alive(&self) -> bool {
        self.sink.as_ref().is_some_and(|s| s.alive())
    }

    /// A handle to ask for [`Self::alive`] from another thread.
    pub fn sink(&self) -> Option<Arc<S>> {
        self.sink.clone()
    }

    /// Publishes the regions of a window of `window` points and withdraws all others. Returns what
    /// the compositor draws; the window draws the rest itself.
    pub fn sync(&mut self, window: [f32; 2], wanted: &GlassLayout, light: bool) -> GlassLayout {
        let Some(sink) = self.sink.clone().filter(|s| s.alive()) else {
            self.clear();
            return GlassLayout::default();
        };
        if wanted.base != self.slots[0].is_some() {
            // The region of the window must come before the panes.
            self.clear();
        }
        let mut drawn = GlassLayout::default();
        if wanted.base {
            drawn.base = self.publish(&sink, 0, Some(PaneRegion::base(window, light)));
        }
        let base_slot = self.slots[0].map(|(slot, _)| slot);
        for i in 0..MAX_PANES {
            let pane = wanted.panes.get(i);
            let region = pane.map(|p| PaneRegion::pane(window, p, light, drawn.base));
            let mut published = self.publish(&sink, i + 1, region);
            if let (Some(base), Some((slot, _))) = (base_slot, self.slots[i + 1]) {
                if slot < base {
                    // Other programs left a gap in front. The window's region would cover this one.
                    self.publish(&sink, i + 1, None);
                    published = false;
                }
            }
            // On the region of the window a pane is glass either way.
            if let Some(pane) = pane.filter(|_| published || drawn.base) {
                drawn.panes.push(*pane);
            }
        }
        drawn
    }

    /// Brings one region up to date. Returns whether it is published.
    fn publish(&mut self, sink: &Arc<S>, i: usize, region: Option<PaneRegion>) -> bool {
        let current = &mut self.slots[i];
        let Some(region) = region else {
            if let Some((slot, _)) = current.take() {
                sink.clear(slot);
            }
            return false;
        };
        if current.is_none_or(|(_, published)| published != region) {
            let id = SURFACE_ID_BASE + i as u32;
            let Some(slot) = current.map(|(slot, _)| slot).or_else(|| sink.alloc(id)) else {
                return false;
            };
            sink.update(slot, id, &region.glass());
            *current = Some((slot, region));
        }
        true
    }

    /// Withdraws every region.
    pub fn clear(&mut self) {
        if let Some(sink) = &self.sink {
            for (slot, _) in self.slots.iter_mut().filter_map(Option::take) {
                sink.clear(slot);
            }
        }
    }
}

impl<S: RegionSink> Drop for CompositorGlass<S> {
    fn drop(&mut self) {
        self.clear();
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use enclave_glass_host::{EnclHeader, GlassPanelCmd, ENCL_SCHEMA_VERSION, FLAG_DARK, FLAG_TAHOE_GLASS};
    use std::sync::Mutex;

    pub(crate) fn panel(x: f32, y: f32, w: f32, h: f32, layer_z: u32) -> GlassPanelCmd {
        GlassPanelCmd {
            rect: RectF32 { x, y, w, h },
            corner_radius: 20.0,
            corner_power: 2.83,
            refraction: 17.0,
            depth: 13.0,
            dispersion: 0.1,
            blur_radius: 4.2,
            saturation: 1.45,
            rim_strength: 0.75,
            shadow_opacity: 0.16,
            tint_rgba8: 0x1622_3840,
            layer_z,
        }
    }

    pub(crate) fn scene(commands: Vec<EnclDrawCmd>) -> DecodedEnclScene {
        DecodedEnclScene {
            header: EnclHeader {
                version: ENCL_SCHEMA_VERSION,
                flags: FLAG_DARK | FLAG_TAHOE_GLASS,
                dark: true,
                tahoe_glass: true,
                viewport_w_tenths: 12800,
                viewport_h_tenths: 8000,
                glass_pass_count: 0,
                command_count: commands.len() as u32,
            },
            commands,
        }
    }

    pub(crate) fn backdrop(w: f32, h: f32) -> EnclDrawCmd {
        EnclDrawCmd::BackdropGradient {
            rect: RectF32 { x: 0.0, y: 0.0, w, h },
            top_rgba8: 0x0E1B_38FF,
            bottom_rgba8: 0x0910_20FF,
        }
    }

    fn bubble(x: f32, w: f32) -> EnclDrawCmd {
        EnclDrawCmd::PollCard {
            rect: RectF32 { x, y: 200.0, w, h: 80.0 },
            option_count: 2,
            total_votes: 0,
            fill_rgba8: 0x2020_20FF,
            accent_rgba8: 0x0A84_FFFF,
        }
    }

    #[test]
    fn only_docked_panes_over_the_plain_backdrop_are_taken() {
        let capsule = GlassPanelCmd { corner_power: 2.18, ..panel(316.0, 8.0, 600.0, 58.0, 3) };
        let s = scene(vec![
            backdrop(1280.0, 800.0),
            bubble(320.0, 400.0),
            EnclDrawCmd::GlassPanel(panel(8.0, 8.0, 300.0, 784.0, 1)), // sidebar
            EnclDrawCmd::GlassPanel(capsule),
            EnclDrawCmd::GlassPanel(panel(932.0, 8.0, 340.0, 784.0, 4)), // details
            EnclDrawCmd::GlassPanel(panel(400.0, 100.0, 480.0, 600.0, 6)), // sheet
        ]);
        let panes = docked_panes(&s);
        assert_eq!(panes.iter().map(|p| p.index).collect::<Vec<_>>(), [2, 4]);
        assert_eq!(panes[0].rect, RectF32 { x: 8.0, y: 8.0, w: 300.0, h: 784.0 });
        assert_eq!(panes[0].radius, 20.0);

        let flat = DecodedEnclScene { header: EnclHeader { tahoe_glass: false, ..s.header }, ..s };
        assert!(docked_panes(&flat).is_empty());
    }

    #[test]
    fn a_pane_over_content_or_without_transparency_stays_in_the_window() {
        let pane = || EnclDrawCmd::GlassPanel(panel(8.0, 8.0, 300.0, 784.0, 1));
        // Compact window: the list slides over the conversation.
        assert!(docked_panes(&scene(vec![backdrop(1280.0, 800.0), bubble(100.0, 80.0), pane()])).is_empty());
        // The same content, clipped away from the pane, is not behind it.
        let clip = EnclDrawCmd::PushClip {
            rect: RectF32 { x: 312.0, y: 0.0, w: 900.0, h: 800.0 },
            feather_top: 0.0,
            feather_bottom: 0.0,
        };
        let clipped = vec![backdrop(1280.0, 800.0), clip, bubble(100.0, 400.0), EnclDrawCmd::PopClip, pane()];
        assert_eq!(docked_panes(&scene(clipped)).len(), 1);
        // Reduced transparency.
        let solid = GlassPanelCmd { refraction: 0.0, ..panel(8.0, 8.0, 300.0, 784.0, 1) };
        assert!(docked_panes(&scene(vec![EnclDrawCmd::GlassPanel(solid)])).is_empty());
    }

    #[derive(Default)]
    struct FakeSink {
        alive: Mutex<bool>,
        log: Mutex<Vec<String>>,
        full: bool,
        /// The first region lands behind the others.
        gap: bool,
    }

    fn only(panes: &[GlassPane]) -> GlassLayout {
        GlassLayout { base: false, panes: panes.to_vec() }
    }

    impl FakeSink {
        fn take(&self) -> Vec<String> {
            std::mem::take(&mut *self.log.lock().unwrap())
        }
    }

    impl RegionSink for FakeSink {
        fn alive(&self) -> bool {
            *self.alive.lock().unwrap()
        }
        fn alloc(&self, id: u32) -> Option<usize> {
            let n = (id - SURFACE_ID_BASE) as usize;
            (!self.full).then_some(if self.gap && n > 0 { n } else { n + 9 })
        }
        fn update(&self, slot: usize, _id: u32, r: &GlassRegion) {
            self.log.lock().unwrap().push(format!("{slot}: {} {} {} {}", r.x, r.y, r.w, r.h));
        }
        fn clear(&self, slot: usize) {
            self.log.lock().unwrap().push(format!("{slot}: clear"));
        }
    }

    #[test]
    fn regions_are_written_only_when_they_change() {
        let sink = Arc::new(FakeSink { alive: Mutex::new(true), ..FakeSink::default() });
        let mut glass = CompositorGlass::with_sink(Some(Arc::clone(&sink)));
        let left = GlassPane { index: 1, rect: RectF32 { x: 8.0, y: 8.0, w: 300.0, h: 784.0 }, radius: 20.0 };
        let right = GlassPane { index: 9, rect: RectF32 { x: 932.0, ..left.rect }, radius: 20.0 };
        let win = [1280.0, 800.0];

        assert_eq!(glass.sync(win, &only(&[left, right]), false), only(&[left, right]));
        assert_eq!(sink.take(), ["10: 7 7 302 786", "11: 931 7 302 786"]);
        // The same layout again, also when the commands moved in the list.
        for index in [1, 5, 7] {
            assert_eq!(glass.sync(win, &only(&[GlassPane { index, ..left }, right]), false).panes.len(), 2);
        }
        assert!(sink.take().is_empty());
        // A closed pane is withdrawn, the other is not touched.
        glass.sync(win, &only(&[left]), false);
        assert_eq!(sink.take(), ["11: clear"]);
        // A resize and a change of theme are written.
        glass.sync([1300.0, 800.0], &only(&[left]), false);
        glass.sync([1300.0, 800.0], &only(&[left]), true);
        assert_eq!(sink.take().len(), 2);
        // The plugin is unloaded, and loaded again.
        *sink.alive.lock().unwrap() = false;
        assert!(!glass.alive());
        assert!(glass.sync(win, &only(&[left]), true).panes.is_empty());
        assert_eq!(sink.take(), ["10: clear"]);
        assert!(glass.sync(win, &only(&[left]), true).panes.is_empty());
        assert!(sink.take().is_empty());
        *sink.alive.lock().unwrap() = true;
        assert_eq!(glass.sync(win, &only(&[left]), true).panes.len(), 1);
        assert_eq!(sink.take().len(), 1);
        drop(glass);
        assert_eq!(sink.take(), ["10: clear"]);
    }

    #[test]
    fn a_see_through_window_lies_on_one_region_below_its_panes() {
        let clear = EnclDrawCmd::BackdropGradient {
            rect: RectF32 { x: 318.0, y: 0.0, w: 962.0, h: 800.0 },
            top_rgba8: 0x0E1B_3894,
            bottom_rgba8: 0x0910_2094,
        };
        let sidebar = EnclDrawCmd::GlassPanel(panel(8.0, 8.0, 300.0, 784.0, 1));
        let see_through = GlassLayout::of(&scene(vec![clear, sidebar.clone()]));
        assert!(see_through.base && see_through.panes.len() == 1);
        let opaque = GlassLayout::of(&scene(vec![backdrop(1280.0, 800.0), sidebar]));
        assert!(!opaque.base && opaque.panes.len() == 1);

        let win = [1280.0, 800.0];
        let sink = Arc::new(FakeSink { alive: Mutex::new(true), ..FakeSink::default() });
        let mut glass = CompositorGlass::with_sink(Some(Arc::clone(&sink)));
        glass.sync(win, &opaque, false);
        assert_eq!(sink.take(), ["10: 7 7 302 786"]);
        assert_eq!(glass.sync(win, &see_through, false), see_through);
        assert_eq!(sink.take(), ["10: clear", "9: 0 0 1280 800", "10: 7 7 302 786"]);
        glass.sync(win, &see_through, false);
        assert!(sink.take().is_empty());

        // A pane that would be drawn below the window's region is not published.
        let sink = Arc::new(FakeSink { alive: Mutex::new(true), gap: true, ..FakeSink::default() });
        let mut glass = CompositorGlass::with_sink(Some(Arc::clone(&sink)));
        assert_eq!(glass.sync(win, &see_through, false), see_through, "it still lies on glass");
        assert_eq!(sink.take(), ["9: 0 0 1280 800", "1: 7 7 302 786", "1: clear"]);

        let base = PaneRegion::base(win, false).glass();
        assert_eq!((base.x, base.y, base.w, base.h, base.radii), (0.0, 0.0, 1280.0, 800.0, [-1.0; 4]));
        let alone = PaneRegion::pane(win, &see_through.panes[0], false, false).glass();
        let over = PaneRegion::pane(win, &see_through.panes[0], false, true).glass();
        assert!(over.tint[3] < alone.tint[3] * 0.5, "not tinted twice");
    }

    #[test]
    fn without_a_free_region_or_a_plugin_the_window_draws_the_glass() {
        let sink = Arc::new(FakeSink { alive: Mutex::new(true), full: true, ..FakeSink::default() });
        let mut glass = CompositorGlass::with_sink(Some(Arc::clone(&sink)));
        let pane = GlassPane { index: 0, rect: RectF32 { x: 8.0, y: 8.0, w: 300.0, h: 784.0 }, radius: 20.0 };
        assert!(glass.sync([1280.0, 800.0], &only(&[pane]), false).panes.is_empty());
        assert!(sink.take().is_empty());

        let mut off = CompositorGlass::off();
        assert!(!off.possible() && !off.alive());
        assert!(off.sync([1280.0, 800.0], &only(&[pane]), false).panes.is_empty());
    }

    #[test]
    fn the_disable_switch_accepts_the_usual_values() {
        for on in ["1", "true", "yes"] {
            assert!(disabled_by(Some(on)));
        }
        for off in [None, Some(""), Some("0"), Some("false")] {
            assert!(!disabled_by(off));
        }
    }

    #[test]
    fn region_matches_the_pane_and_leaves_the_rim_to_the_window() {
        let pane = GlassPane { index: 0, rect: RectF32 { x: 8.0, y: 8.0, w: 300.0, h: 784.0 }, radius: 20.0 };
        let r = PaneRegion::pane([1280.0, 800.0], &pane, true, false).glass();
        assert_eq!((r.win_w, r.win_h), (1280.0, 800.0));
        assert_eq!((r.x, r.y, r.w, r.h), (7.0, 7.0, 302.0, 786.0));
        assert_eq!(r.radii, [21.0; 4]);
        assert_ne!(r.flags & FLAG_NO_RIM, 0);
        assert_eq!(r.flags & FLAG_EDGE_EXPAND, 0);
        assert_ne!(r.flags & libglass::FLAG_LIGHT, 0);
        assert_ne!(r.flags & libglass::FLAG_ACTIVE, 0);
    }
}
