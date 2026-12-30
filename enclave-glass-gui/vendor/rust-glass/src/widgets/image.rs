//! Image widget.

use crate::color::Color;
use crate::context::{Response, Sense};
use crate::geometry::{Rect, Vec2, rect};
use crate::material::Corner;
use crate::paint::ImageId;
use crate::ui::{Ui, Widget};

/// An image added with [`Context::add_image`](crate::Context::add_image) or
/// [`Context::add_streaming_image`](crate::Context::add_streaming_image).
pub struct Image {
    id: ImageId,
    size: Vec2,
    corner: Corner,
    uv: Rect,
}

impl Image {
    /// Creates an image widget of `size` points.
    pub fn new(id: ImageId, size: Vec2) -> Self {
        Self { id, size, corner: Corner::Radius(0.0), uv: rect(0.0, 0.0, 1.0, 1.0) }
    }
    /// Rounds the corners.
    pub fn corner(mut self, corner: impl Into<Corner>) -> Self {
        self.corner = corner.into();
        self
    }
    /// Sets the texture UV rectangle (0 to 1 on both axes). Inverted axes
    /// (for example `Rect { min: vec2(1.0, 0.0), max: vec2(0.0, 1.0) }`)
    /// mirror the image horizontally or vertically.
    pub fn uv(mut self, uv: Rect) -> Self {
        self.uv = uv;
        self
    }
}

impl Widget for Image {
    fn ui(self, ui: &mut Ui) -> Response {
        let r = ui.allocate_response(self.size, Sense::Hover);
        ui.painter().image(r.rect, self.corner, self.id, self.uv, Color::WHITE);
        r
    }
}

impl Ui<'_> {
    /// Adds an image added with [`Context::add_image`](crate::Context::add_image).
    pub fn image(&mut self, id: ImageId, size: Vec2, corner: impl Into<Corner>) -> Response {
        self.add(Image::new(id, size).corner(corner))
    }
}
