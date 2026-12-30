#![forbid(unsafe_code)]

//! Safe Rust byte-for-byte decoder and `rust-glass` Vulkan submission contract
//! validator for Enclave `"ENCL"` v1 binary display lists emitted by
//! `enclave-blood/ui-client/src/scene.blood`.

use std::fmt;

/// 4-byte little-endian magic (`"ENCL"` = `0x4C43_4E45`).
pub const ENCL_MAGIC_U32: u32 = 0x4C43_4E45;

/// Binary display-list schema version matching `SCENE_SCHEMA_VERSION`.
pub const ENCL_SCHEMA_VERSION: u16 = 1;

/// Fixed byte length of the `"ENCL"` v1 header.
pub const ENCL_HEADER_BYTES: usize = 24;

/// Flag bit 0: dark appearance (`rust_glass::Glass::darkness = 1.0`).
pub const FLAG_DARK: u16 = 1 << 0;

/// Flag bit 1: Tahoe Liquid Glass mode (`0` = Native Flat Breeze, strictly 0 glass passes).
pub const FLAG_TAHOE_GLASS: u16 = 1 << 1;

pub const OP_BACKDROP_GRADIENT: u8 = 1;
pub const OP_GLASS_PANEL: u8 = 2;
pub const OP_FLAT_PANEL: u8 = 3;
pub const OP_MESSAGE_BUBBLE: u8 = 4;
pub const OP_PHOTO_CARD: u8 = 5;
pub const OP_AUDIO_CARD: u8 = 6;
pub const OP_POLL_CARD: u8 = 7;
pub const OP_AVATAR: u8 = 8;
pub const OP_TAPBACK_BADGE: u8 = 9;
pub const OP_SCRIM: u8 = 10;
pub const OP_DIVIDER_LINE: u8 = 11;
pub const OP_TEXT_RUN: u8 = 12;
/// Push a scissor rectangle with optional soft top/bottom edges.
pub const OP_PUSH_CLIP: u8 = 13;
/// Pop the innermost scissor rectangle pushed by [`OP_PUSH_CLIP`].
pub const OP_POP_CLIP: u8 = 14;
/// Tinted vector icon from the fixed [`EnclIcon`] table.
pub const OP_ICON: u8 = 15;
/// Single-line text with explicit weight, alignment, ellipsis, and caret.
pub const OP_STYLED_TEXT: u8 = 16;
/// Procedural demo artwork drawn over a photo card (never decodes external image data).
pub const OP_ARTWORK: u8 = 17;
/// Picture file from one of the host's own folders, drawn over the placeholder below it.
pub const OP_IMAGE: u8 = 18;
/// Audio message attachment metadata bound to a previously emitted AudioCard rectangle.
pub const OP_AUDIO_SOURCE: u8 = 19;

/// Hard upper bound on command count to bound allocation fail-closed on malformed inputs.
pub const MAX_COMMANDS: usize = 262_144;

/// Hard upper bound on an `"ENCL"` display-list file read by the host CLI (16 MiB).
pub const MAX_ENCL_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum viewport dimension in tenths of a logical point (`16384.0 pt`, matching 16K GPU limits).
pub const MAX_VIEWPORT_TENTHS: u32 = 163_840;

/// Maximum `OP_GLASS_PANEL` passes allowed in a single display list frame.
pub const MAX_GLASS_PASSES: u32 = 64;

/// Maximum absolute logical coordinate (`[-65536.0, 65536.0] pt`).
pub const MAX_COORD_PT: f32 = 65_536.0;

/// Maximum logical rectangle/text extent (`65536.0 pt`).
pub const MAX_DIM_PT: f32 = 65_536.0;

/// Maximum corner radius (`4096.0 pt`).
pub const MAX_RADIUS_PT: f32 = 4_096.0;

/// Bounded superellipse exponent range for Liquid Glass corners.
pub const MIN_CORNER_POWER: f32 = 0.5;
pub const MAX_CORNER_POWER: f32 = 16.0;

/// Maximum blur, refraction, depth, stroke, dash, or divider extent (`256.0 pt`).
pub const MAX_OPTICAL_EXTENT_PT: f32 = 256.0;

/// Maximum optical multiplier (dispersion, saturation, rim strength).
pub const MAX_OPTICAL_FACTOR: f32 = 10.0;

/// Maximum absolute photo card rotation in degrees.
pub const MAX_ROTATION_DEG: f32 = 3_600.0;

/// Bounded font point size for `OP_TEXT_RUN`.
pub const MIN_FONT_PT: f32 = 1.0;
pub const MAX_FONT_PT: f32 = 512.0;

/// Minimum strictly positive extent/dash/dimension (`0.001 pt`) rejecting zero and subnormal floats.
pub const MIN_POSITIVE_PT: f32 = 1e-3;

/// Bounded widget primitive counts.
pub const MAX_AUDIO_BARS: u16 = 256;
pub const MAX_POLL_OPTIONS: u16 = 64;
pub const MAX_POLL_VOTES: u32 = 10_000_000;
pub const MAX_TAPBACK_COUNT: u16 = 10_000;

/// Maximum nesting depth of [`OP_PUSH_CLIP`].
pub const MAX_CLIP_DEPTH: usize = 16;

/// Number of procedural artwork styles accepted by [`OP_ARTWORK`].
pub const ARTWORK_STYLE_COUNT: u8 = 4;

/// Longest file name accepted by [`OP_IMAGE`], the limit of common file systems.
pub const MAX_IMAGE_NAME_BYTES: usize = 255;

/// Fail-closed decode & contract validation errors for `"ENCL"` v1 display lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    InputTooLarge { actual: usize, max: u64 },
    TruncatedHeader { actual: usize },
    InvalidMagic { actual: u32 },
    UnsupportedVersion { actual: u16 },
    UnknownHeaderFlags { flags: u16 },
    InvalidViewport { w_tenths: u32, h_tenths: u32 },
    TooManyCommands { count: u32 },
    TooManyGlassPasses { count: u32 },
    UnexpectedEof { command_index: usize, offset: usize },
    UnknownOpcode { opcode: u8, command_index: usize, offset: usize },
    NonFiniteFloat { field: &'static str, command_index: usize },
    OutOfRange { field: &'static str, command_index: usize },
    InvalidFlagBits { field: &'static str, value: u8, command_index: usize },
    InvalidUtf8Text { command_index: usize },
    UnsafeTextControl { command_index: usize },
    UnsafeFileName { command_index: usize },
    TrailingBytes { remaining: usize },
    GlassPassCountMismatch { header: u32, actual: u32 },
    FlatModeContainsGlass { glass_pass_count: u32 },
    UnknownIcon { icon: u16, command_index: usize },
    ClipStackOverflow { command_index: usize },
    ClipStackUnderflow { command_index: usize },
    UnbalancedClipStack { open: usize },
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputTooLarge { actual, max } => {
                write!(f, "ENCL input size {actual} bytes exceeds maximum {max} bytes")
            }
            Self::TruncatedHeader { actual } => {
                write!(f, "truncated ENCL header: expected {ENCL_HEADER_BYTES} bytes, got {actual}")
            }
            Self::InvalidMagic { actual } => {
                write!(f, "invalid ENCL magic: expected 0x{ENCL_MAGIC_U32:08X}, got 0x{actual:08X}")
            }
            Self::UnsupportedVersion { actual } => {
                write!(f, "unsupported ENCL version: expected {ENCL_SCHEMA_VERSION}, got {actual}")
            }
            Self::UnknownHeaderFlags { flags } => {
                write!(f, "unknown reserved ENCL header flag bits: 0x{flags:04X}")
            }
            Self::InvalidViewport { w_tenths, h_tenths } => {
                write!(f, "invalid ENCL viewport dimensions: {w_tenths}x{h_tenths} tenths")
            }
            Self::TooManyCommands { count } => {
                write!(f, "command count {count} exceeds maximum {MAX_COMMANDS}")
            }
            Self::TooManyGlassPasses { count } => {
                write!(f, "glass pass count {count} exceeds maximum {MAX_GLASS_PASSES}")
            }
            Self::UnexpectedEof { command_index, offset } => {
                write!(f, "unexpected EOF while decoding command #{command_index} at byte {offset}")
            }
            Self::UnknownOpcode { opcode, command_index, offset } => {
                write!(f, "unknown opcode {opcode} at command #{command_index} (byte {offset})")
            }
            Self::NonFiniteFloat { field, command_index } => {
                write!(f, "non-finite f32 in '{field}' at command #{command_index}")
            }
            Self::OutOfRange { field, command_index } => {
                write!(f, "out-of-range value in '{field}' at command #{command_index}")
            }
            Self::InvalidFlagBits { field, value, command_index } => {
                write!(f, "invalid flag bits 0x{value:02X} in '{field}' at command #{command_index}")
            }
            Self::InvalidUtf8Text { command_index } => {
                write!(f, "invalid UTF-8 text run at command #{command_index}")
            }
            Self::UnsafeFileName { command_index } => {
                write!(f, "image command {command_index} does not name a plain file")
            }
            Self::UnsafeTextControl { command_index } => {
                write!(f, "unsafe control or BiDi character in text run at command #{command_index}")
            }
            Self::TrailingBytes { remaining } => {
                write!(f, "{remaining} trailing unconsumed byte(s) after command stream")
            }
            Self::GlassPassCountMismatch { header, actual } => {
                write!(f, "header glass_pass_count={header} does not match actual OP_GLASS_PANEL count={actual}")
            }
            Self::FlatModeContainsGlass { glass_pass_count } => {
                write!(f, "Native Flat mode (FLAG_TAHOE_GLASS=0) must have 0 glass passes, got {glass_pass_count}")
            }
            Self::UnknownIcon { icon, command_index } => {
                write!(f, "unknown icon id {icon} at command #{command_index}")
            }
            Self::ClipStackOverflow { command_index } => {
                write!(f, "clip stack deeper than {MAX_CLIP_DEPTH} at command #{command_index}")
            }
            Self::ClipStackUnderflow { command_index } => {
                write!(f, "clip pop without a matching push at command #{command_index}")
            }
            Self::UnbalancedClipStack { open } => {
                write!(f, "{open} clip rectangle(s) left open at end of command stream")
            }
        }
    }
}

impl std::error::Error for DecodeError {}

/// Axis-aligned rectangle in logical points matching `ui-client/src/types.blood::Rect`
/// and `rust_glass::Rect`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RectF32 {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

/// Decoded 24-byte `"ENCL"` v1 binary header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnclHeader {
    pub version: u16,
    pub flags: u16,
    pub dark: bool,
    pub tahoe_glass: bool,
    pub viewport_w_tenths: u32,
    pub viewport_h_tenths: u32,
    pub glass_pass_count: u32,
    pub command_count: u32,
}

/// Decoded `OP_GLASS_PANEL` (opcode 2) payload (60 bytes after opcode).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GlassPanelCmd {
    pub rect: RectF32,
    pub corner_radius: f32,
    pub corner_power: f32,
    pub refraction: f32,
    pub depth: f32,
    pub dispersion: f32,
    pub blur_radius: f32,
    pub saturation: f32,
    pub rim_strength: f32,
    pub shadow_opacity: f32,
    pub tint_rgba8: u32,
    pub layer_z: u32,
}

/// `rust_glass::Corner` discriminant inferred from `(corner_radius, corner_power)`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RustGlassCorner {
    /// Continuous Tahoe superellipse corner (`corner_power ≈ 2.83`).
    Radius(f32),
    /// Fully rounded capsule pill (`corner_power ≈ 2.18`).
    Capsule,
    /// Pure circular corner (`corner_power ≈ 2.0`).
    Circular(f32),
}

/// Decoded `rust-glass::Material` + `rust-glass::Glass` host submission record derived
/// directly from an `OP_GLASS_PANEL` display-list command.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RustGlassSubmission {
    pub rect: RectF32,
    pub corner: RustGlassCorner,
    pub corner_radius: f32,
    pub corner_power: f32,
    pub refraction: f32,
    pub depth: f32,
    pub outer_refraction: f32,
    pub outer_depth: f32,
    pub dispersion: f32,
    pub blur: f32,
    pub saturation: f32,
    pub rim: f32,
    pub shadow: f32,
    pub shadow_radius: f32,
    pub shadow_y: f32,
    pub tint_rgba8: u32,
    pub darkness: f32,
    pub layer_z: u32,
}

impl GlassPanelCmd {
    /// Convert a decoded `OP_GLASS_PANEL` record into the `rust-glass::Material` /
    /// `rust-glass::Glass` Vulkan host parameter set.
    ///
    /// Fields omitted from the compact v1 binary record (`outer_refraction`,
    /// `outer_depth`, `shadow_radius`, `shadow_y`) receive deterministic defaults
    /// matching `rust_glass::Material::REGULAR` (`3.0`, `4.0`, `16.0`, `6.0`).
    pub fn to_rust_glass_submission(&self, dark: bool) -> RustGlassSubmission {
        let corner = if (self.corner_power - 2.18).abs() <= 0.05 {
            RustGlassCorner::Capsule
        } else if (self.corner_power - 2.0).abs() <= 0.05 {
            RustGlassCorner::Circular(self.corner_radius)
        } else {
            RustGlassCorner::Radius(self.corner_radius)
        };
        RustGlassSubmission {
            rect: self.rect,
            corner,
            corner_radius: self.corner_radius,
            corner_power: self.corner_power,
            refraction: self.refraction,
            depth: self.depth,
            outer_refraction: 3.0,
            outer_depth: 4.0,
            dispersion: self.dispersion,
            blur: self.blur_radius,
            saturation: self.saturation,
            rim: self.rim_strength,
            shadow: self.shadow_opacity,
            shadow_radius: 16.0,
            shadow_y: 6.0,
            tint_rgba8: self.tint_rgba8,
            darkness: if dark { 1.0 } else { 0.0 },
            layer_z: self.layer_z,
        }
    }
}

/// Fixed vector icon table shared with `ui-client/src/scene.blood` (`ICON_*` constants).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum EnclIcon {
    Search = 1,
    Filter = 2,
    Compose = 3,
    Gear = 4,
    Info = 5,
    Plus = 6,
    SendArrow = 7,
    Close = 8,
    Check = 9,
    ChevronLeft = 10,
    ChevronRight = 11,
    Sun = 12,
    Moon = 13,
    Glass = 14,
    Flat = 15,
    Shield = 16,
    Play = 17,
    Pause = 18,
    PollBars = 19,
    Photo = 20,
    Camera = 21,
    Document = 22,
    People = 23,
    Pin = 24,
    MapPin = 25,
    Wallet = 26,
    Link = 27,
    Microphone = 28,
    Clock = 29,
    Pencil = 30,
    Reply = 31,
    Trash = 32,
    BellSlash = 33,
    Bell = 34,
    Heart = 35,
    ThumbUp = 36,
    ThumbDown = 37,
    Haha = 38,
    Exclaim = 39,
    Question = 40,
    Sparkles = 41,
    Person = 42,
    PersonQuestion = 43,
    EnvelopeUnread = 44,
    Junk = 45,
    Bubble = 46,
    TextFormat = 47,
    Eye = 48,
    Lock = 49,
    Warning = 50,
    Backdrop = 51,
    Emoji = 52,
}

impl EnclIcon {
    /// Every icon in wire-id order (`id = index + 1`).
    pub const ALL: [Self; 52] = [
        Self::Search,
        Self::Filter,
        Self::Compose,
        Self::Gear,
        Self::Info,
        Self::Plus,
        Self::SendArrow,
        Self::Close,
        Self::Check,
        Self::ChevronLeft,
        Self::ChevronRight,
        Self::Sun,
        Self::Moon,
        Self::Glass,
        Self::Flat,
        Self::Shield,
        Self::Play,
        Self::Pause,
        Self::PollBars,
        Self::Photo,
        Self::Camera,
        Self::Document,
        Self::People,
        Self::Pin,
        Self::MapPin,
        Self::Wallet,
        Self::Link,
        Self::Microphone,
        Self::Clock,
        Self::Pencil,
        Self::Reply,
        Self::Trash,
        Self::BellSlash,
        Self::Bell,
        Self::Heart,
        Self::ThumbUp,
        Self::ThumbDown,
        Self::Haha,
        Self::Exclaim,
        Self::Question,
        Self::Sparkles,
        Self::Person,
        Self::PersonQuestion,
        Self::EnvelopeUnread,
        Self::Junk,
        Self::Bubble,
        Self::TextFormat,
        Self::Eye,
        Self::Lock,
        Self::Warning,
        Self::Backdrop,
        Self::Emoji,
    ];

    /// Resolve a wire id; unknown ids are rejected by the decoder.
    pub fn from_wire(id: u16) -> Option<Self> {
        usize::from(id)
            .checked_sub(1)
            .and_then(|i| Self::ALL.get(i).copied())
    }
}

/// Font weight carried by [`OP_STYLED_TEXT`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnclWeight {
    Regular,
    Medium,
    Semibold,
    Bold,
}

/// Horizontal alignment of [`OP_STYLED_TEXT`] inside its box.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnclAlign {
    Start,
    Center,
    End,
}

/// Complete decoded `"ENCL"` v1 command covering all 18 opcodes.
#[derive(Debug, Clone, PartialEq)]
pub enum EnclDrawCmd {
    BackdropGradient {
        rect: RectF32,
        top_rgba8: u32,
        bottom_rgba8: u32,
    },
    GlassPanel(GlassPanelCmd),
    FlatPanel {
        rect: RectF32,
        corner_radius: f32,
        fill_rgba8: u32,
        stroke_rgba8: u32,
        stroke_width: f32,
        layer_z: u32,
    },
    MessageBubble {
        rect: RectF32,
        top_left: f32,
        top_right: f32,
        bottom_left: f32,
        bottom_right: f32,
        has_tail: bool,
        dashed_stroke: bool,
        grad_top_rgba8: u32,
        grad_bottom_rgba8: u32,
        stroke_rgba8: u32,
        dash_len: f32,
        dash_gap: f32,
        dissolve_alpha: f32,
    },
    PhotoCard {
        rect: RectF32,
        rotation_deg: f32,
        corner_radius: f32,
        z_order: u32,
    },
    AudioCard {
        rect: RectF32,
        bar_count: u16,
        kept: bool,
        transcript_expanded: bool,
        fill_rgba8: u32,
    },
    PollCard {
        rect: RectF32,
        option_count: u16,
        total_votes: u32,
        fill_rgba8: u32,
        accent_rgba8: u32,
    },
    Avatar {
        rect: RectF32,
        grad_top_rgba8: u32,
        grad_bottom_rgba8: u32,
        has_unread_dot: bool,
        has_typing_badge: bool,
    },
    TapbackBadge {
        rect: RectF32,
        count: u16,
        is_mine: bool,
        fill_rgba8: u32,
        cutout_pt: f32,
    },
    Scrim {
        rect: RectF32,
        color_rgba8: u32,
        layer_z: u32,
    },
    DividerLine {
        x0: f32,
        y0: f32,
        x1: f32,
        y1: f32,
        thickness: f32,
        color_rgba8: u32,
    },
    TextRun {
        x: f32,
        y: f32,
        max_w: f32,
        font_pt: f32,
        bold: bool,
        color_rgba8: u32,
        text: String,
    },
    PushClip {
        rect: RectF32,
        feather_top: f32,
        feather_bottom: f32,
    },
    PopClip,
    Icon {
        cx: f32,
        cy: f32,
        size: f32,
        icon: EnclIcon,
        color_rgba8: u32,
    },
    StyledText {
        x: f32,
        y: f32,
        box_w: f32,
        font_pt: f32,
        weight: EnclWeight,
        align: EnclAlign,
        ellipsis: bool,
        caret: bool,
        color_rgba8: u32,
        text: String,
    },
    Artwork {
        rect: RectF32,
        rotation_deg: f32,
        corner_radius: f32,
        style: u8,
    },
    Image {
        source: EnclImageSource,
        /// Bare file name, checked by [`is_plain_file_name`].
        name: String,
        rect: RectF32,
        rotation_deg: f32,
        corner_radius: f32,
    },
    AudioSource {
        source: EnclImageSource,
        /// Bare file name, checked by [`is_plain_file_name`].
        name: String,
        rect: RectF32,
        duration_ms: u32,
    },
}

/// Folder an [`OP_IMAGE`] command reads from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EnclImageSource {
    /// Message attachments.
    Attachments,
    /// Contact pictures.
    Avatars,
}

/// Whether `name` names a visible file directly inside a folder: no separators, no `.` or `..`,
/// no control or invisible characters.
pub fn is_plain_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_IMAGE_NAME_BYTES
        && !name.starts_with('.')
        && !name.contains(['/', '\\'])
        && !name.chars().any(is_unsafe_text_char)
}

/// Fully validated `"ENCL"` v1 display-list frame.
#[derive(Debug, Clone, PartialEq)]
pub struct DecodedEnclScene {
    pub header: EnclHeader,
    pub commands: Vec<EnclDrawCmd>,
}

impl DecodedEnclScene {
    /// Extract all `OP_GLASS_PANEL` commands translated into `rust-glass` host submissions.
    pub fn rust_glass_submissions(&self) -> Vec<RustGlassSubmission> {
        self.commands
            .iter()
            .filter_map(|cmd| match cmd {
                EnclDrawCmd::GlassPanel(panel) => {
                    Some(panel.to_rust_glass_submission(self.header.dark))
                }
                _ => None,
            })
            .collect()
    }

    /// Collect all `OP_TEXT_RUN` and `OP_STYLED_TEXT` strings in draw order.
    pub fn text_runs(&self) -> Vec<&str> {
        self.commands
            .iter()
            .filter_map(|cmd| match cmd {
                EnclDrawCmd::TextRun { text, .. } | EnclDrawCmd::StyledText { text, .. } => {
                    Some(text.as_str())
                }
                _ => None,
            })
            .collect()
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn read_exact(&mut self, n: usize, command_index: usize) -> Result<&'a [u8], DecodeError> {
        let end = self.pos.checked_add(n).ok_or(DecodeError::UnexpectedEof {
            command_index,
            offset: self.pos,
        })?;
        if end > self.bytes.len() {
            return Err(DecodeError::UnexpectedEof {
                command_index,
                offset: self.pos,
            });
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self, command_index: usize) -> Result<u8, DecodeError> {
        Ok(self.read_exact(1, command_index)?[0])
    }

    fn read_u16_le(&mut self, command_index: usize) -> Result<u16, DecodeError> {
        let b = self.read_exact(2, command_index)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn read_u32_le(&mut self, command_index: usize) -> Result<u32, DecodeError> {
        let b = self.read_exact(4, command_index)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_f32_le(&mut self, field: &'static str, command_index: usize) -> Result<f32, DecodeError> {
        let bits = self.read_u32_le(command_index)?;
        let val = f32::from_bits(bits);
        if !val.is_finite() {
            return Err(DecodeError::NonFiniteFloat {
                field,
                command_index,
            });
        }
        Ok(val)
    }

    fn read_range_f32_le(
        &mut self,
        field: &'static str,
        min: f32,
        max: f32,
        command_index: usize,
    ) -> Result<f32, DecodeError> {
        let val = self.read_f32_le(field, command_index)?;
        if !(min..=max).contains(&val) || (min >= 0.0 && val.is_sign_negative()) {
            return Err(DecodeError::OutOfRange {
                field,
                command_index,
            });
        }
        Ok(val)
    }

    fn read_pos_range_f32_le(
        &mut self,
        field: &'static str,
        max: f32,
        command_index: usize,
    ) -> Result<f32, DecodeError> {
        let val = self.read_f32_le(field, command_index)?;
        if !(val >= MIN_POSITIVE_PT && val <= max) {
            return Err(DecodeError::OutOfRange {
                field,
                command_index,
            });
        }
        Ok(val)
    }

    fn read_coord_f32_le(
        &mut self,
        field: &'static str,
        command_index: usize,
    ) -> Result<f32, DecodeError> {
        self.read_range_f32_le(field, -MAX_COORD_PT, MAX_COORD_PT, command_index)
    }

    fn read_unit_f32_le(
        &mut self,
        field: &'static str,
        command_index: usize,
    ) -> Result<f32, DecodeError> {
        self.read_range_f32_le(field, 0.0, 1.0, command_index)
    }

    fn read_rect(&mut self, command_index: usize) -> Result<RectF32, DecodeError> {
        Ok(RectF32 {
            x: self.read_coord_f32_le("rect.x", command_index)?,
            y: self.read_coord_f32_le("rect.y", command_index)?,
            w: self.read_range_f32_le("rect.w", 0.0, MAX_DIM_PT, command_index)?,
            h: self.read_range_f32_le("rect.h", 0.0, MAX_DIM_PT, command_index)?,
        })
    }

    fn read_pos_rect(&mut self, command_index: usize) -> Result<RectF32, DecodeError> {
        Ok(RectF32 {
            x: self.read_coord_f32_le("rect.x", command_index)?,
            y: self.read_coord_f32_le("rect.y", command_index)?,
            w: self.read_pos_range_f32_le("rect.w", MAX_DIM_PT, command_index)?,
            h: self.read_pos_range_f32_le("rect.h", MAX_DIM_PT, command_index)?,
        })
    }
}

impl<'a> Reader<'a> {
    /// Read a `[u16 len][utf8]` string, rejecting invalid UTF-8 and control/BiDi characters.
    fn read_safe_text(&mut self, command_index: usize) -> Result<String, DecodeError> {
        let len = usize::from(self.read_u16_le(command_index)?);
        let bytes = self.read_exact(len, command_index)?;
        let text = std::str::from_utf8(bytes)
            .map_err(|_| DecodeError::InvalidUtf8Text { command_index })?;
        if text.chars().any(is_unsafe_text_char) {
            return Err(DecodeError::UnsafeTextControl { command_index });
        }
        Ok(text.to_owned())
    }
}

fn is_unsafe_text_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FDD0}'..='\u{FDEF}'
                | '\u{FEFF}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

/// Strictly decode and validate an entire `"ENCL"` v1 binary display list byte-for-byte.
pub fn decode_encl_scene(bytes: &[u8]) -> Result<DecodedEnclScene, DecodeError> {
    if bytes.len() as u64 > MAX_ENCL_FILE_BYTES {
        return Err(DecodeError::InputTooLarge {
            actual: bytes.len(),
            max: MAX_ENCL_FILE_BYTES,
        });
    }
    if bytes.len() < ENCL_HEADER_BYTES {
        return Err(DecodeError::TruncatedHeader {
            actual: bytes.len(),
        });
    }
    let mut r = Reader::new(bytes);
    let magic = r.read_u32_le(0)?;
    if magic != ENCL_MAGIC_U32 {
        return Err(DecodeError::InvalidMagic { actual: magic });
    }
    let version = r.read_u16_le(0)?;
    if version != ENCL_SCHEMA_VERSION {
        return Err(DecodeError::UnsupportedVersion { actual: version });
    }
    let flags = r.read_u16_le(0)?;
    if (flags & !(FLAG_DARK | FLAG_TAHOE_GLASS)) != 0 {
        return Err(DecodeError::UnknownHeaderFlags { flags });
    }
    let viewport_w_tenths = r.read_u32_le(0)?;
    let viewport_h_tenths = r.read_u32_le(0)?;
    if viewport_w_tenths == 0
        || viewport_h_tenths == 0
        || viewport_w_tenths > MAX_VIEWPORT_TENTHS
        || viewport_h_tenths > MAX_VIEWPORT_TENTHS
    {
        return Err(DecodeError::InvalidViewport {
            w_tenths: viewport_w_tenths,
            h_tenths: viewport_h_tenths,
        });
    }
    let glass_pass_count = r.read_u32_le(0)?;
    let command_count = r.read_u32_le(0)?;

    let cmd_len = usize::try_from(command_count).map_err(|_| DecodeError::TooManyCommands {
        count: command_count,
    })?;
    if cmd_len > MAX_COMMANDS {
        return Err(DecodeError::TooManyCommands {
            count: command_count,
        });
    }

    let dark = (flags & FLAG_DARK) != 0;
    let tahoe_glass = (flags & FLAG_TAHOE_GLASS) != 0;
    if !tahoe_glass && glass_pass_count != 0 {
        return Err(DecodeError::FlatModeContainsGlass { glass_pass_count });
    }
    if glass_pass_count > MAX_GLASS_PASSES {
        return Err(DecodeError::TooManyGlassPasses {
            count: glass_pass_count,
        });
    }

    let header = EnclHeader {
        version,
        flags,
        dark,
        tahoe_glass,
        viewport_w_tenths,
        viewport_h_tenths,
        glass_pass_count,
        command_count,
    };

    let mut commands = Vec::with_capacity(cmd_len.min(1024));
    let mut clip_depth: usize = 0;
    let mut actual_glass_passes: u32 = 0;

    for idx in 0..cmd_len {
        let op_offset = r.pos;
        let opcode = r.read_u8(idx)?;
        let cmd = match opcode {
            OP_BACKDROP_GRADIENT => EnclDrawCmd::BackdropGradient {
                rect: r.read_rect(idx)?,
                top_rgba8: r.read_u32_le(idx)?,
                bottom_rgba8: r.read_u32_le(idx)?,
            },
            OP_GLASS_PANEL => {
                actual_glass_passes = actual_glass_passes.saturating_add(1);
                if !tahoe_glass {
                    return Err(DecodeError::FlatModeContainsGlass {
                        glass_pass_count: actual_glass_passes,
                    });
                }
                if actual_glass_passes > MAX_GLASS_PASSES {
                    return Err(DecodeError::TooManyGlassPasses {
                        count: actual_glass_passes,
                    });
                }
                EnclDrawCmd::GlassPanel(GlassPanelCmd {
                    rect: r.read_pos_rect(idx)?,
                    corner_radius: r.read_range_f32_le("corner_radius", 0.0, MAX_RADIUS_PT, idx)?,
                    corner_power: r.read_range_f32_le(
                        "corner_power",
                        MIN_CORNER_POWER,
                        MAX_CORNER_POWER,
                        idx,
                    )?,
                    refraction: r.read_range_f32_le("refraction", 0.0, MAX_OPTICAL_EXTENT_PT, idx)?,
                    depth: r.read_range_f32_le("depth", 0.0, MAX_OPTICAL_EXTENT_PT, idx)?,
                    dispersion: r.read_range_f32_le("dispersion", 0.0, MAX_OPTICAL_FACTOR, idx)?,
                    blur_radius: r.read_range_f32_le("blur_radius", 0.0, MAX_OPTICAL_EXTENT_PT, idx)?,
                    saturation: r.read_range_f32_le("saturation", 0.0, MAX_OPTICAL_FACTOR, idx)?,
                    rim_strength: r.read_range_f32_le("rim_strength", 0.0, MAX_OPTICAL_FACTOR, idx)?,
                    shadow_opacity: r.read_unit_f32_le("shadow_opacity", idx)?,
                    tint_rgba8: r.read_u32_le(idx)?,
                    layer_z: r.read_u32_le(idx)?,
                })
            }
            OP_FLAT_PANEL => EnclDrawCmd::FlatPanel {
                rect: r.read_rect(idx)?,
                corner_radius: r.read_range_f32_le("corner_radius", 0.0, MAX_RADIUS_PT, idx)?,
                fill_rgba8: r.read_u32_le(idx)?,
                stroke_rgba8: r.read_u32_le(idx)?,
                stroke_width: r.read_range_f32_le("stroke_width", 0.0, MAX_OPTICAL_EXTENT_PT, idx)?,
                layer_z: r.read_u32_le(idx)?,
            },
            OP_MESSAGE_BUBBLE => {
                let rect = r.read_rect(idx)?;
                let top_left = r.read_range_f32_le("top_left", 0.0, MAX_RADIUS_PT, idx)?;
                let top_right = r.read_range_f32_le("top_right", 0.0, MAX_RADIUS_PT, idx)?;
                let bottom_left = r.read_range_f32_le("bottom_left", 0.0, MAX_RADIUS_PT, idx)?;
                let bottom_right = r.read_range_f32_le("bottom_right", 0.0, MAX_RADIUS_PT, idx)?;
                let shape_flags = r.read_u8(idx)?;
                if (shape_flags & !0x03) != 0 {
                    return Err(DecodeError::InvalidFlagBits {
                        field: "message_bubble.shape_flags",
                        value: shape_flags,
                        command_index: idx,
                    });
                }
                let dashed_stroke = (shape_flags & 2) != 0;
                let grad_top_rgba8 = r.read_u32_le(idx)?;
                let grad_bottom_rgba8 = r.read_u32_le(idx)?;
                let stroke_rgba8 = r.read_u32_le(idx)?;
                let dash_len = r.read_range_f32_le("dash_len", 0.0, MAX_OPTICAL_EXTENT_PT, idx)?;
                let dash_gap = r.read_range_f32_le("dash_gap", 0.0, MAX_OPTICAL_EXTENT_PT, idx)?;
                if dashed_stroke {
                    if dash_len < MIN_POSITIVE_PT {
                        return Err(DecodeError::OutOfRange {
                            field: "dash_len",
                            command_index: idx,
                        });
                    }
                    if dash_gap < MIN_POSITIVE_PT {
                        return Err(DecodeError::OutOfRange {
                            field: "dash_gap",
                            command_index: idx,
                        });
                    }
                }
                EnclDrawCmd::MessageBubble {
                    rect,
                    top_left,
                    top_right,
                    bottom_left,
                    bottom_right,
                    has_tail: (shape_flags & 1) != 0,
                    dashed_stroke,
                    grad_top_rgba8,
                    grad_bottom_rgba8,
                    stroke_rgba8,
                    dash_len,
                    dash_gap,
                    dissolve_alpha: r.read_unit_f32_le("dissolve_alpha", idx)?,
                }
            }
            OP_PHOTO_CARD => EnclDrawCmd::PhotoCard {
                rect: r.read_rect(idx)?,
                rotation_deg: r.read_range_f32_le(
                    "rotation_deg",
                    -MAX_ROTATION_DEG,
                    MAX_ROTATION_DEG,
                    idx,
                )?,
                corner_radius: r.read_range_f32_le("corner_radius", 0.0, MAX_RADIUS_PT, idx)?,
                z_order: r.read_u32_le(idx)?,
            },
            OP_AUDIO_CARD => {
                let rect = r.read_rect(idx)?;
                let bar_count = r.read_u16_le(idx)?;
                if bar_count > MAX_AUDIO_BARS {
                    return Err(DecodeError::OutOfRange {
                        field: "bar_count",
                        command_index: idx,
                    });
                }
                let audio_flags = r.read_u8(idx)?;
                if (audio_flags & !0x03) != 0 {
                    return Err(DecodeError::InvalidFlagBits {
                        field: "audio_card.flags",
                        value: audio_flags,
                        command_index: idx,
                    });
                }
                EnclDrawCmd::AudioCard {
                    rect,
                    bar_count,
                    kept: (audio_flags & 1) != 0,
                    transcript_expanded: (audio_flags & 2) != 0,
                    fill_rgba8: r.read_u32_le(idx)?,
                }
            }
            OP_POLL_CARD => {
                let rect = r.read_rect(idx)?;
                let option_count = r.read_u16_le(idx)?;
                if option_count > MAX_POLL_OPTIONS {
                    return Err(DecodeError::OutOfRange {
                        field: "option_count",
                        command_index: idx,
                    });
                }
                let total_votes = r.read_u32_le(idx)?;
                if total_votes > MAX_POLL_VOTES {
                    return Err(DecodeError::OutOfRange {
                        field: "total_votes",
                        command_index: idx,
                    });
                }
                EnclDrawCmd::PollCard {
                    rect,
                    option_count,
                    total_votes,
                    fill_rgba8: r.read_u32_le(idx)?,
                    accent_rgba8: r.read_u32_le(idx)?,
                }
            }
            OP_AVATAR => {
                let rect = r.read_rect(idx)?;
                let grad_top_rgba8 = r.read_u32_le(idx)?;
                let grad_bottom_rgba8 = r.read_u32_le(idx)?;
                let avatar_flags = r.read_u8(idx)?;
                if (avatar_flags & !0x03) != 0 {
                    return Err(DecodeError::InvalidFlagBits {
                        field: "avatar.flags",
                        value: avatar_flags,
                        command_index: idx,
                    });
                }
                EnclDrawCmd::Avatar {
                    rect,
                    grad_top_rgba8,
                    grad_bottom_rgba8,
                    has_unread_dot: (avatar_flags & 1) != 0,
                    has_typing_badge: (avatar_flags & 2) != 0,
                }
            }
            OP_TAPBACK_BADGE => {
                let rect = r.read_rect(idx)?;
                let count = r.read_u16_le(idx)?;
                if count > MAX_TAPBACK_COUNT {
                    return Err(DecodeError::OutOfRange {
                        field: "count",
                        command_index: idx,
                    });
                }
                let is_mine_byte = r.read_u8(idx)?;
                if is_mine_byte > 1 {
                    return Err(DecodeError::InvalidFlagBits {
                        field: "tapback_badge.is_mine",
                        value: is_mine_byte,
                        command_index: idx,
                    });
                }
                EnclDrawCmd::TapbackBadge {
                    rect,
                    count,
                    is_mine: is_mine_byte == 1,
                    fill_rgba8: r.read_u32_le(idx)?,
                    cutout_pt: r.read_range_f32_le("cutout_pt", 0.0, MAX_OPTICAL_EXTENT_PT, idx)?,
                }
            }
            OP_SCRIM => EnclDrawCmd::Scrim {
                rect: r.read_rect(idx)?,
                color_rgba8: r.read_u32_le(idx)?,
                layer_z: r.read_u32_le(idx)?,
            },
            OP_DIVIDER_LINE => EnclDrawCmd::DividerLine {
                x0: r.read_coord_f32_le("x0", idx)?,
                y0: r.read_coord_f32_le("y0", idx)?,
                x1: r.read_coord_f32_le("x1", idx)?,
                y1: r.read_coord_f32_le("y1", idx)?,
                thickness: r.read_range_f32_le("thickness", 0.0, MAX_OPTICAL_EXTENT_PT, idx)?,
                color_rgba8: r.read_u32_le(idx)?,
            },
            OP_TEXT_RUN => {
                let x = r.read_coord_f32_le("x", idx)?;
                let y = r.read_coord_f32_le("y", idx)?;
                let max_w = r.read_range_f32_le("max_w", 0.0, MAX_DIM_PT, idx)?;
                let font_pt = r.read_range_f32_le("font_pt", MIN_FONT_PT, MAX_FONT_PT, idx)?;
                let bold_byte = r.read_u8(idx)?;
                if bold_byte > 1 {
                    return Err(DecodeError::InvalidFlagBits {
                        field: "text_run.bold",
                        value: bold_byte,
                        command_index: idx,
                    });
                }
                let color_rgba8 = r.read_u32_le(idx)?;
                EnclDrawCmd::TextRun {
                    x,
                    y,
                    max_w,
                    font_pt,
                    bold: bold_byte == 1,
                    color_rgba8,
                    text: r.read_safe_text(idx)?,
                }
            }
            OP_PUSH_CLIP => {
                if clip_depth >= MAX_CLIP_DEPTH {
                    return Err(DecodeError::ClipStackOverflow { command_index: idx });
                }
                clip_depth += 1;
                EnclDrawCmd::PushClip {
                    rect: r.read_rect(idx)?,
                    feather_top: r.read_range_f32_le("feather_top", 0.0, MAX_OPTICAL_EXTENT_PT, idx)?,
                    feather_bottom: r.read_range_f32_le(
                        "feather_bottom",
                        0.0,
                        MAX_OPTICAL_EXTENT_PT,
                        idx,
                    )?,
                }
            }
            OP_POP_CLIP => {
                clip_depth = clip_depth
                    .checked_sub(1)
                    .ok_or(DecodeError::ClipStackUnderflow { command_index: idx })?;
                EnclDrawCmd::PopClip
            }
            OP_ICON => {
                let cx = r.read_coord_f32_le("cx", idx)?;
                let cy = r.read_coord_f32_le("cy", idx)?;
                let size = r.read_range_f32_le("size", MIN_FONT_PT, MAX_FONT_PT, idx)?;
                let id = r.read_u16_le(idx)?;
                EnclDrawCmd::Icon {
                    cx,
                    cy,
                    size,
                    icon: EnclIcon::from_wire(id).ok_or(DecodeError::UnknownIcon {
                        icon: id,
                        command_index: idx,
                    })?,
                    color_rgba8: r.read_u32_le(idx)?,
                }
            }
            OP_STYLED_TEXT => {
                let x = r.read_coord_f32_le("x", idx)?;
                let y = r.read_coord_f32_le("y", idx)?;
                let box_w = r.read_range_f32_le("box_w", 0.0, MAX_DIM_PT, idx)?;
                let font_pt = r.read_range_f32_le("font_pt", MIN_FONT_PT, MAX_FONT_PT, idx)?;
                let weight = match r.read_u8(idx)? {
                    0 => EnclWeight::Regular,
                    1 => EnclWeight::Medium,
                    2 => EnclWeight::Semibold,
                    3 => EnclWeight::Bold,
                    value => {
                        return Err(DecodeError::InvalidFlagBits {
                            field: "styled_text.weight",
                            value,
                            command_index: idx,
                        })
                    }
                };
                let align = match r.read_u8(idx)? {
                    0 => EnclAlign::Start,
                    1 => EnclAlign::Center,
                    2 => EnclAlign::End,
                    value => {
                        return Err(DecodeError::InvalidFlagBits {
                            field: "styled_text.align",
                            value,
                            command_index: idx,
                        })
                    }
                };
                let text_flags = r.read_u8(idx)?;
                if (text_flags & !0x03) != 0 {
                    return Err(DecodeError::InvalidFlagBits {
                        field: "styled_text.flags",
                        value: text_flags,
                        command_index: idx,
                    });
                }
                EnclDrawCmd::StyledText {
                    x,
                    y,
                    box_w,
                    font_pt,
                    weight,
                    align,
                    ellipsis: (text_flags & 1) != 0,
                    caret: (text_flags & 2) != 0,
                    color_rgba8: r.read_u32_le(idx)?,
                    text: r.read_safe_text(idx)?,
                }
            }
            OP_ARTWORK => {
                let rect = r.read_rect(idx)?;
                let rotation_deg =
                    r.read_range_f32_le("rotation_deg", -MAX_ROTATION_DEG, MAX_ROTATION_DEG, idx)?;
                let corner_radius = r.read_range_f32_le("corner_radius", 0.0, MAX_RADIUS_PT, idx)?;
                let style = r.read_u8(idx)?;
                if style >= ARTWORK_STYLE_COUNT {
                    return Err(DecodeError::InvalidFlagBits {
                        field: "artwork.style",
                        value: style,
                        command_index: idx,
                    });
                }
                EnclDrawCmd::Artwork {
                    rect,
                    rotation_deg,
                    corner_radius,
                    style,
                }
            }
            OP_IMAGE => {
                let source = match r.read_u8(idx)? {
                    0 => EnclImageSource::Attachments,
                    1 => EnclImageSource::Avatars,
                    value => {
                        return Err(DecodeError::InvalidFlagBits {
                            field: "image.source",
                            value,
                            command_index: idx,
                        })
                    }
                };
                let rect = r.read_rect(idx)?;
                let rotation_deg =
                    r.read_range_f32_le("rotation_deg", -MAX_ROTATION_DEG, MAX_ROTATION_DEG, idx)?;
                let corner_radius = r.read_range_f32_le("corner_radius", 0.0, MAX_RADIUS_PT, idx)?;
                let name = r.read_safe_text(idx)?;
                if !is_plain_file_name(&name) {
                    return Err(DecodeError::UnsafeFileName { command_index: idx });
                }
                EnclDrawCmd::Image {
                    source,
                    name,
                    rect,
                    rotation_deg,
                    corner_radius,
                }
            }
            OP_AUDIO_SOURCE => {
                let source = match r.read_u8(idx)? {
                    0 => EnclImageSource::Attachments,
                    1 => EnclImageSource::Avatars,
                    value => {
                        return Err(DecodeError::InvalidFlagBits {
                            field: "audio_source.source",
                            value,
                            command_index: idx,
                        })
                    }
                };
                let rect = r.read_rect(idx)?;
                let duration_ms = r.read_u32_le(idx)?;
                let name = r.read_safe_text(idx)?;
                if !is_plain_file_name(&name) {
                    return Err(DecodeError::UnsafeFileName { command_index: idx });
                }
                EnclDrawCmd::AudioSource {
                    source,
                    name,
                    rect,
                    duration_ms,
                }
            }
            other => {
                return Err(DecodeError::UnknownOpcode {
                    opcode: other,
                    command_index: idx,
                    offset: op_offset,
                });
            }
        };
        commands.push(cmd);
    }

    if clip_depth != 0 {
        return Err(DecodeError::UnbalancedClipStack { open: clip_depth });
    }
    if r.remaining() != 0 {
        return Err(DecodeError::TrailingBytes {
            remaining: r.remaining(),
        });
    }
    if actual_glass_passes != glass_pass_count {
        return Err(DecodeError::GlassPassCountMismatch {
            header: glass_pass_count,
            actual: actual_glass_passes,
        });
    }
    if !tahoe_glass && actual_glass_passes != 0 {
        return Err(DecodeError::FlatModeContainsGlass {
            glass_pass_count: actual_glass_passes,
        });
    }

    Ok(DecodedEnclScene { header, commands })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_f32(out: &mut Vec<u8>, v: f32) {
        out.extend_from_slice(&v.to_bits().to_le_bytes());
    }

    fn push_rect(out: &mut Vec<u8>, x: f32, y: f32, w: f32, h: f32) {
        push_f32(out, x);
        push_f32(out, y);
        push_f32(out, w);
        push_f32(out, h);
    }

    fn push_header(
        out: &mut Vec<u8>,
        flags: u16,
        w_tenths: u32,
        h_tenths: u32,
        glass_passes: u32,
        cmd_count: u32,
    ) {
        out.extend_from_slice(&ENCL_MAGIC_U32.to_le_bytes());
        out.extend_from_slice(&ENCL_SCHEMA_VERSION.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&w_tenths.to_le_bytes());
        out.extend_from_slice(&h_tenths.to_le_bytes());
        out.extend_from_slice(&glass_passes.to_le_bytes());
        out.extend_from_slice(&cmd_count.to_le_bytes());
    }

    #[test]
    fn decodes_all_12_opcodes_and_maps_rust_glass_material() {
        let mut buf = Vec::new();
        push_header(&mut buf, FLAG_DARK | FLAG_TAHOE_GLASS, 12800, 8000, 1, 12);

        // 1. BackdropGradient
        buf.push(OP_BACKDROP_GRADIENT);
        push_rect(&mut buf, 0.0, 0.0, 1280.0, 800.0);
        buf.extend_from_slice(&0x102B_2BFFu32.to_le_bytes());
        buf.extend_from_slice(&0x0814_1CFFu32.to_le_bytes());

        // 2. GlassPanel
        buf.push(OP_GLASS_PANEL);
        push_rect(&mut buf, 12.0, 12.0, 280.0, 776.0);
        push_f32(&mut buf, 26.0);
        push_f32(&mut buf, 2.83);
        push_f32(&mut buf, 20.0);
        push_f32(&mut buf, 18.0);
        push_f32(&mut buf, 0.25);
        push_f32(&mut buf, 22.0);
        push_f32(&mut buf, 1.35);
        push_f32(&mut buf, 0.85);
        push_f32(&mut buf, 0.30);
        buf.extend_from_slice(&0xFFFFFF30u32.to_le_bytes());
        buf.extend_from_slice(&1u32.to_le_bytes());

        // 3. FlatPanel
        buf.push(OP_FLAT_PANEL);
        push_rect(&mut buf, 20.0, 40.0, 260.0, 56.0);
        push_f32(&mut buf, 10.0);
        buf.extend_from_slice(&0x007A_FFFFu32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        push_f32(&mut buf, 0.0);
        buf.extend_from_slice(&2u32.to_le_bytes());

        // 4. MessageBubble
        buf.push(OP_MESSAGE_BUBBLE);
        push_rect(&mut buf, 400.0, 100.0, 240.0, 40.0);
        push_f32(&mut buf, 18.0);
        push_f32(&mut buf, 18.0);
        push_f32(&mut buf, 18.0);
        push_f32(&mut buf, 5.0);
        buf.push(0x01); // has_tail
        buf.extend_from_slice(&0x007A_FFFFu32.to_le_bytes());
        buf.extend_from_slice(&0x0055_D4FFu32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        push_f32(&mut buf, 0.0);
        push_f32(&mut buf, 0.0);
        push_f32(&mut buf, 1.0);

        // 5. PhotoCard
        buf.push(OP_PHOTO_CARD);
        push_rect(&mut buf, 400.0, 150.0, 180.0, 120.0);
        push_f32(&mut buf, -3.5);
        push_f32(&mut buf, 14.0);
        buf.extend_from_slice(&2u32.to_le_bytes());

        // 6. AudioCard
        buf.push(OP_AUDIO_CARD);
        push_rect(&mut buf, 400.0, 280.0, 220.0, 44.0);
        buf.extend_from_slice(&12u16.to_le_bytes());
        buf.push(0x03); // kept + transcript_expanded
        buf.extend_from_slice(&0x2222_28FFu32.to_le_bytes());

        // 7. PollCard
        buf.push(OP_POLL_CARD);
        push_rect(&mut buf, 400.0, 340.0, 260.0, 96.0);
        buf.extend_from_slice(&2u16.to_le_bytes());
        buf.extend_from_slice(&4u32.to_le_bytes());
        buf.extend_from_slice(&0x2222_28FFu32.to_le_bytes());
        buf.extend_from_slice(&0x0A84_FFFFu32.to_le_bytes());

        // 8. Avatar
        buf.push(OP_AVATAR);
        push_rect(&mut buf, 24.0, 50.0, 44.0, 44.0);
        buf.extend_from_slice(&0x3366_FFFFu32.to_le_bytes());
        buf.extend_from_slice(&0x1122_88FFu32.to_le_bytes());
        buf.push(0x01); // unread dot

        // 9. TapbackBadge
        buf.push(OP_TAPBACK_BADGE);
        push_rect(&mut buf, 610.0, 92.0, 30.0, 24.0);
        buf.extend_from_slice(&2u16.to_le_bytes());
        buf.push(1);
        buf.extend_from_slice(&0x0A84_FFFFu32.to_le_bytes());
        push_f32(&mut buf, 2.0);

        // 10. Scrim
        buf.push(OP_SCRIM);
        push_rect(&mut buf, 0.0, 0.0, 1280.0, 800.0);
        buf.extend_from_slice(&0x0000_0088u32.to_le_bytes());
        buf.extend_from_slice(&9u32.to_le_bytes());

        // 11. DividerLine
        buf.push(OP_DIVIDER_LINE);
        push_f32(&mut buf, 300.0);
        push_f32(&mut buf, 80.0);
        push_f32(&mut buf, 1260.0);
        push_f32(&mut buf, 80.0);
        push_f32(&mut buf, 0.5);
        buf.extend_from_slice(&0x4444_44FFu32.to_le_bytes());

        // 12. TextRun
        let msg = "Hello PQ3 Glass";
        buf.push(OP_TEXT_RUN);
        push_f32(&mut buf, 412.0);
        push_f32(&mut buf, 111.0);
        push_f32(&mut buf, 216.0);
        push_f32(&mut buf, 14.0);
        buf.push(1);
        buf.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        buf.extend_from_slice(&(msg.len() as u16).to_le_bytes());
        buf.extend_from_slice(msg.as_bytes());

        let scene = decode_encl_scene(&buf).expect("valid 12-opcode scene");
        assert!(scene.header.dark);
        assert!(scene.header.tahoe_glass);
        assert_eq!(scene.header.glass_pass_count, 1);
        assert_eq!(scene.commands.len(), 12);
        assert_eq!(scene.text_runs(), vec!["Hello PQ3 Glass"]);

        let subs = scene.rust_glass_submissions();
        assert_eq!(subs.len(), 1);
        assert_eq!(subs[0].corner, RustGlassCorner::Radius(26.0));
        assert_eq!(subs[0].refraction, 20.0);
        assert_eq!(subs[0].outer_refraction, 3.0);
        assert_eq!(subs[0].outer_depth, 4.0);
        assert_eq!(subs[0].shadow_radius, 16.0);
        assert_eq!(subs[0].shadow_y, 6.0);
        assert_eq!(subs[0].blur, 22.0);
        assert_eq!(subs[0].darkness, 1.0);
        assert_eq!(subs[0].layer_z, 1);

        // Capsule corner inference (corner_power = 2.18)
        let cap_panel = GlassPanelCmd {
            rect: RectF32 { x: 0.0, y: 0.0, w: 200.0, h: 44.0 },
            corner_radius: 22.0,
            corner_power: 2.18,
            refraction: 17.0,
            depth: 13.0,
            dispersion: 0.1,
            blur_radius: 4.2,
            saturation: 1.45,
            rim_strength: 0.75,
            shadow_opacity: 0.16,
            tint_rgba8: 0xFFFFFF20,
            layer_z: 2,
        };
        assert_eq!(cap_panel.to_rust_glass_submission(false).corner, RustGlassCorner::Capsule);
        assert_eq!(cap_panel.to_rust_glass_submission(false).darkness, 0.0);
    }

    #[test]
    fn rejects_malformed_adversarial_inputs_fail_closed() {
        // Truncated header
        assert_eq!(
            decode_encl_scene(&[0u8; 10]),
            Err(DecodeError::TruncatedHeader { actual: 10 })
        );

        // Bad magic & version
        let mut bad_magic = vec![0u8; 24];
        assert!(matches!(
            decode_encl_scene(&bad_magic),
            Err(DecodeError::InvalidMagic { .. })
        ));
        bad_magic[0..4].copy_from_slice(&ENCL_MAGIC_U32.to_le_bytes());
        assert_eq!(
            decode_encl_scene(&bad_magic),
            Err(DecodeError::UnsupportedVersion { actual: 0 })
        );

        // Unknown reserved header flag bits
        let mut bad_flags = Vec::new();
        push_header(&mut bad_flags, 0x0004, 12800, 8000, 0, 0);
        assert_eq!(
            decode_encl_scene(&bad_flags),
            Err(DecodeError::UnknownHeaderFlags { flags: 0x0004 })
        );

        // Zero viewport dimensions
        let mut zero_vp = Vec::new();
        push_header(&mut zero_vp, FLAG_DARK, 0, 8000, 0, 0);
        assert_eq!(
            decode_encl_scene(&zero_vp),
            Err(DecodeError::InvalidViewport { w_tenths: 0, h_tenths: 8000 })
        );

        // Excessive command count
        let mut too_many = Vec::new();
        push_header(&mut too_many, FLAG_DARK, 12800, 8000, 0, (MAX_COMMANDS as u32) + 1);
        assert_eq!(
            decode_encl_scene(&too_many),
            Err(DecodeError::TooManyCommands { count: (MAX_COMMANDS as u32) + 1 })
        );

        // Native Flat with nonzero glass_pass_count
        let mut flat_glass = Vec::new();
        push_header(&mut flat_glass, FLAG_DARK, 12800, 8000, 1, 0);
        assert_eq!(
            decode_encl_scene(&flat_glass),
            Err(DecodeError::FlatModeContainsGlass { glass_pass_count: 1 })
        );

        // GlassPassCountMismatch (header claims 1, stream has 0)
        let mut mismatch = Vec::new();
        push_header(&mut mismatch, FLAG_TAHOE_GLASS, 12800, 8000, 1, 0);
        assert_eq!(
            decode_encl_scene(&mismatch),
            Err(DecodeError::GlassPassCountMismatch { header: 1, actual: 0 })
        );

        // Unexpected EOF mid-command
        let mut trunc_cmd = Vec::new();
        push_header(&mut trunc_cmd, FLAG_TAHOE_GLASS, 12800, 8000, 0, 1);
        trunc_cmd.push(OP_SCRIM);
        trunc_cmd.extend_from_slice(&[0u8; 4]);
        assert!(matches!(
            decode_encl_scene(&trunc_cmd),
            Err(DecodeError::UnexpectedEof { command_index: 0, .. })
        ));

        // Unknown opcode
        let mut bad_op = Vec::new();
        push_header(&mut bad_op, FLAG_TAHOE_GLASS, 12800, 8000, 0, 1);
        bad_op.push(99);
        assert!(matches!(
            decode_encl_scene(&bad_op),
            Err(DecodeError::UnknownOpcode { opcode: 99, .. })
        ));

        // Non-finite floats (NaN and +/-Infinity)
        for bad_val in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            let mut bad_float = Vec::new();
            push_header(&mut bad_float, FLAG_TAHOE_GLASS, 12800, 8000, 0, 1);
            bad_float.push(OP_SCRIM);
            push_rect(&mut bad_float, bad_val, 0.0, 10.0, 10.0);
            bad_float.extend_from_slice(&0u32.to_le_bytes());
            bad_float.extend_from_slice(&0u32.to_le_bytes());
            assert!(matches!(
                decode_encl_scene(&bad_float),
                Err(DecodeError::NonFiniteFloat { field: "rect.x", command_index: 0 })
            ));
        }

        // Negative rect dimension
        let mut neg_w = Vec::new();
        push_header(&mut neg_w, FLAG_TAHOE_GLASS, 12800, 8000, 0, 1);
        neg_w.push(OP_SCRIM);
        push_rect(&mut neg_w, 0.0, 0.0, -5.0, 10.0);
        neg_w.extend_from_slice(&0u32.to_le_bytes());
        neg_w.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            decode_encl_scene(&neg_w),
            Err(DecodeError::OutOfRange { field: "rect.w", command_index: 0 })
        );

        // Non-positive corner_power
        let mut bad_pow = Vec::new();
        push_header(&mut bad_pow, FLAG_TAHOE_GLASS, 12800, 8000, 1, 1);
        bad_pow.push(OP_GLASS_PANEL);
        push_rect(&mut bad_pow, 0.0, 0.0, 100.0, 100.0);
        push_f32(&mut bad_pow, 12.0);
        push_f32(&mut bad_pow, 0.0);
        for _ in 0..7 { push_f32(&mut bad_pow, 0.5); }
        bad_pow.extend_from_slice(&0u32.to_le_bytes());
        bad_pow.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            decode_encl_scene(&bad_pow),
            Err(DecodeError::OutOfRange { field: "corner_power", command_index: 0 })
        );

        // dissolve_alpha > 1.0
        let mut bad_alpha = Vec::new();
        push_header(&mut bad_alpha, FLAG_TAHOE_GLASS, 12800, 8000, 0, 1);
        bad_alpha.push(OP_MESSAGE_BUBBLE);
        push_rect(&mut bad_alpha, 0.0, 0.0, 100.0, 40.0);
        for _ in 0..4 { push_f32(&mut bad_alpha, 12.0); }
        bad_alpha.push(0);
        for _ in 0..3 { bad_alpha.extend_from_slice(&0u32.to_le_bytes()); }
        push_f32(&mut bad_alpha, 0.0);
        push_f32(&mut bad_alpha, 0.0);
        push_f32(&mut bad_alpha, 1.5);
        assert_eq!(
            decode_encl_scene(&bad_alpha),
            Err(DecodeError::OutOfRange { field: "dissolve_alpha", command_index: 0 })
        );

        // Invalid flag bits
        let mut bad_flag_bits = Vec::new();
        push_header(&mut bad_flag_bits, FLAG_TAHOE_GLASS, 12800, 8000, 0, 1);
        bad_flag_bits.push(OP_AVATAR);
        push_rect(&mut bad_flag_bits, 0.0, 0.0, 40.0, 40.0);
        bad_flag_bits.extend_from_slice(&0u32.to_le_bytes());
        bad_flag_bits.extend_from_slice(&0u32.to_le_bytes());
        bad_flag_bits.push(0x80);
        assert_eq!(
            decode_encl_scene(&bad_flag_bits),
            Err(DecodeError::InvalidFlagBits { field: "avatar.flags", value: 0x80, command_index: 0 })
        );

        // Invalid UTF-8 text run
        let mut bad_utf8 = Vec::new();
        push_header(&mut bad_utf8, FLAG_TAHOE_GLASS, 12800, 8000, 0, 1);
        bad_utf8.push(OP_TEXT_RUN);
        push_f32(&mut bad_utf8, 0.0);
        push_f32(&mut bad_utf8, 0.0);
        push_f32(&mut bad_utf8, 100.0);
        push_f32(&mut bad_utf8, 14.0);
        bad_utf8.push(0);
        bad_utf8.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        bad_utf8.extend_from_slice(&2u16.to_le_bytes());
        bad_utf8.extend_from_slice(&[0xFF, 0xFE]);
        assert_eq!(
            decode_encl_scene(&bad_utf8),
            Err(DecodeError::InvalidUtf8Text { command_index: 0 })
        );

        // Trailing unconsumed byte
        let mut trailing = Vec::new();
        push_header(&mut trailing, FLAG_DARK, 12800, 8000, 0, 0);
        trailing.push(0xAA);
        assert_eq!(
            decode_encl_scene(&trailing),
            Err(DecodeError::TrailingBytes { remaining: 1 })
        );
    }

    #[test]
    fn enforces_upper_bounds_zero_size_glass_dash_and_text_control_sanitation() {
        // Oversized viewport (> 16384.0 pt)
        let mut big_vp = Vec::new();
        push_header(&mut big_vp, FLAG_DARK, MAX_VIEWPORT_TENTHS + 1, 8000, 0, 0);
        assert_eq!(
            decode_encl_scene(&big_vp),
            Err(DecodeError::InvalidViewport {
                w_tenths: MAX_VIEWPORT_TENTHS + 1,
                h_tenths: 8000,
            })
        );

        // Excessive glass pass count (> MAX_GLASS_PASSES)
        let mut too_many_glass = Vec::new();
        push_header(
            &mut too_many_glass,
            FLAG_DARK | FLAG_TAHOE_GLASS,
            12800,
            8000,
            MAX_GLASS_PASSES + 1,
            0,
        );
        assert_eq!(
            decode_encl_scene(&too_many_glass),
            Err(DecodeError::TooManyGlassPasses {
                count: MAX_GLASS_PASSES + 1,
            })
        );

        // Zero-width GlassPanel rejected
        let mut zero_glass = Vec::new();
        push_header(&mut zero_glass, FLAG_TAHOE_GLASS, 12800, 8000, 1, 1);
        zero_glass.push(OP_GLASS_PANEL);
        push_rect(&mut zero_glass, 0.0, 0.0, 0.0, 100.0);
        push_f32(&mut zero_glass, 12.0);
        push_f32(&mut zero_glass, 2.0);
        for _ in 0..7 {
            push_f32(&mut zero_glass, 0.5);
        }
        zero_glass.extend_from_slice(&0u32.to_le_bytes());
        zero_glass.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            decode_encl_scene(&zero_glass),
            Err(DecodeError::OutOfRange {
                field: "rect.w",
                command_index: 0,
            })
        );

        // Extreme optical blur_radius (1e30) rejected
        let mut huge_blur = Vec::new();
        push_header(&mut huge_blur, FLAG_TAHOE_GLASS, 12800, 8000, 1, 1);
        huge_blur.push(OP_GLASS_PANEL);
        push_rect(&mut huge_blur, 0.0, 0.0, 100.0, 100.0);
        push_f32(&mut huge_blur, 12.0);
        push_f32(&mut huge_blur, 2.0);
        push_f32(&mut huge_blur, 10.0); // refraction
        push_f32(&mut huge_blur, 10.0); // depth
        push_f32(&mut huge_blur, 0.2); // dispersion
        push_f32(&mut huge_blur, 1e30); // blur_radius
        push_f32(&mut huge_blur, 1.0); // saturation
        push_f32(&mut huge_blur, 0.5); // rim
        push_f32(&mut huge_blur, 0.5); // shadow_opacity
        huge_blur.extend_from_slice(&0u32.to_le_bytes());
        huge_blur.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            decode_encl_scene(&huge_blur),
            Err(DecodeError::OutOfRange {
                field: "blur_radius",
                command_index: 0,
            })
        );

        // Dashed MessageBubble with dash_len == 0 rejected
        let mut zero_dash = Vec::new();
        push_header(&mut zero_dash, FLAG_TAHOE_GLASS, 12800, 8000, 0, 1);
        zero_dash.push(OP_MESSAGE_BUBBLE);
        push_rect(&mut zero_dash, 0.0, 0.0, 100.0, 40.0);
        for _ in 0..4 {
            push_f32(&mut zero_dash, 12.0);
        }
        zero_dash.push(0x02); // dashed_stroke = true
        for _ in 0..3 {
            zero_dash.extend_from_slice(&0u32.to_le_bytes());
        }
        push_f32(&mut zero_dash, 0.0); // dash_len == 0
        push_f32(&mut zero_dash, 4.0);
        push_f32(&mut zero_dash, 1.0);
        assert_eq!(
            decode_encl_scene(&zero_dash),
            Err(DecodeError::OutOfRange {
                field: "dash_len",
                command_index: 0,
            })
        );

        // AudioCard bar_count > MAX_AUDIO_BARS rejected
        let mut too_many_bars = Vec::new();
        push_header(&mut too_many_bars, FLAG_TAHOE_GLASS, 12800, 8000, 0, 1);
        too_many_bars.push(OP_AUDIO_CARD);
        push_rect(&mut too_many_bars, 0.0, 0.0, 100.0, 40.0);
        too_many_bars.extend_from_slice(&(MAX_AUDIO_BARS + 1).to_le_bytes());
        too_many_bars.push(0);
        too_many_bars.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            decode_encl_scene(&too_many_bars),
            Err(DecodeError::OutOfRange {
                field: "bar_count",
                command_index: 0,
            })
        );

        // TextRun with ANSI escape, NUL, newline, C1, or BiDi override rejected
        for bad_text in [
            "hello\x1b[31mred",
            "hello\0world",
            "line1\nline2",
            "bidi\u{202E}spoof",
            "c1\u{0085}ctrl",
        ] {
            let mut bad_tr = Vec::new();
            push_header(&mut bad_tr, FLAG_TAHOE_GLASS, 12800, 8000, 0, 1);
            bad_tr.push(OP_TEXT_RUN);
            push_f32(&mut bad_tr, 0.0);
            push_f32(&mut bad_tr, 0.0);
            push_f32(&mut bad_tr, 100.0);
            push_f32(&mut bad_tr, 14.0);
            bad_tr.push(0);
            bad_tr.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            bad_tr.extend_from_slice(&(bad_text.len() as u16).to_le_bytes());
            bad_tr.extend_from_slice(bad_text.as_bytes());
            assert_eq!(
                decode_encl_scene(&bad_tr),
                Err(DecodeError::UnsafeTextControl { command_index: 0 })
            );
        }
    }

    fn push_styled(out: &mut Vec<u8>, weight: u8, align: u8, flags: u8, text: &[u8]) {
        out.push(OP_STYLED_TEXT);
        for v in [10.0, 20.0, 200.0, 15.0] {
            push_f32(out, v);
        }
        out.extend_from_slice(&[weight, align, flags]);
        out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        out.extend_from_slice(&(text.len() as u16).to_le_bytes());
        out.extend_from_slice(text);
    }

    fn push_clip(out: &mut Vec<u8>) {
        out.push(OP_PUSH_CLIP);
        push_rect(out, 0.0, 10.0, 300.0, 400.0);
        push_f32(out, 12.0);
        push_f32(out, 0.0);
    }

    fn push_icon(out: &mut Vec<u8>, id: u16) {
        out.push(OP_ICON);
        for v in [40.0, 40.0, 18.0] {
            push_f32(out, v);
        }
        out.extend_from_slice(&id.to_le_bytes());
        out.extend_from_slice(&0x0A84_FFFFu32.to_le_bytes());
    }

    fn push_art(out: &mut Vec<u8>, style: u8) {
        out.push(OP_ARTWORK);
        push_rect(out, 10.0, 10.0, 120.0, 90.0);
        push_f32(out, -5.0);
        push_f32(out, 16.0);
        out.push(style);
    }

    fn scene_of(count: u32, body: impl FnOnce(&mut Vec<u8>)) -> Result<DecodedEnclScene, DecodeError> {
        let mut buf = Vec::new();
        push_header(&mut buf, FLAG_DARK, 12800, 8000, 0, count);
        body(&mut buf);
        decode_encl_scene(&buf)
    }

    #[test]
    fn decodes_clip_icon_styled_text_and_artwork_opcodes() {
        let scene = scene_of(5, |b| {
            push_clip(b);
            push_icon(b, 1);
            push_styled(b, 2, 1, 3, "Hello Tahoe".as_bytes());
            push_art(b, 3);
            b.push(OP_POP_CLIP);
        })
        .expect("valid extended scene");
        assert_eq!(scene.text_runs(), vec!["Hello Tahoe"]);
        assert!(matches!(
            scene.commands[1],
            EnclDrawCmd::Icon { icon: EnclIcon::Search, .. }
        ));
        assert!(matches!(
            scene.commands[2],
            EnclDrawCmd::StyledText {
                weight: EnclWeight::Semibold,
                align: EnclAlign::Center,
                ellipsis: true,
                caret: true,
                ..
            }
        ));
        for (i, icon) in EnclIcon::ALL.iter().enumerate() {
            assert_eq!(*icon as usize, i + 1);
            assert_eq!(EnclIcon::from_wire(*icon as u16), Some(*icon));
        }
    }

    fn push_image(out: &mut Vec<u8>, source: u8, name: &str) {
        out.push(OP_IMAGE);
        out.push(source);
        push_rect(out, 10.0, 10.0, 120.0, 90.0);
        push_f32(out, 5.5);
        push_f32(out, 16.0);
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
    }

    #[test]
    fn image_opcode_takes_plain_file_names_only() {
        let scene = scene_of(2, |b| {
            push_image(b, 0, "ABC_0_Screenshot 9.41\u{202F}PM.png");
            push_image(b, 1, "avatar_00ff.jpg");
        })
        .expect("valid images");
        assert!(matches!(
            &scene.commands[0],
            EnclDrawCmd::Image { source: EnclImageSource::Attachments, name, .. } if name.starts_with("ABC_0")
        ));
        assert!(matches!(
            &scene.commands[1],
            EnclDrawCmd::Image { source: EnclImageSource::Avatars, .. }
        ));
        let long = "a".repeat(MAX_IMAGE_NAME_BYTES + 1);
        for bad in ["", ".", "..", "../x.png", "/etc/passwd", "a/b.png", "a\\b.png", ".hidden", &long] {
            assert_eq!(
                scene_of(1, |b| push_image(b, 0, bad)),
                Err(DecodeError::UnsafeFileName { command_index: 0 }),
                "{bad:?}"
            );
        }
        assert_eq!(
            scene_of(1, |b| push_image(b, 2, "a.png")),
            Err(DecodeError::InvalidFlagBits { field: "image.source", value: 2, command_index: 0 })
        );
    }

    #[test]
    fn extended_opcodes_reject_malformed_input_fail_closed() {
        assert_eq!(
            scene_of(1, push_clip),
            Err(DecodeError::UnbalancedClipStack { open: 1 })
        );
        assert_eq!(
            scene_of(1, |b| b.push(OP_POP_CLIP)),
            Err(DecodeError::ClipStackUnderflow { command_index: 0 })
        );
        assert_eq!(
            scene_of(MAX_CLIP_DEPTH as u32 + 1, |b| {
                for _ in 0..=MAX_CLIP_DEPTH {
                    push_clip(b);
                }
            }),
            Err(DecodeError::ClipStackOverflow { command_index: MAX_CLIP_DEPTH })
        );
        for bad in [0u16, EnclIcon::ALL.len() as u16 + 1, u16::MAX] {
            assert_eq!(
                scene_of(1, |b| push_icon(b, bad)),
                Err(DecodeError::UnknownIcon { icon: bad, command_index: 0 })
            );
        }
        for (w, a, f, field, value) in [
            (4u8, 0u8, 0u8, "styled_text.weight", 4u8),
            (0, 3, 0, "styled_text.align", 3),
            (0, 0, 4, "styled_text.flags", 4),
        ] {
            assert_eq!(
                scene_of(1, |b| push_styled(b, w, a, f, b"x")),
                Err(DecodeError::InvalidFlagBits { field, value, command_index: 0 })
            );
        }
        assert_eq!(
            scene_of(1, |b| push_styled(b, 0, 0, 0, "a\u{202E}b".as_bytes())),
            Err(DecodeError::UnsafeTextControl { command_index: 0 })
        );
        assert_eq!(
            scene_of(1, |b| push_styled(b, 0, 0, 0, &[0xFF, 0xFE])),
            Err(DecodeError::InvalidUtf8Text { command_index: 0 })
        );
        assert_eq!(
            scene_of(1, |b| push_art(b, ARTWORK_STYLE_COUNT)),
            Err(DecodeError::InvalidFlagBits {
                field: "artwork.style",
                value: ARTWORK_STYLE_COUNT,
                command_index: 0
            })
        );
        let mut nan = Vec::new();
        push_header(&mut nan, FLAG_DARK, 12800, 8000, 0, 1);
        nan.push(OP_PUSH_CLIP);
        push_rect(&mut nan, f32::NAN, 0.0, 1.0, 1.0);
        assert!(matches!(
            decode_encl_scene(&nan),
            Err(DecodeError::NonFiniteFloat { field: "rect.x", command_index: 0 })
        ));
    }

    fn push_audio_source(out: &mut Vec<u8>, source: u8, name: &str, duration_ms: u32) {
        out.push(OP_AUDIO_SOURCE);
        out.push(source);
        push_rect(out, 240.0, 120.0, 268.0, 48.0);
        out.extend_from_slice(&duration_ms.to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
    }

    #[test]
    fn audio_source_round_trips_and_rejects_unsafe_names() {
        let scene = scene_of(1, |b| push_audio_source(b, 0, "m1_0_voice.caf", 4200))
            .expect("valid OP_AUDIO_SOURCE");
        assert!(matches!(
            &scene.commands[0],
            EnclDrawCmd::AudioSource {
                source: EnclImageSource::Attachments,
                name,
                duration_ms: 4200,
                ..
            } if name == "m1_0_voice.caf"
        ));
        for bad in ["", ".", "..", "../voice.caf", "/etc/passwd", "sub/voice.caf", ".hidden.caf"] {
            assert_eq!(
                scene_of(1, |b| push_audio_source(b, 0, bad, 1000)),
                Err(DecodeError::UnsafeFileName { command_index: 0 }),
                "{bad:?}"
            );
        }
        assert_eq!(
            scene_of(1, |b| push_audio_source(b, 9, "voice.caf", 1000)),
            Err(DecodeError::InvalidFlagBits {
                field: "audio_source.source",
                value: 9,
                command_index: 0
            })
        );
    }
}
