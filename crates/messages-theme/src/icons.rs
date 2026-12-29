//! Messages-specific `zeno` vector icons, sculpted Apple Tapback glyphs, and emoji font bootstrap.

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::PathBuf;
use std::rc::Rc;

use messages_types::{Reaction, ThemeTokens};
use rust_glass::prelude::{Color, Context, Corner, Id, ImageId, Rect, TextStyle, Ui, Vec2, rect};
use zeno::{Cap, Fill, Join, Mask, Stroke, Transform};

/// Custom Messages vector icon set (6 classic Apple Tapbacks + 12 Messages chrome icons).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MsgIcon {
    TapbackHeart,
    TapbackThumbUp,
    TapbackThumbDown,
    TapbackHaha,
    TapbackExclaim,
    TapbackQuestion,
    SendArrow,
    ComposeSquarePencil,
    ReplyCurve,
    ShieldCheckPq3,
    Pin,
    BellSlash,
    Paperclip,
    Sparkles,
    TextFormatAa,
    EmojiFace,
    UnsendRotate,
    PollBars,
    Microphone,
    TrashCan,
    Phone,
    PhoneDown,
    Video,
    VideoOff,
    MicOff,
    Link,
    AlertCircle,
}

impl MsgIcon {
    /// Every [`MsgIcon`] variant in definition order.
    pub const ALL: &'static [MsgIcon] = &[
        MsgIcon::TapbackHeart,
        MsgIcon::TapbackThumbUp,
        MsgIcon::TapbackThumbDown,
        MsgIcon::TapbackHaha,
        MsgIcon::TapbackExclaim,
        MsgIcon::TapbackQuestion,
        MsgIcon::SendArrow,
        MsgIcon::ComposeSquarePencil,
        MsgIcon::ReplyCurve,
        MsgIcon::ShieldCheckPq3,
        MsgIcon::Pin,
        MsgIcon::BellSlash,
        MsgIcon::Paperclip,
        MsgIcon::Sparkles,
        MsgIcon::TextFormatAa,
        MsgIcon::EmojiFace,
        MsgIcon::UnsendRotate,
        MsgIcon::PollBars,
        MsgIcon::Microphone,
        MsgIcon::TrashCan,
        MsgIcon::Phone,
        MsgIcon::PhoneDown,
        MsgIcon::Video,
        MsgIcon::VideoOff,
        MsgIcon::MicOff,
        MsgIcon::Link,
        MsgIcon::AlertCircle,
    ];
}

enum VectorPart {
    Fill(&'static str),
    Line(&'static str, f32),
}

struct VectorSpec {
    parts: &'static [VectorPart],
    flip_y: bool,
}

const THUMB_UP_PARTS: &[VectorPart] = &[
    // Left cuff
    VectorPart::Fill(
        "M 3.2 10.6 C 3.2 9.9, 3.8 9.4, 4.5 9.4 L 6.3 9.4 C 7.0 9.4, 7.5 9.9, 7.5 10.6 \
         L 7.5 19.6 C 7.5 20.3, 7.0 20.8, 6.3 20.8 L 4.5 20.8 C 3.8 20.8, 3.2 20.3, 3.2 19.6 Z",
    ),
    // Sculpted thumb + fingers silhouette
    VectorPart::Fill(
        "M 9.1 10.5 C 9.7 9.6, 11.4 6.8, 12.1 4.2 C 12.4 3.2, 13.3 2.8, 14.2 3.0 \
         C 15.2 3.3, 15.7 4.4, 15.5 5.6 L 14.8 9.2 L 18.6 9.2 \
         C 20.1 9.2, 21.1 10.5, 20.8 12.0 L 19.7 17.8 \
         C 19.3 19.6, 17.9 20.8, 16.0 20.8 L 10.6 20.8 \
         C 9.6 20.8, 8.9 20.1, 8.9 19.1 L 8.9 11.3 C 8.9 11.0, 9.0 10.7, 9.1 10.5 Z",
    ),
];

fn icon_spec(icon: MsgIcon) -> VectorSpec {
    use VectorPart::{Fill, Line};
    match icon {
        MsgIcon::TapbackHeart => VectorSpec {
            parts: &[Fill(
                "M 12.0 21.0 C 11.5 21.0, 11.0 20.8, 10.6 20.4 \
                 C 5.6 16.5, 2.2 13.0, 2.2 8.7 C 2.2 5.4, 4.6 3.1, 7.6 3.1 \
                 C 9.5 3.1, 11.0 4.1, 12.0 5.7 C 13.0 4.1, 14.5 3.1, 16.4 3.1 \
                 C 19.4 3.1, 21.8 5.4, 21.8 8.7 C 21.8 13.0, 18.4 16.5, 13.4 20.4 \
                 C 13.0 20.8, 12.5 21.0, 12.0 21.0 Z",
            )],
            flip_y: false,
        },
        MsgIcon::TapbackThumbUp => VectorSpec {
            parts: THUMB_UP_PARTS,
            flip_y: false,
        },
        MsgIcon::TapbackThumbDown => VectorSpec {
            parts: THUMB_UP_PARTS,
            flip_y: true,
        },
        MsgIcon::TapbackHaha => VectorSpec {
            parts: &[
                // Upper "HA" tilted playfully
                Line("M 3.2 4.0 L 3.8 10.6 M 7.8 3.3 L 8.4 9.9 M 3.5 7.3 L 8.1 6.6", 2.15),
                Line("M 10.8 9.8 L 13.0 2.9 L 15.8 9.1 M 11.7 7.4 L 14.8 6.9", 2.15),
                // Lower "HA" offset right & down
                Line("M 8.2 14.0 L 8.8 20.6 M 12.8 13.3 L 13.4 19.9 M 8.5 17.3 L 13.1 16.6", 2.15),
                Line("M 15.8 19.8 L 18.0 12.9 L 20.8 19.1 M 16.7 17.4 L 19.8 16.9", 2.15),
            ],
            flip_y: false,
        },
        MsgIcon::TapbackExclaim => VectorSpec {
            parts: &[
                Line("M 8.0 4.3 L 8.8 14.0", 2.9),
                Fill("M 10.9 18.8 A 1.9 1.9 0 1 1 7.1 18.8 A 1.9 1.9 0 1 1 10.9 18.8 Z"),
                Line("M 16.0 4.3 L 15.2 14.0", 2.9),
                Fill("M 16.9 18.8 A 1.9 1.9 0 1 1 13.1 18.8 A 1.9 1.9 0 1 1 16.9 18.8 Z"),
            ],
            flip_y: false,
        },
        MsgIcon::TapbackQuestion => VectorSpec {
            parts: &[
                Line(
                    "M 7.5 8.2 C 7.5 5.2, 9.7 3.5, 12.3 3.5 \
                     C 14.9 3.5, 16.9 5.1, 16.9 7.6 \
                     C 16.9 10.1, 14.2 11.2, 12.7 12.4 \
                     C 12.1 12.9, 11.9 13.6, 11.9 14.7",
                    2.95,
                ),
                Fill("M 13.9 19.1 A 1.95 1.95 0 1 1 10.0 19.1 A 1.95 1.95 0 1 1 13.9 19.1 Z"),
            ],
            flip_y: false,
        },
        MsgIcon::SendArrow => VectorSpec {
            parts: &[Line("M 12.0 19.0 L 12.0 5.3 M 6.3 11.0 L 12.0 5.3 L 17.7 11.0", 2.4)],
            flip_y: false,
        },
        MsgIcon::ComposeSquarePencil => VectorSpec {
            parts: &[
                Line(
                    "M 11.6 4.8 L 6.2 4.8 C 4.7 4.8, 4.0 5.5, 4.0 7.0 \
                     L 4.0 17.8 C 4.0 19.3, 4.7 20.0, 6.2 20.0 \
                     L 17.0 20.0 C 18.5 20.0, 19.2 19.3, 19.2 17.8 L 19.2 12.4",
                    1.9,
                ),
                Line(
                    "M 10.0 14.0 L 10.8 10.6 L 17.9 3.5 C 18.6 2.8, 19.8 2.8, 20.5 3.5 \
                     C 21.2 4.2, 21.2 5.4, 20.5 6.1 L 13.4 13.2 Z",
                    1.85,
                ),
            ],
            flip_y: false,
        },
        MsgIcon::ReplyCurve => VectorSpec {
            parts: &[Line(
                "M 9.6 5.8 L 4.0 11.1 L 9.6 16.4 \
                 M 4.6 11.1 L 14.0 11.1 C 17.7 11.1, 20.0 13.3, 20.0 17.0 L 20.0 19.0",
                2.1,
            )],
            flip_y: false,
        },
        MsgIcon::ShieldCheckPq3 => VectorSpec {
            parts: &[
                Line(
                    "M 12.0 3.0 L 19.2 5.8 L 19.2 11.5 \
                     C 19.2 16.0, 16.0 19.4, 12.0 21.0 \
                     C 8.0 19.4, 4.8 16.0, 4.8 11.5 L 4.8 5.8 Z",
                    1.9,
                ),
                Line("M 8.6 12.1 L 11.0 14.6 L 15.8 9.6", 2.0),
            ],
            flip_y: false,
        },
        MsgIcon::Pin => VectorSpec {
            parts: &[
                Fill(
                    "M 13.6 3.2 L 20.8 10.4 C 21.3 10.9, 21.2 11.8, 20.5 12.1 \
                     L 18.3 12.8 L 14.7 16.4 L 14.4 18.5 C 14.3 19.2, 13.4 19.5, 12.9 19.0 \
                     L 5.0 11.1 C 4.5 10.6, 4.8 9.7, 5.5 9.6 L 7.6 9.3 \
                     L 11.2 5.7 L 11.9 3.5 C 12.2 2.8, 13.1 2.7, 13.6 3.2 Z",
                ),
                Line("M 9.0 15.0 L 4.2 19.8", 2.1),
            ],
            flip_y: false,
        },
        MsgIcon::BellSlash => VectorSpec {
            parts: &[
                Line(
                    "M 6.4 10.2 C 6.4 6.8, 8.7 4.4, 12.0 4.4 \
                     C 15.3 4.4, 17.6 6.8, 17.6 10.2 \
                     C 17.6 13.4, 18.8 15.2, 19.5 16.6 L 4.5 16.6 \
                     C 5.2 15.2, 6.4 13.4, 6.4 10.2 Z \
                     M 9.8 19.6 C 10.4 20.5, 11.1 20.9, 12.0 20.9 \
                     C 12.9 20.9, 13.6 20.5, 14.2 19.6",
                    1.85,
                ),
                Line("M 4.0 4.0 L 20.0 20.0", 2.1),
            ],
            flip_y: false,
        },
        MsgIcon::Paperclip => VectorSpec {
            parts: &[Line(
                "M 16.8 6.8 L 8.2 15.4 C 7.0 16.6, 7.0 18.5, 8.2 19.7 \
                 C 9.4 20.9, 11.3 20.9, 12.5 19.7 L 19.6 12.6 \
                 C 21.4 10.8, 21.4 7.9, 19.6 6.1 \
                 C 17.8 4.3, 14.9 4.3, 13.1 6.1 L 5.8 13.4 \
                 C 4.6 14.6, 4.6 16.4, 5.8 17.6",
                1.95,
            )],
            flip_y: false,
        },
        MsgIcon::Sparkles => VectorSpec {
            parts: &[
                // Primary 4-point starburst
                Fill(
                    "M 10.4 3.4 C 10.8 8.0, 12.4 9.6, 17.0 10.0 \
                     C 12.4 10.4, 10.8 12.0, 10.4 16.6 \
                     C 10.0 12.0, 8.4 10.4, 3.8 10.0 \
                     C 8.4 9.6, 10.0 8.0, 10.4 3.4 Z",
                ),
                // Upper-right small sparkle
                Fill(
                    "M 18.2 3.2 C 18.4 5.2, 19.0 5.8, 21.0 6.0 \
                     C 19.0 6.2, 18.4 6.8, 18.2 8.8 \
                     C 18.0 6.8, 17.4 6.2, 15.4 6.0 \
                     C 17.4 5.8, 18.0 5.2, 18.2 3.2 Z",
                ),
                // Lower-right accent sparkle
                Fill(
                    "M 16.8 13.6 C 17.1 16.0, 17.8 16.7, 20.2 17.0 \
                     C 17.8 17.3, 17.1 18.0, 16.8 20.4 \
                     C 16.5 18.0, 15.8 17.3, 13.4 17.0 \
                     C 15.8 16.7, 16.5 16.0, 16.8 13.6 Z",
                ),
            ],
            flip_y: false,
        },
        MsgIcon::TextFormatAa => VectorSpec {
            parts: &[
                // Capital A
                Line("M 3.2 18.2 L 7.6 6.0 L 12.0 18.2 M 4.6 14.5 L 10.6 14.5", 1.95),
                // Lowercase a
                Line(
                    "M 14.4 11.4 C 15.2 10.4, 16.4 10.0, 17.7 10.2 \
                     C 19.2 10.4, 20.2 11.4, 20.2 13.0 L 20.2 18.2 \
                     M 20.2 14.4 L 16.8 14.4 C 15.1 14.4, 14.0 15.2, 14.0 16.4 \
                     C 14.0 17.6, 15.0 18.4, 16.6 18.4 C 18.1 18.4, 19.4 17.6, 20.2 16.4",
                    1.9,
                ),
            ],
            flip_y: false,
        },
        MsgIcon::EmojiFace => VectorSpec {
            parts: &[
                Line("M 21.0 12.0 A 9.0 9.0 0 1 1 3.0 12.0 A 9.0 9.0 0 1 1 21.0 12.0 Z", 1.9),
                Fill("M 10.3 9.7 A 1.35 1.35 0 1 1 7.6 9.7 A 1.35 1.35 0 1 1 10.3 9.7 Z"),
                Fill("M 16.4 9.7 A 1.35 1.35 0 1 1 13.7 9.7 A 1.35 1.35 0 1 1 16.4 9.7 Z"),
                Line("M 8.2 14.2 C 9.2 16.3, 10.5 17.1, 12.0 17.1 C 13.5 17.1, 14.8 16.3, 15.8 14.2", 1.9),
            ],
            flip_y: false,
        },
        MsgIcon::UnsendRotate => VectorSpec {
            parts: &[Line(
                "M 5.4 9.6 C 6.6 6.2, 9.6 4.2, 13.1 4.4 \
                 C 17.3 4.7, 20.2 8.2, 19.9 12.4 \
                 C 19.6 16.6, 16.1 19.8, 11.9 19.6 \
                 C 9.3 19.5, 7.1 18.2, 5.7 16.2 \
                 M 4.4 5.4 L 5.0 10.1 L 9.8 9.4",
                2.0,
            )],
            flip_y: false,
        },
        MsgIcon::PollBars => VectorSpec {
            parts: &[
                Line("M 4.5 5.0 L 4.5 19.0", 2.0),
                Line("M 7.8 7.5 L 19.2 7.5", 2.8),
                Line("M 7.8 12.0 L 14.6 12.0", 2.8),
                Line("M 7.8 16.5 L 17.0 16.5", 2.8),
            ],
            flip_y: false,
        },
        MsgIcon::Microphone => VectorSpec {
            parts: &[
                // Rounded mic capsule
                Fill(
                    "M 12.0 3.2 C 13.9 3.2, 15.2 4.5, 15.2 6.4 L 15.2 11.4 \
                     C 15.2 13.3, 13.9 14.6, 12.0 14.6 C 10.1 14.6, 8.8 13.3, 8.8 11.4 \
                     L 8.8 6.4 C 8.8 4.5, 10.1 3.2, 12.0 3.2 Z",
                ),
                // Cradle U-arc + stem + base
                Line(
                    "M 6.0 10.8 C 6.0 14.3, 8.5 17.0, 12.0 17.0 \
                     C 15.5 17.0, 18.0 14.3, 18.0 10.8 \
                     M 12.0 17.0 L 12.0 20.6 M 8.6 20.6 L 15.4 20.6",
                    2.0,
                ),
            ],
            flip_y: false,
        },
        MsgIcon::TrashCan => VectorSpec {
            parts: &[
                // Top lid & handle
                Line("M 4.4 6.6 L 19.6 6.6 M 9.4 6.6 L 10.0 4.0 L 14.0 4.0 L 14.6 6.6", 1.9),
                // Tapered bin body + inner slats
                Line(
                    "M 6.6 6.6 L 7.6 19.2 C 7.7 20.1, 8.4 20.6, 9.3 20.6 L 14.7 20.6 \
                     C 15.6 20.6, 16.3 20.1, 16.4 19.2 L 17.4 6.6 \
                     M 10.2 10.4 L 10.5 17.2 M 13.8 10.4 L 13.5 17.2",
                    1.85,
                ),
            ],
            flip_y: false,
        },
        MsgIcon::Phone => VectorSpec {
            parts: &[Fill(
                "M 6.6 3.2 C 7.4 3.0, 8.2 3.4, 8.6 4.1 L 10.1 7.0 \
                 C 10.4 7.7, 10.2 8.6, 9.6 9.1 L 8.2 10.2 \
                 C 9.3 12.6, 11.4 14.7, 13.8 15.8 L 14.9 14.4 \
                 C 15.4 13.8, 16.3 13.6, 17.0 13.9 L 19.9 15.4 \
                 C 20.6 15.8, 21.0 16.6, 20.8 17.4 L 20.2 19.5 \
                 C 20.0 20.4, 19.1 21.0, 18.2 21.0 \
                 C 10.3 20.6, 3.4 13.7, 3.0 5.8 \
                 C 3.0 4.9, 3.6 4.0, 4.5 3.8 Z",
            )],
            flip_y: false,
        },
        MsgIcon::PhoneDown => VectorSpec {
            parts: &[Fill(
                "M 2.6 12.6 C 5.6 9.4, 18.4 9.4, 21.4 12.6 \
                 C 22.0 13.2, 22.1 14.2, 21.5 14.8 L 19.9 16.3 \
                 C 19.3 16.9, 18.4 16.9, 17.7 16.4 L 15.6 14.9 \
                 C 15.1 14.5, 14.9 13.9, 15.0 13.3 L 15.1 12.5 \
                 C 13.1 12.0, 10.9 12.0, 8.9 12.5 L 9.0 13.3 \
                 C 9.1 13.9, 8.9 14.5, 8.4 14.9 L 6.3 16.4 \
                 C 5.6 16.9, 4.7 16.9, 4.1 16.3 L 2.5 14.8 \
                 C 1.9 14.2, 2.0 13.2, 2.6 12.6 Z",
            )],
            flip_y: false,
        },
        MsgIcon::Video => VectorSpec {
            parts: &[
                // Rounded camera body
                Fill(
                    "M 4.6 6.4 L 13.6 6.4 C 14.9 6.4, 15.8 7.3, 15.8 8.6 \
                     L 15.8 15.4 C 15.8 16.7, 14.9 17.6, 13.6 17.6 \
                     L 4.6 17.6 C 3.3 17.6, 2.4 16.7, 2.4 15.4 \
                     L 2.4 8.6 C 2.4 7.3, 3.3 6.4, 4.6 6.4 Z",
                ),
                // Right-side optical cone
                Fill(
                    "M 16.7 10.0 L 20.4 7.5 C 21.0 7.1, 21.7 7.5, 21.7 8.3 \
                     L 21.7 15.7 C 21.7 16.5, 21.0 16.9, 20.4 16.5 L 16.7 14.0 Z",
                ),
            ],
            flip_y: false,
        },
        MsgIcon::VideoOff => VectorSpec {
            parts: &[
                Line(
                    "M 4.8 6.8 L 13.4 6.8 C 14.6 6.8, 15.4 7.6, 15.4 8.8 \
                     L 15.4 15.2 C 15.4 16.4, 14.6 17.2, 13.4 17.2 \
                     L 4.8 17.2 C 3.6 17.2, 2.8 16.4, 2.8 15.2 \
                     L 2.8 8.8 C 2.8 7.6, 3.6 6.8, 4.8 6.8 Z",
                    1.85,
                ),
                Line("M 16.0 10.3 L 20.8 7.6 L 20.8 16.4 L 16.0 13.7 Z", 1.8),
                Line("M 3.6 3.6 L 20.4 20.4", 2.2),
            ],
            flip_y: false,
        },
        MsgIcon::MicOff => VectorSpec {
            parts: &[
                Line(
                    "M 12.0 3.6 C 13.6 3.6, 14.8 4.8, 14.8 6.4 L 14.8 11.2 \
                     C 14.8 12.8, 13.6 14.0, 12.0 14.0 C 10.4 14.0, 9.2 12.8, 9.2 11.2 \
                     L 9.2 6.4 C 9.2 4.8, 10.4 3.6, 12.0 3.6 Z",
                    1.85,
                ),
                Line(
                    "M 6.2 10.8 C 6.2 14.2, 8.6 16.8, 12.0 16.8 \
                     C 15.4 16.8, 17.8 14.2, 17.8 10.8 \
                     M 12.0 16.8 L 12.0 20.4 M 8.8 20.4 L 15.2 20.4",
                    1.85,
                ),
                Line("M 3.6 3.6 L 20.4 20.4", 2.2),
            ],
            flip_y: false,
        },
        MsgIcon::Link => VectorSpec {
            parts: &[
                Line(
                    "M 10.2 13.8 C 9.0 12.6, 9.0 10.6, 10.2 9.4 L 13.8 5.8 \
                     C 15.0 4.6, 17.0 4.6, 18.2 5.8 C 19.4 7.0, 19.4 9.0, 18.2 10.2 L 16.3 12.1",
                    2.05,
                ),
                Line(
                    "M 13.8 10.2 C 15.0 11.4, 15.0 13.4, 13.8 14.6 L 10.2 18.2 \
                     C 9.0 19.4, 7.0 19.4, 5.8 18.2 C 4.6 17.0, 4.6 15.0, 5.8 13.8 L 7.7 11.9",
                    2.05,
                ),
            ],
            flip_y: false,
        },
        MsgIcon::AlertCircle => VectorSpec {
            parts: &[
                Line("M 21.0 12.0 A 9.0 9.0 0 1 1 3.0 12.0 A 9.0 9.0 0 1 1 21.0 12.0 Z", 2.0),
                Line("M 12.0 7.4 L 12.0 13.2", 2.2),
                Fill("M 13.4 16.8 A 1.4 1.4 0 1 1 10.6 16.8 A 1.4 1.4 0 1 1 13.4 16.8 Z"),
            ],
            flip_y: false,
        },
    }
}

/// Rasterize a [`MsgIcon`] into an alpha coverage buffer (`px × px`, 1 byte per pixel).
pub fn rasterize_icon_mask(icon: MsgIcon, px: u32) -> Vec<u8> {
    let n = px.max(4);
    let mut out = vec![0u8; (n * n) as usize];
    let spec = icon_spec(icon);
    let s = n as f32 / 24.0;
    let xform = if spec.flip_y {
        Transform::new(s, 0.0, 0.0, -s, 0.0, n as f32)
    } else {
        Transform::scale(s, s)
    };

    if spec.parts.len() == 1 {
        match spec.parts[0] {
            VectorPart::Fill(d) => {
                Mask::new(d)
                    .size(n, n)
                    .transform(Some(xform))
                    .style(Fill::NonZero)
                    .render_into(&mut out, None);
            }
            VectorPart::Line(d, stroke_w) => {
                Mask::new(d)
                    .size(n, n)
                    .transform(Some(xform))
                    .style(Stroke::new(stroke_w).cap(Cap::Round).join(Join::Round))
                    .render_into(&mut out, None);
            }
        }
        return out;
    }

    let mut scratch = vec![0u8; out.len()];
    for part in spec.parts {
        scratch.fill(0);
        match *part {
            VectorPart::Fill(d) => {
                Mask::new(d)
                    .size(n, n)
                    .transform(Some(xform))
                    .style(Fill::NonZero)
                    .render_into(&mut scratch, None);
            }
            VectorPart::Line(d, stroke_w) => {
                Mask::new(d)
                    .size(n, n)
                    .transform(Some(xform))
                    .style(Stroke::new(stroke_w).cap(Cap::Round).join(Join::Round))
                    .render_into(&mut scratch, None);
            }
        }
        for (o, b) in out.iter_mut().zip(&scratch) {
            *o = (*o).max(*b);
        }
    }
    out
}

#[derive(Clone, Default)]
struct MsgIconCache {
    sprites: Rc<RefCell<HashMap<(MsgIcon, u32), ImageId>>>,
}

fn cached_icon_sprite(ui: &mut Ui, icon: MsgIcon, px: u32) -> ImageId {
    let cache_id = Id::new("messages_theme::msg_icon_cache");
    if let Some(cache) = ui.ctx.try_get::<MsgIconCache>(cache_id) {
        if let Some(&id) = cache.sprites.borrow().get(&(icon, px)) {
            return id;
        }
        let mask = rasterize_icon_mask(icon, px);
        let mut rgba = Vec::with_capacity(mask.len() * 4);
        for a in mask {
            rgba.extend_from_slice(&[255, 255, 255, a]);
        }
        let id = ui.ctx.add_image(px, px, rgba);
        cache.sprites.borrow_mut().insert((icon, px), id);
        return id;
    }

    let cache = MsgIconCache::default();
    let mask = rasterize_icon_mask(icon, px);
    let mut rgba = Vec::with_capacity(mask.len() * 4);
    for a in mask {
        rgba.extend_from_slice(&[255, 255, 255, a]);
    }
    let id = ui.ctx.add_image(px, px, rgba);
    cache.sprites.borrow_mut().insert((icon, px), id);
    ui.ctx.set(cache_id, cache);
    id
}

/// Paint a Messages vector icon centered at `center` with nominal `size` points and `color` tint.
///
/// Icons are rasterized once per `(icon, pixel_size)` via `zeno` and cached as GPU sprites in
/// `ui.ctx` for zero-allocation 120 Hz rendering.
pub fn paint_icon(ui: &mut Ui, center: Vec2, size: f32, icon: MsgIcon, color: Color) {
    if size <= 0.5 || color.a <= 0.002 {
        return;
    }
    let bounds = Rect::from_center_size(center, Vec2::splat(size));
    if !bounds.intersects(&ui.clip) {
        return;
    }
    let ppp = ui.ctx.pixels_per_point.clamp(0.5, 4.0);
    // Bucket pixel rasterization sizes so animated icons (Love hearts, Tapback springs) never
    // churn zeno rasterization or accumulate dozens of unfreed intermediate-size GPU textures,
    // while keeping small static UI icons crisp at exact HiDPI sizes.
    let raw = (size * ppp).clamp(8.0, 128.0);
    let px = if raw <= 36.0 {
        ((raw / 2.0).round() * 2.0) as u32
    } else if raw <= 52.0 {
        ((raw / 4.0).round() * 4.0) as u32
    } else if raw <= 72.0 {
        64
    } else {
        128
    };
    let sprite = cached_icon_sprite(ui, icon, px);
    let snapped = if ((size * ppp) - px as f32).abs() < 0.51 {
        bounds.snap(ppp)
    } else {
        bounds
    };
    ui.painter()
        .image(snapped, 0.0, sprite, rect(0.0, 0.0, 1.0, 1.0), color);
}

/// Paint a Tapback reaction glyph (classic sculpted Apple vector or custom emoji) centered at `center`.
pub fn paint_tapback_glyph(
    ui: &mut Ui,
    center: Vec2,
    size: f32,
    reaction: &Reaction,
    is_mine: bool,
    tokens: &ThemeTokens,
) {
    let fg = if is_mine {
        Color::WHITE
    } else if matches!(reaction, Reaction::Heart) {
        tokens.tapback_heart_accent
    } else {
        tokens.incoming_text_primary
    };
    match reaction {
        Reaction::Heart => paint_icon(ui, center, size, MsgIcon::TapbackHeart, fg),
        Reaction::Like => paint_icon(ui, center, size, MsgIcon::TapbackThumbUp, fg),
        Reaction::Dislike => paint_icon(ui, center, size, MsgIcon::TapbackThumbDown, fg),
        Reaction::Laugh => paint_icon(ui, center, size, MsgIcon::TapbackHaha, fg),
        Reaction::Emphasize => paint_icon(ui, center, size, MsgIcon::TapbackExclaim, fg),
        Reaction::Question => paint_icon(ui, center, size, MsgIcon::TapbackQuestion, fg),
        Reaction::Emoji(s) => {
            let bounds = Rect::from_center_size(center, Vec2::splat(size));
            let layout = ui.layout_text(s, &TextStyle::new((size * 0.78).max(9.0)));
            ui.painter().text_centered(bounds, &layout, Color::WHITE, 1.0);
        }
        Reaction::Sticker => {
            let badge = Rect::from_center_size(center, Vec2::splat(size * 0.78));
            ui.painter().fill(badge, Corner::Radius(4.0), fg.alpha(0.22));
            paint_icon(ui, center, size * 0.72, MsgIcon::Sparkles, fg);
        }
    }
}

/// Startup emoji and fallback interface font loader for `rust-glass`'s [`Context::text`].
pub struct FontBootstrap;

impl FontBootstrap {
    /// Discover and load preferred interface and color emoji fonts into `ctx.text` if available.
    ///
    /// Returns `true` if at least one font file was found and registered.
    pub fn install_fonts(ctx: &mut Context) -> bool {
        let mut loaded_any = false;
        let home = std::env::var_os("HOME").map(PathBuf::from);

        // 1. Optional crisp UI sans font if system fontdb fell back to generic/DejaVu.
        if ctx.text.sans == "sans-serif" || ctx.text.sans == "DejaVu Sans" {
            let mut sans_candidates: Vec<(PathBuf, &'static str)> = vec![
                (PathBuf::from("/usr/share/fonts/truetype/inter/Inter-Regular.ttf"), "Inter"),
                (PathBuf::from("/usr/share/fonts/opentype/inter/Inter-Regular.otf"), "Inter"),
                (PathBuf::from("/usr/share/fonts/inter/Inter-Regular.ttf"), "Inter"),
                (PathBuf::from("/usr/share/fonts/inter/InterVariable.ttf"), "Inter Variable"),
                (PathBuf::from("/usr/share/fonts/truetype/inter/InterVariable.ttf"), "Inter"),
            ];
            if let Some(h) = &home {
                sans_candidates.push((h.join(".local/share/fonts/SF-Pro-Text-Regular.otf"), "SF Pro Text"));
                sans_candidates.push((h.join(".local/share/fonts/Inter-Regular.ttf"), "Inter"));
            }
            for (path, family) in sans_candidates {
                if let Ok(bytes) = std::fs::read(&path) {
                    ctx.text.add_font(bytes);
                    ctx.text.sans = family.to_owned();
                    loaded_any = true;
                    break;
                }
            }
        }

        // 2. Color emoji font discovery for full-color emoji & custom emoji Tapbacks.
        let mut emoji_candidates = vec![
            PathBuf::from("/usr/share/fonts/truetype/noto/NotoColorEmoji.ttf"),
            PathBuf::from("/usr/share/fonts/noto/NotoColorEmoji.ttf"),
            PathBuf::from("/usr/share/fonts/google-noto-emoji/NotoColorEmoji.ttf"),
            PathBuf::from("/usr/share/fonts/truetype/ancient-scripts/Symbola_hint.ttf"),
            PathBuf::from("/usr/share/fonts/truetype/twemoji/TwemojiMozilla.ttf"),
        ];
        if let Some(h) = &home {
            emoji_candidates.insert(0, h.join(".local/share/fonts/AppleColorEmoji.ttc"));
            emoji_candidates.insert(1, h.join(".local/share/fonts/NotoColorEmoji.ttf"));
        }
        for path in emoji_candidates {
            if let Ok(bytes) = std::fs::read(&path) {
                ctx.text.add_font(bytes);
                loaded_any = true;
                break;
            }
        }

        loaded_any
    }
}
