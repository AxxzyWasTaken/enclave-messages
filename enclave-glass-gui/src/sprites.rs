//! CPU-rasterized sprites: vector icons, the bubble tail, and picture cards.

use enclave_glass_host::EnclIcon;
use zeno::{Cap, Fill, Join, Mask, Stroke, Transform};

/// Side of the square grid the icon paths are drawn on.
const ICON_GRID: f32 = 24.0;

/// Logical size of the tail sprite.
pub const TAIL_SIZE_PT: f32 = 26.0;
/// Where the bubble's side edge sits inside the outgoing tail sprite.
pub const TAIL_EDGE_X_PT: f32 = 20.0;
/// Where the bubble's bottom edge sits inside the tail sprite.
pub const TAIL_BOTTOM_Y_PT: f32 = 25.0;

const TAIL_PATH: &str = "M 2.0 8.0 L 19.8 8.0 C 20.0 9.5, 20.0 12.0, 20.0 14.0 \
     C 20.0 20.0, 21.4 23.6, 25.0 24.5 C 25.4 24.6, 25.4 25.0, 24.9 25.05 \
     C 20.6 25.4, 16.6 24.0, 13.2 21.2 C 9.6 24.4, 6.0 25.0, 2.0 25.0 Z";

enum Part {
    Fill(&'static str),
    Line(&'static str, f32),
}

const THUMB: &[Part] = &[
    Part::Fill(
        "M 3.2 10.6 C 3.2 9.9, 3.8 9.4, 4.5 9.4 L 6.3 9.4 C 7.0 9.4, 7.5 9.9, 7.5 10.6 \
         L 7.5 19.6 C 7.5 20.3, 7.0 20.8, 6.3 20.8 L 4.5 20.8 C 3.8 20.8, 3.2 20.3, 3.2 19.6 Z",
    ),
    Part::Fill(
        "M 9.1 10.5 C 9.7 9.6, 11.4 6.8, 12.1 4.2 C 12.4 3.2, 13.3 2.8, 14.2 3.0 \
         C 15.2 3.3, 15.7 4.4, 15.5 5.6 L 14.8 9.2 L 18.6 9.2 \
         C 20.1 9.2, 21.1 10.5, 20.8 12.0 L 19.7 17.8 \
         C 19.3 19.6, 17.9 20.8, 16.0 20.8 L 10.6 20.8 \
         C 9.6 20.8, 8.9 20.1, 8.9 19.1 L 8.9 11.3 C 8.9 11.0, 9.0 10.7, 9.1 10.5 Z",
    ),
];

const BELL: &str = "M 6.4 10.2 C 6.4 6.8, 8.7 4.4, 12.0 4.4 C 15.3 4.4, 17.6 6.8, 17.6 10.2 \
     C 17.6 13.4, 18.8 15.2, 19.5 16.6 L 4.5 16.6 C 5.2 15.2, 6.4 13.4, 6.4 10.2 Z \
     M 9.8 19.6 C 10.4 20.5, 11.1 20.9, 12.0 20.9 C 12.9 20.9, 13.6 20.5, 14.2 19.6";

const FRAME: &str = "M 6.2 4.6 L 17.8 4.6 C 19.4 4.6, 20.6 5.8, 20.6 7.4 L 20.6 16.6 \
     C 20.6 18.2, 19.4 19.4, 17.8 19.4 L 6.2 19.4 C 4.6 19.4, 3.4 18.2, 3.4 16.6 \
     L 3.4 7.4 C 3.4 5.8, 4.6 4.6, 6.2 4.6 Z";

const PERSON_HEAD: &str = "M 16.4 8.2 A 4.4 4.4 0 1 1 7.6 8.2 A 4.4 4.4 0 1 1 16.4 8.2 Z";
const PERSON_BODY: &str = "M 3.8 20.4 C 3.8 16.4, 7.4 14.2, 12.0 14.2 C 16.6 14.2, 20.2 16.4, 20.2 20.4 \
     C 20.2 21.0, 19.8 21.3, 19.2 21.3 L 4.8 21.3 C 4.2 21.3, 3.8 21.0, 3.8 20.4 Z";

const RING: &str = "M 21.0 12.0 A 9.0 9.0 0 1 1 3.0 12.0 A 9.0 9.0 0 1 1 21.0 12.0 Z";

fn icon_parts(icon: EnclIcon) -> &'static [Part] {
    use Part::{Fill, Line};
    match icon {
        EnclIcon::Search => &[
            Line("M 16.6 10.4 A 6.2 6.2 0 1 1 4.2 10.4 A 6.2 6.2 0 1 1 16.6 10.4 Z", 2.0),
            Line("M 15.0 15.0 L 20.0 20.0", 2.3),
        ],
        EnclIcon::Filter => &[
            Line("M 4.2 7.4 L 19.8 7.4", 2.0),
            Line("M 7.2 12.2 L 16.8 12.2", 2.0),
            Line("M 10.0 17.0 L 14.0 17.0", 2.0),
        ],
        EnclIcon::Compose => &[
            Line(
                "M 11.6 4.8 L 6.2 4.8 C 4.7 4.8, 4.0 5.5, 4.0 7.0 L 4.0 17.8 C 4.0 19.3, 4.7 20.0, 6.2 20.0 \
                 L 17.0 20.0 C 18.5 20.0, 19.2 19.3, 19.2 17.8 L 19.2 12.4",
                1.9,
            ),
            Line(
                "M 10.0 14.0 L 10.8 10.6 L 17.9 3.5 C 18.6 2.8, 19.8 2.8, 20.5 3.5 \
                 C 21.2 4.2, 21.2 5.4, 20.5 6.1 L 13.4 13.2 Z",
                1.85,
            ),
        ],
        EnclIcon::Gear => &[
            Line("M 18.2 12.0 A 6.2 6.2 0 1 1 5.8 12.0 A 6.2 6.2 0 1 1 18.2 12.0 Z", 2.0),
            Line("M 14.3 12.0 A 2.3 2.3 0 1 1 9.7 12.0 A 2.3 2.3 0 1 1 14.3 12.0 Z", 1.6),
            Line(
                "M 19.0 12.0 L 20.6 12.0 M 5.0 12.0 L 3.4 12.0 M 12.0 5.0 L 12.0 3.4 M 12.0 19.0 L 12.0 20.6 \
                 M 16.95 7.05 L 18.1 5.9 M 7.05 7.05 L 5.9 5.9 M 16.95 16.95 L 18.1 18.1 M 7.05 16.95 L 5.9 18.1",
                2.9,
            ),
        ],
        EnclIcon::Info => &[
            Line(RING, 1.8),
            Fill("M 13.35 7.9 A 1.35 1.35 0 1 1 10.65 7.9 A 1.35 1.35 0 1 1 13.35 7.9 Z"),
            Line("M 10.6 11.3 L 12.2 11.3 L 12.2 16.6 M 10.2 16.6 L 14.2 16.6", 1.8),
        ],
        EnclIcon::Plus => &[Line("M 12.0 4.6 L 12.0 19.4 M 4.6 12.0 L 19.4 12.0", 2.2)],
        EnclIcon::SendArrow => &[Line("M 12.0 19.0 L 12.0 5.3 M 6.3 11.0 L 12.0 5.3 L 17.7 11.0", 2.5)],
        EnclIcon::Close => &[Line("M 5.6 5.6 L 18.4 18.4 M 18.4 5.6 L 5.6 18.4", 2.6)],
        EnclIcon::Check => &[Line("M 4.6 12.8 L 9.8 18.0 L 19.6 6.6", 2.7)],
        EnclIcon::ChevronLeft => &[Line("M 15.0 4.8 L 8.0 12.0 L 15.0 19.2", 2.5)],
        EnclIcon::ChevronRight => &[Line("M 9.0 4.8 L 16.0 12.0 L 9.0 19.2", 2.5)],
        EnclIcon::Sun => &[
            Fill("M 16.2 12.0 A 4.2 4.2 0 1 1 7.8 12.0 A 4.2 4.2 0 1 1 16.2 12.0 Z"),
            Line(
                "M 19.2 12.0 L 21.4 12.0 M 4.8 12.0 L 2.6 12.0 M 12.0 4.8 L 12.0 2.6 M 12.0 19.2 L 12.0 21.4 \
                 M 17.1 6.9 L 18.7 5.3 M 6.9 6.9 L 5.3 5.3 M 17.1 17.1 L 18.7 18.7 M 6.9 17.1 L 5.3 18.7",
                1.9,
            ),
        ],
        EnclIcon::Moon => &[Fill(
            "M 20.6 14.6 C 19.4 15.1, 18.1 15.4, 16.8 15.3 C 12.3 15.1, 8.8 11.6, 8.7 7.2 \
             C 8.7 5.8, 9.0 4.5, 9.6 3.3 C 9.8 2.8, 9.3 2.4, 8.8 2.6 C 5.0 4.0, 2.5 7.6, 2.6 11.8 \
             C 2.8 17.0, 7.0 21.2, 12.2 21.4 C 16.4 21.5, 20.0 19.0, 21.4 15.3 C 21.6 14.8, 21.1 14.4, 20.6 14.6 Z",
        )],
        EnclIcon::Glass => &[
            Line(
                "M 12.0 3.0 C 15.4 7.0, 18.4 10.4, 18.4 14.4 C 18.4 18.2, 15.6 21.0, 12.0 21.0 \
                 C 8.4 21.0, 5.6 18.2, 5.6 14.4 C 5.6 10.4, 8.6 7.0, 12.0 3.0 Z",
                1.9,
            ),
            Line("M 9.0 14.6 C 9.0 16.4, 10.2 17.6, 11.8 17.8", 1.7),
        ],
        EnclIcon::Flat => &[
            Line(FRAME, 1.9),
            Fill("M 4.0 5.4 L 10.2 5.4 L 10.2 18.6 L 4.0 18.6 Z"),
        ],
        EnclIcon::Shield => &[
            Line(
                "M 12.0 3.0 L 19.2 5.8 L 19.2 11.5 C 19.2 16.0, 16.0 19.4, 12.0 21.0 \
                 C 8.0 19.4, 4.8 16.0, 4.8 11.5 L 4.8 5.8 Z",
                2.0,
            ),
            Line("M 8.6 12.1 L 11.0 14.6 L 15.8 9.6", 2.1),
        ],
        EnclIcon::Play => &[Fill(
            "M 6.6 4.9 C 6.6 3.8, 7.8 3.1, 8.7 3.7 L 19.6 10.7 C 20.5 11.3, 20.5 12.7, 19.6 13.3 \
             L 8.7 20.3 C 7.8 20.9, 6.6 20.2, 6.6 19.1 Z",
        )],
        EnclIcon::Pause => &[Line("M 8.4 5.6 L 8.4 18.4 M 15.6 5.6 L 15.6 18.4", 4.2)],
        EnclIcon::PollBars => &[
            Line("M 4.5 5.0 L 4.5 19.0", 2.0),
            Line("M 7.8 7.5 L 19.2 7.5 M 7.8 12.0 L 14.6 12.0 M 7.8 16.5 L 17.0 16.5", 2.8),
        ],
        EnclIcon::Photo => &[
            Line(FRAME, 1.8),
            Fill("M 10.2 9.4 A 1.7 1.7 0 1 1 6.8 9.4 A 1.7 1.7 0 1 1 10.2 9.4 Z"),
            Line("M 4.4 17.2 L 9.0 13.0 L 12.0 15.6 L 15.8 11.4 L 19.8 15.4", 1.8),
        ],
        EnclIcon::Camera => &[
            Fill(
                "M 4.6 6.4 L 13.6 6.4 C 14.9 6.4, 15.8 7.3, 15.8 8.6 L 15.8 15.4 C 15.8 16.7, 14.9 17.6, 13.6 17.6 \
                 L 4.6 17.6 C 3.3 17.6, 2.4 16.7, 2.4 15.4 L 2.4 8.6 C 2.4 7.3, 3.3 6.4, 4.6 6.4 Z",
            ),
            Fill(
                "M 16.7 10.0 L 20.4 7.5 C 21.0 7.1, 21.7 7.5, 21.7 8.3 L 21.7 15.7 C 21.7 16.5, 21.0 16.9, 20.4 16.5 \
                 L 16.7 14.0 Z",
            ),
        ],
        EnclIcon::Document => &[
            Line(
                "M 13.4 3.2 L 7.4 3.2 C 6.1 3.2, 5.2 4.1, 5.2 5.4 L 5.2 18.6 C 5.2 19.9, 6.1 20.8, 7.4 20.8 \
                 L 16.6 20.8 C 17.9 20.8, 18.8 19.9, 18.8 18.6 L 18.8 8.6 Z M 13.2 3.6 L 13.2 8.8 L 18.4 8.8",
                1.8,
            ),
            Line("M 8.6 13.0 L 15.4 13.0 M 8.6 16.6 L 13.4 16.6", 1.6),
        ],
        EnclIcon::People => &[
            Fill("M 12.6 8.4 A 3.7 3.7 0 1 1 5.2 8.4 A 3.7 3.7 0 1 1 12.6 8.4 Z"),
            Fill(
                "M 1.9 19.0 C 1.9 15.7, 5.0 13.8, 8.9 13.8 C 12.8 13.8, 15.9 15.7, 15.9 19.0 \
                 C 15.9 19.6, 15.5 19.9, 14.9 19.9 L 2.9 19.9 C 2.3 19.9, 1.9 19.6, 1.9 19.0 Z",
            ),
            Line("M 14.8 5.6 C 16.8 5.4, 18.4 6.8, 18.4 8.7 C 18.4 10.4, 17.0 11.7, 15.2 11.8", 1.8),
            Line("M 17.2 14.6 C 19.8 15.0, 21.6 16.6, 21.7 19.0", 1.8),
        ],
        EnclIcon::Pin => &[
            Fill(
                "M 13.6 3.2 L 20.8 10.4 C 21.3 10.9, 21.2 11.8, 20.5 12.1 L 18.3 12.8 L 14.7 16.4 L 14.4 18.5 \
                 C 14.3 19.2, 13.4 19.5, 12.9 19.0 L 5.0 11.1 C 4.5 10.6, 4.8 9.7, 5.5 9.6 L 7.6 9.3 \
                 L 11.2 5.7 L 11.9 3.5 C 12.2 2.8, 13.1 2.7, 13.6 3.2 Z",
            ),
            Line("M 9.0 15.0 L 4.2 19.8", 2.1),
        ],
        EnclIcon::MapPin => &[
            Line(
                "M 12.0 21.0 C 8.4 17.2, 5.4 13.8, 5.4 9.8 C 5.4 6.0, 8.2 3.2, 12.0 3.2 \
                 C 15.8 3.2, 18.6 6.0, 18.6 9.8 C 18.6 13.8, 15.6 17.2, 12.0 21.0 Z",
                1.9,
            ),
            Fill("M 14.4 9.8 A 2.4 2.4 0 1 1 9.6 9.8 A 2.4 2.4 0 1 1 14.4 9.8 Z"),
        ],
        EnclIcon::Wallet => &[
            Line(FRAME, 1.8),
            Line("M 3.6 9.2 L 20.4 9.2 M 3.6 13.4 L 8.6 13.4 C 9.2 15.4, 14.8 15.4, 15.4 13.4 L 20.4 13.4", 1.6),
        ],
        EnclIcon::Link => &[
            Line(
                "M 10.2 13.8 C 9.0 12.6, 9.0 10.6, 10.2 9.4 L 13.8 5.8 C 15.0 4.6, 17.0 4.6, 18.2 5.8 \
                 C 19.4 7.0, 19.4 9.0, 18.2 10.2 L 16.3 12.1",
                2.0,
            ),
            Line(
                "M 13.8 10.2 C 15.0 11.4, 15.0 13.4, 13.8 14.6 L 10.2 18.2 C 9.0 19.4, 7.0 19.4, 5.8 18.2 \
                 C 4.6 17.0, 4.6 15.0, 5.8 13.8 L 7.7 11.9",
                2.0,
            ),
        ],
        EnclIcon::Microphone => &[
            Fill(
                "M 12.0 3.2 C 13.9 3.2, 15.2 4.5, 15.2 6.4 L 15.2 11.4 C 15.2 13.3, 13.9 14.6, 12.0 14.6 \
                 C 10.1 14.6, 8.8 13.3, 8.8 11.4 L 8.8 6.4 C 8.8 4.5, 10.1 3.2, 12.0 3.2 Z",
            ),
            Line(
                "M 6.0 10.8 C 6.0 14.3, 8.5 17.0, 12.0 17.0 C 15.5 17.0, 18.0 14.3, 18.0 10.8 \
                 M 12.0 17.0 L 12.0 20.6 M 8.6 20.6 L 15.4 20.6",
                1.9,
            ),
        ],
        EnclIcon::Clock => &[Line(RING, 1.9), Line("M 12.0 6.8 L 12.0 12.2 L 15.6 14.2", 1.9)],
        EnclIcon::Pencil => &[
            Line(
                "M 4.4 19.6 L 5.4 15.2 L 15.6 5.0 C 16.4 4.2, 17.8 4.2, 18.6 5.0 L 19.0 5.4 \
                 C 19.8 6.2, 19.8 7.6, 19.0 8.4 L 8.8 18.6 Z",
                1.9,
            ),
            Line("M 13.8 6.8 L 17.2 10.2", 1.7),
        ],
        EnclIcon::Reply => &[Line(
            "M 9.6 5.8 L 4.0 11.1 L 9.6 16.4 M 4.6 11.1 L 14.0 11.1 C 17.7 11.1, 20.0 13.3, 20.0 17.0 L 20.0 19.0",
            2.1,
        )],
        EnclIcon::Trash => &[
            Line("M 4.4 6.6 L 19.6 6.6 M 9.4 6.6 L 10.0 4.0 L 14.0 4.0 L 14.6 6.6", 1.9),
            Line(
                "M 6.6 6.6 L 7.6 19.2 C 7.7 20.1, 8.4 20.6, 9.3 20.6 L 14.7 20.6 \
                 C 15.6 20.6, 16.3 20.1, 16.4 19.2 L 17.4 6.6 M 10.2 10.4 L 10.5 17.2 M 13.8 10.4 L 13.5 17.2",
                1.8,
            ),
        ],
        EnclIcon::BellSlash => &[Line(BELL, 1.85), Line("M 4.0 4.0 L 20.0 20.0", 2.1)],
        EnclIcon::Bell => &[Line(BELL, 1.85)],
        EnclIcon::Heart => &[Fill(
            "M 12.0 21.0 C 11.5 21.0, 11.0 20.8, 10.6 20.4 C 5.6 16.5, 2.2 13.0, 2.2 8.7 \
             C 2.2 5.4, 4.6 3.1, 7.6 3.1 C 9.5 3.1, 11.0 4.1, 12.0 5.7 C 13.0 4.1, 14.5 3.1, 16.4 3.1 \
             C 19.4 3.1, 21.8 5.4, 21.8 8.7 C 21.8 13.0, 18.4 16.5, 13.4 20.4 C 13.0 20.8, 12.5 21.0, 12.0 21.0 Z",
        )],
        EnclIcon::ThumbUp | EnclIcon::ThumbDown => THUMB,
        EnclIcon::Haha => &[
            Line("M 3.2 4.0 L 3.8 10.6 M 7.8 3.3 L 8.4 9.9 M 3.5 7.3 L 8.1 6.6", 2.15),
            Line("M 10.8 9.8 L 13.0 2.9 L 15.8 9.1 M 11.7 7.4 L 14.8 6.9", 2.15),
            Line("M 8.2 14.0 L 8.8 20.6 M 12.8 13.3 L 13.4 19.9 M 8.5 17.3 L 13.1 16.6", 2.15),
            Line("M 15.8 19.8 L 18.0 12.9 L 20.8 19.1 M 16.7 17.4 L 19.8 16.9", 2.15),
        ],
        EnclIcon::Exclaim => &[
            Line("M 8.0 4.3 L 8.8 14.0", 2.9),
            Fill("M 10.9 18.8 A 1.9 1.9 0 1 1 7.1 18.8 A 1.9 1.9 0 1 1 10.9 18.8 Z"),
            Line("M 16.0 4.3 L 15.2 14.0", 2.9),
            Fill("M 16.9 18.8 A 1.9 1.9 0 1 1 13.1 18.8 A 1.9 1.9 0 1 1 16.9 18.8 Z"),
        ],
        EnclIcon::Question => &[
            Line(
                "M 7.5 8.2 C 7.5 5.2, 9.7 3.5, 12.3 3.5 C 14.9 3.5, 16.9 5.1, 16.9 7.6 \
                 C 16.9 10.1, 14.2 11.2, 12.7 12.4 C 12.1 12.9, 11.9 13.6, 11.9 14.7",
                2.95,
            ),
            Fill("M 13.9 19.1 A 1.95 1.95 0 1 1 10.0 19.1 A 1.95 1.95 0 1 1 13.9 19.1 Z"),
        ],
        EnclIcon::Sparkles => &[
            Fill(
                "M 10.4 3.4 C 10.8 8.0, 12.4 9.6, 17.0 10.0 C 12.4 10.4, 10.8 12.0, 10.4 16.6 \
                 C 10.0 12.0, 8.4 10.4, 3.8 10.0 C 8.4 9.6, 10.0 8.0, 10.4 3.4 Z",
            ),
            Fill(
                "M 18.2 3.2 C 18.4 5.2, 19.0 5.8, 21.0 6.0 C 19.0 6.2, 18.4 6.8, 18.2 8.8 \
                 C 18.0 6.8, 17.4 6.2, 15.4 6.0 C 17.4 5.8, 18.0 5.2, 18.2 3.2 Z",
            ),
            Fill(
                "M 16.8 13.6 C 17.1 16.0, 17.8 16.7, 20.2 17.0 C 17.8 17.3, 17.1 18.0, 16.8 20.4 \
                 C 16.5 18.0, 15.8 17.3, 13.4 17.0 C 15.8 16.7, 16.5 16.0, 16.8 13.6 Z",
            ),
        ],
        EnclIcon::Person => &[Fill(PERSON_HEAD), Fill(PERSON_BODY)],
        EnclIcon::PersonQuestion => &[
            Fill("M 12.8 8.4 A 3.9 3.9 0 1 1 5.0 8.4 A 3.9 3.9 0 1 1 12.8 8.4 Z"),
            Fill(
                "M 1.8 19.4 C 1.8 15.9, 4.9 13.9, 8.9 13.9 C 12.9 13.9, 16.0 15.9, 16.0 19.4 \
                 C 16.0 20.0, 15.6 20.3, 15.0 20.3 L 2.8 20.3 C 2.2 20.3, 1.8 20.0, 1.8 19.4 Z",
            ),
            Line("M 16.2 6.2 C 16.3 4.8, 17.4 4.0, 18.7 4.0 C 20.1 4.0, 21.2 4.9, 21.2 6.3 C 21.2 7.9, 18.8 8.1, 18.7 10.0", 1.8),
            Fill("M 19.8 13.0 A 1.15 1.15 0 1 1 17.5 13.0 A 1.15 1.15 0 1 1 19.8 13.0 Z"),
        ],
        EnclIcon::EnvelopeUnread => &[
            Line(
                "M 13.0 5.8 L 5.6 5.8 C 4.2 5.8, 3.2 6.8, 3.2 8.2 L 3.2 16.8 C 3.2 18.2, 4.2 19.2, 5.6 19.2 \
                 L 18.0 19.2 C 19.4 19.2, 20.4 18.2, 20.4 16.8 L 20.4 11.4 M 3.8 7.4 L 11.8 13.4 L 15.4 10.7",
                1.8,
            ),
            Fill("M 21.4 6.6 A 2.9 2.9 0 1 1 15.6 6.6 A 2.9 2.9 0 1 1 21.4 6.6 Z"),
        ],
        EnclIcon::Junk => &[
            Line(
                "M 3.6 4.8 L 20.4 4.8 L 20.4 9.0 L 3.6 9.0 Z M 5.2 9.0 L 5.2 17.6 C 5.2 18.9, 6.1 19.8, 7.4 19.8 \
                 L 16.6 19.8 C 17.9 19.8, 18.8 18.9, 18.8 17.6 L 18.8 9.0",
                1.8,
            ),
            Line("M 9.8 12.2 L 14.2 16.6 M 14.2 12.2 L 9.8 16.6", 1.8),
        ],
        EnclIcon::Bubble => &[Line(
            "M 12.0 4.2 C 17.2 4.2, 21.0 7.2, 21.0 11.4 C 21.0 15.6, 17.2 18.6, 12.0 18.6 \
             C 10.8 18.6, 9.7 18.5, 8.7 18.2 C 7.6 19.2, 6.1 20.0, 4.4 20.2 C 5.2 19.3, 5.7 18.2, 5.8 17.0 \
             C 4.0 15.7, 3.0 13.7, 3.0 11.4 C 3.0 7.2, 6.8 4.2, 12.0 4.2 Z",
            1.8,
        )],
        EnclIcon::TextFormat => &[
            Line("M 3.2 18.2 L 7.6 6.0 L 12.0 18.2 M 4.6 14.5 L 10.6 14.5", 1.95),
            Line(
                "M 14.4 11.4 C 15.2 10.4, 16.4 10.0, 17.7 10.2 C 19.2 10.4, 20.2 11.4, 20.2 13.0 L 20.2 18.2 \
                 M 20.2 14.4 L 16.8 14.4 C 15.1 14.4, 14.0 15.2, 14.0 16.4 \
                 C 14.0 17.6, 15.0 18.4, 16.6 18.4 C 18.1 18.4, 19.4 17.6, 20.2 16.4",
                1.9,
            ),
        ],
        EnclIcon::Eye => &[
            Line(
                "M 2.4 12.0 C 4.6 8.0, 8.0 5.8, 12.0 5.8 C 16.0 5.8, 19.4 8.0, 21.6 12.0 \
                 C 19.4 16.0, 16.0 18.2, 12.0 18.2 C 8.0 18.2, 4.6 16.0, 2.4 12.0 Z",
                1.8,
            ),
            Fill("M 15.0 12.0 A 3.0 3.0 0 1 1 9.0 12.0 A 3.0 3.0 0 1 1 15.0 12.0 Z"),
        ],
        EnclIcon::Lock => &[
            Fill(
                "M 7.0 10.6 L 17.0 10.6 C 18.4 10.6, 19.2 11.4, 19.2 12.8 L 19.2 18.6 C 19.2 20.0, 18.4 20.8, 17.0 20.8 \
                 L 7.0 20.8 C 5.6 20.8, 4.8 20.0, 4.8 18.6 L 4.8 12.8 C 4.8 11.4, 5.6 10.6, 7.0 10.6 Z",
            ),
            Line("M 8.0 11.0 L 8.0 7.6 C 8.0 5.2, 9.6 3.6, 12.0 3.6 C 14.4 3.6, 16.0 5.2, 16.0 7.6 L 16.0 11.0", 2.0),
        ],
        EnclIcon::Warning => &[
            Line(
                "M 10.4 4.4 C 11.1 3.2, 12.9 3.2, 13.6 4.4 L 21.0 17.4 C 21.7 18.7, 20.8 20.2, 19.4 20.2 \
                 L 4.6 20.2 C 3.2 20.2, 2.3 18.7, 3.0 17.4 Z",
                1.9,
            ),
            Line("M 12.0 9.0 L 12.0 13.4", 2.0),
            Fill("M 13.2 16.6 A 1.2 1.2 0 1 1 10.8 16.6 A 1.2 1.2 0 1 1 13.2 16.6 Z"),
        ],
        EnclIcon::Backdrop => &[Line(RING, 1.8), Fill("M 12.0 3.4 A 8.6 8.6 0 0 1 12.0 20.6 Z")],
        EnclIcon::Emoji => &[
            Line(RING, 1.9),
            Fill("M 10.3 9.7 A 1.35 1.35 0 1 1 7.6 9.7 A 1.35 1.35 0 1 1 10.3 9.7 Z"),
            Fill("M 16.4 9.7 A 1.35 1.35 0 1 1 13.7 9.7 A 1.35 1.35 0 1 1 16.4 9.7 Z"),
            Line("M 8.2 14.2 C 9.2 16.3, 10.5 17.1, 12.0 17.1 C 13.5 17.1, 14.8 16.3, 15.8 14.2", 1.9),
        ],
    }
}

/// White RGBA with `alpha` as coverage.
fn white_rgba(alpha: &[u8]) -> Vec<u8> {
    alpha.iter().flat_map(|a| [255, 255, 255, *a]).collect()
}

/// Rasterize an icon to a white `px` × `px` RGBA sprite.
pub fn icon_rgba(icon: EnclIcon, px: u32) -> Vec<u8> {
    let n = px.max(4);
    let s = n as f32 / ICON_GRID;
    let transform = if icon == EnclIcon::ThumbDown {
        Transform::new(s, 0.0, 0.0, -s, 0.0, n as f32)
    } else {
        Transform::scale(s, s)
    };
    let mut out = vec![0u8; (n * n) as usize];
    let mut part_mask = vec![0u8; out.len()];
    for part in icon_parts(icon) {
        part_mask.fill(0);
        match *part {
            Part::Fill(d) => Mask::new(d)
                .size(n, n)
                .transform(Some(transform))
                .style(Fill::NonZero)
                .render_into(&mut part_mask, None),
            Part::Line(d, w) => Mask::new(d)
                .size(n, n)
                .transform(Some(transform))
                .style(Stroke::new(w).cap(Cap::Round).join(Join::Round))
                .render_into(&mut part_mask, None),
        };
        for (o, m) in out.iter_mut().zip(&part_mask) {
            *o = (*o).max(*m);
        }
    }
    white_rgba(&out)
}

/// Rasterize the bubble tail, pointing right (`outgoing`) or left.
pub fn tail_rgba(px: u32, outgoing: bool) -> Vec<u8> {
    let n = px.max(8);
    let s = n as f32 / TAIL_SIZE_PT;
    let transform = if outgoing {
        Transform::scale(s, s)
    } else {
        Transform::new(-s, 0.0, 0.0, s, n as f32, 0.0)
    };
    let mut alpha = vec![0u8; (n * n) as usize];
    Mask::new(TAIL_PATH)
        .size(n, n)
        .transform(Some(transform))
        .style(Fill::NonZero)
        .render_into(&mut alpha, None);
    white_rgba(&alpha)
}

/// What a picture card shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CardFace {
    /// Neutral card for a picture that is not decoded.
    Placeholder { dark: bool },
    /// Procedural sample landscape.
    Landscape(u8),
}

type Rgb = [f32; 3];

fn mix(a: Rgb, b: Rgb, t: f32) -> Rgb {
    let t = t.clamp(0.0, 1.0);
    [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t]
}

fn hex(rgb: u32) -> Rgb {
    [
        ((rgb >> 16) & 0xFF) as f32 / 255.0,
        ((rgb >> 8) & 0xFF) as f32 / 255.0,
        (rgb & 0xFF) as f32 / 255.0,
    ]
}

/// Smooth ridge line built from a few sines, in card heights.
fn ridge(u: f32, base: f32, amp: f32, seed: f32) -> f32 {
    let a = (u * 5.1 + seed).sin() * 0.50;
    let b = (u * 11.7 + seed * 2.3).sin() * 0.27;
    let c = (u * 27.3 + seed * 4.1).sin() * 0.11;
    let d = (u * 61.0 + seed * 7.7).sin() * 0.04;
    base - amp * (a + b + c + d)
}

/// Sky gradient, glow, three ridges and (for some styles) water with reflections.
fn landscape(style: u8, u: f32, v: f32) -> Rgb {
    struct Scene {
        sky: [u32; 3],
        glow: u32,
        glow_at: (f32, f32),
        glow_size: f32,
        ridges: [u32; 3],
        horizon: f32,
        water: Option<(u32, u32)>,
        seed: f32,
    }
    let s = match style % 4 {
        0 => Scene {
            sky: [0x2C4E86, 0x7FA6CE, 0xF6D2AC],
            glow: 0xFFE9C4,
            glow_at: (0.72, 0.46),
            glow_size: 0.42,
            ridges: [0x6C84A8, 0x3E5A78, 0x1D3242],
            horizon: 0.62,
            water: None,
            seed: 0.6,
        },
        1 => Scene {
            sky: [0x3E8AC8, 0x92C6E4, 0xE4F2F2],
            glow: 0xFFFFFF,
            glow_at: (0.30, 0.22),
            glow_size: 0.30,
            ridges: [0x7DA0A8, 0x4B7C6C, 0x24503E],
            horizon: 0.50,
            water: Some((0x5FA8C4, 0x1C566E)),
            seed: 2.1,
        },
        2 => Scene {
            sky: [0x33265E, 0xC4587A, 0xFFB26A],
            glow: 0xFFE08A,
            glow_at: (0.46, 0.50),
            glow_size: 0.34,
            ridges: [0x8C4A72, 0x552E5C, 0x271A3A],
            horizon: 0.58,
            water: Some((0xD87A72, 0x3A2450)),
            seed: 4.4,
        },
        _ => Scene {
            sky: [0x0B1636, 0x1E4C66, 0x5FB79A],
            glow: 0xA8F0C8,
            glow_at: (0.55, 0.30),
            glow_size: 0.40,
            ridges: [0x24505C, 0x15323E, 0x081820],
            horizon: 0.66,
            water: None,
            seed: 1.3,
        },
    };
    let water_y = s.horizon + 0.14;
    // Water mirrors the scene above its shoreline with a slight ripple.
    let (su, sv, depth) = match s.water {
        Some(_) if v > water_y => {
            let d = (v - water_y) / (1.0 - water_y);
            let ripple = (v * 210.0).sin() * 0.006 * (1.0 + d * 2.0);
            (u + ripple, water_y - (v - water_y) * 0.9, d)
        }
        _ => (u, v, 0.0),
    };
    let sky = if sv < 0.32 {
        mix(hex(s.sky[0]), hex(s.sky[1]), sv / 0.32)
    } else {
        mix(hex(s.sky[1]), hex(s.sky[2]), (sv - 0.32) / 0.32)
    };
    let dist = ((su - s.glow_at.0).powi(2) + ((sv - s.glow_at.1) * 0.85).powi(2)).sqrt();
    let mut c = mix(sky, hex(s.glow), (1.0 - dist / s.glow_size).max(0.0).powi(2) * 0.95);
    let layers = [(0.0, 0.11), (0.09, 0.09), (0.20, 0.07)];
    for (i, (drop, amp)) in layers.iter().enumerate() {
        if s.water.is_some() && i == 2 {
            continue;
        }
        let line = ridge(su, s.horizon + drop, *amp, s.seed + i as f32 * 3.7);
        let edge = ((sv - line) * 260.0).clamp(0.0, 1.0);
        let haze = mix(hex(s.ridges[i]), hex(s.sky[2]), (0.30 - (sv - line)).max(0.0) * 0.45);
        c = mix(c, haze, edge);
    }
    if let Some((near, far)) = s.water {
        if v > water_y {
            c = mix(c, mix(hex(near), hex(far), depth), 0.34 + depth * 0.40);
        }
    }
    c
}

/// Coverage of a rounded rectangle of half size `hw` × `hh` at `(x, y)` from its center, in pixels.
fn rounded_coverage(x: f32, y: f32, hw: f32, hh: f32, radius: f32) -> f32 {
    let qx = x.abs() - (hw - radius);
    let qy = y.abs() - (hh - radius);
    let outside = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt();
    let d = outside + qx.max(qy).min(0.0) - radius;
    (0.5 - d).clamp(0.0, 1.0)
}

/// A picture turned clockwise by `rotation_deg` with rounded corners, on a transparent canvas just
/// large enough to hold it. Returns `(canvas_w, canvas_h, rgba)`.
pub fn turned_picture_rgba(img: &image::RgbaImage, rotation_deg: f32, radius: f32) -> (u32, u32, Vec<u8>) {
    let (w, h) = (img.width() as f32, img.height() as f32);
    let (sin, cos) = rotation_deg.to_radians().sin_cos();
    let cw = (w * cos.abs() + h * sin.abs()).ceil().max(1.0) as u32;
    let ch = (w * sin.abs() + h * cos.abs()).ceil().max(1.0) as u32;
    let radius = radius.min(w * 0.5).min(h * 0.5).max(0.0);
    let mut out = Vec::with_capacity(cw as usize * ch as usize * 4);
    for py in 0..ch {
        for px in 0..cw {
            let dx = px as f32 + 0.5 - cw as f32 * 0.5;
            let dy = py as f32 + 0.5 - ch as f32 * 0.5;
            let x = dx * cos + dy * sin;
            let y = dy * cos - dx * sin;
            let cover = rounded_coverage(x, y, w * 0.5, h * 0.5, radius);
            let u = (x / w + 0.5).clamp(0.0, 1.0);
            let v = (y / h + 0.5).clamp(0.0, 1.0);
            match image::imageops::sample_bilinear(img, u, v) {
                Some(c) if cover > 0.0 => {
                    out.extend_from_slice(&[c[0], c[1], c[2], (f32::from(c[3]) * cover).round() as u8]);
                }
                _ => out.extend_from_slice(&[0, 0, 0, 0]),
            }
        }
    }
    (cw, ch, out)
}

/// A card of `w` × `h` pixels turned clockwise by `rotation_deg`, on a transparent canvas just
/// large enough to hold it. Returns `(canvas_w, canvas_h, rgba)`.
pub fn card_rgba(face: CardFace, w: f32, h: f32, rotation_deg: f32, radius: f32) -> (u32, u32, Vec<u8>) {
    let (sin, cos) = rotation_deg.to_radians().sin_cos();
    let cw = (w * cos.abs() + h * sin.abs()).ceil().max(1.0) as u32;
    let ch = (w * sin.abs() + h * cos.abs()).ceil().max(1.0) as u32;
    let radius = radius.min(w * 0.5).min(h * 0.5).max(0.0);
    let mut out = Vec::with_capacity(cw as usize * ch as usize * 4);
    for py in 0..ch {
        for px in 0..cw {
            let dx = px as f32 + 0.5 - cw as f32 * 0.5;
            let dy = py as f32 + 0.5 - ch as f32 * 0.5;
            let x = dx * cos + dy * sin;
            let y = dy * cos - dx * sin;
            let cover = rounded_coverage(x, y, w * 0.5, h * 0.5, radius);
            if cover <= 0.0 {
                out.extend_from_slice(&[0, 0, 0, 0]);
                continue;
            }
            let (u, v) = (x / w + 0.5, y / h + 0.5);
            let mut c = match face {
                CardFace::Placeholder { dark: true } => mix(hex(0x34343A), hex(0x27272C), v),
                CardFace::Placeholder { dark: false } => mix(hex(0xEDEDF2), hex(0xDEDEE5), v),
                CardFace::Landscape(style) => landscape(style, u, v),
            };
            // Hairline that separates stacked cards.
            let inner = rounded_coverage(x, y, w * 0.5 - 1.0, h * 0.5 - 1.0, (radius - 1.0).max(0.0));
            c = mix(c, [1.0, 1.0, 1.0], (1.0 - inner) * 0.30);
            out.extend(c.iter().map(|ch| (ch.clamp(0.0, 1.0) * 255.0).round() as u8));
            out.push((cover * 255.0).round() as u8);
        }
    }
    (cw, ch, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_icon_draws_something_inside_its_box() {
        for icon in EnclIcon::ALL.iter().copied() {
            let px = 48;
            let rgba = icon_rgba(icon, px);
            assert_eq!(rgba.len(), (px * px * 4) as usize);
            let alpha: Vec<u8> = rgba.iter().skip(3).step_by(4).copied().collect();
            let inked = alpha.iter().filter(|a| **a > 128).count();
            assert!(inked > 60, "{icon:?} is nearly empty ({inked} px)");
            let n = px as usize;
            let border = (0..n).any(|i| alpha[i] > 40 || alpha[(n - 1) * n + i] > 40 || alpha[i * n] > 40 || alpha[i * n + n - 1] > 40);
            assert!(!border, "{icon:?} touches the edge of its box");
        }
    }

    #[test]
    fn cards_are_opaque_inside_and_clear_outside() {
        let (w, h, px) = card_rgba(CardFace::Landscape(2), 80.0, 60.0, 5.5, 10.0);
        assert_eq!(px.len(), (w * h * 4) as usize);
        assert!(w > 80 && h > 60);
        let alpha = |x: u32, y: u32| px[((y * w + x) * 4 + 3) as usize];
        assert_eq!(alpha(w / 2, h / 2), 255);
        assert_eq!(alpha(0, 0), 0);
        let (w, h, px) = card_rgba(CardFace::Placeholder { dark: true }, 40.0, 30.0, 0.0, 6.0);
        assert_eq!((w, h, px.len()), (40, 30, 4800));
    }
}
