# `enclave-glass-host` — `"ENCL"` v1 Binary Display List <-> `rust-glass` Contract

Safe Rust (`#![forbid(unsafe_code)]`) byte-for-byte decoder and host submission validator for the `"ENCL"` v1 binary display list emitted by [`ui-client/src/scene.blood`](../ui-client/src/scene.blood).

## Header Layout (24 bytes, little-endian)

| Offset | Type | Field | Contract |
|---|---|---|---|
| `0..4` | `u32` | `magic` | `0x4C434E45` (`"ENCL"`) |
| `4..6` | `u16` | `version` | `1` |
| `6..8` | `u16` | `flags` | `bit 0 = dark`, `bit 1 = tahoe_glass` (all other bits must be `0`) |
| `8..12` | `u32` | `viewport_w_tenths` | Logical width × 10 |
| `12..16` | `u32` | `viewport_h_tenths` | Logical height × 10 |
| `16..20` | `u32` | `glass_pass_count` | Must equal decoded `OP_GLASS_PANEL` count (and `0` when `tahoe_glass == 0`) |
| `20..24` | `u32` | `command_count` | Exact number of following opcode records (zero trailing bytes permitted) |

## `OP_GLASS_PANEL` (Opcode `2`, 61 bytes) -> `rust-glass` Mapping

| `"ENCL"` v1 Field | `rust-glass` Target | Notes |
|---|---|---|
| `rect` (`x, y, w, h` f32) | `rust_glass::GlassShape::rect` | Logical points (`w >= 0, h >= 0`) |
| `corner_radius`, `corner_power` | `rust_glass::Corner` | `2.18` -> `Corner::Capsule`, `2.0` -> `Corner::Circular`, `2.83` -> `Corner::Radius` (`power > 0`) |
| `refraction`, `depth` | `Material::{refraction, depth}` | Primary inner refraction band (`>= 0`) |
| `dispersion` | `Material::dispersion` | Chromatic edge dispersion (`>= 0`) |
| `blur_radius` | `Material::blur` | Backdrop blur radius in points (`>= 0`) |
| `saturation` | `Material::saturation` | Backdrop saturation multiplier (`>= 0`) |
| `rim_strength` | `Material::rim` | Specular rim strength (`>= 0`) |
| `shadow_opacity` | `Material::shadow` | Drop-shadow opacity (`0.0..=1.0`) |
| `tint_rgba8` | `Material::tint` / `GlassShape::tint` | Packed `0xRRGGBBAA` |
| `header.dark` | `Glass::darkness` | `1.0` dark / `0.0` light |
| `layer_z` | Host draw-layer sort key | Compositing depth |

Fields present in JSON scenes (`outer_refraction`, `outer_depth`, `shadow_radius`, `shadow_offset_y`) are omitted from the compact v1 binary `OP_GLASS_PANEL` record; `GlassPanelCmd::to_rust_glass_submission` fills deterministic defaults (`3.0`, `4.0`, `16.0`, `6.0`) matching `rust_glass::Material::REGULAR` verbatim. The CLI enforces a hard `16 MiB` bounded read cap (`MAX_ENCL_FILE_BYTES`) to prevent OOM on oversized files or pipes.
