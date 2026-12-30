# Changes to rust-glass

Copy of `crates/rust-glass` from <https://github.com/AxxzyWasTaken/rust-glass> at
`e4fe04a57cd4d4d744bc42f44138f8eafe9e9054`. The examples and the workspace are left out, and
`Cargo.toml` has its versions written out. Everything else that differs is listed here, so that it
can go upstream and this copy can be removed.

A copy is needed because an app cannot reach any of this from the outside: `App` only borrows the
window once, and the scene is rendered to a format without alpha.

## Window without a title bar

- `Options::decorations` (default `true`).
- `Context::{close_window, move_window, resize_window, minimize_window, toggle_maximized}` and
  `ResizeEdge`. The window system keeps the pointer during a move or resize, so the release of the
  button is added afterwards.
- `Context::window` (`WindowState`): maximized, full screen, and whether transparency is possible.
- `Cursor::{ResizeVertical, ResizeNwSe, ResizeNeSw}`.

## Transparent window

- `Options::transparent` (default `false`) asks for a surface with premultiplied alpha.
  `Context::transparent` turns it on and off while the window is open.
- The scene is then rendered to `Rgba16Float`. The pipelines for each scene format are made when
  they are first used, so an opaque window renders exactly as before.
- Glass and blur sample what is behind them. Where that is transparent they see a neutral color
  that follows the theme (`matte`) and not black.
- `Headless::set_transparent`.

## Idle windows

- A frame that would show the same picture is neither acquired, rendered nor presented
  (`Renderer::changed`). An animation without visible change is retried after 8 ms, because no
  frame paces it.
- Nothing is drawn while the window system reports the window as occluded.
- `Headless::unchanged`.
