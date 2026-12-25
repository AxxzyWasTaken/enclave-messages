# Enclave (`enclave-messages`)

[![Rust](https://img.shields.io/badge/Rust-2024%20%7C%201.90%2B-orange?logo=rust)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Renderer](https://img.shields.io/badge/UI-rust--glass%20Vulkan%20Liquid%20Glass-2ea043)](https://github.com/MasterKPG/rust-glass)
[![Protocol](https://img.shields.io/badge/Backend-enclave--imsg%20SEP%20BAA%20%2B%20PQ3-007aff)](https://github.com/AxxzyWasTaken/enclave-imsg)

**Native macOS 26 Tahoe-style Liquid Glass iMessage desktop app for Linux**, written in pure Rust on [`MasterKPG/rust-glass`](https://github.com/MasterKPG/rust-glass) and [`AxxzyWasTaken/enclave-imsg`](https://github.com/AxxzyWasTaken/enclave-imsg).

Works natively on Apple Silicon Linux (**M1–M6**) with hardware **Secure Enclave BAA** attestation and **PQ3** post-quantum end-to-end encryption — **zero macOS VM, zero relay server, direct APNs + IDS**.

*Independent community project for Apple Silicon Linux. Not affiliated with Apple Inc. or Aurora Silicon.*

---

## Screenshots

*All screenshots captured at native 2× Retina (`2360×1560`, `1180×780 pt`) with live refractive Liquid Glass.*

### 1-on-1 Conversation — Dark & Light Liquid Glass

![Enclave Dark Mode](docs/screenshots/02_1on1_dark.png)

![Enclave Light Mode](docs/screenshots/01_1on1_light.png)

### Liquid Glass Popovers, Group Media, Composer, PQ3 & Setup Doctor

| Tapback Glass Popover | Group Chat, Media Cards & Typing Indicator |
| :---: | :---: |
| ![Tapback Popover](docs/screenshots/05_tapback_popover_glass.png) | ![Group Media & Typing](docs/screenshots/04_group_media_typing.png) |
| **Rich Text Composer & Inline Reply** | **New Message with Live IDS / PQ3 Reachability** |
| ![Composer Rich Reply](docs/screenshots/07_composer_rich_reply.png) | ![New Chat PQ3](docs/screenshots/09_new_chat_to_pq3.png) |
| **Group Info & PQ3 Encryption Sheet** | **Setup Wizard & Live IDS / SEP Doctor Modal** |
| ![Group Info PQ3 Sheet](docs/screenshots/10_group_info_pq3_sheet.png) | ![Setup Doctor Modal](docs/screenshots/12_setup_doctor_modal.png) |

---

## Features

- **macOS 26 Tahoe Liquid Glass UI (`rust-glass`):**
  - Real-time Vulkan refractive backdrop glass capsules, floating sidebar, modal sheets, and popovers.
  - Adaptive **Light**, **Dark**, and **Auto** system themes with customizable glass tint and **Ultra / Balanced / Reduced Transparency** quality presets.
  - Crisp 2× Retina HiDPI rendering, responsive compact sidebar layout (`< 740 pt`), and smooth Bezier message tails.
- **Native Linux iMessage Backend (`enclave-imsg`):**
  - Direct APNs push connection, IDS handle reachability lookup, and **PQ3** post-quantum encryption.
  - Hardware **Secure Enclave BAA** attestation on Apple Silicon M1–M6 Linux — no macOS VM and no remote relay server.
  - Built-in first-run **Setup Wizard** (ADI provisioning, Apple ID sign-in, 2FA, handle registration), **CloudKit sync**, and live **Doctor** diagnostics.
- **Complete Messaging Experience:**
  - 1-on-1 and group chats with pinned conversations grid, unread badges, and conversation search + in-chat search.
  - Floating Liquid Glass **Tapback** reactions popover, inline replies, message editing (with edit history), unsent message indicators, delivery/read receipts, and live typing indicators.
  - Multiline rich-text composer (**Bold**, **Italic**, **Underline**, undo/redo), bubble & full-screen send effects (confetti, etc.), drag-and-drop attachment staging, media cards, and zoomable image lightbox.
  - Local contacts store with `.vcf` vCard import and Linux desktop notifications (`notify-rust` / `notify-send`).
- **Offline Preview & Visual QA:**
  - Interactive `--mock` mode with realistic sample conversations (no Apple account required).
  - Headless `--qa-capture <DIR>` 12-scenario visual regression & partial-redraw gate harness.

---

## Security & Privacy

- **Direct to Apple — Zero Relay Servers & Zero Telemetry:** Enclave connects directly from your machine to Apple's APNs, IDS, CloudKit, and FaceTime QuickRelay endpoints. There is no third-party relay server, no cloud proxy, no BlueBubbles bridge, no crash reporting, and no analytics.
- **End-to-End Encryption & Hardware Attestation:**
  - Messages use Apple's **NGM / PQ3** post-quantum end-to-end encryption protocol (`enclave-imsg`).
  - Device identity uses real **Secure Enclave (SEP) BAA** hardware attestation on Apple Silicon Linux — private hardware attestation keys never leave the Secure Enclave.
  - FaceTime Audio/Video streams use **SRTP** with per-session peer key wrapping (`enclave-facetime`) verified against each peer's P-256 NGM identity key, and camera/microphone devices are opened strictly on demand during active calls/recording (never at startup or idle).
- **Local-Only State Storage:**
  - Identity keys, IDS certificates, contacts, and message history stay strictly on your machine under `~/.local/share/imsg` (or your `--state-dir`), created with owner-only permissions (`0700` directories, `0600` files).
  - Enclave does not currently add a second application-level database encryption layer on top of Linux filesystem permissions; standard Linux full-disk encryption (LUKS / FileVault-equivalent) is recommended for at-rest protection, just like on desktop Linux messaging clients.
- **Open Source & Independent Status:**
  - Dual-licensed **MIT / Apache-2.0** in pure Rust so anyone can audit the code and build from source.
  - Enclave is an **independent, community-built project** that has not undergone a formal third-party cryptographic audit. Do not rely on it for high-stakes threat models without reviewing the source yourself.

---

## Performance

Measured on **Apple M4 Max** running Linux with Mesa Borealis/Honeykrisp Vulkan at **2× Retina (`2360×1560`)**:

| Metric | Measured Value |
| :--- | :--- |
| **CPU frame time** | `0.06–0.10 ms` |
| **GPU frame time** | `0.38–0.92 ms` |
| **Render resolution** | `2360×1560` (2× Retina, `1180×780 pt`) |
| **Active GPU passes** | `2` (3 when floating popover/modal glass sheets are open) |
| **Idle CPU / GPU usage** | `0.00%` (event-driven waker redraws + partial-redraw tracking) |

At startup, Enclave automatically enables non-compliant Vulkan adapters for Borealis/Honeykrisp (`WGPU_ALLOW_UNDERLYING_NONCOMPLIANT_ADAPTER=1`) and opts out of game frame-generation implicit layers (`DISABLE_MAKO=1`, `DISABLE_LSFGVK=1`) unless you override them in your environment.

---

## Quick Start

### Prerequisites

- **Rust `1.90+`** (`cargo`, `rustc`) — install via [rustup.rs](https://rustup.rs)
- **Protocol Buffers compiler (`protoc`)** — e.g. `pacman -S protobuf`, `apt install protobuf-compiler`, or `dnf install protobuf-compiler`
- **Vulkan 1.2+ GPU driver** (Mesa Honeykrisp/Borealis on Apple Silicon Linux, or any standard Linux Vulkan driver)

### Build & Install

```bash
git clone https://github.com/AxxzyWasTaken/enclave-messages.git
cd enclave-messages

# Installs binary, desktop entry, and icon to ~/.local (default)
./install.sh

# Or install system-wide:
sudo PREFIX=/usr/local ./install.sh
```

### Set Up the Local Apple Silicon SEP Signer (`aurora-baa-signer`)

Enclave signs iMessage BAA attestation locally using your Mac's Secure Enclave (`/dev/sep-key`) via the `aurora-baa-signer` system daemon. If the Setup Wizard shows **"No Local SEP Socket"**, install and start `aurora-baa-signer` from [`enclave-imsg`](https://github.com/AxxzyWasTaken/enclave-imsg):

```bash
# 1. Confirm your Aurora Linux kernel exposes the Secure Enclave device
ls -l /dev/sep-key

# 2. Build and install aurora-baa-signer + its systemd service
git clone https://github.com/AxxzyWasTaken/enclave-imsg.git
cd enclave-imsg
cargo build --release --features full --bin aurora-baa-signer
sudo install -m 0755 target/release/aurora-baa-signer /usr/local/bin/aurora-baa-signer
sudo install -m 0644 systemd/aurora-baa-signer.service /etc/systemd/system/aurora-baa-signer.service
sudo systemctl daemon-reload
sudo systemctl enable --now aurora-baa-signer.service

# 3. Ensure your user is in the wheel group (grants access to /run/aurora-baa-signer/sock)
groups | grep -qw wheel || sudo usermod -aG wheel "$USER"  # log out & back in if newly added

# 4. Verify the socket is live
ls -l /run/aurora-baa-signer/sock
```

Once `/run/aurora-baa-signer/sock` is present and readable by your user, relaunch Enclave and Step 1 will automatically detect local SEP hardware.

### Run

```bash
# Launch live iMessage client (opens Setup Wizard on first run)
enclave-messages

# Try the full Liquid Glass UI offline with sample conversations
enclave-messages --mock

# Override imsg state directory (default: ~/.local/share/imsg)
enclave-messages --state-dir ~/.local/share/imsg-alt

# Run the 12-scenario headless Visual QA suite
enclave-messages --qa-capture ./qa-renders

# Export headless stills and animated showcase frames (offline MockBackend)
enclave-messages --showcase-frames ./showcase-frames
```

---

## Architecture

Enclave is structured as a 6-crate Rust workspace:

| Crate | Responsibility |
| :--- | :--- |
| `crates/messages-types` | Shared domain models, `UiState`, `BackendCommand` / `BackendEvent` protocol, `BackendHandle` trait, and offline `MockBackend`. |
| `crates/messages-theme` | Tahoe Light/Dark design tokens, Liquid Glass presets, Bezier bubble/tail painter, iconography, rich-text layout, async LRU texture cache, and send-effects engine. |
| `crates/messages-backend` | `LiveImsgBackend` integrating `enclave-imsg`, local message & preferences persistence, `.vcf` contacts store, and Linux desktop notifications. |
| `crates/messages-sidebar-modals` | Floating glass sidebar & pinned grid, conversation header & recipient token bar, Group Info / PQ3 sheet, zoomable lightbox, Settings & Doctor modal, and Setup Wizard. |
| `crates/messages-timeline-composer` | Virtualized clustered message timeline, message rows, media cards, Tapback glass popover, multiline rich-text composer, and effect picker. |
| `crates/enclave-messages` | Application entry point, `EnclaveApp` (`rust_glass::App`), global shortcuts, Vulkan environment setup, and headless `--qa-capture` / `--showcase-frames` harness. |

---

## Keyboard Shortcuts

| Shortcut | Action |
| :--- | :--- |
| `Ctrl` / `Cmd` + `N` | Start a new message |
| `Ctrl` / `Cmd` + `K` | Focus sidebar conversation search |
| `Ctrl` / `Cmd` + `F` | Toggle in-chat message search |
| `Ctrl` / `Cmd` + `,` | Toggle Settings & Doctor modal |
| `Ctrl` / `Cmd` + `1`–`9` | Jump to conversation 1–9 (pinned chats first) |
| `Esc` | Dismiss topmost layer (lightbox → tapback → popover → modal → search → reply/edit → new chat) |
| `Enter` / `Shift` + `Enter` | Send message / insert newline |
| `Ctrl` / `Cmd` + `Enter` | Open bubble & screen send-effect picker |
| `Up` *(empty composer)* | Edit last outgoing message |
| `Ctrl` / `Cmd` + `B` / `I` / `U` | Toggle Bold / Italic / Underline in composer |
| `Ctrl` / `Cmd` + `Z` / `Shift` + `Z` (`Y`) | Undo / Redo in composer |
| `+` / `-` / `0` *(in Lightbox)* | Zoom in / zoom out / reset zoom |

---

## Credits

- [**MasterKPG/rust-glass**](https://github.com/MasterKPG/rust-glass) — Pure-Rust Vulkan Liquid Glass UI framework.
- [**ehmo/imsg**](https://github.com/ehmo/imsg) — Upstream Rust iMessage protocol implementation.
- [**AxxzyWasTaken/enclave-imsg**](https://github.com/AxxzyWasTaken/enclave-imsg) — Apple Silicon Linux SEP BAA + PQ3 fork powering the live backend.

## License

Dual-licensed under either of:

- MIT License ([LICENSE-MIT](LICENSE-MIT))
- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))

at your option.
