# Enclave (`enclave-messages`)

[![Blood](https://img.shields.io/badge/Blood-Daemon%20%26%20UI-8b0000)](https://blood-lang.org/)
[![Rust](https://img.shields.io/badge/Rust-Crypto%20Bridge%20%26%20Vulkan%20GUI-orange?logo=rust)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Renderer](https://img.shields.io/badge/UI-rust--glass%20Vulkan%20Liquid%20Glass-2ea043)](https://github.com/AxxzyWasTaken/rust-glass)
[![Protocol](https://img.shields.io/badge/Backend-enclave--imsg%20SEP%20BAA%20%2B%20PQ3-007aff)](https://github.com/AxxzyWasTaken/enclave-imsg)

**Native Linux iMessage desktop client and background daemon**, combining a multi-process **Blood** daemon & UI engine with a safe **Rust** cryptographic worker (`enclave-imsg`), a **Wayland + Vulkan Liquid Glass** GUI host (`rust-glass`), and `bubblewrap`-sandboxed media helpers.

Works natively on Apple Silicon Linux (**M1–M6**) with hardware **Secure Enclave (SEP) BAA** attestation and **PQ3** post-quantum end-to-end encryption — **zero macOS VM, zero relay server, direct APNs + IDS**.

*Independent community project for Apple Silicon Linux. Not affiliated with Apple Inc. or Aurora Silicon.*

> **Note:** The earlier pure-Rust single-process Stage 1 implementation is preserved on the [`archive/stage1`](https://github.com/AxxzyWasTaken/enclave-messages/tree/archive/stage1) branch and `stage1-final` tag.

---

## Architecture

Enclave separates untrusted wire parsing, cryptographic state, local storage, UI state/layout, and GPU rendering across four dedicated processes connected over mode-`0600` `SO_PEERCRED` Unix sockets and binary `"ENCL"` v1 display lists:

| Component | Language | Responsibility |
| :--- | :--- | :--- |
| **`enclave-crypto-bridge`** (`rust-crypto-bridge/`) | Rust (`#![forbid(unsafe_code)]`) | Audited TLS 1.3, APNs courier, IDS registration, Apple ID sign-in / 2FA, **PQ3 / NGM** crypto, MMCS attachment upload/download, and CloudKit sync via [`enclave-imsg`](https://github.com/AxxzyWasTaken/enclave-imsg). Communicates via typed NDJSON v1. |
| **`enclave-imagent`** (`src/`, `*.blood`) | Blood | Single-owner local daemon: `bsqlite` WAL + FTS5 message/contact store, BlastDoor input/URL sanitizer, attachment policy, sender filtering, and `SO_PEERCRED` IPC server. |
| **`enclave-ui-client`** (`ui-client/`) | Blood | Adaptive 3-pane Messages UI state machine, clustered virtualized timeline, rich-text composer, Account Settings / sign-in / 2FA flow, and `"ENCL"` v1 display list emitter. |
| **`enclave-glass-host`** & **`enclave-glass-gui`** (`enclave-glass-host/`, `enclave-glass-gui/`) | Rust (`#![forbid(unsafe_code)]`) | Safe `"ENCL"` v1 binary display list validator, Wayland + Vulkan Liquid Glass renderer ([`rust-glass`](https://github.com/AxxzyWasTaken/rust-glass)), inline image/video/audio playback, voice recording, desktop notifications, Stage 1 history importer, and `--daemon` process supervisor. |

---

## Features

- **Direct Native iMessage & Security:**
  - Direct APNs push connection, IDS handle reachability, **PQ3 / ML-KEM-768** post-quantum encryption, and hardware **Secure Enclave BAA** attestation via `aurora-baa-signer`.
  - Built-in **Apple ID sign-in, 2FA re-authentication, and Account Settings** panel.
  - Multi-process isolation boundaries: mode-`0600` `SO_PEERCRED` Unix sockets between `enclave-crypto-bridge`, `enclave-imagent`, and `enclave-ui-client`; zeroized secret buffers in `enclave-crypto-bridge`; fail-closed NDJSON & `"ENCL"` v1 binary display list decoders; owner-only (`0700`/`0600`) runtime/state directories; `bubblewrap` (`bwrap`) sandboxing with magic-byte verification for external media decoders/players; and direct session D-Bus desktop notifications (no message text in child `argv`).
  - *Current Stage 2 boundary note:* All four Enclave processes run under the same Linux user account, and `enclave-imagent`'s BlastDoor sanitizer currently executes in-process; out-of-process kernel-enforced BlastDoor isolation is planned for a future release.
- **Messaging & Media:**
  - 1-on-1 and group conversations, inline replies with reply-thread dedup/clustering, tapback reactions, message editing, unsending, delivery/read receipts, live typing indicators, and context menus.
  - End-to-end **attachment sending & receiving** via MMCS (file picker, drag-and-drop, clipboard paste), inline **video playback**, and **voice/audio message** auto/tap download, waveform cards, inline playback, and microphone recording (`.caf`/Opus or `.m4a`).
  - **Stage 1 migration:** read-only incremental importer (`--import-stage1`) that brings existing Stage 1 SQLite history into the `enclave-imagent` store.
- **Liquid Glass & Native Flat UI:**
  - Adaptive 3-pane layout (`680 pt` / `960 pt` / `1280 pt` breakpoints), Tahoe Liquid Glass Vulkan backdrop refraction or Native Flat Breeze mode (`--flat`, 0 glass passes), Dark & Light appearance (`--light`).
  - Headless `--demo` mode and `--screenshot` / `--events` deterministic rendering for visual QA.
- **Background Daemon & Notifications:**
  - `enclave-glass-gui --daemon` supervises `enclave-crypto-bridge` and `enclave-imagent` in the background (with systemd user unit `systemd/enclave-stage2.service`) and delivers Linux desktop notifications; GUI windows attach seamlessly to the running daemon.

---

## Security & Privacy

- **Direct to Apple — Zero Relay Servers & Zero Telemetry:** Connects directly from your machine to Apple's APNs, IDS, MMCS, and CloudKit endpoints. No third-party relay, proxy, or analytics.
- **Rust Crypto & Media Sandbox Boundaries:** All production TLS 1.3, Apple protocol crypto, PQ3 ratchets, and secret zeroization live strictly inside the `#![forbid(unsafe_code)]` Rust `enclave-crypto-bridge` process. Untrusted media decoding and playback helpers (`ffmpeg`, `ffprobe`, `heif-dec`, `mpv`, `ffplay`) run inside `bwrap` (`--unshare-net`, isolated PID/IPC/UTS namespaces, no `$HOME` or Enclave socket mounts) after magic-byte and extension verification, failing closed if `bwrap` is unavailable.
- **Current Process Isolation Scope:** Stage 2 separates the network/crypto bridge, daemon store, UI engine, and Vulkan host into distinct processes over `0600` `SO_PEERCRED` sockets under the same user UID. BlastDoor input/URL validation runs in-process inside `enclave-imagent` today (kernel-enforced out-of-process BlastDoor sandboxing is not yet enabled). See [SECURITY.md](SECURITY.md) for the full threat model and vulnerability reporting instructions.
- **Local-Only State:** Keys, IDS certificates, contacts, attachments, and SQLite databases are stored locally under `~/.local/share/imsg` (or `--state-dir`) with `0700`/`0600` permissions. Standard Linux full-disk encryption (LUKS) is recommended for at-rest protection.
- **Independent Project:** Open-source under MIT / Apache-2.0. This project has not undergone a formal third-party cryptographic audit; review the source before relying on it for high-stakes threat models.

---

## Building

### Prerequisites

- **[Blood](https://blood-lang.org/)** toolchain (`blood`)
- **Rust `1.88+`** (`cargo`, `rustc`)
- **Protocol Buffers compiler (`protoc`)** (for `enclave-imsg` build)
- **Vulkan 1.2+ driver** (Mesa Honeykrisp/Borealis on Apple Silicon Linux, or standard Linux Vulkan)
- **Bubblewrap (`bwrap`)** (required for sandboxed media thumbnails, HEIF conversion, and inline audio/video playback; decoders fail closed without `bwrap`)
- Optional runtime media tools: `ffmpeg` / `ffprobe`, `heif-dec`, `mpv` (or `ffplay`), `pw-record` (PipeWire voice recording)

### Build All Components

```bash
# 1. Blood daemon (enclave-imagent) and UI client (enclave-ui-client)
blood build
(cd ui-client && blood build)

# 2. Rust crypto bridge, display-list host, and Vulkan GUI (reproducible --locked builds)
(cd rust-crypto-bridge && cargo build --release --locked)
(cd enclave-glass-host && cargo build --release --locked)
(cd enclave-glass-gui && cargo build --release --locked)
```

Place the four binaries (`enclave-glass-gui`, `enclave-ui-client`, `enclave-imagent`, `enclave-crypto-bridge`) in the same directory (or pass `--bin-dir <DIR>`).

### Set Up the Local Apple Silicon SEP Signer (`aurora-baa-signer`)

On Apple Silicon Linux, Enclave signs BAA attestation locally using `/dev/sep-key` via `aurora-baa-signer` from [`AxxzyWasTaken/enclave-imsg`](https://github.com/AxxzyWasTaken/enclave-imsg):

```bash
git clone https://github.com/AxxzyWasTaken/enclave-imsg.git
cd enclave-imsg
cargo build --release --locked --features full --bin aurora-baa-signer
sudo install -m 0755 target/release/aurora-baa-signer /usr/local/bin/aurora-baa-signer
sudo install -m 0644 systemd/aurora-baa-signer.service /etc/systemd/system/aurora-baa-signer.service
sudo systemctl daemon-reload
sudo systemctl enable --now aurora-baa-signer.service
```

---

## Usage

```bash
# Interactive offline demo (no Apple account required)
enclave-glass-gui --demo

# Live GUI (attaches to running --daemon, or starts bridge + imagent automatically)
enclave-glass-gui --live

# Background daemon with desktop notifications (no window)
enclave-glass-gui --daemon

# Import Stage 1 history (read-only source) and exit
enclave-glass-gui --import-stage1

# Connect directly to an existing enclave-imagent Unix socket
enclave-glass-gui --connect /run/user/$(id -u)/enclave/imagent.sock

# Headless Vulkan screenshot capture
enclave-glass-gui --demo --screenshot ./preview.png --width 1280 --height 800
```

### Systemd User Service

```bash
install -dm 0700 ~/.local/share/imsg
install -Dm 0644 systemd/enclave-stage2.service ~/.config/systemd/user/enclave-stage2.service
systemctl --user daemon-reload
systemctl --user enable --now enclave-stage2.service
```

---

## Testing

```bash
# Blood unit & integration tests
blood test
(cd ui-client && blood test)

# Rust unit & integration tests
(cd rust-crypto-bridge && cargo test --locked)
(cd enclave-glass-host && cargo test --locked)
(cd enclave-glass-gui && cargo test --locked)

# Multi-process live socket E2E integration tests
./scripts/e2e-integration-test.sh
python3 ./scripts/e2e-daemon-test.py
```

---

## Credits

- [**AxxzyWasTaken/enclave-imsg**](https://github.com/AxxzyWasTaken/enclave-imsg) — Apple Silicon Linux SEP BAA + PQ3 iMessage protocol crate (fork of [`ehmo/imsg`](https://github.com/ehmo/imsg)).
- [**AxxzyWasTaken/rust-glass**](https://github.com/AxxzyWasTaken/rust-glass) — Vulkan Liquid Glass UI framework (fork of [`MasterKPG/rust-glass`](https://github.com/MasterKPG/rust-glass)).
- [**Blood**](https://blood-lang.org/) — Systems language powering `enclave-imagent` and `enclave-ui-client`.

## License

Dual-licensed under either of:

- MIT License ([LICENSE-MIT](LICENSE-MIT))
- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))

at your option.
