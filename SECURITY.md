# Security Policy (`AxxzyWasTaken/enclave-messages`)

## Supported Versions

Security fixes are applied to the active Stage 2 `main` branch of `AxxzyWasTaken/enclave-messages`. The archived Stage 1 implementation (`archive/stage1` / `stage1-final`) is no longer maintained.

| Branch / Release | Supported |
| :--- | :--- |
| `main` (Stage 2) | Yes |
| `archive/stage1` | No |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately through either:

1. **GitHub Security Advisories (preferred):** [Report a vulnerability on `AxxzyWasTaken/enclave-messages`](https://github.com/AxxzyWasTaken/enclave-messages/security/advisories/new)
2. **Email:** `axxzytte@gmail.com`

Please include:

- Affected component (`enclave-crypto-bridge`, `enclave-imagent`, `enclave-ui-client`, `enclave-glass-host`, `enclave-glass-gui`, or systemd packaging) and commit SHA.
- Reproduction steps, proof of concept, or static trace showing the impact.
- Any relevant threat assumptions (remote unauthenticated sender, known contact, local multi-user attacker, etc.).

We aim to acknowledge reports within 72 hours and coordinate disclosure once a fix is verified.

## Stage 2 Security Architecture & Threat Model

### Enforced Boundaries

- **Rust `#![forbid(unsafe_code)]` crates:** `enclave-crypto-bridge`, `enclave-glass-host`, and `enclave-glass-gui` forbid unsafe Rust and validate untrusted frames fail-closed.
- **IPC socket hardening:** Daemon and bridge Unix domain sockets live in mode-`0700` runtime directories with mode-`0600` permissions, `SO_PEERCRED` UID verification, symlink refusal, and bounded frame sizes.
- **Sandboxed media processing:** External media helpers (`ffmpeg`, `ffprobe`, `heif-dec`, `mpv`, `ffplay`) run inside `bubblewrap` (`bwrap`) with `--unshare-net`, isolated PID/IPC/UTS namespaces, clean environment, read-only bind of the single input file, and zero access to `$HOME`, `~/.local/share/imsg`, or Enclave IPC sockets. Files are content-sniffed against a strict magic-byte and extension allowlist before decoding or external opening, and zero-click helpers fail closed if `bwrap` is unavailable.
- **Desktop notifications:** Notifications are sent directly over the session D-Bus (`org.freedesktop.Notifications.Notify`) rather than spawning `notify-send` with message content in process `argv`.
- **Reproducible builds:** `Cargo.lock` is tracked for every Rust crate; build with `cargo build --release --locked`.

### Known Limitations & Out-of-Scope Assumptions

- **Same-UID processes:** All four Stage 2 processes currently run under the same Linux user account. Same-user local processes with unrestricted filesystem access are outside the current isolation boundary.
- **BlastDoor execution:** `enclave-imagent`'s BlastDoor input/URL sanitizer currently runs in-process; out-of-process kernel-enforced BlastDoor sandboxing is planned and not yet enforced.
- **Local storage at rest:** Credentials, keys, attachments, and SQLite databases are stored under `~/.local/share/imsg` with `0700`/`0600` permissions. Use full-disk encryption (LUKS) for at-rest protection.
- **Upstream protocol crate:** Protocol and cryptographic primitives live in [`AxxzyWasTaken/enclave-imsg`](https://github.com/AxxzyWasTaken/enclave-imsg); vulnerabilities specific to `enclave-imsg` may also be reported privately via the contact above.
- **Audit status:** This is an independent community project and has not undergone a formal third-party cryptographic audit.
