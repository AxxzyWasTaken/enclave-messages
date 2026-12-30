//! CLI entrypoint for the `enclave-crypto-bridge` NDJSON v1 worker.
//!
//! Usage:
//!   enclave-crypto-bridge [--stdio | --socket <path>] [--core-ui]
//!                         [--local-loopback] [--self-handle <uri>]
//!                         [--state-dir <dir>] [--live-connect] [--persistent]
//!                         [--kt-vrf-key-hex <64-hex> --kt-log-key-b64 <b64>]
//!
//! By default the worker starts in `TransportMode::LiveRequired` (failing closed
//! on outbound messaging until a live authenticated APNs/IDS `Messenger` is attached)
//! so production callers never receive synthetic delivery confirmations. Pass
//! `--local-loopback` explicitly for offline/local-loopback verification.
//!
//! When `--state-dir` holds a registered iMessage account the worker takes that
//! directory's `session.lock` and connects to APNs in the background.
//! `--live-connect` makes a missing account an error; `--view-only` never connects.

#![forbid(unsafe_code)]

use base64::Engine as _;
use enclave_crypto_bridge::error::scrub_secrets;
use enclave_crypto_bridge::live_courier::{
    has_live_credentials, resolve_live_identity, SessionLock,
};
use enclave_crypto_bridge::{BridgeSession, BridgeWorker, TransportMode, WorkerMode};
#[cfg(unix)]
use enclave_crypto_bridge::{ServerOptions, ShutdownSignal};
use std::io::{self, BufReader};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

struct CliConfig {
    socket_path: Option<PathBuf>,
    facetime_socket_path: Option<PathBuf>,
    max_connections: Option<usize>,
    core_ui: bool,
    local_loopback: bool,
    live_connect: bool,
    view_only: bool,
    persistent: bool,
    self_handle: Option<String>,
    state_dir: Option<String>,
    kt_vrf_key_hex: Option<String>,
    kt_log_key_b64: Option<String>,
    show_help: bool,
}

fn parse_args() -> Result<CliConfig, String> {
    let mut cfg = CliConfig {
        socket_path: None,
        facetime_socket_path: std::env::var_os("ENCLAVE_FACETIME_BRIDGE_SOCK")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from),
        max_connections: None,
        core_ui: false,
        local_loopback: false,
        live_connect: false,
        view_only: false,
        persistent: false,
        self_handle: None,
        state_dir: None,
        kt_vrf_key_hex: None,
        kt_log_key_b64: None,
        show_help: false,
    };

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--stdio" => cfg.socket_path = None,
            "--core-ui" => cfg.core_ui = true,
            "--local-loopback" => cfg.local_loopback = true,
            "--live-connect" => cfg.live_connect = true,
            "--view-only" => cfg.view_only = true,
            "--persistent" => cfg.persistent = true,
            "--help" | "-h" => cfg.show_help = true,
            "--socket" => {
                let p = args
                    .next()
                    .ok_or_else(|| "--socket requires a path argument".to_owned())?;
                cfg.socket_path = Some(PathBuf::from(p));
            }
            "--facetime-socket" => {
                let p = args
                    .next()
                    .ok_or_else(|| "--facetime-socket requires a path argument".to_owned())?;
                cfg.facetime_socket_path = Some(PathBuf::from(p));
            }
            "--max-connections" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--max-connections requires a positive integer".to_owned())?;
                let n: usize = raw
                    .parse()
                    .map_err(|_| format!("invalid --max-connections value '{raw}'"))?;
                if n == 0 {
                    return Err("--max-connections must be >= 1".to_owned());
                }
                cfg.max_connections = Some(n);
            }
            "--self-handle" => {
                let h = args
                    .next()
                    .ok_or_else(|| "--self-handle requires a handle URI".to_owned())?;
                cfg.self_handle = Some(h);
            }
            "--state-dir" => {
                let d = args
                    .next()
                    .ok_or_else(|| "--state-dir requires a directory path".to_owned())?;
                cfg.state_dir = Some(d);
            }
            "--kt-vrf-key-hex" => {
                let k = args
                    .next()
                    .ok_or_else(|| "--kt-vrf-key-hex requires 64 hex chars".to_owned())?;
                cfg.kt_vrf_key_hex = Some(k);
            }
            "--kt-log-key-b64" => {
                let k = args
                    .next()
                    .ok_or_else(|| "--kt-log-key-b64 requires base64 key bytes".to_owned())?;
                cfg.kt_log_key_b64 = Some(k);
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
    }
    if cfg.live_connect && (cfg.local_loopback || cfg.view_only) {
        return Err(
            "--live-connect cannot be combined with --local-loopback or --view-only".to_owned(),
        );
    }
    if cfg.live_connect && cfg.state_dir.is_none() {
        return Err("--live-connect requires --state-dir".to_owned());
    }
    Ok(cfg)
}

/// Take the account's session lock and prepare the background connection.
/// Returns whether the session is now live.
fn attach_live_account(session: &mut BridgeSession, cfg: &CliConfig) -> Result<bool, String> {
    if cfg.local_loopback || cfg.view_only {
        return Ok(false);
    }
    let Some(dir) = cfg.state_dir.as_deref().map(Path::new) else {
        return Ok(false);
    };
    if !has_live_credentials(dir) {
        if cfg.live_connect {
            return Err("the state directory has no registered iMessage account".to_owned());
        }
        return Ok(false);
    }
    let Some(identity) = resolve_live_identity(dir, cfg.self_handle.as_deref()) else {
        return Err("no iMessage address is configured for this account".to_owned());
    };
    let lock = SessionLock::acquire(dir).map_err(|e| e.safe_message())?;
    session.configure_live(dir, identity, lock);
    Ok(true)
}

fn run() -> Result<(), String> {
    let cfg = parse_args()?;
    if cfg.show_help {
        eprintln!(
            "Usage: enclave-crypto-bridge [--stdio | --socket <path>] [--facetime-socket <path>] [--max-connections <n>] [--core-ui] [--local-loopback] [--self-handle <uri>] [--state-dir <dir>] [--live-connect | --view-only] [--persistent] [--kt-vrf-key-hex <64-hex> --kt-log-key-b64 <b64>]"
        );
        return Ok(());
    }

    let transport_mode = if cfg.local_loopback {
        TransportMode::LocalLoopback
    } else {
        TransportMode::LiveRequired
    };
    let handle = cfg
        .self_handle
        .clone()
        .unwrap_or_else(|| "mailto:enclave@local".to_owned());
    let mut session = BridgeSession::new_with_mode(handle, cfg.state_dir.clone(), transport_mode)
        .map_err(|e| e.safe_message())?;
    if cfg.live_connect && cfg.socket_path.is_none() {
        return Err("--live-connect requires --socket".to_owned());
    }
    // Only the socket server runs the connection pump.
    #[cfg(unix)]
    let live = cfg.socket_path.is_some() && attach_live_account(&mut session, &cfg)?;

    if cfg.kt_vrf_key_hex.is_some() || cfg.kt_log_key_b64.is_some() {
        let vrf_hex = cfg
            .kt_vrf_key_hex
            .as_deref()
            .ok_or_else(|| "--kt-log-key-b64 requires --kt-vrf-key-hex".to_owned())?;
        let log_b64 = cfg
            .kt_log_key_b64
            .as_deref()
            .ok_or_else(|| "--kt-vrf-key-hex requires --kt-log-key-b64".to_owned())?;
        let vrf_bytes =
            hex::decode(vrf_hex.trim()).map_err(|e| format!("invalid --kt-vrf-key-hex: {e}"))?;
        let vrf_arr: [u8; 32] = vrf_bytes
            .try_into()
            .map_err(|_| "--kt-vrf-key-hex must decode to 32 bytes".to_owned())?;
        let log_bytes = base64::engine::general_purpose::STANDARD
            .decode(log_b64.trim())
            .map_err(|e| format!("invalid --kt-log-key-b64: {e}"))?;
        session
            .kt
            .configure_keys_once(vrf_arr, log_bytes)
            .map_err(|e| e.safe_message())?;
    }

    let mode = if cfg.core_ui {
        WorkerMode::CoreUi
    } else {
        WorkerMode::Full
    };
    let mut worker = BridgeWorker::new(session, mode);

    if let Some(sock_path) = cfg.socket_path {
        #[cfg(unix)]
        {
            let manage_live_account =
                cfg.state_dir.is_some() && !cfg.local_loopback && !cfg.view_only;
            let shutdown =
                ShutdownSignal::from_termination_signals().map_err(|e| e.safe_message())?;
            worker
                .serve(
                    &sock_path,
                    ServerOptions {
                        max_connections: cfg.max_connections,
                        persistent: live || manage_live_account || cfg.persistent,
                        proactive_push: live || manage_live_account || cfg.persistent,
                        shutdown: Some(shutdown),
                        facetime_socket: cfg.facetime_socket_path,
                    },
                )
                .map_err(|e| e.safe_message())?;
        }
        #[cfg(not(unix))]
        {
            let _ = sock_path;
            return Err("Unix domain sockets are not supported on this platform".to_owned());
        }
    } else {
        let stdin = io::stdin();
        let stdout = io::stdout();
        let mut reader = BufReader::new(stdin.lock());
        let mut writer = stdout.lock();
        worker
            .run_stdio_loop(&mut reader, &mut writer)
            .map_err(|e| e.safe_message())?;
    }
    Ok(())
}

/// Minimal stderr logger; every line passes the secret scrubber.
struct StderrLog;

impl log::Log for StderrLog {
    fn enabled(&self, m: &log::Metadata<'_>) -> bool {
        // Only this crate's messages are written to be free of message content.
        m.level() <= log::Level::Info && m.target().starts_with("enclave_crypto_bridge")
    }
    fn log(&self, r: &log::Record<'_>) {
        if self.enabled(r.metadata()) {
            eprintln!(
                "enclave-crypto-bridge: {}",
                scrub_secrets(&r.args().to_string())
            );
        }
    }
    fn flush(&self) {}
}

static LOG: StderrLog = StderrLog;

fn main() -> ExitCode {
    if log::set_logger(&LOG).is_ok() {
        log::set_max_level(log::LevelFilter::Info);
    }
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("enclave-crypto-bridge: {}", scrub_secrets(&msg));
            ExitCode::FAILURE
        }
    }
}
