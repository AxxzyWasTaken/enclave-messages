//! CLI entrypoint for `enclave-facetime-daemon`.
//!
//! Usage:
//!   enclave-facetime-daemon [--bridge-socket <path>] [--control-socket <path>]
//!                           [--no-hardware-media]

#![forbid(unsafe_code)]

use crossbeam_channel::bounded;
use enclave_facetime_daemon::protocol::scrub_secrets;
use enclave_facetime_daemon::{ShutdownSignal, UnixBridgeClient, run_control_server};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

struct CliConfig {
    bridge_socket: PathBuf,
    control_socket: PathBuf,
    hardware_media_enabled: bool,
    show_help: bool,
}

fn default_runtime_socket(name: &str) -> PathBuf {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/user/1000"));
    base.join("enclave").join(name)
}

fn parse_args() -> Result<CliConfig, String> {
    let mut cfg = CliConfig {
        bridge_socket: std::env::var_os("ENCLAVE_FACETIME_BRIDGE_SOCK")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| default_runtime_socket("facetime-bridge.sock")),
        control_socket: std::env::var_os("ENCLAVE_FACETIME_CONTROL_SOCK")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| default_runtime_socket("facetime.sock")),
        hardware_media_enabled: true,
        show_help: false,
    };

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--bridge-socket" => {
                let p = args
                    .next()
                    .ok_or_else(|| "--bridge-socket requires a path argument".to_owned())?;
                cfg.bridge_socket = PathBuf::from(p);
            }
            "--control-socket" => {
                let p = args
                    .next()
                    .ok_or_else(|| "--control-socket requires a path argument".to_owned())?;
                cfg.control_socket = PathBuf::from(p);
            }
            "--no-hardware-media" => cfg.hardware_media_enabled = false,
            "--help" | "-h" => cfg.show_help = true,
            other => return Err(format!("unknown argument '{other}'")),
        }
    }
    Ok(cfg)
}

fn run() -> Result<(), String> {
    let cfg = parse_args()?;
    if cfg.show_help {
        eprintln!(
            "Usage: enclave-facetime-daemon [--bridge-socket <path>] [--control-socket <path>] [--no-hardware-media]"
        );
        return Ok(());
    }

    let shutdown = ShutdownSignal::from_termination_signals().map_err(|e| e.to_string())?;
    let (bridge_tx, bridge_rx) = bounded(128);
    let bridge = Arc::new(UnixBridgeClient::start(
        cfg.bridge_socket,
        bridge_tx,
        shutdown.clone(),
    ));

    let res = run_control_server(
        &cfg.control_socket,
        Arc::clone(&bridge) as Arc<dyn enclave_facetime_daemon::SignalingBridge>,
        bridge_rx,
        cfg.hardware_media_enabled,
        shutdown,
    );
    bridge.shutdown();
    res.map_err(|e| e.to_string())
}

struct StderrLog;

impl log::Log for StderrLog {
    fn enabled(&self, m: &log::Metadata<'_>) -> bool {
        m.level() <= log::Level::Info
            && (m.target().starts_with("enclave_facetime")
                || m.target().starts_with("enclave_media"))
    }
    fn log(&self, r: &log::Record<'_>) {
        if self.enabled(r.metadata()) {
            eprintln!(
                "enclave-facetime-daemon: {}",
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
            eprintln!("enclave-facetime-daemon: {}", scrub_secrets(&msg));
            ExitCode::FAILURE
        }
    }
}
