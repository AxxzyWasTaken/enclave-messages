//! Enclave — macOS 26 Tahoe Liquid Glass iMessage client for Linux on Apple Silicon.

mod app;
mod qa_harness;

use std::path::PathBuf;
use std::process::ExitCode;

use messages_types::MockBackend;
use rust_glass::prelude::{Options, run};

use crate::app::EnclaveApp;

const HELP_TEXT: &str = "\
Enclave — Pure-Rust macOS 26 Tahoe Liquid Glass iMessage client

USAGE:
    enclave-messages [OPTIONS]

OPTIONS:
    --setup                    Open straight into the guided visual Setup Wizard
    --daemon                   Run headless zero-GPU background sync & notification daemon
    --mock                     Run interactive desktop window backed by offline MockBackend
    --state-dir <PATH>         Override imsg state directory (default: ~/.local/share/imsg)
    --qa-capture <DIR>         Run 12-shot headless Visual QA capture & exit-gate assertions
    --showcase-frames <DIR>    Export headless stills & animated 30fps showcase PNG sequences
    -h, --help                 Print this help message
";

#[derive(Default)]
struct CliArgs {
    open_setup: bool,
    daemon: bool,
    mock: bool,
    state_dir: Option<PathBuf>,
    qa_capture: Option<PathBuf>,
    showcase_frames: Option<PathBuf>,
    show_help: bool,
}

fn parse_args<I: IntoIterator<Item = String>>(iter: I) -> Result<CliArgs, String> {
    let mut args = CliArgs::default();
    let mut it = iter.into_iter().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => args.show_help = true,
            "--setup" => args.open_setup = true,
            "--daemon" => args.daemon = true,
            "--mock" => args.mock = true,
            "--state-dir" => {
                let val = it
                    .next()
                    .ok_or_else(|| "--state-dir requires a <PATH> argument".to_owned())?;
                args.state_dir = Some(PathBuf::from(val));
            }
            "--qa-capture" => {
                let val = it
                    .next()
                    .ok_or_else(|| "--qa-capture requires a <DIR> argument".to_owned())?;
                args.qa_capture = Some(PathBuf::from(val));
            }
            "--showcase-frames" => {
                let val = it
                    .next()
                    .ok_or_else(|| "--showcase-frames requires a <DIR> argument".to_owned())?;
                args.showcase_frames = Some(PathBuf::from(val));
            }
            other => {
                return Err(format!("unknown argument '{other}' (run with --help)"));
            }
        }
    }
    Ok(args)
}

fn init_logging() {
    let env = env_logger::Env::default()
        .default_filter_or("warn,enclave_messages=info,messages_backend=info");
    env_logger::Builder::from_env(env).init();
}

fn configure_vulkan_env() {
    // Called single-threaded at process startup before logging, wgpu, or worker threads spawn.
    // Borealis/Honeykrisp on Apple Silicon Linux currently reports Vulkan conformance 0.0.0.0,
    // which wgpu hides unless non-compliant adapters are explicitly allowed. Also opt out of
    // game-only frame-generation/upscaling implicit Vulkan layers for a crisp 120 Hz desktop UI.
    for (key, val) in [
        ("WGPU_ALLOW_UNDERLYING_NONCOMPLIANT_ADAPTER", "1"),
        ("DISABLE_MAKO", "1"),
        ("DISABLE_LSFGVK", "1"),
    ] {
        if std::env::var_os(key).is_none() {
            // SAFETY: invoked at the top of `main` before any other thread exists.
            unsafe {
                std::env::set_var(key, val);
            }
        }
    }
}

fn main() -> ExitCode {
    let cli = match parse_args(std::env::args()) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };

    if cli.show_help {
        print!("{HELP_TEXT}");
        return ExitCode::SUCCESS;
    }

    if cli.daemon {
        init_logging();
        return match messages_backend::run_sync_daemon(cli.state_dir) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("enclave-messages --daemon failed: {err}");
                ExitCode::FAILURE
            }
        };
    }

    configure_vulkan_env();
    init_logging();

    if let Some(dir) = cli.qa_capture {
        return match qa_harness::run_qa_capture(&dir) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("QA CAPTURE FAILED: {err}");
                ExitCode::FAILURE
            }
        };
    }

    if let Some(dir) = cli.showcase_frames {
        return match qa_harness::run_showcase_frames(&dir) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("SHOWCASE FRAMES FAILED: {err}");
                ExitCode::FAILURE
            }
        };
    }

    let app = if cli.mock {
        log::info!("Starting Enclave in interactive --mock mode");
        EnclaveApp::with_backend(Box::new(MockBackend::new()), cli.state_dir, true, false)
            .with_setup_wizard(cli.open_setup)
    } else {
        log::info!("Starting Enclave in live enclave-imsg mode");
        EnclaveApp::new_live(cli.state_dir).with_setup_wizard(cli.open_setup)
    };

    let options = Options {
        title: "Enclave".to_owned(),
        size: (1180.0, 800.0),
        min_size: (620.0, 460.0),
        vsync: true,
        low_power: false,
        title_bar_follows_theme: true,
        ..Options::default()
    };

    match run(options, app) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("enclave-messages failed: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parser_handles_all_flags() {
        let def = parse_args(["enclave-messages".into()]).unwrap();
        assert!(
            !def.open_setup
                && !def.daemon
                && !def.mock
                && !def.show_help
                && def.state_dir.is_none()
                && def.qa_capture.is_none()
                && def.showcase_frames.is_none()
        );

        let setup = parse_args([
            "enclave-messages".into(),
            "--setup".into(),
            "--state-dir".into(),
            "/tmp/imsg-setup".into(),
        ])
        .unwrap();
        assert!(setup.open_setup);
        assert!(!setup.daemon);
        assert_eq!(setup.state_dir, Some(PathBuf::from("/tmp/imsg-setup")));

        let daemon = parse_args([
            "enclave-messages".into(),
            "--daemon".into(),
            "--state-dir".into(),
            "/tmp/imsg-daemon".into(),
        ])
        .unwrap();
        assert!(daemon.daemon);
        assert!(!daemon.mock);
        assert_eq!(daemon.state_dir, Some(PathBuf::from("/tmp/imsg-daemon")));

        let mock = parse_args([
            "enclave-messages".into(),
            "--mock".into(),
            "--state-dir".into(),
            "/tmp/imsg-test".into(),
        ])
        .unwrap();
        assert!(mock.mock);
        assert_eq!(mock.state_dir, Some(PathBuf::from("/tmp/imsg-test")));

        let qa = parse_args([
            "enclave-messages".into(),
            "--qa-capture".into(),
            "/tmp/qa-out".into(),
        ])
        .unwrap();
        assert_eq!(qa.qa_capture, Some(PathBuf::from("/tmp/qa-out")));

        let showcase = parse_args([
            "enclave-messages".into(),
            "--showcase-frames".into(),
            "/tmp/showcase-out".into(),
        ])
        .unwrap();
        assert_eq!(
            showcase.showcase_frames,
            Some(PathBuf::from("/tmp/showcase-out"))
        );

        assert!(parse_args(["enclave-messages".into(), "--bogus".into()]).is_err());
    }
}
