#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented
    )
)]

mod app;
mod audio_player;
mod audio_waveform;
mod chrome;
mod cli;
mod compositor_glass;
mod desktop_settings;
#[cfg(test)]
mod gpu_test;
mod ime;
mod live;
mod media;
mod media_sandbox;
mod notify;
mod power;
mod process;
mod renderer;
mod sprites;
mod stage1_import;
mod video_player;
mod voice_recorder;

use std::process::ExitCode;
use std::sync::Arc;

use rust_glass::prelude::{run, Options};

use crate::app::{run_headless_screenshot, EnclaveGuiApp};
use crate::cli::{parse_args, CliParseResult, RunMode, USAGE_TEXT};
use crate::compositor_glass::CompositorGlass;
use crate::desktop_settings::DisplayMetrics;
use crate::process::UiClientBridge;

fn main() -> ExitCode {
    let parsed = match parse_args(std::env::args().skip(1)) {
        Ok(res) => res,
        Err(err) => {
            eprintln!("enclave-glass-gui: {err}");
            return ExitCode::from(2);
        }
    };

    let cfg = match parsed {
        CliParseResult::Help => {
            print!("{USAGE_TEXT}");
            return ExitCode::SUCCESS;
        }
        CliParseResult::Run(cfg) => cfg,
    };

    if let RunMode::ImportStage1 { state_dir } = &cfg.mode {
        return match live::import_only(cfg.bin_dir.as_deref(), state_dir.as_deref()) {
            Ok(summary) => {
                println!("{summary}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("enclave-glass-gui: import failed: {err}");
                ExitCode::FAILURE
            }
        };
    }

    if let RunMode::Daemon { state_dir } = &cfg.mode {
        return match live::run_daemon(cfg.bin_dir.as_deref(), state_dir.as_deref()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("enclave-glass-gui: {err}");
                ExitCode::FAILURE
            }
        };
    }

    // Safe in Rust 2021 before spawning background threads: allow non-conformant
    // adapters (e.g., Apple M4 Max Honeykrisp) unless the user explicitly overrode it.
    if std::env::var_os("WGPU_ALLOW_UNDERLYING_NONCOMPLIANT_ADAPTER").is_none() {
        std::env::set_var("WGPU_ALLOW_UNDERLYING_NONCOMPLIANT_ADAPTER", "1");
    }

    let bridge = match UiClientBridge::start(&cfg) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("enclave-glass-gui: {err}");
            return ExitCode::FAILURE;
        }
    };

    if let Some(out_png) = &cfg.screenshot {
        return match run_headless_screenshot(Arc::clone(&bridge), cfg.width, cfg.height, cfg.events.as_deref(), out_png) {
            Ok(()) => {
                println!(
                    "enclave-glass-gui: wrote {}x{} PNG -> {}",
                    cfg.width,
                    cfg.height,
                    out_png.display()
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                bridge.shutdown();
                eprintln!("enclave-glass-gui: screenshot failed: {err}");
                ExitCode::FAILURE
            }
        };
    }

    let poll_live = !matches!(cfg.mode, RunMode::Demo);
    let glass = CompositorGlass::open();
    let opts = Options {
        title: "Enclave Messages".into(),
        size: (cfg.width as f32, cfg.height as f32),
        min_size: (680.0, 520.0),
        vsync: true,
        low_power: true,
        title_bar_follows_theme: true,
        // The header has its own window controls.
        decorations: false,
        transparent: glass.possible(),
        ..Options::default()
    };

    let ui = Arc::downgrade(&bridge);
    let metrics = Arc::new(DisplayMetrics::new(cfg.light, move |event| {
        if let Some(ui) = ui.upgrade() {
            ui.send_event(event);
        }
    }));
    desktop_settings::watch(Arc::clone(&metrics));

    let gui_app = EnclaveGuiApp::new(Arc::clone(&bridge), (cfg.width, cfg.height), poll_live)
        .with_desktop(glass, metrics);
    let run_res = run(opts, gui_app);
    bridge.shutdown();

    match run_res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("enclave-glass-gui: window error: {err}");
            ExitCode::FAILURE
        }
    }
}
