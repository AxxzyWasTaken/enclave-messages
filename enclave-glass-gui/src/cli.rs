use std::path::PathBuf;

/// Run mode for `enclave-glass-gui`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunMode {
    /// Interactive demo dataset (no network, no daemon).
    Demo,
    /// Connect to an already-running `enclave-imagent` Unix socket.
    Connect(PathBuf),
    /// Supervised launcher: starts `enclave-crypto-bridge`, `enclave-imagent`, and `enclave-ui-client`.
    Live { state_dir: Option<PathBuf> },
    /// Background service: runs the two daemons and shows notifications, without a window.
    Daemon { state_dir: Option<PathBuf> },
    /// Import the Stage 1 history into the store and exit.
    ImportStage1 { state_dir: Option<PathBuf> },
}

/// Parsed CLI configuration for `enclave-glass-gui`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliConfig {
    pub mode: RunMode,
    pub bin_dir: Option<PathBuf>,
    pub screenshot: Option<PathBuf>,
    pub width: u32,
    pub height: u32,
    pub flat: bool,
    pub light: bool,
    pub details: bool,
    /// JSON-line UI events replayed before a screenshot is taken.
    pub events: Option<PathBuf>,
}

/// Outcome of CLI argument parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliParseResult {
    Run(CliConfig),
    Help,
}

const MODE_CONFLICT: &str = "conflicting mode flags (--demo / --connect / --live / --daemon / --import-stage1)";

pub const USAGE_TEXT: &str = "\
enclave-glass-gui — Wayland + Vulkan Liquid Glass GUI host for Enclave Stage 3

USAGE:
  enclave-glass-gui [MODE] [OPTIONS]

MODES:
  --demo                        Run interactive demo dataset (default)
  --connect <imagent.sock>      Connect to a live enclave-imagent Unix socket
  --live [--state-dir <dir>]    Open the window on the background service (--daemon) when it runs;
                                otherwise import new Stage 1 history and run the daemons itself
  --daemon [--state-dir <dir>]  Background service without a window: import new Stage 1 history, keep
                                enclave-crypto-bridge and enclave-imagent running, notify about messages
  --import-stage1 [--state-dir <dir>]
                                Import the Stage 1 history (read-only source), print counts and exit

OPTIONS:
  --bin-dir <dir>               Directory containing sibling Enclave binaries
  --screenshot <out.png>        Render headless Vulkan frame to PNG and exit
  --events <file.jsonl>         With --screenshot: replay UI events first (one JSON object per line)
  --width <px>                  Initial viewport width in logical points (default: 1280, range: 680..=4096)
  --height <px>                 Initial viewport height in logical points (default: 800, range: 520..=4096)
  --flat                        Start in Native Flat Breeze style (0 glass passes)
  --light                       Start in Light appearance
  --details                     Start with the Details pane open
  -h, --help                    Show this help message
";

pub fn parse_args<I, S>(args: I) -> Result<CliParseResult, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let items: Vec<String> = args.into_iter().map(|s| s.as_ref().to_string()).collect();
    let mut mode: Option<RunMode> = None;
    let mut state_dir: Option<PathBuf> = None;
    let mut bin_dir: Option<PathBuf> = None;
    let mut screenshot: Option<PathBuf> = None;
    let mut width: u32 = 1280;
    let mut height: u32 = 800;
    let mut flat = false;
    let mut light = false;
    let mut details = false;
    let mut events: Option<PathBuf> = None;

    let mut i = 0;
    while i < items.len() {
        let arg = items[i].as_str();
        match arg {
            "-h" | "--help" => return Ok(CliParseResult::Help),
            "--demo" => {
                if mode.is_some() {
                    return Err(MODE_CONFLICT.into());
                }
                mode = Some(RunMode::Demo);
                i += 1;
            }
            "--connect" => {
                if mode.is_some() {
                    return Err(MODE_CONFLICT.into());
                }
                let val = items
                    .get(i + 1)
                    .ok_or_else(|| "--connect requires a socket path".to_string())?;
                if val.is_empty() || val.starts_with('-') {
                    return Err("--connect requires a valid socket path".into());
                }
                mode = Some(RunMode::Connect(PathBuf::from(val)));
                i += 2;
            }
            "--live" => {
                if mode.is_some() {
                    return Err(MODE_CONFLICT.into());
                }
                mode = Some(RunMode::Live { state_dir: None });
                i += 1;
            }
            "--daemon" => {
                if mode.is_some() {
                    return Err(MODE_CONFLICT.into());
                }
                mode = Some(RunMode::Daemon { state_dir: None });
                i += 1;
            }
            "--import-stage1" => {
                if mode.is_some() {
                    return Err(MODE_CONFLICT.into());
                }
                mode = Some(RunMode::ImportStage1 { state_dir: None });
                i += 1;
            }
            "--state-dir" => {
                let val = items
                    .get(i + 1)
                    .ok_or_else(|| "--state-dir requires a directory path".to_string())?;
                if val.is_empty() || val.starts_with('-') {
                    return Err("--state-dir requires a valid directory path".into());
                }
                state_dir = Some(PathBuf::from(val));
                i += 2;
            }
            "--bin-dir" => {
                let val = items
                    .get(i + 1)
                    .ok_or_else(|| "--bin-dir requires a directory path".to_string())?;
                if val.is_empty() || val.starts_with('-') {
                    return Err("--bin-dir requires a valid directory path".into());
                }
                bin_dir = Some(PathBuf::from(val));
                i += 2;
            }
            "--screenshot" => {
                let val = items
                    .get(i + 1)
                    .ok_or_else(|| "--screenshot requires an output PNG path".to_string())?;
                if val.is_empty() || val.starts_with('-') {
                    return Err("--screenshot requires a valid output PNG path".into());
                }
                screenshot = Some(PathBuf::from(val));
                i += 2;
            }
            "--events" => {
                let val = items
                    .get(i + 1)
                    .ok_or_else(|| "--events requires a file path".to_string())?;
                if val.is_empty() || val.starts_with('-') {
                    return Err("--events requires a valid file path".into());
                }
                events = Some(PathBuf::from(val));
                i += 2;
            }
            "--width" => {
                let val = items
                    .get(i + 1)
                    .ok_or_else(|| "--width requires an integer value".to_string())?;
                let parsed: u32 = val
                    .parse()
                    .map_err(|_| format!("invalid --width value '{val}'"))?;
                if !(680..=4096).contains(&parsed) {
                    return Err(format!("--width {parsed} out of range 680..=4096"));
                }
                width = parsed;
                i += 2;
            }
            "--height" => {
                let val = items
                    .get(i + 1)
                    .ok_or_else(|| "--height requires an integer value".to_string())?;
                let parsed: u32 = val
                    .parse()
                    .map_err(|_| format!("invalid --height value '{val}'"))?;
                if !(520..=4096).contains(&parsed) {
                    return Err(format!("--height {parsed} out of range 520..=4096"));
                }
                height = parsed;
                i += 2;
            }
            "--flat" => {
                flat = true;
                i += 1;
            }
            "--light" => {
                light = true;
                i += 1;
            }
            "--details" => {
                details = true;
                i += 1;
            }
            other => return Err(format!("unknown argument '{other}' (try --help)")),
        }
    }

    let resolved_mode = match mode.unwrap_or(RunMode::Demo) {
        RunMode::Live { .. } => RunMode::Live { state_dir },
        RunMode::Daemon { .. } => RunMode::Daemon { state_dir },
        RunMode::ImportStage1 { .. } => RunMode::ImportStage1 { state_dir },
        other => {
            if state_dir.is_some() {
                return Err("--state-dir is only valid together with --live, --daemon or --import-stage1".into());
            }
            other
        }
    };

    if events.is_some() && screenshot.is_none() {
        return Err("--events is only valid together with --screenshot".into());
    }

    Ok(CliParseResult::Run(CliConfig {
        mode: resolved_mode,
        bin_dir,
        screenshot,
        width,
        height,
        flat,
        light,
        details,
        events,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_default_demo_mode() {
        let parsed = parse_args(Vec::<&str>::new()).expect("default args");
        assert_eq!(
            parsed,
            CliParseResult::Run(CliConfig {
                mode: RunMode::Demo,
                bin_dir: None,
                screenshot: None,
                width: 1280,
                height: 800,
                flat: false,
                light: false,
                details: false,
                events: None,
            })
        );
    }

    #[test]
    fn parses_screenshot_and_style_flags() {
        let parsed = parse_args([
            "--demo",
            "--screenshot",
            "/tmp/out.png",
            "--width",
            "1024",
            "--height",
            "768",
            "--flat",
            "--light",
            "--details",
        ])
        .expect("screenshot args");
        assert_eq!(
            parsed,
            CliParseResult::Run(CliConfig {
                mode: RunMode::Demo,
                bin_dir: None,
                screenshot: Some(PathBuf::from("/tmp/out.png")),
                width: 1024,
                height: 768,
                flat: true,
                light: true,
                details: true,
                events: None,
            })
        );
    }

    #[test]
    fn parses_live_with_state_dir_and_rejects_conflicts() {
        let parsed = parse_args(["--live", "--state-dir", "/var/lib/imsg", "--bin-dir", "/opt/bin"])
            .expect("live args");
        assert_eq!(
            parsed,
            CliParseResult::Run(CliConfig {
                mode: RunMode::Live {
                    state_dir: Some(PathBuf::from("/var/lib/imsg")),
                },
                bin_dir: Some(PathBuf::from("/opt/bin")),
                screenshot: None,
                width: 1280,
                height: 800,
                flat: false,
                light: false,
                details: false,
                events: None,
            })
        );

        assert!(matches!(
            parse_args(["--import-stage1", "--state-dir", "/x"]),
            Ok(CliParseResult::Run(CliConfig { mode: RunMode::ImportStage1 { state_dir: Some(_) }, .. }))
        ));
        assert!(matches!(
            parse_args(["--daemon", "--state-dir", "/x"]),
            Ok(CliParseResult::Run(CliConfig { mode: RunMode::Daemon { state_dir: Some(_) }, .. }))
        ));
        assert!(parse_args(["--daemon", "--live"]).is_err());
        assert!(parse_args(["--import-stage1", "--live"]).is_err());
        assert!(parse_args(["--demo", "--live"]).is_err());
        assert!(parse_args(["--demo", "--state-dir", "/tmp/x"]).is_err());
        assert!(parse_args(["--width", "100"]).is_err());
        assert_eq!(parse_args(["--help"]).expect("help"), CliParseResult::Help);
    }
}
