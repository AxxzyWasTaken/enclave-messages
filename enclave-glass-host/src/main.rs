#![forbid(unsafe_code)]

//! CLI validator for Enclave `"ENCL"` v1 binary display lists against the
//! `rust-glass` Vulkan submission contract.

use enclave_glass_host::{decode_encl_scene, MAX_ENCL_FILE_BYTES};
use std::env;
use std::fs::OpenOptions;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::process::ExitCode;

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")))]
const UNIX_OPEN_FLAGS: i32 = 0o400000 | 0o4000; // O_NOFOLLOW | O_NONBLOCK

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const UNIX_OPEN_FLAGS: i32 = 0o100000 | 0o4000; // O_NOFOLLOW | O_NONBLOCK

#[cfg(target_os = "macos")]
const UNIX_OPEN_FLAGS: i32 = 0x0100 | 0x0004; // O_NOFOLLOW | O_NONBLOCK

const USAGE: &str = "usage: enclave-glass-host <scene.encl> [--expect-text <substr>]... [--expect-min-glass <n>] [--expect-flat]";

fn open_regular_encl_file(path: &str) -> Result<(std::fs::File, u64), String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(UNIX_OPEN_FLAGS);
    let file = opts
        .open(path)
        .map_err(|e| format!("failed to open {path}: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to stat {path}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("refused to read {path}: not a regular file"));
    }
    if meta.len() > MAX_ENCL_FILE_BYTES {
        return Err(format!(
            "refused to read {path}: size {} exceeds max {MAX_ENCL_FILE_BYTES} bytes",
            meta.len()
        ));
    }
    Ok((file, meta.len()))
}

fn read_bounded_regular(file: &mut std::fs::File, hinted_len: u64, path: &str) -> Result<Vec<u8>, String> {
    let max_bytes = usize::try_from(MAX_ENCL_FILE_BYTES).unwrap_or(usize::MAX);
    let init_cap = usize::try_from(hinted_len)
        .unwrap_or(0)
        .min(max_bytes);
    let mut bytes = Vec::with_capacity(init_cap);
    let mut chunk = [0u8; 65_536];
    loop {
        let n = file
            .read(&mut chunk)
            .map_err(|e| format!("failed to read {path}: {e}"))?;
        if n == 0 {
            break;
        }
        let next_len = bytes.len().saturating_add(n);
        if next_len > max_bytes {
            return Err(format!(
                "refused to read {path}: stream exceeds max {MAX_ENCL_FILE_BYTES} bytes"
            ));
        }
        bytes.extend_from_slice(&chunk[..n]);
    }
    Ok(bytes)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    if args.len() == 1 && (args[0] == "--help" || args[0] == "-h") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }

    let path = &args[0];
    let mut expect_texts: Vec<String> = Vec::new();
    let mut expect_min_glass: Option<u32> = None;
    let mut expect_flat = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--expect-text" => {
                if i + 1 >= args.len() {
                    eprintln!("--expect-text requires a value");
                    return ExitCode::from(2);
                }
                expect_texts.push(args[i + 1].clone());
                i += 2;
            }
            "--expect-min-glass" => {
                if i + 1 >= args.len() {
                    eprintln!("--expect-min-glass requires an integer");
                    return ExitCode::from(2);
                }
                match args[i + 1].parse::<u32>() {
                    Ok(v) => expect_min_glass = Some(v),
                    Err(e) => {
                        eprintln!("invalid --expect-min-glass: {e}");
                        return ExitCode::from(2);
                    }
                }
                i += 2;
            }
            "--expect-flat" => {
                expect_flat = true;
                i += 1;
            }
            other => {
                eprintln!("unknown argument: {other}");
                return ExitCode::from(2);
            }
        }
    }

    let (mut file, hinted_len) = match open_regular_encl_file(path) {
        Ok(v) => v,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(1);
        }
    };
    let bytes = match read_bounded_regular(&mut file, hinted_len, path) {
        Ok(b) => b,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(1);
        }
    };

    let scene = match decode_encl_scene(&bytes) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("ENCL decode failed ({path}): {e}");
            return ExitCode::from(1);
        }
    };

    let subs = scene.rust_glass_submissions();
    let texts = scene.text_runs();

    if expect_flat && (scene.header.tahoe_glass || scene.header.glass_pass_count != 0) {
        eprintln!(
            "expected Native Flat mode (0 glass passes), got tahoe_glass={} glass_pass_count={}",
            scene.header.tahoe_glass, scene.header.glass_pass_count
        );
        return ExitCode::from(1);
    }

    if let Some(min_g) = expect_min_glass {
        if scene.header.glass_pass_count < min_g {
            eprintln!(
                "expected at least {min_g} glass passes, got {}",
                scene.header.glass_pass_count
            );
            return ExitCode::from(1);
        }
    }

    for needle in &expect_texts {
        if !texts.iter().any(|t| t.contains(needle.as_str())) {
            eprintln!("expected text run containing '{needle}' not found in ENCL binary scene");
            return ExitCode::from(1);
        }
    }

    println!(
        "{{\"ok\":true,\"bytes\":{},\"version\":{},\"dark\":{},\"tahoe_glass\":{},\"viewport_w\":{:.1},\"viewport_h\":{:.1},\"glass_passes\":{},\"rust_glass_submissions\":{},\"commands\":{},\"text_runs\":{}}}",
        bytes.len(),
        scene.header.version,
        scene.header.dark,
        scene.header.tahoe_glass,
        f64::from(scene.header.viewport_w_tenths) / 10.0,
        f64::from(scene.header.viewport_h_tenths) / 10.0,
        scene.header.glass_pass_count,
        subs.len(),
        scene.commands.len(),
        texts.len(),
    );
    ExitCode::SUCCESS
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn rejects_symlink_and_directory_fail_closed() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = env::temp_dir().join(format!(
            "enclave-glass-host-test-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let real = dir.join("scene.encl");
        std::fs::write(&real, b"ENCL").expect("write real file");
        let link = dir.join("link.encl");
        symlink(&real, &link).expect("create symlink");

        let sym_res = open_regular_encl_file(link.to_str().expect("utf8 path"));
        assert!(sym_res.is_err(), "symlink must be rejected via O_NOFOLLOW");

        let dir_res = open_regular_encl_file(dir.to_str().expect("utf8 path"));
        assert!(dir_res.is_err(), "directory must be rejected via is_file()");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
