//! Centralized magic-byte sniffing and `bubblewrap` (`bwrap`) sandboxing for
//! untrusted media helpers (`ffmpeg`, `ffprobe`, `heif-dec`, `mpv`, `ffplay`)
//! and external file opening (`xdg-open`).
//!
//! Security invariants:
//! - Strictly `#![forbid(unsafe_code)]` and panic-free in non-test builds.
//! - Content magic bytes MUST match an explicit allowlist AND agree with the
//!   file extension (rejecting `.html`, `.desktop`, `.pdf`, `#EXTM3U`, scripts,
//!   and polyglots/mismatches).
//! - All external media helpers run inside `bwrap` with `--unshare-net`,
//!   `--unshare-pid`, `--unshare-ipc`, `--unshare-uts`, `--die-with-parent`,
//!   `--new-session`, `--clearenv`, read-only bind of ONLY the single input
//!   file at `/in/<sanitized>`, optional dedicated `/out` temp directory, and
//!   ZERO access to `$HOME`, `~/.local/share/imsg`, or Enclave IPC sockets.
//! - Audio playback helpers (`mpv`/`ffplay`) receive read-only binds of ONLY
//!   the PipeWire/PulseAudio socket under `/run/audio` (still `--unshare-net`
//!   and zero `$HOME` / Enclave / Wayland / D-Bus access).
//! - If `bwrap` is unavailable, fail closed (log a warning and refuse to run
//!   an unsandboxed decoder on untrusted media).

use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Maximum header bytes inspected for magic-byte sniffing and playlist detection.
const SNIFF_READ_BYTES: usize = 4096;

/// Coarse media category inferred strictly from sniffed file magic bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaKind {
    Image,
    Video,
    Audio,
}

/// Allowlisted media formats recognized strictly by magic bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaFormat {
    // Still images
    Jpeg,
    Png,
    Gif,
    WebP,
    Heif,
    Avif,
    // Video containers
    Mp4Mov,
    WebmMkv,
    Avi,
    // Audio containers / streams
    M4a,
    Ogg,
    Caf,
    Amr,
    Wav,
    Mp3,
    Flac,
    Aac,
}

impl MediaFormat {
    /// Category of the sniffed media format.
    pub fn kind(self) -> MediaKind {
        match self {
            Self::Jpeg | Self::Png | Self::Gif | Self::WebP | Self::Heif | Self::Avif => {
                MediaKind::Image
            }
            Self::Mp4Mov | Self::WebmMkv | Self::Avi => MediaKind::Video,
            Self::M4a
            | Self::Ogg
            | Self::Caf
            | Self::Amr
            | Self::Wav
            | Self::Mp3
            | Self::Flac
            | Self::Aac => MediaKind::Audio,
        }
    }

    /// Explicit FFmpeg/FFprobe/lavf demuxer name (`-f <name>` / `--demuxer-lavf-format=<name>`).
    pub fn ffmpeg_demuxer(self) -> &'static str {
        match self {
            Self::Jpeg | Self::Png | Self::Gif | Self::WebP => "image2",
            Self::Heif | Self::Avif | Self::Mp4Mov | Self::M4a => "mov,mp4,m4a,3gp,3g2,mj2",
            Self::WebmMkv => "matroska,webm",
            Self::Avi => "avi",
            Self::Ogg => "ogg",
            Self::Caf => "caf",
            Self::Amr => "amr",
            Self::Wav => "wav",
            Self::Mp3 => "mp3",
            Self::Flac => "flac",
            Self::Aac => "aac",
        }
    }

    /// Whether a lowercased file extension agrees with the sniffed format.
    pub fn matches_extension(self, ext_lower: &str) -> bool {
        match self {
            Self::Jpeg => matches!(ext_lower, "jpg" | "jpeg" | "jpe"),
            Self::Png => ext_lower == "png",
            Self::Gif => ext_lower == "gif",
            Self::WebP => ext_lower == "webp",
            Self::Heif => matches!(ext_lower, "heic" | "heif"),
            Self::Avif => ext_lower == "avif",
            // Generic ISO BMFF (`isom`/`mp42`) containers can carry MP4/MOV video or M4A audio.
            Self::Mp4Mov => matches!(ext_lower, "mp4" | "mov" | "m4v" | "3gp" | "m4a"),
            Self::WebmMkv => matches!(ext_lower, "webm" | "mkv"),
            Self::Avi => ext_lower == "avi",
            Self::M4a => ext_lower == "m4a",
            Self::Ogg => matches!(ext_lower, "ogg" | "opus" | "oga"),
            Self::Caf => ext_lower == "caf",
            Self::Amr => ext_lower == "amr",
            Self::Wav => ext_lower == "wav",
            Self::Mp3 => ext_lower == "mp3",
            Self::Flac => ext_lower == "flac",
            Self::Aac => ext_lower == "aac",
        }
    }

    /// Default safe extension used when sanitizing an in-sandbox input filename.
    pub fn default_extension(self) -> &'static str {
        match self {
            Self::Jpeg => "jpg",
            Self::Png => "png",
            Self::Gif => "gif",
            Self::WebP => "webp",
            Self::Heif => "heic",
            Self::Avif => "avif",
            Self::Mp4Mov => "mp4",
            Self::WebmMkv => "webm",
            Self::Avi => "avi",
            Self::M4a => "m4a",
            Self::Ogg => "ogg",
            Self::Caf => "caf",
            Self::Amr => "amr",
            Self::Wav => "wav",
            Self::Mp3 => "mp3",
            Self::Flac => "flac",
            Self::Aac => "aac",
        }
    }
}

/// Returns `true` if `header` looks like a playlist (`#EXTM3U`), HTML/SVG/XML,
/// `.desktop` file, PDF, shell script, or URL list.
pub fn looks_like_dangerous_text_or_playlist(header: &[u8]) -> bool {
    if header.is_empty() {
        return true;
    }
    // Exact AMR magic starts with `#!AMR\n` or `#!AMR-WB\n` at byte 0; never reject that.
    let is_amr_magic = header.starts_with(b"#!AMR\n") || header.starts_with(b"#!AMR-WB\n");

    // Reject `#EXTM3U` anywhere in the sniffed header prefix (blocks polyglot playlists).
    let scan_len = header.len().min(512);
    if contains_ascii_case_insensitive(&header[..scan_len], b"#extm3u")
        || contains_ascii_case_insensitive(&header[..scan_len], b"#ext-x-")
    {
        return true;
    }

    let mut slice = header;
    // Strip UTF-8 BOM if present.
    if let Some(rest) = slice.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        slice = rest;
    }
    // Strip leading ASCII whitespace.
    while let Some((first, rest)) = slice.split_first() {
        if matches!(*first, b' ' | b'\t' | b'\r' | b'\n') {
            slice = rest;
        } else {
            break;
        }
    }

    if !is_amr_magic && slice.starts_with(b"#!") {
        return true;
    }

    const REJECT_PREFIXES: &[&[u8]] = &[
        b"#extm3u",
        b"#ext-x-",
        b"[playlist]",
        b"[desktop entry]",
        b"<!doctype",
        b"<html",
        b"<?xml",
        b"<svg",
        b"<script",
        b"%pdf-",
        b"{\\rtf",
        b"http://",
        b"https://",
        b"file://",
        b"rtsp://",
        b"mms://",
    ];

    REJECT_PREFIXES
        .iter()
        .any(|prefix| starts_with_ascii_case_insensitive(slice, prefix))
}

fn starts_with_ascii_case_insensitive(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if haystack.len() < needle_lower.len() {
        return false;
    }
    haystack[..needle_lower.len()]
        .iter()
        .zip(needle_lower.iter())
        .all(|(h, n)| h.to_ascii_lowercase() == *n)
}

fn contains_ascii_case_insensitive(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return false;
    }
    haystack
        .windows(needle_lower.len())
        .any(|w| starts_with_ascii_case_insensitive(w, needle_lower))
}

/// Sniff an allowlisted `MediaFormat` strictly from the initial bytes of a file.
pub fn sniff_bytes(header: &[u8]) -> Option<MediaFormat> {
    if looks_like_dangerous_text_or_playlist(header) {
        return None;
    }

    // PNG: 89 50 4E 47 0D 0A 1A 0A
    if header.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Some(MediaFormat::Png);
    }
    // JPEG: FF D8 FF
    if header.len() >= 3 && header[0] == 0xFF && header[1] == 0xD8 && header[2] == 0xFF {
        return Some(MediaFormat::Jpeg);
    }
    // GIF: GIF87a / GIF89a
    if header.starts_with(b"GIF87a") || header.starts_with(b"GIF89a") {
        return Some(MediaFormat::Gif);
    }
    // RIFF containers: WebP, WAV, AVI
    if header.len() >= 12 && &header[0..4] == b"RIFF" {
        return match &header[8..12] {
            b"WEBP" => Some(MediaFormat::WebP),
            b"WAVE" => Some(MediaFormat::Wav),
            b"AVI " => Some(MediaFormat::Avi),
            _ => None,
        };
    }
    // ISO Base Media File Format (`ftyp` box at offset 4): HEIF, AVIF, M4A, MP4/MOV
    if header.len() >= 12 && &header[4..8] == b"ftyp" {
        return sniff_isobmff(header);
    }
    // EBML (WebM / Matroska): 1A 45 DF A3
    if header.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        return Some(MediaFormat::WebmMkv);
    }
    // Ogg / Opus: OggS
    if header.starts_with(b"OggS") {
        return Some(MediaFormat::Ogg);
    }
    // Apple Core Audio Format: caff
    if header.starts_with(b"caff") {
        return Some(MediaFormat::Caf);
    }
    // AMR / AMR-WB
    if header.starts_with(b"#!AMR\n") || header.starts_with(b"#!AMR-WB\n") {
        return Some(MediaFormat::Amr);
    }
    // FLAC: fLaC
    if header.starts_with(b"fLaC") {
        return Some(MediaFormat::Flac);
    }
    // MP3 with ID3v2 header
    if header.starts_with(b"ID3") && header.len() >= 10 {
        return Some(MediaFormat::Mp3);
    }
    // Raw MPEG audio frame sync (MP3 vs ADTS AAC)
    if header.len() >= 4 && header[0] == 0xFF && (header[1] & 0xE0) == 0xE0 {
        // ADTS AAC: syncword 0xFFF (12 bits) and layer bits == 0b00 (`(b1 & 0xF6) == 0xF0`).
        if (header[1] & 0xF6) == 0xF0 {
            return Some(MediaFormat::Aac);
        }
        // MPEG Audio Layer I/II/III: version != reserved (0b01) and layer != reserved (0b00).
        let version = (header[1] >> 3) & 0x03;
        let layer = (header[1] >> 1) & 0x03;
        if version != 0x01 && layer != 0x00 {
            return Some(MediaFormat::Mp3);
        }
    }

    None
}

fn sniff_isobmff(header: &[u8]) -> Option<MediaFormat> {
    let major = &header[8..12];
    let box_size = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
    let end = if box_size >= 16 {
        box_size.min(header.len())
    } else {
        header.len().min(64)
    };
    let compat_bytes = if end >= 16 { &header[16..end] } else { &[] };

    let is_heif_brand = |b: &[u8]| {
        matches!(
            b,
            b"heic"
                | b"heix"
                | b"hevc"
                | b"hevx"
                | b"heim"
                | b"heis"
                | b"hevm"
                | b"hevs"
                | b"mif1"
                | b"msf1"
        )
    };
    let is_avif_brand = |b: &[u8]| matches!(b, b"avif" | b"avis");
    let is_m4a_brand = |b: &[u8]| matches!(b, b"M4A " | b"M4B " | b"M4P ");
    let is_video_brand = |b: &[u8]| {
        matches!(
            b,
            b"qt  "
                | b"isom"
                | b"iso2"
                | b"iso3"
                | b"iso4"
                | b"iso5"
                | b"iso6"
                | b"mp41"
                | b"mp42"
                | b"M4V "
                | b"M4VH"
                | b"M4VP"
                | b"avc1"
                | b"3gp4"
                | b"3gp5"
                | b"3gp6"
                | b"3g2a"
                | b"3g2b"
                | b"mmp4"
                | b"dash"
                | b"msnv"
                | b"av01"
                | b"mp71"
        )
    };

    if is_avif_brand(major) {
        return Some(MediaFormat::Avif);
    }
    if is_heif_brand(major) {
        return Some(MediaFormat::Heif);
    }
    if is_m4a_brand(major) {
        return Some(MediaFormat::M4a);
    }

    let mut has_heif = false;
    let mut has_avif = false;
    let mut has_m4a = false;
    let mut has_video = is_video_brand(major);
    for chunk in compat_bytes.as_chunks::<4>().0 {
        if is_avif_brand(chunk) {
            has_avif = true;
        }
        if is_heif_brand(chunk) {
            has_heif = true;
        }
        if is_m4a_brand(chunk) {
            has_m4a = true;
        }
        if is_video_brand(chunk) {
            has_video = true;
        }
    }

    if has_avif && !has_video {
        return Some(MediaFormat::Avif);
    }
    if has_heif && !has_video {
        return Some(MediaFormat::Heif);
    }
    if has_m4a && !matches!(major, b"qt  " | b"M4V " | b"M4VH" | b"M4VP") {
        return Some(MediaFormat::M4a);
    }
    if has_video {
        return Some(MediaFormat::Mp4Mov);
    }
    None
}

fn extension_lowercase(path: &Path) -> Option<String> {
    path.extension()
        .and_then(OsStr::to_str)
        .filter(|e| !e.is_empty())
        .map(str::to_ascii_lowercase)
}

/// Open `path` without following symlinks, confirm it is a regular file, and
/// sniff its magic bytes.
pub fn sniff_file(path: &Path) -> io::Result<MediaFormat> {
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "media path is not a regular file",
        ));
    }
    let mut buf = [0u8; SNIFF_READ_BYTES];
    let n = file.read(&mut buf)?;
    sniff_bytes(&buf[..n]).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "file magic bytes are not an allowlisted media format",
        )
    })
}

/// Validate a file's magic bytes and confirm its extension agrees with them.
pub fn validate_file_with_extension(
    path: &Path,
    require_extension: bool,
) -> io::Result<MediaFormat> {
    let fmt = sniff_file(path)?;
    match extension_lowercase(path) {
        Some(ext) => {
            if !fmt.matches_extension(&ext) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("file extension '.{ext}' disagrees with sniffed format {fmt:?}"),
                ));
            }
            Ok(fmt)
        }
        None if require_extension => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "media file has no extension",
        )),
        None => Ok(fmt),
    }
}

/// Validate an already-open regular file handle (rewinding to 0 afterwards) for
/// in-process still-image decoding (`JPEG`, `PNG`, `GIF`, `WebP`).
/// Rejects any file whose extension disagrees with its magic bytes, while
/// permitting extensionless still images only when magic bytes are an
/// allowlisted in-process image format.
pub fn validate_inprocess_image_file(file: &mut File, name: &str) -> io::Result<MediaFormat> {
    use std::io::Seek;
    let mut buf = [0u8; SNIFF_READ_BYTES];
    let n = file.read(&mut buf)?;
    file.seek(io::SeekFrom::Start(0))?;
    let fmt = sniff_bytes(&buf[..n]).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "file magic bytes are not an allowlisted image format",
        )
    })?;
    if !matches!(
        fmt,
        MediaFormat::Jpeg | MediaFormat::Png | MediaFormat::Gif | MediaFormat::WebP
    ) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "sniffed format is not a supported in-process still image",
        ));
    }
    if let Some(ext) = extension_lowercase(Path::new(name)) {
        if !fmt.matches_extension(&ext) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("image extension '.{ext}' disagrees with sniffed format {fmt:?}"),
            ));
        }
    }
    Ok(fmt)
}

/// Validate a video attachment before passing it to `ffmpeg`/`ffprobe`/`mpv`.
pub fn validate_video_file(path: &Path) -> io::Result<MediaFormat> {
    let fmt = validate_file_with_extension(path, true)?;
    let ext = extension_lowercase(path).unwrap_or_default();
    if fmt.kind() != MediaKind::Video || ext == "m4a" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file is not an allowlisted video container",
        ));
    }
    Ok(fmt)
}

/// Validate an audio / voice attachment before passing it to `ffprobe`/`mpv`/`ffplay`.
pub fn validate_audio_file(path: &Path) -> io::Result<MediaFormat> {
    let fmt = validate_file_with_extension(path, true)?;
    let ext = extension_lowercase(path).unwrap_or_default();
    let is_valid_audio = fmt.kind() == MediaKind::Audio
        || (fmt == MediaFormat::Mp4Mov && ext == "m4a");
    if !is_valid_audio {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file is not an allowlisted audio format",
        ));
    }
    Ok(fmt)
}

/// Validate a HEIF/HEIC/AVIF still image before passing it to `heif-dec`/`ffmpeg`.
pub fn validate_heif_file(path: &Path) -> io::Result<MediaFormat> {
    let fmt = validate_file_with_extension(path, true)?;
    if !matches!(fmt, MediaFormat::Heif | MediaFormat::Avif) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file is not an allowlisted HEIF/AVIF image",
        ));
    }
    Ok(fmt)
}

/// Returns `true` ONLY when `path` is a regular, non-symlink file whose
/// content-sniffed magic bytes match an allowlisted safe image/audio/video
/// format AND whose file extension matches that sniffed format.
/// Never returns `true` for `.html`, `.desktop`, `.pdf`, `.sh`, `#EXTM3U`, or
/// extension/content mismatches.
pub fn is_safe_for_xdg_open(path: &Path) -> bool {
    validate_file_with_extension(path, true).is_ok()
}

/// Sandbox profile controlling minimal resource exposure inside `bwrap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxProfile {
    /// Strict headless decoder (`ffmpeg`, `ffprobe`, `heif-dec`): zero network,
    /// zero `$HOME`, zero `$XDG_RUNTIME_DIR` sockets, optional dedicated `/out`.
    DecoderOnly,
    /// Headless audio playback (`mpv --no-video`, `ffplay -nodisp`): zero
    /// network, zero `$HOME`, zero Enclave/Wayland/D-Bus sockets; mounts ONLY
    /// read-only PipeWire/PulseAudio sockets under `/run/audio`.
    AudioPlayback,
    /// Windowed external video playback (`mpv`): zero network, zero `$HOME`,
    /// zero Enclave/D-Bus sockets; mounts ONLY read-only audio sockets,
    /// Wayland display socket, and `/dev/dri` if present.
    VideoWindowPlayback,
}

/// Locate a host executable in standard system paths or `PATH`.
pub fn find_host_binary(name: &str) -> Option<PathBuf> {
    if !is_plain_socket_name(name) {
        return None;
    }
    for dir in ["/usr/bin", "/bin"] {
        let p = Path::new(dir).join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

/// Locate the `bwrap` binary. Returns `None` if unavailable (callers fail closed).
pub fn find_bwrap() -> Option<PathBuf> {
    find_host_binary("bwrap")
}

/// Sanitize a filename for mounting at `/in/<sanitized>` inside the sandbox.
pub fn sanitize_sandbox_filename(path: &Path, fmt: MediaFormat) -> String {
    let raw = path
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or_default();
    let mut cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(96)
        .collect();
    while cleaned.starts_with('.') || cleaned.starts_with('-') {
        cleaned.remove(0);
    }
    if cleaned.is_empty() {
        format!("input.{}", fmt.default_extension())
    } else {
        cleaned
    }
}

/// Captured `bwrap` command specification (program + argv), kept inspectable
/// for deterministic security unit tests.
#[derive(Debug, Clone)]
pub struct SandboxedCommandSpec {
    pub program: PathBuf,
    pub args: Vec<OsString>,
}

impl SandboxedCommandSpec {
    pub fn into_command(self) -> Command {
        let mut cmd = Command::new(&self.program);
        cmd.args(&self.args);
        cmd
    }
}

fn push_arg(args: &mut Vec<OsString>, s: impl Into<OsString>) {
    args.push(s.into());
}

fn push_pair(args: &mut Vec<OsString>, a: impl Into<OsString>, b: impl Into<OsString>) {
    args.push(a.into());
    args.push(b.into());
}

fn push_triple(
    args: &mut Vec<OsString>,
    a: impl Into<OsString>,
    b: impl Into<OsString>,
    c: impl Into<OsString>,
) {
    args.push(a.into());
    args.push(b.into());
    args.push(c.into());
}

fn bind_system_entry(args: &mut Vec<OsString>, path: &str) {
    let p = Path::new(path);
    let Ok(meta) = fs::symlink_metadata(p) else {
        return;
    };
    if meta.file_type().is_symlink() {
        if let Ok(target) = fs::read_link(p) {
            push_triple(args, "--symlink", target.into_os_string(), path);
        }
    } else if meta.is_dir() || meta.is_file() {
        push_triple(args, "--ro-bind", path, path);
    }
}

fn is_plain_socket_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
}

#[derive(Debug, Clone, Default)]
struct AudioSandboxEnv {
    xdg_runtime_dir: Option<PathBuf>,
    pipewire_runtime_dir: Option<PathBuf>,
    pipewire_remote: Option<String>,
    pulse_server: Option<String>,
    wayland_display: Option<String>,
}

impl AudioSandboxEnv {
    fn from_env() -> Self {
        Self {
            xdg_runtime_dir: std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
            pipewire_runtime_dir: std::env::var_os("PIPEWIRE_RUNTIME_DIR").map(PathBuf::from),
            pipewire_remote: std::env::var("PIPEWIRE_REMOTE").ok(),
            pulse_server: std::env::var("PULSE_SERVER").ok(),
            wayland_display: std::env::var("WAYLAND_DISPLAY").ok(),
        }
    }
}

fn resolve_custom_pulse_unix_socket(pulse_server: Option<&str>) -> Option<PathBuf> {
    let raw = pulse_server?.trim();
    let rest = raw.strip_prefix("unix:")?;
    if rest.is_empty() || rest.contains('\0') {
        return None;
    }
    let path = PathBuf::from(rest);
    if !path.is_absolute() {
        return None;
    }
    // Only bind actual Unix domain sockets (never arbitrary host files via PULSE_SERVER).
    let meta = fs::metadata(&path).ok()?;
    meta.file_type().is_socket().then_some(path)
}

/// Build the `bwrap` command specification for running `tool` on `input`.
pub fn build_bwrap_spec(
    bwrap_bin: &Path,
    profile: SandboxProfile,
    input: &Path,
    fmt: MediaFormat,
    out_dir: Option<&Path>,
    tool: &str,
    tool_args_builder: impl FnOnce(&str) -> Vec<OsString>,
) -> io::Result<SandboxedCommandSpec> {
    build_bwrap_spec_internal(
        bwrap_bin,
        profile,
        input,
        fmt,
        out_dir,
        None,
        &[],
        &AudioSandboxEnv::from_env(),
        tool,
        tool_args_builder,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_bwrap_spec_internal(
    bwrap_bin: &Path,
    profile: SandboxProfile,
    input: &Path,
    fmt: MediaFormat,
    out_dir: Option<&Path>,
    ipc_dir: Option<&Path>,
    extra_env: &[(&str, &str)],
    audio_env: &AudioSandboxEnv,
    tool: &str,
    tool_args_builder: impl FnOnce(&str) -> Vec<OsString>,
) -> io::Result<SandboxedCommandSpec> {
    if ipc_dir.is_some() && profile != SandboxProfile::AudioPlayback {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ipc_dir is only permitted for AudioPlayback profile",
        ));
    }

    let canonical_in = fs::canonicalize(input)?;
    let sandbox_name = sanitize_sandbox_filename(&canonical_in, fmt);
    let sandbox_input = format!("/in/{sandbox_name}");

    let mut args: Vec<OsString> = Vec::with_capacity(80);
    for flag in [
        "--unshare-net",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--die-with-parent",
        "--new-session",
    ] {
        push_arg(&mut args, flag);
    }

    // Minimal read-only OS runtime (no $HOME, no /var, no /run except explicit sockets).
    push_triple(&mut args, "--ro-bind", "/usr", "/usr");
    for sys_entry in [
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/etc/alternatives",
        "/etc/ld.so.cache",
    ] {
        bind_system_entry(&mut args, sys_entry);
    }

    if matches!(
        profile,
        SandboxProfile::AudioPlayback | SandboxProfile::VideoWindowPlayback
    ) {
        for audio_cfg in [
            "/etc/alsa",
            "/etc/asound.conf",
            "/etc/pipewire",
            "/etc/pulse",
            "/etc/machine-id",
        ] {
            bind_system_entry(&mut args, audio_cfg);
        }
    }

    push_pair(&mut args, "--dev", "/dev");
    if profile == SandboxProfile::VideoWindowPlayback && Path::new("/dev/dri").exists() {
        push_triple(&mut args, "--dev-bind", "/dev/dri", "/dev/dri");
    }
    push_pair(&mut args, "--proc", "/proc");
    push_pair(&mut args, "--tmpfs", "/tmp");

    // Clean environment: never leak host HOME, enclave paths, tokens, or session vars.
    push_arg(&mut args, "--clearenv");
    push_triple(&mut args, "--setenv", "PATH", "/usr/bin:/bin");
    push_triple(&mut args, "--setenv", "HOME", "/tmp");
    push_triple(&mut args, "--setenv", "TMPDIR", "/tmp");
    push_triple(&mut args, "--setenv", "XDG_CONFIG_HOME", "/tmp");
    push_triple(&mut args, "--setenv", "XDG_CACHE_HOME", "/tmp");

    // Bind ONLY the single input file read-only at `/in/<sanitized>`.
    push_pair(&mut args, "--dir", "/in");
    push_triple(
        &mut args,
        "--ro-bind",
        canonical_in.into_os_string(),
        &sandbox_input,
    );

    // Optional dedicated output directory (never the full attachments folder).
    if let Some(dir) = out_dir {
        let canonical_out = fs::canonicalize(dir)?;
        push_pair(&mut args, "--dir", "/out");
        push_triple(&mut args, "--bind", canonical_out.into_os_string(), "/out");
    }

    // Optional private `0700` IPC directory for `mpv --input-ipc-server=/run/mpv/ipc.sock`
    // (strictly restricted to AudioPlayback profile).
    if let Some(dir) = ipc_dir {
        let canonical_ipc = fs::canonicalize(dir)?;
        if !canonical_ipc.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ipc_dir must be a directory",
            ));
        }
        push_pair(&mut args, "--dir", "/run/mpv");
        push_triple(&mut args, "--bind", canonical_ipc.into_os_string(), "/run/mpv");
    }

    // Minimal read-only audio / display sockets for playback profiles only.
    if matches!(
        profile,
        SandboxProfile::AudioPlayback | SandboxProfile::VideoWindowPlayback
    ) {
        let xdg_rt = audio_env
            .xdg_runtime_dir
            .as_ref()
            .filter(|p| p.is_absolute() && p.is_dir());
        let pw_rt = audio_env
            .pipewire_runtime_dir
            .as_ref()
            .filter(|p| p.is_absolute() && p.is_dir())
            .or(xdg_rt);

        let pw_name = audio_env
            .pipewire_remote
            .as_deref()
            .filter(|n| is_plain_socket_name(n))
            .unwrap_or("pipewire-0");
        let pw_host = pw_rt
            .map(|dir| dir.join(pw_name))
            .filter(|p| p.exists());

        let pulse_host = xdg_rt
            .map(|dir| dir.join("pulse").join("native"))
            .filter(|p| p.exists())
            .or_else(|| resolve_custom_pulse_unix_socket(audio_env.pulse_server.as_deref()));

        let wl_host = if profile == SandboxProfile::VideoWindowPlayback {
            audio_env
                .wayland_display
                .as_deref()
                .filter(|n| is_plain_socket_name(n))
                .and_then(|wl_name| {
                    let host = xdg_rt?.join(wl_name);
                    host.exists().then(|| (wl_name.to_owned(), host))
                })
        } else {
            None
        };

        if xdg_rt.is_some() || pw_host.is_some() || pulse_host.is_some() || wl_host.is_some() {
            push_pair(&mut args, "--dir", "/run/audio");
            push_triple(&mut args, "--setenv", "XDG_RUNTIME_DIR", "/run/audio");

            if let Some(pw) = pw_host {
                let pw_in = format!("/run/audio/{pw_name}");
                push_triple(&mut args, "--ro-bind", pw.into_os_string(), &pw_in);
                push_triple(&mut args, "--setenv", "PIPEWIRE_RUNTIME_DIR", "/run/audio");
                push_triple(&mut args, "--setenv", "PIPEWIRE_REMOTE", pw_name);
            }

            if let Some(pulse) = pulse_host {
                push_pair(&mut args, "--dir", "/run/audio/pulse");
                push_triple(
                    &mut args,
                    "--ro-bind",
                    pulse.into_os_string(),
                    "/run/audio/pulse/native",
                );
                push_triple(
                    &mut args,
                    "--setenv",
                    "PULSE_SERVER",
                    "unix:/run/audio/pulse/native",
                );
            }

            if let Some((wl_name, wl)) = wl_host {
                let wl_in = format!("/run/audio/{wl_name}");
                push_triple(&mut args, "--ro-bind", wl.into_os_string(), &wl_in);
                push_triple(&mut args, "--setenv", "WAYLAND_DISPLAY", &wl_name);
            }
        }
    }

    for (key, val) in extra_env {
        push_triple(&mut args, "--setenv", *key, *val);
    }

    push_arg(&mut args, "--");
    push_arg(&mut args, tool);
    for a in tool_args_builder(&sandbox_input) {
        args.push(a);
    }

    Ok(SandboxedCommandSpec {
        program: bwrap_bin.to_path_buf(),
        args,
    })
}

fn require_bwrap(purpose: &str) -> io::Result<PathBuf> {
    match find_bwrap() {
        Some(path) => Ok(path),
        None => {
            log::warn!(
                "bwrap sandbox unavailable; refusing unsandboxed media helper ({purpose})"
            );
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                "bwrap sandbox unavailable (failing closed)",
            ))
        }
    }
}

/// Build a sandboxed `ffmpeg` command to extract a video poster PNG into `/out/<out_name>`.
pub fn ffmpeg_video_thumb_spec(
    bwrap_bin: &Path,
    input: &Path,
    out_dir: &Path,
    out_name: &str,
) -> io::Result<SandboxedCommandSpec> {
    let fmt = validate_video_file(input)?;
    let demuxer = fmt.ffmpeg_demuxer();
    let out_path = format!("/out/{out_name}");
    build_bwrap_spec(
        bwrap_bin,
        SandboxProfile::DecoderOnly,
        input,
        fmt,
        Some(out_dir),
        "ffmpeg",
        |sandbox_in| {
            vec![
                "-nostdin".into(),
                "-y".into(),
                "-loglevel".into(),
                "error".into(),
                "-protocol_whitelist".into(),
                "file".into(),
                "-f".into(),
                demuxer.into(),
                "-i".into(),
                sandbox_in.into(),
                "-frames:v".into(),
                "1".into(),
                "-vf".into(),
                "scale='min(960,iw):-2':flags=lanczos".into(),
                out_path.into(),
            ]
        },
    )
}

pub fn ffmpeg_video_thumb_command(
    input: &Path,
    out_dir: &Path,
    out_name: &str,
) -> io::Result<Command> {
    let bwrap = require_bwrap("video thumbnail")?;
    let mut cmd = ffmpeg_video_thumb_spec(&bwrap, input, out_dir, out_name)?.into_command();
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    Ok(cmd)
}

/// Build sandboxed `heif-dec` and `ffmpeg` commands to convert HEIF/AVIF into `/out/<out_name>`.
pub fn heif_convert_specs(
    bwrap_bin: &Path,
    input: &Path,
    out_dir: &Path,
    out_name: &str,
) -> io::Result<Vec<SandboxedCommandSpec>> {
    let fmt = validate_heif_file(input)?;
    let demuxer = fmt.ffmpeg_demuxer();
    let out_path = format!("/out/{out_name}");

    let heif_dec = build_bwrap_spec(
        bwrap_bin,
        SandboxProfile::DecoderOnly,
        input,
        fmt,
        Some(out_dir),
        "heif-dec",
        |sandbox_in| vec!["--".into(), sandbox_in.into(), out_path.clone().into()],
    )?;

    let ffmpeg = build_bwrap_spec(
        bwrap_bin,
        SandboxProfile::DecoderOnly,
        input,
        fmt,
        Some(out_dir),
        "ffmpeg",
        |sandbox_in| {
            vec![
                "-nostdin".into(),
                "-y".into(),
                "-loglevel".into(),
                "error".into(),
                "-protocol_whitelist".into(),
                "file".into(),
                "-f".into(),
                demuxer.into(),
                "-i".into(),
                sandbox_in.into(),
                "-frames:v".into(),
                "1".into(),
                out_path.into(),
            ]
        },
    )?;

    Ok(vec![heif_dec, ffmpeg])
}

pub fn heif_convert_commands(
    input: &Path,
    out_dir: &Path,
    out_name: &str,
) -> io::Result<Vec<Command>> {
    let bwrap = require_bwrap("HEIF conversion")?;
    let specs = heif_convert_specs(&bwrap, input, out_dir, out_name)?;
    Ok(specs
        .into_iter()
        .map(|s| {
            let mut cmd = s.into_command();
            cmd.stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            cmd
        })
        .collect())
}

/// Build a sandboxed `ffprobe` command for probing audio duration.
/// Queries both `stream=duration` and `format=duration` so VBR CAF/AMR/AAC streams
/// whose container `format=duration` is `N/A` cleanly fall back to `stream=duration`.
/// Note: `ffprobe` does not accept `-nostdin` (it never reads stdin); stdin is `Stdio::null()`.
pub fn ffprobe_audio_duration_spec(
    bwrap_bin: &Path,
    input: &Path,
) -> io::Result<SandboxedCommandSpec> {
    let fmt = validate_audio_file(input)?;
    let demuxer = fmt.ffmpeg_demuxer();
    build_bwrap_spec(
        bwrap_bin,
        SandboxProfile::DecoderOnly,
        input,
        fmt,
        None,
        "ffprobe",
        |sandbox_in| {
            vec![
                "-protocol_whitelist".into(),
                "file".into(),
                "-f".into(),
                demuxer.into(),
                "-v".into(),
                "error".into(),
                "-select_streams".into(),
                "a:0".into(),
                "-show_entries".into(),
                "format=duration:stream=duration".into(),
                "-of".into(),
                "default=noprint_wrappers=1:nokey=1".into(),
                "--".into(),
                sandbox_in.into(),
            ]
        },
    )
}

pub fn ffprobe_audio_duration_command(input: &Path) -> io::Result<Command> {
    let bwrap = require_bwrap("audio ffprobe")?;
    let mut cmd = ffprobe_audio_duration_spec(&bwrap, input)?.into_command();
    cmd.stdin(Stdio::null()).stderr(Stdio::null());
    Ok(cmd)
}

/// Parse `ffprobe_audio_duration_command` stdout (prefers `format=duration`,
/// falling back to `stream=duration` when `format=duration` is `N/A`).
pub fn parse_ffprobe_duration_output(raw: &str) -> Option<f64> {
    // `ffprobe` prints `stream` entries before `format` entries; scanning in reverse
    // prefers `format=duration` when present and falls back to `stream=duration`.
    for line in raw.lines().rev() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("N/A") {
            continue;
        }
        if let Ok(val) = trimmed.parse::<f64>() {
            if val.is_finite() && val > 0.0 {
                return Some(val);
            }
        }
    }
    None
}

/// Build a sandboxed `ffmpeg` command (`DecoderOnly`, `--unshare-net`, zero audio sockets)
/// that decodes up to 600 s of an audio attachment into mono 8 kHz `s16le` PCM on stdout
/// for waveform peak extraction and duration computation.
pub fn ffmpeg_audio_waveform_spec(
    bwrap_bin: &Path,
    input: &Path,
) -> io::Result<SandboxedCommandSpec> {
    let fmt = validate_audio_file(input)?;
    let demuxer = fmt.ffmpeg_demuxer();
    build_bwrap_spec(
        bwrap_bin,
        SandboxProfile::DecoderOnly,
        input,
        fmt,
        None,
        "ffmpeg",
        |sandbox_in| {
            vec![
                "-nostdin".into(),
                "-loglevel".into(),
                "error".into(),
                "-protocol_whitelist".into(),
                "file".into(),
                "-f".into(),
                demuxer.into(),
                "-i".into(),
                sandbox_in.into(),
                "-t".into(),
                "600".into(),
                "-vn".into(),
                "-sn".into(),
                "-dn".into(),
                "-f".into(),
                "s16le".into(),
                "-ac".into(),
                "1".into(),
                "-ar".into(),
                "8000".into(),
                "pipe:1".into(),
            ]
        },
    )
}

pub fn ffmpeg_audio_waveform_command(input: &Path) -> io::Result<Command> {
    let bwrap = require_bwrap("audio waveform decode")?;
    let mut cmd = ffmpeg_audio_waveform_spec(&bwrap, input)?.into_command();
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    Ok(cmd)
}

/// Build a sandboxed `ffprobe` command for probing video dimensions, fps, rotation, and duration.
pub fn ffprobe_video_meta_spec(
    bwrap_bin: &Path,
    input: &Path,
) -> io::Result<SandboxedCommandSpec> {
    let fmt = validate_video_file(input)?;
    let demuxer = fmt.ffmpeg_demuxer();
    build_bwrap_spec(
        bwrap_bin,
        SandboxProfile::DecoderOnly,
        input,
        fmt,
        None,
        "ffprobe",
        |sandbox_in| {
            vec![
                "-protocol_whitelist".into(),
                "file".into(),
                "-f".into(),
                demuxer.into(),
                "-v".into(),
                "error".into(),
                "-select_streams".into(),
                "v:0".into(),
                "-show_entries".into(),
                "stream=width,height,avg_frame_rate,r_frame_rate,duration:stream_tags=rotate:stream_side_data=rotation:format=duration".into(),
                "-of".into(),
                "json".into(),
                "--".into(),
                sandbox_in.into(),
            ]
        },
    )
}

pub fn ffprobe_video_meta_command(input: &Path) -> io::Result<Command> {
    let bwrap = require_bwrap("video ffprobe")?;
    let mut cmd = ffprobe_video_meta_spec(&bwrap, input)?.into_command();
    cmd.stdin(Stdio::null()).stderr(Stdio::null());
    Ok(cmd)
}

fn sanitize_start_secs(start_secs: f64) -> f64 {
    if start_secs.is_finite() && start_secs > 0.0 {
        start_secs
    } else {
        0.0
    }
}

/// Build a sandboxed `ffmpeg` command that decodes raw RGBA video frames to stdout,
/// optionally seeking to `start_secs` and/or capping output to `max_frames`.
fn ffmpeg_video_decode_spec_opts(
    bwrap_bin: &Path,
    input: &Path,
    width: u32,
    height: u32,
    start_secs: f64,
    max_frames: Option<u32>,
) -> io::Result<SandboxedCommandSpec> {
    let fmt = validate_video_file(input)?;
    let demuxer = fmt.ffmpeg_demuxer();
    let scale_filter = format!("scale={width}:{height}:flags=bilinear");
    let clamped_start = sanitize_start_secs(start_secs);
    build_bwrap_spec(
        bwrap_bin,
        SandboxProfile::DecoderOnly,
        input,
        fmt,
        None,
        "ffmpeg",
        |sandbox_in| {
            let mut tool_args: Vec<OsString> = vec![
                "-nostdin".into(),
                "-loglevel".into(),
                "error".into(),
                "-protocol_whitelist".into(),
                "file".into(),
                "-f".into(),
                demuxer.into(),
            ];
            if clamped_start >= 0.0005 {
                tool_args.push("-ss".into());
                tool_args.push(format!("{clamped_start:.3}").into());
            }
            tool_args.extend([
                "-i".into(),
                sandbox_in.into(),
                "-an".into(),
                "-sn".into(),
                "-dn".into(),
            ]);
            if let Some(frames) = max_frames.filter(|n| *n > 0) {
                tool_args.push("-frames:v".into());
                tool_args.push(frames.to_string().into());
            }
            tool_args.extend([
                "-vf".into(),
                scale_filter.into(),
                "-pix_fmt".into(),
                "rgba".into(),
                "-f".into(),
                "rawvideo".into(),
                "pipe:1".into(),
            ]);
            tool_args
        },
    )
}

/// Build a sandboxed `ffmpeg` command that decodes raw RGBA video frames to stdout
/// starting at `start_secs` (fast & frame-accurate `-ss` before `-i`).
pub fn ffmpeg_video_decode_spec_at(
    bwrap_bin: &Path,
    input: &Path,
    width: u32,
    height: u32,
    start_secs: f64,
) -> io::Result<SandboxedCommandSpec> {
    ffmpeg_video_decode_spec_opts(bwrap_bin, input, width, height, start_secs, None)
}

/// Build a sandboxed `ffmpeg` command that decodes raw RGBA video frames to stdout.
pub fn ffmpeg_video_decode_spec(
    bwrap_bin: &Path,
    input: &Path,
    width: u32,
    height: u32,
) -> io::Result<SandboxedCommandSpec> {
    ffmpeg_video_decode_spec_at(bwrap_bin, input, width, height, 0.0)
}

pub fn ffmpeg_video_decode_command_at(
    input: &Path,
    width: u32,
    height: u32,
    start_secs: f64,
) -> io::Result<Command> {
    let bwrap = require_bwrap("video ffmpeg decode")?;
    let mut cmd = ffmpeg_video_decode_spec_at(&bwrap, input, width, height, start_secs)?.into_command();
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    Ok(cmd)
}

pub fn ffmpeg_video_single_frame_command_at(
    input: &Path,
    width: u32,
    height: u32,
    start_secs: f64,
) -> io::Result<Command> {
    let bwrap = require_bwrap("video ffmpeg seek frame")?;
    let mut cmd = ffmpeg_video_decode_spec_opts(&bwrap, input, width, height, start_secs, Some(1))?
        .into_command();
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    Ok(cmd)
}

pub fn ffmpeg_video_decode_command(input: &Path, width: u32, height: u32) -> io::Result<Command> {
    let bwrap = require_bwrap("video ffmpeg decode")?;
    let mut cmd = ffmpeg_video_decode_spec(&bwrap, input, width, height)?.into_command();
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    Ok(cmd)
}

/// Which audio playback backend a sandboxed command invokes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioBackendKind {
    Mpv,
    Ffplay,
}

/// Options controlling sandboxed headless audio playback (`mpv` + `ffplay` fallback).
#[derive(Debug, Clone, Copy)]
pub struct AudioPlaybackOptions<'a> {
    pub is_video_container: bool,
    pub ipc_dir: Option<&'a Path>,
    pub start_secs: f64,
    pub speed: f64,
    /// Optional explicit `mpv --ao=<driver>` override (defaults to `"pipewire,pulse"`).
    pub mpv_ao_override: Option<&'a str>,
}

impl Default for AudioPlaybackOptions<'_> {
    fn default() -> Self {
        Self {
            is_video_container: false,
            ipc_dir: None,
            start_secs: 0.0,
            speed: 1.0,
            mpv_ao_override: None,
        }
    }
}

/// Tagged sandboxed audio playback command spec.
#[derive(Debug, Clone)]
pub struct AudioPlaybackSpec {
    pub backend: AudioBackendKind,
    pub spec: SandboxedCommandSpec,
}

/// Build hardened, network-isolated `mpv` and/or `ffplay` commands for headless audio playback.
/// Checks host binary availability BEFORE emitting `bwrap -- mpv` / `bwrap -- ffplay` so missing
/// `mpv` cleanly falls back to `ffplay` instead of spawning a doomed `bwrap`.
/// Explicitly rejects `#EXTM3U`, playlists, scripts, and extension/magic mismatches.
pub fn audio_playback_specs_with_options(
    bwrap_bin: &Path,
    input: &Path,
    opts: AudioPlaybackOptions<'_>,
) -> io::Result<Vec<AudioPlaybackSpec>> {
    audio_playback_specs_internal(
        bwrap_bin,
        input,
        opts,
        &AudioSandboxEnv::from_env(),
        find_host_binary("mpv").is_some(),
        find_host_binary("ffplay").is_some(),
    )
}

fn audio_playback_specs_internal(
    bwrap_bin: &Path,
    input: &Path,
    opts: AudioPlaybackOptions<'_>,
    audio_env: &AudioSandboxEnv,
    has_mpv: bool,
    has_ffplay: bool,
) -> io::Result<Vec<AudioPlaybackSpec>> {
    let fmt = if opts.is_video_container {
        validate_video_file(input)?
    } else {
        validate_audio_file(input)?
    };
    let demuxer = fmt.ffmpeg_demuxer();
    let lavf_fmt_arg = format!("--demuxer-lavf-format={demuxer}");
    let start_secs = if opts.start_secs.is_finite() && opts.start_secs > 0.01 {
        Some(opts.start_secs)
    } else {
        None
    };
    let speed = if opts.speed.is_finite() && opts.speed > 0.0 {
        opts.speed.clamp(0.5, 2.0)
    } else {
        1.0
    };
    let mpv_ao = opts.mpv_ao_override.unwrap_or("pipewire,pulse");

    let mut out = Vec::with_capacity(2);

    if has_mpv {
        let mpv = build_bwrap_spec_internal(
            bwrap_bin,
            SandboxProfile::AudioPlayback,
            input,
            fmt,
            None,
            opts.ipc_dir,
            &[],
            audio_env,
            "mpv",
            |sandbox_in| {
                let mut tool_args: Vec<OsString> = vec![
                    "--no-config".into(),
                    "--ytdl=no".into(),
                    "--access-references=no".into(),
                    "--load-unsafe-playlists=no".into(),
                    "--load-scripts=no".into(),
                    "--demuxer=lavf".into(),
                    lavf_fmt_arg.into(),
                    "--no-video".into(),
                    "--no-terminal".into(),
                    "--osd-level=0".into(),
                    "--no-sub".into(),
                    format!("--ao={mpv_ao}").into(),
                    "--audio-pitch-correction=yes".into(),
                    format!("--speed={speed:.2}").into(),
                    "--really-quiet".into(),
                ];
                if opts.ipc_dir.is_some() {
                    tool_args.push("--input-ipc-server=/run/mpv/ipc.sock".into());
                }
                if let Some(secs) = start_secs {
                    tool_args.push(format!("--start={secs:.3}").into());
                }
                tool_args.push("--".into());
                tool_args.push(sandbox_in.into());
                tool_args
            },
        )?;
        out.push(AudioPlaybackSpec {
            backend: AudioBackendKind::Mpv,
            spec: mpv,
        });
    }

    if has_ffplay {
        let ffplay = build_bwrap_spec_internal(
            bwrap_bin,
            SandboxProfile::AudioPlayback,
            input,
            fmt,
            None,
            None,
            &[("SDL_AUDIODRIVER", "pipewire,pulseaudio")],
            audio_env,
            "ffplay",
            |sandbox_in| {
                let mut tool_args: Vec<OsString> = vec![
                    "-protocol_whitelist".into(),
                    "file".into(),
                    "-f".into(),
                    demuxer.into(),
                    "-nodisp".into(),
                    "-autoexit".into(),
                    "-loglevel".into(),
                    "error".into(),
                ];
                if let Some(secs) = start_secs {
                    tool_args.push("-ss".into());
                    tool_args.push(format!("{secs:.3}").into());
                }
                if (speed - 1.0).abs() > 0.01 {
                    tool_args.push("-af".into());
                    tool_args.push(format!("atempo={speed:.2}").into());
                }
                tool_args.push("--".into());
                tool_args.push(sandbox_in.into());
                tool_args
            },
        )?;
        out.push(AudioPlaybackSpec {
            backend: AudioBackendKind::Ffplay,
            spec: ffplay,
        });
    }

    if out.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "neither mpv nor ffplay is installed",
        ));
    }

    Ok(out)
}

/// Convenience wrapper for building audio playback commands with piped stderr so early
/// startup/audio failures can be diagnosed and cleanly surfaced or retried.
pub fn audio_playback_commands_with_options(
    input: &Path,
    opts: AudioPlaybackOptions<'_>,
) -> io::Result<Vec<(AudioBackendKind, Command)>> {
    let bwrap = require_bwrap("audio playback")?;
    let specs = audio_playback_specs_with_options(&bwrap, input, opts)?;
    Ok(specs
        .into_iter()
        .map(|s| {
            let mut cmd = s.spec.into_command();
            cmd.stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped());
            (s.backend, cmd)
        })
        .collect())
}

/// Build a hardened, network-isolated windowed `mpv` command for external video playback.
pub fn external_mpv_video_spec(
    bwrap_bin: &Path,
    input: &Path,
) -> io::Result<SandboxedCommandSpec> {
    let fmt = validate_video_file(input)?;
    let demuxer = fmt.ffmpeg_demuxer();
    let lavf_fmt_arg = format!("--demuxer-lavf-format={demuxer}");
    build_bwrap_spec(
        bwrap_bin,
        SandboxProfile::VideoWindowPlayback,
        input,
        fmt,
        None,
        "mpv",
        |sandbox_in| {
            vec![
                "--no-config".into(),
                "--ytdl=no".into(),
                "--access-references=no".into(),
                "--load-unsafe-playlists=no".into(),
                "--demuxer=lavf".into(),
                lavf_fmt_arg.into(),
                "--really-quiet".into(),
                "--".into(),
                sandbox_in.into(),
            ]
        },
    )
}

pub fn external_mpv_video_command(input: &Path) -> io::Result<Command> {
    let bwrap = require_bwrap("external video mpv")?;
    let mut cmd = external_mpv_video_spec(&bwrap, input)?.into_command();
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    Ok(cmd)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_sandbox_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "enclave-media-sandbox-{tag}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn args_as_strings(spec: &SandboxedCommandSpec) -> Vec<String> {
        spec.args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn sniffs_all_allowlisted_media_magic_bytes() {
        assert_eq!(
            sniff_bytes(&[0xFF, 0xD8, 0xFF, 0xE0]),
            Some(MediaFormat::Jpeg)
        );
        assert_eq!(
            sniff_bytes(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00]),
            Some(MediaFormat::Png)
        );
        assert_eq!(sniff_bytes(b"GIF89a\x01\x00"), Some(MediaFormat::Gif));
        assert_eq!(sniff_bytes(b"RIFF\x24\x00\x00\x00WEBP"), Some(MediaFormat::WebP));
        assert_eq!(
            sniff_bytes(b"\x00\x00\x00\x18ftypheic\x00\x00\x00\x00mif1heic"),
            Some(MediaFormat::Heif)
        );
        assert_eq!(
            sniff_bytes(b"\x00\x00\x00\x18ftypavif\x00\x00\x00\x00mif1avif"),
            Some(MediaFormat::Avif)
        );
        assert_eq!(
            sniff_bytes(b"\x00\x00\x00\x1cftypisom\x00\x00\x02\x00isomiso2"),
            Some(MediaFormat::Mp4Mov)
        );
        assert_eq!(
            sniff_bytes(b"\x00\x00\x00\x14ftypqt  \x00\x00\x02\x00qt  "),
            Some(MediaFormat::Mp4Mov)
        );
        assert_eq!(
            sniff_bytes(b"\x00\x00\x00\x1cftypM4A \x00\x00\x00\x00M4A isom"),
            Some(MediaFormat::M4a)
        );
        assert_eq!(
            sniff_bytes(&[0x1A, 0x45, 0xDF, 0xA3, 0x9F, 0x42, 0x86, 0x81]),
            Some(MediaFormat::WebmMkv)
        );
        assert_eq!(sniff_bytes(b"OggS\x00\x02\x00\x00"), Some(MediaFormat::Ogg));
        assert_eq!(sniff_bytes(b"caff\x00\x01\x00\x00"), Some(MediaFormat::Caf));
        assert_eq!(sniff_bytes(b"#!AMR\n\x04\x00"), Some(MediaFormat::Amr));
        assert_eq!(sniff_bytes(b"#!AMR-WB\n\x04\x00"), Some(MediaFormat::Amr));
        assert_eq!(sniff_bytes(b"RIFF\x24\x00\x00\x00WAVE"), Some(MediaFormat::Wav));
        assert_eq!(
            sniff_bytes(b"ID3\x03\x00\x00\x00\x00\x00\x20"),
            Some(MediaFormat::Mp3)
        );
        assert_eq!(
            sniff_bytes(&[0xFF, 0xFB, 0x90, 0x64]),
            Some(MediaFormat::Mp3)
        );
        assert_eq!(sniff_bytes(b"fLaC\x00\x00\x00\x22"), Some(MediaFormat::Flac));
    }

    #[test]
    fn rejects_playlists_html_desktop_pdf_and_scripts() {
        let bad_payloads: &[&[u8]] = &[
            b"#EXTM3U\n#EXTINF:10,track\nhttps://attacker.example/ssrf\n",
            b"  \n#extm3u\nhttp://127.0.0.1:8080/internal\n",
            b"\xEF\xBB\xBF#EXTM3U\nhttps://evil.invalid/a.mp3\n",
            b"ID3\x03\x00\x00\x00\x00\x00\x00#EXTM3U\nhttps://evil.invalid/\n",
            b"[playlist]\nFile1=http://169.254.169.254/latest/meta-data/\n",
            b"[Desktop Entry]\nType=Application\nExec=sh -c id\n",
            b"<!DOCTYPE html><html><script>alert(1)</script></html>",
            b"<svg xmlns='http://www.w3.org/2000/svg'></svg>",
            b"%PDF-1.7\n1 0 obj\n",
            b"#!/bin/sh\necho pwned\n",
            b"https://attacker.example/beacon\n",
            b"plain text file",
            b"",
        ];
        for payload in bad_payloads {
            assert_eq!(
                sniff_bytes(payload),
                None,
                "must reject payload: {:?}",
                String::from_utf8_lossy(payload)
            );
        }
    }

    #[test]
    fn rejects_extension_magic_mismatch_and_unsafe_xdg_open_files() {
        let dir = temp_sandbox_dir("mismatch");
        let fake_html = dir.join("photo.html");
        fs::write(&fake_html, [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10]).expect("write");
        assert!(validate_file_with_extension(&fake_html, true).is_err());
        assert!(!is_safe_for_xdg_open(&fake_html));

        let desktop = dir.join("evil.desktop");
        fs::write(&desktop, b"[Desktop Entry]\nType=Application\nExec=id\n").expect("write");
        assert!(!is_safe_for_xdg_open(&desktop));

        let pdf = dir.join("invoice.pdf");
        fs::write(&pdf, b"%PDF-1.7\n").expect("write");
        assert!(!is_safe_for_xdg_open(&pdf));

        let shell = dir.join("run.sh");
        fs::write(&shell, b"#!/bin/sh\nid\n").expect("write");
        assert!(!is_safe_for_xdg_open(&shell));

        let playlist_as_m4a = dir.join("Audio Message.m4a");
        fs::write(
            &playlist_as_m4a,
            b"#EXTM3U\nhttps://attacker.example/leak\n",
        )
        .expect("write");
        assert!(validate_audio_file(&playlist_as_m4a).is_err());
        assert!(!is_safe_for_xdg_open(&playlist_as_m4a));

        let png_as_jpg = dir.join("wrong.jpg");
        fs::write(
            &png_as_jpg,
            [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00],
        )
        .expect("write");
        assert!(validate_file_with_extension(&png_as_jpg, true).is_err());
        assert!(!is_safe_for_xdg_open(&png_as_jpg));

        let valid_png = dir.join("real.png");
        fs::write(
            &valid_png,
            [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00],
        )
        .expect("write");
        assert_eq!(
            validate_file_with_extension(&valid_png, true).expect("valid png"),
            MediaFormat::Png
        );
        assert!(is_safe_for_xdg_open(&valid_png));

        let valid_m4a = dir.join("voice.m4a");
        fs::write(
            &valid_m4a,
            b"\x00\x00\x00\x1cftypM4A \x00\x00\x00\x00M4A isom",
        )
        .expect("write");
        assert_eq!(
            validate_audio_file(&valid_m4a).expect("valid m4a"),
            MediaFormat::M4a
        );
        assert!(is_safe_for_xdg_open(&valid_m4a));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bwrap_decoder_spec_isolates_network_home_and_enclave_sockets() {
        let dir = temp_sandbox_dir("bwrap-dec");
        let mp4 = dir.join("clip.mp4");
        let out = dir.join("out");
        fs::create_dir_all(&out).expect("out dir");
        fs::write(&mp4, b"\x00\x00\x00\x1cftypisom\x00\x00\x02\x00isomiso2").expect("write mp4");

        let spec = ffmpeg_video_thumb_spec(Path::new("/usr/bin/bwrap"), &mp4, &out, "thumb.png")
            .expect("thumb spec");
        let argv = args_as_strings(&spec);
        assert_eq!(spec.program, PathBuf::from("/usr/bin/bwrap"));
        for required in [
            "--unshare-net",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--die-with-parent",
            "--new-session",
            "--clearenv",
            "--tmpfs",
            "-nostdin",
            "-protocol_whitelist",
            "file",
            "-f",
            "mov,mp4,m4a,3gp,3g2,mj2",
        ] {
            assert!(
                argv.iter().any(|a| a == required),
                "missing required flag {required:?} in {argv:?}"
            );
        }
        // Must NEVER bind $HOME, ~/.local/share/imsg, or host XDG_RUNTIME_DIR.
        if let Ok(home) = std::env::var("HOME") {
            assert!(
                !argv.iter().any(|a| a == &home || a.contains(".local/share/imsg")),
                "bwrap must never bind HOME or enclave state dir: {argv:?}"
            );
        }
        assert!(
            !argv.iter().any(|a| a.contains("imagent.sock") || a.contains("bridge.sock")),
            "bwrap must never expose enclave sockets: {argv:?}"
        );
        assert!(
            argv.windows(3)
                .any(|w| w[0] == "--ro-bind" && w[2] == "/in/clip.mp4"),
            "input file must be read-only bound at /in/clip.mp4: {argv:?}"
        );
        assert!(
            argv.windows(3).any(|w| w[0] == "--bind" && w[2] == "/out"),
            "dedicated temp out dir must be bound at /out: {argv:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validates_all_voice_audio_formats_caf_amr_m4a_ogg_aac() {
        let dir = temp_sandbox_dir("voice-formats");

        let cases: &[(&str, &[u8], MediaFormat, &str)] = &[
            ("voice.caf", b"caff\x00\x01\x00\x00desc", MediaFormat::Caf, "caf"),
            ("legacy.amr", b"#!AMR\n\x04\x00\x00\x00", MediaFormat::Amr, "amr"),
            ("wideband.amr", b"#!AMR-WB\n\x04\x00\x00", MediaFormat::Amr, "amr"),
            (
                "apple.m4a",
                b"\x00\x00\x00\x1cftypM4A \x00\x00\x00\x00M4A isom",
                MediaFormat::M4a,
                "mov,mp4,m4a,3gp,3g2,mj2",
            ),
            (
                "isom.m4a",
                b"\x00\x00\x00\x1cftypisom\x00\x00\x02\x00isomiso2",
                MediaFormat::Mp4Mov,
                "mov,mp4,m4a,3gp,3g2,mj2",
            ),
            ("note.ogg", b"OggS\x00\x02\x00\x00\x00\x00", MediaFormat::Ogg, "ogg"),
            ("note.opus", b"OggS\x00\x02\x00\x00\x00\x00", MediaFormat::Ogg, "ogg"),
            ("adts.aac", &[0xFF, 0xF1, 0x50, 0x80, 0x02, 0x1F], MediaFormat::Aac, "aac"),
        ];
        for (name, bytes, expected_fmt, expected_demuxer) in cases {
            let p = dir.join(name);
            fs::write(&p, bytes).expect("write audio sample");
            let fmt = validate_audio_file(&p).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(fmt, *expected_fmt, "{name}");
            assert_eq!(fmt.ffmpeg_demuxer(), *expected_demuxer, "{name}");
        }

        // Extension/content mismatch (e.g., ADTS AAC mislabeled .mp3) must fail closed.
        let wrong_ext = dir.join("mislabeled.mp3");
        fs::write(&wrong_ext, [0xFF, 0xF1, 0x50, 0x80, 0x02, 0x1F]).expect("write");
        assert!(validate_audio_file(&wrong_ext).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mpv_audio_playback_spec_enforces_anti_ssrf_flags_ipc_and_env_isolation() {
        use std::os::unix::net::UnixListener;

        let dir = temp_sandbox_dir("bwrap-mpv");
        let caf = dir.join("voice.caf");
        fs::write(&caf, b"caff\x00\x01\x00\x00desc").expect("write caf");

        let ipc_dir = dir.join("ipc");
        fs::create_dir_all(&ipc_dir).expect("ipc dir");
        let pw_dir = dir.join("pw-rt");
        fs::create_dir_all(&pw_dir).expect("pw dir");
        let xdg_dir = dir.join("xdg-rt");
        fs::create_dir_all(&xdg_dir).expect("xdg dir");
        let custom_pulse_dir = dir.join("custom-pulse");
        fs::create_dir_all(&custom_pulse_dir).expect("pulse dir");

        let pw_sock = pw_dir.join("pipewire-custom");
        let _pw_listener = UnixListener::bind(&pw_sock).expect("bind pw sock");
        let pulse_sock = custom_pulse_dir.join("native");
        let _pulse_listener = UnixListener::bind(&pulse_sock).expect("bind pulse sock");
        let wl_sock = xdg_dir.join("wayland-1");
        let _wl_listener = UnixListener::bind(&wl_sock).expect("bind wl sock");

        let env = AudioSandboxEnv {
            xdg_runtime_dir: Some(xdg_dir),
            pipewire_runtime_dir: Some(pw_dir),
            pipewire_remote: Some("pipewire-custom".into()),
            pulse_server: Some(format!("unix:{}", pulse_sock.display())),
            wayland_display: Some("wayland-1".into()),
        };
        let opts = AudioPlaybackOptions {
            is_video_container: false,
            ipc_dir: Some(&ipc_dir),
            start_secs: 4.25,
            speed: 1.5,
            mpv_ao_override: None,
        };

        let specs = audio_playback_specs_internal(
            Path::new("/usr/bin/bwrap"),
            &caf,
            opts,
            &env,
            true,
            true,
        )
        .expect("audio specs");
        assert_eq!(specs.len(), 2);
        assert_eq!(specs[0].backend, AudioBackendKind::Mpv);
        assert_eq!(specs[1].backend, AudioBackendKind::Ffplay);

        let mpv_argv = args_as_strings(&specs[0].spec);
        for flag in [
            "--unshare-net",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--die-with-parent",
            "--new-session",
            "--clearenv",
            "mpv",
            "--no-config",
            "--ytdl=no",
            "--access-references=no",
            "--load-unsafe-playlists=no",
            "--load-scripts=no",
            "--demuxer=lavf",
            "--demuxer-lavf-format=caf",
            "--no-video",
            "--no-terminal",
            "--osd-level=0",
            "--no-sub",
            "--ao=pipewire,pulse",
            "--audio-pitch-correction=yes",
            "--input-ipc-server=/run/mpv/ipc.sock",
            "--start=4.250",
            "--speed=1.50",
            "--",
            "/in/voice.caf",
        ] {
            assert!(
                mpv_argv.iter().any(|a| a == flag),
                "missing mpv hardening flag {flag:?} in {mpv_argv:?}"
            );
        }
        // Verify PipeWire, custom PULSE_SERVER, and /run/mpv binds + env vars.
        assert!(
            mpv_argv.windows(3).any(|w| w[0] == "--ro-bind" && w[2] == "/run/audio/pipewire-custom"),
            "missing PipeWire socket bind: {mpv_argv:?}"
        );
        assert!(
            mpv_argv.windows(3).any(|w| w[0] == "--setenv" && w[1] == "PIPEWIRE_RUNTIME_DIR" && w[2] == "/run/audio"),
            "missing PIPEWIRE_RUNTIME_DIR: {mpv_argv:?}"
        );
        assert!(
            mpv_argv.windows(3).any(|w| w[0] == "--setenv" && w[1] == "PIPEWIRE_REMOTE" && w[2] == "pipewire-custom"),
            "missing PIPEWIRE_REMOTE: {mpv_argv:?}"
        );
        assert!(
            mpv_argv.windows(3).any(|w| w[0] == "--ro-bind" && w[2] == "/run/audio/pulse/native"),
            "missing custom PULSE_SERVER bind: {mpv_argv:?}"
        );
        assert!(
            mpv_argv.windows(3).any(|w| w[0] == "--setenv" && w[1] == "PULSE_SERVER" && w[2] == "unix:/run/audio/pulse/native"),
            "missing PULSE_SERVER env: {mpv_argv:?}"
        );
        assert!(
            mpv_argv.windows(3).any(|w| w[0] == "--bind" && w[2] == "/run/mpv"),
            "missing private /run/mpv IPC bind: {mpv_argv:?}"
        );
        // Zero Wayland, zero $HOME, zero Enclave sockets in AudioPlayback.
        assert!(
            !mpv_argv.iter().any(|a| a == "WAYLAND_DISPLAY" || a.contains("wayland-1")),
            "AudioPlayback must never expose Wayland: {mpv_argv:?}"
        );
        assert!(
            mpv_argv.windows(3).any(|w| w[0] == "--setenv" && w[1] == "HOME" && w[2] == "/tmp"),
            "HOME must be /tmp: {mpv_argv:?}"
        );
        assert!(
            !mpv_argv
                .iter()
                .any(|a| a.contains(".local/share/imsg") || a.contains("imagent.sock")),
            "mpv sandbox must never expose enclave state or sockets: {mpv_argv:?}"
        );

        let ffplay_argv = args_as_strings(&specs[1].spec);
        for flag in [
            "--unshare-net",
            "ffplay",
            "-protocol_whitelist",
            "file",
            "-f",
            "caf",
            "-nodisp",
            "-autoexit",
            "-ss",
            "4.250",
            "-af",
            "atempo=1.50",
            "--",
            "/in/voice.caf",
        ] {
            assert!(
                ffplay_argv.iter().any(|a| a == flag),
                "missing ffplay hardening flag {flag:?} in {ffplay_argv:?}"
            );
        }
        assert!(
            ffplay_argv.windows(3).any(|w| w[0] == "--setenv" && w[1] == "SDL_AUDIODRIVER" && w[2] == "pipewire,pulseaudio"),
            "missing SDL_AUDIODRIVER in ffplay: {ffplay_argv:?}"
        );
        assert!(
            !ffplay_argv.iter().any(|a| a == "/run/mpv"),
            "ffplay must not bind /run/mpv: {ffplay_argv:?}"
        );

        // Missing mpv cleanly falls back to ffplay only; missing both fails closed.
        let ffplay_only = audio_playback_specs_internal(
            Path::new("/usr/bin/bwrap"),
            &caf,
            opts,
            &env,
            false,
            true,
        )
        .expect("ffplay fallback");
        assert_eq!(ffplay_only.len(), 1);
        assert_eq!(ffplay_only[0].backend, AudioBackendKind::Ffplay);
        assert!(audio_playback_specs_internal(
            Path::new("/usr/bin/bwrap"),
            &caf,
            opts,
            &env,
            false,
            false,
        )
        .is_err());

        // ipc_dir must be refused outside AudioPlayback profile.
        assert!(build_bwrap_spec_internal(
            Path::new("/usr/bin/bwrap"),
            SandboxProfile::DecoderOnly,
            &caf,
            MediaFormat::Caf,
            None,
            Some(&ipc_dir),
            &[],
            &env,
            "ffmpeg",
            |_| vec![],
        )
        .is_err());

        // Playlist disguised as `.caf` is rejected before command construction.
        let spoofed = dir.join("evil.caf");
        fs::write(&spoofed, b"#EXTM3U\nhttps://evil.invalid/track.mp3\n").expect("write");
        assert!(audio_playback_specs_with_options(
            Path::new("/usr/bin/bwrap"),
            &spoofed,
            AudioPlaybackOptions::default(),
        )
        .is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_ffprobe_duration_with_stream_fallback() {
        assert_eq!(parse_ffprobe_duration_output("12.345\n"), Some(12.345));
        assert_eq!(parse_ffprobe_duration_output("4.200\n4.250\n"), Some(4.25));
        assert_eq!(parse_ffprobe_duration_output("4.200\nN/A\n"), Some(4.2));
        assert_eq!(parse_ffprobe_duration_output("N/A\nN/A\n"), None);
        assert_eq!(parse_ffprobe_duration_output(""), None);
    }

    #[test]
    fn sanitize_sandbox_filename_strips_leading_dashes_and_special_chars() {
        let fmt = MediaFormat::Mp4Mov;
        assert_eq!(
            sanitize_sandbox_filename(Path::new("/tmp/-evil;rm.mp4"), fmt),
            "evil_rm.mp4"
        );
        assert_eq!(
            sanitize_sandbox_filename(Path::new("/tmp/..--"), fmt),
            "input.mp4"
        );
    }

    #[test]
    fn live_bwrap_runs_ffmpeg_thumb_waveform_ffprobe_and_mpv_ipc() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixStream;
        use std::time::{Duration, Instant};

        if find_bwrap().is_none() || find_host_binary("ffmpeg").is_none() {
            return;
        }
        let dir = temp_sandbox_dir("live-bwrap");
        let mp4 = dir.join("clip.mp4");
        let wav = dir.join("voice.wav");
        let out_dir = dir.join("out");
        let ipc_dir = dir.join("ipc");
        fs::create_dir_all(&out_dir).expect("out dir");
        fs::create_dir_all(&ipc_dir).expect("ipc dir");

        let gen_mp4 = Command::new("ffmpeg")
            .args([
                "-nostdin",
                "-y",
                "-loglevel",
                "error",
                "-f",
                "lavfi",
                "-i",
                "color=c=blue:s=64x64:d=0.1",
                "-c:v",
                "mpeg4",
            ])
            .arg(&mp4)
            .status()
            .expect("generate mp4");
        assert!(gen_mp4.success());

        let gen_wav = Command::new("ffmpeg")
            .args([
                "-nostdin",
                "-y",
                "-loglevel",
                "error",
                "-f",
                "lavfi",
                "-i",
                "sine=frequency=440:duration=2.0",
            ])
            .arg(&wav)
            .status()
            .expect("generate wav");
        assert!(gen_wav.success());

        let thumb_status = ffmpeg_video_thumb_command(&mp4, &out_dir, "thumb.png")
            .expect("thumb cmd")
            .status()
            .expect("run sandboxed ffmpeg thumb");
        assert!(thumb_status.success(), "sandboxed ffmpeg thumb failed");
        assert_eq!(
            sniff_file(&out_dir.join("thumb.png")).expect("sniff thumb"),
            MediaFormat::Png
        );

        let probe_out = ffprobe_audio_duration_command(&wav)
            .expect("probe cmd")
            .output()
            .expect("run sandboxed ffprobe");
        assert!(probe_out.status.success(), "sandboxed ffprobe failed");
        let dur = parse_ffprobe_duration_output(
            std::str::from_utf8(&probe_out.stdout).expect("utf8"),
        )
        .expect("parse duration");
        assert!(dur > 1.8 && dur < 2.2, "unexpected duration {dur}");

        // Live bwrap waveform decode (DecoderOnly, zero audio sockets, 8 kHz mono s16le).
        let wf_out = ffmpeg_audio_waveform_command(&wav)
            .expect("waveform cmd")
            .output()
            .expect("run sandboxed ffmpeg waveform");
        assert!(wf_out.status.success(), "sandboxed ffmpeg waveform failed");
        let sample_count = wf_out.stdout.len() / 2;
        assert!(
            (15_000..=17_000).contains(&sample_count),
            "expected ~16000 PCM samples for 2s @ 8kHz, got {sample_count}"
        );

        // Live bwrap mpv JSON-IPC (--ao=null): pause, seek, speed, time-pos, duration, quit.
        if find_host_binary("mpv").is_some() {
            let mut cmds = audio_playback_commands_with_options(
                &wav,
                AudioPlaybackOptions {
                    is_video_container: false,
                    ipc_dir: Some(&ipc_dir),
                    start_secs: 0.0,
                    speed: 1.0,
                    mpv_ao_override: Some("null"),
                },
            )
            .expect("mpv playback cmd");
            let (_, mut mpv_cmd) = cmds.remove(0);
            let mut child = mpv_cmd.spawn().expect("spawn sandboxed mpv");
            let sock_path = ipc_dir.join("ipc.sock");
            let deadline = Instant::now() + Duration::from_secs(3);
            let stream = loop {
                match UnixStream::connect(&sock_path) {
                    Ok(s) => break s,
                    Err(_) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(e) => panic!("mpv IPC socket never appeared: {e}"),
                }
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .expect("read timeout");
            stream
                .set_write_timeout(Some(Duration::from_secs(2)))
                .expect("write timeout");
            let mut writer = stream.try_clone().expect("clone sock");
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            // Wait for file-loaded before seeking.
            let load_deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < load_deadline {
                line.clear();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                if line.contains("\"file-loaded\"") || line.contains("\"playback-restart\"") {
                    break;
                }
            }
            let mut send = |req_id: u64, payload: serde_json::Value| -> serde_json::Value {
                let msg = serde_json::json!({"command": payload, "request_id": req_id});
                writeln!(writer, "{msg}").expect("write ipc");
                writer.flush().expect("flush ipc");
                loop {
                    line.clear();
                    let n = reader.read_line(&mut line).expect("read ipc");
                    assert!(n > 0, "unexpected EOF on mpv IPC");
                    let v: serde_json::Value = serde_json::from_str(&line).expect("json");
                    if v.get("request_id").and_then(|r| r.as_u64()) == Some(req_id) {
                        return v;
                    }
                }
            };

            assert_eq!(send(1, serde_json::json!(["set_property", "pause", true]))["error"], "success");
            assert_eq!(send(2, serde_json::json!(["seek", 1.25, "absolute+exact"]))["error"], "success");
            assert_eq!(send(3, serde_json::json!(["set_property", "speed", 1.5]))["error"], "success");
            // mpv accepts the seek before it has moved.
            let seek_deadline = Instant::now() + Duration::from_secs(3);
            let pos = loop {
                let pos = send(4, serde_json::json!(["get_property", "time-pos"]))["data"].as_f64().unwrap_or(-1.0);
                if (pos - 1.25).abs() < 0.25 || Instant::now() >= seek_deadline {
                    break pos;
                }
                std::thread::sleep(Duration::from_millis(10));
            };
            assert!((pos - 1.25).abs() < 0.25, "expected seek near 1.25s, got {pos}");
            let mpv_dur = send(5, serde_json::json!(["get_property", "duration"]))["data"]
                .as_f64()
                .expect("duration");
            assert!((mpv_dur - 2.0).abs() < 0.2, "expected duration ~2.0s, got {mpv_dur}");
            assert_eq!(send(6, serde_json::json!(["get_property", "speed"]))["data"].as_f64(), Some(1.5));
            assert_eq!(send(7, serde_json::json!(["get_property", "pause"]))["data"].as_bool(), Some(true));
            let _ = send(8, serde_json::json!(["quit"]));
            let status = child.wait().expect("reap mpv");
            assert!(status.success(), "mpv exited with {status}");
        }

        // Spoofed `#EXTM3U` with `.mp4` extension must fail closed before spawning bwrap.
        let spoof_mp4 = dir.join("spoof.mp4");
        fs::write(&spoof_mp4, b"#EXTM3U\nhttps://attacker.example/ssrf\n").expect("write");
        assert!(ffmpeg_video_thumb_command(&spoof_mp4, &out_dir, "bad.png").is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ffmpeg_video_decode_at_clamps_start_secs_and_places_ss_before_input() {
        let dir = temp_sandbox_dir("video-decode-at");
        let mp4 = dir.join("clip.mp4");
        fs::write(&mp4, b"\x00\x00\x00\x1cftypisom\x00\x00\x02\x00isomiso2").expect("write mp4");
        let bwrap = Path::new("/usr/bin/bwrap");

        // 0.0, negative, NaN, and infinities clamp to 0.0 (no `-ss` emitted).
        for zero_case in [0.0, -5.0, -0.001, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let spec = ffmpeg_video_decode_spec_at(bwrap, &mp4, 320, 180, zero_case)
                .expect("zero/clamped spec");
            let argv = args_as_strings(&spec);
            assert!(
                !argv.iter().any(|a| a == "-ss"),
                "start_secs={zero_case:?} must not emit -ss: {argv:?}"
            );
            assert!(argv.iter().any(|a| a == "--unshare-net"));
            assert!(argv.iter().any(|a| a == "-i"));
        }

        // Positive timestamp places `-ss <secs:.3>` strictly BEFORE `-i`.
        let spec = ffmpeg_video_decode_spec_at(bwrap, &mp4, 320, 180, 12.3456)
            .expect("positive spec");
        let argv = args_as_strings(&spec);
        let ss_idx = argv.iter().position(|a| a == "-ss").expect("missing -ss");
        let input_idx = argv.iter().position(|a| a == "-i").expect("missing -i");
        assert!(
            ss_idx < input_idx,
            "-ss must appear before -i for fast accurate seek: {argv:?}"
        );
        assert_eq!(argv.get(ss_idx + 1).map(String::as_str), Some("12.346"));
        assert!(argv.iter().any(|a| a == "--unshare-net"));
        assert!(argv.iter().any(|a| a == "scale=320:180:flags=bilinear"));

        // Single-frame spec adds `-frames:v 1` alongside `-ss` before `-i`.
        let single = ffmpeg_video_decode_spec_opts(bwrap, &mp4, 320, 180, 3.5, Some(1))
            .expect("single-frame spec");
        let single_argv = args_as_strings(&single);
        let s_ss = single_argv.iter().position(|a| a == "-ss").expect("-ss");
        let s_i = single_argv.iter().position(|a| a == "-i").expect("-i");
        assert!(s_ss < s_i);
        assert_eq!(single_argv.get(s_ss + 1).map(String::as_str), Some("3.500"));
        assert!(
            single_argv.windows(2).any(|w| w[0] == "-frames:v" && w[1] == "1"),
            "missing -frames:v 1: {single_argv:?}"
        );

        // Live command verification when bwrap + ffmpeg are available.
        if find_bwrap().is_some() && find_host_binary("ffmpeg").is_some() {
            let live_mp4 = dir.join("live.mp4");
            let gen = Command::new("ffmpeg")
                .args([
                    "-nostdin",
                    "-y",
                    "-loglevel",
                    "error",
                    "-f",
                    "lavfi",
                    "-i",
                    "color=c=red:s=32x32:d=1.0",
                    "-f",
                    "lavfi",
                    "-i",
                    "color=c=blue:s=32x32:d=1.0",
                    "-filter_complex",
                    "[0:v][1:v]concat=n=2:v=1:a=0[v]",
                    "-map",
                    "[v]",
                    "-r",
                    "10",
                    "-c:v",
                    "mpeg4",
                ])
                .arg(&live_mp4)
                .status()
                .expect("generate 2s mp4");
            assert!(gen.success());

            let out = ffmpeg_video_single_frame_command_at(&live_mp4, 32, 32, 1.5)
                .expect("single frame cmd")
                .output()
                .expect("run single frame decode");
            assert!(out.status.success(), "sandboxed seek decode failed");
            assert_eq!(out.stdout.len(), 32 * 32 * 4);
            // Second half (t=1.5s) is blue: B > 180 and R < 60.
            let center = (16 * 32 + 16) * 4;
            let px = &out.stdout[center..center + 4];
            assert!(px[2] > 180 && px[0] < 60, "expected blue frame at 1.5s, got {px:?}");

            // Continuous command at 0.0 and at 1.5 also succeeds.
            let out_zero = ffmpeg_video_decode_command_at(&live_mp4, 32, 32, 0.0)
                .expect("cmd at 0.0")
                .output()
                .expect("run decode at 0.0");
            assert!(out_zero.status.success());
            assert!(out_zero.stdout.len() >= 32 * 32 * 4 * 15);
            let px0 = &out_zero.stdout[center..center + 4];
            assert!(px0[0] > 180 && px0[2] < 60, "expected red frame at 0.0s, got {px0:?}");
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
