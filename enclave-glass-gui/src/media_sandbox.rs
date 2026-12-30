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
use std::os::unix::fs::OpenOptionsExt;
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

/// Locate the `bwrap` binary. Returns `None` if unavailable (callers fail closed).
pub fn find_bwrap() -> Option<PathBuf> {
    for fixed in ["/usr/bin/bwrap", "/bin/bwrap"] {
        let p = Path::new(fixed);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join("bwrap");
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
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
    let canonical_in = fs::canonicalize(input)?;
    let sandbox_name = sanitize_sandbox_filename(&canonical_in, fmt);
    let sandbox_input = format!("/in/{sandbox_name}");

    let mut args: Vec<OsString> = Vec::with_capacity(64);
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
        for audio_cfg in ["/etc/alsa", "/etc/asound.conf", "/etc/pipewire", "/etc/pulse"] {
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

    // Minimal read-only audio / display sockets for playback profiles only.
    if matches!(
        profile,
        SandboxProfile::AudioPlayback | SandboxProfile::VideoWindowPlayback
    ) {
        if let Some(xdg_rt) = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from) {
            if xdg_rt.is_absolute() && xdg_rt.is_dir() {
                push_pair(&mut args, "--dir", "/run/audio");
                push_triple(&mut args, "--setenv", "XDG_RUNTIME_DIR", "/run/audio");

                let pw_name = std::env::var("PIPEWIRE_REMOTE")
                    .ok()
                    .filter(|n| is_plain_socket_name(n))
                    .unwrap_or_else(|| "pipewire-0".to_owned());
                let pw_host = xdg_rt.join(&pw_name);
                if pw_host.exists() {
                    let pw_in = format!("/run/audio/{pw_name}");
                    push_triple(&mut args, "--ro-bind", pw_host.into_os_string(), &pw_in);
                }

                let pulse_host = xdg_rt.join("pulse").join("native");
                if pulse_host.exists() {
                    push_pair(&mut args, "--dir", "/run/audio/pulse");
                    push_triple(
                        &mut args,
                        "--ro-bind",
                        pulse_host.into_os_string(),
                        "/run/audio/pulse/native",
                    );
                    push_triple(
                        &mut args,
                        "--setenv",
                        "PULSE_SERVER",
                        "unix:/run/audio/pulse/native",
                    );
                }

                if profile == SandboxProfile::VideoWindowPlayback {
                    if let Ok(wl_name) = std::env::var("WAYLAND_DISPLAY") {
                        if is_plain_socket_name(&wl_name) {
                            let wl_host = xdg_rt.join(&wl_name);
                            if wl_host.exists() {
                                let wl_in = format!("/run/audio/{wl_name}");
                                push_triple(
                                    &mut args,
                                    "--ro-bind",
                                    wl_host.into_os_string(),
                                    &wl_in,
                                );
                                push_triple(&mut args, "--setenv", "WAYLAND_DISPLAY", &wl_name);
                            }
                        }
                    }
                }
            }
        }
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
                "-show_entries".into(),
                "format=duration".into(),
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

/// Build a sandboxed `ffmpeg` command that decodes raw RGBA video frames to stdout.
pub fn ffmpeg_video_decode_spec(
    bwrap_bin: &Path,
    input: &Path,
    width: u32,
    height: u32,
) -> io::Result<SandboxedCommandSpec> {
    let fmt = validate_video_file(input)?;
    let demuxer = fmt.ffmpeg_demuxer();
    let scale_filter = format!("scale={width}:{height}:flags=bilinear");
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
                "-an".into(),
                "-sn".into(),
                "-dn".into(),
                "-vf".into(),
                scale_filter.into(),
                "-pix_fmt".into(),
                "rgba".into(),
                "-f".into(),
                "rawvideo".into(),
                "pipe:1".into(),
            ]
        },
    )
}

pub fn ffmpeg_video_decode_command(input: &Path, width: u32, height: u32) -> io::Result<Command> {
    let bwrap = require_bwrap("video ffmpeg decode")?;
    let mut cmd = ffmpeg_video_decode_spec(&bwrap, input, width, height)?.into_command();
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    Ok(cmd)
}

/// Build hardened, network-isolated `mpv` and `ffplay` commands for headless audio playback.
/// Explicitly rejects `#EXTM3U`, playlists, scripts, and extension/magic mismatches.
pub fn audio_playback_specs(
    bwrap_bin: &Path,
    input: &Path,
    is_video_container: bool,
) -> io::Result<Vec<SandboxedCommandSpec>> {
    let fmt = if is_video_container {
        validate_video_file(input)?
    } else {
        validate_audio_file(input)?
    };
    let demuxer = fmt.ffmpeg_demuxer();
    let lavf_fmt_arg = format!("--demuxer-lavf-format={demuxer}");

    let mpv = build_bwrap_spec(
        bwrap_bin,
        SandboxProfile::AudioPlayback,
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
                "--no-video".into(),
                "--no-terminal".into(),
                "--really-quiet".into(),
                "--".into(),
                sandbox_in.into(),
            ]
        },
    )?;

    let ffplay = build_bwrap_spec(
        bwrap_bin,
        SandboxProfile::AudioPlayback,
        input,
        fmt,
        None,
        "ffplay",
        |sandbox_in| {
            vec![
                "-protocol_whitelist".into(),
                "file".into(),
                "-f".into(),
                demuxer.into(),
                "-nodisp".into(),
                "-autoexit".into(),
                "-loglevel".into(),
                "quiet".into(),
                "--".into(),
                sandbox_in.into(),
            ]
        },
    )?;

    Ok(vec![mpv, ffplay])
}

pub fn audio_playback_commands(
    input: &Path,
    is_video_container: bool,
) -> io::Result<Vec<Command>> {
    let bwrap = require_bwrap("audio playback")?;
    let specs = audio_playback_specs(&bwrap, input, is_video_container)?;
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
        fs::write(&fake_html, &[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10]).expect("write");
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
            &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00],
        )
        .expect("write");
        assert!(validate_file_with_extension(&png_as_jpg, true).is_err());
        assert!(!is_safe_for_xdg_open(&png_as_jpg));

        let valid_png = dir.join("real.png");
        fs::write(
            &valid_png,
            &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00],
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
    fn mpv_audio_playback_spec_enforces_anti_ssrf_flags_and_network_isolation() {
        let dir = temp_sandbox_dir("bwrap-mpv");
        let caf = dir.join("voice.caf");
        fs::write(&caf, b"caff\x00\x01\x00\x00desc").expect("write caf");

        let specs = audio_playback_specs(Path::new("/usr/bin/bwrap"), &caf, false)
            .expect("audio specs");
        assert_eq!(specs.len(), 2);

        let mpv_argv = args_as_strings(&specs[0]);
        for flag in [
            "--unshare-net",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--die-with-parent",
            "--new-session",
            "mpv",
            "--no-config",
            "--ytdl=no",
            "--access-references=no",
            "--load-unsafe-playlists=no",
            "--demuxer=lavf",
            "--demuxer-lavf-format=caf",
            "--no-video",
            "--",
            "/in/voice.caf",
        ] {
            assert!(
                mpv_argv.iter().any(|a| a == flag),
                "missing mpv hardening flag {flag:?} in {mpv_argv:?}"
            );
        }
        assert!(
            !mpv_argv
                .iter()
                .any(|a| a.contains(".local/share/imsg") || a.contains("imagent.sock")),
            "mpv sandbox must never expose enclave state or sockets: {mpv_argv:?}"
        );

        let ffplay_argv = args_as_strings(&specs[1]);
        for flag in [
            "--unshare-net",
            "ffplay",
            "-protocol_whitelist",
            "file",
            "-f",
            "caf",
            "--",
            "/in/voice.caf",
        ] {
            assert!(
                ffplay_argv.iter().any(|a| a == flag),
                "missing ffplay hardening flag {flag:?} in {ffplay_argv:?}"
            );
        }

        // Playlist disguised as `.caf` is rejected before command construction.
        let spoofed = dir.join("evil.caf");
        fs::write(&spoofed, b"#EXTM3U\nhttps://evil.invalid/track.mp3\n").expect("write");
        assert!(audio_playback_specs(Path::new("/usr/bin/bwrap"), &spoofed, false).is_err());

        let _ = fs::remove_dir_all(&dir);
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
    fn live_bwrap_runs_ffmpeg_thumb_and_ffprobe_audio_and_rejects_spoofed_media() {
        if find_bwrap().is_none() || !Path::new("/usr/bin/ffmpeg").is_file() {
            return;
        }
        let dir = temp_sandbox_dir("live-bwrap");
        let mp4 = dir.join("clip.mp4");
        let wav = dir.join("voice.wav");
        let out_dir = dir.join("out");
        fs::create_dir_all(&out_dir).expect("out dir");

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
                "sine=frequency=440:duration=0.2",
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
        let dur: f64 = std::str::from_utf8(&probe_out.stdout)
            .expect("utf8")
            .trim()
            .parse()
            .expect("parse duration");
        assert!(dur > 0.05 && dur < 1.0, "unexpected duration {dur}");

        // Spoofed `#EXTM3U` with `.mp4` extension must fail closed before spawning bwrap.
        let spoof_mp4 = dir.join("spoof.mp4");
        fs::write(&spoof_mp4, b"#EXTM3U\nhttps://attacker.example/ssrf\n").expect("write");
        assert!(ffmpeg_video_thumb_command(&spoof_mp4, &out_dir, "bad.png").is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
