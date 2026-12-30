//! Pictures from the state directory: message attachments and contact photos.
//!
//! The display list names a file, never a path. A worker thread opens it inside its folder, decodes
//! it with size limits and scales it to the exact size it is drawn at. The window keeps a bounded
//! set of the results and draws nothing for a file that cannot be read, so the placeholder below
//! stays visible.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Seek};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TryRecvError, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use enclave_glass_host::{is_plain_file_name, EnclImageSource};
use image::imageops::{self, FilterType};
use image::metadata::Orientation;
use image::{DynamicImage, ImageDecoder, ImageReader, Limits, RgbaImage};
use rust_glass::prelude::{Context, ImageId};
use rust_glass::Waker;

use crate::sprites;

/// Files above this size are not decoded as still images.
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Audio files above this size are not opened for inline playback.
const MAX_AUDIO_FILE_BYTES: u64 = 128 * 1024 * 1024;
/// Video files above this size are not thumbnailed or played inline.
const MAX_VIDEO_FILE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_SIDE_PX: u32 = 16_384;
const MAX_DECODE_BYTES: u64 = 512 * 1024 * 1024;
/// Texture memory kept for pictures that are off screen.
const MAX_CACHE_BYTES: usize = 128 * 1024 * 1024;
const MAX_CACHE_ENTRIES: usize = 512;
/// Longest side a picture is scaled to.
const MAX_DRAWN_PX: f32 = 2048.0;
const MAX_QUEUED: usize = 32;
const CONVERT_TIMEOUT: Duration = Duration::from_secs(20);

/// Folders the pictures live in.
#[derive(Debug, Clone)]
pub struct MediaDirs {
    pub attachments: PathBuf,
    pub avatars: PathBuf,
}

impl MediaDirs {
    pub fn in_state_dir(state_dir: &Path) -> Self {
        Self { attachments: state_dir.join("attachments"), avatars: state_dir.join("avatars") }
    }

    fn folder(&self, source: EnclImageSource) -> &Path {
        match source {
            EnclImageSource::Attachments => &self.attachments,
            EnclImageSource::Avatars => &self.avatars,
        }
    }
}

fn refused(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, why)
}

/// Open `name` directly inside `folder`: a regular file, no link, nothing outside the folder.
fn open_inside_with_limit(folder: &Path, name: &str, max_bytes: u64) -> io::Result<File> {
    if !is_plain_file_name(name) {
        return Err(refused("not a plain file name"));
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(folder.join(name))?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(refused("not a regular file"));
    }
    if meta.size() > max_bytes {
        return Err(refused("file too large"));
    }
    Ok(file)
}

fn open_inside(folder: &Path, name: &str) -> io::Result<File> {
    open_inside_with_limit(folder, name, MAX_FILE_BYTES)
}

fn is_heif_name(name: &str) -> bool {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    ext == "heic" || ext == "heif"
}

/// Returns `true` when `name` has a common video file extension.
pub fn is_video_name(name: &str) -> bool {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    matches!(ext.as_str(), "mov" | "mp4" | "m4v" | "webm" | "mkv" | "avi" | "3gp")
}

/// Returns `true` when `name` has a supported audio / voice message extension.
pub fn is_audio_name(name: &str) -> bool {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    matches!(
        ext.as_str(),
        "caf" | "m4a" | "mp3" | "ogg" | "opus" | "wav" | "amr" | "aac"
    )
}

/// Sidecar poster thumbnail name shared with Stage 1 (`<video>.thumb.png`).
pub fn video_thumb_name(name: &str) -> String {
    format!("{name}.thumb.png")
}

/// Open a picture (or a video's poster frame) for decoding. HEIC photos are read from a PNG
/// next to them, and video attachments are read from `<name>.thumb.png`, both generated on
/// first use and shared with Stage 1.
fn open_picture(folder: &Path, name: &str) -> io::Result<File> {
    if is_video_name(name) {
        let thumb = video_thumb_name(name);
        if let Ok(f) = open_inside(folder, &thumb) {
            return Ok(f);
        }
        // Validate the source video inside `folder` before invoking ffmpeg.
        drop(open_inside_with_limit(folder, name, MAX_VIDEO_FILE_BYTES)?);
        generate_video_thumb(folder, name, &thumb)?;
        return open_inside(folder, &thumb);
    }
    if !is_heif_name(name) {
        return open_inside(folder, name);
    }
    let stem = name.rsplit_once('.').map_or(name, |(s, _)| s);
    let png = format!("{stem}.png");
    if let Ok(f) = open_inside(folder, &png) {
        return Ok(f);
    }
    // Checks the source as well before its path goes to a converter.
    drop(open_inside(folder, name)?);
    convert_heif(folder, name, &png)?;
    open_inside(folder, &png)
}

fn generate_video_thumb(folder: &Path, name: &str, thumb: &str) -> io::Result<()> {
    let folder = fs::canonicalize(folder)?;
    let source = folder.join(name);
    let tmp = folder.join(format!(".vthumb-{}-{}.png", std::process::id(), thumb.len()));
    let _ = fs::remove_file(&tmp);
    let mut cmd = Command::new("ffmpeg");
    cmd.args(["-y", "-loglevel", "error", "-i"])
        .arg(&source)
        .args(["-frames:v", "1", "-vf", "scale='min(960,iw):-2':flags=lanczos"])
        .arg(&tmp)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if run_with_timeout(&mut cmd, CONVERT_TIMEOUT)
        && fs::symlink_metadata(&tmp).is_ok_and(|m| m.is_file() && m.len() > 0)
    {
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
        return fs::rename(&tmp, folder.join(thumb));
    }
    let _ = fs::remove_file(&tmp);
    Err(io::Error::other("ffmpeg could not extract a video poster frame"))
}

fn convert_heif(folder: &Path, name: &str, png: &str) -> io::Result<()> {
    let folder = fs::canonicalize(folder)?;
    let source = folder.join(name);
    let tmp = folder.join(format!(".heif-{}.png", std::process::id()));
    let attempts: [(&str, Vec<&str>); 2] =
        [("heif-dec", vec![]), ("ffmpeg", vec!["-y", "-loglevel", "error", "-i"])];
    for (tool, args) in attempts {
        let _ = fs::remove_file(&tmp);
        let mut cmd = Command::new(tool);
        cmd.args(args).arg(&source);
        if tool == "ffmpeg" {
            cmd.args(["-frames:v", "1"]);
        }
        cmd.arg(&tmp).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        if run_with_timeout(&mut cmd, CONVERT_TIMEOUT) && fs::symlink_metadata(&tmp).is_ok_and(|m| m.is_file() && m.len() > 0) {
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
            return fs::rename(&tmp, folder.join(png));
        }
    }
    let _ = fs::remove_file(&tmp);
    Err(io::Error::other("no HEIC converter could read the file"))
}

fn run_with_timeout(cmd: &mut Command, limit: Duration) -> bool {
    let Ok(mut child) = cmd.spawn() else { return false };
    let deadline = Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

fn decoder(input: impl BufRead + Seek + 'static) -> Result<Box<dyn ImageDecoder>, String> {
    let mut reader = ImageReader::new(input).with_guessed_format().map_err(|e| e.to_string())?;
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_SIDE_PX);
    limits.max_image_height = Some(MAX_SIDE_PX);
    limits.max_alloc = Some(MAX_DECODE_BYTES);
    reader.limits(limits);
    Ok(Box::new(reader.into_decoder().map_err(|e| e.to_string())?))
}

/// Upright size of a picture (or a video's cached poster thumbnail), from its header only.
pub fn picture_size(folder: &Path, name: &str) -> Option<(u32, u32)> {
    // HEIC / video files without an existing sidecar PNG have no size yet; do not spawn converters here.
    let file = if is_video_name(name) {
        open_inside(folder, &video_thumb_name(name)).ok()?
    } else if is_heif_name(name) {
        let stem = name.rsplit_once('.').map_or(name, |(s, _)| s);
        open_inside(folder, &format!("{stem}.png")).ok()?
    } else {
        open_inside(folder, name).ok()?
    };
    catch_unwind(AssertUnwindSafe(|| {
        let mut d = decoder(BufReader::new(file)).ok()?;
        let (w, h) = d.dimensions();
        let turned = matches!(
            d.orientation().unwrap_or(Orientation::NoTransforms),
            Orientation::Rotate90 | Orientation::Rotate270 | Orientation::Rotate90FlipH | Orientation::Rotate270FlipH
        );
        Some(if turned { (h, w) } else { (w, h) })
    }))
    .ok()
    .flatten()
}

/// Whether `folder/name` can be opened as a picture, video, audio, or other attachment.
pub fn is_available(folder: &Path, name: &str) -> bool {
    let limit = if is_video_name(name) {
        MAX_VIDEO_FILE_BYTES
    } else if is_audio_name(name) {
        MAX_AUDIO_FILE_BYTES
    } else {
        MAX_FILE_BYTES
    };
    open_inside_with_limit(folder, name, limit).is_ok()
}

/// Validate and resolve a regular attachment file inside `folder` (rejects symlinks & traversal).
pub fn safe_attachment_path(folder: &Path, name: &str) -> Option<PathBuf> {
    let limit = if is_video_name(name) {
        MAX_VIDEO_FILE_BYTES
    } else if is_audio_name(name) {
        MAX_AUDIO_FILE_BYTES
    } else {
        MAX_FILE_BYTES
    };
    open_inside_with_limit(folder, name, limit).ok()?;
    fs::canonicalize(folder).ok().map(|dir| dir.join(name))
}

/// Decode and crop a picture so that it fills `w` × `h` pixels.
fn load_filled(folder: &Path, name: &str, w: u32, h: u32) -> Result<RgbaImage, String> {
    let file = open_picture(folder, name).map_err(|e| e.to_string())?;
    let mut d = decoder(BufReader::new(file))?;
    let orientation = d.orientation().unwrap_or(Orientation::NoTransforms);
    let mut img = DynamicImage::from_decoder(d).map_err(|e| e.to_string())?;
    img.apply_orientation(orientation);
    let (iw, ih) = (img.width().max(1), img.height().max(1));
    let scale = (w as f32 / iw as f32).max(h as f32 / ih as f32);
    let (cw, ch) = (
        ((w as f32 / scale).round() as u32).clamp(1, iw),
        ((h as f32 / scale).round() as u32).clamp(1, ih),
    );
    let cropped = img.crop_imm((iw - cw) / 2, (ih - ch) / 2, cw, ch);
    drop(img);
    // A fast box reduction first keeps large photos cheap; the filter then makes the final size.
    let reduced = if cw > w * 3 && ch > h * 3 { cropped.thumbnail_exact(w * 2, h * 2) } else { cropped };
    Ok(imageops::resize(&reduced.to_rgba8(), w, h, FilterType::CatmullRom))
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    source: EnclImageSource,
    name: String,
    w: u32,
    h: u32,
    /// Only for turned pictures, whose corners are part of the texture.
    radius: u32,
    rotation_centideg: i32,
}

struct Loaded {
    size_px: (u32, u32),
    rgba: Vec<u8>,
}

fn load(dirs: &MediaDirs, key: &Key) -> Result<Loaded, String> {
    let img = load_filled(dirs.folder(key.source), &key.name, key.w, key.h)?;
    if key.rotation_centideg == 0 {
        return Ok(Loaded { size_px: (key.w, key.h), rgba: img.into_raw() });
    }
    let (w, h, rgba) = sprites::turned_picture_rgba(&img, key.rotation_centideg as f32 / 100.0, key.radius as f32 / 4.0);
    Ok(Loaded { size_px: (w, h), rgba })
}

enum State {
    Loading,
    Ready { image: ImageId, size_px: (u32, u32) },
    Failed,
}

struct Entry {
    state: State,
    bytes: usize,
    last_used: u64,
}

/// A picture ready to draw.
pub struct Picture {
    pub image: ImageId,
    /// Size of the texture in points at the drawn scale.
    pub size_pt: (f32, f32),
}

/// How a picture is drawn, in points.
#[derive(Clone, Copy)]
pub struct Placement {
    pub w: f32,
    pub h: f32,
    pub rotation_deg: f32,
    pub radius: f32,
}

pub struct MediaLibrary {
    dirs: MediaDirs,
    entries: HashMap<Key, Entry>,
    jobs: SyncSender<Key>,
    done: Receiver<(Key, Result<Loaded, String>)>,
    waker: Arc<Mutex<Option<Waker>>>,
    frame: u64,
}

impl MediaLibrary {
    pub fn new(dirs: MediaDirs) -> Result<Self, String> {
        let (jobs, todo) = sync_channel::<Key>(MAX_QUEUED);
        let (finished, done) = sync_channel(MAX_QUEUED);
        let waker: Arc<Mutex<Option<Waker>>> = Arc::default();
        let wake = Arc::clone(&waker);
        let worker_dirs = dirs.clone();
        thread::Builder::new()
            .name("picture-loader".into())
            .spawn(move || {
                while let Ok(key) = todo.recv() {
                    let result = catch_unwind(AssertUnwindSafe(|| load(&worker_dirs, &key)))
                        .unwrap_or_else(|_| Err("the decoder failed".into()));
                    if finished.send((key, result)).is_err() {
                        return;
                    }
                    if let Some(w) = wake.lock().ok().and_then(|g| g.clone()) {
                        w.wake();
                    }
                }
            })
            .map_err(|e| format!("cannot start the picture loader: {e}"))?;
        Ok(Self { dirs, entries: HashMap::new(), jobs, done, waker, frame: 0 })
    }

    /// Resolve a validated, non-symlink attachment file path inside its media folder.
    pub fn attachment_path(&self, source: EnclImageSource, name: &str) -> Option<PathBuf> {
        safe_attachment_path(self.dirs.folder(source), name)
    }

    pub fn set_waker(&self, waker: Option<Waker>) {
        if let Ok(mut g) = self.waker.lock() {
            *g = waker;
        }
    }

    /// Take over finished pictures. Call once before drawing a frame.
    pub fn begin_frame(&mut self, ctx: &mut Context) {
        self.frame += 1;
        loop {
            match self.done.try_recv() {
                Ok((key, result)) => {
                    let Some(entry) = self.entries.get_mut(&key) else { continue };
                    entry.state = match result {
                        Ok(p) => {
                            entry.bytes = p.rgba.len();
                            State::Ready { image: ctx.add_image(p.size_px.0, p.size_px.1, p.rgba), size_px: p.size_px }
                        }
                        // The reason may contain a path; it is of no use to the user either way.
                        Err(_) => State::Failed,
                    };
                }
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => return,
            }
        }
    }

    /// The picture, if it is loaded. Otherwise it is requested and appears in a later frame.
    pub fn picture(&mut self, source: EnclImageSource, name: &str, at: Placement, ppp: f32) -> Option<Picture> {
        if !(at.w >= 1.0 && at.h >= 1.0) {
            return None;
        }
        let scale = ppp.min(MAX_DRAWN_PX / at.w.max(at.h));
        let rotation_centideg = (at.rotation_deg * 100.0).round() as i32;
        let key = Key {
            source,
            name: name.to_owned(),
            w: (at.w * scale).round().max(1.0) as u32,
            h: (at.h * scale).round().max(1.0) as u32,
            radius: if rotation_centideg == 0 { 0 } else { (at.radius * scale * 4.0).round().max(0.0) as u32 },
            rotation_centideg,
        };
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.last_used = self.frame;
            return match entry.state {
                State::Ready { image, size_px } => {
                    Some(Picture { image, size_pt: (size_px.0 as f32 / scale, size_px.1 as f32 / scale) })
                }
                State::Loading | State::Failed => None,
            };
        }
        match self.jobs.try_send(key.clone()) {
            Ok(()) => {
                self.entries.insert(key, Entry { state: State::Loading, bytes: 0, last_used: self.frame });
            }
            // Asked again in the frame that the next finished picture causes.
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {}
        }
        None
    }

    /// Drop the least recently drawn pictures beyond the cache limits. Call after drawing a frame.
    pub fn end_frame(&mut self, ctx: &mut Context) {
        let mut bytes: usize = self.entries.values().map(|e| e.bytes).sum();
        let mut count = self.entries.len();
        if bytes <= MAX_CACHE_BYTES && count <= MAX_CACHE_ENTRIES {
            return;
        }
        let mut idle: Vec<(u64, Key)> = self
            .entries
            .iter()
            .filter(|(_, e)| e.last_used != self.frame && !matches!(e.state, State::Loading))
            .map(|(k, e)| (e.last_used, k.clone()))
            .collect();
        idle.sort_by_key(|(used, _)| *used);
        for (_, key) in idle {
            if bytes <= MAX_CACHE_BYTES && count <= MAX_CACHE_ENTRIES {
                break;
            }
            if let Some(e) = self.entries.remove(&key) {
                bytes -= e.bytes;
                count -= 1;
                if let State::Ready { image, .. } = e.state {
                    ctx.remove_image(image);
                }
            }
        }
    }

    /// Whether pictures asked for so far are still being loaded.
    pub fn is_loading(&self) -> bool {
        self.entries.values().any(|e| matches!(e.state, State::Loading))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{ImageFormat, Rgb, RgbImage};

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("enclave-media-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("attachments")).expect("dir");
        dir
    }

    /// Left half red, right half blue.
    fn sample(w: u32, h: u32) -> RgbImage {
        RgbImage::from_fn(w, h, |x, _| if x < w / 2 { Rgb([230, 20, 20]) } else { Rgb([20, 20, 230]) })
    }

    #[test]
    fn every_supported_format_is_decoded_and_cropped_to_fill() {
        let dir = temp_dir("formats");
        let folder = dir.join("attachments");
        for (name, format) in [
            ("a.png", ImageFormat::Png),
            ("a.jpg", ImageFormat::Jpeg),
            ("a.webp", ImageFormat::WebP),
            ("a.gif", ImageFormat::Gif),
            // The content decides, not the name.
            ("photo", ImageFormat::Jpeg),
        ] {
            sample(400, 200).save_with_format(folder.join(name), format).expect("write sample");
            assert_eq!(picture_size(&folder, name), Some((400, 200)), "{name}");
            let img = load_filled(&folder, name, 60, 90).expect(name);
            assert_eq!(img.dimensions(), (60, 90));
            let (l, r) = (img.get_pixel(8, 45), img.get_pixel(52, 45));
            assert!(l[0] > 180 && l[2] < 80, "{name}: {l:?}");
            assert!(r[2] > 180 && r[0] < 80, "{name}: {r:?}");
        }
        fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn nothing_outside_the_folder_is_read() {
        let dir = temp_dir("escape");
        let folder = dir.join("attachments");
        sample(8, 8).save(dir.join("secret.png")).expect("write");
        sample(8, 8).save(folder.join("ok.png")).expect("write");
        fs::create_dir(folder.join("sub.png")).expect("dir");
        sample(8, 8).save(folder.join("sub.png/inner.png")).expect("write");
        std::os::unix::fs::symlink(dir.join("secret.png"), folder.join("link.png")).expect("link");
        assert!(open_picture(&folder, "ok.png").is_ok());
        let absolute = dir.join("secret.png").to_string_lossy().into_owned();
        for bad in ["../secret.png", "..", ".", "", "sub.png", "sub.png/inner.png", "link.png", "gone.png", &absolute, "..\\secret.png"] {
            assert!(open_picture(&folder, bad).is_err(), "{bad:?}");
            assert!(picture_size(&folder, bad).is_none(), "{bad:?}");
            assert!(!is_available(&folder, bad), "{bad:?}");
        }
        fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn damaged_and_oversized_files_are_refused() {
        let dir = temp_dir("damaged");
        let folder = dir.join("attachments");
        fs::write(folder.join("text.png"), b"not a picture").expect("write");
        sample(300, 300).save(folder.join("cut.png")).expect("write");
        let bytes = fs::read(folder.join("cut.png")).expect("read");
        fs::write(folder.join("cut.png"), &bytes[..bytes.len() / 2]).expect("write");
        File::create(folder.join("huge.png")).and_then(|f| f.set_len(MAX_FILE_BYTES + 1)).expect("sparse file");
        for name in ["text.png", "cut.png", "huge.png"] {
            assert!(load_filled(&folder, name, 20, 20).is_err(), "{name}");
        }
        fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn heic_uses_the_png_next_to_it() {
        let dir = temp_dir("heic");
        let folder = dir.join("attachments");
        fs::write(folder.join("M_0_IMG_1.HEIC"), b"....ftypheic").expect("write");
        assert_eq!(picture_size(&folder, "M_0_IMG_1.HEIC"), None);
        sample(40, 30).save(folder.join("M_0_IMG_1.png")).expect("write");
        assert_eq!(picture_size(&folder, "M_0_IMG_1.HEIC"), Some((40, 30)));
        assert!(load_filled(&folder, "M_0_IMG_1.HEIC", 20, 20).is_ok());
        fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn audio_extensions_are_recognized_and_validated() {
        for name in [
            "voice.caf",
            "clip.CAF",
            "memo.m4a",
            "song.mp3",
            "msg.ogg",
            "msg.opus",
            "sample.wav",
            "legacy.amr",
            "track.aac",
        ] {
            assert!(is_audio_name(name), "expected audio: {name}");
        }
        for non_audio in ["photo.png", "movie.mov", "doc.pdf", "caf", "audio.", ""] {
            assert!(!is_audio_name(non_audio), "unexpected audio: {non_audio}");
        }

        let dir = temp_dir("audio");
        let folder = dir.join("attachments");
        fs::write(dir.join("secret.caf"), b"caff").expect("write secret");
        fs::write(folder.join("voice.caf"), b"caff").expect("write ok");
        std::os::unix::fs::symlink(dir.join("secret.caf"), folder.join("link.caf")).expect("symlink");

        assert!(is_available(&folder, "voice.caf"));
        let resolved = safe_attachment_path(&folder, "voice.caf").expect("safe path");
        assert!(resolved.ends_with("attachments/voice.caf"));
        assert!(!is_available(&folder, "../secret.caf"));
        assert!(!is_available(&folder, "link.caf"));
        assert!(safe_attachment_path(&folder, "../secret.caf").is_none());
        assert!(safe_attachment_path(&folder, "link.caf").is_none());
        fs::remove_dir_all(dir).expect("cleanup");
    }
}
