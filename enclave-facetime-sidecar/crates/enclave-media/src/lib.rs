//! Clean-room Linux media pipeline for Enclave on Apple Silicon.
//!
//! `enclave-media` avoids build-time C library linking so it cross-compiles
//! cleanly from `x86_64` hosts to `aarch64-unknown-linux-gnu` while unlocking
//! native M4 Max hardware at runtime:
//!
//! - [`voice_recorder`]: PipeWire/Pulse/FFmpeg mono 24 kHz voice message
//!   capture, live RMS + 36-bar waveform telemetry over `crossbeam-channel`,
//!   and Apple `.caf` Opus (`.m4a` AAC fallback) encoding with `0600` file
//!   permissions.
//! - [`audio_io`]: Full-duplex FaceTime audio over PipeWire with on-demand
//!   WebRTC AEC3 (`libspa-aec-webrtc`), runtime `dlopen` (`libloading`)
//!   `libfdk-aac.so.2` `AOT_ER_AAC_ELD` 24 kHz / 48 kHz codecs with graceful
//!   fallbacks, adaptive RTP jitter buffer, and monotonic playout clock.
//! - [`video_io`]: Lazy PipeWire `NV12` camera capture (targeting
//!   `aurora-camera-denoise` by default), Apple AVE V4L2 M2M H.264 hardware
//!   encoding with software fallback, Apple AVD VA-API H.264/HEVC hardware
//!   decoding with software fallback, 1-slot drop-oldest frame delivery, and
//!   NEON/portable `NV12 -> RGBA8` conversion.

pub mod audio_io;
pub(crate) mod process;
pub mod video_io;
pub mod voice_recorder;

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub use audio_io::{
    AudioCodec, AudioCodecBackend, AudioCodecId, AudioFrame, AudioJitterBuffer, AudioPlayoutClock,
    AudioProfile, EncodedAudioPacket, FdkAacCodec, FullDuplexAudio, FullDuplexAudioConfig,
    JitterBufferStats, JitterPop, PipeWireAecSession,
};
pub use video_io::{
    CameraCapture, CameraCaptureConfig, ColorMatrix, ColorRange, EncodedVideoFrame,
    LatestFrameReceiver, LatestFrameSender, VideoCodec, VideoDecoder, VideoDecoderBackend,
    VideoDecoderConfig, VideoEncoder, VideoEncoderBackend, VideoEncoderConfig, VideoFrameNv12,
    VideoFrameRgba, latest_frame_channel, nv12_to_rgba, nv12_to_rgba_into,
};
pub use voice_recorder::{
    CaptureBackend, VOICE_CAF_MIME, VOICE_CAF_UTI, VOICE_CHANNELS, VOICE_M4A_MIME,
    VOICE_SAMPLE_RATE, VoiceFormat, VoiceMeterUpdate, VoiceRecorder, VoiceRecorderConfig,
    VoiceRecording, WAVEFORM_BARS, WaveformAccumulator, compute_rms_i16, encode_pcm_i16_to_caf,
    rms_to_display_level,
};

/// Unified error type returned by `enclave-media` operations.
#[derive(Debug)]
pub enum MediaError {
    /// Underlying filesystem or process I/O failure.
    Io(io::Error),
    /// A required runtime binary or shared library was not found.
    MissingTool(String),
    /// A codec or hardware pipeline returned an error.
    Codec(String),
    /// Invalid buffer geometry, format, or caller configuration.
    InvalidArgument(String),
    /// Operation was called in an invalid lifecycle state.
    InvalidState(String),
    /// Subprocess exited unexpectedly or failed during processing.
    ProcessFailed(String),
}

impl fmt::Display for MediaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::MissingTool(msg) => write!(f, "missing media tool or library: {msg}"),
            Self::Codec(msg) => write!(f, "codec error: {msg}"),
            Self::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
            Self::InvalidState(msg) => write!(f, "invalid state: {msg}"),
            Self::ProcessFailed(msg) => write!(f, "media process failed: {msg}"),
        }
    }
}

impl std::error::Error for MediaError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for MediaError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Convenience result alias for `enclave-media`.
pub type Result<T> = std::result::Result<T, MediaError>;

/// Read-only runtime capability probe result.
///
/// [`MediaCapabilities::probe`] inspects `$PATH`, dynamic library presence,
/// and read-only device/sysfs nodes without opening any camera, microphone,
/// or speaker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaCapabilities {
    pub pw_record: Option<PathBuf>,
    pub pw_cat: Option<PathBuf>,
    pub pw_cli: Option<PathBuf>,
    pub parecord: Option<PathBuf>,
    pub pipewire: Option<PathBuf>,
    pub ffmpeg: Option<PathBuf>,
    pub gst_launch: Option<PathBuf>,
    pub libfdk_aac: bool,
    pub spa_aec_webrtc: Option<PathBuf>,
    pub apple_avd_device: Option<PathBuf>,
    pub apple_ave_device: Option<PathBuf>,
    pub vaapi_render_node: Option<PathBuf>,
}

impl MediaCapabilities {
    /// Performs a fast, read-only runtime probe for Enclave media backends.
    ///
    /// Never opens a camera, microphone, or playback stream.
    pub fn probe() -> Self {
        let pw_record = process::find_binary("pw-record");
        let pw_cat = process::find_binary("pw-cat");
        let pw_cli = process::find_binary("pw-cli");
        let parecord = process::find_binary("parecord");
        let pipewire = process::find_binary("pipewire");
        let ffmpeg = process::find_binary("ffmpeg");
        let gst_launch = process::find_binary("gst-launch-1.0");
        let libfdk_aac = audio_io::probe_libfdk_aac();
        let spa_aec_webrtc = probe_spa_aec_webrtc();
        let apple_avd_device = probe_v4l2_device(&["avd", "apple-avd"], "/dev/video16");
        let apple_ave_device = probe_v4l2_device(&["ave", "apple-ave"], "/dev/video17");
        let vaapi_render_node = probe_existing_path("/dev/dri/renderD128");

        Self {
            pw_record,
            pw_cat,
            pw_cli,
            parecord,
            pipewire,
            ffmpeg,
            gst_launch,
            libfdk_aac,
            spa_aec_webrtc,
            apple_avd_device,
            apple_ave_device,
            vaapi_render_node,
        }
    }

    /// Returns the preferred voice-message capture backend available on this host.
    pub fn preferred_voice_backend(&self) -> Option<CaptureBackend> {
        if self.pw_record.is_some() {
            Some(CaptureBackend::PwRecord)
        } else if self.parecord.is_some() {
            Some(CaptureBackend::PaRecord)
        } else if self.ffmpeg.is_some() {
            Some(CaptureBackend::Ffmpeg)
        } else {
            None
        }
    }

    /// Returns `true` if PipeWire WebRTC AEC3 can be launched on demand.
    pub fn has_pipewire_aec3(&self) -> bool {
        self.spa_aec_webrtc.is_some() && (self.pipewire.is_some() || self.pw_cli.is_some())
    }

    /// Returns `true` if Apple AVE hardware video encode node was detected.
    pub fn has_apple_ave(&self) -> bool {
        self.apple_ave_device.is_some()
    }

    /// Returns `true` if Apple AVD hardware video decode node or VA-API render node was detected.
    pub fn has_apple_avd(&self) -> bool {
        self.apple_avd_device.is_some() && self.vaapi_render_node.is_some()
    }
}

fn probe_existing_path(path: &str) -> Option<PathBuf> {
    let p = Path::new(path);
    p.exists().then(|| p.to_path_buf())
}

fn probe_spa_aec_webrtc() -> Option<PathBuf> {
    const CANDIDATES: &[&str] = &[
        "/usr/lib/spa-0.2/aec/libspa-aec-webrtc.so",
        "/usr/lib64/spa-0.2/aec/libspa-aec-webrtc.so",
        "/usr/lib/aarch64-linux-gnu/spa-0.2/aec/libspa-aec-webrtc.so",
        "/usr/lib/x86_64-linux-gnu/spa-0.2/aec/libspa-aec-webrtc.so",
    ];
    CANDIDATES
        .iter()
        .map(Path::new)
        .find(|p| p.is_file())
        .map(Path::to_path_buf)
}

/// Checks sysfs `/sys/class/video4linux/video*/name` first (read-only),
/// falling back to the canonical Apple Silicon node path if present.
fn probe_v4l2_device(needles: &[&str], canonical_dev: &str) -> Option<PathBuf> {
    if let Ok(entries) = fs::read_dir("/sys/class/video4linux") {
        let mut names: Vec<PathBuf> = entries
            .filter_map(|entry| entry.ok().map(|e| e.path()))
            .collect();
        names.sort();
        for dir in names {
            let Ok(raw) = fs::read_to_string(dir.join("name")) else {
                continue;
            };
            let lower = raw.trim().to_ascii_lowercase();
            if needles.iter().any(|needle| lower.contains(needle))
                && let Some(file_name) = dir.file_name()
            {
                let dev = PathBuf::from("/dev").join(file_name);
                if dev.exists() {
                    return Some(dev);
                }
            }
        }
    }

    let fallback = Path::new(canonical_dev);
    fallback.exists().then(|| fallback.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capabilities_probe_is_read_only_and_succeeds() {
        let caps = MediaCapabilities::probe();
        // Verify probe completes without opening hardware and agrees with PATH.
        assert_eq!(caps.ffmpeg.is_some(), process::find_binary("ffmpeg").is_some());
        assert_eq!(
            caps.pw_record.is_some(),
            process::find_binary("pw-record").is_some()
        );
    }
}
