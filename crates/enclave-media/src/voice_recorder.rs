//! Voice-message recorder for the Enclave composer.
//!
//! Captures mono 24 kHz `s16le` PCM on a background thread via `pw-record`,
//! `parecord`, or `ffmpeg`, pushes live RMS + scrolling 36-bar waveform updates
//! over `crossbeam-channel`, and encodes on stop into Apple `.caf` Opus (with
//! `.m4a` AAC fallback) using `0600` file permissions.

use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crossbeam_channel::{Receiver, Sender, bounded};

use crate::process::{
    ManagedChild, create_private_file, default_scratch_dir, enforce_private_file_mode,
    ensure_private_dir, find_binary, unique_temp_path,
};
use crate::{MediaError, Result};

/// Apple iMessage voice-note sample rate (24 kHz mono Opus in CAF).
pub const VOICE_SAMPLE_RATE: u32 = 24_000;
/// Voice-message channel count (mono).
pub const VOICE_CHANNELS: u16 = 1;
/// Number of waveform bars rendered by the composer and message bubbles.
pub const WAVEFORM_BARS: usize = 36;
/// MIME type for Apple `.caf` voice messages.
pub const VOICE_CAF_MIME: &str = "audio/x-caf";
/// Apple Uniform Type Identifier for `.caf` voice messages.
pub const VOICE_CAF_UTI: &str = "com.apple.coreaudio-format";
/// Fallback MIME type when `.m4a` AAC encoding is used.
pub const VOICE_M4A_MIME: &str = "audio/mp4";
/// Fallback UTI when `.m4a` AAC encoding is used.
pub const VOICE_M4A_UTI: &str = "public.mpeg-4-audio";

/// 20 ms chunk at 24 kHz mono = 480 samples (960 bytes).
const CHUNK_SAMPLES: usize = 480;
const CHUNK_BYTES: usize = CHUNK_SAMPLES * 2;
/// Maximum stored per-chunk level samples in history (at 50 Hz = 20 minutes).
const MAX_HISTORY_CHUNKS: usize = 60_000;

/// Subprocess backend used for live microphone capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureBackend {
    PwRecord,
    PaRecord,
    Ffmpeg,
}

/// Output container/codec format produced by [`VoiceRecorder::stop_and_encode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoiceFormat {
    /// Apple Core Audio Format containing 24 kHz mono Opus (primary).
    CafOpus,
    /// MPEG-4 Audio containing 24 kHz mono AAC (fallback if `libopus`/CAF unavailable).
    M4aAac,
}

impl VoiceFormat {
    pub const fn extension(self) -> &'static str {
        match self {
            Self::CafOpus => "caf",
            Self::M4aAac => "m4a",
        }
    }

    pub const fn mime_type(self) -> &'static str {
        match self {
            Self::CafOpus => VOICE_CAF_MIME,
            Self::M4aAac => VOICE_M4A_MIME,
        }
    }

    pub const fn uti(self) -> &'static str {
        match self {
            Self::CafOpus => VOICE_CAF_UTI,
            Self::M4aAac => VOICE_M4A_UTI,
        }
    }
}

/// Configuration for [`VoiceRecorder`].
#[derive(Debug, Clone)]
pub struct VoiceRecorderConfig {
    /// Sample rate in Hz (default [`VOICE_SAMPLE_RATE`] = 24,000).
    pub sample_rate: u32,
    /// Optional explicit PipeWire/Pulse target node name.
    pub target_source: Option<String>,
    /// Optional backend override; when `None`, auto-selects `pw-record` -> `parecord` -> `ffmpeg`.
    pub backend: Option<CaptureBackend>,
    /// Directory for transient PCM spool and encoded output files.
    pub output_dir: Option<PathBuf>,
    /// Opus target bitrate in bits per second (default 24,000).
    pub opus_bitrate_bps: u32,
}

impl Default for VoiceRecorderConfig {
    fn default() -> Self {
        Self {
            sample_rate: VOICE_SAMPLE_RATE,
            target_source: None,
            backend: None,
            output_dir: None,
            opus_bitrate_bps: 24_000,
        }
    }
}

/// Real-time telemetry pushed to the composer UI while recording.
#[derive(Debug, Clone)]
pub struct VoiceMeterUpdate {
    /// Normalized linear RMS of the latest audio chunk (`0.0..=1.0`).
    pub rms: f32,
    /// Perceptually scaled display level (`0.0..=1.0`).
    pub level: f32,
    /// Scrolling 36-bar live waveform (newest bar at index 35).
    pub waveform: [f32; WAVEFORM_BARS],
    /// Elapsed recording duration based on captured PCM samples.
    pub elapsed: Duration,
    /// Total mono samples captured so far.
    pub sample_count: u64,
}

/// Final encoded voice message ready for `imsg::Messenger::send_audio_message`.
#[derive(Debug, Clone)]
pub struct VoiceRecording {
    pub path: PathBuf,
    pub format: VoiceFormat,
    pub mime_type: &'static str,
    pub uti: &'static str,
    pub duration: Duration,
    pub sample_rate: u32,
    /// 36 normalized `0.0..=1.0` waveform peaks across the whole recording.
    pub peaks: Vec<f32>,
    pub bytes: usize,
}

/// Computes exact normalized linear RMS (`0.0..=1.0`) for signed 16-bit PCM.
pub fn compute_rms_i16(samples: &[i16]) -> f32 {
    if samples.is_empty() {
        return 0.0;
    }
    // Accumulate exact integer squares in 4096-sample u64 blocks (max 4096 * 32768^2 = 2^42 < u64::MAX)
    // and fold into u128 so any slice length is overflow-free and avoids per-sample float division.
    let mut total_sq: u128 = 0;
    for chunk in samples.chunks(4096) {
        let mut block_sq: u64 = 0;
        for &s in chunk {
            let v = i64::from(s);
            block_sq += (v * v) as u64;
        }
        total_sq += u128::from(block_sq);
    }
    const SCALE_SQ: f64 = 32768.0 * 32768.0;
    let rms = ((total_sq as f64) / (samples.len() as f64 * SCALE_SQ)).sqrt();
    (rms as f32).clamp(0.0, 1.0)
}

/// Maps linear RMS (`0.0..=1.0`) into a perceptual `0.0..=1.0` bar height.
///
/// Uses a -54 dBFS noise floor and -6 dBFS full-bar ceiling so quiet speech
/// stays legible without clipping loud consonants prematurely.
pub fn rms_to_display_level(rms: f32) -> f32 {
    if !rms.is_finite() || rms <= 1e-6 {
        return 0.0;
    }
    let db = 20.0 * rms.min(1.0).log10();
    const MIN_DB: f32 = -54.0;
    const MAX_DB: f32 = -6.0;
    ((db - MIN_DB) / (MAX_DB - MIN_DB)).clamp(0.0, 1.0)
}

/// Live RMS and 36-bar waveform accumulator.
///
/// Maintains both a scrolling 36-bar real-time window for the recording UI and
/// a full-recording history that resamples cleanly into 36 peaks on finish.
#[derive(Debug, Clone)]
pub struct WaveformAccumulator {
    sample_rate: u32,
    scrolling: [f32; WAVEFORM_BARS],
    scroll_head: usize,
    history: Vec<f32>,
    sample_count: u64,
    last_rms: f32,
    last_level: f32,
}

impl WaveformAccumulator {
    pub fn new(sample_rate: u32) -> Self {
        Self {
            sample_rate: sample_rate.max(1),
            scrolling: [0.0; WAVEFORM_BARS],
            scroll_head: 0,
            history: Vec::with_capacity(256),
            sample_count: 0,
            last_rms: 0.0,
            last_level: 0.0,
        }
    }

    /// Pushes a chunk of mono `i16` samples and returns an updated telemetry snapshot.
    pub fn push_samples(&mut self, samples: &[i16]) -> VoiceMeterUpdate {
        let rms = compute_rms_i16(samples);
        let level = rms_to_display_level(rms);
        self.sample_count = self.sample_count.saturating_add(samples.len() as u64);
        self.last_rms = rms;
        self.last_level = level;

        self.scrolling[self.scroll_head] = level;
        self.scroll_head = (self.scroll_head + 1) % WAVEFORM_BARS;

        if self.history.len() < MAX_HISTORY_CHUNKS {
            self.history.push(level);
        } else if let Some(last) = self.history.last_mut() {
            *last = last.max(level);
        }

        VoiceMeterUpdate {
            rms,
            level,
            waveform: self.live_bars(),
            elapsed: self.elapsed(),
            sample_count: self.sample_count,
        }
    }

    /// Returns the current scrolling 36-bar live window (oldest at 0, newest at 35).
    pub fn live_bars(&self) -> [f32; WAVEFORM_BARS] {
        let mut out = [0.0f32; WAVEFORM_BARS];
        let head = self.scroll_head;
        let tail_len = WAVEFORM_BARS - head;
        for (dst, &src) in out[..tail_len].iter_mut().zip(&self.scrolling[head..]) {
            *dst = src.clamp(0.0, 1.0);
        }
        for (dst, &src) in out[tail_len..].iter_mut().zip(&self.scrolling[..head]) {
            *dst = src.clamp(0.0, 1.0);
        }
        out
    }

    /// Returns the elapsed duration derived from captured PCM sample count.
    pub fn elapsed(&self) -> Duration {
        let sr = u64::from(self.sample_rate);
        let secs = self.sample_count / sr;
        let rem = self.sample_count % sr;
        let nanos = ((u128::from(rem) * 1_000_000_000) / u128::from(sr)) as u32;
        Duration::new(secs, nanos)
    }

    pub fn sample_count(&self) -> u64 {
        self.sample_count
    }

    pub fn last_rms(&self) -> f32 {
        self.last_rms
    }

    /// Resamples the entire captured recording into exactly [`WAVEFORM_BARS`] (36)
    /// normalized `0.0..=1.0` peak bars for the sent voice-message bubble.
    pub fn finalize_peaks(&self) -> Vec<f32> {
        if self.history.is_empty() {
            return vec![0.0; WAVEFORM_BARS];
        }
        let n = self.history.len();
        let mut out = Vec::with_capacity(WAVEFORM_BARS);
        for bar in 0..WAVEFORM_BARS {
            let start = (bar * n) / WAVEFORM_BARS;
            let end = (((bar + 1) * n) / WAVEFORM_BARS).max(start + 1).min(n);
            let peak = self.history[start..end]
                .iter()
                .copied()
                .fold(0.0f32, f32::max);
            out.push(peak.clamp(0.0, 1.0));
        }
        out
    }
}

struct CaptureOutcome {
    accumulator: WaveformAccumulator,
    io_error: Option<String>,
}

/// Live voice-message recorder with RAII child-process and temp-file cleanup.
pub struct VoiceRecorder {
    config: VoiceRecorderConfig,
    backend: CaptureBackend,
    pcm_path: PathBuf,
    output_dir: PathBuf,
    child: Arc<Mutex<Option<ManagedChild>>>,
    stop_flag: Arc<AtomicBool>,
    cancel_flag: Arc<AtomicBool>,
    reader_thread: Option<JoinHandle<CaptureOutcome>>,
    meter_rx: Receiver<VoiceMeterUpdate>,
    finished: bool,
}

impl VoiceRecorder {
    /// Starts live microphone recording using the configured or auto-detected backend.
    pub fn start(config: VoiceRecorderConfig) -> Result<Self> {
        if config.sample_rate == 0 {
            return Err(MediaError::InvalidArgument(
                "sample_rate must be non-zero".into(),
            ));
        }
        let backend = select_capture_backend(config.backend)?;
        let cmd = build_capture_command(backend, &config)?;
        Self::start_with_command(config, backend, cmd)
    }

    /// Internal/testable constructor that spawns a caller-supplied PCM-producing command.
    pub(crate) fn start_with_command(
        config: VoiceRecorderConfig,
        backend: CaptureBackend,
        mut cmd: Command,
    ) -> Result<Self> {
        let output_dir = match &config.output_dir {
            Some(dir) => {
                ensure_private_dir(dir)?;
                dir.clone()
            }
            None => default_scratch_dir(),
        };
        let pcm_path = unique_temp_path(&output_dir, "voice-spool", "pcm");
        let pcm_file = create_private_file(&pcm_path)?;

        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let mut managed = match ManagedChild::spawn(cmd, format!("voice-capture-{backend:?}")) {
            Ok(child) => child,
            Err(err) => {
                let _ = fs::remove_file(&pcm_path);
                return Err(MediaError::Io(err));
            }
        };

        let Some(stdout) = managed.take_stdout() else {
            managed.kill_and_reap();
            let _ = fs::remove_file(&pcm_path);
            return Err(MediaError::ProcessFailed(
                "capture subprocess stdout pipe unavailable".into(),
            ));
        };

        let (meter_tx, meter_rx) = bounded::<VoiceMeterUpdate>(16);
        let stop_flag = Arc::new(AtomicBool::new(false));
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop_flag);
        let cancel_clone = Arc::clone(&cancel_flag);
        let sample_rate = config.sample_rate;

        let reader_thread = thread::Builder::new()
            .name("enclave-voice-rec".into())
            .spawn(move || {
                capture_loop(
                    stdout,
                    pcm_file,
                    sample_rate,
                    stop_clone,
                    cancel_clone,
                    meter_tx,
                )
            })
            .map_err(|err| {
                managed.kill_and_reap();
                let _ = fs::remove_file(&pcm_path);
                MediaError::Io(err)
            })?;

        Ok(Self {
            config,
            backend,
            pcm_path,
            output_dir,
            child: Arc::new(Mutex::new(Some(managed))),
            stop_flag,
            cancel_flag,
            reader_thread: Some(reader_thread),
            meter_rx,
            finished: false,
        })
    }

    /// Returns the capture backend currently in use.
    pub fn backend(&self) -> CaptureBackend {
        self.backend
    }

    /// Returns a receiver yielding real-time RMS + 36-bar waveform updates.
    pub fn meter_receiver(&self) -> &Receiver<VoiceMeterUpdate> {
        &self.meter_rx
    }

    /// Stops recording cleanly and encodes the captured PCM into `.caf` Opus
    /// (with `.m4a` AAC fallback) using `0600` file permissions.
    pub fn stop_and_encode(mut self) -> Result<VoiceRecording> {
        self.finished = true;
        self.stop_flag.store(true, Ordering::Release);

        // Gently stop capture process so it flushes its final PCM chunk.
        if let Ok(mut guard) = self.child.lock()
            && let Some(child) = guard.as_mut()
        {
            child.stop_graceful(true, Duration::from_millis(250));
        }

        let outcome = self.join_reader_thread();
        // Ensure child is completely gone.
        if let Ok(mut guard) = self.child.lock()
            && let Some(mut child) = guard.take()
        {
            child.kill_and_reap();
        }

        let result = (|| {
            if let Some(err) = outcome.io_error {
                return Err(MediaError::ProcessFailed(err));
            }
            if outcome.accumulator.sample_count() == 0 {
                return Err(MediaError::ProcessFailed(
                    "no audio samples captured before stop".into(),
                ));
            }

            let out_base = unique_temp_path(&self.output_dir, "voice-message", "caf");
            let (final_path, format) = encode_pcm_file_to_voice_message(
                &self.pcm_path,
                &out_base,
                self.config.sample_rate,
                self.config.opus_bitrate_bps,
            )?;

            let bytes = fs::metadata(&final_path)?.len() as usize;
            Ok(VoiceRecording {
                path: final_path,
                format,
                mime_type: format.mime_type(),
                uti: format.uti(),
                duration: outcome.accumulator.elapsed(),
                sample_rate: self.config.sample_rate,
                peaks: outcome.accumulator.finalize_peaks(),
                bytes,
            })
        })();

        let _ = fs::remove_file(&self.pcm_path);
        result
    }

    /// Cancels recording, immediately kills & reaps the capture process, and
    /// deletes the temporary PCM spool file.
    pub fn cancel(mut self) {
        self.finished = true;
        self.cleanup_immediately();
    }

    fn join_reader_thread(&mut self) -> CaptureOutcome {
        if let Some(handle) = self.reader_thread.take() {
            match handle.join() {
                Ok(outcome) => outcome,
                Err(_) => CaptureOutcome {
                    accumulator: WaveformAccumulator::new(self.config.sample_rate),
                    io_error: Some("voice capture thread panicked".into()),
                },
            }
        } else {
            CaptureOutcome {
                accumulator: WaveformAccumulator::new(self.config.sample_rate),
                io_error: None,
            }
        }
    }

    fn cleanup_immediately(&mut self) {
        self.cancel_flag.store(true, Ordering::Release);
        self.stop_flag.store(true, Ordering::Release);
        if let Ok(mut guard) = self.child.lock()
            && let Some(mut child) = guard.take()
        {
            child.kill_and_reap();
        }
        let _ = self.join_reader_thread();
        let _ = fs::remove_file(&self.pcm_path);
    }
}

impl Drop for VoiceRecorder {
    fn drop(&mut self) {
        if !self.finished {
            self.cleanup_immediately();
        }
    }
}

fn select_capture_backend(preferred: Option<CaptureBackend>) -> Result<CaptureBackend> {
    if let Some(backend) = preferred {
        let bin = match backend {
            CaptureBackend::PwRecord => "pw-record",
            CaptureBackend::PaRecord => "parecord",
            CaptureBackend::Ffmpeg => "ffmpeg",
        };
        if find_binary(bin).is_some() {
            return Ok(backend);
        }
        return Err(MediaError::MissingTool(format!(
            "requested capture backend binary `{bin}` not found in PATH"
        )));
    }

    if find_binary("pw-record").is_some() {
        Ok(CaptureBackend::PwRecord)
    } else if find_binary("parecord").is_some() {
        Ok(CaptureBackend::PaRecord)
    } else if find_binary("ffmpeg").is_some() {
        Ok(CaptureBackend::Ffmpeg)
    } else {
        Err(MediaError::MissingTool(
            "none of pw-record, parecord, or ffmpeg found in PATH".into(),
        ))
    }
}

fn build_capture_command(backend: CaptureBackend, config: &VoiceRecorderConfig) -> Result<Command> {
    let sr = config.sample_rate.to_string();
    let mut cmd = match backend {
        CaptureBackend::PwRecord => {
            let mut c = Command::new("pw-record");
            c.args([
                "--rate",
                &sr,
                "--channels",
                "1",
                "--format",
                "s16",
                "--latency",
                "20ms",
                "--media-category",
                "Capture",
                "--media-role",
                "Communication",
                "--raw",
            ]);
            if let Some(target) = &config.target_source {
                c.args(["--target", target]);
            }
            c.arg("-");
            c
        }
        CaptureBackend::PaRecord => {
            let mut c = Command::new("parecord");
            c.args([
                &format!("--rate={sr}"),
                "--channels=1",
                "--format=s16le",
                "--raw",
                "--latency-msec=20",
            ]);
            if let Some(target) = &config.target_source {
                c.arg(format!("--device={target}"));
            }
            c
        }
        CaptureBackend::Ffmpeg => {
            let mut c = Command::new("ffmpeg");
            let input = config.target_source.as_deref().unwrap_or("default");
            c.args([
                "-hide_banner",
                "-loglevel",
                "error",
                "-f",
                "pulse",
                "-i",
                input,
                "-ar",
                &sr,
                "-ac",
                "1",
                "-f",
                "s16le",
                "pipe:1",
            ]);
            c
        }
    };
    cmd.stdout(Stdio::piped()).stderr(Stdio::null());
    Ok(cmd)
}

fn decode_le_i16_chunk(bytes: &[u8], dst: &mut [i16]) {
    for (out, &pair) in dst.iter_mut().zip(bytes.as_chunks::<2>().0.iter()) {
        *out = i16::from_le_bytes(pair);
    }
}

fn capture_loop(
    mut stdout: impl Read,
    pcm_file: File,
    sample_rate: u32,
    stop_flag: Arc<AtomicBool>,
    cancel_flag: Arc<AtomicBool>,
    meter_tx: Sender<VoiceMeterUpdate>,
) -> CaptureOutcome {
    const STOP_DRAIN_CAP: Duration = Duration::from_millis(500);

    let mut writer = BufWriter::new(pcm_file);
    let mut accumulator = WaveformAccumulator::new(sample_rate);
    let mut buf = [0u8; CHUNK_BYTES];
    let mut pending = Vec::<u8>::with_capacity(CHUNK_BYTES * 2);
    let mut samples = [0i16; CHUNK_SAMPLES];
    let mut io_error = None;
    let mut stop_seen_at: Option<Instant> = None;

    loop {
        if cancel_flag.load(Ordering::Acquire) {
            break;
        }
        match stdout.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if cancel_flag.load(Ordering::Acquire) {
                    break;
                }
                if let Err(err) = writer.write_all(&buf[..n]) {
                    io_error = Some(format!("failed writing PCM spool: {err}"));
                    break;
                }
                if pending.is_empty() && n == CHUNK_BYTES {
                    // Fast path: full chunk aligned directly in read buffer (no staging copy).
                    decode_le_i16_chunk(&buf[..CHUNK_BYTES], &mut samples);
                    let update = accumulator.push_samples(&samples);
                    let _ = meter_tx.try_send(update);
                } else {
                    pending.extend_from_slice(&buf[..n]);
                    let mut consumed = 0usize;
                    while pending.len() - consumed >= CHUNK_BYTES {
                        decode_le_i16_chunk(
                            &pending[consumed..consumed + CHUNK_BYTES],
                            &mut samples,
                        );
                        consumed += CHUNK_BYTES;
                        let update = accumulator.push_samples(&samples);
                        // Non-blocking publish so UI stalls never backpressure audio capture.
                        let _ = meter_tx.try_send(update);
                    }
                    if consumed > 0 {
                        pending.drain(..consumed);
                    }
                }
                if stop_flag.load(Ordering::Acquire) {
                    let first = *stop_seen_at.get_or_insert_with(Instant::now);
                    if first.elapsed() >= STOP_DRAIN_CAP {
                        break;
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                if !stop_flag.load(Ordering::Acquire) {
                    io_error = Some(format!("capture pipe read error: {err}"));
                }
                break;
            }
        }
    }

    if !cancel_flag.load(Ordering::Acquire) {
        // Flush any remaining partial even-byte PCM tail into the accumulator.
        let even_len = pending.len() & !1;
        if even_len > 0 {
            let sample_count = (even_len / 2).min(CHUNK_SAMPLES);
            decode_le_i16_chunk(&pending[..sample_count * 2], &mut samples[..sample_count]);
            let update = accumulator.push_samples(&samples[..sample_count]);
            let _ = meter_tx.try_send(update);
        }

        if let Err(err) = writer.flush()
            && io_error.is_none()
        {
            io_error = Some(format!("failed flushing PCM spool: {err}"));
        }
    }

    CaptureOutcome {
        accumulator,
        io_error,
    }
}

/// Encodes an in-memory mono `i16` PCM buffer to an Apple `.caf` Opus file
/// (or `.m4a` AAC fallback) with `0600` file permissions.
pub fn encode_pcm_i16_to_caf(
    pcm: &[i16],
    sample_rate: u32,
    output_path: &Path,
) -> Result<(PathBuf, VoiceFormat)> {
    if pcm.is_empty() {
        return Err(MediaError::InvalidArgument(
            "PCM buffer must not be empty".into(),
        ));
    }
    if sample_rate == 0 {
        return Err(MediaError::InvalidArgument(
            "sample_rate must be non-zero".into(),
        ));
    }
    let dir = output_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(default_scratch_dir);
    ensure_private_dir(&dir)?;

    let pcm_path = unique_temp_path(&dir, "voice-mem", "pcm");
    {
        let mut f = BufWriter::new(create_private_file(&pcm_path)?);
        let mut chunk_bytes = [0u8; 4096];
        for chunk in pcm.chunks(2048) {
            for (dst, &sample) in chunk_bytes.as_chunks_mut::<2>().0.iter_mut().zip(chunk.iter()) {
                *dst = sample.to_le_bytes();
            }
            f.write_all(&chunk_bytes[..chunk.len() * 2])?;
        }
        f.flush()?;
    }

    let result = encode_pcm_file_to_voice_message(&pcm_path, output_path, sample_rate, 24_000);
    let _ = fs::remove_file(&pcm_path);
    result
}

/// Encodes a raw `s16le` mono PCM file into `.caf` Opus, falling back to `.m4a` AAC
/// while sharing a single total wall-clock budget ([`FFMPEG_ENCODE_TIMEOUT`]).
fn encode_pcm_file_to_voice_message(
    pcm_path: &Path,
    preferred_caf_path: &Path,
    sample_rate: u32,
    opus_bitrate_bps: u32,
) -> Result<(PathBuf, VoiceFormat)> {
    if find_binary("ffmpeg").is_none() {
        return Err(MediaError::MissingTool(
            "ffmpeg is required to encode voice messages".into(),
        ));
    }

    let deadline = Instant::now() + FFMPEG_ENCODE_TIMEOUT;

    let caf_path = preferred_caf_path.with_extension("caf");
    match run_ffmpeg_caf_opus(pcm_path, &caf_path, sample_rate, opus_bitrate_bps, deadline) {
        Ok(()) => {
            enforce_private_file_mode(&caf_path)?;
            return Ok((caf_path, VoiceFormat::CafOpus));
        }
        Err(err) => {
            let _ = fs::remove_file(&caf_path);
            if Instant::now() >= deadline {
                return Err(err);
            }
        }
    }

    let m4a_path = preferred_caf_path.with_extension("m4a");
    if let Err(err) = run_ffmpeg_m4a_aac(pcm_path, &m4a_path, sample_rate, deadline) {
        let _ = fs::remove_file(&m4a_path);
        return Err(err);
    }
    enforce_private_file_mode(&m4a_path)?;
    Ok((m4a_path, VoiceFormat::M4aAac))
}

/// Maximum total wall-clock time allowed across voice-message encode attempts before killing `ffmpeg`.
const FFMPEG_ENCODE_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum bytes captured from `ffmpeg` stderr for error diagnostics.
const FFMPEG_MAX_STDERR_BYTES: usize = 64 * 1024;

/// Format a local filesystem path with `ffmpeg`'s explicit `file:` protocol so paths starting
/// with `-` or containing `:` are never parsed as options or remote/pipe protocols.
fn ffmpeg_local_file_arg(path: &Path) -> std::ffi::OsString {
    let mut arg = std::ffi::OsString::from("file:");
    arg.push(path.as_os_str());
    arg
}

/// Runs an external command with a hard wall-clock `deadline` and bounded stderr capture,
/// using [`ManagedChild`] so any timeout or panic kills and reaps the child cleanly.
fn run_bounded_encode_command(
    mut cmd: Command,
    label: &str,
    deadline: Instant,
) -> Result<()> {
    if Instant::now() >= deadline {
        return Err(MediaError::ProcessFailed(format!(
            "{label} timed out after {}s",
            FFMPEG_ENCODE_TIMEOUT.as_secs()
        )));
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut managed = ManagedChild::spawn(cmd, label)?;
    let stderr_handle = managed.take_stderr().map(|mut err_pipe| {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = err_pipe
                .by_ref()
                .take(FFMPEG_MAX_STDERR_BYTES as u64)
                .read_to_end(&mut buf);
            // Drain any remaining stderr so the child never blocks on a full pipe.
            let _ = std::io::copy(&mut err_pipe, &mut std::io::sink());
            buf
        })
    });

    let mut poll_ms = 2u64;
    let status = loop {
        if let Some(status) = managed.try_wait_status()? {
            break Some(status);
        }
        let now = Instant::now();
        if now >= deadline {
            managed.kill_and_reap();
            break None;
        }
        let remaining = deadline.saturating_duration_since(now);
        thread::sleep(Duration::from_millis(poll_ms).min(remaining));
        poll_ms = (poll_ms * 2).min(20);
    };

    let stderr_bytes = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    let Some(status) = status else {
        return Err(MediaError::ProcessFailed(format!(
            "{label} timed out after {}s",
            FFMPEG_ENCODE_TIMEOUT.as_secs()
        )));
    };
    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        return Err(MediaError::ProcessFailed(format!(
            "{label} failed ({status}): {}",
            stderr.trim()
        )));
    }
    Ok(())
}

fn run_ffmpeg_caf_opus(
    pcm_path: &Path,
    caf_path: &Path,
    sample_rate: u32,
    bitrate_bps: u32,
    deadline: Instant,
) -> Result<()> {
    let sr = sample_rate.to_string();
    let bitrate = format!("{}k", (bitrate_bps / 1000).max(12));
    let mut cmd = Command::new("ffmpeg");
    cmd.args([
        "-hide_banner",
        "-loglevel",
        "error",
        "-y",
        "-f",
        "s16le",
        "-ar",
        &sr,
        "-ac",
        "1",
        "-i",
    ])
    .arg(ffmpeg_local_file_arg(pcm_path))
    .args([
        "-c:a",
        "libopus",
        "-ar",
        "24000",
        "-ac",
        "1",
        "-b:a",
        &bitrate,
        "-f",
        "caf",
    ])
    .arg(ffmpeg_local_file_arg(caf_path));

    run_bounded_encode_command(cmd, "ffmpeg CAF/Opus encode", deadline)
}

fn run_ffmpeg_m4a_aac(
    pcm_path: &Path,
    m4a_path: &Path,
    sample_rate: u32,
    deadline: Instant,
) -> Result<()> {
    let sr = sample_rate.to_string();
    let mut cmd = Command::new("ffmpeg");
    cmd.args([
        "-hide_banner",
        "-loglevel",
        "error",
        "-y",
        "-f",
        "s16le",
        "-ar",
        &sr,
        "-ac",
        "1",
        "-i",
    ])
    .arg(ffmpeg_local_file_arg(pcm_path))
    .args([
        "-c:a",
        "aac",
        "-ar",
        "24000",
        "-ac",
        "1",
        "-b:a",
        "32k",
        "-movflags",
        "+faststart",
        "-f",
        "ipod",
    ])
    .arg(ffmpeg_local_file_arg(m4a_path));

    run_bounded_encode_command(cmd, "ffmpeg M4A/AAC fallback encode", deadline)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::f32::consts::TAU;

    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn rms_accuracy_silence_square_and_sine() {
        assert_eq!(compute_rms_i16(&[]), 0.0);
        assert_eq!(compute_rms_i16(&[0i16; 480]), 0.0);

        // Half-scale square wave -> exact 0.5 RMS.
        let half_sq = vec![16384i16; 480];
        let rms_sq = compute_rms_i16(&half_sq);
        assert!((rms_sq - 0.5).abs() < 1e-4, "expected 0.5, got {rms_sq}");

        // Full-scale 1 kHz sine at 24 kHz (exact 20 cycles in 480 samples) -> 1/sqrt(2) ~= 0.7071.
        let sine: Vec<i16> = (0..480)
            .map(|i| {
                let phase = TAU * 1000.0 * (i as f32) / 24_000.0;
                (phase.sin() * 32767.0).round() as i16
            })
            .collect();
        let rms_sine = compute_rms_i16(&sine);
        assert!(
            (rms_sine - std::f32::consts::FRAC_1_SQRT_2).abs() < 0.002,
            "expected ~0.7071, got {rms_sine}"
        );
    }

    #[test]
    fn waveform_accumulator_scrolling_and_36_bar_resampling() {
        let mut acc = WaveformAccumulator::new(VOICE_SAMPLE_RATE);

        // Push 72 chunks (1.44s) with linearly increasing amplitude.
        for step in 0..72u32 {
            let amp = ((step as f32 + 1.0) / 72.0 * 24_000.0) as i16;
            let chunk = vec![amp; CHUNK_SAMPLES];
            let update = acc.push_samples(&chunk);
            assert!(update.rms >= 0.0 && update.rms <= 1.0);
            assert!(update.level >= 0.0 && update.level <= 1.0);
            assert_eq!(update.waveform.len(), WAVEFORM_BARS);
            // Scrolling window newest bar equals latest level.
            assert!((update.waveform[WAVEFORM_BARS - 1] - update.level).abs() < 1e-6);
        }

        assert_eq!(acc.sample_count(), 72 * CHUNK_SAMPLES as u64);
        assert!((acc.elapsed().as_secs_f64() - 1.44).abs() < 1e-6);

        let bars = acc.live_bars();
        // Monotonically non-decreasing across the scrolling window.
        for w in bars.windows(2) {
            assert!(w[1] >= w[0] - 1e-6, "bars should be non-decreasing: {bars:?}");
        }

        let peaks = acc.finalize_peaks();
        assert_eq!(peaks.len(), WAVEFORM_BARS);
        assert!(peaks[0] < peaks[35], "final peaks should rise over time");
        assert!(peaks.iter().all(|&p| (0.0..=1.0).contains(&p)));
    }

    #[test]
    fn voice_recorder_drop_reaps_child_and_removes_spool() {
        let test_dir = std::env::temp_dir().join(format!(
            "enclave-media-vr-drop-{}",
            std::process::id()
        ));
        let cfg = VoiceRecorderConfig {
            output_dir: Some(test_dir.clone()),
            ..Default::default()
        };

        // Harmless offline producer that stays alive until killed.
        let mut cmd = Command::new("sleep");
        cmd.arg("30");

        let rec = VoiceRecorder::start_with_command(cfg, CaptureBackend::PwRecord, cmd)
            .expect("start synthetic recorder");
        let pcm_path = rec.pcm_path.clone();
        let pid = rec
            .child
            .lock()
            .unwrap()
            .as_ref()
            .and_then(ManagedChild::id)
            .expect("child pid");
        assert!(pcm_path.exists(), "spool file should exist while recording");

        drop(rec);

        assert!(
            !pcm_path.exists(),
            "spool file must be removed automatically on Drop"
        );
        #[cfg(unix)]
        {
            let alive = unsafe { libc::kill(pid as libc::pid_t, 0) };
            assert_eq!(alive, -1, "capture child pid {pid} must be reaped on Drop");
        }
        let _ = fs::remove_dir(&test_dir);
    }

    #[test]
    fn synthetic_caf_opus_encoding_via_ffmpeg() {
        if find_binary("ffmpeg").is_none() {
            return;
        }

        // Generate 0.5 s of 440 Hz sine wave at 24 kHz mono (offline, zero hardware).
        let n = (VOICE_SAMPLE_RATE / 2) as usize;
        let pcm: Vec<i16> = (0..n)
            .map(|i| {
                let t = i as f32 / VOICE_SAMPLE_RATE as f32;
                ((TAU * 440.0 * t).sin() * 14_000.0).round() as i16
            })
            .collect();

        let dir = std::env::temp_dir().join(format!(
            "enclave-media-caf-test-{}",
            std::process::id()
        ));
        ensure_private_dir(&dir).expect("create test dir");
        let out_req = dir.join("synthetic_note.caf");

        let (final_path, format) =
            encode_pcm_i16_to_caf(&pcm, VOICE_SAMPLE_RATE, &out_req).expect("encode caf");
        assert_eq!(format, VoiceFormat::CafOpus);
        assert!(final_path.exists());

        let data = fs::read(&final_path).expect("read encoded caf");
        assert!(data.len() > 64, "encoded CAF should be non-trivial");
        assert_eq!(&data[..4], b"caff", "Apple CAF header magic must be 'caff'");

        #[cfg(unix)]
        {
            let mode = fs::metadata(&final_path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "encoded voice message must have 0600 perms");
        }

        let _ = fs::remove_file(&final_path);
        let _ = fs::remove_dir(&dir);
    }

    #[test]
    fn compute_rms_i16_and_waveform_ring_match_reference() {
        // Extreme i16::MIN across >4096 samples must not overflow and must yield 1.0.
        let max_neg = vec![i16::MIN; 10_000];
        assert!((compute_rms_i16(&max_neg) - 1.0).abs() < 1e-6);
        assert_eq!(compute_rms_i16(&[]), 0.0);

        let mixed: Vec<i16> = (0..5_000)
            .map(|i| (((i * 131) % 65_536) - 32_768) as i16)
            .collect();
        let ref_rms = {
            let sum_sq: f64 = mixed
                .iter()
                .map(|&s| {
                    let v = f64::from(s) / 32768.0;
                    v * v
                })
                .sum();
            ((sum_sq / mixed.len() as f64).sqrt() as f32).clamp(0.0, 1.0)
        };
        assert!((compute_rms_i16(&mixed) - ref_rms).abs() < 1e-6);

        // Verify fixed-size scrolling ring matches VecDeque oldest-to-newest semantics across wraps.
        let mut acc = WaveformAccumulator::new(24_000);
        let mut expected_levels = Vec::new();
        for step in 1..=100u32 {
            let amp = ((step * 300) % 30_000) as i16;
            let chunk = [amp; 480];
            let upd = acc.push_samples(&chunk);
            expected_levels.push(upd.level);
        }
        let tail = &expected_levels[expected_levels.len() - WAVEFORM_BARS..];
        let bars = acc.live_bars();
        for (i, (&got, &exp)) in bars.iter().zip(tail.iter()).enumerate() {
            assert!((got - exp).abs() < 1e-6, "bar {i} mismatch: got={got} exp={exp}");
        }
        assert_eq!(acc.elapsed(), Duration::from_secs(2));
    }

    #[test]
    fn bounded_encode_command_kills_hung_subprocess_and_bounds_stderr() {
        // 1. A hung subprocess is killed and reaped promptly at timeout without blocking forever.
        let mut hung = Command::new("sleep");
        hung.arg("30");
        let t0 = Instant::now();
        let err = run_bounded_encode_command(
            hung,
            "synthetic hung encode",
            Instant::now() + Duration::from_millis(120),
        )
            .expect_err("hung encode subprocess must time out");
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_millis(800),
            "bounded encode timeout should kill promptly (took {elapsed:?})"
        );
        let msg = err.to_string();
        assert!(
            msg.contains("timed out"),
            "timeout error should mention timed out: {msg}"
        );

        // 2. Non-zero exit with > 64 KiB of stderr does not deadlock the pipe and bounds stderr capture.
        let mut noisy = Command::new("sh");
        noisy.args([
            "-c",
            "head -c 131072 /dev/zero | tr '\\0' 'e' >&2; exit 3",
        ]);
        let err_noisy = run_bounded_encode_command(
            noisy,
            "noisy encode",
            Instant::now() + Duration::from_secs(5),
        )
            .expect_err("non-zero exit must fail");
        let noisy_msg = err_noisy.to_string();
        assert!(
            noisy_msg.contains("noisy encode failed"),
            "unexpected failure message: {noisy_msg}"
        );
        assert!(
            noisy_msg.len() <= FFMPEG_MAX_STDERR_BYTES + 256,
            "captured stderr error message must stay bounded (len={})",
            noisy_msg.len()
        );
    }
}
