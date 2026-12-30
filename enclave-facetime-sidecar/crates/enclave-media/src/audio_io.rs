//! Full-duplex FaceTime audio pipeline: PipeWire WebRTC AEC3, runtime `dlopen`
//! `libfdk-aac.so.2` (`AOT_ER_AAC_ELD` 24 kHz / 48 kHz) with graceful fallback,
//! adaptive RTP jitter buffer, mute/level metering, and monotonic playout clock.

use std::collections::BTreeMap;
use std::ffi::{c_int, c_void};
use std::fs;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crossbeam_channel::{Receiver, Sender, bounded};
use libloading::Library;

use crate::process::{
    ManagedChild, create_private_file, default_scratch_dir, find_binary, unique_temp_path,
};
use crate::voice_recorder::compute_rms_i16;
use crate::{MediaError, Result};

// ---------------------------------------------------------------------------
// Profiles & packet types
// ---------------------------------------------------------------------------

/// Low-delay audio profile matching Apple FaceTime AAC-ELD negotiations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioProfile {
    /// 24 kHz mono, 480-sample (20 ms) frame, 32 kbps AAC-ELD.
    AacEld24k,
    /// 48 kHz mono, 480-sample (10 ms) frame, 64 kbps AAC-ELD.
    AacEld48k10ms,
    /// 48 kHz mono, 960-sample (20 ms) frame (two 480-sample ELD granules), 64 kbps.
    AacEld48k20ms,
}

impl AudioProfile {
    pub const fn sample_rate(self) -> u32 {
        match self {
            Self::AacEld24k => 24_000,
            Self::AacEld48k10ms | Self::AacEld48k20ms => 48_000,
        }
    }

    pub const fn channels(self) -> u16 {
        1
    }

    /// Number of mono PCM samples per audio frame.
    pub const fn frame_samples(self) -> usize {
        match self {
            Self::AacEld24k => 480,
            Self::AacEld48k10ms => 480,
            Self::AacEld48k20ms => 960,
        }
    }

    /// Frame duration in milliseconds (10 ms or 20 ms).
    pub const fn frame_duration_ms(self) -> u32 {
        match self {
            Self::AacEld24k => 20,
            Self::AacEld48k10ms => 10,
            Self::AacEld48k20ms => 20,
        }
    }

    /// Target encoder bitrate in bits per second.
    pub const fn target_bitrate_bps(self) -> u32 {
        match self {
            Self::AacEld24k => 32_000,
            Self::AacEld48k10ms | Self::AacEld48k20ms => 64_000,
        }
    }

    /// Granule length configured on `libfdk-aac` (`480` for FaceTime ELD).
    pub const fn eld_granule_length(self) -> u32 {
        480
    }
}

/// Wire codec identifier carried in [`EncodedAudioPacket`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioCodecId {
    AacEld,
    AacLcAdts,
    PcmS16Le,
}

/// Active runtime backend backing [`AudioCodec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioCodecBackend {
    FdkAacEld,
    FfmpegAac,
    PcmLoopback,
}

/// Decoded mono `i16` PCM audio frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioFrame {
    pub seq: u16,
    pub timestamp_samples: u64,
    pub sample_rate: u32,
    pub channels: u16,
    pub pcm: Vec<i16>,
}

/// Encoded audio RTP payload frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedAudioPacket {
    pub seq: u16,
    pub timestamp_samples: u64,
    pub sample_rate: u32,
    pub codec: AudioCodecId,
    pub payload: Vec<u8>,
}

// ---------------------------------------------------------------------------
// PipeWire WebRTC AEC3 on-demand session
// ---------------------------------------------------------------------------

/// Renders a PipeWire `libpipewire-module-echo-cancel` (WebRTC AEC3) config.
pub fn render_pipewire_aec_config(
    session_name: &str,
    sample_rate: u32,
    capture_node_name: &str,
    playback_node_name: &str,
) -> String {
    format!(
        r#"# Auto-generated scoped PipeWire WebRTC AEC3 session ({session_name})
context.properties = {{
    log.level = 1
}}

context.spa-libs = {{
    audio.convert.* = audioconvert/libspa-audioconvert
    support.*       = support/libspa-support
}}

context.modules = [
    {{ name = libpipewire-module-protocol-native }}
    {{ name = libpipewire-module-client-node }}
    {{ name = libpipewire-module-adapter }}
    {{ name = libpipewire-module-echo-cancel
        args = {{
            library.name = aec/libspa-aec-webrtc
            node.latency = 480/{sample_rate}
            audio.rate = {sample_rate}
            audio.channels = 1
            audio.position = [ MONO ]
            aec.args = {{
                webrtc.gain_control = true
                webrtc.extended_filter = true
                webrtc.high_pass_filter = true
                webrtc.noise_suppression = true
                webrtc.voice_detection = false
            }}
            source.props = {{
                node.name = "{capture_node_name}"
                node.description = "Enclave Call Mic (WebRTC AEC3)"
                media.class = Audio/Source
            }}
            sink.props = {{
                node.name = "{playback_node_name}"
                node.description = "Enclave Call Speaker (WebRTC AEC3)"
                media.class = Audio/Sink
            }}
        }}
    }}
]
"#
    )
}

/// Scoped on-demand PipeWire WebRTC echo-cancellation session.
///
/// Spawns a private `pipewire -c <temp.conf>` filter-chain client exposing
/// dedicated `source_node` and `sink_node` virtual nodes. On hangup or [`Drop`],
/// the helper process is terminated & reaped and its temporary config deleted.
pub struct PipeWireAecSession {
    child: ManagedChild,
    config_path: PathBuf,
    source_node: String,
    sink_node: String,
    sample_rate: u32,
}

impl PipeWireAecSession {
    /// Launches an on-demand PipeWire WebRTC AEC3 session at `sample_rate` Hz.
    pub fn start(sample_rate: u32) -> Result<Self> {
        if find_binary("pipewire").is_none() {
            return Err(MediaError::MissingTool(
                "pipewire binary not found for on-demand WebRTC AEC3".into(),
            ));
        }

        let dir = default_scratch_dir();
        let config_path = unique_temp_path(&dir, "pw-aec3", "conf");
        let suffix = config_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("enclave");
        let source_node = format!("enclave.aec.{suffix}.source");
        let sink_node = format!("enclave.aec.{suffix}.sink");

        let conf = render_pipewire_aec_config(suffix, sample_rate, &source_node, &sink_node);
        {
            let mut file = create_private_file(&config_path)?;
            file.write_all(conf.as_bytes())?;
            file.flush()?;
        }

        let mut cmd = Command::new("pipewire");
        cmd.arg("-c")
            .arg(&config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        let child = match ManagedChild::spawn(cmd, "pipewire-aec3") {
            Ok(c) => c,
            Err(err) => {
                let _ = fs::remove_file(&config_path);
                return Err(MediaError::Io(err));
            }
        };

        Ok(Self {
            child,
            config_path,
            source_node,
            sink_node,
            sample_rate,
        })
    }

    /// PipeWire node name for the echo-cancelled microphone capture source.
    pub fn source_node(&self) -> &str {
        &self.source_node
    }

    /// PipeWire node name for the AEC far-end playback reference sink.
    pub fn sink_node(&self) -> &str {
        &self.sink_node
    }

    pub fn sample_rate(&self) -> u32 {
        self.sample_rate
    }

    /// Tears down the AEC session cleanly before `Drop`.
    pub fn stop(mut self) {
        self.child.stop_graceful(false, Duration::from_millis(200));
        let _ = fs::remove_file(&self.config_path);
    }
}

impl Drop for PipeWireAecSession {
    fn drop(&mut self) {
        self.child.kill_and_reap();
        let _ = fs::remove_file(&self.config_path);
    }
}

// ---------------------------------------------------------------------------
// Runtime dlopen libfdk-aac.so.2 wrapper (AOT_ER_AAC_ELD)
// ---------------------------------------------------------------------------

const LIBFDK_AAC_CANDIDATES: &[&str] = &[
    "libfdk-aac.so.2",
    "/usr/lib/libfdk-aac.so.2",
    "/usr/lib64/libfdk-aac.so.2",
    "/usr/lib/aarch64-linux-gnu/libfdk-aac.so.2",
    "/usr/lib/x86_64-linux-gnu/libfdk-aac.so.2",
];

// Fraunhofer FDK-AAC ABI constants (aacenc_lib.h / aacdecoder_lib.h).
const AACENC_OK: c_int = 0x0000;
const AACENC_AOT: u32 = 0x0100;
const AACENC_BITRATE: u32 = 0x0101;
const AACENC_SAMPLERATE: u32 = 0x0103;
const AACENC_SBR_MODE: u32 = 0x0104;
const AACENC_GRANULE_LENGTH: u32 = 0x0105;
const AACENC_CHANNELMODE: u32 = 0x0106;
const AACENC_AFTERBURNER: u32 = 0x0200;
const AACENC_TRANSMUX: u32 = 0x0300;
const AACENC_SIGNALING_MODE: u32 = 0x0301;

const AOT_ER_AAC_ELD: u32 = 39;
const MODE_1_MONO: u32 = 1;
const TT_MP4_RAW: u32 = 0;

const IN_AUDIO_DATA: c_int = 0;
const OUT_BITSTREAM_DATA: c_int = 3;

const AAC_DEC_OK: c_int = 0x0000;

#[repr(C)]
struct AacEncBufDesc {
    num_bufs: c_int,
    bufs: *mut *mut c_void,
    buffer_identifiers: *mut c_int,
    buf_sizes: *mut c_int,
    buf_el_sizes: *mut c_int,
}

#[repr(C)]
struct AacEncInArgs {
    num_in_samples: c_int,
    num_anc_bytes: c_int,
}

#[repr(C)]
#[derive(Default)]
struct AacEncOutArgs {
    num_out_bytes: c_int,
    num_in_samples: c_int,
    num_anc_bytes: c_int,
    bit_res_state: c_int,
}

#[repr(C)]
struct AacEncInfoStruct {
    max_out_buf_bytes: u32,
    max_anc_bytes: u32,
    in_buf_fill_level: u32,
    input_channels: u32,
    frame_length: u32,
    n_delay: u32,
    n_delay_core: u32,
    conf_buf: [u8; 64],
    conf_size: u32,
}

impl Default for AacEncInfoStruct {
    fn default() -> Self {
        Self {
            max_out_buf_bytes: 0,
            max_anc_bytes: 0,
            in_buf_fill_level: 0,
            input_channels: 0,
            frame_length: 0,
            n_delay: 0,
            n_delay_core: 0,
            conf_buf: [0; 64],
            conf_size: 0,
        }
    }
}

#[repr(C)]
struct AacDecStreamInfoPrefix {
    sample_rate: c_int,
    frame_size: c_int,
    num_channels: c_int,
}

type FnAacEncOpen = unsafe extern "C" fn(*mut *mut c_void, u32, u32) -> c_int;
type FnAacEncClose = unsafe extern "C" fn(*mut *mut c_void) -> c_int;
type FnAacEncSetParam = unsafe extern "C" fn(*mut c_void, u32, u32) -> c_int;
type FnAacEncInfo = unsafe extern "C" fn(*mut c_void, *mut AacEncInfoStruct) -> c_int;
type FnAacEncEncode = unsafe extern "C" fn(
    *mut c_void,
    *const AacEncBufDesc,
    *const AacEncBufDesc,
    *const AacEncInArgs,
    *mut AacEncOutArgs,
) -> c_int;

type FnAacDecOpen = unsafe extern "C" fn(u32, u32) -> *mut c_void;
type FnAacDecClose = unsafe extern "C" fn(*mut c_void);
type FnAacDecConfigRaw = unsafe extern "C" fn(*mut c_void, *mut *mut u8, *const u32) -> c_int;
type FnAacDecFill =
    unsafe extern "C" fn(*mut c_void, *mut *mut u8, *const u32, *mut u32) -> c_int;
type FnAacDecDecodeFrame = unsafe extern "C" fn(*mut c_void, *mut i16, c_int, u32) -> c_int;
type FnAacDecGetStreamInfo = unsafe extern "C" fn(*mut c_void) -> *const AacDecStreamInfoPrefix;

fn load_fdk_aac_library() -> Option<Library> {
    for candidate in LIBFDK_AAC_CANDIDATES {
        // SAFETY: Loading a standard system shared library by name/path.
        if let Ok(lib) = unsafe { Library::new(candidate) } {
            return Some(lib);
        }
    }
    None
}

/// Read-only runtime probe checking whether `libfdk-aac.so.2` can be `dlopen`ed.
pub fn probe_libfdk_aac() -> bool {
    load_fdk_aac_library().is_some()
}

struct FdkAacScratch {
    enc_in_buf: Vec<i16>,
    enc_out_buf: Vec<u8>,
    dec_in_buf: Vec<u8>,
    dec_out_buf: Vec<i16>,
}

/// Runtime-loaded `libfdk-aac.so.2` AAC-ELD encoder & decoder pair.
///
/// Uses `libloading` (`dlopen`) so builds never depend on compile-time
/// `libfdk-aac-dev` headers or cross-sysroot link libraries.
pub struct FdkAacCodec {
    profile: AudioProfile,
    enc_handle: *mut c_void,
    dec_handle: *mut c_void,
    asc_config: Vec<u8>,
    frame_length: usize,
    max_out_bytes: usize,
    scratch: Box<FdkAacScratch>,
    fn_enc_close: FnAacEncClose,
    fn_enc_encode: FnAacEncEncode,
    fn_dec_close: FnAacDecClose,
    fn_dec_config_raw: FnAacDecConfigRaw,
    fn_dec_fill: FnAacDecFill,
    fn_dec_decode: FnAacDecDecodeFrame,
    fn_dec_stream_info: FnAacDecGetStreamInfo,
    // Kept last so handles are always closed before dlclose.
    _lib: Library,
}

// SAFETY: `FdkAacCodec` exclusively owns its encoder/decoder C handles and
// requires `&mut self` for all stateful encode/decode calls.
unsafe impl Send for FdkAacCodec {}

impl FdkAacCodec {
    /// Dynamically loads `libfdk-aac.so.2` and configures `AOT_ER_AAC_ELD` for `profile`.
    pub fn open(profile: AudioProfile) -> Result<Self> {
        let lib = load_fdk_aac_library().ok_or_else(|| {
            MediaError::MissingTool(
                "libfdk-aac.so.2 not found via dlopen (install Arch package `libfdk-aac`)".into(),
            )
        })?;

        // SAFETY: Symbols follow the stable Fraunhofer FDK-AAC v2 C ABI.
        unsafe {
            let fn_enc_open: FnAacEncOpen = *lib
                .get::<FnAacEncOpen>(b"aacEncOpen\0")
                .map_err(|e| MediaError::Codec(format!("missing aacEncOpen: {e}")))?;
            let fn_enc_close: FnAacEncClose = *lib
                .get::<FnAacEncClose>(b"aacEncClose\0")
                .map_err(|e| MediaError::Codec(format!("missing aacEncClose: {e}")))?;
            let fn_enc_set_param: FnAacEncSetParam = *lib
                .get::<FnAacEncSetParam>(b"aacEncoder_SetParam\0")
                .map_err(|e| MediaError::Codec(format!("missing aacEncoder_SetParam: {e}")))?;
            let fn_enc_info: FnAacEncInfo = *lib
                .get::<FnAacEncInfo>(b"aacEncInfo\0")
                .map_err(|e| MediaError::Codec(format!("missing aacEncInfo: {e}")))?;
            let fn_enc_encode: FnAacEncEncode = *lib
                .get::<FnAacEncEncode>(b"aacEncEncode\0")
                .map_err(|e| MediaError::Codec(format!("missing aacEncEncode: {e}")))?;

            let fn_dec_open: FnAacDecOpen = *lib
                .get::<FnAacDecOpen>(b"aacDecoder_Open\0")
                .map_err(|e| MediaError::Codec(format!("missing aacDecoder_Open: {e}")))?;
            let fn_dec_close: FnAacDecClose = *lib
                .get::<FnAacDecClose>(b"aacDecoder_Close\0")
                .map_err(|e| MediaError::Codec(format!("missing aacDecoder_Close: {e}")))?;
            let fn_dec_config_raw: FnAacDecConfigRaw = *lib
                .get::<FnAacDecConfigRaw>(b"aacDecoder_ConfigRaw\0")
                .map_err(|e| MediaError::Codec(format!("missing aacDecoder_ConfigRaw: {e}")))?;
            let fn_dec_fill: FnAacDecFill = *lib
                .get::<FnAacDecFill>(b"aacDecoder_Fill\0")
                .map_err(|e| MediaError::Codec(format!("missing aacDecoder_Fill: {e}")))?;
            let fn_dec_decode: FnAacDecDecodeFrame = *lib
                .get::<FnAacDecDecodeFrame>(b"aacDecoder_DecodeFrame\0")
                .map_err(|e| MediaError::Codec(format!("missing aacDecoder_DecodeFrame: {e}")))?;
            let fn_dec_stream_info: FnAacDecGetStreamInfo = *lib
                .get::<FnAacDecGetStreamInfo>(b"aacDecoder_GetStreamInfo\0")
                .map_err(|e| MediaError::Codec(format!("missing aacDecoder_GetStreamInfo: {e}")))?;

            let mut enc_handle: *mut c_void = std::ptr::null_mut();
            let err = fn_enc_open(&mut enc_handle, 0, u32::from(profile.channels()));
            if err != AACENC_OK || enc_handle.is_null() {
                return Err(MediaError::Codec(format!("aacEncOpen failed: 0x{err:x}")));
            }

            let params = [
                (AACENC_AOT, AOT_ER_AAC_ELD),
                (AACENC_SAMPLERATE, profile.sample_rate()),
                (AACENC_CHANNELMODE, MODE_1_MONO),
                (AACENC_BITRATE, profile.target_bitrate_bps()),
                (AACENC_GRANULE_LENGTH, profile.eld_granule_length()),
                (AACENC_TRANSMUX, TT_MP4_RAW),
                (AACENC_SBR_MODE, 0),
                (AACENC_SIGNALING_MODE, 0),
                (AACENC_AFTERBURNER, 1),
            ];
            for (param, val) in params {
                let st = fn_enc_set_param(enc_handle, param, val);
                if st != AACENC_OK {
                    fn_enc_close(&mut enc_handle);
                    return Err(MediaError::Codec(format!(
                        "aacEncoder_SetParam(0x{param:x}={val}) failed: 0x{st:x}"
                    )));
                }
            }

            // Calling aacEncEncode with NULL descriptors finalizes encoder initialization.
            let init_err = fn_enc_encode(
                enc_handle,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null_mut(),
            );
            if init_err != AACENC_OK {
                fn_enc_close(&mut enc_handle);
                return Err(MediaError::Codec(format!(
                    "aacEncEncode init failed: 0x{init_err:x}"
                )));
            }

            let mut info = AacEncInfoStruct::default();
            let info_err = fn_enc_info(enc_handle, &mut info);
            if info_err != AACENC_OK {
                fn_enc_close(&mut enc_handle);
                return Err(MediaError::Codec(format!(
                    "aacEncInfo failed: 0x{info_err:x}"
                )));
            }
            let conf_len = (info.conf_size as usize).min(info.conf_buf.len());
            let asc_config = info.conf_buf[..conf_len].to_vec();

            let dec_handle = fn_dec_open(TT_MP4_RAW, 1);
            if dec_handle.is_null() {
                fn_enc_close(&mut enc_handle);
                return Err(MediaError::Codec("aacDecoder_Open returned NULL".into()));
            }

            if !asc_config.is_empty() {
                let mut asc_copy = asc_config.clone();
                let mut ptr = asc_copy.as_mut_ptr();
                let len = asc_copy.len() as u32;
                let cfg_err = fn_dec_config_raw(dec_handle, &mut ptr, &len);
                if cfg_err != AAC_DEC_OK {
                    fn_dec_close(dec_handle);
                    fn_enc_close(&mut enc_handle);
                    return Err(MediaError::Codec(format!(
                        "aacDecoder_ConfigRaw failed: 0x{cfg_err:x}"
                    )));
                }
            }

            let frame_length = info.frame_length.max(profile.eld_granule_length()) as usize;
            let max_out_bytes = info.max_out_buf_bytes.max(1024) as usize;
            let dec_out_samples = frame_length.saturating_mul(4).max(4096);

            Ok(Self {
                profile,
                enc_handle,
                dec_handle,
                asc_config,
                frame_length,
                max_out_bytes,
                scratch: Box::new(FdkAacScratch {
                    enc_in_buf: vec![0i16; frame_length],
                    enc_out_buf: vec![0u8; max_out_bytes],
                    dec_in_buf: Vec::with_capacity(max_out_bytes),
                    dec_out_buf: vec![0i16; dec_out_samples],
                }),
                fn_enc_close,
                fn_enc_encode,
                fn_dec_close,
                fn_dec_config_raw,
                fn_dec_fill,
                fn_dec_decode,
                fn_dec_stream_info,
                _lib: lib,
            })
        }
    }

    pub fn profile(&self) -> AudioProfile {
        self.profile
    }

    /// AudioSpecificConfig (ASC) bytes negotiated for SDP / RTP `config=` parameter.
    pub fn audio_specific_config(&self) -> &[u8] {
        &self.asc_config
    }

    /// Reconfigures the decoder with a remote peer's AudioSpecificConfig bytes.
    pub fn configure_decoder_asc(&mut self, asc: &[u8]) -> Result<()> {
        if asc.is_empty() {
            return Err(MediaError::InvalidArgument(
                "AudioSpecificConfig must not be empty".into(),
            ));
        }
        let len = u32::try_from(asc.len()).map_err(|_| {
            MediaError::InvalidArgument("AudioSpecificConfig exceeds u32::MAX bytes".into())
        })?;
        self.scratch.dec_in_buf.clear();
        self.scratch.dec_in_buf.extend_from_slice(asc);
        let mut ptr = self.scratch.dec_in_buf.as_mut_ptr();
        let err = unsafe { (self.fn_dec_config_raw)(self.dec_handle, &mut ptr, &len) };
        if err != AAC_DEC_OK {
            return Err(MediaError::Codec(format!(
                "aacDecoder_ConfigRaw failed: 0x{err:x}"
            )));
        }
        Ok(())
    }

    /// Encodes one granule (`frame_length` mono `i16` samples) into raw AAC-ELD AU bytes.
    pub fn encode_frame(&mut self, pcm: &[i16]) -> Result<Vec<u8>> {
        if pcm.len() != self.frame_length {
            return Err(MediaError::InvalidArgument(format!(
                "AAC-ELD encoder expects {} samples, got {}",
                self.frame_length,
                pcm.len()
            )));
        }

        self.scratch.enc_in_buf.copy_from_slice(pcm);
        let mut in_ptr = self.scratch.enc_in_buf.as_mut_ptr().cast::<c_void>();
        let mut in_id = IN_AUDIO_DATA;
        let mut in_size =
            c_int::try_from(self.scratch.enc_in_buf.len() * std::mem::size_of::<i16>()).map_err(
                |_| MediaError::InvalidArgument("PCM frame byte length overflow".into()),
            )?;
        let mut in_el_size = std::mem::size_of::<i16>() as c_int;
        let in_desc = AacEncBufDesc {
            num_bufs: 1,
            bufs: &mut in_ptr,
            buffer_identifiers: &mut in_id,
            buf_sizes: &mut in_size,
            buf_el_sizes: &mut in_el_size,
        };

        let mut out_ptr = self.scratch.enc_out_buf.as_mut_ptr().cast::<c_void>();
        let mut out_id = OUT_BITSTREAM_DATA;
        let mut out_size = c_int::try_from(self.max_out_bytes).unwrap_or(c_int::MAX);
        let mut out_el_size = 1;
        let out_desc = AacEncBufDesc {
            num_bufs: 1,
            bufs: &mut out_ptr,
            buffer_identifiers: &mut out_id,
            buf_sizes: &mut out_size,
            buf_el_sizes: &mut out_el_size,
        };

        let in_args = AacEncInArgs {
            num_in_samples: self.scratch.enc_in_buf.len() as c_int,
            num_anc_bytes: 0,
        };
        let mut out_args = AacEncOutArgs::default();

        let err = unsafe {
            (self.fn_enc_encode)(
                self.enc_handle,
                &in_desc,
                &out_desc,
                &in_args,
                &mut out_args,
            )
        };
        if err != AACENC_OK {
            return Err(MediaError::Codec(format!(
                "aacEncEncode failed: 0x{err:x}"
            )));
        }

        let written = (out_args.num_out_bytes.max(0) as usize).min(self.scratch.enc_out_buf.len());
        Ok(self.scratch.enc_out_buf[..written].to_vec())
    }

    /// Decodes a single raw AAC-ELD access unit back into mono `i16` PCM.
    pub fn decode_frame(&mut self, payload: &[u8]) -> Result<Vec<i16>> {
        if payload.is_empty() {
            return Err(MediaError::InvalidArgument(
                "AAC-ELD payload must not be empty".into(),
            ));
        }
        let size = u32::try_from(payload.len()).map_err(|_| {
            MediaError::InvalidArgument("AAC-ELD payload exceeds u32::MAX bytes".into())
        })?;
        self.scratch.dec_in_buf.clear();
        self.scratch.dec_in_buf.extend_from_slice(payload);
        let mut ptr = self.scratch.dec_in_buf.as_mut_ptr();
        let mut valid = size;

        let fill_err = unsafe { (self.fn_dec_fill)(self.dec_handle, &mut ptr, &size, &mut valid) };
        if fill_err != AAC_DEC_OK {
            return Err(MediaError::Codec(format!(
                "aacDecoder_Fill failed: 0x{fill_err:x}"
            )));
        }

        let dec_len = c_int::try_from(self.scratch.dec_out_buf.len()).unwrap_or(c_int::MAX);
        let dec_err = unsafe {
            (self.fn_dec_decode)(
                self.dec_handle,
                self.scratch.dec_out_buf.as_mut_ptr(),
                dec_len,
                0,
            )
        };
        if dec_err != AAC_DEC_OK {
            return Err(MediaError::Codec(format!(
                "aacDecoder_DecodeFrame failed: 0x{dec_err:x}"
            )));
        }

        let out_samples = unsafe {
            let info = (self.fn_dec_stream_info)(self.dec_handle);
            if !info.is_null() {
                let fs = (*info).frame_size.max(0) as usize;
                let ch = (*info).num_channels.max(1) as usize;
                let total = fs.saturating_mul(ch);
                if total > 0 && total <= self.scratch.dec_out_buf.len() {
                    total
                } else {
                    self.frame_length.min(self.scratch.dec_out_buf.len())
                }
            } else {
                self.frame_length.min(self.scratch.dec_out_buf.len())
            }
        };
        Ok(self.scratch.dec_out_buf[..out_samples].to_vec())
    }
}

impl Drop for FdkAacCodec {
    fn drop(&mut self) {
        unsafe {
            if !self.dec_handle.is_null() {
                (self.fn_dec_close)(self.dec_handle);
                self.dec_handle = std::ptr::null_mut();
            }
            if !self.enc_handle.is_null() {
                (self.fn_enc_close)(&mut self.enc_handle);
                self.enc_handle = std::ptr::null_mut();
            }
        }
    }
}

/// High-level audio codec with automatic fallback:
/// `libfdk-aac.so.2` (`AOT_ER_AAC_ELD`) -> `ffmpeg` AAC-ADTS -> pure-Rust PCM loopback.
pub enum AudioCodec {
    FdkAac(FdkAacCodec),
    FfmpegAac {
        profile: AudioProfile,
    },
    PcmLoopback {
        profile: AudioProfile,
    },
}

impl AudioCodec {
    /// Opens the best available codec backend for `profile`.
    pub fn open_best(profile: AudioProfile) -> Self {
        if let Ok(fdk) = FdkAacCodec::open(profile) {
            log::info!(
                "enclave-media: loaded libfdk-aac.so.2 AOT_ER_AAC_ELD ({} Hz)",
                profile.sample_rate()
            );
            return Self::FdkAac(fdk);
        }
        if find_binary("ffmpeg").is_some() {
            log::info!(
                "enclave-media: libfdk-aac.so.2 unavailable; using ffmpeg AAC fallback ({} Hz)",
                profile.sample_rate()
            );
            return Self::FfmpegAac { profile };
        }
        log::info!(
            "enclave-media: using pure-Rust PCM loopback audio codec ({} Hz)",
            profile.sample_rate()
        );
        Self::PcmLoopback { profile }
    }

    /// Creates a pure-Rust PCM loopback codec explicitly (useful for offline tests).
    pub fn pcm_loopback(profile: AudioProfile) -> Self {
        Self::PcmLoopback { profile }
    }

    pub fn backend(&self) -> AudioCodecBackend {
        match self {
            Self::FdkAac(_) => AudioCodecBackend::FdkAacEld,
            Self::FfmpegAac { .. } => AudioCodecBackend::FfmpegAac,
            Self::PcmLoopback { .. } => AudioCodecBackend::PcmLoopback,
        }
    }

    pub fn codec_id(&self) -> AudioCodecId {
        match self {
            Self::FdkAac(_) => AudioCodecId::AacEld,
            Self::FfmpegAac { .. } => AudioCodecId::AacLcAdts,
            Self::PcmLoopback { .. } => AudioCodecId::PcmS16Le,
        }
    }

    pub fn profile(&self) -> AudioProfile {
        match self {
            Self::FdkAac(c) => c.profile(),
            Self::FfmpegAac { profile } | Self::PcmLoopback { profile } => *profile,
        }
    }

    /// Encodes a mono `i16` PCM frame into wire bytes.
    pub fn encode(&mut self, pcm: &[i16]) -> Result<Vec<u8>> {
        match self {
            Self::FdkAac(c) => c.encode_frame(pcm),
            Self::FfmpegAac { profile } => ffmpeg_transcode_pcm_to_adts(pcm, *profile),
            Self::PcmLoopback { .. } => Ok(pcm_to_le_bytes(pcm)),
        }
    }

    /// Decodes wire bytes back into mono `i16` PCM samples.
    pub fn decode(&mut self, codec: AudioCodecId, payload: &[u8]) -> Result<Vec<i16>> {
        match (self, codec) {
            (Self::FdkAac(c), AudioCodecId::AacEld) => c.decode_frame(payload),
            (_, AudioCodecId::PcmS16Le) => le_bytes_to_pcm(payload),
            (Self::FfmpegAac { profile }, AudioCodecId::AacLcAdts | AudioCodecId::AacEld) => {
                ffmpeg_transcode_adts_to_pcm(payload, *profile)
            }
            (Self::PcmLoopback { .. }, _) => Err(MediaError::Codec(
                "PCM loopback codec cannot decode compressed AAC payloads".into(),
            )),
            (Self::FdkAac(_), AudioCodecId::AacLcAdts) => Err(MediaError::Codec(
                "AAC-ELD raw decoder received ADTS payload".into(),
            )),
        }
    }
}

fn pcm_to_le_bytes_into(pcm: &[i16], out: &mut Vec<u8>) {
    out.clear();
    out.reserve(pcm.len() * 2);
    for &s in pcm {
        out.extend_from_slice(&s.to_le_bytes());
    }
}

fn pcm_to_le_bytes(pcm: &[i16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(pcm.len() * 2);
    pcm_to_le_bytes_into(pcm, &mut out);
    out
}

fn le_bytes_to_pcm(bytes: &[u8]) -> Result<Vec<i16>> {
    if !bytes.len().is_multiple_of(2) {
        return Err(MediaError::InvalidArgument(format!(
            "PCM payload byte length {} is not even",
            bytes.len()
        )));
    }
    let out: Vec<i16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| i16::from_le_bytes(pair))
        .collect();
    Ok(out)
}

/// Runs a short-lived stdin->stdout subprocess without pipe deadlock or zombie leaks.
fn run_ffmpeg_pipe(mut cmd: Command, input: &[u8], action: &str) -> Result<Vec<u8>> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let stdin = child.stdin.take();
    // Write stdin concurrently while wait_with_output() drains stdout/stderr so large inputs
    // cannot deadlock on a full OS pipe buffer, and always reap the child even on EPIPE or
    // thread-creation failure.
    let output_res = thread::scope(|s| -> std::io::Result<std::process::Output> {
        let writer = if let Some(mut pipe) = stdin {
            match thread::Builder::new()
                .name("enclave-ffmpeg-in".into())
                .spawn_scoped(s, move || {
                    let _ = pipe.write_all(input);
                    drop(pipe);
                }) {
                Ok(handle) => Some(handle),
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(err);
                }
            }
        } else {
            None
        };
        let res = child.wait_with_output();
        if let Some(handle) = writer {
            let _ = handle.join();
        }
        res
    });

    let output = output_res?;
    if !output.status.success() {
        return Err(MediaError::ProcessFailed(format!(
            "{action} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(output.stdout)
}

fn ffmpeg_transcode_pcm_to_adts(pcm: &[i16], profile: AudioProfile) -> Result<Vec<u8>> {
    let sr = profile.sample_rate().to_string();
    let bitrate = format!("{}k", (profile.target_bitrate_bps() / 1000).max(24));
    let mut cmd = Command::new("ffmpeg");
    cmd.args([
        "-hide_banner",
        "-loglevel",
        "error",
        "-f",
        "s16le",
        "-ar",
        &sr,
        "-ac",
        "1",
        "-i",
        "pipe:0",
        "-c:a",
        "aac",
        "-b:a",
        &bitrate,
        "-f",
        "adts",
        "pipe:1",
    ]);
    let raw = pcm_to_le_bytes(pcm);
    run_ffmpeg_pipe(cmd, &raw, "ffmpeg AAC fallback encode")
}

fn ffmpeg_transcode_adts_to_pcm(payload: &[u8], profile: AudioProfile) -> Result<Vec<i16>> {
    let sr = profile.sample_rate().to_string();
    let mut cmd = Command::new("ffmpeg");
    cmd.args([
        "-hide_banner",
        "-loglevel",
        "error",
        "-f",
        "aac",
        "-i",
        "pipe:0",
        "-ar",
        &sr,
        "-ac",
        "1",
        "-f",
        "s16le",
        "pipe:1",
    ]);
    let stdout = run_ffmpeg_pipe(cmd, payload, "ffmpeg AAC fallback decode")?;
    le_bytes_to_pcm(&stdout)
}

// ---------------------------------------------------------------------------
// Adaptive RTP jitter buffer
// ---------------------------------------------------------------------------

/// Counters maintained by [`AudioJitterBuffer`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JitterBufferStats {
    pub received: u64,
    pub reordered: u64,
    pub dropped_late: u64,
    pub dropped_duplicate: u64,
    pub dropped_overflow: u64,
    pub concealed_underruns: u64,
    pub played_frames: u64,
}

/// Result returned by [`AudioJitterBuffer::pop`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JitterPop {
    /// Initial pre-fill has not yet reached `target_delay_frames`.
    Buffering,
    /// Ordered audio frame ready for playout.
    Frame(AudioFrame),
    /// Missing packet / underrun concealed with smoothly decayed PCM.
    PacketLossConcealment { expected_seq: u16, pcm: Vec<i16> },
}

/// Adaptive sequence-reordering jitter buffer for real-time call audio.
///
/// Properly unwraps 16-bit RTP sequence numbers across the `65535 -> 0`
/// boundary, drops duplicates and late packets, bounds latency via oldest-frame
/// eviction, and generates click-free fade-out PLC on underruns.
#[derive(Debug)]
pub struct AudioJitterBuffer {
    target_delay_frames: usize,
    max_delay_frames: usize,
    frame_samples: usize,
    frames: BTreeMap<i64, AudioFrame>,
    next_playout_seq: Option<i64>,
    highest_seen_seq: Option<i64>,
    primed: bool,
    last_pcm: Vec<i16>,
    plc_streak: u32,
    stats: JitterBufferStats,
}

impl AudioJitterBuffer {
    pub fn new(target_delay_frames: usize, max_delay_frames: usize, frame_samples: usize) -> Self {
        let target = target_delay_frames.max(1);
        let max_delay = max_delay_frames.max(target + 1);
        let frame_samples = frame_samples.max(1);
        Self {
            target_delay_frames: target,
            max_delay_frames: max_delay,
            frame_samples,
            frames: BTreeMap::new(),
            next_playout_seq: None,
            highest_seen_seq: None,
            primed: false,
            last_pcm: Vec::with_capacity(frame_samples),
            plc_streak: 0,
            stats: JitterBufferStats::default(),
        }
    }

    /// Number of decoded frames currently queued for playout.
    pub fn len(&self) -> usize {
        self.frames.len()
    }

    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    pub fn stats(&self) -> &JitterBufferStats {
        &self.stats
    }

    /// Resets jitter buffer state (for example on SSRC change or call renegotiation).
    pub fn reset(&mut self) {
        self.frames.clear();
        self.next_playout_seq = None;
        self.highest_seen_seq = None;
        self.primed = false;
        self.last_pcm.clear();
        self.plc_streak = 0;
    }

    /// Inserts an arriving decoded frame into the jitter buffer.
    pub fn push(&mut self, frame: AudioFrame) {
        self.stats.received += 1;

        let unwrapped = match self.highest_seen_seq {
            None => {
                let seq = i64::from(frame.seq);
                self.highest_seen_seq = Some(seq);
                self.next_playout_seq = Some(seq);
                seq
            }
            Some(high) => {
                // Signed unwrapped sequence space handles wraparound cleanly even when the first
                // packet starts near 0 and an earlier reordered packet arrives at 65535.
                let diff = seq_diff_u16(frame.seq, high as u16);
                let candidate = high.saturating_add(i64::from(diff));
                if candidate < high {
                    self.stats.reordered += 1;
                } else {
                    self.highest_seen_seq = Some(candidate);
                }
                candidate
            }
        };

        if let Some(playout) = self.next_playout_seq
            && unwrapped < playout
        {
            if !self.primed {
                // During pre-fill, allow an earlier packet to shift the starting cursor backward.
                self.next_playout_seq = Some(unwrapped);
            } else {
                self.stats.dropped_late += 1;
                return;
            }
        }

        if self.frames.contains_key(&unwrapped) {
            self.stats.dropped_duplicate += 1;
            return;
        }

        self.frames.insert(unwrapped, frame);

        // Enforce maximum latency bound by dropping oldest frames and advancing cursor.
        while self.frames.len() > self.max_delay_frames {
            if let Some((oldest_seq, _)) = self.frames.pop_first() {
                self.stats.dropped_overflow += 1;
                if let Some(playout) = self.next_playout_seq
                    && playout <= oldest_seq
                {
                    self.next_playout_seq = self
                        .frames
                        .keys()
                        .next()
                        .copied()
                        .or_else(|| Some(oldest_seq.saturating_add(1)));
                }
            }
        }
    }

    /// Pops the next frame at the regular playout tick (every 10 ms or 20 ms).
    pub fn pop(&mut self) -> JitterPop {
        if !self.primed {
            if self.frames.len() < self.target_delay_frames {
                return JitterPop::Buffering;
            }
            self.primed = true;
            if let Some(&first_seq) = self.frames.keys().next() {
                self.next_playout_seq = Some(first_seq);
            }
        }

        let Some(expected) = self.next_playout_seq else {
            return JitterPop::Buffering;
        };

        if let Some(frame) = self.frames.remove(&expected) {
            self.next_playout_seq = Some(expected.saturating_add(1));
            self.last_pcm.clear();
            self.last_pcm.extend_from_slice(&frame.pcm);
            self.plc_streak = 0;
            self.stats.played_frames += 1;
            return JitterPop::Frame(frame);
        }

        // Frame missing or buffer empty -> advance cursor and synthesize decayed PLC.
        self.next_playout_seq = Some(expected.saturating_add(1));
        self.stats.concealed_underruns += 1;
        self.plc_streak = self.plc_streak.saturating_add(1);

        let plc_pcm = self.synthesize_plc_frame();
        JitterPop::PacketLossConcealment {
            expected_seq: expected as u16,
            pcm: plc_pcm,
        }
    }

    fn synthesize_plc_frame(&self) -> Vec<i16> {
        if self.last_pcm.is_empty() || self.plc_streak > 4 {
            return vec![0; self.frame_samples];
        }
        // Exponential attenuation per consecutive lost packet (0.5, 0.25, 0.125, 0.0625).
        let shift = self.plc_streak.min(4);
        let len = self.last_pcm.len();
        if len >= self.frame_samples {
            return self.last_pcm[..self.frame_samples]
                .iter()
                .map(|&s| s >> shift)
                .collect();
        }
        let mut out = Vec::with_capacity(self.frame_samples);
        for i in 0..self.frame_samples {
            out.push(self.last_pcm[i % len] >> shift);
        }
        out
    }
}

/// Signed modular difference `a - b` in `[-32768, 32767]` for 16-bit RTP sequence numbers.
#[inline]
pub fn seq_diff_u16(a: u16, b: u16) -> i32 {
    i32::from(a.wrapping_sub(b) as i16)
}

// ---------------------------------------------------------------------------
// Monotonic audio playout clock for A/V lip-sync
// ---------------------------------------------------------------------------

/// Lock-free monotonic audio playout clock used as the master A/V lip-sync reference.
#[derive(Debug)]
pub struct AudioPlayoutClock {
    sample_rate: u32,
    origin: Instant,
    samples_played: AtomicU64,
    /// Seqlock generation counter: 0 = uninitialized, odd = update in progress, non-zero even = consistent.
    seq: AtomicU64,
    last_rtp_ts: AtomicU64,
    last_update_ns: AtomicU64,
}

impl AudioPlayoutClock {
    pub fn new(sample_rate: u32) -> Self {
        Self {
            sample_rate: sample_rate.max(1),
            origin: Instant::now(),
            samples_played: AtomicU64::new(0),
            seq: AtomicU64::new(0),
            last_rtp_ts: AtomicU64::new(0),
            last_update_ns: AtomicU64::new(0),
        }
    }

    pub fn sample_rate(&self) -> u32 {
        self.sample_rate
    }

    /// Records that `sample_count` mono samples ending at `rtp_timestamp` were queued to DAC.
    pub fn record_played(&self, sample_count: usize, rtp_timestamp: u64) {
        self.samples_played
            .fetch_add(sample_count as u64, Ordering::Relaxed);

        // Claim odd writer sequence so readers never observe a torn (rtp_ts, update_ns) pair
        // and concurrent writers always stamp `now_ns` in serialization order.
        let mut s = self.seq.load(Ordering::Relaxed);
        loop {
            if (s & 1) != 0 {
                std::hint::spin_loop();
                s = self.seq.load(Ordering::Relaxed);
                continue;
            }
            match self.seq.compare_exchange_weak(
                s,
                s.wrapping_add(1),
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => s = actual,
            }
        }
        let now_ns = self.origin.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        self.last_rtp_ts.store(rtp_timestamp, Ordering::Release);
        self.last_update_ns.store(now_ns, Ordering::Release);
        // Advance to next non-zero even generation (skipping 0 on 64-bit wrap).
        let next = s.wrapping_add(2);
        self.seq
            .store(if next == 0 { 2 } else { next }, Ordering::Release);
    }

    /// Exact cumulative audio duration played so far.
    pub fn playout_duration(&self) -> Duration {
        let samples = self.samples_played.load(Ordering::Relaxed);
        let sr = u64::from(self.sample_rate);
        let secs = samples / sr;
        let rem = samples % sr;
        let nanos = ((u128::from(rem) * 1_000_000_000) / u128::from(sr)) as u32;
        Duration::new(secs, nanos)
    }

    /// Interpolated current RTP audio timestamp (in audio sample clock ticks).
    pub fn estimated_rtp_timestamp_now(&self) -> Option<u64> {
        let (base_ts, updated_ns) = loop {
            let s1 = self.seq.load(Ordering::Acquire);
            if s1 == 0 {
                return None;
            }
            if (s1 & 1) != 0 {
                std::hint::spin_loop();
                continue;
            }
            let ts = self.last_rtp_ts.load(Ordering::Acquire);
            let ns = self.last_update_ns.load(Ordering::Acquire);
            let s2 = self.seq.load(Ordering::Acquire);
            if s1 == s2 {
                break (ts, ns);
            }
        };
        let now_ns = self.origin.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        // Clamp interpolation to 100 ms so silence/pauses never drift wildly.
        let delta_ns = now_ns.saturating_sub(updated_ns).min(100_000_000);
        let delta_samples = (u128::from(delta_ns) * u128::from(self.sample_rate)) / 1_000_000_000;
        Some(base_ts.saturating_add(delta_samples as u64))
    }

    /// Signed A/V lip-sync offset in milliseconds: `video_pts_ms - audio_playout_ms`.
    ///
    /// Positive means video is ahead of audio (wait before presenting); negative
    /// means video is behind audio (present immediately or drop if very late).
    pub fn av_sync_offset_ms(&self, video_pts_ms: i64) -> i64 {
        let audio_ms = self.playout_duration().as_millis().min(i64::MAX as u128) as i64;
        video_pts_ms.saturating_sub(audio_ms)
    }
}

// ---------------------------------------------------------------------------
// Full-duplex PipeWire audio I/O
// ---------------------------------------------------------------------------

/// Configuration for [`FullDuplexAudio`].
#[derive(Debug, Clone)]
pub struct FullDuplexAudioConfig {
    pub profile: AudioProfile,
    /// Enable on-demand PipeWire WebRTC AEC3 session (`libspa-aec-webrtc`).
    pub enable_aec: bool,
    /// If `true`, fall back to default PipeWire nodes if AEC3 fails to start.
    pub allow_aec_fallback: bool,
    /// Optional explicit capture target node (ignored when AEC session is active).
    pub capture_target: Option<String>,
    /// Optional explicit playback target node (ignored when AEC session is active).
    pub playback_target: Option<String>,
}

impl Default for FullDuplexAudioConfig {
    fn default() -> Self {
        Self {
            profile: AudioProfile::AacEld24k,
            enable_aec: true,
            allow_aec_fallback: true,
            capture_target: None,
            playback_target: None,
        }
    }
}

/// Full-duplex PipeWire call audio engine with AEC3, mute controls, RMS
/// metering, and a shared monotonic [`AudioPlayoutClock`].
pub struct FullDuplexAudio {
    profile: AudioProfile,
    aec_session: Option<PipeWireAecSession>,
    capture_child: Arc<Mutex<Option<ManagedChild>>>,
    playback_child: Arc<Mutex<Option<ManagedChild>>>,
    stop_flag: Arc<AtomicBool>,
    mic_muted: Arc<AtomicBool>,
    speaker_muted: Arc<AtomicBool>,
    mic_rms_bits: Arc<AtomicU32>,
    speaker_rms_bits: Arc<AtomicU32>,
    playout_clock: Arc<AudioPlayoutClock>,
    capture_rx: Receiver<AudioFrame>,
    playback_tx: Option<Sender<AudioFrame>>,
    capture_thread: Option<JoinHandle<()>>,
    playback_thread: Option<JoinHandle<()>>,
}

impl FullDuplexAudio {
    /// Starts full-duplex PipeWire capture and playback streams.
    pub fn start(config: FullDuplexAudioConfig) -> Result<Self> {
        if find_binary("pw-cat").is_none() {
            return Err(MediaError::MissingTool(
                "pw-cat binary not found in PATH for full-duplex PipeWire audio".into(),
            ));
        }

        let aec_session = if config.enable_aec {
            match PipeWireAecSession::start(config.profile.sample_rate()) {
                Ok(session) => Some(session),
                Err(err) if config.allow_aec_fallback => {
                    log::warn!("enclave-media: PipeWire AEC3 unavailable ({err}); using default nodes");
                    None
                }
                Err(err) => return Err(err),
            }
        } else {
            None
        };

        let capture_target = aec_session
            .as_ref()
            .map(|s| s.source_node().to_owned())
            .or_else(|| config.capture_target.clone());
        let playback_target = aec_session
            .as_ref()
            .map(|s| s.sink_node().to_owned())
            .or_else(|| config.playback_target.clone());

        let sr = config.profile.sample_rate().to_string();
        let latency = format!("{}ms", config.profile.frame_duration_ms());

        let mut cap_cmd = Command::new("pw-cat");
        cap_cmd.args([
            "--record",
            "--rate",
            &sr,
            "--channels",
            "1",
            "--format",
            "s16",
            "--latency",
            &latency,
            "--media-category",
            "Capture",
            "--media-role",
            "Communication",
            "--raw",
        ]);
        if let Some(target) = &capture_target {
            cap_cmd.args(["--target", target]);
        }
        cap_cmd
            .arg("-")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let mut play_cmd = Command::new("pw-cat");
        play_cmd.args([
            "--playback",
            "--rate",
            &sr,
            "--channels",
            "1",
            "--format",
            "s16",
            "--latency",
            &latency,
            "--media-category",
            "Playback",
            "--media-role",
            "Communication",
            "--raw",
        ]);
        if let Some(target) = &playback_target {
            play_cmd.args(["--target", target]);
        }
        play_cmd
            .arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        let mut cap_managed = ManagedChild::spawn(cap_cmd, "pw-cat-record")?;
        let mut play_managed = match ManagedChild::spawn(play_cmd, "pw-cat-playback") {
            Ok(c) => c,
            Err(err) => {
                cap_managed.kill_and_reap();
                return Err(MediaError::Io(err));
            }
        };

        let Some(cap_stdout) = cap_managed.take_stdout() else {
            cap_managed.kill_and_reap();
            play_managed.kill_and_reap();
            return Err(MediaError::ProcessFailed(
                "pw-cat record stdout pipe unavailable".into(),
            ));
        };
        let Some(play_stdin) = play_managed.take_stdin() else {
            cap_managed.kill_and_reap();
            play_managed.kill_and_reap();
            return Err(MediaError::ProcessFailed(
                "pw-cat playback stdin pipe unavailable".into(),
            ));
        };

        let (capture_tx, capture_rx) = bounded::<AudioFrame>(32);
        let (playback_tx, playback_rx) = bounded::<AudioFrame>(32);

        let stop_flag = Arc::new(AtomicBool::new(false));
        let mic_muted = Arc::new(AtomicBool::new(false));
        let speaker_muted = Arc::new(AtomicBool::new(false));
        let mic_rms_bits = Arc::new(AtomicU32::new(0));
        let speaker_rms_bits = Arc::new(AtomicU32::new(0));
        let playout_clock = Arc::new(AudioPlayoutClock::new(config.profile.sample_rate()));

        let profile = config.profile;

        let cap_stop = Arc::clone(&stop_flag);
        let cap_muted = Arc::clone(&mic_muted);
        let cap_rms = Arc::clone(&mic_rms_bits);
        let capture_thread = thread::Builder::new()
            .name("enclave-audio-cap".into())
            .spawn(move || {
                run_capture_pump(cap_stdout, profile, cap_stop, cap_muted, cap_rms, capture_tx);
            })?;

        let play_stop = Arc::clone(&stop_flag);
        let play_muted = Arc::clone(&speaker_muted);
        let play_rms = Arc::clone(&speaker_rms_bits);
        let play_clock = Arc::clone(&playout_clock);
        let playback_thread = match thread::Builder::new()
            .name("enclave-audio-play".into())
            .spawn(move || {
                run_playback_pump(
                    play_stdin,
                    playback_rx,
                    play_stop,
                    play_muted,
                    play_rms,
                    play_clock,
                );
            }) {
            Ok(h) => h,
            Err(err) => {
                // Clean up already-spawned capture thread and child processes before returning.
                stop_flag.store(true, Ordering::Release);
                cap_managed.kill_and_reap();
                play_managed.kill_and_reap();
                let _ = capture_thread.join();
                return Err(MediaError::Io(err));
            }
        };

        Ok(Self {
            profile,
            aec_session,
            capture_child: Arc::new(Mutex::new(Some(cap_managed))),
            playback_child: Arc::new(Mutex::new(Some(play_managed))),
            stop_flag,
            mic_muted,
            speaker_muted,
            mic_rms_bits,
            speaker_rms_bits,
            playout_clock,
            capture_rx,
            playback_tx: Some(playback_tx),
            capture_thread: Some(capture_thread),
            playback_thread: Some(playback_thread),
        })
    }

    pub fn profile(&self) -> AudioProfile {
        self.profile
    }

    /// Returns `true` if PipeWire WebRTC AEC3 is active for this call.
    pub fn aec_active(&self) -> bool {
        self.aec_session.is_some()
    }

    /// Channel receiving captured microphone frames (20 ms or 10 ms mono `i16`).
    pub fn capture_receiver(&self) -> &Receiver<AudioFrame> {
        &self.capture_rx
    }

    /// Enqueues a decoded far-end frame for speaker playout (non-blocking drop-newest on full).
    pub fn enqueue_playback(&self, frame: AudioFrame) -> Result<()> {
        let Some(tx) = &self.playback_tx else {
            return Err(MediaError::InvalidState(
                "playback stream has been stopped".into(),
            ));
        };
        let _ = tx.try_send(frame);
        Ok(())
    }

    pub fn set_mic_muted(&self, muted: bool) {
        self.mic_muted.store(muted, Ordering::Release);
    }

    pub fn is_mic_muted(&self) -> bool {
        self.mic_muted.load(Ordering::Acquire)
    }

    pub fn set_speaker_muted(&self, muted: bool) {
        self.speaker_muted.store(muted, Ordering::Release);
    }

    pub fn is_speaker_muted(&self) -> bool {
        self.speaker_muted.load(Ordering::Acquire)
    }

    /// Live linear RMS level (`0.0..=1.0`) of captured microphone audio.
    pub fn mic_rms(&self) -> f32 {
        f32::from_bits(self.mic_rms_bits.load(Ordering::Relaxed))
    }

    /// Live linear RMS level (`0.0..=1.0`) of played far-end speaker audio.
    pub fn speaker_rms(&self) -> f32 {
        f32::from_bits(self.speaker_rms_bits.load(Ordering::Relaxed))
    }

    /// Shared monotonic audio playout clock for A/V lip-sync.
    pub fn playout_clock(&self) -> Arc<AudioPlayoutClock> {
        Arc::clone(&self.playout_clock)
    }

    /// Cleanly tears down capture, playback, and PipeWire AEC3 processes.
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        self.playback_tx.take();

        if let Ok(mut guard) = self.capture_child.lock()
            && let Some(mut child) = guard.take()
        {
            child.kill_and_reap();
        }
        if let Ok(mut guard) = self.playback_child.lock()
            && let Some(mut child) = guard.take()
        {
            child.kill_and_reap();
        }
        if let Some(handle) = self.capture_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.playback_thread.take() {
            let _ = handle.join();
        }
        if let Some(aec) = self.aec_session.take() {
            aec.stop();
        }
    }
}

impl Drop for FullDuplexAudio {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn run_capture_pump(
    mut stdout: impl Read,
    profile: AudioProfile,
    stop_flag: Arc<AtomicBool>,
    mic_muted: Arc<AtomicBool>,
    mic_rms_bits: Arc<AtomicU32>,
    tx: Sender<AudioFrame>,
) {
    let frame_samples = profile.frame_samples();
    let frame_bytes = frame_samples * 2;
    let mut buf = vec![0u8; frame_bytes];
    let mut seq: u16 = 0;
    let mut timestamp_samples: u64 = 0;

    while !stop_flag.load(Ordering::Acquire) {
        if let Err(err) = stdout.read_exact(&mut buf) {
            if err.kind() != std::io::ErrorKind::UnexpectedEof {
                log::debug!("enclave-media: capture pump ended: {err}");
            }
            break;
        }
        let muted = mic_muted.load(Ordering::Acquire);
        let pcm = if muted {
            mic_rms_bits.store(0.0f32.to_bits(), Ordering::Relaxed);
            vec![0i16; frame_samples]
        } else {
            let pcm: Vec<i16> = buf
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&pair| i16::from_le_bytes(pair))
                .collect();
            let rms = compute_rms_i16(&pcm);
            mic_rms_bits.store(rms.to_bits(), Ordering::Relaxed);
            pcm
        };

        let frame = AudioFrame {
            seq,
            timestamp_samples,
            sample_rate: profile.sample_rate(),
            channels: profile.channels(),
            pcm,
        };
        seq = seq.wrapping_add(1);
        timestamp_samples = timestamp_samples.saturating_add(frame_samples as u64);
        let _ = tx.try_send(frame);
    }
}

fn run_playback_pump(
    mut stdin: impl Write,
    rx: Receiver<AudioFrame>,
    stop_flag: Arc<AtomicBool>,
    speaker_muted: Arc<AtomicBool>,
    speaker_rms_bits: Arc<AtomicU32>,
    clock: Arc<AudioPlayoutClock>,
) {
    // Reuse a single scratch buffer across frames (0 allocations per playout frame) and block
    // purely on `rx.recv()` (0 idle wakeups; shutdown drops `playback_tx` to wake immediately).
    let mut scratch_bytes = Vec::<u8>::with_capacity(960 * 2);
    while !stop_flag.load(Ordering::Acquire) {
        let Ok(frame) = rx.recv() else {
            break;
        };
        if stop_flag.load(Ordering::Acquire) {
            break;
        }
        let muted = speaker_muted.load(Ordering::Acquire);
        if muted {
            speaker_rms_bits.store(0.0f32.to_bits(), Ordering::Relaxed);
            scratch_bytes.clear();
            scratch_bytes.resize(frame.pcm.len() * 2, 0);
        } else {
            let rms = compute_rms_i16(&frame.pcm);
            speaker_rms_bits.store(rms.to_bits(), Ordering::Relaxed);
            pcm_to_le_bytes_into(&frame.pcm, &mut scratch_bytes);
        }
        if stdin.write_all(&scratch_bytes).is_err() {
            break;
        }
        clock.record_played(frame.pcm.len(), frame.timestamp_samples);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_frame(seq: u16, amp: i16) -> AudioFrame {
        AudioFrame {
            seq,
            timestamp_samples: u64::from(seq) * 480,
            sample_rate: 24_000,
            channels: 1,
            pcm: vec![amp; 480],
        }
    }

    #[test]
    fn jitter_buffer_reorders_and_handles_u16_wraparound() {
        let mut jb = AudioJitterBuffer::new(2, 6, 480);

        // Push out-of-order across u16::MAX -> 0 boundary.
        jb.push(make_frame(65535, 100));
        assert_eq!(jb.pop(), JitterPop::Buffering);

        jb.push(make_frame(1, 300));
        jb.push(make_frame(0, 200));
        jb.push(make_frame(65534, 50)); // arrives earlier while still pre-filling

        // Should pop in strict ascending modular order: 65534, 65535, 0, 1.
        for (expected_seq, expected_amp) in [(65534u16, 50i16), (65535, 100), (0, 200), (1, 300)] {
            match jb.pop() {
                JitterPop::Frame(f) => {
                    assert_eq!(f.seq, expected_seq);
                    assert_eq!(f.pcm[0], expected_amp);
                }
                other => panic!("expected Frame({expected_seq}), got {other:?}"),
            }
        }
        assert!(jb.stats().reordered >= 2);
        assert_eq!(jb.stats().played_frames, 4);
    }

    #[test]
    fn jitter_buffer_drops_late_duplicates_overflow_and_conceals_underrun() {
        let mut jb = AudioJitterBuffer::new(2, 4, 480);
        jb.push(make_frame(10, 1000));
        jb.push(make_frame(11, 2000));
        jb.push(make_frame(11, 2000)); // duplicate
        assert_eq!(jb.stats().dropped_duplicate, 1);

        // Prime and play seq 10.
        assert!(matches!(jb.pop(), JitterPop::Frame(f) if f.seq == 10));

        // Late packet seq 9 arrives after seq 10 already played.
        jb.push(make_frame(9, 900));
        assert_eq!(jb.stats().dropped_late, 1);

        // Play seq 11.
        assert!(matches!(jb.pop(), JitterPop::Frame(f) if f.seq == 11));

        // Underrun on seq 12 -> attenuated PLC from seq 11 (2000 >> 1 = 1000).
        match jb.pop() {
            JitterPop::PacketLossConcealment { expected_seq, pcm } => {
                assert_eq!(expected_seq, 12);
                assert_eq!(pcm.len(), 480);
                assert_eq!(pcm[0], 1000);
            }
            other => panic!("expected PLC, got {other:?}"),
        }
        assert_eq!(jb.stats().concealed_underruns, 1);

        // Burst 6 frames into max_delay_frames=4 -> must drop 2 oldest.
        for s in 13..19u16 {
            jb.push(make_frame(s, s as i16));
        }
        assert_eq!(jb.len(), 4);
        assert_eq!(jb.stats().dropped_overflow, 2);
    }

    #[test]
    fn playout_clock_tracks_duration_and_av_sync() {
        let clock = AudioPlayoutClock::new(24_000);
        assert_eq!(clock.playout_duration(), Duration::ZERO);
        assert_eq!(clock.estimated_rtp_timestamp_now(), None);

        // Play 50 frames of 480 samples = 24,000 samples = 1000 ms.
        for i in 0..50u64 {
            clock.record_played(480, (i + 1) * 480);
        }
        assert_eq!(clock.playout_duration(), Duration::from_secs(1));
        assert!(clock.estimated_rtp_timestamp_now().unwrap() >= 24_000);
        assert_eq!(clock.av_sync_offset_ms(1035), 35);
        assert_eq!(clock.av_sync_offset_ms(960), -40);
    }

    #[test]
    fn pipewire_aec_config_contains_webrtc_nodes() {
        let conf = render_pipewire_aec_config(
            "call-42",
            24_000,
            "enclave.aec.call-42.source",
            "enclave.aec.call-42.sink",
        );
        assert!(conf.contains("libpipewire-module-echo-cancel"));
        assert!(conf.contains("aec/libspa-aec-webrtc"));
        assert!(conf.contains("webrtc.extended_filter = true"));
        assert!(conf.contains("enclave.aec.call-42.source"));
        assert!(conf.contains("enclave.aec.call-42.sink"));
        assert!(conf.contains("audio.rate = 24000"));
    }

    #[test]
    fn pcm_loopback_codec_roundtrips_cleanly() {
        let mut codec = AudioCodec::pcm_loopback(AudioProfile::AacEld24k);
        assert_eq!(codec.backend(), AudioCodecBackend::PcmLoopback);
        let input: Vec<i16> = (-240..240).map(|i| (i * 100) as i16).collect();
        let bytes = codec.encode(&input).expect("encode pcm");
        let decoded = codec
            .decode(AudioCodecId::PcmS16Le, &bytes)
            .expect("decode pcm");
        assert_eq!(decoded, input);
    }

    #[test]
    fn fdk_aac_missing_falls_back_cleanly() {
        let codec = AudioCodec::open_best(AudioProfile::AacEld24k);
        if probe_libfdk_aac() {
            assert_eq!(codec.backend(), AudioCodecBackend::FdkAacEld);
        } else {
            assert!(matches!(
                codec.backend(),
                AudioCodecBackend::FfmpegAac | AudioCodecBackend::PcmLoopback
            ));
        }
    }

    #[test]
    fn jitter_buffer_handles_initial_zero_seq_with_reordered_65535() {
        let mut jb = AudioJitterBuffer::new(2, 6, 480);
        // First packet arrives at seq=0; an earlier packet at seq=65535 arrives second while pre-filling.
        jb.push(make_frame(0, 200));
        jb.push(make_frame(65535, 100));
        assert_eq!(jb.stats().dropped_late, 0);
        assert_eq!(jb.stats().reordered, 1);

        match jb.pop() {
            JitterPop::Frame(f) => {
                assert_eq!(f.seq, 65535);
                assert_eq!(f.pcm[0], 100);
            }
            other => panic!("expected Frame(65535), got {other:?}"),
        }
        match jb.pop() {
            JitterPop::Frame(f) => {
                assert_eq!(f.seq, 0);
                assert_eq!(f.pcm[0], 200);
            }
            other => panic!("expected Frame(0), got {other:?}"),
        }
    }

    #[test]
    fn playout_clock_seqlock_concurrent_stress_never_tears() {
        let clock = Arc::new(AudioPlayoutClock::new(24_000));
        let done = Arc::new(AtomicBool::new(false));
        let writer_clock = Arc::clone(&clock);
        let writer_done = Arc::clone(&done);
        let writer = thread::spawn(move || {
            for i in 1..=20_000u64 {
                writer_clock.record_played(480, i * 480);
            }
            writer_done.store(true, Ordering::Release);
        });

        let mut prev = 0u64;
        while !done.load(Ordering::Acquire) {
            if let Some(ts) = clock.estimated_rtp_timestamp_now() {
                // Must never jump impossibly past the max possible timestamp + 100ms interpolation (2400 ticks).
                assert!(ts <= 20_000 * 480 + 2_400, "torn timestamp observed: {ts}");
                if prev > 0 {
                    // Allow small interpolation clamp jitter (<= 2400 ticks) between updates, never wild backwards jump.
                    assert!(
                        ts + 2_400 >= prev,
                        "non-monotonic timestamp jump: prev={prev} now={ts}"
                    );
                }
                prev = prev.max(ts);
            }
        }
        writer.join().unwrap();
        assert_eq!(clock.playout_duration(), Duration::from_secs(400));
    }
}
