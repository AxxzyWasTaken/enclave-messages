//! FaceTime camera capture (PipeWire `NV12`), Apple AVE V4L2 M2M H.264
//! hardware encoding, Apple AVD VA-API H.264/HEVC hardware decoding, 1-slot
//! drop-oldest frame delivery, and NEON/portable `NV12 -> RGBA8` conversion.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::Instant;

use crossbeam_channel::{Receiver, Sender, TryRecvError, TrySendError, bounded};

use crate::process::{ManagedChild, find_binary};
use crate::{MediaCapabilities, MediaError, Result};

// ---------------------------------------------------------------------------
// Frame & color types
// ---------------------------------------------------------------------------

/// Color matrix used for `NV12 -> RGBA8` conversion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ColorMatrix {
    /// ITU-R BT.709 (standard for 720p/1080p HD FaceTime & PipeWire camera streams).
    #[default]
    Bt709,
    /// ITU-R BT.601 (standard-definition YUV).
    Bt601,
}

/// Signal range used for `NV12 -> RGBA8` conversion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ColorRange {
    /// Video / studio range (Y: 16..235, UV: 16..240).
    #[default]
    Limited,
    /// Full range (Y/UV: 0..255).
    Full,
}

/// Video bitstream codec family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VideoCodec {
    H264,
    Hevc,
}

impl VideoCodec {
    pub const fn ffmpeg_demuxer(self) -> &'static str {
        match self {
            Self::H264 => "h264",
            Self::Hevc => "hevc",
        }
    }
}

/// Raw planar-luma / interleaved-chroma `NV12` video frame (`W * H * 3 / 2` bytes).
#[derive(Debug, Clone)]
pub struct VideoFrameNv12 {
    pub width: u32,
    pub height: u32,
    pub pts_us: u64,
    pub data: Vec<u8>,
}

/// Packed `RGBA8` video frame (`W * H * 4` bytes) ready for UI texture upload.
#[derive(Debug, Clone)]
pub struct VideoFrameRgba {
    pub width: u32,
    pub height: u32,
    pub pts_us: u64,
    pub data: Vec<u8>,
}

/// Encoded H.264 / HEVC Annex B access unit.
#[derive(Debug, Clone)]
pub struct EncodedVideoFrame {
    pub codec: VideoCodec,
    pub pts_us: u64,
    pub is_keyframe: bool,
    pub data: Vec<u8>,
}

// ---------------------------------------------------------------------------
// Bounded 1-slot drop-oldest frame channel (zero latency drift)
// ---------------------------------------------------------------------------

/// Sender half of a bounded 1-slot drop-oldest frame channel.
pub struct LatestFrameSender<T> {
    tx: Sender<T>,
    drain_rx: Receiver<T>,
    closed: Arc<AtomicBool>,
    dropped_frames: Arc<AtomicU64>,
}

impl<T> Clone for LatestFrameSender<T> {
    fn clone(&self) -> Self {
        Self {
            tx: self.tx.clone(),
            drain_rx: self.drain_rx.clone(),
            closed: Arc::clone(&self.closed),
            dropped_frames: Arc::clone(&self.dropped_frames),
        }
    }
}

impl<T> LatestFrameSender<T> {
    /// Returns `true` if the receiver has been dropped.
    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Publishes `frame`, evicting any unread older frame so the receiver
    /// always observes the freshest frame with zero queuing drift.
    ///
    /// Returns `false` if the receiver has been dropped.
    pub fn send_latest(&self, frame: T) -> bool {
        self.send_latest_replacing(frame).0
    }

    /// Publishes `frame` and also returns any evicted stale frame so producers
    /// can recycle large pixel buffers without repeated multi-MB allocations.
    pub(crate) fn send_latest_replacing(&self, mut frame: T) -> (bool, Option<T>) {
        if self.closed.load(Ordering::Acquire) {
            return (false, None);
        }
        let mut evicted = None;
        loop {
            match self.tx.try_send(frame) {
                Ok(()) => {
                    // Guard against concurrent receiver drop stranding a large frame in the slot.
                    if self.closed.load(Ordering::Acquire) {
                        let _ = self.drain_rx.try_recv();
                        return (false, evicted);
                    }
                    return (true, evicted);
                }
                Err(TrySendError::Disconnected(_)) => return (false, evicted),
                Err(TrySendError::Full(unsent)) => {
                    frame = unsent;
                    if let Ok(old) = self.drain_rx.try_recv() {
                        self.dropped_frames.fetch_add(1, Ordering::Relaxed);
                        evicted = Some(old);
                    } else if self.closed.load(Ordering::Acquire) {
                        return (false, evicted);
                    }
                }
            }
        }
    }

    /// Number of stale frames overwritten before the consumer read them.
    pub fn dropped_frames(&self) -> u64 {
        self.dropped_frames.load(Ordering::Relaxed)
    }
}

/// Receiver half of a bounded 1-slot drop-oldest frame channel.
pub struct LatestFrameReceiver<T> {
    rx: Receiver<T>,
    closed: Arc<AtomicBool>,
    dropped_frames: Arc<AtomicU64>,
}

impl<T> LatestFrameReceiver<T> {
    /// Non-blocking poll for the latest frame.
    pub fn try_recv(&self) -> std::result::Result<T, TryRecvError> {
        self.rx.try_recv()
    }

    /// Blocking wait for the next frame.
    pub fn recv(&self) -> std::result::Result<T, crossbeam_channel::RecvError> {
        self.rx.recv()
    }

    /// Underlying `crossbeam_channel::Receiver` for `select!` integration.
    pub fn as_channel(&self) -> &Receiver<T> {
        &self.rx
    }

    /// Number of stale frames dropped by the producer.
    pub fn dropped_frames(&self) -> u64 {
        self.dropped_frames.load(Ordering::Relaxed)
    }
}

impl<T> Drop for LatestFrameReceiver<T> {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        // Free any unread frame immediately instead of keeping it alive until the sender drops.
        while self.rx.try_recv().is_ok() {}
    }
}

/// Creates a bounded 1-slot drop-oldest channel for low-latency video frames.
pub fn latest_frame_channel<T>() -> (LatestFrameSender<T>, LatestFrameReceiver<T>) {
    let (tx, rx) = bounded(1);
    let closed = Arc::new(AtomicBool::new(false));
    let dropped_frames = Arc::new(AtomicU64::new(0));
    (
        LatestFrameSender {
            tx,
            drain_rx: rx.clone(),
            closed: Arc::clone(&closed),
            dropped_frames: Arc::clone(&dropped_frames),
        },
        LatestFrameReceiver {
            rx,
            closed,
            dropped_frames,
        },
    )
}

// ---------------------------------------------------------------------------
// Fast NEON / portable NV12 -> RGBA8 converter
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct YuvCoeffs {
    y_offset: i32,
    cy: i32,
    crv: i32,
    cgu: i32,
    cgv: i32,
    cbu: i32,
}

impl YuvCoeffs {
    const fn new(matrix: ColorMatrix, range: ColorRange) -> Self {
        match (matrix, range) {
            (ColorMatrix::Bt709, ColorRange::Limited) => Self {
                y_offset: 16,
                cy: 1192,
                crv: 1836,
                cgu: -218,
                cgv: -546,
                cbu: 2163,
            },
            (ColorMatrix::Bt709, ColorRange::Full) => Self {
                y_offset: 0,
                cy: 1024,
                crv: 1613,
                cgu: -192,
                cgv: -479,
                cbu: 1900,
            },
            (ColorMatrix::Bt601, ColorRange::Limited) => Self {
                y_offset: 16,
                cy: 1192,
                crv: 1634,
                cgu: -401,
                cgv: -833,
                cbu: 2066,
            },
            (ColorMatrix::Bt601, ColorRange::Full) => Self {
                y_offset: 0,
                cy: 1024,
                crv: 1436,
                cgu: -352,
                cgv: -731,
                cbu: 1815,
            },
        }
    }
}

/// Converts an `NV12` buffer (`W * H * 3 / 2` bytes) into a newly allocated
/// `RGBA8` buffer (`W * H * 4` bytes).
pub fn nv12_to_rgba(
    nv12: &[u8],
    width: usize,
    height: usize,
    matrix: ColorMatrix,
    range: ColorRange,
    mirror_horizontal: bool,
) -> Result<Vec<u8>> {
    let rgba_len = width
        .checked_mul(height)
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| MediaError::InvalidArgument("video dimensions overflow".into()))?;
    let mut out = vec![0u8; rgba_len];
    nv12_to_rgba_into(nv12, width, height, matrix, range, mirror_horizontal, &mut out)?;
    Ok(out)
}

/// Converts an `NV12` buffer into a caller-supplied `RGBA8` slice.
///
/// Uses an AArch64 NEON row-pair fast path for both unmirrored and mirrored
/// 8-pixel strips, with a bit-exact portable scalar path for tails and non-AArch64.
pub fn nv12_to_rgba_into(
    nv12: &[u8],
    width: usize,
    height: usize,
    matrix: ColorMatrix,
    range: ColorRange,
    mirror_horizontal: bool,
    out_rgba: &mut [u8],
) -> Result<()> {
    if width == 0 || height == 0 {
        return Err(MediaError::InvalidArgument(
            "NV12 dimensions must be non-zero".into(),
        ));
    }
    if !width.is_multiple_of(2) || !height.is_multiple_of(2) {
        return Err(MediaError::InvalidArgument(format!(
            "NV12 4:2:0 requires even dimensions, got {width}x{height}"
        )));
    }

    let y_plane_len = width
        .checked_mul(height)
        .ok_or_else(|| MediaError::InvalidArgument("NV12 luma size overflow".into()))?;
    let uv_plane_len = y_plane_len / 2;
    let expected_nv12 = y_plane_len
        .checked_add(uv_plane_len)
        .ok_or_else(|| MediaError::InvalidArgument("NV12 total size overflow".into()))?;
    let expected_rgba = y_plane_len
        .checked_mul(4)
        .ok_or_else(|| MediaError::InvalidArgument("RGBA size overflow".into()))?;

    if nv12.len() < expected_nv12 {
        return Err(MediaError::InvalidArgument(format!(
            "NV12 buffer too small: need {expected_nv12} bytes for {width}x{height}, got {}",
            nv12.len()
        )));
    }
    if out_rgba.len() < expected_rgba {
        return Err(MediaError::InvalidArgument(format!(
            "RGBA output buffer too small: need {expected_rgba} bytes, got {}",
            out_rgba.len()
        )));
    }

    let coeffs = YuvCoeffs::new(matrix, range);
    let y_plane = &nv12[..y_plane_len];
    let uv_plane = &nv12[y_plane_len..expected_nv12];
    let rgba_stride = width * 4;

    // NV12 is 4:2:0: every pair of luma rows shares one chroma row, so processing two rows
    // together halves UV loads, shuffles, and chroma multiplications on both NEON and scalar.
    for pair in 0..(height / 2) {
        let row0 = pair * 2;
        let y_row0 = &y_plane[row0 * width..(row0 + 1) * width];
        let y_row1 = &y_plane[(row0 + 1) * width..(row0 + 2) * width];
        let uv_row = &uv_plane[pair * width..(pair + 1) * width];
        let (dst_row0, dst_row1) =
            out_rgba[row0 * rgba_stride..(row0 + 2) * rgba_stride].split_at_mut(rgba_stride);

        #[cfg(target_arch = "aarch64")]
        let start_x = {
            let blocks = width / 8;
            if blocks > 0 {
                // SAFETY: NEON is mandatory on aarch64-unknown-linux-gnu; slice bounds verified above.
                unsafe {
                    nv12_row_pair_neon_8px(
                        y_row0,
                        y_row1,
                        uv_row,
                        dst_row0,
                        dst_row1,
                        blocks,
                        width,
                        coeffs,
                        mirror_horizontal,
                    );
                }
            }
            blocks * 8
        };
        #[cfg(not(target_arch = "aarch64"))]
        let start_x = 0usize;

        if start_x < width {
            nv12_row_pair_scalar(
                y_row0,
                y_row1,
                uv_row,
                dst_row0,
                dst_row1,
                start_x,
                width,
                coeffs,
                mirror_horizontal,
            );
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
#[inline]
fn nv12_row_pair_scalar(
    y_row0: &[u8],
    y_row1: &[u8],
    uv_row: &[u8],
    dst_row0: &mut [u8],
    dst_row1: &mut [u8],
    start_x: usize,
    width: usize,
    c: YuvCoeffs,
    mirror: bool,
) {
    let y0_tail = &y_row0[start_x..width];
    let y1_tail = &y_row1[start_x..width];
    let uv_tail = &uv_row[start_x..width];

    if !mirror {
        let d0_tail = &mut dst_row0[start_x * 4..width * 4];
        let d1_tail = &mut dst_row1[start_x * 4..width * 4];
        for ((((y0, y1), uv), d0), d1) in y0_tail
            .as_chunks::<2>()
            .0
            .iter()
            .zip(y1_tail.as_chunks::<2>().0.iter())
            .zip(uv_tail.as_chunks::<2>().0.iter())
            .zip(d0_tail.as_chunks_mut::<8>().0.iter_mut())
            .zip(d1_tail.as_chunks_mut::<8>().0.iter_mut())
        {
            let d = i32::from(uv[0]) - 128;
            let e = i32::from(uv[1]) - 128;

            let r_uv = c.crv * e + 512;
            let g_uv = c.cgu * d + c.cgv * e + 512;
            let b_uv = c.cbu * d + 512;

            let cy00 = c.cy * (i32::from(y0[0]) - c.y_offset).max(0);
            d0[0] = ((cy00 + r_uv) >> 10).clamp(0, 255) as u8;
            d0[1] = ((cy00 + g_uv) >> 10).clamp(0, 255) as u8;
            d0[2] = ((cy00 + b_uv) >> 10).clamp(0, 255) as u8;
            d0[3] = 255;

            let cy01 = c.cy * (i32::from(y0[1]) - c.y_offset).max(0);
            d0[4] = ((cy01 + r_uv) >> 10).clamp(0, 255) as u8;
            d0[5] = ((cy01 + g_uv) >> 10).clamp(0, 255) as u8;
            d0[6] = ((cy01 + b_uv) >> 10).clamp(0, 255) as u8;
            d0[7] = 255;

            let cy10 = c.cy * (i32::from(y1[0]) - c.y_offset).max(0);
            d1[0] = ((cy10 + r_uv) >> 10).clamp(0, 255) as u8;
            d1[1] = ((cy10 + g_uv) >> 10).clamp(0, 255) as u8;
            d1[2] = ((cy10 + b_uv) >> 10).clamp(0, 255) as u8;
            d1[3] = 255;

            let cy11 = c.cy * (i32::from(y1[1]) - c.y_offset).max(0);
            d1[4] = ((cy11 + r_uv) >> 10).clamp(0, 255) as u8;
            d1[5] = ((cy11 + g_uv) >> 10).clamp(0, 255) as u8;
            d1[6] = ((cy11 + b_uv) >> 10).clamp(0, 255) as u8;
            d1[7] = 255;
        }
    } else {
        let rem_bytes = (width - start_x) * 4;
        let d0_tail = &mut dst_row0[..rem_bytes];
        let d1_tail = &mut dst_row1[..rem_bytes];
        for ((((y0, y1), uv), d0), d1) in y0_tail
            .as_chunks::<2>()
            .0
            .iter()
            .zip(y1_tail.as_chunks::<2>().0.iter())
            .zip(uv_tail.as_chunks::<2>().0.iter())
            .zip(d0_tail.as_chunks_mut::<8>().0.iter_mut().rev())
            .zip(d1_tail.as_chunks_mut::<8>().0.iter_mut().rev())
        {
            let d = i32::from(uv[0]) - 128;
            let e = i32::from(uv[1]) - 128;

            let r_uv = c.crv * e + 512;
            let g_uv = c.cgu * d + c.cgv * e + 512;
            let b_uv = c.cbu * d + 512;

            // Source pixel 0 maps to right slot [4..8]; source pixel 1 maps to left slot [0..4].
            let cy00 = c.cy * (i32::from(y0[0]) - c.y_offset).max(0);
            d0[4] = ((cy00 + r_uv) >> 10).clamp(0, 255) as u8;
            d0[5] = ((cy00 + g_uv) >> 10).clamp(0, 255) as u8;
            d0[6] = ((cy00 + b_uv) >> 10).clamp(0, 255) as u8;
            d0[7] = 255;

            let cy01 = c.cy * (i32::from(y0[1]) - c.y_offset).max(0);
            d0[0] = ((cy01 + r_uv) >> 10).clamp(0, 255) as u8;
            d0[1] = ((cy01 + g_uv) >> 10).clamp(0, 255) as u8;
            d0[2] = ((cy01 + b_uv) >> 10).clamp(0, 255) as u8;
            d0[3] = 255;

            let cy10 = c.cy * (i32::from(y1[0]) - c.y_offset).max(0);
            d1[4] = ((cy10 + r_uv) >> 10).clamp(0, 255) as u8;
            d1[5] = ((cy10 + g_uv) >> 10).clamp(0, 255) as u8;
            d1[6] = ((cy10 + b_uv) >> 10).clamp(0, 255) as u8;
            d1[7] = 255;

            let cy11 = c.cy * (i32::from(y1[1]) - c.y_offset).max(0);
            d1[0] = ((cy11 + r_uv) >> 10).clamp(0, 255) as u8;
            d1[1] = ((cy11 + g_uv) >> 10).clamp(0, 255) as u8;
            d1[2] = ((cy11 + b_uv) >> 10).clamp(0, 255) as u8;
            d1[3] = 255;
        }
    }
}

#[cfg(target_arch = "aarch64")]
#[allow(clippy::too_many_arguments)]
#[target_feature(enable = "neon")]
unsafe fn nv12_row_pair_neon_8px(
    y_row0: &[u8],
    y_row1: &[u8],
    uv_row: &[u8],
    dst_row0: &mut [u8],
    dst_row1: &mut [u8],
    blocks: usize,
    width: usize,
    c: YuvCoeffs,
    mirror: bool,
) {
    use std::arch::aarch64::*;

    let v_y_off = vdup_n_u8(c.y_offset as u8);
    let v_128 = vdupq_n_s16(128);
    let v_cy = vdup_n_s16(c.cy as i16);
    let v_crv = vdup_n_s16(c.crv as i16);
    let v_cgu = vdup_n_s16(c.cgu as i16);
    let v_cgv = vdup_n_s16(c.cgv as i16);
    let v_cbu = vdup_n_s16(c.cbu as i16);
    let v_alpha = vdup_n_u8(255);

    for blk in 0..blocks {
        let x = blk * 8;

        // Load 8 interleaved UV bytes (4 U, 4 V) once and reuse across both luma rows.
        let uv_raw = unsafe { vld1_u8(uv_row.as_ptr().add(x)) };
        let u4 = vuzp1_u8(uv_raw, uv_raw);
        let v4 = vuzp2_u8(uv_raw, uv_raw);
        let u8_vec = vzip1_u8(u4, u4);
        let v8_vec = vzip1_u8(v4, v4);

        let d_s16 = vsubq_s16(vreinterpretq_s16_u16(vmovl_u8(u8_vec)), v_128);
        let e_s16 = vsubq_s16(vreinterpretq_s16_u16(vmovl_u8(v8_vec)), v_128);

        let d_lo = vget_low_s16(d_s16);
        let d_hi = vget_high_s16(d_s16);
        let e_lo = vget_low_s16(e_s16);
        let e_hi = vget_high_s16(e_s16);

        let r_uv_lo = vmull_s16(e_lo, v_crv);
        let r_uv_hi = vmull_s16(e_hi, v_crv);
        let g_uv_lo = vmlal_s16(vmull_s16(d_lo, v_cgu), e_lo, v_cgv);
        let g_uv_hi = vmlal_s16(vmull_s16(d_hi, v_cgu), e_hi, v_cgv);
        let b_uv_lo = vmull_s16(d_lo, v_cbu);
        let b_uv_hi = vmull_s16(d_hi, v_cbu);

        let dst_off = if mirror { (width - x - 8) * 4 } else { x * 4 };

        for (y_row, dst_row) in [(y_row0, &mut *dst_row0), (y_row1, &mut *dst_row1)] {
            let y_u8 = unsafe { vld1_u8(y_row.as_ptr().add(x)) };
            let y_sub = vqsub_u8(y_u8, v_y_off);
            let y_s16 = vreinterpretq_s16_u16(vmovl_u8(y_sub));
            let cy_lo = vmull_s16(vget_low_s16(y_s16), v_cy);
            let cy_hi = vmull_s16(vget_high_s16(y_s16), v_cy);

            let r_lo = vqrshrun_n_s32::<10>(vaddq_s32(cy_lo, r_uv_lo));
            let r_hi = vqrshrun_n_s32::<10>(vaddq_s32(cy_hi, r_uv_hi));
            let mut r_u8 = vqmovn_u16(vcombine_u16(r_lo, r_hi));

            let g_lo = vqrshrun_n_s32::<10>(vaddq_s32(cy_lo, g_uv_lo));
            let g_hi = vqrshrun_n_s32::<10>(vaddq_s32(cy_hi, g_uv_hi));
            let mut g_u8 = vqmovn_u16(vcombine_u16(g_lo, g_hi));

            let b_lo = vqrshrun_n_s32::<10>(vaddq_s32(cy_lo, b_uv_lo));
            let b_hi = vqrshrun_n_s32::<10>(vaddq_s32(cy_hi, b_uv_hi));
            let mut b_u8 = vqmovn_u16(vcombine_u16(b_lo, b_hi));

            if mirror {
                r_u8 = vrev64_u8(r_u8);
                g_u8 = vrev64_u8(g_u8);
                b_u8 = vrev64_u8(b_u8);
            }

            let rgba = uint8x8x4_t(r_u8, g_u8, b_u8, v_alpha);
            unsafe {
                vst4_u8(dst_row.as_mut_ptr().add(dst_off), rgba);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// PipeWire NV12 camera capture (lazy start, instant LED-off on stop/Drop)
// ---------------------------------------------------------------------------

/// Configuration for [`CameraCapture`].
#[derive(Debug, Clone)]
pub struct CameraCaptureConfig {
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    /// Optional PipeWire `target-object` node name. When `None`, uses PipeWire's
    /// default `Video/Source` (which routes through `aurora-camera-denoise` on M4 Max).
    pub target_node: Option<String>,
    /// Optional V4L2 device fallback when `gst-launch-1.0` is unavailable.
    pub v4l2_fallback_device: Option<PathBuf>,
    /// Horizontally mirror the PiP self-view RGBA preview (default `true`).
    pub mirror_preview: bool,
    pub color_matrix: ColorMatrix,
    pub color_range: ColorRange,
}

impl Default for CameraCaptureConfig {
    fn default() -> Self {
        Self {
            width: 1280,
            height: 720,
            fps: 30,
            target_node: None,
            v4l2_fallback_device: None,
            mirror_preview: true,
            color_matrix: ColorMatrix::Bt709,
            color_range: ColorRange::Limited,
        }
    }
}

/// PipeWire `NV12` camera capture controller.
///
/// Privacy guarantee: creating a [`CameraCapture`] never opens the camera or
/// triggers the hardware LED. The capture subprocess is only spawned when
/// [`CameraCapture::start_camera`] is explicitly called, and is immediately
/// killed & reaped on [`CameraCapture::stop_camera`] or [`Drop`].
pub struct CameraCapture {
    config: CameraCaptureConfig,
    child: Arc<Mutex<Option<ManagedChild>>>,
    stop_flag: Arc<AtomicBool>,
    reader_thread: Option<JoinHandle<()>>,
    nv12_tx: LatestFrameSender<VideoFrameNv12>,
    nv12_rx: Option<LatestFrameReceiver<VideoFrameNv12>>,
    preview_tx: LatestFrameSender<VideoFrameRgba>,
    preview_rx: Option<LatestFrameReceiver<VideoFrameRgba>>,
}

impl CameraCapture {
    /// Creates an idle camera controller without activating any camera hardware.
    pub fn new(config: CameraCaptureConfig) -> Result<Self> {
        if config.width == 0
            || config.height == 0
            || !config.width.is_multiple_of(2)
            || !config.height.is_multiple_of(2)
        {
            return Err(MediaError::InvalidArgument(format!(
                "camera dimensions must be non-zero even integers, got {}x{}",
                config.width, config.height
            )));
        }
        if config.fps == 0 {
            return Err(MediaError::InvalidArgument("fps must be non-zero".into()));
        }
        // Validate frame buffer sizes against integer overflow up front.
        let _ = checked_rgba_bytes(config.width, config.height)?;
        let _ = checked_nv12_bytes(config.width, config.height)?;
        let (nv12_tx, nv12_rx) = latest_frame_channel();
        let (preview_tx, preview_rx) = latest_frame_channel();

        Ok(Self {
            config,
            child: Arc::new(Mutex::new(None)),
            stop_flag: Arc::new(AtomicBool::new(false)),
            reader_thread: None,
            nv12_tx,
            nv12_rx: Some(nv12_rx),
            preview_tx,
            preview_rx: Some(preview_rx),
        })
    }

    /// Takes the 1-slot drop-oldest receiver for raw `NV12` camera frames.
    pub fn take_nv12_receiver(&mut self) -> Option<LatestFrameReceiver<VideoFrameNv12>> {
        self.nv12_rx.take()
    }

    /// Takes the 1-slot drop-oldest receiver for `RGBA8` PiP self-view frames.
    pub fn take_preview_receiver(&mut self) -> Option<LatestFrameReceiver<VideoFrameRgba>> {
        self.preview_rx.take()
    }

    /// Returns `true` while the camera capture subprocess is active.
    pub fn is_running(&self) -> bool {
        self.child
            .lock()
            .map(|guard| guard.is_some())
            .unwrap_or(false)
    }

    /// Opens the PipeWire `Video/Source` camera stream and begins pumping frames.
    pub fn start_camera(&mut self) -> Result<()> {
        if self.is_running() {
            return Ok(());
        }
        let cmd = build_camera_command(&self.config)?;
        self.start_with_command(cmd)
    }

    /// Internal/testable start helper accepting any raw-NV12 producing command.
    pub(crate) fn start_with_command(&mut self, mut cmd: Command) -> Result<()> {
        if self.is_running() {
            return Ok(());
        }

        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let mut managed = ManagedChild::spawn(cmd, "camera-capture")?;
        let Some(stdout) = managed.take_stdout() else {
            managed.kill_and_reap();
            return Err(MediaError::ProcessFailed(
                "camera capture stdout pipe unavailable".into(),
            ));
        };

        self.stop_flag.store(false, Ordering::Release);
        if let Ok(mut guard) = self.child.lock() {
            *guard = Some(managed);
        }

        let cfg = self.config.clone();
        let stop_flag = Arc::clone(&self.stop_flag);
        let nv12_tx = self.nv12_tx.clone();
        let preview_tx = self.preview_tx.clone();

        let handle = match thread::Builder::new()
            .name("enclave-cam-cap".into())
            .spawn(move || {
                camera_read_loop(stdout, cfg, stop_flag, nv12_tx, preview_tx);
            }) {
            Ok(h) => h,
            Err(err) => {
                // Reap child and clear state if thread creation fails.
                if let Ok(mut guard) = self.child.lock()
                    && let Some(mut child) = guard.take()
                {
                    child.kill_and_reap();
                }
                return Err(MediaError::Io(err));
            }
        };
        self.reader_thread = Some(handle);
        Ok(())
    }

    /// Immediately kills & reaps the camera subprocess (turning off the camera LED)
    /// and joins the capture thread.
    pub fn stop_camera(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        if let Ok(mut guard) = self.child.lock()
            && let Some(mut child) = guard.take()
        {
            child.kill_and_reap();
        }
        if let Some(handle) = self.reader_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for CameraCapture {
    fn drop(&mut self) {
        self.stop_camera();
    }
}

fn build_camera_command(cfg: &CameraCaptureConfig) -> Result<Command> {
    if find_binary("gst-launch-1.0").is_some() {
        let mut cmd = Command::new("gst-launch-1.0");
        cmd.args(["-q", "pipewiresrc"]);
        if let Some(node) = &cfg.target_node {
            cmd.arg(format!("target-object={node}"));
        }
        let caps = format!(
            "video/x-raw,format=NV12,width={},height={},framerate={}/1",
            cfg.width, cfg.height, cfg.fps
        );
        cmd.args(["!", &caps, "!", "fdsink", "fd=1"]);
        return Ok(cmd);
    }

    if find_binary("ffmpeg").is_some() {
        let device = cfg
            .v4l2_fallback_device
            .as_deref()
            .unwrap_or_else(|| std::path::Path::new("/dev/video0"));
        let mut cmd = Command::new("ffmpeg");
        cmd.args([
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "v4l2",
            "-input_format",
            "nv12",
            "-video_size",
            &format!("{}x{}", cfg.width, cfg.height),
            "-framerate",
            &cfg.fps.to_string(),
            "-i",
        ])
        .arg(device)
        .args(["-pix_fmt", "nv12", "-f", "rawvideo", "pipe:1"]);
        return Ok(cmd);
    }

    Err(MediaError::MissingTool(
        "neither gst-launch-1.0 (PipeWire) nor ffmpeg found for camera capture".into(),
    ))
}

fn checked_nv12_bytes(width: u32, height: u32) -> Result<usize> {
    let w = usize::try_from(width)
        .map_err(|_| MediaError::InvalidArgument("video width overflow".into()))?;
    let h = usize::try_from(height)
        .map_err(|_| MediaError::InvalidArgument("video height overflow".into()))?;
    let y_len = w
        .checked_mul(h)
        .ok_or_else(|| MediaError::InvalidArgument("NV12 luma size overflow".into()))?;
    y_len
        .checked_add(y_len / 2)
        .ok_or_else(|| MediaError::InvalidArgument("NV12 frame size overflow".into()))
}

fn checked_rgba_bytes(width: u32, height: u32) -> Result<usize> {
    let w = usize::try_from(width)
        .map_err(|_| MediaError::InvalidArgument("video width overflow".into()))?;
    let h = usize::try_from(height)
        .map_err(|_| MediaError::InvalidArgument("video height overflow".into()))?;
    w.checked_mul(h)
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| MediaError::InvalidArgument("RGBA frame size overflow".into()))
}

fn camera_read_loop(
    mut stdout: impl Read,
    cfg: CameraCaptureConfig,
    stop_flag: Arc<AtomicBool>,
    nv12_tx: LatestFrameSender<VideoFrameNv12>,
    preview_tx: LatestFrameSender<VideoFrameRgba>,
) {
    let w = cfg.width as usize;
    let h = cfg.height as usize;
    let Ok(nv12_bytes) = checked_nv12_bytes(cfg.width, cfg.height) else {
        return;
    };
    let Ok(rgba_bytes) = checked_rgba_bytes(cfg.width, cfg.height) else {
        return;
    };
    let origin = Instant::now();
    let mut recycled_nv12: Option<Vec<u8>> = None;
    let mut recycled_rgba: Option<Vec<u8>> = None;

    while !stop_flag.load(Ordering::Acquire) {
        let mut nv12 = match recycled_nv12.take() {
            Some(buf) if buf.len() == nv12_bytes => buf,
            _ => vec![0u8; nv12_bytes],
        };
        if stdout.read_exact(&mut nv12).is_err() {
            break;
        }
        let pts_us = origin.elapsed().as_micros() as u64;

        // Skip CPU-intensive NV12->RGBA conversion completely if preview receiver was closed.
        if !preview_tx.is_closed() {
            let mut rgba = match recycled_rgba.take() {
                Some(buf) if buf.len() == rgba_bytes => buf,
                _ => vec![0u8; rgba_bytes],
            };
            if nv12_to_rgba_into(
                &nv12,
                w,
                h,
                cfg.color_matrix,
                cfg.color_range,
                cfg.mirror_preview,
                &mut rgba,
            )
            .is_ok()
            {
                let (_, evicted) = preview_tx.send_latest_replacing(VideoFrameRgba {
                    width: cfg.width,
                    height: cfg.height,
                    pts_us,
                    data: rgba,
                });
                if let Some(old) = evicted {
                    recycled_rgba = Some(old.data);
                }
            } else {
                recycled_rgba = Some(rgba);
            }
        }

        let (_, evicted) = nv12_tx.send_latest_replacing(VideoFrameNv12 {
            width: cfg.width,
            height: cfg.height,
            pts_us,
            data: nv12,
        });
        if let Some(old) = evicted {
            recycled_nv12 = Some(old.data);
        }
    }
}

// ---------------------------------------------------------------------------
// Annex B NAL unit / Access Unit parser (H.264 & HEVC)
// ---------------------------------------------------------------------------

/// Upper bound on unframed bytes held before any Annex B start code is found (16 MiB).
const MAX_UNFRAMED_ANNEX_B_BYTES: usize = 16 * 1024 * 1024;

/// Streaming Annex B parser that groups NAL units into complete access units
/// and tags IDR keyframes cleanly across arbitrary pipe read boundaries.
#[derive(Debug)]
pub struct AnnexBAccessUnitParser {
    codec: VideoCodec,
    buffer: Vec<u8>,
    /// Start-code prefix length (3 or 4) of the leading partial NAL at `buffer[0..]`, if synced.
    pending_sc_len: Option<usize>,
    current_au: Vec<u8>,
    current_has_vcl: bool,
    current_is_keyframe: bool,
}

impl AnnexBAccessUnitParser {
    pub fn new(codec: VideoCodec) -> Self {
        Self {
            codec,
            buffer: Vec::with_capacity(64 * 1024),
            pending_sc_len: None,
            current_au: Vec::with_capacity(64 * 1024),
            current_has_vcl: false,
            current_is_keyframe: false,
        }
    }

    /// Feeds raw Annex B bytes and returns any completed access units.
    pub fn push(&mut self, bytes: &[u8], pts_us: u64) -> Vec<EncodedVideoFrame> {
        let mut out = Vec::new();
        if bytes.is_empty() {
            return out;
        }
        let prev_len = self.buffer.len();
        self.buffer.extend_from_slice(bytes);

        let mut nal_start: usize;
        let mut prefix_len: usize;
        let mut search_from: usize;

        if let Some(sc_len) = self.pending_sc_len {
            nal_start = 0;
            prefix_len = sc_len;
            // Only scan newly arrived bytes plus the 3-byte overlap where a split start code can begin.
            search_from = prev_len.saturating_sub(3).max(prefix_len);
        } else {
            let sync_from = prev_len.saturating_sub(3);
            let Some((pos, sc_len)) = find_next_start_code(&self.buffer, sync_from) else {
                if self.buffer.len() > MAX_UNFRAMED_ANNEX_B_BYTES {
                    let drop_n = self.buffer.len() - 3;
                    self.buffer.drain(..drop_n);
                }
                return out;
            };
            nal_start = pos;
            prefix_len = sc_len;
            search_from = pos + sc_len;
            self.pending_sc_len = Some(sc_len);
        }

        while let Some((next_start, next_prefix_len)) =
            find_next_start_code(&self.buffer, search_from)
        {
            let nal_with_sc = &self.buffer[nal_start..next_start];
            let nal_body = &self.buffer[nal_start + prefix_len..next_start];
            if let Some(frame) = ingest_nal_into(
                self.codec,
                &mut self.current_au,
                &mut self.current_has_vcl,
                &mut self.current_is_keyframe,
                nal_with_sc,
                nal_body,
                pts_us,
            ) {
                out.push(frame);
            }
            nal_start = next_start;
            prefix_len = next_prefix_len;
            search_from = next_start + next_prefix_len;
        }

        // Keep only the trailing partial NAL starting at `nal_start`.
        if nal_start > 0 {
            self.buffer.drain(..nal_start);
        }
        self.pending_sc_len = Some(prefix_len);
        out
    }

    /// Flushes any buffered trailing NAL / access unit on stream EOF.
    pub fn flush(&mut self, pts_us: u64) -> Vec<EncodedVideoFrame> {
        let mut out = Vec::new();
        let sc = self
            .pending_sc_len
            .map(|len| (0usize, len))
            .or_else(|| find_next_start_code(&self.buffer, 0));
        if let Some((nal_start, prefix_len)) = sc {
            let nal_with_sc = &self.buffer[nal_start..];
            let nal_body = &self.buffer[nal_start + prefix_len..];
            if let Some(frame) = ingest_nal_into(
                self.codec,
                &mut self.current_au,
                &mut self.current_has_vcl,
                &mut self.current_is_keyframe,
                nal_with_sc,
                nal_body,
                pts_us,
            ) {
                out.push(frame);
            }
        }
        self.buffer.clear();
        self.pending_sc_len = None;

        if !self.current_au.is_empty() {
            out.push(EncodedVideoFrame {
                codec: self.codec,
                pts_us,
                is_keyframe: self.current_is_keyframe,
                data: std::mem::take(&mut self.current_au),
            });
            self.current_has_vcl = false;
            self.current_is_keyframe = false;
        }
        out
    }
}

fn ingest_nal_into(
    codec: VideoCodec,
    current_au: &mut Vec<u8>,
    current_has_vcl: &mut bool,
    current_is_keyframe: &mut bool,
    nal_with_sc: &[u8],
    nal_body: &[u8],
    pts_us: u64,
) -> Option<EncodedVideoFrame> {
    if nal_body.is_empty() {
        return None;
    }
    let (is_vcl, is_idr, is_au_delimiter) = classify_nal(codec, nal_body[0]);

    let mut emitted = None;
    // Start a new access unit when we already collected a VCL slice and a new
    // parameter set, AUD, or VCL slice arrives.
    if *current_has_vcl && (is_au_delimiter || is_vcl) {
        let next_cap = current_au.len().clamp(4096, 128 * 1024);
        emitted = Some(EncodedVideoFrame {
            codec,
            pts_us,
            is_keyframe: *current_is_keyframe,
            data: std::mem::replace(current_au, Vec::with_capacity(next_cap)),
        });
        *current_has_vcl = false;
        *current_is_keyframe = false;
    }

    current_au.extend_from_slice(nal_with_sc);
    if is_vcl {
        *current_has_vcl = true;
    }
    if is_idr {
        *current_is_keyframe = true;
    }
    emitted
}

/// Finds `(byte_offset, start_code_len)` for the next 3-byte or 4-byte Annex B start code at or after `from`.
fn find_next_start_code(data: &[u8], from: usize) -> Option<(usize, usize)> {
    let len = data.len();
    let mut i = from;
    while i + 3 <= len {
        let rel = data[i..len - 2].iter().position(|&b| b == 0)?;
        i += rel;
        if data[i + 1] == 0 {
            if data[i + 2] == 1 {
                return Some((i, 3));
            }
            if i + 4 <= len && data[i + 2] == 0 && data[i + 3] == 1 {
                return Some((i, 4));
            }
        }
        i += 1;
    }
    None
}

/// Returns `(is_vcl, is_idr_or_cra, starts_new_au)` for the first header byte of a NAL.
fn classify_nal(codec: VideoCodec, header0: u8) -> (bool, bool, bool) {
    match codec {
        VideoCodec::H264 => {
            let nal_type = header0 & 0x1F;
            let is_vcl = (1..=5).contains(&nal_type);
            let is_idr = nal_type == 5;
            // AUD (9), SPS (7), PPS (8), SEI (6) precede a new access unit.
            let starts_new_au = matches!(nal_type, 6..=9);
            (is_vcl, is_idr, starts_new_au)
        }
        VideoCodec::Hevc => {
            let nal_type = (header0 >> 1) & 0x3F;
            let is_vcl = nal_type <= 31;
            let is_idr = matches!(nal_type, 19..=21);
            // VPS (32), SPS (33), PPS (34), AUD (35), PREFIX_SEI (39).
            let starts_new_au = matches!(nal_type, 32..=35 | 39);
            (is_vcl, is_idr, starts_new_au)
        }
    }
}

// ---------------------------------------------------------------------------
// Hardware Video Encoder: NV12 -> H.264 Annex B (Apple AVE V4L2 M2M + SW fallback)
// ---------------------------------------------------------------------------

/// Hardware/software backend used by [`VideoEncoder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VideoEncoderBackend {
    /// Apple AVE V4L2 M2M hardware H.264 encoder (`h264_v4l2m2m` / `v4l2h264enc`).
    AppleAveV4l2M2m,
    /// OpenH264 software fallback (`libopenh264`).
    OpenH264,
    /// x264 low-latency software fallback (`libx264 -preset ultrafast -tune zerolatency`).
    LibX264,
}

/// Configuration for [`VideoEncoder`].
#[derive(Debug, Clone)]
pub struct VideoEncoderConfig {
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub bitrate_bps: u32,
    pub keyframe_interval_frames: u32,
    /// Optional backend override; when `None`, prefers Apple AVE -> OpenH264 -> x264.
    pub backend: Option<VideoEncoderBackend>,
}

impl Default for VideoEncoderConfig {
    fn default() -> Self {
        Self {
            width: 1280,
            height: 720,
            fps: 30,
            bitrate_bps: 1_500_000,
            keyframe_interval_frames: 60,
            backend: None,
        }
    }
}

/// Low-latency `NV12 -> H.264 Annex B` video encoder (zero B-frames, dynamic
/// bitrate, instant IDR keyframe on PLI).
pub struct VideoEncoder {
    config: VideoEncoderConfig,
    backend: VideoEncoderBackend,
    ave_device: Option<PathBuf>,
    v4l2_ctl_path: Option<PathBuf>,
    target_bitrate: Arc<AtomicU32>,
    pli_pending: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
    child: Arc<Mutex<Option<ManagedChild>>>,
    stdin_tx: Option<Sender<VideoFrameNv12>>,
    encoded_rx: Receiver<EncodedVideoFrame>,
    writer_thread: Option<JoinHandle<()>>,
    reader_thread: Option<JoinHandle<()>>,
}

impl VideoEncoder {
    /// Starts the encoder using Apple AVE V4L2 M2M when available, falling back
    /// automatically to `libopenh264` or `libx264` (`zerolatency`).
    pub fn start(config: VideoEncoderConfig) -> Result<Self> {
        if config.width == 0
            || config.height == 0
            || !config.width.is_multiple_of(2)
            || !config.height.is_multiple_of(2)
        {
            return Err(MediaError::InvalidArgument(format!(
                "encoder dimensions must be non-zero even integers, got {}x{}",
                config.width, config.height
            )));
        }
        let expected_nv12 = checked_nv12_bytes(config.width, config.height)?;
        if find_binary("ffmpeg").is_none() {
            return Err(MediaError::MissingTool(
                "ffmpeg binary not found for video encoding".into(),
            ));
        }

        let caps = MediaCapabilities::probe();
        let backend = select_encoder_backend(config.backend, &caps);
        let cmd = build_encoder_command(backend, &config, config.bitrate_bps);
        let mut managed = ManagedChild::spawn(cmd, format!("video-enc-{backend:?}"))?;

        let Some(stdin) = managed.take_stdin() else {
            managed.kill_and_reap();
            return Err(MediaError::ProcessFailed(
                "video encoder stdin pipe unavailable".into(),
            ));
        };
        let Some(stdout) = managed.take_stdout() else {
            managed.kill_and_reap();
            return Err(MediaError::ProcessFailed(
                "video encoder stdout pipe unavailable".into(),
            ));
        };

        let (stdin_tx, stdin_rx) = bounded::<VideoFrameNv12>(2);
        let (encoded_tx, encoded_rx) = bounded::<EncodedVideoFrame>(16);
        let stop_flag = Arc::new(AtomicBool::new(false));
        let target_bitrate = Arc::new(AtomicU32::new(config.bitrate_bps));
        let pli_pending = Arc::new(AtomicBool::new(false));
        let last_pts_us = Arc::new(AtomicU64::new(0));

        let w_stop = Arc::clone(&stop_flag);
        let w_pts = Arc::clone(&last_pts_us);
        let writer_thread = thread::Builder::new()
            .name("enclave-venc-in".into())
            .spawn(move || {
                let mut stdin = stdin;
                while !w_stop.load(Ordering::Acquire) {
                    let Ok(frame) = stdin_rx.recv() else {
                        break;
                    };
                    if frame.data.len() < expected_nv12 {
                        continue;
                    }
                    w_pts.store(frame.pts_us, Ordering::Release);
                    if stdin.write_all(&frame.data[..expected_nv12]).is_err()
                        || stdin.flush().is_err()
                    {
                        break;
                    }
                }
            })?;

        let r_stop = Arc::clone(&stop_flag);
        let r_pts = Arc::clone(&last_pts_us);
        let reader_thread = match thread::Builder::new()
            .name("enclave-venc-out".into())
            .spawn(move || {
                let mut stdout = stdout;
                let mut parser = AnnexBAccessUnitParser::new(VideoCodec::H264);
                let mut chunk = vec![0u8; 32 * 1024];
                while !r_stop.load(Ordering::Acquire) {
                    match stdout.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            let pts = r_pts.load(Ordering::Acquire);
                            for au in parser.push(&chunk[..n], pts) {
                                let _ = encoded_tx.try_send(au);
                            }
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
                let pts = r_pts.load(Ordering::Acquire);
                for au in parser.flush(pts) {
                    let _ = encoded_tx.try_send(au);
                }
            }) {
            Ok(h) => h,
            Err(err) => {
                stop_flag.store(true, Ordering::Release);
                drop(stdin_tx);
                managed.kill_and_reap();
                let _ = writer_thread.join();
                return Err(MediaError::Io(err));
            }
        };

        let v4l2_ctl_path = (backend == VideoEncoderBackend::AppleAveV4l2M2m)
            .then(|| find_binary("v4l2-ctl"))
            .flatten();

        Ok(Self {
            config,
            backend,
            ave_device: caps.apple_ave_device,
            v4l2_ctl_path,
            target_bitrate,
            pli_pending,
            stop_flag,
            child: Arc::new(Mutex::new(Some(managed))),
            stdin_tx: Some(stdin_tx),
            encoded_rx,
            writer_thread: Some(writer_thread),
            reader_thread: Some(reader_thread),
        })
    }

    pub fn backend(&self) -> VideoEncoderBackend {
        self.backend
    }

    pub fn config(&self) -> &VideoEncoderConfig {
        &self.config
    }

    /// Submits a raw `NV12` frame for encoding (non-blocking; drops if encoder is busy).
    pub fn submit_nv12(&self, frame: VideoFrameNv12) -> Result<()> {
        let Some(tx) = &self.stdin_tx else {
            return Err(MediaError::InvalidState(
                "video encoder has been stopped".into(),
            ));
        };
        let _ = tx.try_send(frame);
        Ok(())
    }

    /// Receiver yielding encoded H.264 Annex B access units.
    pub fn encoded_receiver(&self) -> &Receiver<EncodedVideoFrame> {
        &self.encoded_rx
    }

    /// Dynamically updates target bitrate (bps).
    ///
    /// On Apple AVE V4L2 M2M, attempts live `video_bitrate` control update via
    /// `v4l2-ctl` when present; also stores the new target for any restart.
    pub fn set_bitrate(&self, bitrate_bps: u32) {
        let clamped = bitrate_bps.clamp(150_000, 12_000_000);
        self.target_bitrate.store(clamped, Ordering::Release);
        if self.backend == VideoEncoderBackend::AppleAveV4l2M2m
            && let Some(dev) = &self.ave_device
            && let Some(v4l2_ctl) = &self.v4l2_ctl_path
        {
            let _ = Command::new(v4l2_ctl)
                .arg("-d")
                .arg(dev)
                .args(["--set-ctrl", &format!("video_bitrate={clamped}")])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }

    pub fn target_bitrate(&self) -> u32 {
        self.target_bitrate.load(Ordering::Acquire)
    }

    /// Requests an immediate IDR keyframe (e.g. in response to an RTCP PLI).
    ///
    /// On Apple AVE V4L2 M2M, triggers `force_key_frame=1` via `v4l2-ctl` when
    /// available and marks the PLI flag for callers monitoring keyframe state.
    pub fn request_keyframe(&self) {
        self.pli_pending.store(true, Ordering::Release);
        if self.backend == VideoEncoderBackend::AppleAveV4l2M2m
            && let Some(dev) = &self.ave_device
            && let Some(v4l2_ctl) = &self.v4l2_ctl_path
        {
            let _ = Command::new(v4l2_ctl)
                .arg("-d")
                .arg(dev)
                .args(["--set-ctrl", "force_key_frame=1"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }

    pub fn take_pli_pending(&self) -> bool {
        self.pli_pending.swap(false, Ordering::AcqRel)
    }

    /// Stops and reaps the encoder subprocess cleanly.
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        self.stdin_tx.take();
        if let Ok(mut guard) = self.child.lock()
            && let Some(mut child) = guard.take()
        {
            child.kill_and_reap();
        }
        if let Some(handle) = self.writer_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.reader_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for VideoEncoder {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn select_encoder_backend(
    preferred: Option<VideoEncoderBackend>,
    caps: &MediaCapabilities,
) -> VideoEncoderBackend {
    if let Some(b) = preferred {
        return b;
    }
    if caps.has_apple_ave() && ffmpeg_supports_encoder("h264_v4l2m2m") {
        VideoEncoderBackend::AppleAveV4l2M2m
    } else if ffmpeg_supports_encoder("libopenh264") {
        VideoEncoderBackend::OpenH264
    } else {
        VideoEncoderBackend::LibX264
    }
}

fn ffmpeg_supports_encoder(name: &str) -> bool {
    static ENCODERS: OnceLock<String> = OnceLock::new();
    if let Some(table) = ENCODERS.get() {
        return table.contains(name);
    }
    let Ok(out) = Command::new("ffmpeg")
        .args(["-hide_banner", "-encoders"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let table = String::from_utf8_lossy(&out.stdout).into_owned();
    let supported = table.contains(name);
    let _ = ENCODERS.set(table);
    supported
}

/// Builds the `ffmpeg` command line for a given encoder backend (zero B-frames enforced).
pub fn build_encoder_command(
    backend: VideoEncoderBackend,
    cfg: &VideoEncoderConfig,
    bitrate_bps: u32,
) -> Command {
    let size = format!("{}x{}", cfg.width, cfg.height);
    let fps = cfg.fps.to_string();
    let bitrate = format!("{}k", (bitrate_bps / 1000).max(150));
    let keyint = cfg.keyframe_interval_frames.max(1).to_string();

    let mut cmd = Command::new("ffmpeg");
    cmd.args([
        "-hide_banner",
        "-loglevel",
        "error",
        "-f",
        "rawvideo",
        "-pix_fmt",
        "nv12",
        "-s:v",
        &size,
        "-r",
        &fps,
        "-i",
        "pipe:0",
    ]);

    match backend {
        VideoEncoderBackend::AppleAveV4l2M2m => {
            cmd.args([
                "-c:v",
                "h264_v4l2m2m",
                "-pix_fmt",
                "nv12",
                "-bf",
                "0",
                "-g",
                &keyint,
                "-b:v",
                &bitrate,
            ]);
        }
        VideoEncoderBackend::OpenH264 => {
            cmd.args([
                "-c:v",
                "libopenh264",
                "-bf",
                "0",
                "-g",
                &keyint,
                "-b:v",
                &bitrate,
                "-allow_skip_frames",
                "1",
            ]);
        }
        VideoEncoderBackend::LibX264 => {
            cmd.args([
                "-c:v",
                "libx264",
                "-preset",
                "ultrafast",
                "-tune",
                "zerolatency",
                "-profile:v",
                "baseline",
                "-bf",
                "0",
                "-g",
                &keyint,
                "-b:v",
                &bitrate,
                "-x264-params",
                &format!("keyint={keyint}:min-keyint=1:scenecut=0:repeat-headers=1"),
            ]);
        }
    }

    cmd.args(["-flush_packets", "1", "-f", "h264", "pipe:1"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    cmd
}

// ---------------------------------------------------------------------------
// Hardware Video Decoder: H.264/HEVC Annex B -> RGBA8 (Apple AVD VA-API + SW)
// ---------------------------------------------------------------------------

/// Hardware/software backend used by [`VideoDecoder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VideoDecoderBackend {
    /// Apple AVD hardware decode via VA-API (`/dev/dri/renderD128`).
    AppleAvdVaapi,
    /// Software FFmpeg low-delay decode fallback.
    Software,
}

/// Configuration for [`VideoDecoder`].
#[derive(Debug, Clone)]
pub struct VideoDecoderConfig {
    pub codec: VideoCodec,
    pub output_width: u32,
    pub output_height: u32,
    /// Optional backend override; when `None`, prefers Apple AVD VA-API -> Software.
    pub backend: Option<VideoDecoderBackend>,
    /// Optional VA-API render node override (default `/dev/dri/renderD128`).
    pub vaapi_device: Option<PathBuf>,
}

impl VideoDecoderConfig {
    pub fn new(codec: VideoCodec, output_width: u32, output_height: u32) -> Self {
        Self {
            codec,
            output_width,
            output_height,
            backend: None,
            vaapi_device: None,
        }
    }
}

/// Low-delay `H.264/HEVC Annex B -> RGBA8` decoder delivering decoded frames
/// through a bounded 1-slot drop-oldest channel (`LatestFrameReceiver`).
pub struct VideoDecoder {
    config: VideoDecoderConfig,
    backend: VideoDecoderBackend,
    stop_flag: Arc<AtomicBool>,
    child: Arc<Mutex<Option<ManagedChild>>>,
    bitstream_tx: Option<Sender<(u64, Vec<u8>)>>,
    frame_rx: Option<LatestFrameReceiver<VideoFrameRgba>>,
    writer_thread: Option<JoinHandle<()>>,
    reader_thread: Option<JoinHandle<()>>,
}

impl VideoDecoder {
    /// Starts the decoder using Apple AVD VA-API when present, falling back to
    /// software FFmpeg decode.
    pub fn start(config: VideoDecoderConfig) -> Result<Self> {
        if config.output_width == 0 || config.output_height == 0 {
            return Err(MediaError::InvalidArgument(
                "decoder output dimensions must be non-zero".into(),
            ));
        }
        let rgba_bytes = checked_rgba_bytes(config.output_width, config.output_height)?;
        if find_binary("ffmpeg").is_none() {
            return Err(MediaError::MissingTool(
                "ffmpeg binary not found for video decoding".into(),
            ));
        }

        let caps = MediaCapabilities::probe();
        let backend = config.backend.unwrap_or_else(|| {
            if caps.has_apple_avd() {
                VideoDecoderBackend::AppleAvdVaapi
            } else {
                VideoDecoderBackend::Software
            }
        });

        let vaapi_dev = config
            .vaapi_device
            .as_deref()
            .or(caps.vaapi_render_node.as_deref())
            .unwrap_or_else(|| std::path::Path::new("/dev/dri/renderD128"));

        let cmd = build_decoder_command(backend, &config, vaapi_dev);
        let mut managed = ManagedChild::spawn(cmd, format!("video-dec-{backend:?}"))?;

        let Some(stdin) = managed.take_stdin() else {
            managed.kill_and_reap();
            return Err(MediaError::ProcessFailed(
                "video decoder stdin pipe unavailable".into(),
            ));
        };
        let Some(stdout) = managed.take_stdout() else {
            managed.kill_and_reap();
            return Err(MediaError::ProcessFailed(
                "video decoder stdout pipe unavailable".into(),
            ));
        };

        let (bitstream_tx, bitstream_rx) = bounded::<(u64, Vec<u8>)>(16);
        let (frame_tx, frame_rx) = latest_frame_channel::<VideoFrameRgba>();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let last_pts_us = Arc::new(AtomicU64::new(0));
        let out_w = config.output_width;
        let out_h = config.output_height;

        let w_stop = Arc::clone(&stop_flag);
        let w_pts = Arc::clone(&last_pts_us);
        let writer_thread = thread::Builder::new()
            .name("enclave-vdec-in".into())
            .spawn(move || {
                let mut stdin = stdin;
                while !w_stop.load(Ordering::Acquire) {
                    let Ok((pts, au)) = bitstream_rx.recv() else {
                        break;
                    };
                    w_pts.store(pts, Ordering::Release);
                    if stdin.write_all(&au).is_err() {
                        break;
                    }
                    let _ = stdin.flush();
                }
            })?;

        let r_stop = Arc::clone(&stop_flag);
        let r_pts = Arc::clone(&last_pts_us);
        let reader_thread = match thread::Builder::new()
            .name("enclave-vdec-out".into())
            .spawn(move || {
                let mut stdout = stdout;
                let mut recycled_rgba: Option<Vec<u8>> = None;
                while !r_stop.load(Ordering::Acquire) {
                    let mut rgba = match recycled_rgba.take() {
                        Some(buf) if buf.len() == rgba_bytes => buf,
                        _ => vec![0u8; rgba_bytes],
                    };
                    if stdout.read_exact(&mut rgba).is_err() {
                        break;
                    }
                    let pts_us = r_pts.load(Ordering::Acquire);
                    let (sent, evicted) = frame_tx.send_latest_replacing(VideoFrameRgba {
                        width: out_w,
                        height: out_h,
                        pts_us,
                        data: rgba,
                    });
                    if let Some(old) = evicted {
                        recycled_rgba = Some(old.data);
                    }
                    if !sent {
                        break;
                    }
                }
            }) {
            Ok(h) => h,
            Err(err) => {
                stop_flag.store(true, Ordering::Release);
                drop(bitstream_tx);
                managed.kill_and_reap();
                let _ = writer_thread.join();
                return Err(MediaError::Io(err));
            }
        };

        Ok(Self {
            config,
            backend,
            stop_flag,
            child: Arc::new(Mutex::new(Some(managed))),
            bitstream_tx: Some(bitstream_tx),
            frame_rx: Some(frame_rx),
            writer_thread: Some(writer_thread),
            reader_thread: Some(reader_thread),
        })
    }

    pub fn backend(&self) -> VideoDecoderBackend {
        self.backend
    }

    pub fn config(&self) -> &VideoDecoderConfig {
        &self.config
    }

    /// Takes the 1-slot drop-oldest receiver of decoded `RGBA8` video frames.
    pub fn take_frame_receiver(&mut self) -> Option<LatestFrameReceiver<VideoFrameRgba>> {
        self.frame_rx.take()
    }

    /// Feeds an Annex B access unit into the decoder.
    pub fn push_bitstream(&self, pts_us: u64, annex_b_au: Vec<u8>) -> Result<()> {
        let Some(tx) = &self.bitstream_tx else {
            return Err(MediaError::InvalidState(
                "video decoder has been stopped".into(),
            ));
        };
        let _ = tx.try_send((pts_us, annex_b_au));
        Ok(())
    }

    /// Stops and reaps the decoder subprocess cleanly.
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        self.bitstream_tx.take();
        if let Ok(mut guard) = self.child.lock()
            && let Some(mut child) = guard.take()
        {
            child.kill_and_reap();
        }
        if let Some(handle) = self.writer_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.reader_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for VideoDecoder {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Builds the `ffmpeg` command line for hardware (Apple AVD VA-API) or software decode.
pub fn build_decoder_command(
    backend: VideoDecoderBackend,
    cfg: &VideoDecoderConfig,
    vaapi_device: &std::path::Path,
) -> Command {
    let mut cmd = Command::new("ffmpeg");
    cmd.args([
        "-hide_banner",
        "-loglevel",
        "error",
        "-fflags",
        "nobuffer",
        "-flags",
        "low_delay",
        "-probesize",
        "512",
        "-analyzeduration",
        "0",
        "-threads",
        "1",
    ]);

    if backend == VideoDecoderBackend::AppleAvdVaapi {
        cmd.args(["-hwaccel", "vaapi", "-hwaccel_device"])
            .arg(vaapi_device);
    }

    let scale_filter = format!("scale={}:{},format=rgba", cfg.output_width, cfg.output_height);
    cmd.args([
        "-f",
        cfg.codec.ffmpeg_demuxer(),
        "-i",
        "pipe:0",
        "-vf",
        &scale_filter,
        "-pix_fmt",
        "rgba",
        "-flush_packets",
        "1",
        "-f",
        "rawvideo",
        "pipe:1",
    ])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::null());
    cmd
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_solid_nv12(width: usize, height: usize, y: u8, u: u8, v: u8) -> Vec<u8> {
        let mut buf = vec![y; width * height + width * height / 2];
        let uv = &mut buf[width * height..];
        for pair in uv.as_chunks_mut::<2>().0 {
            pair[0] = u;
            pair[1] = v;
        }
        buf
    }

    #[test]
    fn nv12_to_rgba_bt709_and_bt601_color_accuracy() {
        let w = 16;
        let h = 4;

        // Limited-range BT.709 neutral black (Y=16, U=128, V=128) -> (0, 0, 0, 255).
        let black = make_solid_nv12(w, h, 16, 128, 128);
        let rgba = nv12_to_rgba(&black, w, h, ColorMatrix::Bt709, ColorRange::Limited, false)
            .expect("convert black");
        assert_eq!(&rgba[0..4], &[0, 0, 0, 255]);
        assert_eq!(&rgba[rgba.len() - 4..], &[0, 0, 0, 255]);

        // Limited-range BT.709 peak white (Y=235, U=128, V=128) -> (255, 255, 255, 255).
        let white = make_solid_nv12(w, h, 235, 128, 128);
        let rgba = nv12_to_rgba(&white, w, h, ColorMatrix::Bt709, ColorRange::Limited, false)
            .expect("convert white");
        assert_eq!(&rgba[0..4], &[255, 255, 255, 255]);

        // BT.709 Limited pure red: Y=63, U=102, V=240 -> ~(255, 0, 0, 255).
        let red709 = make_solid_nv12(w, h, 63, 102, 240);
        let rgba = nv12_to_rgba(&red709, w, h, ColorMatrix::Bt709, ColorRange::Limited, false)
            .expect("convert bt709 red");
        assert!(rgba[0] >= 250, "R expected >=250, got {}", rgba[0]);
        assert!(rgba[1] <= 5, "G expected <=5, got {}", rgba[1]);
        assert!(rgba[2] <= 5, "B expected <=5, got {}", rgba[2]);
        assert_eq!(rgba[3], 255);

        // BT.601 Limited pure blue: Y=41, U=240, V=110 -> ~(0, 0, 255, 255).
        let blue601 = make_solid_nv12(w, h, 41, 240, 110);
        let rgba = nv12_to_rgba(&blue601, w, h, ColorMatrix::Bt601, ColorRange::Limited, false)
            .expect("convert bt601 blue");
        assert!(rgba[0] <= 5, "R expected <=5, got {}", rgba[0]);
        assert!(rgba[1] <= 5, "G expected <=5, got {}", rgba[1]);
        assert!(rgba[2] >= 250, "B expected >=250, got {}", rgba[2]);
        assert_eq!(rgba[3], 255);

        // BT.601 Full mid-gray: Y=128, U=128, V=128 -> (128, 128, 128, 255).
        let gray = make_solid_nv12(w, h, 128, 128, 128);
        let rgba = nv12_to_rgba(&gray, w, h, ColorMatrix::Bt601, ColorRange::Full, false)
            .expect("convert full gray");
        assert_eq!(&rgba[0..4], &[128, 128, 128, 255]);
    }

    #[test]
    fn nv12_to_rgba_validates_dimensions_and_mirrors_pip() {
        // Odd dimensions must fail cleanly.
        assert!(
            nv12_to_rgba(&[0u8; 32], 3, 2, ColorMatrix::Bt709, ColorRange::Limited, false).is_err()
        );
        // Undersized buffer must fail cleanly.
        assert!(
            nv12_to_rgba(&[0u8; 4], 4, 2, ColorMatrix::Bt709, ColorRange::Limited, false).is_err()
        );

        // Horizontal mirror check: left column dark (Y=16), right column bright (Y=235).
        let mut nv12 = vec![128u8; 4 * 2 * 3 / 2];
        // Row 0 and Row 1: x=0,1 dark; x=2,3 bright
        for row in 0..2 {
            nv12[row * 4] = 16;
            nv12[row * 4 + 1] = 16;
            nv12[row * 4 + 2] = 235;
            nv12[row * 4 + 3] = 235;
        }
        let mirrored = nv12_to_rgba(&nv12, 4, 2, ColorMatrix::Bt709, ColorRange::Limited, true)
            .expect("mirrored convert");
        assert_eq!(mirrored[0], 255, "mirrored x=0 should now be bright");
        assert_eq!(mirrored[3 * 4], 0, "mirrored x=3 should now be dark");
    }

    #[test]
    fn latest_frame_channel_drops_stale_frames_without_blocking() {
        let (tx, rx) = latest_frame_channel::<u32>();
        assert!(tx.send_latest(1));
        assert!(tx.send_latest(2));
        assert!(tx.send_latest(3));
        assert_eq!(tx.dropped_frames(), 2);
        assert_eq!(rx.try_recv().unwrap(), 3);
        assert!(rx.try_recv().is_err());

        drop(rx);
        assert!(!tx.send_latest(4), "send after receiver drop must return false");
    }

    #[test]
    fn annex_b_parser_splits_keyframe_and_delta_access_units() {
        let mut parser = AnnexBAccessUnitParser::new(VideoCodec::H264);
        let mut stream = Vec::new();
        // AU 1: SPS (0x67) + PPS (0x68) + IDR (0x65)
        stream.extend_from_slice(&[0, 0, 0, 1, 0x67, 0x42, 0x00, 0x1E]);
        stream.extend_from_slice(&[0, 0, 0, 1, 0x68, 0xCE, 0x3C, 0x80]);
        stream.extend_from_slice(&[0, 0, 1, 0x65, 0x88, 0x84, 0x21]);
        // AU 2: non-IDR slice (0x41)
        stream.extend_from_slice(&[0, 0, 0, 1, 0x41, 0x9A, 0x22, 0x11]);

        // Feed in small irregular slices to test streaming boundary handling.
        let mut frames = Vec::new();
        for chunk in stream.chunks(5) {
            frames.extend(parser.push(chunk, 1000));
        }
        frames.extend(parser.flush(2000));

        assert_eq!(frames.len(), 2, "expected 2 access units, got {}", frames.len());
        assert!(frames[0].is_keyframe, "first AU must be IDR keyframe");
        assert!(!frames[1].is_keyframe, "second AU must be non-IDR");
    }

    #[test]
    fn camera_capture_lazy_and_drop_reaps_process() {
        let mut cam = CameraCapture::new(CameraCaptureConfig {
            width: 16,
            height: 16,
            fps: 30,
            ..Default::default()
        })
        .expect("create idle camera controller");

        // Must NOT spawn anything until start_camera() is called.
        assert!(!cam.is_running());

        // Start with a harmless offline process (never touches real camera).
        let mut cmd = Command::new("sleep");
        cmd.arg("30");
        cam.start_with_command(cmd).expect("start synthetic cam");
        assert!(cam.is_running());

        let pid = cam
            .child
            .lock()
            .unwrap()
            .as_ref()
            .and_then(ManagedChild::id)
            .expect("child pid");

        drop(cam);

        #[cfg(unix)]
        {
            let alive = unsafe { libc::kill(pid as libc::pid_t, 0) };
            assert_eq!(alive, -1, "camera child pid {pid} must be reaped on Drop");
        }
    }

    #[test]
    fn encoder_and_decoder_command_builders_enforce_low_latency_flags() {
        let enc_cfg = VideoEncoderConfig::default();
        let ave_cmd = build_encoder_command(
            VideoEncoderBackend::AppleAveV4l2M2m,
            &enc_cfg,
            1_500_000,
        );
        let ave_args: Vec<String> = ave_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(ave_args.contains(&"h264_v4l2m2m".to_owned()));
        assert!(ave_args.windows(2).any(|w| w == ["-bf", "0"]));

        let dec_cfg = VideoDecoderConfig::new(VideoCodec::Hevc, 1280, 720);
        let avd_cmd = build_decoder_command(
            VideoDecoderBackend::AppleAvdVaapi,
            &dec_cfg,
            std::path::Path::new("/dev/dri/renderD128"),
        );
        let avd_args: Vec<String> = avd_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(avd_args.contains(&"vaapi".to_owned()));
        assert!(avd_args.contains(&"hevc".to_owned()));
        assert!(avd_args.contains(&"nobuffer".to_owned()));
    }

    #[test]
    fn synthetic_h264_encode_decode_roundtrip_offline() {
        if find_binary("ffmpeg").is_none() || !ffmpeg_supports_encoder("libx264") {
            return;
        }
        let w = 64u32;
        let h = 64u32;
        let enc = VideoEncoder::start(VideoEncoderConfig {
            width: w,
            height: h,
            fps: 30,
            bitrate_bps: 300_000,
            keyframe_interval_frames: 15,
            backend: Some(VideoEncoderBackend::LibX264),
        })
        .expect("start software h264 encoder");

        let mut dec = VideoDecoder::start(VideoDecoderConfig {
            codec: VideoCodec::H264,
            output_width: w,
            output_height: h,
            backend: Some(VideoDecoderBackend::Software),
            vaapi_device: None,
        })
        .expect("start software h264 decoder");
        let dec_rx = dec.take_frame_receiver().expect("take decoder receiver");

        // Feed synthetic limited-range white NV12 frames paced at 30 fps (zero camera hardware).
        let white_nv12 = make_solid_nv12(w as usize, h as usize, 235, 128, 128);
        let mut saw_keyframe = false;
        let mut saw_decoded_rgba = false;

        for i in 0..20u64 {
            enc.submit_nv12(VideoFrameNv12 {
                width: w,
                height: h,
                pts_us: i * 33_333,
                data: white_nv12.clone(),
            })
            .expect("submit nv12");

            while let Ok(au) = enc
                .encoded_receiver()
                .recv_timeout(std::time::Duration::from_millis(40))
            {
                if au.is_keyframe {
                    saw_keyframe = true;
                }
                dec.push_bitstream(au.pts_us, au.data)
                    .expect("push bitstream");
            }

            if let Ok(rgba) = dec_rx
                .as_channel()
                .recv_timeout(std::time::Duration::from_millis(20))
            {
                assert_eq!(rgba.width, w);
                assert_eq!(rgba.height, h);
                assert_eq!(rgba.data.len(), (w * h * 4) as usize);
                // Decoded white frame should be bright across R, G, B.
                assert!(rgba.data[0] > 200, "expected bright R, got {}", rgba.data[0]);
                assert!(rgba.data[1] > 200, "expected bright G, got {}", rgba.data[1]);
                assert!(rgba.data[2] > 200, "expected bright B, got {}", rgba.data[2]);
                assert_eq!(rgba.data[3], 255);
                saw_decoded_rgba = true;
                break;
            }
        }
        enc.stop();
        dec.stop();
        assert!(saw_keyframe, "encoder must emit at least one H.264 IDR keyframe");
        assert!(
            saw_decoded_rgba,
            "decoder must produce at least one decoded RGBA8 frame"
        );
    }

    #[test]
    fn nv12_to_rgba_mirrored_and_unmirrored_match_reference_across_widths() {
        // Test widths covering pure scalar (<8), exact NEON multiples (8, 16), and NEON+tail (10, 14, 18, 26).
        for width in [2usize, 6, 8, 10, 14, 16, 18, 26] {
            let height = 6usize;
            let mut nv12 = vec![0u8; width * height * 3 / 2];
            for (i, b) in nv12.iter_mut().enumerate() {
                *b = ((i * 53 + 17) & 0xff) as u8;
            }
            for matrix in [ColorMatrix::Bt601, ColorMatrix::Bt709] {
                for range in [ColorRange::Limited, ColorRange::Full] {
                    let normal = nv12_to_rgba(&nv12, width, height, matrix, range, false).unwrap();
                    let mirrored = nv12_to_rgba(&nv12, width, height, matrix, range, true).unwrap();
                    let c = YuvCoeffs::new(matrix, range);
                    let y_len = width * height;
                    for row in 0..height {
                        for x in 0..width {
                            let y = (i32::from(nv12[row * width + x]) - c.y_offset).max(0);
                            let uv_off = y_len + (row / 2) * width + (x & !1);
                            let d = i32::from(nv12[uv_off]) - 128;
                            let e = i32::from(nv12[uv_off + 1]) - 128;
                            let r = ((c.cy * y + c.crv * e + 512) >> 10).clamp(0, 255) as u8;
                            let g = ((c.cy * y + c.cgu * d + c.cgv * e + 512) >> 10)
                                .clamp(0, 255) as u8;
                            let b = ((c.cy * y + c.cbu * d + 512) >> 10).clamp(0, 255) as u8;
                            let expected = [r, g, b, 255];

                            let n_off = (row * width + x) * 4;
                            assert_eq!(
                                &normal[n_off..n_off + 4],
                                &expected,
                                "normal mismatch w={width} row={row} x={x} {matrix:?}/{range:?}"
                            );
                            let m_off = (row * width + (width - 1 - x)) * 4;
                            assert_eq!(
                                &mirrored[m_off..m_off + 4],
                                &expected,
                                "mirror mismatch w={width} row={row} x={x} {matrix:?}/{range:?}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn annex_b_parser_handles_split_start_codes_all_chunk_sizes_and_bounds_garbage() {
        let mut stream = Vec::new();
        // Leading junk before first start code
        stream.extend_from_slice(&[0xff, 0x00, 0xaa]);
        // AU 1: 4-byte SPS + 3-byte PPS + 4-byte IDR containing trailing zero run
        stream.extend_from_slice(&[0, 0, 0, 1, 0x67, 0x42, 0x00, 0x1e]);
        stream.extend_from_slice(&[0, 0, 1, 0x68, 0xce, 0x3c, 0x80]);
        stream.extend_from_slice(&[0, 0, 0, 1, 0x65, 0x88, 0x00, 0x00, 0x00]);
        // AU 2: 4-byte non-IDR slice
        stream.extend_from_slice(&[0, 0, 0, 1, 0x41, 0x9a, 0x22, 0x11]);
        // AU 3: 3-byte non-IDR slice
        stream.extend_from_slice(&[0, 0, 1, 0x41, 0xbb, 0xcc]);

        let mut baseline_parser = AnnexBAccessUnitParser::new(VideoCodec::H264);
        let mut baseline = baseline_parser.push(&stream, 100);
        baseline.extend(baseline_parser.flush(100));
        assert_eq!(baseline.len(), 3);
        assert!(baseline[0].is_keyframe);
        assert!(!baseline[1].is_keyframe);
        assert!(!baseline[2].is_keyframe);

        for chunk_size in [1usize, 2, 3, 4, 5, 7, 13] {
            let mut p = AnnexBAccessUnitParser::new(VideoCodec::H264);
            let mut got = Vec::new();
            for chunk in stream.chunks(chunk_size) {
                got.extend(p.push(chunk, 100));
            }
            got.extend(p.flush(100));
            assert_eq!(got.len(), baseline.len(), "chunk_size={chunk_size}");
            for (g, b) in got.iter().zip(baseline.iter()) {
                assert_eq!(g.is_keyframe, b.is_keyframe, "chunk_size={chunk_size}");
                assert_eq!(g.data, b.data, "chunk_size={chunk_size}");
            }
        }

        // Unframed garbage > MAX_UNFRAMED_ANNEX_B_BYTES must be bounded and still resync cleanly.
        let mut p = AnnexBAccessUnitParser::new(VideoCodec::H264);
        let junk = vec![0x55u8; 1024 * 1024];
        for _ in 0..18 {
            assert!(p.push(&junk, 0).is_empty());
        }
        assert!(p.buffer.len() <= MAX_UNFRAMED_ANNEX_B_BYTES);
        assert!(p.push(&[0, 0, 0, 1, 0x65, 0x11, 0x22], 50).is_empty());
        let flushed = p.flush(50);
        assert_eq!(flushed.len(), 1);
        assert!(flushed[0].is_keyframe);
    }

    #[test]
    fn latest_frame_channel_recycles_evicted_and_frees_on_drop() {
        let (tx, rx) = latest_frame_channel::<Vec<u8>>();
        let (sent1, ev1) = tx.send_latest_replacing(vec![1u8; 1024]);
        assert!(sent1);
        assert!(ev1.is_none());

        let (sent2, ev2) = tx.send_latest_replacing(vec![2u8; 1024]);
        assert!(sent2);
        assert_eq!(ev2.unwrap()[0], 1);

        // Dropping receiver must immediately release any unread frame inside the slot.
        let drop_flag = Arc::new(AtomicBool::new(false));
        struct DropTracker(Arc<AtomicBool>);
        impl Drop for DropTracker {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let (tx2, rx2) = latest_frame_channel::<DropTracker>();
        assert!(tx2.send_latest(DropTracker(Arc::clone(&drop_flag))));
        assert!(!drop_flag.load(Ordering::Acquire));
        drop(rx2);
        assert!(
            drop_flag.load(Ordering::Acquire),
            "unread frame must drop immediately when receiver drops"
        );
        assert!(!tx2.send_latest(DropTracker(Arc::clone(&drop_flag))));
        drop(rx);
        assert!(tx.is_closed());
    }
}
