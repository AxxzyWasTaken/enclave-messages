//! Release microbenchmarks and allocation counters for `enclave-media` hot paths.
//!
//! Run with:
//! `cargo test --release -p enclave-media --test perf_bench -- --ignored --nocapture --test-threads=1`

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use enclave_media::audio_io::{AudioFrame, AudioJitterBuffer, JitterPop};
use enclave_media::video_io::{
    AnnexBAccessUnitParser, ColorMatrix, ColorRange, VideoCodec, nv12_to_rgba_into,
};
use enclave_media::voice_recorder::{WaveformAccumulator, compute_rms_i16};

struct CountingAlloc;

static ALLOC_COUNT: AtomicU64 = AtomicU64::new(0);
static ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(new_size as u64, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

fn reset_allocs() {
    ALLOC_COUNT.store(0, Ordering::SeqCst);
    ALLOC_BYTES.store(0, Ordering::SeqCst);
}

fn read_allocs() -> (u64, u64) {
    (
        ALLOC_COUNT.load(Ordering::SeqCst),
        ALLOC_BYTES.load(Ordering::SeqCst),
    )
}

#[test]
#[ignore]
fn bench_enclave_media_hot_paths() {
    println!("=== enclave-media hot-path microbenchmarks ===");

    // 1. NV12 -> RGBA8 720p (1280x720) unmirrored & mirrored
    let w = 1280usize;
    let h = 720usize;
    let mut nv12 = vec![0u8; w * h * 3 / 2];
    for (i, b) in nv12.iter_mut().enumerate() {
        *b = ((i * 73 + 19) & 0xff) as u8;
    }
    let mut rgba = vec![0u8; w * h * 4];

    for (label, mirror) in [("nv12_to_rgba_720p_normal", false), ("nv12_to_rgba_720p_mirror", true)] {
        // Warmup
        for _ in 0..5 {
            nv12_to_rgba_into(&nv12, w, h, ColorMatrix::Bt709, ColorRange::Limited, mirror, &mut rgba).unwrap();
        }
        let iters = 200u64;
        reset_allocs();
        let t0 = Instant::now();
        for _ in 0..iters {
            nv12_to_rgba_into(
                black_box(&nv12),
                w,
                h,
                ColorMatrix::Bt709,
                ColorRange::Limited,
                mirror,
                black_box(&mut rgba),
            )
            .unwrap();
            black_box(rgba[0]);
        }
        let dt = t0.elapsed();
        let (allocs, bytes) = read_allocs();
        let ms_per_frame = dt.as_secs_f64() * 1000.0 / iters as f64;
        let fps = iters as f64 / dt.as_secs_f64();
        println!(
            "{label:32}: {ms_per_frame:7.3} ms/frame ({fps:7.1} fps) | allocs={allocs} bytes={bytes}"
        );
    }

    // 2. compute_rms_i16 + WaveformAccumulator (480 samples = 20ms @ 24kHz)
    let pcm: Vec<i16> = (0..480)
        .map(|i| (((i * 97) % 32768) - 16384) as i16)
        .collect();
    {
        let iters = 200_000u64;
        reset_allocs();
        let t0 = Instant::now();
        let mut acc_rms = 0.0f32;
        for _ in 0..iters {
            acc_rms += compute_rms_i16(black_box(&pcm));
        }
        let dt = t0.elapsed();
        black_box(acc_rms);
        let (allocs, bytes) = read_allocs();
        let ns_op = dt.as_nanos() as f64 / iters as f64;
        println!(
            "{:32}: {ns_op:7.1} ns/chunk ({:.1} M chunks/s) | allocs={allocs} bytes={bytes}",
            "compute_rms_i16_480",
            iters as f64 / dt.as_secs_f64() / 1e6
        );
    }

    {
        let mut acc = WaveformAccumulator::new(24_000);
        // Pre-warm history capacity
        let iters = 50_000u64;
        reset_allocs();
        let t0 = Instant::now();
        for _ in 0..iters {
            let upd = acc.push_samples(black_box(&pcm));
            black_box(upd.level);
        }
        let dt = t0.elapsed();
        let (allocs, bytes) = read_allocs();
        let ns_op = dt.as_nanos() as f64 / iters as f64;
        println!(
            "{:32}: {ns_op:7.1} ns/chunk | allocs={allocs} bytes={bytes}",
            "waveform_acc_push_50k"
        );
    }

    // 3. AudioJitterBuffer steady-state push+pop (reordered pairs)
    {
        let mut jb = AudioJitterBuffer::new(2, 8, 480);
        let template_pcm = vec![1234i16; 480];
        // Pre-build frames so we measure only jitter buffer ops + allocs
        let frames: Vec<AudioFrame> = (0..40_000u32)
            .map(|i| {
                // Swap every odd/even pair to simulate mild reordering
                let seq = if i % 2 == 0 { i + 1 } else { i - 1 } as u16;
                AudioFrame {
                    seq,
                    timestamp_samples: u64::from(seq) * 480,
                    sample_rate: 24_000,
                    channels: 1,
                    pcm: template_pcm.clone(),
                }
            })
            .collect();
        let count = frames.len() as u64;
        reset_allocs();
        let t0 = Instant::now();
        let mut played = 0u64;
        for f in frames {
            jb.push(f);
            if matches!(jb.pop(), JitterPop::Frame(_)) {
                played += 1;
            }
        }
        let dt = t0.elapsed();
        let (allocs, bytes) = read_allocs();
        let ns_op = dt.as_nanos() as f64 / count as f64;
        println!(
            "{:32}: {ns_op:7.1} ns/frame (played={played}) | allocs={allocs} bytes={bytes}",
            "jitter_buffer_push_pop_40k"
        );
    }

    // 4. AnnexBAccessUnitParser streaming chunked 64 KiB IDR frames (4 KiB pipe reads)
    {
        // Build 32 frames: SPS + PPS + 64 KiB IDR slice
        let mut stream = Vec::with_capacity(32 * 66_000);
        for f in 0..32u8 {
            stream.extend_from_slice(&[0, 0, 0, 1, 0x67, 0x42, 0xe0, 0x1f]);
            stream.extend_from_slice(&[0, 0, 0, 1, 0x68, 0xce, 0x3c, 0x80]);
            stream.extend_from_slice(&[0, 0, 0, 1, 0x65]);
            for i in 0..65_536usize {
                // Avoid accidental start codes
                stream.push(((i.wrapping_mul(31) ^ usize::from(f)) & 0xfe | 0x01) as u8);
            }
        }

        let iters = 20u64;
        reset_allocs();
        let t0 = Instant::now();
        let mut total_aus = 0usize;
        for _ in 0..iters {
            let mut parser = AnnexBAccessUnitParser::new(VideoCodec::H264);
            for chunk in stream.chunks(4096) {
                total_aus += parser.push(black_box(chunk), 1000).len();
            }
            total_aus += parser.flush(1000).len();
        }
        let dt = t0.elapsed();
        let (allocs, bytes) = read_allocs();
        let total_mb = (stream.len() as f64 * iters as f64) / (1024.0 * 1024.0);
        let mb_s = total_mb / dt.as_secs_f64();
        println!(
            "{:32}: {:7.2} ms total ({mb_s:7.1} MB/s, aus={total_aus}) | allocs={allocs} bytes={bytes}",
            "annexb_parser_64k_4kchunks",
            dt.as_secs_f64() * 1000.0
        );
    }
}
