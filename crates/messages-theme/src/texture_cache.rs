//! Async off-thread image decode and bounded 64 MB LRU GPU [`TextureCache`].

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;

use crossbeam_channel::{Receiver, Sender, unbounded};
use image::imageops::FilterType;
use image::{DynamicImage, ImageDecoder, ImageReader};
use rust_glass::Waker;
use rust_glass::prelude::{Context, ImageId};

/// Resolution cap and eviction lifetime tier for decoded images.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ImageRole {
    Avatar,
    TimelineThumb,
    LightboxFull,
}

impl ImageRole {
    /// Maximum longest-edge pixel dimension for this [`ImageRole`].
    pub const fn max_edge_px(self) -> u32 {
        match self {
            ImageRole::Avatar => 128,
            ImageRole::TimelineThumb => 720,
            ImageRole::LightboxFull => 2560,
        }
    }

    const fn index(self) -> usize {
        match self {
            ImageRole::Avatar => 0,
            ImageRole::TimelineThumb => 1,
            ImageRole::LightboxFull => 2,
        }
    }
}

/// Uploaded GPU texture handle and pixel dimensions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TextureEntry {
    pub image_id: ImageId,
    pub width: u32,
    pub height: u32,
}

/// Lookup result returned by [`TextureCache::get_or_request`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextureState {
    Pending,
    Ready(TextureEntry),
    Failed,
}

/// Diagnostic snapshot of texture cache occupancy and pending decode work.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TextureCacheStats {
    pub entry_count: usize,
    pub total_bytes: usize,
    pub pending_jobs: usize,
    pub budget_bytes: usize,
}

/// Default GPU RGBA texture cache budget (`64 MiB`).
pub const DEFAULT_CACHE_BUDGET_BYTES: usize = 64 * 1024 * 1024;

/// Maximum number of GPU texture uploads performed in a single frame to keep 120 Hz frame times flat.
pub const MAX_UPLOADS_PER_FRAME: usize = 2;

const WORKER_THREADS: usize = 2;
const ROLE_COUNT: usize = 3;
const MAX_FAILED_PER_ROLE: usize = 512;
const MAX_DECODE_DIM_PX: u32 = 65_535;
const MAX_DECODE_ALLOC_BYTES: u64 = 512 * 1024 * 1024;

struct DecodeJob {
    path: PathBuf,
    role: ImageRole,
    job_id: u64,
}

struct DecodedRgba {
    width: u32,
    height: u32,
    rgba: Vec<u8>,
}

struct DecodeResult {
    path: PathBuf,
    role: ImageRole,
    job_id: u64,
    outcome: Result<DecodedRgba, String>,
}

struct CachedTexture {
    entry: TextureEntry,
    bytes: usize,
    last_used_frame: u64,
    access_seq: u64,
}

fn decode_and_resize(path: &Path, role: ImageRole) -> Result<DecodedRgba, String> {
    let mut reader = ImageReader::open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?
        .with_guessed_format()
        .map_err(|e| format!("guess format {}: {e}", path.display()))?;

    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_DECODE_DIM_PX);
    limits.max_image_height = Some(MAX_DECODE_DIM_PX);
    limits.max_alloc = Some(MAX_DECODE_ALLOC_BYTES);
    reader.limits(limits);

    let mut decoder = reader
        .into_decoder()
        .map_err(|e| format!("decoder {}: {e}", path.display()))?;
    let orientation = decoder.orientation().ok();
    let mut img = DynamicImage::from_decoder(decoder)
        .map_err(|e| format!("decode {}: {e}", path.display()))?;
    if let Some(orient) = orientation {
        img.apply_orientation(orient);
    }

    let max_edge = role.max_edge_px();
    let (w, h) = (img.width(), img.height());
    if w == 0 || h == 0 {
        return Err(format!("empty image dimensions {}x{}", w, h));
    }
    if w > max_edge || h > max_edge {
        img = img.resize(max_edge, max_edge, FilterType::CatmullRom);
    }

    let rgba_img = img.to_rgba8();
    let (out_w, out_h) = rgba_img.dimensions();
    Ok(DecodedRgba {
        width: out_w,
        height: out_h,
        rgba: rgba_img.into_raw(),
    })
}

/// Bounded LRU GPU texture cache with async image decode workers.
pub struct TextureCache {
    waker: Arc<Mutex<Option<Waker>>>,
    job_tx: Sender<DecodeJob>,
    res_rx: Receiver<DecodeResult>,
    entries: [HashMap<PathBuf, CachedTexture>; ROLE_COUNT],
    pending: [HashMap<PathBuf, u64>; ROLE_COUNT],
    failed: [HashSet<PathBuf>; ROLE_COUNT],
    next_job_id: u64,
    total_bytes: usize,
    budget_bytes: usize,
    access_counter: u64,
}

impl TextureCache {
    /// Create a new [`TextureCache`] with the default `64 MiB` budget that wakes `waker`
    /// when background decodes complete.
    pub fn new(waker: Option<Waker>) -> Self {
        Self::with_budget(waker, DEFAULT_CACHE_BUDGET_BYTES)
    }

    /// Create a new [`TextureCache`] with an explicit byte budget (useful for testing or low-RAM tuning).
    pub fn with_budget(waker: Option<Waker>, budget_bytes: usize) -> Self {
        let shared_waker = Arc::new(Mutex::new(waker));
        let (job_tx, job_rx) = unbounded::<DecodeJob>();
        let (res_tx, res_rx) = unbounded::<DecodeResult>();

        for idx in 0..WORKER_THREADS {
            let rx = job_rx.clone();
            let tx = res_tx.clone();
            let wake_slot = Arc::clone(&shared_waker);
            let _ = thread::Builder::new()
                .name(format!("messages-img-{idx}"))
                .spawn(move || {
                    while let Ok(job) = rx.recv() {
                        let outcome = decode_and_resize(&job.path, job.role);
                        if let Err(ref err) = outcome {
                            log::debug!(
                                "texture decode failed for {:?} ({:?}): {}",
                                job.path,
                                job.role,
                                err
                            );
                        }
                        if tx
                            .send(DecodeResult {
                                path: job.path,
                                role: job.role,
                                job_id: job.job_id,
                                outcome,
                            })
                            .is_err()
                        {
                            break;
                        }
                        if let Ok(guard) = wake_slot.lock()
                            && let Some(w) = guard.as_ref()
                        {
                            w.wake();
                        }
                    }
                });
        }

        Self {
            waker: shared_waker,
            job_tx,
            res_rx,
            entries: std::array::from_fn(|_| HashMap::new()),
            pending: std::array::from_fn(|_| HashMap::new()),
            failed: std::array::from_fn(|_| HashSet::new()),
            next_job_id: 1,
            total_bytes: 0,
            budget_bytes,
            access_counter: 0,
        }
    }

    /// Update the window [`Waker`] once the window has been created.
    pub fn set_waker(&mut self, waker: Option<Waker>) {
        if let Ok(mut guard) = self.waker.lock() {
            *guard = waker;
        }
    }

    fn next_seq(&mut self) -> u64 {
        self.access_counter = self.access_counter.wrapping_add(1);
        self.access_counter
    }

    /// Look up an already-uploaded texture without enqueuing an async decode on miss.
    pub fn get_cached(&mut self, ctx: &Context, path: &Path, role: ImageRole) -> Option<TextureEntry> {
        let ridx = role.index();
        let seq = self.next_seq();
        let cached = self.entries[ridx].get_mut(path)?;
        cached.last_used_frame = ctx.frame;
        cached.access_seq = seq;
        Some(cached.entry)
    }

    /// Look up an already-uploaded image or enqueue an off-thread decode for `(path, role)`.
    ///
    /// Performs zero heap allocations on cache hit, failed hit, or already-pending hit.
    pub fn get_or_request(
        &mut self,
        ctx: &mut Context,
        path: &Path,
        role: ImageRole,
    ) -> TextureState {
        let ridx = role.index();
        let seq = self.next_seq();
        if let Some(cached) = self.entries[ridx].get_mut(path) {
            cached.last_used_frame = ctx.frame;
            cached.access_seq = seq;
            return TextureState::Ready(cached.entry);
        }
        if self.failed[ridx].contains(path) {
            return TextureState::Failed;
        }
        if !self.pending[ridx].contains_key(path) {
            let job_id = self.next_job_id;
            self.next_job_id = self.next_job_id.wrapping_add(1).max(1);
            let owned = path.to_path_buf();
            self.pending[ridx].insert(owned.clone(), job_id);
            let _ = self.job_tx.send(DecodeJob {
                path: owned,
                role,
                job_id,
            });
        }
        TextureState::Pending
    }

    /// Clear any cached failure and stale in-flight decode state for `path` across all roles
    /// (e.g., after an attachment finishes downloading and is now complete on disk).
    pub fn invalidate_failed_path(&mut self, path: &Path) {
        for ridx in 0..ROLE_COUNT {
            self.failed[ridx].remove(path);
            self.pending[ridx].remove(path);
        }
    }

    /// Clear all cached failures across all roles.
    pub fn invalidate_all_failed(&mut self) {
        for failed in &mut self.failed {
            failed.clear();
        }
    }

    /// Evict `path` across all roles (uploaded texture and failure state), e.g., when an on-disk
    /// image is replaced in place.
    pub fn invalidate_path(&mut self, ctx: &mut Context, path: &Path) {
        for ridx in 0..ROLE_COUNT {
            if let Some(removed) = self.entries[ridx].remove(path) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.bytes);
                ctx.remove_image(removed.entry.image_id);
            }
            self.failed[ridx].remove(path);
            self.pending[ridx].remove(path);
        }
    }

    /// Drain at most 2 decoded images per frame into `ctx.add_image` and enforce LRU eviction.
    /// Returns the number of textures uploaded this frame.
    pub fn pump_uploads(&mut self, ctx: &mut Context) -> usize {
        let mut uploaded = 0usize;
        let mut drained = 0usize;

        while drained < MAX_UPLOADS_PER_FRAME {
            let Ok(res) = self.res_rx.try_recv() else {
                break;
            };
            let ridx = res.role.index();
            // Discard stale in-flight decodes whose role was evicted or whose path was invalidated
            // while decoding so closed Lightbox textures or partial downloads cannot leak into cache.
            if self.pending[ridx].get(&res.path).copied() != Some(res.job_id) {
                continue;
            }
            drained += 1;
            self.pending[ridx].remove(&res.path);

            match res.outcome {
                Ok(decoded) => {
                    let bytes = decoded.rgba.len();
                    let image_id = ctx.add_image(decoded.width, decoded.height, decoded.rgba);
                    let entry = TextureEntry {
                        image_id,
                        width: decoded.width,
                        height: decoded.height,
                    };
                    let seq = self.next_seq();
                    if let Some(old) = self.entries[ridx].insert(
                        res.path,
                        CachedTexture {
                            entry,
                            bytes,
                            last_used_frame: ctx.frame,
                            access_seq: seq,
                        },
                    ) {
                        self.total_bytes = self.total_bytes.saturating_sub(old.bytes);
                        ctx.remove_image(old.entry.image_id);
                    }
                    self.total_bytes = self.total_bytes.saturating_add(bytes);
                    uploaded += 1;
                }
                Err(_) => {
                    if self.failed[ridx].len() >= MAX_FAILED_PER_ROLE {
                        self.failed[ridx].clear();
                    }
                    self.failed[ridx].insert(res.path);
                }
            }
        }

        if !self.res_rx.is_empty() {
            ctx.request_repaint();
        }

        self.evict_over_budget(ctx);
        uploaded
    }

    fn total_entries(&self) -> usize {
        self.entries.iter().map(HashMap::len).sum()
    }

    fn evict_over_budget(&mut self, ctx: &mut Context) {
        while self.total_bytes > self.budget_bytes && self.total_entries() > 0 {
            // Prefer evicting the oldest entry not used in the current frame; if all entries
            // were touched this frame (or budget is very tight), fall back to strict global LRU
            // unless only a single freshly-uploaded entry remains that is itself larger than budget.
            let candidate = self
                .entries
                .iter()
                .enumerate()
                .flat_map(|(ridx, map)| map.iter().map(move |(k, v)| (ridx, k, v)))
                .filter(|(_, _, v)| v.last_used_frame < ctx.frame)
                .min_by_key(|(_, _, v)| (v.last_used_frame, v.access_seq))
                .or_else(|| {
                    if self.total_entries() > 1 || self.budget_bytes == 0 {
                        self.entries
                            .iter()
                            .enumerate()
                            .flat_map(|(ridx, map)| map.iter().map(move |(k, v)| (ridx, k, v)))
                            .min_by_key(|(_, _, v)| (v.last_used_frame, v.access_seq))
                    } else {
                        None
                    }
                })
                .map(|(ridx, k, _)| (ridx, k.clone()));

            let Some((victim_role, victim_path)) = candidate else {
                break;
            };
            if let Some(removed) = self.entries[victim_role].remove(&victim_path) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.bytes);
                ctx.remove_image(removed.entry.image_id);
            }
        }
    }

    /// Explicitly evict all cached textures belonging to `role` (e.g. `LightboxFull` on close)
    /// and invalidate any in-flight decode jobs for that role.
    pub fn evict_role(&mut self, ctx: &mut Context, role: ImageRole) {
        let ridx = role.index();
        for (_, removed) in self.entries[ridx].drain() {
            self.total_bytes = self.total_bytes.saturating_sub(removed.bytes);
            ctx.remove_image(removed.entry.image_id);
        }
        self.pending[ridx].clear();
        self.failed[ridx].clear();
    }

    /// Return current cache occupancy and budget stats.
    pub fn stats(&self) -> TextureCacheStats {
        TextureCacheStats {
            entry_count: self.total_entries(),
            total_bytes: self.total_bytes,
            pending_jobs: self.pending.iter().map(HashMap::len).sum(),
            budget_bytes: self.budget_bytes,
        }
    }
}
