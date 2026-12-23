//! Async off-thread image decode and bounded 64 MB LRU GPU [`TextureCache`] contract.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use rust_glass::Waker;
use rust_glass::prelude::{Context, ImageId};

/// Resolution cap and eviction lifetime tier for decoded images.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ImageRole {
    Avatar,
    TimelineThumb,
    LightboxFull,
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

/// Bounded LRU GPU texture cache with async image decode workers.
pub struct TextureCache {
    waker: Option<Waker>,
    entries: HashMap<(PathBuf, ImageRole), (TextureEntry, usize, u64)>,
    total_bytes: usize,
    budget_bytes: usize,
}

impl TextureCache {
    /// Create a new [`TextureCache`] that wakes `waker` when background decodes complete.
    pub fn new(waker: Option<Waker>) -> Self {
        Self {
            waker,
            entries: HashMap::new(),
            total_bytes: 0,
            budget_bytes: DEFAULT_CACHE_BUDGET_BYTES,
        }
    }

    /// Update the window [`Waker`] once the window has been created.
    pub fn set_waker(&mut self, waker: Option<Waker>) {
        self.waker = waker;
    }

    /// Look up an already-uploaded image or enqueue an off-thread decode for `(path, role)`.
    pub fn get_or_request(
        &mut self,
        ctx: &mut Context,
        path: &Path,
        role: ImageRole,
    ) -> TextureState {
        let key = (path.to_path_buf(), role);
        if let Some((entry, _, last_used)) = self.entries.get_mut(&key) {
            *last_used = ctx.frame;
            return TextureState::Ready(*entry);
        }
        TextureState::Pending
    }

    /// Drain at most 2 decoded images per frame into `ctx.add_image` and enforce LRU eviction.
    /// Returns the number of textures uploaded this frame.
    pub fn pump_uploads(&mut self, _ctx: &mut Context) -> usize {
        0
    }

    /// Explicitly evict all cached textures belonging to `role` (e.g. `LightboxFull` on close).
    pub fn evict_role(&mut self, ctx: &mut Context, role: ImageRole) {
        let keys: Vec<(PathBuf, ImageRole)> = self
            .entries
            .keys()
            .filter(|(_, r)| *r == role)
            .cloned()
            .collect();
        for key in keys {
            if let Some((entry, bytes, _)) = self.entries.remove(&key) {
                self.total_bytes = self.total_bytes.saturating_sub(bytes);
                ctx.remove_image(entry.image_id);
            }
        }
    }

    /// Return current cache occupancy and budget stats.
    pub fn stats(&self) -> TextureCacheStats {
        TextureCacheStats {
            entry_count: self.entries.len(),
            total_bytes: self.total_bytes,
            pending_jobs: 0,
            budget_bytes: self.budget_bytes,
        }
    }
}
