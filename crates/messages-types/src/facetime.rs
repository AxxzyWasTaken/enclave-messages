//! Shared FaceTime Audio & Video call types and video frame handoff structs.

use std::sync::Arc;

/// Media modality of a FaceTime call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum FaceTimeCallKind {
    Audio,
    Video,
}

/// Direction of a FaceTime call relative to the local user.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum FaceTimeCallDirection {
    Outgoing,
    Incoming,
}

/// Lifecycle phase of a FaceTime call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum FaceTimeCallPhase {
    Ringing,
    Connecting,
    Active,
    Reconnecting,
    Ended,
}

/// Cheaply clonable RGBA8 video frame (`width * height * 4` bytes) for remote or local preview.
///
/// Backed by [`Arc<Vec<u8>>`] so events clone in O(1) and the UI can coalesce to only the latest
/// frame without queuing stale buffers or reallocating pixel slices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FaceTimeVideoFrame {
    pub width: u32,
    pub height: u32,
    pub rgba: Arc<Vec<u8>>,
}

impl FaceTimeVideoFrame {
    /// Wrap an owned RGBA8 buffer into a [`FaceTimeVideoFrame`].
    pub fn new(width: u32, height: u32, rgba: Vec<u8>) -> Self {
        Self {
            width,
            height,
            rgba: Arc::new(rgba),
        }
    }

    /// Construct from an existing shared RGBA8 buffer.
    pub fn from_arc(width: u32, height: u32, rgba: Arc<Vec<u8>>) -> Self {
        Self {
            width,
            height,
            rgba,
        }
    }

    /// Returns `true` when dimensions are non-zero and `rgba` has the exact `width * height * 4` byte length.
    pub fn is_valid(&self) -> bool {
        self.width > 0
            && self.height > 0
            && (self.width as usize)
                .checked_mul(self.height as usize)
                .and_then(|px| px.checked_mul(4))
                .is_some_and(|expected| self.rgba.len() == expected)
    }
}

/// Snapshot of an incoming or active FaceTime Audio / Video call.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FaceTimeCallInfo {
    pub call_uuid: String,
    pub peer_handles: Vec<String>,
    pub display_name: String,
    pub chat_id: Option<String>,
    pub kind: FaceTimeCallKind,
    pub direction: FaceTimeCallDirection,
    pub phase: FaceTimeCallPhase,
    pub started_at_unix: Option<i64>,
    pub is_muted: bool,
    pub is_camera_on: bool,
    pub is_remote_video_active: bool,
    pub status_detail: Option<String>,
    pub link_url: Option<String>,
}

impl FaceTimeCallInfo {
    /// Returns `true` if this call has reached [`FaceTimeCallPhase::Ended`].
    pub fn is_ended(&self) -> bool {
        self.phase == FaceTimeCallPhase::Ended
    }

    /// Returns `true` if this call is currently live (`Ringing`, `Connecting`, `Active`, or `Reconnecting`).
    pub fn is_live(&self) -> bool {
        !self.is_ended()
    }

    /// Returns `true` if this call is a video call.
    pub fn is_video(&self) -> bool {
        self.kind == FaceTimeCallKind::Video
    }

    /// Format elapsed seconds as `"MM:SS"` (or `"H:MM:SS"` at or above 1 hour).
    pub fn format_duration(secs: u64) -> String {
        let hours = secs / 3600;
        let mins = (secs % 3600) / 60;
        let rem = secs % 60;
        if hours > 0 {
            format!("{hours}:{mins:02}:{rem:02}")
        } else {
            format!("{mins:02}:{rem:02}")
        }
    }

    /// Compute elapsed call seconds relative to `now_unix_s` when the call is active and started.
    pub fn elapsed_secs(&self, now_unix_s: i64) -> Option<u64> {
        let started = self.started_at_unix?;
        Some(now_unix_s.saturating_sub(started).max(0) as u64)
    }
}
