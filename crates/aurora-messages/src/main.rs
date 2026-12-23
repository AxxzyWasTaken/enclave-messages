//! Aurora Messages — macOS 26 Tahoe Liquid Glass iMessage client for Linux on Apple Silicon.

use messages_types::{BackendHandle, MockBackend, UiState};

fn main() {
    env_logger::init();
    let backend = MockBackend::new();
    let mut state = UiState::new();
    while let Some(ev) = backend.try_recv() {
        state.apply_backend_event(ev);
    }
    log::info!(
        "aurora-messages bootstrap initialized ({} mock conversations)",
        state.chats.len()
    );
}
