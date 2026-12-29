//! Live `enclave-imsg` backend worker, MMCS attachment manager, CloudKit sync, contacts,
//! and Wayland desktop notifications.

pub mod contacts;
pub mod daemon;
pub mod desktop;
pub mod diagnostics;
pub mod facetime_bridge;
pub mod link_preview;
pub mod live_backend;
pub mod net_watch;

pub use contacts::{
    CONTACTS_FILENAME, ContactsStore, color_seed_for_uri, format_email_display,
    format_handle_display, format_phone_number,
};
pub use daemon::{
    DAEMON_CTL_SOCKET_FILENAME, DAEMON_LOCK_FILENAME, GUI_ACTIVE_LOCK_FILENAME, GuiLeaseGuard,
    is_gui_active, run_sync_daemon,
};
pub use desktop::{
    DesktopNotifier, PersistedUiPrefs, UI_STATE_FILENAME, load_ui_prefs, save_ui_prefs,
    ui_prefs_path,
};
pub use diagnostics::{
    DEFAULT_LOG_FILTER, ENCLAVE_LOG_BACKUP_FILENAME, ENCLAVE_LOG_FILENAME, MAX_LOG_FILE_BYTES,
    enclave_log_path, init_logging, install_panic_hook, recent_error_lines, redact_log_message,
    tail_enclave_log, tail_log_file, total_error_count,
};
pub use live_backend::{
    LiveImsgBackend, compute_audio_peaks, compute_doctor_report, parse_reaction_label,
    project_chat_summary, project_message_item, reduce_stored_reactions, resolve_state_dir,
    sanitize_filename, sanitize_message_id, save_downloaded_attachment,
};
pub use messages_types::{BackendCommand, BackendEvent, BackendHandle};
