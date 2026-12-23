//! Live `aurora-imsg` backend worker, MMCS attachment manager, CloudKit sync, contacts,
//! and Wayland desktop notifications.

pub mod contacts;
pub mod desktop;
pub mod live_backend;

pub use contacts::{
    CONTACTS_FILENAME, ContactsStore, color_seed_for_uri, format_email_display,
    format_handle_display, format_phone_number,
};
pub use desktop::{
    DesktopNotifier, PersistedUiPrefs, UI_STATE_FILENAME, load_ui_prefs, save_ui_prefs,
    ui_prefs_path,
};
pub use live_backend::{
    LiveImsgBackend, compute_audio_peaks, compute_doctor_report, parse_reaction_label,
    project_chat_summary, project_message_item, reduce_stored_reactions, resolve_state_dir,
    sanitize_filename, sanitize_message_id, save_downloaded_attachment,
};
pub use messages_types::{BackendCommand, BackendEvent, BackendHandle};
