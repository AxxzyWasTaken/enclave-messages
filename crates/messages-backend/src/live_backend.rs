//! Live `enclave-imsg` backend worker (`LiveImsgBackend`), `LocalStore` projection,
//! MMCS attachment transfers, CloudKit Messages-in-iCloud sync, Doctor diagnostics,
//! and guided 4-step account setup with Apple Silicon SEP BAA auto-detection.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crossbeam_channel::{Receiver, Sender, select, unbounded};
use imsg::adi_provision::{DeviceHeaders, provision_direct};
use imsg::anisette::{AnisetteConfig, AnisetteProvider, DirectAnisette, MacAnisetteProvider};
use imsg::apns::{
    CourierLifecycle, DEFAULT_APNS_TOPICS, PushIdentity, PushKey, RsaPrivateKey,
    TOPIC_FACETIME_MULTI, TOPIC_FACETIME_VIDEO, obtain_push_identity,
    obtain_push_identity_aurora_sep,
};
use imsg::apple_import::{AppleImportOptions, AppleImportSummary, import_apple_messages};
use imsg::aurora_baa::AuroraBaaClient;
use imsg::balloons::{ParsedBalloon, classify_balloon};
use imsg::carddav::CardDavClient;
use imsg::client::{AuthOutcome, Client};
use imsg::cloud_records::{
    ATTACHMENT_MANATEE_ZONE, CLOUD_ENRICHMENT_VERSION, MessagesCloudSyncSummary,
    normalize_cloud_handle, sync_messages_from_icloud, sync_recent_messages_fast,
};
use imsg::cloudkit::CloudKitClient;
use imsg::csr::{IdsRegistrationRsaKeyPair, cert_validity_unix};
use imsg::error::{IMessageError, Result as ImsgResult};
use imsg::facetime::{CMD_FT_WRAPPED_KEYS, FaceTimeEvent};
use imsg::ids::{
    AliasProvisionOperation, BaaSigner, FACETIME_ESS_SERVICE, FACETIME_MULTI_SERVICE,
    IdsAuthMaterial, IdsClient, MADRID_SERVICE, MultiHandleRegistration, RemoteBaaSigner,
    device_ua, local_hardware_serial, register_all_handles,
};
use imsg::keychain_recovery::{
    is_pet_reauth_required, list_escrow_devices, recover_messages3_pcs_key_with_pet,
};
use imsg::message_ops::{
    AttachmentXml, GroupPhotoPayload, MessageEffect, ParticipantChange, Reaction, ReactionPayload,
    RenamePayload, RichTextRun, TypingPayload, UrlPreviewPayload,
};
use imsg::messages::{
    BValue, DeviceTarget, IMMessage, IdSigningKey, IdsMessageIdentity, Messenger, ReceivedEvent,
    finish_attachment_download, random_uuid,
};
use imsg::mmcs_upload::{MmcsConfig, parse_image_dimensions, prepare_attachment, upload_attachment};
use imsg::nac::{NacProvider, PureRustNacProvider};
use imsg::ngm::NgmIdentity;
use imsg::nicknames::fetch_shared_nickname;
use imsg::pcs_zone;
use imsg::recover::RecoverySecret;
use imsg::store::{
    LocalStore, StoredAttachment, StoredCapabilities, StoredConversation, StoredEdit,
    StoredMessage, StoredPeerDevice, StoredReaction,
};
use messages_types::{
    ActiveReaction, BackendCommand, BackendEvent, BackendHandle, ChatSummary, ConnectionState,
    ContactEntry, DeliveryStatus, DoctorReport, EncryptionTier, EscrowDeviceSummary,
    FaceTimeCallKind, MessageItem, ReachabilityState, ReceiptKind, SendMessageReq, SetupStep,
    extract_core_guid, normalize_handle, preview_for_message,
};
use rust_glass::Waker;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::contacts::{
    ContactsStore, color_seed_for_uri, detect_image_ext, format_handle_display,
    maybe_convert_heic_to_png,
};
use crate::daemon::GuiLeaseGuard;
use crate::desktop::{DesktopNotifier, ensure_dir_0700, load_ui_prefs, write_atomic_0600};
use crate::diagnostics::guid_prefix;
use crate::facetime_bridge::{
    DEFAULT_FACETIME_LINK_TTL_SECS, FaceTimeAction, FaceTimeBridge, FaceTimeSessionSignal,
    create_facetime_link_from_pseudonym,
};

const MSG_ZONE: &str = "messageManateeZone";
const ATTACHMENTS_DIRNAME: &str = "attachments";
const DELETED_CHATS_FILENAME: &str = "deleted_chats.json";
/// Dedicated atomic (`0600`) ratchet & EC counter state file persisted independently
/// of `store.json` so PQ3/Tetra sessions survive GUI<->daemon handoffs, crashes, and reboots.
pub const MESSENGER_STATE_FILENAME: &str = "messenger_state.json";
const APPLE_EPOCH_OFFSET_SECS: u64 = 978_307_200;
pub(crate) const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(240);
const STORE_SAVE_DEBOUNCE: Duration = Duration::from_secs(2);
const FAST_SYNC_MSG_PAGES: usize = 8;
const FAST_SYNC_ATT_PAGES: usize = 12;

/// Internal command envelope sent from UI thread to the background worker thread.
enum WorkerMsg {
    Command(BackendCommand),
    RequestChatHistory(String),
}

/// Jobs executed on the dedicated non-blocking CloudKit / Media background thread so
/// CloudKit sync, attachment downloads, nickname lookups, and video thumbnailing never
/// block APNs polling or message sending.
enum MediaJob {
    CloudKitSyncFast {
        self_handle: Option<String>,
    },
    CloudKitSyncFull {
        self_handle: Option<String>,
    },
    DownloadCloudKitAttachment {
        chat_id: String,
        msg_guid: String,
        attachment_guid: String,
        zone_name: String,
        record_name: String,
        filename: Option<String>,
        mime_type: Option<String>,
        is_prefetch: bool,
    },
    FetchNickname {
        sender: String,
        record_id: String,
        record_key: Vec<u8>,
    },
    GenerateVideoThumb {
        msg_guid: String,
        attachment_guid: String,
        video_path: PathBuf,
        mime_type: Option<String>,
    },
    Shutdown,
}

/// Results posted back from background CardDAV / CloudKit / Media / alias workers to [`BackendWorker`].
enum BgResult {
    SelfAliasesRefreshed(Vec<String>),
    CardDavSynced {
        entries: HashMap<String, ContactEntry>,
        vcard_count: usize,
        manual: bool,
    },
    CardDavSyncFailed {
        error: String,
        manual: bool,
    },
    NicknameFetched {
        sender: String,
        display_name: Option<String>,
        avatar_path: Option<PathBuf>,
    },
    CloudKitFastDone {
        store: LocalStore,
        touched_chat_ids: Vec<String>,
    },
    CloudKitFullDone {
        store: LocalStore,
        summary: MessagesCloudSyncSummary,
    },
    CloudKitSyncFailed {
        store: Option<LocalStore>,
        error: String,
    },
    AttachmentDownloaded {
        dedup_key: String,
        chat_id: String,
        msg_guid: String,
        attachment_guid: String,
        local_path: PathBuf,
        mime_type: Option<String>,
    },
    AttachmentDownloadFailed {
        dedup_key: String,
        msg_guid: String,
        attachment_guid: String,
        error: String,
        is_prefetch: bool,
    },
    VideoThumbReady {
        msg_guid: String,
        attachment_guid: String,
        video_path: PathBuf,
    },
    AppleImportDone {
        store: LocalStore,
        summary: AppleImportSummary,
    },
    AppleImportFailed {
        error: String,
        needs_backup_password: bool,
    },
}

/// Persisted `imsg` CLI-compatible `config.json` layout.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct ImsgConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    apple_id_email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    default_handle: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    confirmed_handles: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    baa_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    baa_cmd: Option<String>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    service_certs: HashMap<String, Vec<u8>>,
}

/// Active APNs courier + IDS signing key bundle.
pub(crate) struct CourierBundle {
    pub(crate) lifecycle: CourierLifecycle,
    pub(crate) messenger: Messenger,
    pub(crate) ids_cert: Vec<u8>,
    pub(crate) ids_key: RsaPrivateKey,
    pub(crate) sep_baa_active: bool,
    pub(crate) state_load_outcome: MessengerStateLoadOutcome,
}

/// Pending Apple ID credentials held briefly in RAM during 2FA submission (cleared immediately after).
#[derive(Default)]
struct PendingTwoFa {
    email: String,
    password: String,
}

impl Drop for PendingTwoFa {
    fn drop(&mut self) {
        self.clear();
    }
}

impl PendingTwoFa {
    fn clear(&mut self) {
        // Overwrite bytes in-place before clearing.
        unsafe {
            for b in self.password.as_bytes_mut() {
                std::ptr::write_volatile(b, 0);
            }
        }
        self.password.clear();
        self.email.clear();
    }
}

/// Pending Escrow PCS recovery auth state held briefly in RAM while waiting for
/// a 6-digit Apple 2FA verification code during GSA PET refresh.
///
/// Both the Apple ID password and device passcode (`RecoverySecret: ZeroizeOnDrop`)
/// are wiped immediately upon completion, cancellation, or drop, and `client.json`
/// on disk is never overwritten until 2FA + MME login succeed.
#[derive(Default)]
struct PendingPcsRecoveryAuth {
    email: String,
    apple_id_password: String,
    record_id: Option<String>,
    escrow_secret: Option<RecoverySecret>,
    client: Option<Client>,
}

impl Drop for PendingPcsRecoveryAuth {
    fn drop(&mut self) {
        self.clear();
    }
}

impl PendingPcsRecoveryAuth {
    fn clear(&mut self) {
        wipe_string(&mut self.apple_id_password);
        self.email.clear();
        self.record_id = None;
        self.escrow_secret = None;
        self.client = None;
    }

    fn is_active(&self) -> bool {
        !self.email.is_empty()
            && !self.apple_id_password.is_empty()
            && self.escrow_secret.is_some()
    }
}

/// Live `enclave-imsg` backend owning a dedicated worker thread, `LocalStore`, `ContactsStore`,
/// APNs courier loop, MMCS attachment transfers, and desktop notifications.
pub struct LiveImsgBackend {
    state_dir: PathBuf,
    cmd_tx: Sender<WorkerMsg>,
    event_rx: Receiver<BackendEvent>,
    worker: Option<JoinHandle<()>>,
}

impl LiveImsgBackend {
    /// Start the live backend using the default `imsg` state directory (`~/.local/share/imsg`).
    pub fn new(waker: Option<Waker>) -> Self {
        Self::start(None, waker)
    }

    /// Start the live backend pinned to an explicit state directory.
    pub fn with_state_dir(state_dir: PathBuf, waker: Option<Waker>) -> Self {
        Self::start(Some(state_dir), waker)
    }

    /// Start the live backend with an optional explicit state directory override and UI [`Waker`].
    pub fn start(state_dir_override: Option<PathBuf>, waker: Option<Waker>) -> Self {
        let state_dir = resolve_state_dir(state_dir_override);
        let (cmd_tx, cmd_rx) = unbounded();
        let (event_tx, event_rx) = unbounded();
        let worker_dir = state_dir.clone();

        let worker = thread::Builder::new()
            .name("enclave-imsg-worker".to_owned())
            .spawn(move || {
                let mut runner = BackendWorker::new(worker_dir, cmd_rx, event_tx, waker);
                runner.run();
            })
            .ok();

        Self {
            state_dir,
            cmd_tx,
            event_rx,
            worker,
        }
    }

    /// Resolved state directory used by this backend instance.
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }
}

impl Drop for LiveImsgBackend {
    fn drop(&mut self) {
        let _ = self.cmd_tx.send(WorkerMsg::Command(BackendCommand::Shutdown));
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

impl BackendHandle for LiveImsgBackend {
    fn send(&self, cmd: BackendCommand) {
        let _ = self.cmd_tx.send(WorkerMsg::Command(cmd));
    }

    fn try_recv(&self) -> Option<BackendEvent> {
        self.event_rx.try_recv().ok()
    }

    fn request_chat_history(&self, chat_id: &str) {
        let _ = self
            .cmd_tx
            .send(WorkerMsg::RequestChatHistory(chat_id.to_owned()));
    }
}

fn is_recoverable_send_transport_error(err: &IMessageError) -> bool {
    matches!(
        err,
        IMessageError::Apns(_) | IMessageError::Network(_) | IMessageError::Io(_)
    )
}

/// Resolve the `imsg` state directory matching `imsg` CLI conventions seamlessly:
/// explicit override -> `IMSG_STATE_DIR` -> `LIVE_STATE_DIR` -> existing `~/.imsg-state` ->
/// `LocalStore::default_state_dir()` (`$XDG_DATA_HOME/imsg` or `~/.local/share/imsg`).
pub fn resolve_state_dir(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(dir) = explicit {
        return dir;
    }
    for var in ["IMSG_STATE_DIR", "LIVE_STATE_DIR"] {
        if let Ok(val) = std::env::var(var) {
            if !val.trim().is_empty() {
                return PathBuf::from(val.trim());
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let legacy = PathBuf::from(&home).join(".imsg-state");
        if legacy.exists() {
            return legacy;
        }
    }
    LocalStore::default_state_dir().unwrap_or_else(|_| PathBuf::from(".imsg-state"))
}

// ---------------------------------------------------------------------------
// Background worker state machine
// ---------------------------------------------------------------------------

const RECENT_OUTBOUND_RETRY_CAP: usize = 32;

/// Planned single-device resend triggered by a `c=120` Tetra decryption error.
#[derive(Clone, Debug)]
struct C120RetryPlan {
    guid: String,
    sender: Option<String>,
    sender_token: Vec<u8>,
    msg: IMMessage,
}

/// Bounded ring of recently sent outbound `IMMessage`s with a strict 1-retry cap
/// per `(UPPERCASE_GUID, device_token)` for `c=120` Tetra decryption recovery.
#[derive(Default)]
struct OutboundRetryCache {
    entries: VecDeque<(String, IMMessage)>,
    retried: HashSet<(String, Vec<u8>)>,
}

impl OutboundRetryCache {
    fn record(&mut self, msg: &IMMessage) {
        let key = msg.id.trim().to_ascii_uppercase();
        if key.is_empty() {
            return;
        }
        self.entries.retain(|(existing, _)| existing != &key);
        self.entries.push_back((key, msg.clone()));
        while self.entries.len() > RECENT_OUTBOUND_RETRY_CAP {
            if let Some((evicted_guid, _)) = self.entries.pop_front() {
                self.retried.retain(|(g, _)| g != &evicted_guid);
            }
        }
    }

    fn plan_c120_retry(
        &mut self,
        for_uuid: Option<&str>,
        status: Option<i64>,
        error: Option<&str>,
        sender: Option<&str>,
        sender_token: Option<&[u8]>,
    ) -> Option<C120RetryPlan> {
        if !is_tetra_decryption_error(status, error) {
            return None;
        }
        let guid = for_uuid?.trim().to_ascii_uppercase();
        if guid.is_empty() {
            return None;
        }
        let token = sender_token?;
        if token.is_empty() {
            return None;
        }
        let msg = self
            .entries
            .iter()
            .rev()
            .find(|(g, _)| g == &guid)
            .map(|(_, m)| m.clone())?;
        let retry_key = (guid.clone(), token.to_vec());
        if !self.retried.insert(retry_key) {
            return None;
        }
        Some(C120RetryPlan {
            guid,
            sender: sender
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            sender_token: token.to_vec(),
            msg,
        })
    }
}

fn is_tetra_decryption_error(status: Option<i64>, error: Option<&str>) -> bool {
    status == Some(200) || error.is_some_and(|e| e.contains("Tetra"))
}

fn filter_targets_for_token(targets: Vec<DeviceTarget>, failing_token: &[u8]) -> Vec<DeviceTarget> {
    targets
        .into_iter()
        .filter(|t| t.push_token.as_slice() == failing_token)
        .collect()
}

struct BackendWorker {
    state_dir: PathBuf,
    cmd_rx: Receiver<WorkerMsg>,
    event_tx: Sender<BackendEvent>,
    waker: Option<Waker>,

    bg_tx: Sender<BgResult>,
    bg_rx: Receiver<BgResult>,
    media_tx: Sender<MediaJob>,
    media_worker: Option<JoinHandle<()>>,

    store: LocalStore,
    store_dirty: bool,
    last_store_save_at: Instant,
    contacts: ContactsStore,
    notifier: DesktopNotifier,
    muted_chat_ids: HashSet<String>,
    deleted_chat_ids: HashSet<String>,
    self_handle: Option<String>,
    self_aliases: HashSet<String>,

    /// Runtime caches for fields not persisted directly in `LocalStore`.
    msg_balloons: HashMap<String, ParsedBalloon>,
    msg_rich_runs: HashMap<String, Vec<RichTextRun>>,
    msg_audio_peaks: HashMap<String, Vec<f32>>,
    msg_audio_durations: HashMap<String, f32>,
    sent_played_receipts: HashSet<String>,
    attachment_xml_cache: HashMap<(String, String), AttachmentXml>,
    device_target_cache: HashMap<String, Vec<DeviceTarget>>,
    recent_outbound: OutboundRetryCache,
    in_flight_downloads: HashSet<String>,
    pending_mmcs_downloads: Vec<(String, String, String)>,
    missing_cloud_assets: HashSet<String>,
    fetched_nicknames: HashSet<String>,
    carddav_sync_running: bool,
    cloudkit_sync_running: bool,
    apple_import_running: bool,
    sync_live_touched_guids: Vec<String>,
    sync_read_chats: Vec<String>,

    window_focused: bool,
    user_typing: bool,
    last_cmd_at: Instant,
    auto_sync_icloud: bool,
    pending_2fa: PendingTwoFa,
    pending_pcs_auth: PendingPcsRecoveryAuth,

    facetime: FaceTimeBridge,
    ft_sig_tx: Sender<(String, FaceTimeSessionSignal)>,
    ft_sig_rx: Receiver<(String, FaceTimeSessionSignal)>,

    bundle: Option<CourierBundle>,
    needs_setup: bool,
    reconnect_attempt: u32,
    next_reconnect_at: Option<Instant>,
    last_keepalive_at: Instant,
    shutdown: bool,
    // Kept as the last field so APNs (`bundle`), `store`, and media worker drop before
    // `gui_active.lock` is released back to any paused background sync daemon.
    _gui_lease: Option<GuiLeaseGuard>,
}

impl Drop for BackendWorker {
    fn drop(&mut self) {
        // Ensure the latest PQ3/Tetra ratchets are persisted to `messenger_state.json`
        // and the APNs bundle is dropped strictly BEFORE `_gui_lease` (last field)
        // unlocks `gui_active.lock` and wakes the background daemon.
        if self.bundle.is_some() {
            self.flush_messenger_state_now();
            self.bundle = None;
        }
        if self.store_dirty {
            let _ = self.store.save();
            self.store_dirty = false;
        }
    }
}

impl BackendWorker {
    fn new(
        state_dir: PathBuf,
        cmd_rx: Receiver<WorkerMsg>,
        event_tx: Sender<BackendEvent>,
        waker: Option<Waker>,
    ) -> Self {
        let _ = ensure_dir_0700(&state_dir);
        let gui_lease = GuiLeaseGuard::acquire(&state_dir);
        let mut store = LocalStore::open(&state_dir).unwrap_or_else(|err| {
            log::warn!(
                "Failed to open LocalStore at {}: {err}; starting with fresh store",
                state_dir.display()
            );
            let fallback = state_dir.join("recovery-store");
            LocalStore::open(&fallback).expect("fallback LocalStore open")
        });
        let linked_on_open = store.link_all_cloud_attachments();
        if linked_on_open > 0 {
            log::info!("Linked {linked_on_open} cached iCloud attachment(s) on startup");
            let _ = store.save();
        }
        let contacts = ContactsStore::load(&state_dir).unwrap_or_else(|err| {
            log::warn!("Failed to load contacts.json: {err}; starting empty");
            ContactsStore::empty(&state_dir)
        });
        let ui_prefs = load_ui_prefs(&state_dir);
        let notifier = DesktopNotifier::from_prefs(&ui_prefs);
        let deleted_chat_ids = load_deleted_chats(&state_dir);
        let self_handle = resolve_handle_opt(&state_dir);
        let self_aliases = load_self_aliases(&state_dir, self_handle.as_deref());

        let (bg_tx, bg_rx) = unbounded();
        let (ft_sig_tx, ft_sig_rx) = unbounded();
        let (media_tx, media_rx) = unbounded();
        let media_dir = state_dir.clone();
        let media_bg_tx = bg_tx.clone();
        let media_event_tx = event_tx.clone();
        let media_waker = waker.clone();
        let media_worker = thread::Builder::new()
            .name("enclave-cloudkit-media".to_owned())
            .spawn(move || {
                run_cloudkit_media_worker(
                    media_dir,
                    media_rx,
                    media_bg_tx,
                    media_event_tx,
                    media_waker,
                );
            })
            .ok();

        Self {
            state_dir,
            cmd_rx,
            event_tx,
            waker,
            bg_tx,
            bg_rx,
            media_tx,
            media_worker,
            store,
            store_dirty: false,
            last_store_save_at: Instant::now(),
            contacts,
            notifier,
            muted_chat_ids: ui_prefs.muted_chat_ids,
            deleted_chat_ids,
            self_handle,
            self_aliases,
            msg_balloons: HashMap::new(),
            msg_rich_runs: HashMap::new(),
            msg_audio_peaks: HashMap::new(),
            msg_audio_durations: HashMap::new(),
            sent_played_receipts: HashSet::new(),
            attachment_xml_cache: HashMap::new(),
            device_target_cache: HashMap::new(),
            recent_outbound: OutboundRetryCache::default(),
            in_flight_downloads: HashSet::new(),
            pending_mmcs_downloads: Vec::new(),
            missing_cloud_assets: HashSet::new(),
            fetched_nicknames: HashSet::new(),
            carddav_sync_running: false,
            cloudkit_sync_running: false,
            apple_import_running: false,
            sync_live_touched_guids: Vec::new(),
            sync_read_chats: Vec::new(),
            window_focused: true,
            user_typing: false,
            last_cmd_at: Instant::now() - Duration::from_secs(10),
            auto_sync_icloud: ui_prefs.auto_sync_icloud,
            pending_2fa: PendingTwoFa::default(),
            pending_pcs_auth: PendingPcsRecoveryAuth::default(),
            facetime: FaceTimeBridge::new(),
            ft_sig_tx,
            ft_sig_rx,
            bundle: None,
            needs_setup: false,
            reconnect_attempt: 0,
            next_reconnect_at: None,
            last_keepalive_at: Instant::now(),
            shutdown: false,
            _gui_lease: gui_lease,
        }
    }

    fn emit(&self, event: BackendEvent) {
        let _ = self.event_tx.send(event);
        if let Some(w) = &self.waker {
            w.wake();
        }
    }

    fn is_self_handle(&self, uri: &str) -> bool {
        is_handle_in_set(uri, &self.self_aliases)
    }

    fn mark_store_dirty(&mut self) {
        self.store_dirty = true;
    }

    fn note_live_msg_touched(&mut self, guid: &str) {
        if self.cloudkit_sync_running || self.apple_import_running {
            let up = guid.to_uppercase();
            if !self.sync_live_touched_guids.contains(&up) {
                self.sync_live_touched_guids.push(up);
            }
        }
    }

    fn note_live_chat_read(&mut self, chat_id: &str) {
        if (self.cloudkit_sync_running || self.apple_import_running)
            && !self.sync_read_chats.iter().any(|c| c == chat_id)
        {
            self.sync_read_chats.push(chat_id.to_owned());
        }
    }

    fn flush_messenger_state_now(&self) {
        if let Some(bundle) = self.bundle.as_ref() {
            if let Err(err) = save_messenger_state_atomic(&self.state_dir, &bundle.messenger) {
                log::warn!("Failed to persist {}: {err}", MESSENGER_STATE_FILENAME);
            }
        }
    }

    fn flush_store_if_due(&mut self) {
        if self.store_dirty && self.last_store_save_at.elapsed() >= STORE_SAVE_DEBOUNCE {
            self.flush_store_now();
        }
    }

    fn flush_store_now(&mut self) {
        self.flush_messenger_state_now();
        if let Some(bundle) = self.bundle.as_ref() {
            let _ = self.store.snapshot_messenger(&bundle.messenger);
        }
        let _ = self.store.save();
        self.store_dirty = false;
        self.last_store_save_at = Instant::now();
    }

    fn shutdown_media_worker(&mut self) {
        let _ = self.media_tx.send(MediaJob::Shutdown);
        if let Some(handle) = self.media_worker.take() {
            if !self.cloudkit_sync_running && self.in_flight_downloads.is_empty() {
                let _ = handle.join();
            }
        }
    }

    fn finish_shutdown(&mut self) {
        let ft_actions = self.facetime.shutdown();
        self.execute_facetime_actions(ft_actions);
        self.flush_store_now();
        self.bundle = None;
        self.shutdown_media_worker();
    }

    fn run(&mut self) {
        // 1. Compute Doctor report & emit InitialSnapshot IMMEDIATELY so UI paints instantaneously.
        let doctor = compute_doctor_report(&self.state_dir, false);
        let ready = has_courier_credentials(&self.state_dir) && self.self_handle.is_some();
        let initial_connection = if ready {
            self.needs_setup = false;
            ConnectionState::Connecting
        } else {
            self.needs_setup = true;
            ConnectionState::NeedsSetup(determine_setup_step(&self.state_dir, &doctor))
        };

        let chats = self.project_all_chats();
        let active_chat_messages = chats
            .first()
            .map(|c| (c.id.clone(), self.project_chat_messages(&c.id)));

        let pcs_present = doctor.pcs_messages3_present;
        self.emit(BackendEvent::InitialSnapshot {
            self_handle: self.self_handle.clone(),
            chats,
            active_chat_messages,
            contacts: self.contacts.entries().clone(),
            connection: initial_connection,
            doctor,
        });

        if !self.needs_setup {
            // Non-blocking startup iCloud Contacts (CardDAV) sync + alias refresh.
            self.dispatch_carddav_sync(false);
            self.dispatch_alias_refresh();
            self.attempt_connect();
            // Default automatic Messages-in-iCloud past chat sync on startup (non-blocking)
            // when enabled and pcs_messages3.bin is already unlocked.
            if self.auto_sync_icloud && pcs_present {
                self.cmd_cloudkit_sync();
            }
        }

        // 2. Main event/command loop (zero busy-spin).
        while !self.shutdown {
            // Drain all pending background worker results first.
            while let Ok(res) = self.bg_rx.try_recv() {
                self.handle_bg_result(res);
            }

            // Drain all pending FaceTime media-session control/lifecycle signals.
            while let Ok((call_uuid, sig)) = self.ft_sig_rx.try_recv() {
                self.handle_facetime_session_signal(&call_uuid, sig);
            }

            // Drain all pending UI commands.
            while let Ok(msg) = self.cmd_rx.try_recv() {
                self.handle_worker_msg(msg);
                if self.shutdown {
                    self.finish_shutdown();
                    return;
                }
            }

            // Debounced store persistence flush (>= 2s).
            self.flush_store_if_due();

            if self.needs_setup {
                // Block in kernel waiting for Setup/Contact/Doctor/Shutdown commands or bg results.
                select! {
                    recv(self.cmd_rx) -> msg => match msg {
                        Ok(m) => self.handle_worker_msg(m),
                        Err(_) => {
                            self.finish_shutdown();
                            return;
                        }
                    },
                    recv(self.bg_rx) -> res => {
                        if let Ok(r) = res {
                            self.handle_bg_result(r);
                        }
                    },
                    recv(self.ft_sig_rx) -> res => {
                        if let Ok((call_uuid, sig)) = res {
                            self.handle_facetime_session_signal(&call_uuid, sig);
                        }
                    }
                }
                continue;
            }

            if self.bundle.is_none() {
                // Reconnecting with exponential backoff while staying instantly responsive to commands & bg results.
                let wait = self
                    .next_reconnect_at
                    .map(|at| at.saturating_duration_since(Instant::now()))
                    .unwrap_or(Duration::ZERO);
                if !wait.is_zero() {
                    select! {
                        recv(self.cmd_rx) -> msg => match msg {
                            Ok(m) => {
                                self.handle_worker_msg(m);
                                continue;
                            }
                            Err(_) => {
                                self.finish_shutdown();
                                return;
                            }
                        },
                        recv(self.bg_rx) -> res => {
                            if let Ok(r) = res {
                                self.handle_bg_result(r);
                            }
                            continue;
                        },
                        recv(self.ft_sig_rx) -> res => {
                            if let Ok((call_uuid, sig)) = res {
                                self.handle_facetime_session_signal(&call_uuid, sig);
                            }
                            continue;
                        },
                        default(wait) => {}
                    }
                }
                if !self.shutdown && !self.needs_setup {
                    self.attempt_connect();
                }
                continue;
            }

            // Connected: send periodic APNs keepalive to survive NAT timeouts.
            if self.last_keepalive_at.elapsed() >= KEEPALIVE_INTERVAL {
                if let Some(bundle) = self.bundle.as_mut() {
                    if let Err(err) = bundle.messenger.courier.keepalive() {
                        log::warn!("APNs keepalive failed: {err}");
                        self.handle_transport_drop(&err.to_string());
                        continue;
                    }
                }
                self.last_keepalive_at = Instant::now();
            }

            // Adaptive kernel-blocking read timeout on APNs TCP socket (0% CPU idle, 0ms RX latency).
            // During an active/incoming FaceTime call, cap slice at 50ms so session control signals
            // (WrappedPeerKeysReady, Disconnected, mute/hangup) react instantaneously; during active
            // typing or recent UI commands use 120ms for snappy command turnaround; relax to 300ms
            // focused-idle and 2000ms unfocused-idle to minimize periodic CPU wakeups.
            let poll_slice = if self.facetime.has_active_or_incoming_call() {
                Duration::from_millis(50)
            } else if self.user_typing || self.last_cmd_at.elapsed() < Duration::from_secs(2) {
                Duration::from_millis(120)
            } else if self.window_focused {
                Duration::from_millis(300)
            } else {
                Duration::from_millis(2_000)
            };

            let poll_res = {
                let bundle = self.bundle.as_mut().expect("checked bundle.is_some()");
                let signer = IdSigningKey::Rsa {
                    key: &bundle.ids_key,
                    cert_der: &bundle.ids_cert,
                };
                let known = HashMap::new();
                bundle
                    .messenger
                    .poll_messages_with_signer(poll_slice, &known, Some(&signer))
            };

            match poll_res {
                Ok(events) => {
                    if !events.is_empty() {
                        self.process_received_events(events);
                    }
                }
                Err(
                    e @ (IMessageError::Network(_) | IMessageError::Apns(_) | IMessageError::Io(_)),
                ) => {
                    log::warn!("APNs courier transport error: {e}");
                    self.handle_transport_drop(&e.to_string());
                }
                Err(e) => {
                    log::warn!("APNs event decode error (staying connected): {e}");
                }
            }
        }
        self.finish_shutdown();
    }

    fn attempt_connect(&mut self) {
        let Some(handle) = self.self_handle.clone().or_else(|| resolve_handle_opt(&self.state_dir))
        else {
            self.needs_setup = true;
            let doctor = compute_doctor_report(&self.state_dir, false);
            self.emit(BackendEvent::ConnectionChanged(ConnectionState::NeedsSetup(
                determine_setup_step(&self.state_dir, &doctor),
            )));
            return;
        };
        self.self_handle = Some(handle.clone());
        insert_alias(&mut self.self_aliases, &handle);
        self.emit(BackendEvent::ConnectionChanged(ConnectionState::Connecting));

        match open_courier_bundle(&self.state_dir, &handle) {
            Ok(mut bundle) => {
                restore_messenger_state_with_legacy_fallback(
                    &self.state_dir,
                    &self.store,
                    &mut bundle.messenger,
                    bundle.state_load_outcome,
                );
                // Warm self/peer targets so incoming PQ3 initiations verify immediately.
                let signer = IdSigningKey::Rsa {
                    key: &bundle.ids_key,
                    cert_der: &bundle.ids_cert,
                };
                if let Ok(targets) = bundle
                    .messenger
                    .query_devices(std::slice::from_ref(&handle), &signer)
                {
                    self.store.cache_peer_targets(&targets, now_unix_secs());
                    self.mark_store_dirty();
                }

                let pq3_active = NgmIdentity::load_json(&self.state_dir.join("ngm_identity.json"))
                    .ok()
                    .flatten()
                    .is_some();
                let sep_baa_active = bundle.sep_baa_active;
                self.bundle = Some(bundle);
                self.reconnect_attempt = 0;
                self.next_reconnect_at = None;
                self.last_keepalive_at = Instant::now();
                self.emit(BackendEvent::ConnectionChanged(ConnectionState::Connected {
                    handle,
                    pq3_active,
                    sep_baa_active,
                }));
                let queued: Vec<(String, String, String)> =
                    self.pending_mmcs_downloads.drain(..).collect();
                for (cid, mg, ag) in queued {
                    self.cmd_download_attachment(cid, mg, ag);
                }
            }
            Err(err) => {
                log::warn!("APNs connect failed: {err}");
                self.handle_transport_drop(&err.to_string());
            }
        }
    }

    fn handle_transport_drop(&mut self, error: &str) {
        // Attempt one fast in-place APNs reconnect preserving the existing CourierLifecycle
        // (and PQ3/Tetra ratchet state) before dropping into exponential backoff.
        self.flush_messenger_state_now();
        if let Some(bundle) = self.bundle.as_mut() {
            let _ = self.store.snapshot_messenger(&bundle.messenger);
            let _ = self.store.save();
            self.store_dirty = false;
            self.last_store_save_at = Instant::now();
            match bundle.messenger.reconnect(&mut bundle.lifecycle) {
                Ok(token_changed) => {
                    if let Some(tok) = bundle.lifecycle.token() {
                        let push_path = self.state_dir.join("push_identity.json");
                        if let Ok(Some(mut push)) = PushIdentity::load_json(&push_path) {
                            push.token = tok.to_vec();
                            let _ = push.save_json(&push_path);
                        } else {
                            let _ = write_atomic_0600(&self.state_dir.join("push_token.bin"), tok);
                        }
                    }
                    self.reconnect_attempt = 0;
                    self.next_reconnect_at = None;
                    self.last_keepalive_at = Instant::now();
                    if token_changed {
                        log::warn!("APNs rotated push token on reconnect; IDS re-registration may be required");
                        self.emit(BackendEvent::Toast {
                            is_warning: true,
                            message: "APNs rotated push token; IDS re-registration may be required"
                                .to_owned(),
                        });
                    }
                    return;
                }
                Err(re) => {
                    log::warn!("In-place APNs reconnect failed ({re}); entering backoff");
                }
            }
        }

        self.flush_messenger_state_now();
        self.bundle = None;
        self.reconnect_attempt = self.reconnect_attempt.saturating_add(1);
        let backoff_secs = (1u64 << self.reconnect_attempt.min(5)).min(30);
        self.next_reconnect_at = Some(Instant::now() + Duration::from_secs(backoff_secs));
        log::warn!(
            "APNs transport drop (attempt={}, backoff={}s): {error}",
            self.reconnect_attempt,
            backoff_secs
        );
        self.emit(BackendEvent::ConnectionChanged(
            ConnectionState::Reconnecting {
                attempt: self.reconnect_attempt,
                last_error: error.to_owned(),
            },
        ));
    }

    fn handle_bg_result(&mut self, res: BgResult) {
        match res {
            BgResult::SelfAliasesRefreshed(confirmed) => {
                let mut changed = false;
                for h in &confirmed {
                    let norm = normalize_handle(h);
                    if !norm.is_empty() && self.self_aliases.insert(norm) {
                        changed = true;
                    }
                }
                if !confirmed.is_empty() {
                    let mut cfg = load_imsg_config(&self.state_dir);
                    let mut merged = cfg.confirmed_handles.clone();
                    for h in confirmed {
                        let norm = normalize_handle(&h);
                        if !norm.is_empty()
                            && !merged.iter().any(|x| x.eq_ignore_ascii_case(&norm))
                        {
                            merged.push(norm);
                        }
                    }
                    if merged != cfg.confirmed_handles {
                        cfg.confirmed_handles = merged;
                        let _ = save_imsg_config(&self.state_dir, &cfg);
                    }
                }
                if changed {
                    self.emit_all_chat_summaries();
                }
            }
            BgResult::CardDavSynced {
                entries,
                vcard_count,
                manual,
            } => {
                self.carddav_sync_running = false;
                let merged = self.contacts.merge_synced_entries(entries);
                let _ = self.contacts.save();
                self.emit(BackendEvent::ContactsUpdated(self.contacts.entries().clone()));
                self.emit_all_chat_summaries();
                if manual {
                    self.emit(BackendEvent::Toast {
                        is_warning: false,
                        message: format!(
                            "Synced iCloud Contacts ({vcard_count} vCard(s), {merged} handle(s))"
                        ),
                    });
                }
            }
            BgResult::CardDavSyncFailed { error, manual } => {
                self.carddav_sync_running = false;
                log::warn!("iCloud Contacts CardDAV sync failed: {error}");
                if manual {
                    self.emit(BackendEvent::Toast {
                        is_warning: true,
                        message: format!("iCloud Contacts sync failed: {error}"),
                    });
                }
            }
            BgResult::NicknameFetched {
                sender,
                display_name,
                avatar_path,
            } => {
                if self.contacts.merge_nickname_fallback(
                    &sender,
                    display_name.as_deref(),
                    avatar_path,
                ) {
                    let _ = self.contacts.save();
                    self.emit(BackendEvent::ContactsUpdated(self.contacts.entries().clone()));
                    self.emit_all_chat_summaries();
                }
            }
            BgResult::CloudKitFastDone {
                store: synced_store,
                touched_chat_ids,
            } => {
                self.merge_synced_cloud_store(synced_store, &touched_chat_ids);
                // Immediately continue with full incremental CloudKit sync on the media worker.
                let _ = self.media_tx.send(MediaJob::CloudKitSyncFull {
                    self_handle: self.self_handle.clone(),
                });
            }
            BgResult::CloudKitFullDone {
                store: synced_store,
                summary,
            } => {
                self.cloudkit_sync_running = false;
                let touched = summary.touched_chat_ids.clone();
                self.merge_synced_cloud_store(synced_store, &touched);
                if let Some(tok) = self.store.sync_token(MSG_ZONE) {
                    let _ = write_atomic_0600(&self.state_dir.join("sync_token"), &tok);
                }

                let total_stored = self.store.message_count();
                let status_text = if summary.synced_messages > 0 || summary.synced_chats > 0 {
                    format!(
                        "Up to date ({} chat(s), {} new message(s) synced)",
                        summary.touched_chat_ids.len(),
                        summary.new_messages
                    )
                } else {
                    format!("Up to date ({total_stored} message(s) in local store)")
                };
                self.emit(BackendEvent::CloudKitSyncProgress {
                    synced_messages: total_stored,
                    running: false,
                    status_text,
                });
            }
            BgResult::CloudKitSyncFailed { store, error } => {
                self.cloudkit_sync_running = false;
                if let Some(partial) = store {
                    self.merge_synced_cloud_store(partial, &[]);
                }
                log::error!("CloudKit sync failed: {error}");
                let msg = format!("CloudKit sync error: {error}");
                self.emit(BackendEvent::CloudKitSyncProgress {
                    synced_messages: self.store.message_count(),
                    running: false,
                    status_text: msg.clone(),
                });
                self.emit(BackendEvent::Toast {
                    is_warning: true,
                    message: msg,
                });
            }
            BgResult::AttachmentDownloaded {
                dedup_key,
                chat_id,
                msg_guid,
                attachment_guid,
                local_path,
                mime_type,
            } => {
                self.in_flight_downloads.remove(&dedup_key);
                self.update_attachment_local_path(
                    &chat_id,
                    &msg_guid,
                    &attachment_guid,
                    &local_path,
                );
                if is_video_path_or_mime(&local_path, mime_type.as_deref())
                    && !video_thumb_path(&local_path).exists()
                {
                    let _ = self.media_tx.send(MediaJob::GenerateVideoThumb {
                        msg_guid: msg_guid.clone(),
                        attachment_guid: attachment_guid.clone(),
                        video_path: local_path.clone(),
                        mime_type,
                    });
                }
                self.emit(BackendEvent::AttachmentProgress {
                    msg_guid: msg_guid.clone(),
                    attachment_guid: attachment_guid.clone(),
                    fraction: 1.0,
                });
                self.emit(BackendEvent::AttachmentReady {
                    msg_guid,
                    attachment_guid,
                    local_path,
                });
            }
            BgResult::AttachmentDownloadFailed {
                dedup_key,
                msg_guid,
                attachment_guid,
                error,
                is_prefetch,
            } => {
                self.in_flight_downloads.remove(&dedup_key);
                if !is_prefetch {
                    append_redacted_wire_error(
                        &self.state_dir,
                        151,
                        &["mmcs_download".to_owned()],
                        &error,
                    );
                }
                self.emit(BackendEvent::AttachmentProgress {
                    msg_guid: msg_guid.clone(),
                    attachment_guid: attachment_guid.clone(),
                    fraction: -1.0,
                });
                if error.contains("has no matching asset field") {
                    self.missing_cloud_assets.insert(attachment_guid.clone());
                    if let Some(mut msg) = self.store.get_message(&msg_guid).cloned() {
                        if let Some(att) = msg
                            .attachments
                            .iter_mut()
                            .find(|a| a.guid == attachment_guid)
                        {
                            att.has_cloud_asset = Some(false);
                        }
                        let cid = msg.chat_id.clone();
                        self.store.upsert_message(msg.clone());
                        self.note_live_msg_touched(&msg_guid);
                        self.mark_store_dirty();
                        let item = self.project_stored_message(&msg);
                        self.emit(BackendEvent::MessageUpserted {
                            chat_id: cid,
                            message: item,
                            is_new_incoming: false,
                        });
                    }
                    if !is_prefetch {
                        self.emit(BackendEvent::Toast {
                            is_warning: false,
                            message: "This attachment was not uploaded to iCloud".to_owned(),
                        });
                    }
                    log::debug!(
                        "Skipping CloudKit attachment {attachment_guid} with no asset field"
                    );
                } else {
                    log::warn!(
                        "DownloadAttachment failed (msg={}, att={}, prefetch={}): {error}",
                        guid_prefix(&msg_guid),
                        guid_prefix(&attachment_guid),
                        is_prefetch
                    );
                    if !is_prefetch {
                        self.emit(BackendEvent::Toast {
                            is_warning: true,
                            message: format!("Attachment download failed: {error}"),
                        });
                    }
                }
            }
            BgResult::VideoThumbReady {
                msg_guid,
                attachment_guid,
                video_path,
            } => {
                // Re-emit AttachmentReady so the UI repaints with the new `.thumb.png` poster!
                self.emit(BackendEvent::AttachmentReady {
                    msg_guid,
                    attachment_guid,
                    local_path: video_path,
                });
            }
            BgResult::AppleImportDone {
                store: imported_store,
                summary,
            } => {
                self.apple_import_running = false;
                if !summary.contacts_imported.is_empty() {
                    let mut incoming: HashMap<String, ContactEntry> = HashMap::new();
                    for c in &summary.contacts_imported {
                        let name = c.display_name.trim();
                        for handle in &c.handles {
                            let norm = normalize_handle(handle);
                            if norm.is_empty() {
                                continue;
                            }
                            incoming.insert(
                                norm.clone(),
                                ContactEntry {
                                    uri: norm.clone(),
                                    display_name: if name.is_empty() {
                                        format_handle_display(&norm)
                                    } else {
                                        name.to_owned()
                                    },
                                    nickname: None,
                                    avatar_path: c.avatar_path.clone().filter(|p| p.exists()),
                                    color_seed: color_seed_for_uri(&norm),
                                },
                            );
                        }
                    }
                    if !incoming.is_empty() {
                        self.contacts.merge_synced_entries(incoming);
                        let _ = self.contacts.save();
                        self.emit(BackendEvent::ContactsUpdated(
                            self.contacts.entries().clone(),
                        ));
                    }
                }
                let touched: Vec<String> = imported_store
                    .conversations()
                    .iter()
                    .map(|c| c.id.clone())
                    .collect();
                self.merge_synced_cloud_store(imported_store, &touched);

                let mut parts = vec![
                    format!("{} chat(s)", summary.chats_imported),
                    format!("{} new message(s)", summary.messages_imported),
                ];
                if summary.messages_updated > 0 {
                    parts.push(format!("{} updated", summary.messages_updated));
                }
                if summary.attachments_copied > 0 {
                    parts.push(format!("{} attachment(s)", summary.attachments_copied));
                }
                if !summary.contacts_imported.is_empty() {
                    parts.push(format!("{} contact(s)", summary.contacts_imported.len()));
                }
                let summary_text =
                    format!("Imported from {}: {}", summary.source_kind, parts.join(", "));
                self.emit(BackendEvent::AppleImportFinished {
                    ok: true,
                    summary: summary_text.clone(),
                    needs_backup_password: false,
                });
                self.emit(BackendEvent::Toast {
                    is_warning: false,
                    message: summary_text,
                });
            }
            BgResult::AppleImportFailed {
                error,
                needs_backup_password,
            } => {
                self.apple_import_running = false;
                log::warn!(
                    "ImportAppleMessages failed (needs_password={needs_backup_password}): {error}"
                );
                self.emit(BackendEvent::AppleImportFinished {
                    ok: false,
                    summary: error.clone(),
                    needs_backup_password,
                });
                self.emit(BackendEvent::Toast {
                    is_warning: true,
                    message: error,
                });
            }
        }
    }

    fn merge_synced_cloud_store(&mut self, mut synced_store: LocalStore, touched_chat_ids: &[String]) {
        // Re-apply any live APNs messages/mutations, peer caches, group metadata, and read states
        // recorded in `self.store` while the background CloudKit sync ran.
        let live_guids: Vec<String> = self.sync_live_touched_guids.drain(..).collect();
        for guid in live_guids {
            if let Some(live_msg) = self.store.get_message(&guid).cloned() {
                synced_store.upsert_message(live_msg);
            }
        }
        for conv in self.store.conversations() {
            if synced_store.get_conversation(&conv.id).is_none() || conv.display_name.is_some() {
                synced_store.upsert_conversation_metadata(
                    &conv.id,
                    conv.display_name.clone(),
                    &conv.participants,
                    None,
                );
            }
        }
        let now_s = now_unix_ms() / 1000;
        for targets in self.device_target_cache.values() {
            if !targets.is_empty() {
                synced_store.cache_peer_targets(targets, now_s);
            }
        }
        let live_reads: Vec<String> = self.sync_read_chats.drain(..).collect();
        for cid in live_reads {
            synced_store.mark_chat_read(&cid);
        }
        if let Some(bundle) = self.bundle.as_ref() {
            let _ = synced_store.snapshot_messenger(&bundle.messenger);
        }
        synced_store.link_all_cloud_attachments();
        self.store = synced_store;
        self.flush_store_now();

        for chat_id in touched_chat_ids {
            self.deleted_chat_ids.remove(chat_id);
        }
        self.emit_all_chat_summaries();
        let top_chats: Vec<String> = self
            .project_all_chats()
            .into_iter()
            .take(8)
            .map(|c| c.id)
            .collect();
        for chat_id in &top_chats {
            let messages = self.project_chat_messages(chat_id);
            self.emit(BackendEvent::ChatMessagesLoaded {
                chat_id: chat_id.clone(),
                messages,
            });
        }
        if let Some(first_chat) = top_chats.first() {
            self.prefetch_recent_cloud_images(first_chat, 4);
        }
    }

    fn dispatch_carddav_sync(&mut self, manual: bool) {
        if self.carddav_sync_running {
            return;
        }
        if !client_state_path(&self.state_dir).exists() && !self.state_dir.join("gsa.json").exists() {
            if manual {
                self.emit(BackendEvent::Toast {
                    is_warning: true,
                    message: "Sign in with your Apple ID first to sync iCloud Contacts".to_owned(),
                });
            }
            return;
        }
        self.carddav_sync_running = true;
        let state_dir = self.state_dir.clone();
        let bg_tx = self.bg_tx.clone();
        let email_opt = self.resolve_apple_id_email();
        let _ = thread::Builder::new()
            .name("enclave-carddav-sync".to_owned())
            .spawn(move || {
                match run_carddav_sync_task(&state_dir, email_opt.as_deref()) {
                    Ok((entries, vcard_count)) => {
                        let _ = bg_tx.send(BgResult::CardDavSynced {
                            entries,
                            vcard_count,
                            manual,
                        });
                    }
                    Err(err) => {
                        let _ = bg_tx.send(BgResult::CardDavSyncFailed {
                            error: err.to_string(),
                            manual,
                        });
                    }
                }
            });
    }

    fn dispatch_alias_refresh(&self) {
        if !self.state_dir.join("ids_auth.json").exists()
            || !self.state_dir.join("push_identity.json").exists()
        {
            return;
        }
        let state_dir = self.state_dir.clone();
        let bg_tx = self.bg_tx.clone();
        let _ = thread::Builder::new()
            .name("enclave-alias-refresh".to_owned())
            .spawn(move || {
                if let Ok(client) = load_client(&state_dir) {
                    if let (Ok(Some(auth)), Ok(Some(push))) = (
                        IdsAuthMaterial::load_json(&state_dir.join("ids_auth.json")),
                        PushIdentity::load_json(&state_dir.join("push_identity.json")),
                    ) {
                        if !push.token.is_empty() {
                            if let Ok(handles) = client.get_handles_signed(&auth, &push) {
                                if !handles.confirmed.is_empty() {
                                    let _ = bg_tx.send(BgResult::SelfAliasesRefreshed(
                                        handles.confirmed,
                                    ));
                                }
                            }
                        }
                    }
                }
            });
    }

    fn handle_worker_msg(&mut self, msg: WorkerMsg) {
        if !matches!(msg, WorkerMsg::Command(BackendCommand::SetActivityHint { .. })) {
            self.last_cmd_at = Instant::now();
        }
        match msg {
            WorkerMsg::RequestChatHistory(chat_id) => {
                let messages = self.project_chat_messages(&chat_id);
                self.emit(BackendEvent::ChatMessagesLoaded {
                    chat_id: chat_id.clone(),
                    messages,
                });
                if pcs_messages3_path(&self.state_dir).exists() {
                    self.prefetch_recent_cloud_images(&chat_id, 4);
                }
            }
            WorkerMsg::Command(cmd) => self.handle_command(cmd),
        }
    }

    fn handle_command(&mut self, cmd: BackendCommand) {
        match cmd {
            BackendCommand::Shutdown => {
                self.flush_store_now();
                self.shutdown = true;
            }
            BackendCommand::SetActivityHint {
                window_focused,
                user_typing,
            } => {
                self.window_focused = window_focused;
                self.user_typing = user_typing;
                // Refresh notification prefs and mute set cleanly from ui_state.json when focus changes.
                let prefs = load_ui_prefs(&self.state_dir);
                self.notifier.update_prefs(
                    prefs.notifications_enabled,
                    prefs.show_notification_previews,
                );
                self.muted_chat_ids = prefs.muted_chat_ids;
                self.auto_sync_icloud = prefs.auto_sync_icloud;
            }
            BackendCommand::SendMessage(req) => self.cmd_send_message(req),
            BackendCommand::SendVoiceMessage {
                client_temp_guid,
                chat_id,
                recipients,
                group_id,
                group_name,
                caf_bytes,
                duration_secs,
                waveform_peaks,
                reply_to_guid,
            } => self.cmd_send_voice_message(
                client_temp_guid,
                chat_id,
                recipients,
                group_id,
                group_name,
                caf_bytes,
                duration_secs,
                waveform_peaks,
                reply_to_guid,
            ),
            BackendCommand::SendPlayedReceipt {
                chat_id,
                recipients,
                guid,
            } => self.cmd_send_played_receipt(chat_id, recipients, guid),
            BackendCommand::SendReaction {
                chat_id,
                recipients,
                group_id,
                target_guid,
                target_part,
                target_text,
                reaction,
                enable,
            } => self.cmd_send_reaction(
                chat_id,
                recipients,
                group_id,
                target_guid,
                target_part,
                target_text,
                reaction,
                enable,
            ),
            BackendCommand::EditMessage {
                chat_id,
                recipients,
                target_guid,
                part_index,
                new_text,
            } => self.cmd_edit_message(chat_id, recipients, target_guid, part_index, new_text),
            BackendCommand::UnsendMessage {
                chat_id,
                recipients,
                target_guid,
            } => self.cmd_unsend_message(chat_id, recipients, target_guid),
            BackendCommand::SetTyping {
                chat_id: _,
                recipients,
                group_id,
                is_typing,
            } => self.cmd_set_typing(recipients, group_id, is_typing),
            BackendCommand::SendReceipt {
                chat_id,
                recipients,
                latest_guid,
                kind,
                emit_wire_receipt,
            } => self.cmd_send_receipt(chat_id, recipients, latest_guid, kind, emit_wire_receipt),
            BackendCommand::QueryHandle { uri } => self.cmd_query_handle(uri),
            BackendCommand::DownloadAttachment {
                chat_id,
                msg_guid,
                attachment_guid,
            } => self.cmd_download_attachment(chat_id, msg_guid, attachment_guid),
            BackendCommand::RenameGroup {
                chat_id,
                recipients,
                group_id,
                new_name,
            } => self.cmd_rename_group(chat_id, recipients, group_id, new_name),
            BackendCommand::UpdateGroupParticipants {
                chat_id,
                old_recipients,
                new_recipients,
                group_id,
                group_version,
                group_name,
            } => self.cmd_update_group_participants(
                chat_id,
                old_recipients,
                new_recipients,
                group_id,
                group_version,
                group_name,
            ),
            BackendCommand::SetGroupPhoto {
                chat_id,
                recipients,
                group_id,
                group_version,
                photo_path,
            } => self.cmd_set_group_photo(
                chat_id,
                recipients,
                group_id,
                group_version,
                photo_path,
            ),
            BackendCommand::UpsertContact(entry) => {
                self.contacts.upsert(entry);
                let _ = self.contacts.save();
                self.emit(BackendEvent::ContactsUpdated(self.contacts.entries().clone()));
                self.emit_all_chat_summaries();
            }
            BackendCommand::DeleteContact { uri } => {
                self.contacts.delete(&uri);
                let _ = self.contacts.save();
                self.emit(BackendEvent::ContactsUpdated(self.contacts.entries().clone()));
                self.emit_all_chat_summaries();
            }
            BackendCommand::ImportVCard { path } => match self.contacts.import_vcard_file(&path) {
                Ok(count) => {
                    self.emit(BackendEvent::ContactsUpdated(self.contacts.entries().clone()));
                    self.emit_all_chat_summaries();
                    self.emit(BackendEvent::Toast {
                        is_warning: false,
                        message: format!(
                            "Imported {count} contact handle(s) from {}",
                            path.file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("vCard")
                        ),
                    });
                }
                Err(err) => {
                    log::warn!("ImportVCard failed: {err}");
                    self.emit(BackendEvent::Toast {
                        is_warning: true,
                        message: format!("vCard import failed: {err}"),
                    });
                }
            },
            BackendCommand::SyncICloudContacts => self.dispatch_carddav_sync(true),
            BackendCommand::RegisterAllHandles => self.cmd_register_all_handles(),
            BackendCommand::DeleteConversationLocal { chat_id } => {
                self.deleted_chat_ids.insert(chat_id);
                let _ = save_deleted_chats(&self.state_dir, &self.deleted_chat_ids);
            }
            BackendCommand::TriggerCloudKitSync => self.cmd_cloudkit_sync(),
            BackendCommand::ListEscrowDevices => self.cmd_list_escrow_devices(),
            BackendCommand::RecoverPcsAndSync {
                record_id,
                secret,
                is_recovery_key,
                apple_id_password,
                twofa_code,
            } => self.cmd_recover_pcs_and_sync(
                record_id,
                secret,
                is_recovery_key,
                apple_id_password,
                twofa_code,
            ),
            BackendCommand::ImportAppleMessages {
                path,
                backup_password,
                copy_attachments,
            } => self.cmd_import_apple_messages(path, backup_password, copy_attachments),
            BackendCommand::CancelPcsRecoveryAuth => {
                self.pending_pcs_auth.clear();
            }
            BackendCommand::RunDoctorCheck { verify_live_ids } => {
                let mut report = compute_doctor_report(&self.state_dir, false);
                if verify_live_ids {
                    report.live_ids_verified = Some(self.verify_live_ids_reachability());
                }
                self.emit(BackendEvent::DoctorUpdated(report));
            }
            BackendCommand::SetupProvisionAdi => self.cmd_setup_provision_adi(),
            BackendCommand::SetupSignIn { email, password } => {
                self.cmd_setup_sign_in(email, password)
            }
            BackendCommand::SetupSubmit2fa { code } => self.cmd_setup_submit_2fa(code),
            BackendCommand::SetupCompleteRegistration {
                handle,
                baa_url,
                baa_cmd,
            } => self.cmd_setup_complete_registration(handle, baa_url, baa_cmd),
            BackendCommand::StartFaceTimeCall {
                chat_id,
                recipients,
                kind,
            } => self.cmd_start_facetime_call(chat_id, recipients, kind),
            BackendCommand::AcceptFaceTimeCall {
                call_uuid,
                with_video,
            } => self.cmd_accept_facetime_call(call_uuid, with_video),
            BackendCommand::DeclineFaceTimeCall { call_uuid } => {
                self.cmd_decline_facetime_call(call_uuid)
            }
            BackendCommand::EndFaceTimeCall { call_uuid } => self.cmd_end_facetime_call(call_uuid),
            BackendCommand::ToggleFaceTimeMute { call_uuid } => {
                self.cmd_toggle_facetime_mute(call_uuid)
            }
            BackendCommand::ToggleFaceTimeCamera { call_uuid } => {
                self.cmd_toggle_facetime_camera(call_uuid)
            }
            BackendCommand::UpgradeFaceTimeToVideo { call_uuid } => {
                self.cmd_upgrade_facetime_to_video(call_uuid)
            }
            BackendCommand::CreateFaceTimeLink { chat_id, title } => {
                self.cmd_create_facetime_link(chat_id, title)
            }
        }
    }

    // -----------------------------------------------------------------------
    // Live FaceTime Audio & Video bridge commands, IDS multi-service & links
    // -----------------------------------------------------------------------

    fn load_local_ngm_signing_scalar(&self) -> Result<[u8; 32], String> {
        let ngm_path = self.state_dir.join("ngm_identity.json");
        match NgmIdentity::load_json(&ngm_path) {
            Ok(Some(ngm)) => Ok(*ngm.device_scalar()),
            Ok(None) => Err(
                "NGM device identity (ngm_identity.json) is missing; re-register this device for FaceTime"
                    .to_owned(),
            ),
            Err(err) => Err(format!("Failed loading NGM device identity: {err}")),
        }
    }

    fn is_valid_service_cert(cert_der: &[u8]) -> bool {
        if cert_der.is_empty() {
            return false;
        }
        match cert_validity_unix(cert_der) {
            Ok((_, not_after)) => not_after > now_unix_secs() + 300,
            Err(_) => true,
        }
    }

    fn ensure_facetime_service_cert(&mut self, service: &str) -> Result<Vec<u8>, String> {
        if let Some(cert) = self.store.service_cert(service) {
            if Self::is_valid_service_cert(cert) {
                return Ok(cert.to_vec());
            }
        }

        let cfg = load_imsg_config(&self.state_dir);
        if let Some(cert) = cfg.service_certs.get(service) {
            if Self::is_valid_service_cert(cert) {
                self.store.set_service_cert(service, cert.clone());
                self.mark_store_dirty();
                return Ok(cert.clone());
            }
        }

        // Transparently upgrade/re-register multi-service IDS certs (`madrid` + `facetime.multi` + `ess`).
        log::info!(
            "FaceTime service certificate missing for {service}; attempting multi-service IDS registration"
        );
        let fallback_handle = self.self_handle.clone().or(cfg.default_handle.clone());
        let reg_res = (|| -> ImsgResult<MultiHandleRegistration> {
            ensure_ids_auth_cert(&self.state_dir, &mut self.store)?;
            ensure_push_identity(&self.state_dir)?;
            register_all_ids_handles(
                &self.state_dir,
                fallback_handle.as_deref(),
                None,
                cfg.baa_url.as_deref(),
                cfg.baa_cmd.as_deref(),
                true,
                &mut self.store,
            )
        })();

        match reg_res {
            Ok(reg) => {
                if !reg.service_certs.is_empty() {
                    let mut updated_cfg = load_imsg_config(&self.state_dir);
                    updated_cfg.default_handle = Some(reg.default_handle.clone());
                    updated_cfg.confirmed_handles = reg.registered_uris.clone();
                    updated_cfg.service_certs = reg.service_certs.clone();
                    let _ = save_imsg_config(&self.state_dir, &updated_cfg);
                }
                if let Some(cert) = self.store.service_cert(service).map(|b| b.to_vec()) {
                    return Ok(cert);
                }
                Err(format!(
                    "IDS multi-service registration succeeded but did not issue a certificate for {service}"
                ))
            }
            Err(err) => Err(format!(
                "FaceTime IDS certificate unavailable ({service}); refresh Apple ID credentials / Sync All Handles ({err})"
            )),
        }
    }

    fn resolve_facetime_targets(
        &mut self,
        uris: &[String],
        ft_multi_cert: &[u8],
    ) -> ImsgResult<Vec<DeviceTarget>> {
        let handle = self
            .self_handle
            .clone()
            .ok_or_else(|| IMessageError::Auth("no active self handle".into()))?;
        let mut query_uris: Vec<String> = uris
            .iter()
            .map(|u| normalize_handle(u))
            .filter(|u| !u.is_empty())
            .collect();
        if !query_uris.iter().any(|u| u.eq_ignore_ascii_case(&handle)) {
            query_uris.push(handle);
        }
        query_uris.sort();
        query_uris.dedup();

        let ess_cert = self
            .store
            .service_cert(FACETIME_ESS_SERVICE)
            .map(|b| b.to_vec())
            .or_else(|| {
                load_imsg_config(&self.state_dir)
                    .service_certs
                    .get(FACETIME_ESS_SERVICE)
                    .cloned()
            });

        let bundle = self
            .bundle
            .as_mut()
            .ok_or_else(|| IMessageError::Network("not connected to APNs courier".into()))?;

        let mut targets = match bundle.messenger.query_devices_with_cert(
            FACETIME_MULTI_SERVICE,
            FACETIME_MULTI_SERVICE,
            &query_uris,
            &bundle.ids_key,
            ft_multi_cert,
        ) {
            Ok(t) => t,
            Err(err) => {
                log::warn!(
                    "FaceTime multi id-query failed ({err}); trying ESS / fallback target lookup"
                );
                Vec::new()
            }
        };

        if targets.is_empty() {
            if let Some(ref cert) = ess_cert {
                if let Ok(ess_targets) = bundle.messenger.query_devices_with_cert(
                    TOPIC_FACETIME_VIDEO,
                    FACETIME_ESS_SERVICE,
                    &query_uris,
                    &bundle.ids_key,
                    cert,
                ) {
                    targets = ess_targets;
                }
            }
        }

        if targets.is_empty() {
            let signer = IdSigningKey::Rsa {
                key: &bundle.ids_key,
                cert_der: &bundle.ids_cert,
            };
            if let Ok(madrid_targets) = bundle.messenger.query_devices(&query_uris, &signer) {
                targets = madrid_targets;
            }
        }

        if !targets.is_empty() {
            self.store.cache_peer_targets(&targets, now_unix_secs());
            for t in &targets {
                let entry = self
                    .device_target_cache
                    .entry(t.participant.clone())
                    .or_default();
                if !entry.iter().any(|e| e.push_token == t.push_token) {
                    entry.push(t.clone());
                }
            }
        }
        Ok(targets)
    }

    fn resolve_facetime_display_and_chat(&self, uri: &str) -> (String, Option<String>) {
        let norm = normalize_handle(uri);
        let display = self
            .contacts
            .get(&norm)
            .map(|c| c.display_name.clone())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format_handle_display(&norm));
        let chat_id = self
            .store
            .conversations()
            .iter()
            .find(|c| {
                let is_group = c.group_version.is_some()
                    || c.display_name
                        .as_deref()
                        .is_some_and(|n| !n.trim().is_empty())
                    || c.participants
                        .iter()
                        .filter(|p| !is_handle_in_set(p, &self.self_aliases))
                        .count()
                        > 1;
                !is_group
                    && (c.id.eq_ignore_ascii_case(&norm)
                        || c.participants.iter().any(|p| p.eq_ignore_ascii_case(&norm)))
            })
            .map(|c| c.id.clone());
        (display, chat_id)
    }

    fn cmd_start_facetime_call(
        &mut self,
        chat_id: Option<String>,
        recipients: Vec<String>,
        kind: FaceTimeCallKind,
    ) {
        let Some(self_handle) = self.self_handle.clone() else {
            self.emit(BackendEvent::Toast {
                is_warning: true,
                message: "Account not configured for FaceTime".to_owned(),
            });
            return;
        };
        if self.bundle.is_none() {
            self.emit(BackendEvent::Toast {
                is_warning: true,
                message: "Not connected to Apple Push service".to_owned(),
            });
            return;
        }

        let mut peer_handles: Vec<String> = recipients
            .into_iter()
            .map(|r| normalize_handle(&r))
            .filter(|r| !r.is_empty() && !self.is_self_handle(r))
            .collect();
        peer_handles.sort();
        peer_handles.dedup();
        if peer_handles.is_empty() {
            self.emit(BackendEvent::Toast {
                is_warning: true,
                message: "Select at least one recipient to start a FaceTime call".to_owned(),
            });
            return;
        }

        let ngm_scalar = match self.load_local_ngm_signing_scalar() {
            Ok(s) => s,
            Err(err) => {
                self.emit(BackendEvent::Toast {
                    is_warning: true,
                    message: err,
                });
                return;
            }
        };

        let ft_cert = match self.ensure_facetime_service_cert(FACETIME_MULTI_SERVICE) {
            Ok(c) => c,
            Err(err) => {
                log::warn!("StartFaceTimeCall blocked: {err}");
                self.emit(BackendEvent::Toast {
                    is_warning: true,
                    message: err,
                });
                return;
            }
        };

        let targets = match self.resolve_facetime_targets(&peer_handles, &ft_cert) {
            Ok(t) if !t.is_empty() => t,
            Ok(_) => {
                self.emit(BackendEvent::Toast {
                    is_warning: true,
                    message: "No FaceTime-reachable devices found for recipient".to_owned(),
                });
                return;
            }
            Err(err) => {
                log::warn!("StartFaceTimeCall target lookup failed: {err}");
                self.emit(BackendEvent::Toast {
                    is_warning: true,
                    message: format!("FaceTime device lookup failed: {err}"),
                });
                return;
            }
        };

        let display_name = if peer_handles.len() == 1 {
            self.resolve_facetime_display_and_chat(&peer_handles[0]).0
        } else {
            let names: Vec<String> = peer_handles
                .iter()
                .take(3)
                .map(|h| self.resolve_facetime_display_and_chat(h).0)
                .collect();
            names.join(", ")
        };

        let actions = self.facetime.start_outgoing_call(
            self_handle,
            chat_id,
            peer_handles,
            display_name,
            kind,
            targets,
            ngm_scalar,
            self.event_tx.clone(),
            self.waker.clone(),
        );
        self.execute_facetime_actions(actions);
    }

    fn cmd_accept_facetime_call(&mut self, call_uuid: String, with_video: bool) {
        let Some(self_handle) = self.self_handle.clone() else {
            self.emit(BackendEvent::Toast {
                is_warning: true,
                message: "Account not configured for FaceTime".to_owned(),
            });
            return;
        };
        if self.bundle.is_none() {
            self.emit(BackendEvent::Toast {
                is_warning: true,
                message: "Not connected to Apple Push service".to_owned(),
            });
            return;
        }
        let Some(peer_handles) = self.facetime.incoming_peer_handles(&call_uuid) else {
            self.emit(BackendEvent::FaceTimeCallEnded {
                call_uuid,
                reason: "Call no longer ringing".to_owned(),
            });
            return;
        };

        let ngm_scalar = match self.load_local_ngm_signing_scalar() {
            Ok(s) => s,
            Err(err) => {
                self.emit(BackendEvent::Toast {
                    is_warning: true,
                    message: err,
                });
                return;
            }
        };

        let ft_cert = match self.ensure_facetime_service_cert(FACETIME_MULTI_SERVICE) {
            Ok(c) => c,
            Err(err) => {
                log::warn!("AcceptFaceTimeCall blocked: {err}");
                self.emit(BackendEvent::Toast {
                    is_warning: true,
                    message: err,
                });
                return;
            }
        };

        let targets = self
            .resolve_facetime_targets(&peer_handles, &ft_cert)
            .unwrap_or_default();

        let actions = self.facetime.accept_incoming_call(
            &call_uuid,
            with_video,
            self_handle,
            targets,
            ngm_scalar,
            self.event_tx.clone(),
            self.waker.clone(),
        );
        self.execute_facetime_actions(actions);
    }

    fn cmd_decline_facetime_call(&mut self, call_uuid: String) {
        if let Some(peer_handles) = self.facetime.incoming_peer_handles(&call_uuid) {
            let mut cached_targets = Vec::new();
            for h in &peer_handles {
                if let Some(devs) = self.device_target_cache.get(h) {
                    cached_targets.extend(devs.iter().cloned());
                }
            }
            if cached_targets.is_empty() {
                if let Some(ft_cert) = self
                    .store
                    .service_cert(FACETIME_MULTI_SERVICE)
                    .map(|b| b.to_vec())
                {
                    if let Ok(resolved) = self.resolve_facetime_targets(&peer_handles, &ft_cert) {
                        cached_targets = resolved;
                    }
                }
            }
            if !cached_targets.is_empty() {
                self.facetime
                    .set_incoming_targets(&call_uuid, cached_targets);
            }
        }
        let actions = self.facetime.decline_call(&call_uuid);
        self.execute_facetime_actions(actions);
    }

    fn cmd_end_facetime_call(&mut self, call_uuid: String) {
        let actions = self.facetime.end_call(&call_uuid);
        self.execute_facetime_actions(actions);
    }

    fn cmd_toggle_facetime_mute(&mut self, call_uuid: String) {
        let actions = self.facetime.toggle_mute(&call_uuid);
        self.execute_facetime_actions(actions);
    }

    fn cmd_toggle_facetime_camera(&mut self, call_uuid: String) {
        let actions = self.facetime.toggle_camera(&call_uuid);
        self.execute_facetime_actions(actions);
    }

    fn cmd_upgrade_facetime_to_video(&mut self, call_uuid: String) {
        let actions = self.facetime.upgrade_to_video(&call_uuid);
        self.execute_facetime_actions(actions);
    }

    fn cmd_create_facetime_link(&mut self, chat_id: Option<String>, title: Option<String>) {
        let ft_cert = match self.ensure_facetime_service_cert(FACETIME_MULTI_SERVICE) {
            Ok(c) => c,
            Err(err) => {
                log::warn!("CreateFaceTimeLink blocked: {err}");
                self.emit(BackendEvent::Toast {
                    is_warning: true,
                    message: err,
                });
                return;
            }
        };

        let ids_key = match self.bundle.as_ref() {
            Some(b) => b.ids_key.clone(),
            None => match std::fs::read(self.state_dir.join("ids_key.der"))
                .map_err(IMessageError::from)
                .and_then(|der| RsaPrivateKey::from_pkcs1_der(&der))
            {
                Ok(k) => k,
                Err(err) => {
                    self.emit(BackendEvent::Toast {
                        is_warning: true,
                        message: format!("FaceTime Link requires IDS identity key: {err}"),
                    });
                    return;
                }
            },
        };

        let push = match PushIdentity::load_json(&self.state_dir.join("push_identity.json")) {
            Ok(Some(p)) if !p.token.is_empty() => p,
            Ok(_) => {
                self.emit(BackendEvent::Toast {
                    is_warning: true,
                    message: "FaceTime Link requires an active APNs push identity".to_owned(),
                });
                return;
            }
            Err(err) => {
                self.emit(BackendEvent::Toast {
                    is_warning: true,
                    message: format!("Failed loading APNs push identity: {err}"),
                });
                return;
            }
        };

        let ids_client = match self.store.ids_bag().cloned() {
            Some(bag) => IdsClient::with_bag(bag),
            None => IdsClient::new(),
        };
        let expiry = now_unix_secs().saturating_add(DEFAULT_FACETIME_LINK_TTL_SECS);
        let pseudonym = match ids_client.provision_alias(
            AliasProvisionOperation::Create,
            None,
            expiry,
            &ids_key,
            &ft_cert,
            &push,
            self.self_handle.as_deref(),
        ) {
            Ok(p) => p,
            Err(err) => {
                log::warn!("Gondola provision_alias failed: {err}");
                self.emit(BackendEvent::Toast {
                    is_warning: true,
                    message: format!("FaceTime Link provisioning failed: {err}"),
                });
                return;
            }
        };

        let link = match create_facetime_link_from_pseudonym(&pseudonym, title) {
            Ok(l) => l,
            Err(err) => {
                self.emit(BackendEvent::Toast {
                    is_warning: true,
                    message: err,
                });
                return;
            }
        };

        let self_handle = self.self_handle.clone();
        let actions = self
            .facetime
            .register_created_link(link, chat_id, self_handle.as_deref());
        self.execute_facetime_actions(actions);
    }

    fn handle_incoming_facetime_event(&mut self, ft_event: FaceTimeEvent) {
        let contacts = &self.contacts;
        let store = &self.store;
        let self_aliases = &self.self_aliases;
        let sig_tx = self.ft_sig_tx.clone();
        let actions = self.facetime.handle_apns_event(
            ft_event,
            |uri| {
                let norm = normalize_handle(uri);
                let display = contacts
                    .get(&norm)
                    .map(|c| c.display_name.clone())
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| format_handle_display(&norm));
                let chat_id = store
                    .conversations()
                    .iter()
                    .find(|c| {
                        let is_group = c.group_version.is_some()
                            || c.display_name
                                .as_deref()
                                .is_some_and(|n| !n.trim().is_empty())
                            || c.participants
                                .iter()
                                .filter(|p| !is_handle_in_set(p, self_aliases))
                                .count()
                                > 1;
                        !is_group
                            && (c.id.eq_ignore_ascii_case(&norm)
                                || c.participants.iter().any(|p| p.eq_ignore_ascii_case(&norm)))
                    })
                    .map(|c| c.id.clone());
                (display, chat_id)
            },
            sig_tx,
        );
        self.execute_facetime_actions(actions);
    }

    fn handle_facetime_session_signal(&mut self, call_uuid: &str, signal: FaceTimeSessionSignal) {
        let actions = self.facetime.handle_session_signal(call_uuid, signal);
        self.execute_facetime_actions(actions);
    }

    fn execute_facetime_actions(&mut self, actions: Vec<FaceTimeAction>) {
        for action in actions {
            match action {
                FaceTimeAction::Emit(ev) => self.emit(ev),
                FaceTimeAction::NotifyIncoming { caller, is_video } => {
                    let _ = self.notifier.notify_incoming_facetime(&caller, is_video);
                }
                FaceTimeAction::AllocateQuickRelay {
                    call_uuid,
                    targets,
                    member_count,
                } => {
                    let alloc_res = self.bundle.as_mut().map(|b| {
                        b.messenger
                            .allocate_quickrelay(&call_uuid, &targets, member_count)
                    });
                    match alloc_res {
                        Some(Ok(req_uuid)) => {
                            self.facetime.record_alloc_request_uuid(&call_uuid, req_uuid);
                        }
                        Some(Err(err)) => {
                            log::error!(
                                "FaceTime allocate_quickrelay failed (call={}): {err}",
                                guid_prefix(&call_uuid)
                            );
                            let teardown = self.facetime.end_call(&call_uuid);
                            self.execute_facetime_actions(teardown);
                            self.emit(BackendEvent::Toast {
                                is_warning: true,
                                message: format!("FaceTime relay allocation failed: {err}"),
                            });
                        }
                        None => {
                            let teardown = self.facetime.end_call(&call_uuid);
                            self.execute_facetime_actions(teardown);
                        }
                    }
                }
                FaceTimeAction::SendRing { params, targets } => {
                    if let Some(bundle) = self.bundle.as_mut() {
                        if let Err(err) = bundle.messenger.send_facetime_ring(&params, &targets) {
                            log::warn!(
                                "FaceTime send_facetime_ring failed (call={}): {err}",
                                guid_prefix(&params.group_id)
                            );
                        }
                        self.flush_messenger_state_now();
                    }
                }
                FaceTimeAction::SendAccept { params, targets } => {
                    if let Some(bundle) = self.bundle.as_mut() {
                        if let Err(err) = bundle.messenger.send_facetime_accept(&params, &targets) {
                            log::warn!(
                                "FaceTime send_facetime_accept failed (call={}): {err}",
                                guid_prefix(&params.group_id)
                            );
                        }
                        self.flush_messenger_state_now();
                    }
                }
                FaceTimeAction::SendPreKey {
                    call_uuid,
                    participant_id,
                    prekey,
                    targets,
                } => {
                    if let Some(bundle) = self.bundle.as_mut() {
                        if let Err(err) = bundle.messenger.send_facetime_prekey(
                            &call_uuid,
                            participant_id,
                            &prekey,
                            &targets,
                        ) {
                            log::warn!(
                                "FaceTime send_facetime_prekey failed (call={}): {err}",
                                guid_prefix(&call_uuid)
                            );
                        }
                        self.flush_messenger_state_now();
                    }
                }
                FaceTimeAction::SendWrappedKeysPayload {
                    call_uuid,
                    payload_bplist,
                    target,
                } => {
                    if let Some(bundle) = self.bundle.as_mut() {
                        let (uuid_bytes, _) = random_uuid();
                        let expiry_s = now_unix_secs().saturating_add(605);
                        let extras = vec![
                            ("eX".into(), BValue::UInt(expiry_s)),
                            ("siu".into(), BValue::Bool(false)),
                        ];
                        if let Err(err) = bundle.messenger.send_encrypted_command_on_topic(
                            TOPIC_FACETIME_MULTI,
                            CMD_FT_WRAPPED_KEYS,
                            &uuid_bytes,
                            std::slice::from_ref(&target),
                            false,
                            &extras,
                            |_| Ok(Some(payload_bplist.clone())),
                        ) {
                            log::warn!(
                                "FaceTime c=211 wrapped key send failed (call={}): {err}",
                                guid_prefix(&call_uuid)
                            );
                        }
                        self.flush_messenger_state_now();
                    }
                }
                FaceTimeAction::SendLeave {
                    call_uuid,
                    participant_id,
                    is_initiator,
                    targets,
                } => {
                    if let Some(bundle) = self.bundle.as_mut() {
                        if let Err(err) = bundle.messenger.send_facetime_leave(
                            &call_uuid,
                            participant_id,
                            is_initiator,
                            &targets,
                        ) {
                            log::warn!(
                                "FaceTime send_facetime_leave failed (call={}): {err}",
                                guid_prefix(&call_uuid)
                            );
                        }
                        self.flush_messenger_state_now();
                    }
                }
                FaceTimeAction::SendDecline { call_uuid, targets } => {
                    if let Some(bundle) = self.bundle.as_mut() {
                        if let Err(err) = bundle.messenger.send_facetime_decline(&call_uuid, &targets) {
                            log::warn!(
                                "FaceTime send_facetime_decline failed (call={}): {err}",
                                guid_prefix(&call_uuid)
                            );
                        }
                        self.flush_messenger_state_now();
                    }
                }
                FaceTimeAction::SendControl {
                    message,
                    targets,
                    sender_override,
                } => {
                    if let Some(bundle) = self.bundle.as_mut() {
                        if let Err(err) = bundle.messenger.send_facetime_control(
                            &message,
                            &targets,
                            sender_override.as_deref(),
                        ) {
                            log::warn!(
                                "FaceTime send_facetime_control failed (type={}): {err}",
                                message.r#type
                            );
                        }
                        self.flush_messenger_state_now();
                    }
                }
            }
        }
    }

    fn cmd_register_all_handles(&mut self) {
        let cfg = load_imsg_config(&self.state_dir);
        let fallback_handle = self.self_handle.clone().or(cfg.default_handle.clone());
        let res = (|| -> ImsgResult<MultiHandleRegistration> {
            ensure_ids_auth_cert(&self.state_dir, &mut self.store)?;
            ensure_push_identity(&self.state_dir)?;
            register_all_ids_handles(
                &self.state_dir,
                fallback_handle.as_deref(),
                None,
                cfg.baa_url.as_deref(),
                cfg.baa_cmd.as_deref(),
                true,
                &mut self.store,
            )
        })();

        match res {
            Ok(reg) => {
                let mut updated_cfg = load_imsg_config(&self.state_dir);
                updated_cfg.default_handle = Some(reg.default_handle.clone());
                updated_cfg.confirmed_handles = reg.registered_uris.clone();
                if !reg.service_certs.is_empty() {
                    updated_cfg.service_certs = reg.service_certs.clone();
                }
                let _ = save_imsg_config(&self.state_dir, &updated_cfg);

                self.self_handle = Some(reg.default_handle.clone());
                self.self_aliases =
                    load_self_aliases(&self.state_dir, Some(&reg.default_handle));
                for u in &reg.registered_uris {
                    insert_alias(&mut self.self_aliases, u);
                }

                let doctor = compute_doctor_report(&self.state_dir, false);
                self.emit(BackendEvent::DoctorUpdated(doctor));
                self.emit(BackendEvent::Toast {
                    is_warning: false,
                    message: format!(
                        "Registered {} handle(s) (primary: {})",
                        reg.registered_uris.len(),
                        reg.default_handle
                    ),
                });
                self.emit_all_chat_summaries();
                // Reconnect APNs courier with the refreshed IDS identity certificate.
                self.flush_messenger_state_now();
                self.bundle = None;
                self.attempt_connect();
            }
            Err(err) => {
                log::error!("RegisterAllHandles failed: {err}");
                self.emit(BackendEvent::Toast {
                    is_warning: true,
                    message: format!("Sync all handles failed: {err}"),
                });
            }
        }
    }

    // -----------------------------------------------------------------------
    // Outbound message, reaction, edit, unsend, typing, receipt, group ops
    // -----------------------------------------------------------------------

    fn resolve_targets(&mut self, uris: &[String]) -> ImsgResult<Vec<DeviceTarget>> {
        let handle = self
            .self_handle
            .clone()
            .ok_or_else(|| IMessageError::Auth("no active self handle".into()))?;
        let mut query_uris: Vec<String> = uris
            .iter()
            .map(|u| normalize_handle(u))
            .filter(|u| !u.is_empty())
            .collect();
        if !query_uris.iter().any(|u| u.eq_ignore_ascii_case(&handle)) {
            query_uris.push(handle);
        }
        query_uris.sort();
        query_uris.dedup();

        let bundle = self
            .bundle
            .as_mut()
            .ok_or_else(|| IMessageError::Network("not connected to APNs courier".into()))?;
        let signer = IdSigningKey::Rsa {
            key: &bundle.ids_key,
            cert_der: &bundle.ids_cert,
        };
        let targets = bundle.messenger.query_devices(&query_uris, &signer)?;
        self.store.cache_peer_targets(&targets, now_unix_secs());
        let mut by_uri: HashMap<String, Vec<DeviceTarget>> = HashMap::new();
        for t in &targets {
            by_uri
                .entry(t.participant.clone())
                .or_default()
                .push(t.clone());
        }
        for (u, devs) in by_uri {
            self.device_target_cache.insert(u, devs);
        }
        Ok(targets)
    }

    /// If `err` is a recoverable APNs transport error, attempt one fast in-place courier
    /// reconnect and return `true` when the courier is connected and ready for a single
    /// clean retry.
    fn reconnect_for_send_retry(&mut self, stage: &str, err: &IMessageError) -> bool {
        if !is_recoverable_send_transport_error(err) {
            return false;
        }
        let err_str = err.to_string();
        log::warn!(
            "SendMessage {stage} hit transport error ({err_str}); reconnecting for single retry"
        );
        self.handle_transport_drop(&err_str);
        self.bundle.is_some()
    }

    fn cmd_send_message(&mut self, req: SendMessageReq) {
        let Some(handle) = self.self_handle.clone() else {
            log::warn!(
                "SendMessage rejected (guid={}): account not configured",
                guid_prefix(&req.client_temp_guid)
            );
            self.emit(BackendEvent::MessageSendFailed {
                chat_id: req.chat_id,
                guid: req.client_temp_guid,
                error: "Account not configured".to_owned(),
            });
            return;
        };
        if self.bundle.is_none() {
            log::warn!(
                "SendMessage rejected (guid={}): not connected to iMessage",
                guid_prefix(&req.client_temp_guid)
            );
            self.emit(BackendEvent::MessageSendFailed {
                chat_id: req.chat_id,
                guid: req.client_temp_guid,
                error: "Not connected to iMessage".to_owned(),
            });
            return;
        }

        let norm_recipients: Vec<String> = req
            .recipients
            .iter()
            .map(|r| normalize_handle(r))
            .filter(|r| !r.is_empty())
            .collect();
        let participants = canonical_participants(&norm_recipients, &handle);
        let group_id = match &req.group_id {
            Some(explicit) if !explicit.is_empty() => {
                self.store.set_group_id(&participants, explicit);
                explicit.clone()
            }
            _ => self.store.get_or_create_group_id(&participants),
        };
        let chat_id = if req.chat_id.is_empty() {
            if norm_recipients.len() > 1 {
                group_id.clone()
            } else {
                norm_recipients
                    .first()
                    .cloned()
                    .unwrap_or_else(|| group_id.clone())
            }
        } else {
            req.chat_id.clone()
        };
        self.deleted_chat_ids.remove(&chat_id);

        let mmcs_cfg = build_mmcs_config(&self.state_dir);

        let result: ImsgResult<(
            String,
            Vec<StoredAttachment>,
            Option<ParsedBalloon>,
            Option<IMMessage>,
        )> = (|| {
            if !req.attachments.is_empty() {
                let mut uploaded_xmls = Vec::with_capacity(req.attachments.len());
                let mut stored_atts = Vec::with_capacity(req.attachments.len());
                let total = req.attachments.len() as f32;

                for (idx, att) in req.attachments.iter().enumerate() {
                    let data = std::fs::read(&att.path).map_err(|e| {
                        IMessageError::Storage(format!("read {}: {e}", att.path.display()))
                    })?;
                    let (uti, guessed_mime) = guess_file_types(&att.path);
                    let mime = att.mime_type.as_deref().or(guessed_mime);
                    let att_guid = format!("{}-att-{idx}", req.client_temp_guid);
                    self.emit(BackendEvent::AttachmentProgress {
                        msg_guid: req.client_temp_guid.clone(),
                        attachment_guid: att_guid.clone(),
                        fraction: (idx as f32 + 0.15) / total,
                    });

                    let key = random_32_bytes();
                    let prepared = prepare_attachment(&data, key);
                    let agent = imsg::mmcs::mmcs_agent();
                    let uploaded = {
                        let mut attempt = 0u8;
                        loop {
                            let msg_id = random_positive_i32();
                            let upload_res = match self.bundle.as_mut() {
                                Some(bundle) => upload_attachment(
                                    &mut bundle.messenger.courier,
                                    &agent,
                                    &mmcs_cfg,
                                    &prepared,
                                    msg_id,
                                ),
                                None => Err(IMessageError::Network(
                                    "APNs courier disconnected".into(),
                                )),
                            };
                            match upload_res {
                                Ok(up) => break up,
                                Err(err)
                                    if attempt == 0
                                        && self.reconnect_for_send_retry(
                                            "attachment upload",
                                            &err,
                                        ) =>
                                {
                                    attempt = 1;
                                }
                                Err(err) => return Err(err),
                            }
                        }
                    };
                    let dims = parse_image_dimensions(&data);
                    let xml = AttachmentXml {
                        name: att.filename.clone(),
                        mmcs_url: uploaded.url.clone(),
                        mmcs_owner: uploaded.object.clone(),
                        signature: uploaded.signature.clone(),
                        decryption_key: key,
                        file_size: uploaded.size as u64,
                        uti_type: uti.map(str::to_owned),
                        mime_type: mime.map(str::to_owned),
                        width: dims.map(|(w, _)| u64::from(w)),
                        height: dims.map(|(_, h)| u64::from(h)),
                        is_inline: false,
                        audio_transcription: None,
                        iris: None,
                        genmoji: None,
                        sticker: None,
                    };
                    stored_atts.push(StoredAttachment {
                        guid: att.filename.clone(),
                        filename: Some(att.filename.clone()),
                        mime_type: xml.mime_type.clone(),
                        uti: xml.uti_type.clone(),
                        mmcs_url: Some(xml.mmcs_url.clone()),
                        mmcs_owner: Some(xml.mmcs_owner.clone()),
                        size: Some(xml.file_size),
                        local_path: Some(att.path.to_string_lossy().into_owned()),
                        mmcs_signature_hex: (!xml.signature.is_empty())
                            .then(|| hex_encode(&xml.signature)),
                        decryption_key_hex: Some(hex_encode(&xml.decryption_key)),
                        has_cloud_asset: None,
                    });
                    uploaded_xmls.push(xml);
                    self.emit(BackendEvent::AttachmentProgress {
                        msg_guid: req.client_temp_guid.clone(),
                        attachment_guid: att_guid,
                        fraction: (idx as f32 + 1.0) / total,
                    });
                }

                let caption = (!req.text.trim().is_empty()).then_some(req.text.as_str());
                let mut msg = IMMessage::new_attachments(
                    uploaded_xmls,
                    caption,
                    participants.clone(),
                    handle.clone(),
                );
                msg.group_id = group_id.clone();
                msg.group_name = req.group_name.clone();
                msg.subject = req.subject.clone();
                msg.reply_to_guid = req.reply_to_guid.clone();
                msg.reply_to_part = req.reply_to_part;
                msg.effect = req.effect.as_ref().map(|e| e.as_id().to_owned());

                let wire_guid = {
                    let mut attempt = 0u8;
                    loop {
                        let send_res = match self.bundle.as_mut() {
                            Some(bundle) => {
                                let signer = IdSigningKey::Rsa {
                                    key: &bundle.ids_key,
                                    cert_der: &bundle.ids_cert,
                                };
                                bundle.messenger.send_with_5032_retry(
                                    &msg,
                                    &norm_recipients,
                                    &signer,
                                    Duration::from_secs(4),
                                )
                            }
                            None => Err(IMessageError::Network(
                                "APNs courier disconnected".into(),
                            )),
                        };
                        match send_res {
                            Ok(guid) => break guid,
                            Err(err)
                                if attempt == 0
                                    && self.reconnect_for_send_retry("attachment send", &err) =>
                            {
                                attempt = 1;
                            }
                            Err(err) => return Err(err),
                        }
                    }
                };
                Ok((wire_guid, stored_atts, None, Some(msg)))
            } else if let Some(url) = &req.url_preview {
                let mut attempt = 0u8;
                let (wire_guid, payload) = loop {
                    let send_res = (|| -> ImsgResult<(String, UrlPreviewPayload)> {
                        let targets = self.resolve_targets(&norm_recipients)?;
                        let payload = UrlPreviewPayload {
                            url: url.clone(),
                            original_url: Some(url.clone()),
                            title: (!req.text.trim().is_empty()).then(|| req.text.clone()),
                            summary: None,
                            site_name: url
                                .strip_prefix("https://")
                                .or_else(|| url.strip_prefix("http://"))
                                .and_then(|s| s.split('/').next())
                                .map(str::to_owned),
                            image_data: None,
                            participants: participants.clone(),
                            group_id: Some(group_id.clone()),
                            group_name: req.group_name.clone(),
                        };
                        let bundle = self.bundle.as_mut().ok_or_else(|| {
                            IMessageError::Network("APNs courier disconnected".into())
                        })?;
                        let wire_guid = bundle.messenger.send_url_preview(&payload, &targets)?;
                        Ok((wire_guid, payload))
                    })();
                    match send_res {
                        Ok(res) => break res,
                        Err(err)
                            if attempt == 0
                                && self.reconnect_for_send_retry("url preview send", &err) =>
                        {
                            attempt = 1;
                        }
                        Err(err) => return Err(err),
                    }
                };
                Ok((
                    wire_guid,
                    Vec::new(),
                    Some(ParsedBalloon::UrlPreview(payload)),
                    None,
                ))
            } else {
                let mut msg = if !req.rich_runs.is_empty() {
                    IMMessage::new_rich_text(
                        req.rich_runs.clone(),
                        participants.clone(),
                        handle.clone(),
                    )
                } else {
                    IMMessage::new_text(&req.text, participants.clone(), handle.clone())
                };
                msg.group_id = group_id.clone();
                msg.group_name = req.group_name.clone();
                msg.subject = req.subject.clone();
                msg.reply_to_guid = req.reply_to_guid.clone();
                msg.reply_to_part = req.reply_to_part;
                msg.effect = req.effect.as_ref().map(|e| e.as_id().to_owned());

                let wire_guid = {
                    let mut attempt = 0u8;
                    loop {
                        let send_res = match self.bundle.as_mut() {
                            Some(bundle) => {
                                let signer = IdSigningKey::Rsa {
                                    key: &bundle.ids_key,
                                    cert_der: &bundle.ids_cert,
                                };
                                bundle.messenger.send_with_5032_retry(
                                    &msg,
                                    &norm_recipients,
                                    &signer,
                                    Duration::from_secs(4),
                                )
                            }
                            None => Err(IMessageError::Network(
                                "APNs courier disconnected".into(),
                            )),
                        };
                        match send_res {
                            Ok(guid) => break guid,
                            Err(err)
                                if attempt == 0
                                    && self.reconnect_for_send_retry("text send", &err) =>
                            {
                                attempt = 1;
                            }
                            Err(err) => return Err(err),
                        }
                    }
                };
                Ok((wire_guid, Vec::new(), None, Some(msg)))
            }
        })();

        match result {
            Ok((wire_guid, stored_atts, balloon, sent_msg)) => {
                if let Some(mut im_msg) = sent_msg {
                    im_msg.id = wire_guid.clone();
                    self.recent_outbound.record(&im_msg);
                }
                let ts_ns = now_unix_ns();
                let stored = StoredMessage {
                    guid: wire_guid.to_uppercase(),
                    chat_id: chat_id.clone(),
                    sender: handle.clone(),
                    text: if req.text.is_empty() {
                        None
                    } else {
                        Some(req.text.clone())
                    },
                    subject: req.subject.clone(),
                    timestamp_ns: Some(ts_ns),
                    is_from_me: true,
                    verified: Some(true),
                    reply_to_guid: req.reply_to_guid.clone(),
                    effect_id: req.effect.as_ref().map(|e| e.as_id().to_owned()),
                    is_audio_message: false,
                    attachments: stored_atts,
                    ..Default::default()
                };
                self.store.upsert_message(stored.clone());
                self.note_live_msg_touched(&stored.guid);
                if let Some(b) = balloon.clone() {
                    self.msg_balloons.insert(stored.guid.clone(), b);
                }
                if !req.rich_runs.is_empty() {
                    self.msg_rich_runs
                        .insert(stored.guid.clone(), req.rich_runs.clone());
                }
                self.flush_store_now();

                let item = self.project_stored_message(&stored);
                if let Some(chat) = self.project_chat_by_id(&chat_id) {
                    self.emit(BackendEvent::GroupMetadataUpdated { chat });
                }
                // Confirm BEFORE upserting so UiState renames the optimistic `client_temp_guid`
                // bubble to `wire_guid` in-place (zero duplicate bubble!).
                let confirmed_guid = stored.guid.clone();
                self.emit(BackendEvent::MessageSendConfirmed {
                    chat_id: chat_id.clone(),
                    client_temp_guid: req.client_temp_guid,
                    wire_guid: stored.guid,
                });
                self.emit(BackendEvent::MessageUpserted {
                    chat_id,
                    message: item,
                    is_new_incoming: false,
                });

                // If the courier became poisoned while awaiting the post-send c=255
                // confirmation, reconnect immediately now that the delivered message is
                // safely persisted to store.json.
                if self
                    .bundle
                    .as_ref()
                    .is_some_and(|b| b.messenger.courier.is_poisoned())
                {
                    log::warn!(
                        "APNs courier poisoned during post-send confirmation (guid={}); reconnecting",
                        guid_prefix(&confirmed_guid)
                    );
                    self.handle_transport_drop("APNs courier stream desynced after send");
                }
            }
            Err(err) => {
                // Persist any ratchet state committed before a partial failure.
                self.flush_messenger_state_now();
                let err_str = err.to_string();
                log::error!(
                    "SendMessage failed (guid={}): {err_str}",
                    guid_prefix(&req.client_temp_guid)
                );
                if is_recoverable_send_transport_error(&err) && self.bundle.is_some() {
                    self.handle_transport_drop(&err_str);
                }
                self.emit(BackendEvent::MessageSendFailed {
                    chat_id,
                    guid: req.client_temp_guid,
                    error: err_str.clone(),
                });
                self.emit(BackendEvent::Toast {
                    is_warning: true,
                    message: format!("Send failed: {err_str}"),
                });
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn cmd_send_voice_message(
        &mut self,
        client_temp_guid: String,
        req_chat_id: String,
        recipients: Vec<String>,
        req_group_id: Option<String>,
        group_name: Option<String>,
        caf_bytes: Vec<u8>,
        duration_secs: f32,
        waveform_peaks: Vec<f32>,
        reply_to_guid: Option<String>,
    ) {
        let Some(handle) = self.self_handle.clone() else {
            log::warn!(
                "SendVoiceMessage rejected (guid={}): account not configured",
                guid_prefix(&client_temp_guid)
            );
            self.emit(BackendEvent::MessageSendFailed {
                chat_id: req_chat_id,
                guid: client_temp_guid,
                error: "Account not configured".to_owned(),
            });
            return;
        };
        if self.bundle.is_none() {
            log::warn!(
                "SendVoiceMessage rejected (guid={}): not connected to iMessage",
                guid_prefix(&client_temp_guid)
            );
            self.emit(BackendEvent::MessageSendFailed {
                chat_id: req_chat_id,
                guid: client_temp_guid,
                error: "Not connected to iMessage".to_owned(),
            });
            return;
        }
        if caf_bytes.is_empty() {
            log::warn!(
                "SendVoiceMessage rejected (guid={}): empty audio payload",
                guid_prefix(&client_temp_guid)
            );
            self.emit(BackendEvent::MessageSendFailed {
                chat_id: req_chat_id,
                guid: client_temp_guid,
                error: "Voice message payload is empty".to_owned(),
            });
            return;
        }

        let norm_recipients: Vec<String> = recipients
            .iter()
            .map(|r| normalize_handle(r))
            .filter(|r| !r.is_empty())
            .collect();
        let participants = canonical_participants(&norm_recipients, &handle);
        let group_id = match &req_group_id {
            Some(explicit) if !explicit.is_empty() => {
                self.store.set_group_id(&participants, explicit);
                explicit.clone()
            }
            _ => self.store.get_or_create_group_id(&participants),
        };
        let chat_id = if req_chat_id.is_empty() {
            if norm_recipients.len() > 1 {
                group_id.clone()
            } else {
                norm_recipients
                    .first()
                    .cloned()
                    .unwrap_or_else(|| group_id.clone())
            }
        } else {
            req_chat_id
        };
        self.deleted_chat_ids.remove(&chat_id);

        let mmcs_cfg = build_mmcs_config(&self.state_dir);

        let send_result: ImsgResult<(String, AttachmentXml)> = if let Some(ref reply_guid) =
            reply_to_guid
        {
            (|| {
                let key = random_32_bytes();
                let prepared = prepare_attachment(&caf_bytes, key);
                let agent = imsg::mmcs::mmcs_agent();
                let uploaded = {
                    let mut attempt = 0u8;
                    loop {
                        let msg_id = random_positive_i32();
                        let upload_res = match self.bundle.as_mut() {
                            Some(bundle) => upload_attachment(
                                &mut bundle.messenger.courier,
                                &agent,
                                &mmcs_cfg,
                                &prepared,
                                msg_id,
                            ),
                            None => Err(IMessageError::Network(
                                "APNs courier disconnected".into(),
                            )),
                        };
                        match upload_res {
                            Ok(up) => break up,
                            Err(err)
                                if attempt == 0
                                    && self.reconnect_for_send_retry(
                                        "voice attachment upload",
                                        &err,
                                    ) =>
                            {
                                attempt = 1;
                            }
                            Err(err) => return Err(err),
                        }
                    }
                };
                let att = AttachmentXml::audio_message(
                    uploaded.url,
                    uploaded.object,
                    uploaded.signature,
                    key,
                    uploaded.size as u64,
                );
                let mut msg =
                    IMMessage::new_audio_message(att.clone(), participants.clone(), handle.clone());
                msg.group_id = group_id.clone();
                msg.group_name = group_name.clone();
                msg.reply_to_guid = Some(reply_guid.clone());
                msg.reply_to_part = Some(0);

                let wire_guid = {
                    let mut attempt = 0u8;
                    loop {
                        let res = match self.bundle.as_mut() {
                            Some(bundle) => {
                                let signer = IdSigningKey::Rsa {
                                    key: &bundle.ids_key,
                                    cert_der: &bundle.ids_cert,
                                };
                                bundle.messenger.send_with_5032_retry(
                                    &msg,
                                    &norm_recipients,
                                    &signer,
                                    Duration::from_secs(4),
                                )
                            }
                            None => Err(IMessageError::Network(
                                "APNs courier disconnected".into(),
                            )),
                        };
                        match res {
                            Ok(guid) => break guid,
                            Err(err)
                                if attempt == 0
                                    && self
                                        .reconnect_for_send_retry("voice reply send", &err) =>
                            {
                                attempt = 1;
                            }
                            Err(err) => return Err(err),
                        }
                    }
                };
                Ok((wire_guid, att))
            })()
        } else {
            let mut attempt = 0u8;
            loop {
                let res = (|| -> ImsgResult<(String, AttachmentXml)> {
                    let targets = self.resolve_targets(&norm_recipients)?;
                    let bundle = self.bundle.as_mut().ok_or_else(|| {
                        IMessageError::Network("APNs courier disconnected".into())
                    })?;
                    bundle
                        .messenger
                        .send_audio_message(&group_id, &caf_bytes, &targets, &mmcs_cfg)
                })();
                match res {
                    Ok(ok) => break Ok(ok),
                    Err(err)
                        if attempt == 0
                            && self.reconnect_for_send_retry("voice message send", &err) =>
                    {
                        attempt = 1;
                    }
                    Err(err) => break Err(err),
                }
            }
        };

        match send_result {
            Ok((wire_guid, att)) => {
                let mut voice_msg =
                    IMMessage::new_audio_message(att.clone(), participants.clone(), handle.clone());
                voice_msg.id = wire_guid.clone();
                voice_msg.group_id = group_id.clone();
                voice_msg.group_name = group_name.clone();
                voice_msg.reply_to_guid = reply_to_guid.clone();
                voice_msg.reply_to_part = reply_to_guid.as_ref().map(|_| 0);
                self.recent_outbound.record(&voice_msg);

                let ts_ns = now_unix_ns();
                let att_dir = self.state_dir.join(ATTACHMENTS_DIRNAME);
                let local_path_str = save_downloaded_attachment(
                    &att_dir,
                    &wire_guid,
                    0,
                    &att.name,
                    &caf_bytes,
                )
                .ok()
                .map(|p| p.to_string_lossy().into_owned());

                self.store.record_outgoing_audio_message(
                    &wire_guid,
                    &chat_id,
                    &handle,
                    &att,
                    local_path_str.as_deref(),
                    Some(ts_ns),
                );
                let upper_guid = wire_guid.to_uppercase();
                let stored = if let Some(mut existing) = self.store.get_message(&upper_guid).cloned()
                {
                    existing.verified = Some(true);
                    if reply_to_guid.is_some() {
                        existing.reply_to_guid = reply_to_guid.clone();
                    }
                    self.store.upsert_message(existing.clone());
                    existing
                } else {
                    let fallback_att = StoredAttachment::from_attachment_xml(&att, local_path_str);
                    let s = StoredMessage {
                        guid: upper_guid.clone(),
                        chat_id: chat_id.clone(),
                        sender: handle.clone(),
                        text: None,
                        timestamp_ns: Some(ts_ns),
                        is_from_me: true,
                        verified: Some(true),
                        reply_to_guid: reply_to_guid.clone(),
                        is_audio_message: true,
                        attachments: vec![fallback_att],
                        ..Default::default()
                    };
                    self.store.upsert_message(s.clone());
                    s
                };

                if !waveform_peaks.is_empty() {
                    let clamped: Vec<f32> = waveform_peaks
                        .into_iter()
                        .map(|p| p.clamp(0.12, 0.98))
                        .collect();
                    self.msg_audio_peaks.insert(upper_guid.clone(), clamped);
                }
                if duration_secs.is_finite() && duration_secs > 0.0 {
                    self.msg_audio_durations
                        .insert(upper_guid.clone(), duration_secs);
                }

                self.note_live_msg_touched(&stored.guid);
                self.persist_messenger_state();
                self.flush_store_now();

                log::info!(
                    "SendVoiceMessage succeeded (guid={}, bytes={}, duration={:.1}s)",
                    guid_prefix(&stored.guid),
                    caf_bytes.len(),
                    duration_secs.max(0.0)
                );

                let item = self.project_stored_message(&stored);
                if let Some(chat) = self.project_chat_by_id(&chat_id) {
                    self.emit(BackendEvent::GroupMetadataUpdated { chat });
                }
                let confirmed_guid = stored.guid.clone();
                self.emit(BackendEvent::MessageSendConfirmed {
                    chat_id: chat_id.clone(),
                    client_temp_guid,
                    wire_guid: stored.guid,
                });
                self.emit(BackendEvent::MessageUpserted {
                    chat_id,
                    message: item,
                    is_new_incoming: false,
                });

                if self
                    .bundle
                    .as_ref()
                    .is_some_and(|b| b.messenger.courier.is_poisoned())
                {
                    log::warn!(
                        "APNs courier poisoned after voice send (guid={}); reconnecting",
                        guid_prefix(&confirmed_guid)
                    );
                    self.handle_transport_drop("APNs courier stream desynced after voice send");
                }
            }
            Err(err) => {
                self.flush_messenger_state_now();
                let err_str = err.to_string();
                log::error!(
                    "SendVoiceMessage failed (guid={}): {err_str}",
                    guid_prefix(&client_temp_guid)
                );
                if is_recoverable_send_transport_error(&err) && self.bundle.is_some() {
                    self.handle_transport_drop(&err_str);
                }
                self.emit(BackendEvent::MessageSendFailed {
                    chat_id,
                    guid: client_temp_guid,
                    error: err_str.clone(),
                });
                self.emit(BackendEvent::Toast {
                    is_warning: true,
                    message: format!("Voice message send failed: {err_str}"),
                });
            }
        }
    }

    fn cmd_send_played_receipt(
        &mut self,
        chat_id: String,
        recipients: Vec<String>,
        guid: String,
    ) {
        let norm_guid = extract_core_guid(&guid).to_ascii_uppercase();
        if norm_guid.is_empty() || self.sent_played_receipts.contains(&norm_guid) {
            return;
        }

        let mut fallback_recipients: Vec<String> = Vec::new();
        if let Some(stored) = self.store.get_message(&norm_guid) {
            // Never emit Played receipts for our own outgoing voice messages.
            if stored.is_from_me || self.is_self_handle(&stored.sender) {
                return;
            }
            // Idempotent across restarts: skip if already marked played by us in LocalStore.
            if stored.played_by.iter().any(|who| self.is_self_handle(who)) {
                self.sent_played_receipts.insert(norm_guid);
                return;
            }
            if !stored.sender.trim().is_empty() {
                fallback_recipients.push(stored.sender.clone());
            }
        }

        let effective_recipients: Vec<String> = if !recipients.is_empty() {
            recipients
        } else if let Some(conv) = self.store.get_conversation(&chat_id) {
            conv.participants.clone()
        } else if !fallback_recipients.is_empty() {
            fallback_recipients
        } else {
            vec![chat_id]
        };

        if self.bundle.is_none() {
            log::warn!(
                "SendPlayedReceipt skipped (guid={}): not connected",
                guid_prefix(&norm_guid)
            );
            return;
        }

        let targets = match self.resolve_targets(&effective_recipients) {
            Ok(t) if !t.is_empty() => t,
            Ok(_) => {
                log::warn!(
                    "SendPlayedReceipt skipped (guid={}): no resolved device targets",
                    guid_prefix(&norm_guid)
                );
                return;
            }
            Err(err) => {
                log::warn!(
                    "SendPlayedReceipt target lookup failed (guid={}): {err}",
                    guid_prefix(&norm_guid)
                );
                return;
            }
        };

        let res = match self.bundle.as_mut() {
            Some(bundle) => bundle.messenger.send_played_receipt(&norm_guid, &targets),
            None => return,
        };
        match res {
            Ok(()) => {
                self.sent_played_receipts.insert(norm_guid.clone());
                if let Some(handle) = self.self_handle.clone() {
                    if self.store.mark_played(&norm_guid, &handle) {
                        self.note_live_msg_touched(&norm_guid);
                        self.mark_store_dirty();
                    }
                }
                self.persist_messenger_state();
                log::debug!(
                    "SendPlayedReceipt(c=103) sent (guid={})",
                    guid_prefix(&norm_guid)
                );
            }
            Err(err) => {
                log::warn!(
                    "SendPlayedReceipt(c=103) failed (guid={}): {err}",
                    guid_prefix(&norm_guid)
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn cmd_send_reaction(
        &mut self,
        chat_id: String,
        recipients: Vec<String>,
        group_id: Option<String>,
        target_guid: String,
        target_part: u64,
        target_text: String,
        reaction: Reaction,
        enable: bool,
    ) {
        let Some(handle) = self.self_handle.clone() else {
            return;
        };
        let norm_recipients: Vec<String> = recipients.iter().map(|r| normalize_handle(r)).collect();
        let participants = canonical_participants(&norm_recipients, &handle);

        let res: ImsgResult<()> = (|| {
            let targets = self.resolve_targets(&norm_recipients)?;
            let payload = ReactionPayload {
                target_guid: target_guid.clone(),
                target_part: Some(target_part),
                target_text,
                reaction: reaction.clone(),
                enable,
                participants,
                after_guid: None,
                sender_guid: group_id,
                group_name: None,
                sticker_attachment: None,
            };
            let bundle = self
                .bundle
                .as_mut()
                .ok_or_else(|| IMessageError::Network("not connected".into()))?;
            bundle.messenger.send_reaction(&payload, &targets)?;
            Ok(())
        })();

        match res {
            Ok(()) => {
                if let Some(mut msg) = self.store.get_message(&target_guid).cloned() {
                    msg.reactions.push(StoredReaction {
                        sender: Some(handle),
                        reaction_label: format!("{reaction:?}"),
                        part_index: target_part,
                        removed: !enable,
                        timestamp_ns: Some(now_unix_ns()),
                    });
                    self.store.upsert_message(msg.clone());
                    self.note_live_msg_touched(&target_guid);
                    let item = self.project_stored_message(&msg);
                    self.emit(BackendEvent::MessageUpserted {
                        chat_id,
                        message: item,
                        is_new_incoming: false,
                    });
                }
                self.persist_messenger_state();
            }
            Err(err) => {
                log::warn!(
                    "SendReaction failed (target={}): {err}",
                    guid_prefix(&target_guid)
                );
                self.emit(BackendEvent::Toast {
                    is_warning: true,
                    message: format!("Tapback failed: {err}"),
                });
            }
        }
    }

    fn cmd_edit_message(
        &mut self,
        chat_id: String,
        recipients: Vec<String>,
        target_guid: String,
        part_index: u64,
        new_text: String,
    ) {
        let res: ImsgResult<()> = (|| {
            let targets = self.resolve_targets(&recipients)?;
            let bundle = self
                .bundle
                .as_mut()
                .ok_or_else(|| IMessageError::Network("not connected".into()))?;
            bundle
                .messenger
                .send_edit_plain(&target_guid, part_index, &new_text, &targets)?;
            Ok(())
        })();

        match res {
            Ok(()) => {
                if let Some(mut msg) = self.store.get_message(&target_guid).cloned() {
                    if let Some(prev) = msg.text.clone() {
                        msg.edits.push(StoredEdit {
                            text: prev,
                            part_index,
                            timestamp_ns: Some(now_unix_ns()),
                        });
                    }
                    msg.text = Some(new_text);
                    self.store.upsert_message(msg.clone());
                    self.note_live_msg_touched(&target_guid);
                    let item = self.project_stored_message(&msg);
                    self.emit(BackendEvent::MessageUpserted {
                        chat_id,
                        message: item,
                        is_new_incoming: false,
                    });
                }
                self.persist_messenger_state();
            }
            Err(err) => {
                log::warn!(
                    "EditMessage failed (target={}): {err}",
                    guid_prefix(&target_guid)
                );
                self.emit(BackendEvent::Toast {
                    is_warning: true,
                    message: format!("Edit failed: {err}"),
                });
            }
        }
    }

    fn cmd_unsend_message(
        &mut self,
        chat_id: String,
        recipients: Vec<String>,
        target_guid: String,
    ) {
        let res: ImsgResult<()> = (|| {
            let targets = self.resolve_targets(&recipients)?;
            let bundle = self
                .bundle
                .as_mut()
                .ok_or_else(|| IMessageError::Network("not connected".into()))?;
            bundle.messenger.retract(&target_guid, &targets)?;
            Ok(())
        })();

        match res {
            Ok(()) => {
                if let Some(mut msg) = self.store.get_message(&target_guid).cloned() {
                    msg.unsent = true;
                    msg.text = None;
                    msg.attachments.clear();
                    self.store.upsert_message(msg.clone());
                    self.note_live_msg_touched(&target_guid);
                    let item = self.project_stored_message(&msg);
                    self.emit(BackendEvent::MessageUpserted {
                        chat_id,
                        message: item,
                        is_new_incoming: false,
                    });
                }
                self.persist_messenger_state();
            }
            Err(err) => {
                log::warn!(
                    "UnsendMessage failed (target={}): {err}",
                    guid_prefix(&target_guid)
                );
                self.emit(BackendEvent::Toast {
                    is_warning: true,
                    message: format!("Unsend failed: {err}"),
                });
            }
        }
    }

    fn cmd_set_typing(
        &mut self,
        recipients: Vec<String>,
        group_id: Option<String>,
        is_typing: bool,
    ) {
        let Some(handle) = self.self_handle.clone() else {
            return;
        };
        if self.bundle.is_none() {
            return;
        }
        let norm_recipients: Vec<String> = recipients.iter().map(|r| normalize_handle(r)).collect();
        let participants = canonical_participants(&norm_recipients, &handle);

        // Prefer cached DeviceTargets to keep typing indicators snappy without extra id-query roundtrips.
        let mut cached_targets = Vec::new();
        let mut all_cached = !norm_recipients.is_empty();
        for u in &norm_recipients {
            if let Some(devs) = self.device_target_cache.get(u) {
                cached_targets.extend(devs.iter().cloned());
            } else {
                all_cached = false;
                break;
            }
        }
        let targets = if all_cached && !cached_targets.is_empty() {
            cached_targets
        } else {
            match self.resolve_targets(&norm_recipients) {
                Ok(t) => t,
                Err(_) => return,
            }
        };

        let payload = TypingPayload {
            is_typing,
            participants,
            group_id,
            guid: None,
        };
        if let Some(bundle) = self.bundle.as_mut() {
            let _ = bundle.messenger.send_typing(&payload, &targets);
            self.flush_messenger_state_now();
        }
    }

    fn cmd_send_receipt(
        &mut self,
        chat_id: String,
        recipients: Vec<String>,
        latest_guid: String,
        kind: ReceiptKind,
        emit_wire_receipt: bool,
    ) {
        self.store.mark_chat_read(&chat_id);
        self.note_live_chat_read(&chat_id);
        self.mark_store_dirty();
        if let Some(chat) = self.project_chat_by_id(&chat_id) {
            self.emit(BackendEvent::GroupMetadataUpdated { chat });
        }

        if !emit_wire_receipt || self.bundle.is_none() || latest_guid.trim().is_empty() {
            return;
        }
        let command = match kind {
            ReceiptKind::Delivered => 101u8,
            ReceiptKind::Read => 102u8,
            ReceiptKind::Played => 103u8,
        };
        if let Ok(targets) = self.resolve_targets(&recipients) {
            if let Some(bundle) = self.bundle.as_mut() {
                if let Err(err) = bundle
                    .messenger
                    .send_receipt_with_self_sync(command, &latest_guid, &targets)
                {
                    log::debug!("send_receipt(c={command}) failed: {err}");
                }
            }
            self.persist_messenger_state();
        }
    }

    fn cmd_query_handle(&mut self, uri: String) {
        let norm = normalize_handle(&uri);
        if norm.is_empty() {
            self.emit(BackendEvent::HandleReachability {
                uri,
                state: ReachabilityState::Unregistered,
                devices: Vec::new(),
            });
            return;
        }

        if let Some(bundle) = self.bundle.as_mut() {
            let signer = IdSigningKey::Rsa {
                key: &bundle.ids_key,
                cert_der: &bundle.ids_cert,
            };
            match bundle
                .messenger
                .query_devices(std::slice::from_ref(&norm), &signer)
            {
                Ok(targets) => {
                    let now_s = now_unix_secs();
                    self.store.cache_peer_targets(&targets, now_s);
                    let _ = self.store.save();
                    self.device_target_cache
                        .insert(norm.clone(), targets.clone());
                    let stored_devs = self
                        .store
                        .cached_peer_devices(&norm)
                        .map(|s| s.to_vec())
                        .unwrap_or_default();
                    let state = classify_reachability(&stored_devs);
                    self.emit(BackendEvent::HandleReachability {
                        uri,
                        state,
                        devices: stored_devs,
                    });
                }
                Err(err) => {
                    log::warn!("QueryHandle failed: {err}");
                    self.emit(BackendEvent::HandleReachability {
                        uri,
                        state: ReachabilityState::Error(err.to_string()),
                        devices: Vec::new(),
                    });
                }
            }
        } else if let Some(cached) = self.store.cached_peer_devices(&norm) {
            let devices = cached.to_vec();
            let state = classify_reachability(&devices);
            self.emit(BackendEvent::HandleReachability {
                uri,
                state,
                devices,
            });
        } else {
            self.emit(BackendEvent::HandleReachability {
                uri,
                state: ReachabilityState::Error("Not connected to iMessage".to_owned()),
                devices: Vec::new(),
            });
        }
    }

    fn cmd_download_attachment(
        &mut self,
        chat_id: String,
        msg_guid: String,
        attachment_guid: String,
    ) {
        // Return immediately if already cached on disk, skip missing CloudKit assets,
        // and detect CloudKit vs persisted live-APNs attachments.
        let mut cloudkit_locator: Option<(String, String, Option<String>, Option<String>)> = None;
        let mut stored_att_clone: Option<StoredAttachment> = None;
        if let Some(msg) = self.store.get_message(&msg_guid) {
            if let Some(att) = msg.attachments.iter().find(|a| a.guid == attachment_guid) {
                if let Some(existing_path) = att.local_path.as_deref() {
                    let p = PathBuf::from(existing_path);
                    if p.exists() {
                        if is_video_path_or_mime(&p, att.mime_type.as_deref())
                            && !video_thumb_path(&p).exists()
                        {
                            let _ = self.media_tx.send(MediaJob::GenerateVideoThumb {
                                msg_guid: msg_guid.clone(),
                                attachment_guid: attachment_guid.clone(),
                                video_path: p.clone(),
                                mime_type: att.mime_type.clone(),
                            });
                        }
                        self.emit(BackendEvent::AttachmentReady {
                            msg_guid,
                            attachment_guid,
                            local_path: p,
                        });
                        return;
                    }
                }
                if att.has_cloud_asset == Some(false)
                    || self.missing_cloud_assets.contains(&attachment_guid)
                {
                    self.emit(BackendEvent::Toast {
                        is_warning: false,
                        message: "This attachment was not uploaded to iCloud".to_owned(),
                    });
                    return;
                }
                if let Some(url) = att.mmcs_url.as_deref() {
                    if let Some(rest) = url.strip_prefix("cloudkit:") {
                        if let Some((zone_name, rec_name)) = rest.split_once(':') {
                            cloudkit_locator = Some((
                                zone_name.to_string(),
                                rec_name.to_string(),
                                att.filename.clone(),
                                att.mime_type.clone(),
                            ));
                        }
                    }
                }
                stored_att_clone = Some(att.clone());
            }
        }

        let dedup_key = format!("{}:{}", msg_guid.to_uppercase(), attachment_guid);
        if let Some((zone_name, rec_name, filename_opt, mime_opt)) = cloudkit_locator {
            // Bound concurrent/queued downloads so rapid scrolling never head-of-line blocks the worker.
            const MAX_IN_FLIGHT_DOWNLOADS: usize = 12;
            if self.in_flight_downloads.len() >= MAX_IN_FLIGHT_DOWNLOADS {
                return;
            }
            if !self.in_flight_downloads.insert(dedup_key) {
                return;
            }
            self.emit(BackendEvent::AttachmentProgress {
                msg_guid: msg_guid.clone(),
                attachment_guid: attachment_guid.clone(),
                fraction: 0.25,
            });
            let _ = self.media_tx.send(MediaJob::DownloadCloudKitAttachment {
                chat_id,
                msg_guid,
                attachment_guid,
                zone_name,
                record_name: rec_name,
                filename: filename_opt,
                mime_type: mime_opt,
                is_prefetch: false,
            });
            return;
        }

        let key = (msg_guid.to_uppercase(), attachment_guid.clone());
        let att_xml = self
            .attachment_xml_cache
            .get(&key)
            .cloned()
            .or_else(|| stored_att_clone.as_ref().and_then(reconstruct_attachment_xml));
        let Some(att_xml) = att_xml else {
            log::warn!(
                "DownloadAttachment metadata unavailable (msg={}, att={})",
                guid_prefix(&msg_guid),
                guid_prefix(&attachment_guid)
            );
            self.emit(BackendEvent::Toast {
                is_warning: true,
                message: "Attachment download metadata unavailable for this message".to_owned(),
            });
            return;
        };

        if self.bundle.is_none() {
            if !self
                .pending_mmcs_downloads
                .iter()
                .any(|(_, mg, ag)| mg.eq_ignore_ascii_case(&msg_guid) && ag == &attachment_guid)
            {
                self.pending_mmcs_downloads
                    .push((chat_id, msg_guid, attachment_guid));
            }
            return;
        }

        if !self.in_flight_downloads.insert(dedup_key.clone()) {
            return;
        }
        self.emit(BackendEvent::AttachmentProgress {
            msg_guid: msg_guid.clone(),
            attachment_guid: attachment_guid.clone(),
            fraction: 0.1,
        });

        let mmcs_cfg = build_mmcs_config(&self.state_dir);
        let auth_res = match self.bundle.as_mut() {
            Some(bundle) => bundle
                .messenger
                .request_attachment_download_auth(&att_xml, &mmcs_cfg),
            None => Err(IMessageError::Network("not connected to APNs".into())),
        };

        let auth = match auth_res {
            Ok(auth) => auth,
            Err(err) => {
                self.in_flight_downloads.remove(&dedup_key);
                log::error!(
                    "DownloadAttachment MMCS auth failed (msg={}, att={}): {err}",
                    guid_prefix(&msg_guid),
                    guid_prefix(&attachment_guid)
                );
                append_redacted_wire_error(
                    &self.state_dir,
                    151,
                    &["mmcs_auth".to_owned()],
                    &err.to_string(),
                );
                self.emit(BackendEvent::AttachmentProgress {
                    msg_guid,
                    attachment_guid,
                    fraction: -1.0,
                });
                self.emit(BackendEvent::Toast {
                    is_warning: true,
                    message: format!("Attachment download failed: {err}"),
                });
                return;
            }
        };

        self.emit(BackendEvent::AttachmentProgress {
            msg_guid: msg_guid.clone(),
            attachment_guid: attachment_guid.clone(),
            fraction: 0.35,
        });

        let att_dir = self.state_dir.join(ATTACHMENTS_DIRNAME);
        let bg_tx = self.bg_tx.clone();
        let waker = self.waker.clone();
        let dedup_for_bg = dedup_key.clone();
        let msg_for_bg = msg_guid.clone();
        let att_for_bg = attachment_guid.clone();
        let spawn_res = thread::Builder::new()
            .name("enclave-mmcs-download".to_owned())
            .spawn(move || {
                let res = finish_attachment_download(&att_xml, &mmcs_cfg, &auth).and_then(|bytes| {
                    let saved_path =
                        save_downloaded_attachment(&att_dir, &msg_for_bg, 0, &att_xml.name, &bytes)
                            .map_err(|e| {
                                IMessageError::Storage(format!("Failed to save attachment: {e}"))
                            })?;
                    let out_path = maybe_convert_heic_to_png(
                        &saved_path,
                        att_xml.mime_type.as_deref(),
                        &bytes,
                    );
                    Ok(out_path)
                });
                match res {
                    Ok(out_path) => {
                        let _ = bg_tx.send(BgResult::AttachmentDownloaded {
                            dedup_key: dedup_for_bg,
                            chat_id,
                            msg_guid: msg_for_bg,
                            attachment_guid: att_for_bg,
                            local_path: out_path,
                            mime_type: att_xml.mime_type.clone(),
                        });
                    }
                    Err(err) => {
                        let _ = bg_tx.send(BgResult::AttachmentDownloadFailed {
                            dedup_key: dedup_for_bg,
                            msg_guid: msg_for_bg,
                            attachment_guid: att_for_bg,
                            error: err.to_string(),
                            is_prefetch: false,
                        });
                    }
                }
                if let Some(w) = waker {
                    w.wake();
                }
            });
        if let Err(err) = spawn_res {
            self.in_flight_downloads.remove(&dedup_key);
            log::error!(
                "DownloadAttachment thread spawn failed (msg={}, att={}): {err}",
                guid_prefix(&msg_guid),
                guid_prefix(&attachment_guid)
            );
            self.emit(BackendEvent::AttachmentProgress {
                msg_guid,
                attachment_guid,
                fraction: -1.0,
            });
            self.emit(BackendEvent::Toast {
                is_warning: true,
                message: format!("Failed to start attachment download thread: {err}"),
            });
        }
    }

    fn cmd_import_apple_messages(
        &mut self,
        path: PathBuf,
        backup_password: Option<String>,
        copy_attachments: bool,
    ) {
        if self.apple_import_running {
            self.emit(BackendEvent::Toast {
                is_warning: false,
                message: "An Apple Messages import is already in progress".to_owned(),
            });
            return;
        }
        self.flush_store_now();
        self.apple_import_running = true;

        let state_dir = self.state_dir.clone();
        let self_handle = self.self_handle.clone();
        let bg_tx = self.bg_tx.clone();
        let waker = self.waker.clone();

        let spawn_res = thread::Builder::new()
            .name("enclave-apple-import".to_owned())
            .spawn(move || {
                let mut opts = AppleImportOptions {
                    attachments_dir: None,
                    backup_password,
                    copy_attachments,
                    self_handle,
                };
                let res = LocalStore::open(&state_dir).and_then(|mut import_store| {
                    let summary =
                        import_apple_messages(&path, &state_dir, &mut import_store, &opts)?;
                    Ok((import_store, summary))
                });
                if let Some(mut pw) = opts.backup_password.take() {
                    wipe_string(&mut pw);
                }
                match res {
                    Ok((store, summary)) => {
                        let _ = bg_tx.send(BgResult::AppleImportDone { store, summary });
                    }
                    Err(err) => {
                        let err_str = err.to_string();
                        let needs_backup_password = err_str.to_lowercase().contains("password");
                        let _ = bg_tx.send(BgResult::AppleImportFailed {
                            error: err_str,
                            needs_backup_password,
                        });
                    }
                }
                if let Some(w) = waker {
                    w.wake();
                }
            });
        if let Err(err) = spawn_res {
            self.apple_import_running = false;
            log::error!("ImportAppleMessages thread spawn failed: {err}");
            let msg = format!("Failed to start Apple Messages import thread: {err}");
            self.emit(BackendEvent::AppleImportFinished {
                ok: false,
                summary: msg.clone(),
                needs_backup_password: false,
            });
            self.emit(BackendEvent::Toast {
                is_warning: true,
                message: msg,
            });
        }
    }

    fn cmd_rename_group(
        &mut self,
        chat_id: String,
        recipients: Vec<String>,
        group_id: String,
        new_name: String,
    ) {
        let Some(handle) = self.self_handle.clone() else {
            return;
        };
        let norm_recipients: Vec<String> = recipients.iter().map(|r| normalize_handle(r)).collect();
        let participants = canonical_participants(&norm_recipients, &handle);
        let res: ImsgResult<()> = (|| {
            let targets = self.resolve_targets(&norm_recipients)?;
            let payload = RenamePayload {
                new_name: new_name.clone(),
                old_name: None,
                participants: participants.clone(),
                sender_guid: Some(group_id.clone()),
            };
            let bundle = self
                .bundle
                .as_mut()
                .ok_or_else(|| IMessageError::Network("not connected".into()))?;
            bundle.messenger.rename_group(&payload, &targets)?;
            Ok(())
        })();

        match res {
            Ok(()) => {
                let synthetic = ReceivedEvent::Rename {
                    payload: RenamePayload {
                        new_name,
                        old_name: None,
                        participants,
                        sender_guid: Some(chat_id.clone()),
                    },
                    meta: Default::default(),
                };
                self.store.apply_event(&synthetic);
                self.persist_messenger_state();
                if let Some(chat) = self.project_chat_by_id(&chat_id) {
                    self.emit(BackendEvent::GroupMetadataUpdated { chat });
                }
            }
            Err(err) => {
                log::warn!("RenameGroup failed: {err}");
                self.emit(BackendEvent::Toast {
                    is_warning: true,
                    message: format!("Group rename failed: {err}"),
                });
            }
        }
    }

    fn cmd_update_group_participants(
        &mut self,
        chat_id: String,
        old_recipients: Vec<String>,
        new_recipients: Vec<String>,
        group_id: String,
        group_version: u64,
        group_name: Option<String>,
    ) {
        let Some(handle) = self.self_handle.clone() else {
            return;
        };
        let source_participants = canonical_participants(
            &old_recipients
                .iter()
                .map(|r| normalize_handle(r))
                .collect::<Vec<_>>(),
            &handle,
        );
        let new_participants = canonical_participants(
            &new_recipients
                .iter()
                .map(|r| normalize_handle(r))
                .collect::<Vec<_>>(),
            &handle,
        );
        let mut all_uris = source_participants.clone();
        for u in &new_participants {
            if !all_uris.contains(u) {
                all_uris.push(u.clone());
            }
        }

        let res: ImsgResult<()> = (|| {
            let targets = self.resolve_targets(&all_uris)?;
            let payload = ParticipantChange {
                new_participants: new_participants.clone(),
                source_participants: source_participants.clone(),
                group_version,
                group_name: group_name.clone(),
                sender_guid: Some(group_id.clone()),
            };
            let bundle = self
                .bundle
                .as_mut()
                .ok_or_else(|| IMessageError::Network("not connected".into()))?;
            bundle.messenger.change_group(&payload, &targets)?;
            Ok(())
        })();

        match res {
            Ok(()) => {
                let synthetic = ReceivedEvent::Participants {
                    payload: ParticipantChange {
                        new_participants,
                        source_participants,
                        group_version,
                        group_name,
                        sender_guid: Some(chat_id.clone()),
                    },
                    meta: Default::default(),
                };
                self.store.apply_event(&synthetic);
                self.persist_messenger_state();
                if let Some(chat) = self.project_chat_by_id(&chat_id) {
                    self.emit(BackendEvent::GroupMetadataUpdated { chat });
                }
            }
            Err(err) => {
                log::warn!("UpdateGroupParticipants failed: {err}");
                self.emit(BackendEvent::Toast {
                    is_warning: true,
                    message: format!("Updating participants failed: {err}"),
                });
            }
        }
    }

    fn cmd_set_group_photo(
        &mut self,
        chat_id: String,
        recipients: Vec<String>,
        group_id: String,
        group_version: u64,
        photo_path: Option<PathBuf>,
    ) {
        let Some(handle) = self.self_handle.clone() else {
            return;
        };
        let norm_recipients: Vec<String> = recipients.iter().map(|r| normalize_handle(r)).collect();
        let participants = canonical_participants(&norm_recipients, &handle);
        let mmcs_cfg = build_mmcs_config(&self.state_dir);

        let res: ImsgResult<Option<AttachmentXml>> = (|| {
            let targets = self.resolve_targets(&norm_recipients)?;
            let photo = if let Some(path) = &photo_path {
                let data = std::fs::read(path).map_err(|e| {
                    IMessageError::Storage(format!("read {}: {e}", path.display()))
                })?;
                let filename = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("photo.png")
                    .to_owned();
                let (uti, mime) = guess_file_types(path);
                let key = random_32_bytes();
                let prepared = prepare_attachment(&data, key);
                let agent = imsg::mmcs::mmcs_agent();
                let msg_id = random_positive_i32();
                let bundle = self
                    .bundle
                    .as_mut()
                    .ok_or_else(|| IMessageError::Network("not connected".into()))?;
                let uploaded = upload_attachment(
                    &mut bundle.messenger.courier,
                    &agent,
                    &mmcs_cfg,
                    &prepared,
                    msg_id,
                )?;
                let dims = parse_image_dimensions(&data);
                Some(AttachmentXml {
                    name: filename,
                    mmcs_url: uploaded.url.clone(),
                    mmcs_owner: uploaded.object.clone(),
                    signature: uploaded.signature.clone(),
                    decryption_key: key,
                    file_size: uploaded.size as u64,
                    uti_type: uti.map(str::to_owned),
                    mime_type: mime.map(str::to_owned),
                    width: dims.map(|(w, _)| u64::from(w)),
                    height: dims.map(|(_, h)| u64::from(h)),
                    is_inline: false,
                    audio_transcription: None,
                    iris: None,
                    genmoji: None,
                    sticker: None,
                })
            } else {
                None
            };

            let payload = GroupPhotoPayload {
                participants: participants.clone(),
                group_id: Some(group_id.clone()),
                group_version,
                photo: photo.clone(),
            };
            let bundle = self
                .bundle
                .as_mut()
                .ok_or_else(|| IMessageError::Network("not connected".into()))?;
            bundle.messenger.set_group_photo(&payload, &targets)?;
            Ok(photo)
        })();

        match res {
            Ok(photo) => {
                let synthetic = ReceivedEvent::GroupPhoto {
                    payload: GroupPhotoPayload {
                        participants,
                        group_id: Some(chat_id.clone()),
                        group_version,
                        photo,
                    },
                    meta: Default::default(),
                };
                self.store.apply_event(&synthetic);
                self.persist_messenger_state();
                if let Some(mut chat) = self.project_chat_by_id(&chat_id) {
                    chat.group_photo_path = photo_path;
                    self.emit(BackendEvent::GroupMetadataUpdated { chat });
                }
            }
            Err(err) => {
                log::warn!("SetGroupPhoto failed: {err}");
                self.emit(BackendEvent::Toast {
                    is_warning: true,
                    message: format!("Group photo update failed: {err}"),
                });
            }
        }
    }

    // -----------------------------------------------------------------------
    // Incoming APNs event processing
    // -----------------------------------------------------------------------

    fn process_received_events(&mut self, events: Vec<ReceivedEvent>) {
        let mut mutated = false;
        let mmcs_cfg = build_mmcs_config(&self.state_dir);
        let att_dir = self.state_dir.join(ATTACHMENTS_DIRNAME);

        for ev in events {
            match ev {
                ReceivedEvent::Message {
                    msg,
                    sender,
                    verified,
                    wants_delivered,
                    timestamp_ns,
                    target_uri,
                } => {
                    let is_from_me = self.is_self_handle(&sender);
                    let chat_id = self.resolve_incoming_chat_id(
                        &msg.group_id,
                        &msg.participants,
                        &sender,
                        target_uri.as_deref(),
                    );
                    self.deleted_chat_ids.remove(&chat_id);

                    let msg_guid = msg.id.to_uppercase();
                    if !msg.rich_text.is_empty() {
                        self.msg_rich_runs
                            .insert(msg_guid.clone(), msg.rich_text.clone());
                    }

                    // Automatic iMessage Name & Photo Sharing (`com.apple.messages.nicknames`).
                    if !is_from_me {
                        if let (Some(nr), Some(nk)) = (
                            msg.nickname_record_id.as_deref().filter(|s| !s.trim().is_empty()),
                            msg.nickname_record_key.as_deref().filter(|k| !k.is_empty()),
                        ) {
                            if self.fetched_nicknames.insert(nr.to_owned()) {
                                let _ = self.media_tx.send(MediaJob::FetchNickname {
                                    sender: sender.clone(),
                                    record_id: nr.to_owned(),
                                    record_key: nk.to_vec(),
                                });
                            }
                        }
                    }

                    let mut stored_attachments = Vec::with_capacity(msg.attachments.len());
                    for (idx, att) in msg.attachments.iter().enumerate() {
                        let att_guid = if att.name.is_empty() {
                            format!("att-{idx}")
                        } else {
                            att.name.clone()
                        };
                        self.attachment_xml_cache
                            .insert((msg_guid.clone(), att_guid.clone()), att.clone());

                        // Auto-download incoming image and audio attachments into $state_dir/attachments/.
                        let should_auto_dl = msg.is_audio_message
                            || att.mime_type.as_deref().is_some_and(|m| {
                                m.starts_with("image/") || m.starts_with("audio/")
                            });
                        let mut local_path: Option<String> = None;
                        if should_auto_dl {
                            if let Some(bundle) = self.bundle.as_mut() {
                                match bundle.messenger.download_attachment(att, &mmcs_cfg) {
                                    Ok(bytes) => {
                                        match save_downloaded_attachment(
                                            &att_dir, &msg_guid, idx, &att.name, &bytes,
                                        ) {
                                            Ok(saved_path) => {
                                                let final_path = maybe_convert_heic_to_png(
                                                    &saved_path,
                                                    att.mime_type.as_deref(),
                                                    &bytes,
                                                );
                                                local_path = Some(
                                                    final_path.to_string_lossy().into_owned(),
                                                );
                                                if is_video_path_or_mime(
                                                    &final_path,
                                                    att.mime_type.as_deref(),
                                                ) {
                                                    let _ = self.media_tx.send(
                                                        MediaJob::GenerateVideoThumb {
                                                            msg_guid: msg_guid.clone(),
                                                            attachment_guid: att_guid.clone(),
                                                            video_path: final_path.clone(),
                                                            mime_type: att.mime_type.clone(),
                                                        },
                                                    );
                                                }
                                                self.emit(BackendEvent::AttachmentReady {
                                                    msg_guid: msg_guid.clone(),
                                                    attachment_guid: att_guid.clone(),
                                                    local_path: final_path,
                                                });
                                            }
                                            Err(err) => {
                                                log::warn!(
                                                    "AutoDownloadAttachment save failed (msg={}, att={}): {err}",
                                                    guid_prefix(&msg_guid),
                                                    guid_prefix(&att_guid)
                                                );
                                            }
                                        }
                                    }
                                    Err(err) => {
                                        log::warn!(
                                            "AutoDownloadAttachment MMCS failed (msg={}, att={}): {err}",
                                            guid_prefix(&msg_guid),
                                            guid_prefix(&att_guid)
                                        );
                                    }
                                }
                            }
                        }

                        stored_attachments.push(StoredAttachment {
                            guid: att_guid,
                            filename: Some(att.name.clone()),
                            mime_type: att.mime_type.clone(),
                            uti: att.uti_type.clone(),
                            mmcs_url: Some(att.mmcs_url.clone()),
                            mmcs_owner: Some(att.mmcs_owner.clone()),
                            size: Some(att.file_size),
                            local_path,
                            mmcs_signature_hex: (!att.signature.is_empty())
                                .then(|| hex_encode(&att.signature)),
                            decryption_key_hex: (att.decryption_key != [0u8; 32])
                                .then(|| hex_encode(&att.decryption_key)),
                            has_cloud_asset: None,
                        });
                    }

                    let msg_ts_ns = timestamp_ns
                        .map(normalize_timestamp_ns)
                        .unwrap_or_else(now_unix_ns);

                    let stored = StoredMessage {
                        guid: msg_guid.clone(),
                        chat_id: chat_id.clone(),
                        sender: sender.clone(),
                        text: if msg.text.is_empty() {
                            None
                        } else {
                            Some(msg.text.clone())
                        },
                        subject: msg.subject.clone(),
                        timestamp_ns: Some(msg_ts_ns),
                        is_from_me,
                        verified,
                        reply_to_guid: msg.reply_to_guid.clone(),
                        effect_id: msg.effect.clone(),
                        is_audio_message: msg.is_audio_message,
                        attachments: stored_attachments,
                        ..Default::default()
                    };
                    let is_new = self.store.upsert_message(stored.clone());
                    self.note_live_msg_touched(&msg_guid);
                    mutated = true;

                    // Apply group metadata if present.
                    if msg.group_name.is_some() || msg.group_version > 0 {
                        if let Some(name) = &msg.group_name {
                            let synthetic = ReceivedEvent::Rename {
                                payload: RenamePayload {
                                    new_name: name.clone(),
                                    old_name: None,
                                    participants: msg.participants.clone(),
                                    sender_guid: Some(chat_id.clone()),
                                },
                                meta: Default::default(),
                            };
                            self.store.apply_event(&synthetic);
                        }
                    }

                    // Send automatic delivery receipt (`c = 101`) when requested by peer (never for self carbon copies).
                    if wants_delivered && !is_from_me {
                        if let Ok(targets) =
                            self.resolve_targets(std::slice::from_ref(&sender))
                        {
                            if let Some(bundle) = self.bundle.as_mut() {
                                let _ = bundle
                                    .messenger
                                    .send_receipt_with_self_sync(101, &msg.id, &targets);
                            }
                        }
                    }

                    let item = self.project_stored_message(&stored);
                    if let Some(chat) = self.project_chat_by_id(&chat_id) {
                        self.emit(BackendEvent::GroupMetadataUpdated { chat });
                    }
                    self.emit(BackendEvent::MessageUpserted {
                        chat_id: chat_id.clone(),
                        message: item.clone(),
                        is_new_incoming: is_new && !is_from_me,
                    });

                    // Automatically download incoming videos (and any images/audio not fetched inline)
                    // on the non-blocking background MMCS downloader so media & thumbnails appear
                    // immediately without stalling APNs or requiring a click first.
                    for att in &stored.attachments {
                        if att.local_path.is_some()
                            || att.mmcs_url.as_deref().is_none_or(|u| u.is_empty())
                        {
                            continue;
                        }
                        let is_media = msg.is_audio_message
                            || att.mime_type.as_deref().is_some_and(|m| {
                                let lower = m.to_ascii_lowercase();
                                lower.starts_with("image/")
                                    || lower.starts_with("video/")
                                    || lower.starts_with("audio/")
                            })
                            || att.uti.as_deref().is_some_and(|u| {
                                let lower = u.to_ascii_lowercase();
                                lower.contains("image")
                                    || lower.contains("jpeg")
                                    || lower.contains("png")
                                    || lower.contains("heic")
                                    || lower.contains("movie")
                                    || lower.contains("video")
                                    || lower.contains("mpeg-4")
                                    || lower.contains("audio")
                            })
                            || att.filename.as_deref().is_some_and(|f| {
                                let lower = f.to_ascii_lowercase();
                                lower.ends_with(".heic")
                                    || lower.ends_with(".heif")
                                    || lower.ends_with(".jpg")
                                    || lower.ends_with(".jpeg")
                                    || lower.ends_with(".png")
                                    || lower.ends_with(".gif")
                                    || lower.ends_with(".webp")
                                    || lower.ends_with(".mov")
                                    || lower.ends_with(".mp4")
                                    || lower.ends_with(".m4v")
                                    || lower.ends_with(".webm")
                                    || lower.ends_with(".caf")
                                    || lower.ends_with(".m4a")
                            });
                        if is_media {
                            self.cmd_download_attachment(
                                chat_id.clone(),
                                msg_guid.clone(),
                                att.guid.clone(),
                            );
                        }
                    }

                    if is_new
                        && !is_from_me
                        && !self.window_focused
                        && !self.muted_chat_ids.contains(&chat_id)
                    {
                        let title = self.contacts.display_name_for(&sender);
                        let preview = preview_for_message(&item);
                        self.notifier.notify_message(&title, &preview);
                    }
                }
                ReceivedEvent::Balloon { payload, meta } => {
                    let parsed = classify_balloon(&payload)
                        .unwrap_or_else(|_| ParsedBalloon::Unknown(payload.clone()));
                    let sender = meta.sender.clone().unwrap_or_default();
                    let is_from_me = self.is_self_handle(&sender);
                    let chat_id = self.resolve_incoming_chat_id(
                        payload.sender_guid.as_deref().unwrap_or(""),
                        &payload.participants,
                        &sender,
                        None,
                    );
                    let guid = meta
                        .uuid
                        .clone()
                        .unwrap_or_else(|| random_uuid().1)
                        .to_uppercase();
                    let _ = cache_link_preview_image(&att_dir, &guid, &parsed);
                    let balloon_bundle_id = (!payload.app.bundle_id.trim().is_empty())
                        .then(|| payload.app.bundle_id.clone());
                    let balloon_payload_b64 = payload
                        .balloon_part
                        .as_deref()
                        .filter(|b| !b.is_empty())
                        .map(base64_encode_standard);
                    let stored = StoredMessage {
                        guid: guid.clone(),
                        chat_id: chat_id.clone(),
                        sender: sender.clone(),
                        text: if payload.text.is_empty() {
                            None
                        } else {
                            Some(payload.text.clone())
                        },
                        timestamp_ns: Some(
                            meta.timestamp_ns
                                .map(normalize_timestamp_ns)
                                .unwrap_or_else(now_unix_ns),
                        ),
                        is_from_me,
                        verified: meta.verified,
                        balloon_bundle_id,
                        balloon_payload_b64,
                        ..Default::default()
                    };
                    let is_new = self.store.upsert_message(stored.clone());
                    self.note_live_msg_touched(&guid);
                    self.msg_balloons.insert(guid, parsed);
                    mutated = true;

                    let item = self.project_stored_message(&stored);
                    if let Some(chat) = self.project_chat_by_id(&chat_id) {
                        self.emit(BackendEvent::GroupMetadataUpdated { chat });
                    }
                    self.emit(BackendEvent::MessageUpserted {
                        chat_id: chat_id.clone(),
                        message: item.clone(),
                        is_new_incoming: is_new && !is_from_me,
                    });

                    if is_new
                        && !is_from_me
                        && !self.window_focused
                        && !self.muted_chat_ids.contains(&chat_id)
                    {
                        let title = self.contacts.display_name_for(&sender);
                        let preview = preview_for_message(&item);
                        self.notifier.notify_message(&title, &preview);
                    }
                }
                ReceivedEvent::Reaction {
                    ref payload,
                    meta: _,
                } => {
                    if self.store.apply_event(&ev) {
                        mutated = true;
                        self.note_live_msg_touched(&payload.target_guid);
                        if let Some(msg) = self.store.get_message(&payload.target_guid).cloned() {
                            let item = self.project_stored_message(&msg);
                            self.emit(BackendEvent::MessageUpserted {
                                chat_id: msg.chat_id,
                                message: item,
                                is_new_incoming: false,
                            });
                        }
                    }
                }
                ReceivedEvent::Edit {
                    ref payload,
                    meta: _,
                } => {
                    if self.store.apply_event(&ev) {
                        mutated = true;
                        self.note_live_msg_touched(&payload.target_guid);
                        if let Some(msg) = self.store.get_message(&payload.target_guid).cloned() {
                            let item = self.project_stored_message(&msg);
                            self.emit(BackendEvent::MessageUpserted {
                                chat_id: msg.chat_id,
                                message: item,
                                is_new_incoming: false,
                            });
                        }
                    }
                }
                ReceivedEvent::Unsend {
                    ref payload,
                    meta: _,
                } => {
                    if self.store.apply_event(&ev) {
                        mutated = true;
                        self.note_live_msg_touched(&payload.target_guid);
                        if let Some(msg) = self.store.get_message(&payload.target_guid).cloned() {
                            let item = self.project_stored_message(&msg);
                            self.emit(BackendEvent::MessageUpserted {
                                chat_id: msg.chat_id,
                                message: item,
                                is_new_incoming: false,
                            });
                        }
                    }
                }
                ReceivedEvent::Typing { payload, meta } => {
                    let sender = meta.sender.unwrap_or_default();
                    if !sender.is_empty() && !self.is_self_handle(&sender) {
                        let chat_id = self.resolve_incoming_chat_id(
                            payload.group_id.as_deref().unwrap_or(""),
                            &payload.participants,
                            &sender,
                            None,
                        );
                        let expires_at_unix_ms = now_unix_ms().saturating_add(60_000);
                        self.emit(BackendEvent::PeerTyping {
                            chat_id,
                            sender,
                            is_typing: payload.is_typing,
                            expires_at_unix_ms,
                        });
                    }
                }
                ReceivedEvent::Read {
                    ref uuid,
                    ref sender,
                    ..
                } => {
                    let from_self = sender.as_deref().is_some_and(|s| self.is_self_handle(s));
                    if from_self {
                        if let Some(chat_id) = uuid
                            .as_deref()
                            .and_then(|u| self.store.get_message(u))
                            .map(|m| m.chat_id.clone())
                        {
                            self.store.mark_chat_read(&chat_id);
                            self.note_live_chat_read(&chat_id);
                            mutated = true;
                            if let Some(chat) = self.project_chat_by_id(&chat_id) {
                                self.emit(BackendEvent::GroupMetadataUpdated { chat });
                            }
                        }
                    } else if self.store.apply_event(&ev) {
                        mutated = true;
                        if let Some(u) = uuid {
                            self.note_live_msg_touched(u);
                            if let Some(msg) = self.store.get_message(u).cloned() {
                                let item = self.project_stored_message(&msg);
                                self.emit(BackendEvent::MessageUpserted {
                                    chat_id: msg.chat_id,
                                    message: item,
                                    is_new_incoming: false,
                                });
                            }
                        }
                    }
                }
                ReceivedEvent::Delivered { ref uuid, .. }
                | ReceivedEvent::Played { ref uuid, .. } => {
                    if self.store.apply_event(&ev) {
                        mutated = true;
                        if let Some(u) = uuid {
                            self.note_live_msg_touched(u);
                            if let Some(msg) = self.store.get_message(u).cloned() {
                                let item = self.project_stored_message(&msg);
                                self.emit(BackendEvent::MessageUpserted {
                                    chat_id: msg.chat_id,
                                    message: item,
                                    is_new_incoming: false,
                                });
                            }
                        }
                    }
                }
                ReceivedEvent::Rename {
                    ref payload,
                    ref meta,
                } => {
                    if self.store.apply_event(&ev) {
                        mutated = true;
                        let chat_id = payload
                            .sender_guid
                            .clone()
                            .or_else(|| meta.sender.clone())
                            .unwrap_or_else(|| "group".into());
                        if let Some(chat) = self.project_chat_by_id(&chat_id) {
                            self.emit(BackendEvent::GroupMetadataUpdated { chat });
                        }
                    }
                }
                ReceivedEvent::Participants {
                    ref payload,
                    ref meta,
                } => {
                    if self.store.apply_event(&ev) {
                        mutated = true;
                        let chat_id = payload
                            .sender_guid
                            .clone()
                            .or_else(|| meta.sender.clone())
                            .unwrap_or_else(|| "group".into());
                        if let Some(chat) = self.project_chat_by_id(&chat_id) {
                            self.emit(BackendEvent::GroupMetadataUpdated { chat });
                        }
                    }
                }
                ReceivedEvent::GroupPhoto {
                    ref payload,
                    ref meta,
                } => {
                    let chat_id = payload
                        .group_id
                        .clone()
                        .or_else(|| meta.sender.clone())
                        .unwrap_or_else(|| "group".into());
                    let mut saved_photo_path = None;
                    if let Some(photo_att) = &payload.photo {
                        if let Some(bundle) = self.bundle.as_mut() {
                            if let Ok(bytes) =
                                bundle.messenger.download_attachment(photo_att, &mmcs_cfg)
                            {
                                if let Ok(p) = save_downloaded_attachment(
                                    &att_dir,
                                    &format!("group_{chat_id}"),
                                    0,
                                    &photo_att.name,
                                    &bytes,
                                ) {
                                    saved_photo_path = Some(p);
                                }
                            }
                        }
                    }
                    if self.store.apply_event(&ev) {
                        mutated = true;
                        if let Some(mut chat) = self.project_chat_by_id(&chat_id) {
                            if saved_photo_path.is_some() {
                                chat.group_photo_path = saved_photo_path;
                            }
                            self.emit(BackendEvent::GroupMetadataUpdated { chat });
                        }
                    }
                }
                ReceivedEvent::SendConfirm { uuid, status } => {
                    if status != 0 {
                        log::error!(
                            "SendConfirm delivery failed (guid={}, status={status})",
                            uuid.as_deref().map(guid_prefix).unwrap_or("-")
                        );
                        if let Some(u) = uuid {
                            if let Some(msg) = self.store.get_message(&u) {
                                self.emit(BackendEvent::MessageSendFailed {
                                    chat_id: msg.chat_id.clone(),
                                    guid: msg.guid.clone(),
                                    error: format!("Apple delivery status {status}"),
                                });
                            }
                        }
                    }
                }
                ReceivedEvent::Error {
                    for_uuid,
                    status,
                    error,
                    sender,
                    sender_token,
                } => {
                    let detail = error
                        .clone()
                        .unwrap_or_else(|| format!("status={status:?}"));
                    let mut recovered_via_retry = false;
                    if let Some(plan) = self.recent_outbound.plan_c120_retry(
                        for_uuid.as_deref(),
                        status,
                        error.as_deref(),
                        sender.as_deref(),
                        sender_token.as_deref(),
                    ) {
                        let query_uris: Vec<String> = match &plan.sender {
                            Some(s) => vec![s.clone()],
                            None => plan.msg.participants.clone(),
                        };
                        let retry_res: ImsgResult<bool> = (|| match self.bundle.as_mut() {
                            Some(bundle) if !query_uris.is_empty() => {
                                let signer = IdSigningKey::Rsa {
                                    key: &bundle.ids_key,
                                    cert_der: &bundle.ids_cert,
                                };
                                let refreshed =
                                    bundle.messenger.query_devices(&query_uris, &signer)?;
                                if let Some(sender_uri) = &plan.sender {
                                    self.device_target_cache
                                        .insert(sender_uri.clone(), refreshed.clone());
                                }
                                let failing_only =
                                    filter_targets_for_token(refreshed, &plan.sender_token);
                                if failing_only.is_empty() {
                                    Ok(false)
                                } else {
                                    bundle
                                        .messenger
                                        .send_message_to_devices(&plan.msg, &failing_only)?;
                                    Ok(true)
                                }
                            }
                            _ => Ok(false),
                        })();
                        match retry_res {
                            Ok(true) => {
                                recovered_via_retry = true;
                                self.persist_messenger_state();
                                log::info!(
                                    "Recovered c=120 Tetra error by refreshing prekeys and resending once to failing device (guid={}, status={status:?}): {detail}",
                                    guid_prefix(&plan.guid)
                                );
                            }
                            Ok(false) => {
                                log::warn!(
                                    "c=120 Tetra retry skipped: failing device token not present after id-query refresh (guid={})",
                                    guid_prefix(&plan.guid)
                                );
                            }
                            Err(err) => {
                                log::warn!(
                                    "c=120 Tetra single-device resend failed (guid={}): {err}",
                                    guid_prefix(&plan.guid)
                                );
                            }
                        }
                    }

                    if !recovered_via_retry {
                        let is_secondary_ratchet = detail.starts_with("secondary-")
                            || detail.contains("TetraRatchetingErrors");
                        if is_secondary_ratchet {
                            log::warn!(
                                "Secondary-device PQ3 ratchet reset notice (guid={}, status={status:?}): {detail}",
                                for_uuid.as_deref().map(guid_prefix).unwrap_or("-")
                            );
                        } else {
                            log::error!(
                                "Received wire Error (guid={}, status={status:?}): {detail}",
                                for_uuid.as_deref().map(guid_prefix).unwrap_or("-")
                            );
                            if let Some(u) = for_uuid {
                                if let Some(msg) = self.store.get_message(&u) {
                                    self.emit(BackendEvent::MessageSendFailed {
                                        chat_id: msg.chat_id.clone(),
                                        guid: msg.guid.clone(),
                                        error: detail.clone(),
                                    });
                                }
                            }
                            self.emit(BackendEvent::Toast {
                                is_warning: true,
                                message: format!("iMessage error: {detail}"),
                            });
                        }
                    }
                }
                ReceivedEvent::RegistrationRefreshRequired { command } => {
                    log::warn!("IDS server requested registration refresh (command={command})");
                    self.emit(BackendEvent::Toast {
                        is_warning: true,
                        message: "Apple requested IDS registration refresh".to_owned(),
                    });
                }
                ReceivedEvent::DecodeError {
                    command,
                    outer_keys,
                    error,
                } => {
                    log::warn!(
                        "Wire decode error (cmd={command}, keys={:?}): {error}",
                        outer_keys
                    );
                    append_redacted_wire_error(&self.state_dir, command, &outer_keys, &error);
                }
                ReceivedEvent::FaceTime(ft_event) => {
                    self.handle_incoming_facetime_event(ft_event);
                }
                _ => {}
            }
        }

        // Persist updated PQ3/Tetra ratchets and EC replay windows immediately after every
        // incoming event batch (including c=100, c=118, c=120/130 eviction, DecodeError, and FaceTime).
        self.flush_messenger_state_now();
        if mutated {
            self.mark_store_dirty();
        }
    }

    // -----------------------------------------------------------------------
    // CloudKit Messages-in-iCloud sync & iCloud Keychain Escrow PCS recovery
    // -----------------------------------------------------------------------

    fn cmd_list_escrow_devices(&mut self) {
        let res = (|| -> ImsgResult<Vec<EscrowDeviceSummary>> {
            let (mut client, mut ani, _mme_token) = ensure_mme_client(&self.state_dir)?;
            let devices = list_escrow_devices(&mut client, &mut *ani)?;
            Ok(devices
                .into_iter()
                .map(|d| EscrowDeviceSummary {
                    record_id: d.record_id,
                    label: d.label,
                    device_name: d.device_name,
                    numeric_passcode: d.numeric_passcode,
                    passcode_length: d.passcode_length,
                    remaining_attempts: d.remaining_attempts,
                    silent_attempt_allowed: d.silent_attempt_allowed,
                })
                .collect())
        })();

        match res {
            Ok(devices) => {
                self.emit(BackendEvent::EscrowDevicesListed {
                    devices,
                    error: None,
                });
            }
            Err(err) => {
                log::warn!("ListEscrowDevices failed: {err}");
                self.emit(BackendEvent::EscrowDevicesListed {
                    devices: Vec::new(),
                    error: Some(err.to_string()),
                });
            }
        }
    }

    fn resolve_apple_id_email(&self) -> Option<String> {
        let clean = |raw: &str| -> Option<String> {
            let trimmed = raw.trim();
            let stripped = trimmed.strip_prefix("mailto:").unwrap_or(trimmed).trim();
            (!stripped.is_empty()).then(|| stripped.to_owned())
        };
        if let Some(email) = load_imsg_config(&self.state_dir)
            .apple_id_email
            .as_deref()
            .and_then(clean)
        {
            return Some(email);
        }
        if let Some(handle) = self.self_handle.as_deref().and_then(clean) {
            if handle.contains('@') {
                return Some(handle);
            }
        }
        std::env::var("APPLE_ID_EMAIL")
            .ok()
            .as_deref()
            .and_then(clean)
    }

    fn finish_pcs_recovery(
        &mut self,
        client: &mut Client,
        ani: &mut dyn AnisetteProvider,
        email: &str,
        record_id: Option<String>,
        recovery_secret: RecoverySecret,
        had_apple_password: bool,
    ) {
        // Single-shot Escrow SRP recovery — NEVER retried automatically on failure!
        let res = (|| -> ImsgResult<()> {
            let mut key_bytes = recover_messages3_pcs_key_with_pet(
                client,
                ani,
                Some(email),
                record_id,
                recovery_secret,
            )?;
            let parse_res = pcs_zone::parse_pcs_private_key(&key_bytes);
            if let Err(err) = parse_res {
                wipe_bytes(&mut key_bytes);
                return Err(err);
            }
            let out_path = pcs_messages3_path(&self.state_dir);
            let write_res = write_atomic_0600(&out_path, &key_bytes)
                .map_err(|e| IMessageError::Storage(format!("write {}: {e}", out_path.display())));
            wipe_bytes(&mut key_bytes);
            write_res?;
            Ok(())
        })();

        match res {
            Ok(()) => {
                let doctor = compute_doctor_report(&self.state_dir, false);
                self.emit(BackendEvent::DoctorUpdated(doctor));
                self.emit(BackendEvent::PcsRecoveryFinished {
                    ok: true,
                    message: "iCloud Keychain unlocked — syncing past chats…".to_owned(),
                    needs_apple_password: false,
                    needs_twofa: false,
                });
                self.cmd_cloudkit_sync();
            }
            Err(err) => {
                let needs_pw = is_pet_reauth_required(&err);
                let msg = if needs_pw && !had_apple_password {
                    "Apple requires a fresh Apple ID sign-in token to unlock Keychain Escrow (0 passcode attempts used). Enter your Apple ID password below and try again.".to_owned()
                } else if needs_pw {
                    format!("{err} (0 passcode attempts used)")
                } else {
                    format!("{err}")
                };
                log::warn!("PcsRecovery failed (needs_pw={needs_pw}): {err}");
                self.emit(BackendEvent::PcsRecoveryFinished {
                    ok: false,
                    message: msg.clone(),
                    needs_apple_password: needs_pw,
                    needs_twofa: false,
                });
                if !needs_pw {
                    self.emit(BackendEvent::Toast {
                        is_warning: true,
                        message: format!("iCloud unlock failed: {msg}"),
                    });
                }
            }
        }
    }

    fn cmd_recover_pcs_and_sync(
        &mut self,
        record_id: Option<String>,
        mut secret: String,
        is_recovery_key: bool,
        mut apple_id_password: Option<String>,
        twofa_code: Option<String>,
    ) {
        let cleaned_twofa = twofa_code
            .as_deref()
            .map(|c| c.chars().filter(|ch| !ch.is_whitespace()).collect::<String>())
            .filter(|c| !c.is_empty());

        // Path 1: Complete an in-progress GSA PET refresh that triggered Apple 2FA.
        if let Some(code) = cleaned_twofa {
            wipe_string(&mut secret);
            if let Some(ref mut pw) = apple_id_password {
                wipe_string(pw);
            }
            if !self.pending_pcs_auth.is_active() {
                self.pending_pcs_auth.clear();
                self.emit(BackendEvent::PcsRecoveryFinished {
                    ok: false,
                    message: "Verification session expired — enter your device passcode and Apple ID password again (0 passcode attempts used).".to_owned(),
                    needs_apple_password: true,
                    needs_twofa: false,
                });
                return;
            }

            let email = self.pending_pcs_auth.email.clone();
            let mut client = match self.pending_pcs_auth.client.take() {
                Some(c) => c,
                None => match load_client(&self.state_dir) {
                    Ok(c) => c,
                    Err(err) => {
                        self.pending_pcs_auth.clear();
                        self.emit(BackendEvent::PcsRecoveryFinished {
                            ok: false,
                            message: format!("Apple ID sign-in session unavailable: {err} (0 passcode attempts used)"),
                            needs_apple_password: true,
                            needs_twofa: false,
                        });
                        return;
                    }
                },
            };

            let step_res: ImsgResult<Box<dyn AnisetteProvider>> = (|| {
                let (headers, adi_identifier) = device_identity(&self.state_dir)?;
                let mut ani = anisette(&self.state_dir, &adi_identifier)?;
                client.submit_2fa(&code, &mut *ani)?;
                thread::sleep(Duration::from_secs(1));
                let outcome =
                    client.login(&email, &self.pending_pcs_auth.apple_id_password, &mut *ani)?;
                if outcome == AuthOutcome::NeedsTwoFactor {
                    return Err(IMessageError::TwoFactorRejected(
                        "2FA still required after code submission".into(),
                    ));
                }
                client.mme_login(&email, &headers.unique_device_id, &mut *ani)?;
                client.save_state(&client_state_path(&self.state_dir))?;
                Ok(ani)
            })();

            match step_res {
                Ok(mut ani) => {
                    let pending_record_id = self.pending_pcs_auth.record_id.take();
                    let pending_secret = self.pending_pcs_auth.escrow_secret.take();
                    // Wipe Apple ID password immediately before contacting Escrow Proxy.
                    self.pending_pcs_auth.clear();
                    if let Some(recovery_secret) = pending_secret {
                        self.finish_pcs_recovery(
                            &mut client,
                            &mut *ani,
                            &email,
                            pending_record_id,
                            recovery_secret,
                            true,
                        );
                    } else {
                        self.emit(BackendEvent::PcsRecoveryFinished {
                            ok: false,
                            message: "Passcode buffer was cleared — please re-enter your device passcode (0 passcode attempts used).".to_owned(),
                            needs_apple_password: false,
                            needs_twofa: false,
                        });
                    }
                }
                Err(err) => {
                    // Retain pending_pcs_auth + client so the user can retry the 6-digit code
                    // without re-entering Apple ID password or device passcode.
                    self.pending_pcs_auth.client = Some(client);
                    self.emit(BackendEvent::PcsRecoveryFinished {
                        ok: false,
                        message: format!(
                            "2FA verification failed: {err} (0 passcode attempts used)"
                        ),
                        needs_apple_password: false,
                        needs_twofa: true,
                    });
                }
            }
            return;
        }

        // Path 2: Fresh recovery submission (optionally refreshing GSA PET with apple_id_password).
        self.pending_pcs_auth.clear();
        let is_empty = secret.trim().is_empty();
        if is_empty {
            wipe_string(&mut secret);
            if let Some(ref mut pw) = apple_id_password {
                wipe_string(pw);
            }
            self.emit(BackendEvent::PcsRecoveryFinished {
                ok: false,
                message: "Passcode or recovery key cannot be empty".to_owned(),
                needs_apple_password: false,
                needs_twofa: false,
            });
            return;
        }

        // Convert immediately into ZeroizeOnDrop RecoverySecret and wipe raw String.
        let recovery_secret = if is_recovery_key {
            RecoverySecret::RecoveryKey(secret.clone())
        } else {
            RecoverySecret::Passcode(secret.clone())
        };
        wipe_string(&mut secret);

        let Some(email) = self.resolve_apple_id_email() else {
            if let Some(ref mut pw) = apple_id_password {
                wipe_string(pw);
            }
            self.emit(BackendEvent::PcsRecoveryFinished {
                ok: false,
                message: "Missing Apple ID email in config.json — sign in via Setup first."
                    .to_owned(),
                needs_apple_password: false,
                needs_twofa: false,
            });
            return;
        };

        let mut pw_opt = apple_id_password.take();
        let has_pw = pw_opt.as_deref().is_some_and(|p| !p.trim().is_empty());

        if has_pw {
            let mut pw = pw_opt.take().unwrap_or_default();
            if !self.state_dir.join("direct-state.json").exists() {
                if let Err(err) = provision_adi(&self.state_dir) {
                    wipe_string(&mut pw);
                    self.emit(BackendEvent::PcsRecoveryFinished {
                        ok: false,
                        message: format!(
                            "ADI provisioning failed: {err} (0 passcode attempts used)"
                        ),
                        needs_apple_password: true,
                        needs_twofa: false,
                    });
                    return;
                }
            }

            let login_res = login_with_reprovision_retry(&self.state_dir, &email, &pw);
            match login_res {
                Ok((mut client, outcome, headers, mut ani)) => {
                    let mut cfg = load_imsg_config(&self.state_dir);
                    if cfg.apple_id_email.as_deref().is_none_or(|e| e.trim().is_empty()) {
                        cfg.apple_id_email = Some(email.clone());
                        let _ = save_imsg_config(&self.state_dir, &cfg);
                    }

                    if outcome == AuthOutcome::NeedsTwoFactor {
                        if let Err(err) = client.trigger_2fa(&mut *ani) {
                            wipe_string(&mut pw);
                            self.emit(BackendEvent::PcsRecoveryFinished {
                                ok: false,
                                message: format!(
                                    "Failed to trigger Apple 2FA prompt: {err} (0 passcode attempts used)"
                                ),
                                needs_apple_password: true,
                                needs_twofa: false,
                            });
                            return;
                        }
                        self.pending_pcs_auth.email = email;
                        self.pending_pcs_auth.apple_id_password = pw;
                        self.pending_pcs_auth.record_id = record_id;
                        self.pending_pcs_auth.escrow_secret = Some(recovery_secret);
                        self.pending_pcs_auth.client = Some(client);
                        self.emit(BackendEvent::PcsRecoveryFinished {
                            ok: false,
                            message: "Apple sent a 6-digit verification code to your trusted device (0 passcode attempts used). Enter the code below to continue.".to_owned(),
                            needs_apple_password: false,
                            needs_twofa: true,
                        });
                        return;
                    }

                    // Wipe Apple ID password immediately once GSA login succeeded.
                    wipe_string(&mut pw);
                    let mme_res = (|| -> ImsgResult<()> {
                        client.mme_login(&email, &headers.unique_device_id, &mut *ani)?;
                        client.save_state(&client_state_path(&self.state_dir))?;
                        Ok(())
                    })();
                    if let Err(err) = mme_res {
                        self.emit(BackendEvent::PcsRecoveryFinished {
                            ok: false,
                            message: format!(
                                "iCloud session refresh failed: {err} (0 passcode attempts used)"
                            ),
                            needs_apple_password: true,
                            needs_twofa: false,
                        });
                        return;
                    }

                    self.finish_pcs_recovery(
                        &mut client,
                        &mut *ani,
                        &email,
                        record_id,
                        recovery_secret,
                        true,
                    );
                }
                Err(err) => {
                    wipe_string(&mut pw);
                    self.emit(BackendEvent::PcsRecoveryFinished {
                        ok: false,
                        message: format!(
                            "Apple ID sign-in failed: {err} (0 passcode attempts used)"
                        ),
                        needs_apple_password: true,
                        needs_twofa: false,
                    });
                }
            }
            return;
        }

        if let Some(ref mut pw) = pw_opt {
            wipe_string(pw);
        }

        match ensure_mme_client(&self.state_dir) {
            Ok((mut client, mut ani, _mme_token)) => {
                self.finish_pcs_recovery(
                    &mut client,
                    &mut *ani,
                    &email,
                    record_id,
                    recovery_secret,
                    false,
                );
            }
            Err(err) => {
                let needs_pw = is_pet_reauth_required(&err);
                self.emit(BackendEvent::PcsRecoveryFinished {
                    ok: false,
                    message: format!("{err}"),
                    needs_apple_password: needs_pw,
                    needs_twofa: false,
                });
            }
        }
    }

    fn cmd_cloudkit_sync(&mut self) {
        if self.cloudkit_sync_running {
            return;
        }
        let key_path = pcs_messages3_path(&self.state_dir);
        if !key_path.exists() {
            log::warn!("CloudKitSync skipped: PCS Messages3 key missing");
            let msg = format!(
                "PCS Messages3 key not found at {} — unlock iCloud Keychain to sync history",
                key_path.display()
            );
            self.emit(BackendEvent::CloudKitSyncProgress {
                synced_messages: 0,
                running: false,
                status_text: msg.clone(),
            });
            self.emit(BackendEvent::Toast {
                is_warning: true,
                message: msg,
            });
            return;
        }

        // Auto-repair stores polluted by the legacy `[0x32, 0x00]` -> `"2"` empty-sender bug
        // so historical outgoing messages & 1:1 chats re-sync cleanly without re-entering passcode.
        if self.store.has_corrupt_placeholder_senders() {
            self.store.reset_cloud_history_for_resync();
            let _ = std::fs::remove_file(self.state_dir.join("sync_token"));
            self.emit(BackendEvent::CloudKitSyncProgress {
                synced_messages: 0,
                running: true,
                status_text: "Repairing & re-syncing iCloud chats cleanly...".into(),
            });
            self.emit(BackendEvent::Toast {
                is_warning: false,
                message: "Repairing & re-syncing iCloud chat history cleanly...".into(),
            });
        } else {
            self.emit(BackendEvent::CloudKitSyncProgress {
                synced_messages: self.store.message_count(),
                running: true,
                status_text: "Connecting to iCloud Messages...".to_owned(),
            });
        }

        // Migrate legacy standalone sync_token file into LocalStore if needed.
        if self.store.sync_token(MSG_ZONE).is_none() {
            if let Ok(legacy) = std::fs::read(self.state_dir.join("sync_token")) {
                if !legacy.is_empty() {
                    self.store.set_sync_token(MSG_ZONE, &legacy);
                }
            }
        }

        // Flush store before the dedicated CloudKit worker opens it so both start from identical state.
        self.flush_store_now();
        self.sync_live_touched_guids.clear();
        self.sync_read_chats.clear();
        self.cloudkit_sync_running = true;

        let job = if self.store.cloud_enrichment_version() < CLOUD_ENRICHMENT_VERSION {
            MediaJob::CloudKitSyncFast {
                self_handle: self.self_handle.clone(),
            }
        } else {
            MediaJob::CloudKitSyncFull {
                self_handle: self.self_handle.clone(),
            }
        };
        let _ = self.media_tx.send(job);
    }

    // -----------------------------------------------------------------------
    // Guided 4-Step Setup Flow (ADI -> GSA Login -> 2FA -> SEP BAA + IDS Reg)
    // -----------------------------------------------------------------------

    fn cmd_setup_provision_adi(&mut self) {
        let sep_detected = AuroraBaaClient::default_socket().is_available();
        match provision_adi(&self.state_dir) {
            Ok(()) => {
                let doctor = compute_doctor_report(&self.state_dir, false);
                self.emit(BackendEvent::DoctorUpdated(doctor));
                self.emit(BackendEvent::SetupStepChanged(
                    SetupStep::AppleIdCredentials {
                        adi_ready: true,
                        sep_detected,
                        error: None,
                    },
                ));
            }
            Err(err) => {
                log::warn!("SetupProvisionAdi failed: {err}");
                self.emit(BackendEvent::SetupStepChanged(
                    SetupStep::AppleIdCredentials {
                        adi_ready: false,
                        sep_detected,
                        error: Some(format!("ADI provisioning failed: {err}")),
                    },
                ));
            }
        }
    }

    fn cmd_setup_sign_in(&mut self, email: String, password: String) {
        let email = email.trim().to_owned();
        let sep_detected = AuroraBaaClient::default_socket().is_available();
        if !self.state_dir.join("direct-state.json").exists() {
            if let Err(err) = provision_adi(&self.state_dir) {
                self.emit(BackendEvent::SetupStepChanged(
                    SetupStep::AppleIdCredentials {
                        adi_ready: false,
                        sep_detected,
                        error: Some(format!("ADI provisioning failed: {err}")),
                    },
                ));
                return;
            }
        }

        match login_with_reprovision_retry(&self.state_dir, &email, &password) {
            Ok((mut client, outcome, headers, mut ani)) => {
                let mut cfg = load_imsg_config(&self.state_dir);
                cfg.apple_id_email = Some(email.clone());
                let _ = save_imsg_config(&self.state_dir, &cfg);

                if outcome == AuthOutcome::NeedsTwoFactor {
                    if let Err(err) = client.trigger_2fa(&mut *ani) {
                        self.emit(BackendEvent::SetupStepChanged(
                            SetupStep::AppleIdCredentials {
                                adi_ready: true,
                                sep_detected,
                                error: Some(format!("Failed to trigger 2FA prompt: {err}")),
                            },
                        ));
                        return;
                    }
                    let _ = client.save_state(&client_state_path(&self.state_dir));
                    self.pending_2fa.email = email.clone();
                    self.pending_2fa.password = password;
                    self.emit(BackendEvent::SetupStepChanged(SetupStep::TwoFactorCode {
                        email,
                        error: None,
                    }));
                } else {
                    let _ = client.mme_login(&email, &headers.unique_device_id, &mut *ani);
                    let _ = client.save_state(&client_state_path(&self.state_dir));
                    self.pending_2fa.clear();
                    self.advance_to_handle_selection(&email);
                }
            }
            Err(err) => {
                self.pending_2fa.clear();
                log::warn!("SetupSignIn failed: {err}");
                self.emit(BackendEvent::SetupStepChanged(
                    SetupStep::AppleIdCredentials {
                        adi_ready: true,
                        sep_detected,
                        error: Some(format!("Sign-in failed: {err}")),
                    },
                ));
            }
        }
    }

    fn cmd_setup_submit_2fa(&mut self, code: String) {
        let code = code.trim().to_owned();
        let email = if !self.pending_2fa.email.is_empty() {
            self.pending_2fa.email.clone()
        } else {
            load_imsg_config(&self.state_dir)
                .apple_id_email
                .unwrap_or_default()
        };
        let password = self.pending_2fa.password.clone();

        let res: ImsgResult<()> = (|| {
            let (headers, adi_identifier) = device_identity(&self.state_dir)?;
            let mut ani = anisette(&self.state_dir, &adi_identifier)?;
            let mut client = load_client(&self.state_dir)?;
            client.submit_2fa(&code, &mut *ani)?;
            thread::sleep(Duration::from_secs(1));
            if !email.is_empty() && !password.is_empty() {
                let outcome = client.login(&email, &password, &mut *ani)?;
                if outcome == AuthOutcome::NeedsTwoFactor {
                    return Err(IMessageError::Auth(
                        "2FA still required after code submission".into(),
                    ));
                }
            }
            let _ = client.mme_login(&email, &headers.unique_device_id, &mut *ani);
            client.save_state(&client_state_path(&self.state_dir))?;
            Ok(())
        })();

        match res {
            Ok(()) => {
                self.pending_2fa.clear();
                self.advance_to_handle_selection(&email);
            }
            Err(err) => {
                log::warn!("SetupSubmit2fa failed: {err}");
                self.emit(BackendEvent::SetupStepChanged(SetupStep::TwoFactorCode {
                    email,
                    error: Some(format!("2FA verification failed: {err}")),
                }));
            }
        }
    }

    fn advance_to_handle_selection(&mut self, fallback_email: &str) {
        // Best-effort: fetch IDS auth cert + push identity so we can query Apple's confirmed handles.
        let mut candidates = Vec::new();
        let _ = ensure_ids_auth_cert(&self.state_dir, &mut self.store);
        let _ = ensure_push_identity(&self.state_dir);

        if let Ok(client) = load_client(&self.state_dir) {
            if let (Ok(Some(auth)), Ok(Some(mut push))) = (
                IdsAuthMaterial::load_json(&self.state_dir.join("ids_auth.json")),
                PushIdentity::load_json(&self.state_dir.join("push_identity.json")),
            ) {
                if push.token.is_empty() {
                    if push.refresh_token().is_ok() {
                        let _ = push.save_json(&self.state_dir.join("push_identity.json"));
                    }
                }
                if let Ok(handles) = client.get_handles_signed(&auth, &push) {
                    for h in handles.confirmed.into_iter().chain(handles.candidate) {
                        let norm = normalize_handle(&h);
                        if !norm.is_empty() && !candidates.contains(&norm) {
                            candidates.push(norm);
                        }
                    }
                }
            }
        }
        if candidates.is_empty() && !fallback_email.is_empty() {
            candidates.push(normalize_handle(fallback_email));
        }

        let doctor = compute_doctor_report(&self.state_dir, false);
        self.emit(BackendEvent::DoctorUpdated(doctor));
        self.emit(BackendEvent::SetupStepChanged(
            SetupStep::SelectHandleAndRegister {
                candidate_handles: candidates,
                error: None,
            },
        ));
    }

    fn cmd_setup_complete_registration(
        &mut self,
        handle: String,
        baa_url: Option<String>,
        baa_cmd: Option<String>,
    ) {
        let norm_handle = normalize_handle(&handle);
        if norm_handle.is_empty() {
            self.emit(BackendEvent::SetupStepChanged(
                SetupStep::SelectHandleAndRegister {
                    candidate_handles: Vec::new(),
                    error: Some("Please select or enter a valid iMessage handle".to_owned()),
                },
            ));
            return;
        }

        let clean_url = baa_url
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let clean_cmd = baa_cmd
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        let res: ImsgResult<(String, Vec<String>)> = (|| {
            ensure_ids_auth_cert(&self.state_dir, &mut self.store)?;
            ensure_push_identity(&self.state_dir)?;
            let preferred_tel = norm_handle.starts_with("tel:").then_some(norm_handle.as_str());
            let reg = register_all_ids_handles(
                &self.state_dir,
                Some(&norm_handle),
                preferred_tel,
                clean_url.as_deref(),
                clean_cmd.as_deref(),
                false,
                &mut self.store,
            )?;

            let mut cfg = load_imsg_config(&self.state_dir);
            cfg.default_handle = Some(reg.default_handle.clone());
            cfg.confirmed_handles = reg.registered_uris.clone();
            cfg.baa_url = clean_url.clone();
            cfg.baa_cmd = clean_cmd.clone();
            if !reg.service_certs.is_empty() {
                cfg.service_certs = reg.service_certs.clone();
            }
            save_imsg_config(&self.state_dir, &cfg)?;
            Ok((reg.default_handle, reg.registered_uris))
        })();

        match res {
            Ok((active_handle, registered_uris)) => {
                self.self_handle = Some(active_handle.clone());
                self.self_aliases = load_self_aliases(&self.state_dir, Some(&active_handle));
                for u in &registered_uris {
                    insert_alias(&mut self.self_aliases, u);
                }
                self.needs_setup = false;
                let doctor = compute_doctor_report(&self.state_dir, false);
                let pcs_present = doctor.pcs_messages3_present;
                self.emit(BackendEvent::DoctorUpdated(doctor));
                self.emit(BackendEvent::SetupStepChanged(SetupStep::Complete));
                self.dispatch_carddav_sync(false);
                self.attempt_connect();
                if self.auto_sync_icloud && pcs_present {
                    self.cmd_cloudkit_sync();
                }
            }
            Err(err) => {
                log::error!("SetupCompleteRegistration failed: {err}");
                self.emit(BackendEvent::SetupStepChanged(
                    SetupStep::SelectHandleAndRegister {
                        candidate_handles: vec![norm_handle],
                        error: Some(format!("IDS registration failed: {err}")),
                    },
                ));
            }
        }
    }

    // -----------------------------------------------------------------------
    // Helpers & Projection
    // -----------------------------------------------------------------------

    fn verify_live_ids_reachability(&mut self) -> bool {
        let Some(handle) = self.self_handle.clone() else {
            return false;
        };
        let Ok(Some(push)) = PushIdentity::load_json(&self.state_dir.join("push_identity.json"))
        else {
            return false;
        };
        if let Some(bundle) = self.bundle.as_mut() {
            let signer = IdSigningKey::Rsa {
                key: &bundle.ids_key,
                cert_der: &bundle.ids_cert,
            };
            if let Ok(targets) = bundle
                .messenger
                .query_devices(std::slice::from_ref(&handle), &signer)
            {
                return targets.iter().any(|t| t.push_token == push.token);
            }
        }
        false
    }

    fn update_attachment_local_path(
        &mut self,
        chat_id: &str,
        msg_guid: &str,
        attachment_guid: &str,
        local_path: &Path,
    ) {
        if let Some(mut msg) = self.store.get_message(msg_guid).cloned() {
            let path_str = local_path.to_string_lossy().into_owned();
            if let Some(att) = msg
                .attachments
                .iter_mut()
                .find(|a| a.guid == attachment_guid)
            {
                att.local_path = Some(path_str);
            }
            self.store.upsert_message(msg.clone());
            self.note_live_msg_touched(msg_guid);
            self.mark_store_dirty();
            let item = self.project_stored_message(&msg);
            self.emit(BackendEvent::MessageUpserted {
                chat_id: chat_id.to_owned(),
                message: item,
                is_new_incoming: false,
            });
        }
    }

    fn persist_messenger_state(&mut self) {
        self.flush_messenger_state_now();
        self.mark_store_dirty();
    }

    fn resolve_incoming_chat_id(
        &self,
        group_id: &str,
        participants: &[String],
        sender: &str,
        target_uri: Option<&str>,
    ) -> String {
        resolve_incoming_chat_id_for_store(
            &self.store,
            group_id,
            participants,
            sender,
            target_uri,
            &self.self_aliases,
        )
    }

    fn prefetch_recent_cloud_images(&mut self, chat_id: &str, max_count: usize) {
        let candidates: Vec<(String, String, String, String, Option<String>, Option<String>)> = self
            .store
            .messages_for_chat(chat_id)
            .into_iter()
            .rev()
            .flat_map(|m| {
                let mg = m.guid.clone();
                m.attachments.iter().filter_map(move |a| {
                    if a.local_path.as_deref().is_some_and(|p| Path::new(p).exists()) {
                        return None;
                    }
                    if a.has_cloud_asset == Some(false) {
                        return None;
                    }
                    let is_img = a
                        .mime_type
                        .as_deref()
                        .is_some_and(|mt| mt.starts_with("image/"))
                        || a.uti.as_deref().is_some_and(|u| {
                            let l = u.to_ascii_lowercase();
                            l.contains("heic")
                                || l.contains("heif")
                                || l.contains("jpeg")
                                || l.contains("png")
                                || l.contains("gif")
                                || l.contains("webp")
                                || l == "public.image"
                        })
                        || a.filename.as_deref().is_some_and(|f| {
                            let l = f.to_ascii_lowercase();
                            l.ends_with(".jpg")
                                || l.ends_with(".jpeg")
                                || l.ends_with(".png")
                                || l.ends_with(".heic")
                                || l.ends_with(".heif")
                                || l.ends_with(".webp")
                                || l.ends_with(".gif")
                        });
                    if !is_img {
                        return None;
                    }
                    let rest = a.mmcs_url.as_deref()?.strip_prefix("cloudkit:")?;
                    let (z, rec) = rest.split_once(':')?;
                    Some((
                        mg.clone(),
                        a.guid.clone(),
                        z.to_string(),
                        rec.to_string(),
                        a.filename.clone(),
                        a.mime_type.clone(),
                    ))
                })
            })
            .take(max_count)
            .collect();

        for (msg_guid, att_guid, zone, rec, fname, mime) in candidates {
            if self.missing_cloud_assets.contains(&att_guid) {
                continue;
            }
            let dedup_key = format!("{}:{}", msg_guid.to_uppercase(), att_guid);
            if !self.in_flight_downloads.insert(dedup_key) {
                continue;
            }
            let _ = self.media_tx.send(MediaJob::DownloadCloudKitAttachment {
                chat_id: chat_id.to_owned(),
                msg_guid,
                attachment_guid: att_guid,
                zone_name: zone,
                record_name: rec,
                filename: fname,
                mime_type: mime,
                is_prefetch: true,
            });
        }
    }

    fn project_stored_message(&self, stored: &StoredMessage) -> MessageItem {
        let key = stored.guid.to_uppercase();
        let balloon = self
            .msg_balloons
            .get(&key)
            .cloned()
            .or_else(|| decode_stored_balloon(stored));
        let att_dir = self.state_dir.join(ATTACHMENTS_DIRNAME);
        let link_preview_image_path = balloon
            .as_ref()
            .and_then(|b| cache_link_preview_image(&att_dir, &stored.guid, b));
        let mut item = project_message_item_with_aliases(
            stored,
            &self.self_aliases,
            balloon,
            self.msg_rich_runs.get(&key).cloned().unwrap_or_default(),
        );
        item.link_preview_image_path = link_preview_image_path;
        if let Some(peaks) = self.msg_audio_peaks.get(&key) {
            item.audio_peaks = Some(peaks.clone());
        }
        if item.is_audio_message
            && item.text.is_none()
            && let Some(&secs) = self.msg_audio_durations.get(&key)
        {
            let total = secs.max(0.0).round() as u64;
            item.text = Some(format!("{}:{:02}", total / 60, total % 60));
        }
        item
    }

    fn project_chat_messages(&self, chat_id: &str) -> Vec<MessageItem> {
        self.store
            .messages_for_chat(chat_id)
            .into_iter()
            .map(|m| self.project_stored_message(m))
            .collect()
    }

    fn project_chat_by_id(&self, chat_id: &str) -> Option<ChatSummary> {
        if self.deleted_chat_ids.contains(chat_id) {
            return None;
        }
        self.store
            .conversations()
            .into_iter()
            .find(|c| c.id == chat_id)
            .map(|conv| {
                project_chat_summary_with_aliases(
                    conv,
                    &self.store,
                    &self.contacts,
                    &self.self_aliases,
                    &self.msg_balloons,
                )
            })
    }

    fn project_all_chats(&self) -> Vec<ChatSummary> {
        let mut chats: Vec<ChatSummary> = self
            .store
            .conversations()
            .into_iter()
            .filter(|c| !self.deleted_chat_ids.contains(&c.id))
            .map(|conv| {
                project_chat_summary_with_aliases(
                    conv,
                    &self.store,
                    &self.contacts,
                    &self.self_aliases,
                    &self.msg_balloons,
                )
            })
            .collect();
        chats.sort_by(|a, b| {
            b.last_message_ns
                .cmp(&a.last_message_ns)
                .then_with(|| a.id.cmp(&b.id))
        });
        chats
    }

    fn emit_all_chat_summaries(&self) {
        for chat in self.project_all_chats() {
            self.emit(BackendEvent::GroupMetadataUpdated { chat });
        }
    }
}

// ---------------------------------------------------------------------------
// Public projection, diagnostics & attachment sanitization helpers
// ---------------------------------------------------------------------------

/// Compute a [`DoctorReport`] inspecting all `imsg` state artifacts and the Apple Silicon SEP BAA socket.
pub fn compute_doctor_report(state_dir: &Path, verify_live_ids: bool) -> DoctorReport {
    let now_s = now_unix_secs();
    let adi_provisioned =
        state_dir.join("device.json").exists() && state_dir.join("direct-state.json").exists();

    let (login_dsid, mme_present) = match load_client(state_dir) {
        Ok(client) => (
            client.login_session().map(|l| l.dsid.clone()),
            client.cloudkit_session().is_some(),
        ),
        Err(_) => (None, false),
    };

    let ids_auth_valid_days = IdsAuthMaterial::load_json(&state_dir.join("ids_auth.json"))
        .ok()
        .flatten()
        .and_then(|auth| auth.validity_unix().ok())
        .map(|(_, na)| days_remaining(na, now_s));

    let (push_mode, push_valid_days) =
        match PushIdentity::load_json(&state_dir.join("push_identity.json")) {
            Ok(Some(push)) => {
                let mode = if push.is_aurora_sep_baa() {
                    "apple-sep-baa".to_owned()
                } else {
                    "albert-rsa".to_owned()
                };
                let days = cert_validity_unix(&push.cert_der)
                    .ok()
                    .map(|(_, na)| days_remaining(na, now_s));
                (Some(mode), days)
            }
            _ => (None, None),
        };

    let ids_cert_valid_days = std::fs::read(state_dir.join("ids_cert.der"))
        .ok()
        .and_then(|der| cert_validity_unix(&der).ok())
        .map(|(_, na)| days_remaining(na, now_s));

    let pq3_fingerprint = NgmIdentity::load_json(&state_dir.join("ngm_identity.json"))
        .ok()
        .flatten()
        .map(|ngm| {
            let pub_bytes = ngm.device_public_compact();
            let prefix = hex_encode(&pub_bytes[..pub_bytes.len().min(8)]).to_uppercase();
            format!("PQ3-{prefix}")
        });

    let sep_available = AuroraBaaClient::default_socket().is_available();
    let pcs_messages3_present = pcs_messages3_path(state_dir).exists();

    DoctorReport {
        state_dir: state_dir.to_path_buf(),
        adi_provisioned,
        login_dsid,
        mme_present,
        ids_auth_valid_days,
        push_mode,
        push_valid_days,
        ids_cert_valid_days,
        pq3_fingerprint,
        sep_available,
        live_ids_verified: verify_live_ids.then_some(false),
        pcs_messages3_present,
    }
}

/// Project a [`StoredConversation`] and its messages/peer-devices from [`LocalStore`] into a [`ChatSummary`].
pub fn project_chat_summary(
    conv: &StoredConversation,
    store: &LocalStore,
    contacts: &ContactsStore,
    self_handle: Option<&str>,
    balloons: &HashMap<String, ParsedBalloon>,
) -> ChatSummary {
    let mut aliases = HashSet::new();
    if let Some(h) = self_handle {
        insert_alias(&mut aliases, h);
    }
    project_chat_summary_with_aliases(conv, store, contacts, &aliases, balloons)
}

fn project_chat_summary_with_aliases(
    conv: &StoredConversation,
    store: &LocalStore,
    contacts: &ContactsStore,
    self_aliases: &HashSet<String>,
    balloons: &HashMap<String, ParsedBalloon>,
) -> ChatSummary {
    let non_self: Vec<String> = conv
        .participants
        .iter()
        .filter(|p| {
            let trimmed = p.trim();
            if trimmed.is_empty()
                || trimmed == "2"
                || trimmed == "2\0"
                || trimmed.chars().any(|c| c.is_control())
            {
                return false;
            }
            !is_handle_in_set(trimmed, self_aliases)
        })
        .cloned()
        .collect();

    let is_group = non_self.len() > 1
        || conv.display_name.as_deref().is_some_and(|n| !n.trim().is_empty())
        || conv.group_version.is_some();

    let display_title = if let Some(name) = conv
        .display_name
        .as_deref()
        .filter(|n| !n.trim().is_empty())
    {
        name.to_owned()
    } else if !is_group {
        let peer = non_self.first().map(String::as_str).unwrap_or(&conv.id);
        contacts.display_name_for(peer)
    } else if !non_self.is_empty() {
        non_self
            .iter()
            .map(|p| contacts.display_name_for(p))
            .collect::<Vec<_>>()
            .join(", ")
    } else {
        contacts.display_name_for(&conv.id)
    };

    // Collect deduplicated cached peer devices for all participants.
    let mut peer_devices: Vec<StoredPeerDevice> = Vec::new();
    let mut seen_tokens: HashSet<String> = HashSet::new();
    for participant in conv.participants.iter().chain(std::iter::once(&conv.id)) {
        for lookup in [participant.as_str(), &normalize_handle(participant)] {
            if let Some(devs) = store.cached_peer_devices(lookup) {
                for dev in devs {
                    if seen_tokens.insert(dev.push_token_hex.clone()) {
                        peer_devices.push(dev.clone());
                    }
                }
            }
        }
    }

    let msgs = store.messages_for_chat(&conv.id);
    let last_msg = msgs.last().copied();
    let last_preview = last_msg
        .map(|m| {
            let balloon = balloons
                .get(&m.guid.to_uppercase())
                .cloned()
                .or_else(|| decode_stored_balloon(m));
            let item = project_message_item_with_aliases(m, self_aliases, balloon, Vec::new());
            preview_for_message(&item)
        })
        .unwrap_or_default();

    let encryption = if peer_devices.iter().any(|d| d.supports_tetra) {
        EncryptionTier::Pq3Tetra
    } else if peer_devices.iter().any(|d| d.supports_ngm) {
        EncryptionTier::NgmEc
    } else if !peer_devices.is_empty() {
        EncryptionTier::LegacyPair
    } else if last_msg.and_then(|m| m.verified) == Some(true) {
        EncryptionTier::Pq3Tetra
    } else {
        EncryptionTier::Unknown
    };

    let group_photo_path = conv.group_photo_guid.as_deref().and_then(|guid| {
        let direct = PathBuf::from(guid);
        if direct.is_absolute() && direct.exists() {
            return Some(direct);
        }
        let att_dir = store.dir().join(ATTACHMENTS_DIRNAME);
        let candidate = att_dir.join(sanitize_filename(guid));
        candidate.exists().then_some(candidate)
    });

    ChatSummary {
        id: conv.id.clone(),
        display_title,
        participants: conv.participants.clone(),
        is_group,
        group_id: is_group.then(|| conv.id.clone()),
        group_version: conv.group_version.unwrap_or(0),
        group_photo_path,
        last_message_ns: conv
            .last_message_ns
            .map(normalize_timestamp_ns)
            .or_else(|| last_msg.and_then(|m| m.timestamp_ns).map(normalize_timestamp_ns)),
        last_preview,
        unread_count: conv.unread_count,
        encryption,
        peer_devices,
    }
}

/// Project a [`StoredMessage`] from [`LocalStore`] into a normalized UI [`MessageItem`].
pub fn project_message_item(
    stored: &StoredMessage,
    self_handle: Option<&str>,
    balloon: Option<ParsedBalloon>,
    rich_runs: Vec<RichTextRun>,
) -> MessageItem {
    let mut aliases = HashSet::new();
    if let Some(h) = self_handle {
        insert_alias(&mut aliases, h);
    }
    project_message_item_with_aliases(stored, &aliases, balloon, rich_runs)
}

fn project_message_item_with_aliases(
    stored: &StoredMessage,
    self_aliases: &HashSet<String>,
    balloon: Option<ParsedBalloon>,
    rich_runs: Vec<RichTextRun>,
) -> MessageItem {
    let is_from_me = stored.is_from_me || is_handle_in_set(&stored.sender, self_aliases);

    let is_audio_message = stored.is_audio_message
        || stored
            .attachments
            .iter()
            .any(|a| a.mime_type.as_deref().is_some_and(|m| m.starts_with("audio/")));

    let audio_peaks = if is_audio_message {
        let local_audio = stored
            .attachments
            .iter()
            .find_map(|a| a.local_path.as_deref())
            .map(Path::new);
        Some(compute_audio_peaks(&stored.guid, local_audio))
    } else {
        None
    };

    let active_reactions = reduce_stored_reactions_with_aliases(&stored.reactions, self_aliases);

    let delivery = if !stored.played_by.is_empty() {
        DeliveryStatus::Played { timestamp_ns: None }
    } else if !stored.read_by.is_empty() {
        DeliveryStatus::Read { timestamp_ns: None }
    } else if !stored.delivered_by.is_empty() {
        DeliveryStatus::Delivered
    } else if is_from_me {
        DeliveryStatus::Sent
    } else {
        DeliveryStatus::Delivered
    };

    let has_subject = stored
        .subject
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    let has_other_content = !stored.attachments.is_empty()
        || balloon.is_some()
        || is_audio_message
        || has_subject
        || stored.unsent;
    let text = stored.text.as_deref().and_then(|raw| {
        if raw.contains('\u{FFFC}') {
            let cleaned = raw.replace('\u{FFFC}', "");
            let trimmed = cleaned.trim();
            if trimmed.is_empty() {
                if has_other_content {
                    None
                } else {
                    Some("Attachment unavailable".to_owned())
                }
            } else {
                Some(trimmed.to_owned())
            }
        } else {
            Some(raw.to_owned())
        }
    });
    let reply_to_guid = stored
        .reply_to_guid
        .as_deref()
        .map(extract_core_guid)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    MessageItem {
        guid: stored.guid.clone(),
        chat_id: stored.chat_id.clone(),
        sender: stored.sender.clone(),
        is_from_me,
        text,
        subject: stored.subject.clone(),
        rich_runs,
        timestamp_ns: stored.timestamp_ns.map(normalize_timestamp_ns),
        verified_pq3: stored.verified.unwrap_or(false),
        reply_to_guid,
        effect: stored.effect_id.as_deref().map(MessageEffect::from_id),
        is_audio_message,
        audio_peaks,
        attachments: stored.attachments.clone(),
        balloon,
        link_preview_image_path: None,
        active_reactions,
        edits: stored.edits.clone(),
        unsent: stored.unsent,
        delivery,
        read_by: stored.read_by.clone(),
    }
}

/// Reduce chronological [`StoredReaction`] events into active per-sender reactions.
pub fn reduce_stored_reactions(
    reactions: &[StoredReaction],
    self_norm: Option<&str>,
) -> Vec<ActiveReaction> {
    let mut aliases = HashSet::new();
    if let Some(h) = self_norm {
        insert_alias(&mut aliases, h);
    }
    reduce_stored_reactions_with_aliases(reactions, &aliases)
}

fn reduce_stored_reactions_with_aliases(
    reactions: &[StoredReaction],
    self_aliases: &HashSet<String>,
) -> Vec<ActiveReaction> {
    let mut active: Vec<ActiveReaction> = Vec::new();
    for sr in reactions {
        let Some(reaction) = parse_reaction_label(&sr.reaction_label) else {
            continue;
        };
        let sender = sr.sender.clone().unwrap_or_default();
        let sender_norm = normalize_handle(&sender);
        let is_from_me = is_handle_in_set(&sender, self_aliases);

        active.retain(|existing| {
            !(normalize_handle(&existing.sender).eq_ignore_ascii_case(&sender_norm)
                && existing.reaction == reaction)
        });
        if !sr.removed {
            active.push(ActiveReaction {
                sender,
                is_from_me,
                reaction,
            });
        }
    }
    active
}

/// Parse `StoredReaction.reaction_label` (both Rust Debug names like `"Heart"` / `Emoji("🔥")`
/// and lowercase CloudKit labels like `"love"`, `"like"`, `"dislike"`, `"laugh"`, `"emphasis"`,
/// `"question"`, `"emoji"`, `"heart"`) back into a [`Reaction`].
pub fn parse_reaction_label(label: &str) -> Option<Reaction> {
    let trimmed = label.trim();
    match trimmed.to_ascii_lowercase().as_str() {
        "heart" | "love" => return Some(Reaction::Heart),
        "like" => return Some(Reaction::Like),
        "dislike" => return Some(Reaction::Dislike),
        "laugh" => return Some(Reaction::Laugh),
        "emphasize" | "emphasis" => return Some(Reaction::Emphasize),
        "question" => return Some(Reaction::Question),
        "sticker" => return Some(Reaction::Sticker),
        "emoji" => return Some(Reaction::Emoji("✨".to_owned())),
        _ => {}
    }
    let inner = trimmed
        .strip_prefix("Emoji(")
        .or_else(|| trimmed.strip_prefix("emoji("))?
        .strip_suffix(')')?;
    let unquoted = inner
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(inner);
    let decoded = unescape_rust_debug_str(unquoted);
    (!decoded.is_empty()).then_some(Reaction::Emoji(decoded))
}

fn unescape_rust_debug_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('u') => {
                if chars.next() == Some('{') {
                    let mut hex = String::new();
                    for hc in chars.by_ref() {
                        if hc == '}' {
                            break;
                        }
                        hex.push(hc);
                    }
                    if let Ok(cp) = u32::from_str_radix(&hex, 16) {
                        if let Some(ch) = char::from_u32(cp) {
                            out.push(ch);
                        }
                    }
                }
            }
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some(other) => out.push(other),
            None => {}
        }
    }
    out
}

/// Sanitize a message GUID for safe attachment filenames (matches `imsg`).
pub fn sanitize_message_id(id: &str) -> String {
    let sanitized: String = id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = sanitized.trim_matches('_');
    if trimmed.is_empty() {
        return "msg".to_owned();
    }
    trimmed[..trimmed.len().min(64)].to_owned()
}

/// Sanitize an untrusted peer attachment filename, stripping directory components and traversal.
pub fn sanitize_filename(name: &str) -> String {
    let Some(base) = name.rsplit(['/', '\\']).find(|seg| !seg.is_empty()) else {
        return "attachment.bin".to_owned();
    };
    let sanitized: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = sanitized.trim_start_matches('.');
    if trimmed.is_empty() || trimmed.chars().all(|c| c == '.' || c == '_') {
        return "attachment.bin".to_owned();
    }
    trimmed[..trimmed.len().min(128)].to_owned()
}

/// Atomically save downloaded attachment bytes inside `att_dir` with mode `0600`
/// and strict path-traversal rejection.
pub fn save_downloaded_attachment(
    att_dir: &Path,
    msg_id: &str,
    idx: usize,
    att_name: &str,
    bytes: &[u8],
) -> io::Result<PathBuf> {
    ensure_dir_0700(att_dir)?;
    let safe_id = sanitize_message_id(msg_id);
    let safe_name = sanitize_filename(att_name);
    let fname = format!("{safe_id}_{idx}_{safe_name}");
    let mut comps = Path::new(&fname).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => {}
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing unsafe attachment filename: {fname:?}"),
            ));
        }
    }
    let out_path = att_dir.join(&fname);
    if out_path.parent() != Some(att_dir) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing attachment write outside target directory: {}",
                out_path.display()
            ),
        ));
    }
    write_atomic_0600(&out_path, bytes)?;
    Ok(out_path)
}

/// Compute 36 normalized (`0.12..=0.98`) audio waveform bars silently without opening any audio sink.
/// Supports in-process WAV PCM16 decoding plus an `ffmpeg` fallback for `.caf` / `.m4a` / `.amr` voice notes.
pub fn compute_audio_peaks(guid: &str, local_path: Option<&Path>) -> Vec<f32> {
    const BARS: usize = 36;
    if let Some(path) = local_path {
        if let Ok(bytes) = std::fs::read(path) {
            if let Some(peaks) = decode_wav_pcm16_peaks(&bytes, BARS) {
                return peaks;
            }
        }
        if let Some(peaks) = decode_ffmpeg_pcm16_rms_peaks(path, BARS) {
            return peaks;
        }
    }
    let mut state: u64 = 0xcbf2_9ce4_8422_2325;
    for b in guid.as_bytes() {
        state ^= u64::from(*b);
        state = state.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let mut peaks = Vec::with_capacity(BARS);
    for i in 0..BARS {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let rand_unit = ((state & 0xFFFF) as f32) / 65535.0;
        let env = (std::f32::consts::PI * (i as f32 + 0.5) / BARS as f32).sin();
        let val = (0.16 + (0.28 + 0.54 * rand_unit) * env).clamp(0.12, 0.96);
        peaks.push(val);
    }
    peaks
}

fn decode_ffmpeg_pcm16_rms_peaks(path: &Path, bars: usize) -> Option<Vec<f32>> {
    if !path.exists() || bars == 0 {
        return None;
    }
    let output = std::process::Command::new("ffmpeg")
        .args(["-v", "error", "-i"])
        .arg(path)
        .args(["-f", "s16le", "-ac", "1", "-ar", "8000", "pipe:1"])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    compute_rms_peaks_from_s16le(&output.stdout, bars)
}

fn compute_rms_peaks_from_s16le(data: &[u8], bars: usize) -> Option<Vec<f32>> {
    let sample_count = data.len() / 2;
    if sample_count < bars || bars == 0 {
        return None;
    }
    let chunk = sample_count / bars;
    let mut raw = Vec::with_capacity(bars);
    let mut max_rms = 0.001f32;
    for b in 0..bars {
        let start = b * chunk * 2;
        let end = if b + 1 == bars {
            data.len() - (data.len() % 2)
        } else {
            ((b + 1) * chunk * 2).min(data.len() - (data.len() % 2))
        };
        let mut sum_sq = 0.0f64;
        let mut n = 0usize;
        for frame in data[start..end].chunks_exact(2) {
            let s = i16::from_le_bytes([frame[0], frame[1]]) as f64 / 32768.0;
            sum_sq += s * s;
            n += 1;
        }
        let rms = if n > 0 {
            (sum_sq / n as f64).sqrt() as f32
        } else {
            0.0
        };
        max_rms = max_rms.max(rms);
        raw.push(rms);
    }
    Some(
        raw.into_iter()
            .map(|v| (0.12 + 0.84 * (v / max_rms)).clamp(0.12, 0.96))
            .collect(),
    )
}

fn decode_wav_pcm16_peaks(bytes: &[u8], bars: usize) -> Option<Vec<f32>> {
    if bytes.len() < 44 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        return None;
    }
    // Locate "data" chunk.
    let mut pos = 12usize;
    let mut data_slice: Option<&[u8]> = None;
    while pos + 8 <= bytes.len() {
        let tag = &bytes[pos..pos + 4];
        let size = u32::from_le_bytes([
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]) as usize;
        pos += 8;
        if tag == b"data" {
            let end = pos.saturating_add(size).min(bytes.len());
            data_slice = Some(&bytes[pos..end]);
            break;
        }
        pos = pos.saturating_add(size + (size & 1));
    }
    let data = data_slice?;
    let sample_count = data.len() / 2;
    if sample_count < bars {
        return None;
    }
    let chunk = sample_count / bars;
    let mut raw = Vec::with_capacity(bars);
    let mut max_peak = 0.001f32;
    for b in 0..bars {
        let start = b * chunk * 2;
        let end = ((b + 1) * chunk * 2).min(data.len() - (data.len() % 2));
        let mut peak = 0.0f32;
        for frame in data[start..end].chunks_exact(2) {
            let s = i16::from_le_bytes([frame[0], frame[1]]) as f32 / 32768.0;
            peak = peak.max(s.abs());
        }
        max_peak = max_peak.max(peak);
        raw.push(peak);
    }
    Some(
        raw.into_iter()
            .map(|v| (0.12 + 0.84 * (v / max_peak)).clamp(0.12, 0.96))
            .collect(),
    )
}

// ---------------------------------------------------------------------------
// Internal imsg session, CloudKit, IDS & setup helpers
// ---------------------------------------------------------------------------

/// Decode persisted CloudKit balloon metadata (`URLBalloonProvider` `LPLinkMetadata`,
/// polls, Find My, etc.) or fall back to extracting a clickable URL card from plain text.
fn decode_stored_balloon(stored: &StoredMessage) -> Option<ParsedBalloon> {
    if let Some(bundle_id) = stored.balloon_bundle_id.as_deref() {
        let payload = stored
            .balloon_payload_b64
            .as_deref()
            .and_then(decode_b64_bytes)
            .unwrap_or_default();
        if !payload.is_empty() {
            let bp = imsg::message_ops::BalloonPayload {
                app: imsg::message_ops::ExtensionApp {
                    name: String::new(),
                    adam_id: None,
                    bundle_id: bundle_id.to_string(),
                },
                text: stored.text.clone().unwrap_or_default(),
                xml: None,
                participants: Vec::new(),
                sender_guid: None,
                group_name: None,
                balloon_part: Some(payload),
            };
            if let Ok(parsed) = classify_balloon(&bp) {
                if !matches!(parsed, ParsedBalloon::Unknown(_)) {
                    return Some(parsed);
                }
            }
        }
    }
    if let Some(text) = stored.text.as_deref() {
        if let Some(url) = extract_first_http_url(text) {
            let site_name = url
                .split("://")
                .nth(1)
                .and_then(|rest| rest.split('/').next())
                .map(|host| host.strip_prefix("www.").unwrap_or(host).to_string());
            return Some(ParsedBalloon::UrlPreview(UrlPreviewPayload {
                url: url.clone(),
                original_url: None,
                title: Some(url),
                summary: None,
                site_name,
                image_data: None,
                participants: Vec::new(),
                group_id: None,
                group_name: None,
            }));
        }
    }
    None
}

fn extract_first_http_url(text: &str) -> Option<String> {
    for tok in text.split_whitespace() {
        let clean = tok.trim_matches(|c: char| matches!(c, '(' | ')' | '<' | '>' | '"' | '\'' | ',' | ';'));
        if clean.starts_with("https://") || clean.starts_with("http://") {
            if clean.len() > 10 {
                return Some(clean.to_string());
            }
        }
    }
    None
}

fn decode_b64_bytes(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity((input.len() * 3) / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

/// Cache an embedded `LPLinkMetadata` hero thumbnail from `ParsedBalloon::UrlPreview`
/// under `$state_dir/attachments/lp_<msg_guid>.<ext>` (`0600`), converting HEIC -> PNG if needed.
pub fn cache_link_preview_image(
    att_dir: &Path,
    msg_guid: &str,
    balloon: &ParsedBalloon,
) -> Option<PathBuf> {
    let ParsedBalloon::UrlPreview(u) = balloon else {
        return None;
    };
    let safe_guid = sanitize_message_id(msg_guid);
    for ext in ["png", "jpg", "webp", "gif"] {
        let existing = att_dir.join(format!("lp_{safe_guid}.{ext}"));
        if existing.exists() {
            return Some(existing);
        }
    }
    let bytes = u.image_data.as_deref()?;
    if bytes.len() < 16 || bytes.len() > 10 * 1024 * 1024 {
        return None;
    }
    ensure_dir_0700(att_dir).ok()?;
    let ext = detect_image_ext(bytes, "jpg");
    let out_path = att_dir.join(format!("lp_{safe_guid}.{ext}"));
    write_atomic_0600(&out_path, bytes).ok()?;
    Some(maybe_convert_heic_to_png(&out_path, None, bytes))
}

fn is_video_path_or_mime(path: &Path, mime_opt: Option<&str>) -> bool {
    if mime_opt.is_some_and(|m| m.to_ascii_lowercase().starts_with("video/")) {
        return true;
    }
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "mov" | "mp4" | "m4v" | "webm"
            )
        })
}

fn video_thumb_path(video_path: &Path) -> PathBuf {
    let mut os = video_path.as_os_str().to_os_string();
    os.push(".thumb.png");
    PathBuf::from(os)
}

fn maybe_generate_video_thumbnail(video_path: &Path, mime_opt: Option<&str>) -> Option<PathBuf> {
    if !is_video_path_or_mime(video_path, mime_opt) || !video_path.exists() {
        return None;
    }
    let thumb_path = video_thumb_path(video_path);
    if thumb_path.exists() {
        return Some(thumb_path);
    }
    let ok = std::process::Command::new("ffmpeg")
        .args(["-y", "-loglevel", "error", "-i"])
        .arg(video_path)
        .args(["-vframes", "1", "-vf", "scale='min(960,iw):-2':flags=lanczos"])
        .arg(&thumb_path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success() && thumb_path.exists());
    if ok {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = std::fs::set_permissions(&thumb_path, std::fs::Permissions::from_mode(0o600));
        }
        Some(thumb_path)
    } else {
        None
    }
}

fn reconstruct_attachment_xml(att: &StoredAttachment) -> Option<AttachmentXml> {
    let mmcs_url = att.mmcs_url.as_deref()?.trim();
    if mmcs_url.is_empty() || mmcs_url.starts_with("cloudkit:") {
        return None;
    }
    let mmcs_owner = att.mmcs_owner.as_deref().unwrap_or("").to_owned();
    let sig_hex = att.mmcs_signature_hex.as_deref()?;
    let key_hex = att.decryption_key_hex.as_deref()?;
    let signature = hex_decode(sig_hex)?;
    let key_vec = hex_decode(key_hex)?;
    let decryption_key: [u8; 32] = key_vec.try_into().ok()?;
    Some(AttachmentXml {
        name: att
            .filename
            .clone()
            .unwrap_or_else(|| att.guid.clone()),
        mmcs_url: mmcs_url.to_owned(),
        mmcs_owner,
        signature,
        decryption_key,
        file_size: att.size.unwrap_or(0),
        uti_type: att.uti.clone(),
        mime_type: att.mime_type.clone(),
        width: None,
        height: None,
        is_inline: false,
        audio_transcription: None,
        iris: None,
        genmoji: None,
        sticker: None,
    })
}

pub(crate) fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Append a secret-free wire decode diagnostic (command code, sorted top-level plist key names,
/// and error summary — never message text or handles) to `<state_dir>/wire_errors.log` (`0600`).
pub(crate) fn append_redacted_wire_error(
    state_dir: &Path,
    command: i64,
    outer_keys: &[String],
    error: &str,
) {
    let path = state_dir.join("wire_errors.log");
    const MAX_LOG_BYTES: u64 = 256 * 1024;
    let truncate = std::fs::metadata(&path)
        .map(|m| m.len() >= MAX_LOG_BYTES)
        .unwrap_or(false);
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true);
    if truncate {
        opts.truncate(true);
    } else {
        opts.append(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    if let Ok(mut file) = opts.open(&path) {
        use std::io::Write as _;
        let keys = outer_keys.join(",");
        let safe_err: String = error
            .chars()
            .take(240)
            .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
            .collect();
        let _ = writeln!(
            file,
            "[{}] cmd={} keys=[{}] err={}",
            now_unix_secs(),
            command,
            keys,
            safe_err
        );
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(crate) fn now_unix_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// Convert Apple Cocoa epoch nanoseconds (since 2001-01-01) to Unix epoch nanoseconds if needed.
pub(crate) fn normalize_timestamp_ns(ts: u64) -> u64 {
    // Timestamps below 2017-07-14 in Unix ns (~1.5e18) are Apple Cocoa ns (~0.0..1.0e18).
    if ts > 0 && ts < 1_500_000_000_000_000_000 {
        ts.saturating_add(APPLE_EPOCH_OFFSET_SECS.saturating_mul(1_000_000_000))
    } else {
        ts
    }
}

fn days_remaining(not_after: u64, now_s: u64) -> i64 {
    (not_after as i64 - now_s as i64) / 86_400
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(input: &str) -> Option<Vec<u8>> {
    let trimmed = input.trim();
    if trimmed.len() % 2 != 0 {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let nibble = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    };
    for pair in bytes.chunks_exact(2) {
        let hi = nibble(pair[0])?;
        let lo = nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

pub(crate) fn base64_encode_standard(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 { u32::from(chunk[1]) } else { 0 };
        let b2 = if chunk.len() > 2 { u32::from(chunk[2]) } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn base64_decode_standard(input: &str) -> ImsgResult<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u32;
    for b in input.bytes() {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => {
                return Err(IMessageError::Crypto(format!(
                    "invalid base64 byte 0x{b:02x}"
                )));
            }
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

fn random_32_bytes() -> [u8; 32] {
    let mut out = [0u8; 32];
    #[cfg(unix)]
    {
        use std::io::Read as _;
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            if f.read_exact(&mut out).is_ok() {
                return out;
            }
        }
    }
    let (a, _) = random_uuid();
    let (b, _) = random_uuid();
    out[..16].copy_from_slice(&a);
    out[16..].copy_from_slice(&b);
    out
}

fn random_positive_i32() -> i32 {
    let (b, _) = random_uuid();
    (i32::from_be_bytes([b[0], b[1], b[2], b[3]]) & 0x7fff_ffff).max(1)
}

fn load_imsg_config(dir: &Path) -> ImsgConfig {
    std::fs::read_to_string(dir.join("config.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_imsg_config(dir: &Path, cfg: &ImsgConfig) -> ImsgResult<()> {
    let body = serde_json::to_string_pretty(cfg)
        .map_err(|e| IMessageError::Storage(format!("encode config.json: {e}")))?;
    write_atomic_0600(&dir.join("config.json"), body.as_bytes())
        .map_err(|e| IMessageError::Storage(format!("write config.json: {e}")))
}

fn load_deleted_chats(dir: &Path) -> HashSet<String> {
    std::fs::read_to_string(dir.join(DELETED_CHATS_FILENAME))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_deleted_chats(dir: &Path, deleted: &HashSet<String>) -> io::Result<()> {
    let body = serde_json::to_string_pretty(deleted)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    write_atomic_0600(&dir.join(DELETED_CHATS_FILENAME), body.as_bytes())
}

pub(crate) fn resolve_handle_opt(dir: &Path) -> Option<String> {
    if let Ok(h) = std::env::var("IMSG_HANDLE") {
        let trimmed = h.trim();
        if !trimmed.is_empty() {
            return Some(normalize_handle(trimmed));
        }
    }
    load_imsg_config(dir)
        .default_handle
        .filter(|h| !h.trim().is_empty())
        .map(|h| normalize_handle(&h))
}

pub(crate) fn has_courier_credentials(dir: &Path) -> bool {
    let has_push = dir.join("push_identity.json").exists()
        || (dir.join("push_cert.der").exists() && dir.join("push_key.der").exists());
    has_push
        && dir.join("ids_cert.der").exists()
        && dir.join("ids_key.der").exists()
        && dir.join("msg_ec.der").exists()
        && dir.join("msg_rsa.der").exists()
}

fn determine_setup_step(dir: &Path, doctor: &DoctorReport) -> SetupStep {
    if !doctor.adi_provisioned {
        return SetupStep::WelcomeProvision;
    }
    match load_client(dir) {
        Ok(client) => match client.login_session() {
            Some(session) if session.needs_2fa => SetupStep::TwoFactorCode {
                email: load_imsg_config(dir).apple_id_email.unwrap_or_default(),
                error: None,
            },
            Some(_) => {
                let mut candidates = Vec::new();
                if let Some(h) = resolve_handle_opt(dir) {
                    candidates.push(h);
                } else if let Some(email) = load_imsg_config(dir).apple_id_email {
                    candidates.push(normalize_handle(&email));
                }
                SetupStep::SelectHandleAndRegister {
                    candidate_handles: candidates,
                    error: None,
                }
            }
            None => SetupStep::AppleIdCredentials {
                adi_ready: true,
                sep_detected: doctor.sep_available,
                error: None,
            },
        },
        Err(_) => SetupStep::AppleIdCredentials {
            adi_ready: true,
            sep_detected: doctor.sep_available,
            error: None,
        },
    }
}

fn canonical_participants(recipients: &[String], self_handle: &str) -> Vec<String> {
    let mut parts: Vec<String> = recipients.to_vec();
    parts.sort();
    parts.dedup();
    parts.retain(|p| !p.eq_ignore_ascii_case(self_handle));
    parts.push(self_handle.to_owned());
    parts
}

fn insert_alias(set: &mut HashSet<String>, raw: &str) {
    let norm = normalize_handle(raw);
    if !norm.is_empty() {
        set.insert(norm);
    }
}

pub(crate) fn load_self_aliases(dir: &Path, self_handle: Option<&str>) -> HashSet<String> {
    let mut aliases = HashSet::new();
    let cfg = load_imsg_config(dir);
    for h in &cfg.confirmed_handles {
        insert_alias(&mut aliases, h);
    }
    if let Some(h) = cfg.default_handle.as_deref() {
        insert_alias(&mut aliases, h);
    }
    if let Some(email) = cfg.apple_id_email.as_deref() {
        insert_alias(&mut aliases, email);
    }
    if let Some(h) = self_handle {
        insert_alias(&mut aliases, h);
    }
    aliases
}

/// Check if `uri` matches any handle in `aliases` (exact, normalized case-insensitive,
/// or unambiguous last-10-digit phone suffix).
pub fn is_handle_in_set(uri: &str, aliases: &HashSet<String>) -> bool {
    let trimmed = uri.trim();
    if trimmed.is_empty() || aliases.is_empty() {
        return false;
    }
    let norm = normalize_handle(trimmed);
    if aliases
        .iter()
        .any(|a| a.eq_ignore_ascii_case(trimmed) || normalize_handle(a).eq_ignore_ascii_case(&norm))
    {
        return true;
    }
    let raw = norm.strip_prefix("tel:").unwrap_or(&norm);
    if !raw.contains('@') {
        let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
        if digits.len() >= 9 {
            let suffix = &digits[digits.len().saturating_sub(10)..];
            for alias in aliases {
                let ar = alias.strip_prefix("tel:").unwrap_or(alias);
                if ar.contains('@') {
                    continue;
                }
                let ad: String = ar.chars().filter(|c| c.is_ascii_digit()).collect();
                if ad.len() >= 9 && &ad[ad.len().saturating_sub(10)..] == suffix {
                    return true;
                }
            }
        }
    }
    false
}

fn phones_match_suffix(a: &str, b: &str) -> bool {
    let ar = a.strip_prefix("tel:").unwrap_or(a);
    let br = b.strip_prefix("tel:").unwrap_or(b);
    if ar.contains('@') || br.contains('@') {
        return false;
    }
    let ad: String = ar.chars().filter(|c| c.is_ascii_digit()).collect();
    let bd: String = br.chars().filter(|c| c.is_ascii_digit()).collect();
    ad.len() >= 9
        && bd.len() >= 9
        && ad[ad.len().saturating_sub(10)..] == bd[bd.len().saturating_sub(10)..]
}

/// Resolve an incoming APNs message/balloon/typing event's `chat_id` while stripping ALL
/// self aliases and unifying against existing CloudKit conversations in `store`.
pub fn resolve_incoming_chat_id_for_store(
    store: &LocalStore,
    group_id: &str,
    participants: &[String],
    sender: &str,
    target_uri: Option<&str>,
    self_aliases: &HashSet<String>,
) -> String {
    let mut non_self: Vec<String> = Vec::new();
    for p in participants {
        let t = p.trim();
        if t.is_empty() || is_handle_in_set(t, self_aliases) {
            continue;
        }
        let norm = normalize_cloud_handle(t);
        if !norm.is_empty() && !non_self.iter().any(|x| x.eq_ignore_ascii_case(&norm)) {
            non_self.push(norm);
        }
    }
    if non_self.is_empty() {
        if !sender.trim().is_empty() && !is_handle_in_set(sender, self_aliases) {
            let norm = normalize_cloud_handle(sender);
            if !norm.is_empty() {
                non_self.push(norm);
            }
        } else if let Some(target) = target_uri {
            if !target.trim().is_empty() && !is_handle_in_set(target, self_aliases) {
                let norm = normalize_cloud_handle(target);
                if !norm.is_empty() {
                    non_self.push(norm);
                }
            }
        }
    }

    // Group chat (>1 non-self participant): unify against existing CloudKit / local group threads.
    if non_self.len() > 1 {
        if !group_id.trim().is_empty() {
            if let Some(conv) = store
                .conversations()
                .into_iter()
                .find(|c| c.id.eq_ignore_ascii_case(group_id.trim()))
            {
                return conv.id.clone();
            }
        }
        let mut wanted_sorted: Vec<String> = non_self.iter().map(|s| s.to_ascii_lowercase()).collect();
        wanted_sorted.sort();
        wanted_sorted.dedup();
        for conv in store.conversations() {
            let mut conv_non_self: Vec<String> = conv
                .participants
                .iter()
                .filter(|p| !p.trim().is_empty() && !is_handle_in_set(p, self_aliases))
                .map(|p| normalize_cloud_handle(p).to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
            conv_non_self.sort();
            conv_non_self.dedup();
            if conv_non_self.len() > 1 && conv_non_self == wanted_sorted {
                return conv.id.clone();
            }
        }
        if !group_id.trim().is_empty() {
            return group_id.trim().to_owned();
        }
        return LocalStore::thread_key(&non_self);
    }

    // 1:1 chat: normalize peer handle to match CloudKit `normalize_cloud_handle` and existing convs.
    let peer = non_self
        .into_iter()
        .next()
        .unwrap_or_else(|| normalize_cloud_handle(sender));
    if !peer.is_empty() {
        if let Some(conv) = store.conversations().into_iter().find(|c| {
            let is_1to1 = c
                .participants
                .iter()
                .filter(|p| !p.trim().is_empty() && !is_handle_in_set(p, self_aliases))
                .count()
                <= 1;
            is_1to1
                && (c.id.eq_ignore_ascii_case(&peer)
                    || normalize_cloud_handle(&c.id).eq_ignore_ascii_case(&peer)
                    || phones_match_suffix(&c.id, &peer))
        }) {
            return conv.id.clone();
        }
        return peer;
    }
    sender.to_owned()
}

fn classify_reachability(devices: &[StoredPeerDevice]) -> ReachabilityState {
    if devices.is_empty() {
        return ReachabilityState::Unregistered;
    }
    let mut merged = StoredCapabilities::default();
    let mut any_tetra = false;
    let mut any_ngm = false;
    for d in devices {
        any_tetra |= d.supports_tetra;
        any_ngm |= d.supports_ngm;
        merged.ngm_version = merged.ngm_version.max(d.capabilities.ngm_version);
        merged.ec_version = merged.ec_version.max(d.capabilities.ec_version);
        merged.kt_version = merged.kt_version.max(d.capabilities.kt_version);
        merged.supports_ack_v1 |= d.capabilities.supports_ack_v1;
        merged.supports_emoji_tapbacks |= d.capabilities.supports_emoji_tapbacks;
        merged.supports_typing |= d.capabilities.supports_typing;
        merged.supports_certified_delivery |= d.capabilities.supports_certified_delivery;
        merged.supports_media_v2 |= d.capabilities.supports_media_v2;
        merged.supports_balloons |= d.capabilities.supports_balloons;
        merged.supports_send_later |= d.capabilities.supports_send_later;
    }
    if any_tetra {
        ReachabilityState::ReachablePq3 {
            device_count: devices.len(),
            capabilities: merged,
        }
    } else {
        ReachabilityState::ReachableClassical {
            device_count: devices.len(),
            is_ngm: any_ngm,
            capabilities: merged,
        }
    }
}

fn guess_file_types(path: &Path) -> (Option<&'static str>, Option<&'static str>) {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("png") => (Some("public.png"), Some("image/png")),
        Some("jpg" | "jpeg") => (Some("public.jpeg"), Some("image/jpeg")),
        Some("heic" | "heif") => (Some("public.heic"), Some("image/heic")),
        Some("gif") => (Some("com.compuserve.gif"), Some("image/gif")),
        Some("webp") => (Some("org.webmproject.webp"), Some("image/webp")),
        Some("pdf") => (Some("com.adobe.pdf"), Some("application/pdf")),
        Some("caf") => (Some("com.apple.coreaudio-format"), Some("audio/x-caf")),
        Some("m4a") => (Some("public.mpeg-4-audio"), Some("audio/mp4")),
        Some("wav") => (Some("com.microsoft.waveform-audio"), Some("audio/wav")),
        Some("txt") => (Some("public.plain-text"), Some("text/plain")),
        _ => (Some("public.data"), Some("application/octet-stream")),
    }
}

fn build_mmcs_config(dir: &Path) -> MmcsConfig {
    let client_info = device_identity(dir)
        .map(|(h, _)| h.server_friendly_description)
        .unwrap_or_else(|_| DeviceHeaders::generate().server_friendly_description);
    MmcsConfig {
        mme_client_info: client_info,
        user_agent: format!("IMTransferAgent/1000 {}", device_ua()),
        mini_ua: device_ua(),
        allow_insecure_http: false,
    }
}

fn load_json(p: &Path) -> ImsgResult<serde_json::Value> {
    let raw = std::fs::read_to_string(p)
        .map_err(|e| IMessageError::Storage(format!("read {}: {e}", p.display())))?;
    serde_json::from_str(&raw)
        .map_err(|e| IMessageError::Storage(format!("parse {}: {e}", p.display())))
}

fn save_json_0600(p: &Path, v: &serde_json::Value) -> ImsgResult<()> {
    let body = serde_json::to_string_pretty(v)
        .map_err(|e| IMessageError::Storage(format!("encode {}: {e}", p.display())))?;
    write_atomic_0600(p, body.as_bytes())
        .map_err(|e| IMessageError::Storage(format!("write {}: {e}", p.display())))
}

fn client_state_path(dir: &Path) -> PathBuf {
    dir.join("client.json")
}

fn load_client(dir: &Path) -> ImsgResult<Client> {
    let mut client = Client::new();
    let path = client_state_path(dir);
    if client.load_state(&path)? {
        return Ok(client);
    }
    let legacy = dir.join("gsa.json");
    if legacy.exists() {
        let v = load_json(&legacy)?;
        let wrapped = json!({ "login": v, "cloudkit": serde_json::Value::Null });
        save_json_0600(&path, &wrapped)?;
        client.load_state(&path)?;
        return Ok(client);
    }
    Err(IMessageError::Auth("no Apple ID session".into()))
}

fn device_identity(dir: &Path) -> ImsgResult<(DeviceHeaders, String)> {
    let p = dir.join("device.json");
    if p.exists() {
        let v = load_json(&p)?;
        let get = |k: &str| {
            v[k].as_str()
                .map(str::to_owned)
                .ok_or_else(|| IMessageError::Storage(format!("device.json missing {k}")))
        };
        Ok((
            DeviceHeaders {
                unique_device_id: get("unique_device_id")?,
                server_friendly_description: get("server_friendly_description")?,
                local_user_uuid: get("local_user_uuid")?,
            },
            get("adi_identifier")?,
        ))
    } else {
        let dh = DeviceHeaders::generate();
        let b = random_32_bytes();
        let adi_identifier = hex_encode(&b[..8]);
        save_json_0600(
            &p,
            &json!({
                "unique_device_id": dh.unique_device_id,
                "server_friendly_description": dh.server_friendly_description,
                "local_user_uuid": dh.local_user_uuid,
                "adi_identifier": adi_identifier,
            }),
        )?;
        Ok((dh, adi_identifier))
    }
}

fn anisette(dir: &Path, adi_identifier: &str) -> ImsgResult<Box<dyn AnisetteProvider>> {
    if let Ok(mac) = MacAnisetteProvider::from_env() {
        return Ok(Box::new(mac));
    }
    let dh = load_json(&dir.join("device.json"))?;
    let config = AnisetteConfig {
        adi_identifier: adi_identifier.into(),
        ds_id: -2,
        routing_info: std::env::var("IMSG_RINFO")
            .unwrap_or_else(|_| dh["rinfo"].as_str().unwrap_or("").into()),
        local_user_uuid: dh["local_user_uuid"].as_str().unwrap_or("").into(),
        device_id: dh["unique_device_id"].as_str().unwrap_or("").into(),
        serial_number: local_hardware_serial().unwrap_or_default(),
        timezone: "UTC".into(),
        locale: "en_US".into(),
        client_info: dh["server_friendly_description"]
            .as_str()
            .unwrap_or("")
            .into(),
    };
    let state_path = dir.join("direct-state.json");
    let provider = DirectAnisette::load_state(&state_path, config)?.ok_or_else(|| {
        IMessageError::Auth(format!(
            "no direct anisette state at {}",
            state_path.display()
        ))
    })?;
    Ok(Box::new(provider))
}

fn provision_adi(dir: &Path) -> ImsgResult<()> {
    let state_path = dir.join("direct-state.json");
    if state_path.exists() && dir.join("device.json").exists() {
        return Ok(());
    }
    let (headers, adi_identifier) = device_identity(dir)?;
    let provisioned = provision_direct(-2, &headers)?;
    let dh = load_json(&dir.join("device.json"))?;
    let config = AnisetteConfig {
        adi_identifier,
        ds_id: -2,
        routing_info: dh["rinfo"].as_str().unwrap_or("").into(),
        local_user_uuid: dh["local_user_uuid"].as_str().unwrap_or("").into(),
        device_id: dh["unique_device_id"].as_str().unwrap_or("").into(),
        serial_number: local_hardware_serial().unwrap_or_default(),
        timezone: "UTC".into(),
        locale: "en_US".into(),
        client_info: dh["server_friendly_description"]
            .as_str()
            .unwrap_or("")
            .into(),
    };
    let provider = DirectAnisette::new(config, provisioned);
    provider.save_state(&state_path)?;
    Ok(())
}

fn is_gsa_env_mismatch(err: &IMessageError) -> bool {
    matches!(err, IMessageError::Auth(msg) if msg.contains("ec=-29004"))
}

fn login_with_reprovision_retry(
    dir: &Path,
    email: &str,
    password: &str,
) -> ImsgResult<(
    Client,
    AuthOutcome,
    DeviceHeaders,
    Box<dyn AnisetteProvider>,
)> {
    const MAX_ATTEMPTS: usize = 5;
    let using_external_anisette = MacAnisetteProvider::from_env().is_ok();
    for attempt in 1..=MAX_ATTEMPTS {
        let (headers, adi_identifier) = device_identity(dir)?;
        let mut ani = anisette(dir, &adi_identifier)?;
        let mut client = Client::new();
        match client.login(email, password, &mut *ani) {
            Ok(outcome) => return Ok((client, outcome, headers, ani)),
            Err(e)
                if !using_external_anisette
                    && is_gsa_env_mismatch(&e)
                    && attempt < MAX_ATTEMPTS =>
            {
                log::info!(
                    "GSA rejected provisioned identity with ec=-29004 (attempt {attempt}/{MAX_ATTEMPTS}); reprovisioning..."
                );
                let _ = std::fs::remove_file(dir.join("direct-state.json"));
                let _ = std::fs::remove_file(dir.join("device.json"));
                provision_adi(dir)?;
            }
            Err(e) => return Err(e),
        }
    }
    unreachable!("loop always returns on final attempt")
}

fn ensure_ids_auth_cert(dir: &Path, store: &mut LocalStore) -> ImsgResult<()> {
    let auth_path = dir.join("ids_auth.json");
    if let Ok(Some(existing)) = IdsAuthMaterial::load_json(&auth_path) {
        if let Ok((_, na)) = existing.validity_unix() {
            if na > now_unix_secs() + 86_400 {
                return Ok(());
            }
        } else {
            return Ok(());
        }
    }
    let mut client = load_client(dir)?;
    if client.cloudkit_session().is_none() {
        let email = load_imsg_config(dir)
            .apple_id_email
            .ok_or_else(|| IMessageError::Auth("missing Apple ID email".into()))?;
        let (headers, adi_identifier) = device_identity(dir)?;
        let mut ani = anisette(dir, &adi_identifier)?;
        client.mme_login(&email, &headers.unique_device_id, &mut *ani)?;
        client.save_state(&client_state_path(dir))?;
    }
    let bag = client.ensure_ids_bag()?.clone();
    store.set_ids_bag(bag);
    let _ = store.save();
    let reg_key = IdsRegistrationRsaKeyPair::generate()?;
    let auth_cert_der = client.authenticate_ds(&reg_key)?;
    let mat = IdsAuthMaterial {
        reg_key,
        auth_cert_der,
    };
    mat.save_json(&auth_path)?;
    Ok(())
}

fn ensure_push_identity(dir: &Path) -> ImsgResult<()> {
    let out = dir.join("push_identity.json");
    if let Ok(Some(existing)) = PushIdentity::load_json(&out) {
        if !existing.token.is_empty() {
            if let Ok((_, na)) = cert_validity_unix(&existing.cert_der) {
                if na > now_unix_secs() + 86_400 {
                    return Ok(());
                }
            }
        }
    }
    let use_aurora = AuroraBaaClient::default_socket().is_available()
        && std::env::var("IMSG_ALBERT_FAIRPLAY_KEY_B64")
            .map(|v| v.trim().is_empty())
            .unwrap_or(true);
    let push = if use_aurora {
        obtain_push_identity_aurora_sep(None)?
    } else {
        obtain_push_identity()?
    };
    push.save_json(&out)?;
    Ok(())
}

fn build_baa_signer(
    baa_url: Option<&str>,
    baa_cmd: Option<&str>,
) -> ImsgResult<Option<Box<dyn BaaSigner>>> {
    match (baa_url, baa_cmd) {
        (Some(_), Some(_)) => Err(IMessageError::Auth(
            "specify either BAA URL or BAA command, not both".into(),
        )),
        (Some(url), None) => Ok(Some(Box::new(RemoteBaaSigner::http(url, None)))),
        (None, Some(cmd)) => Ok(Some(Box::new(RemoteBaaSigner::from_command_line(cmd)?))),
        (None, None) => {
            let aurora = AuroraBaaClient::default_socket();
            if aurora.is_available() {
                Ok(Some(Box::new(RemoteBaaSigner::aurora_socket(
                    aurora.socket_path().to_path_buf(),
                ))))
            } else {
                Ok(None)
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn register_all_ids_handles(
    dir: &Path,
    fallback_handle: Option<&str>,
    preferred_default: Option<&str>,
    baa_url: Option<&str>,
    baa_cmd: Option<&str>,
    force_reregister: bool,
    store: &mut LocalStore,
) -> ImsgResult<MultiHandleRegistration> {
    let ids_cert_path = dir.join("ids_cert.der");
    let ngm_path = dir.join("ngm_identity.json");

    // Protect Apple's ~10/serial cap during automatic setup if a valid cert already exists.
    if !force_reregister && ids_cert_path.exists() && ngm_path.exists() {
        if let Ok(existing) = std::fs::read(&ids_cert_path) {
            if let Ok((_, na)) = cert_validity_unix(&existing) {
                if na > now_unix_secs() + 3600 {
                    let mut uris = load_imsg_config(dir).confirmed_handles;
                    if let Some(fb) = fallback_handle.map(normalize_handle).filter(|s| !s.is_empty()) {
                        if !uris.iter().any(|u| u.eq_ignore_ascii_case(&fb)) {
                            uris.push(fb);
                        }
                    }
                    let default_handle = preferred_default
                        .map(normalize_handle)
                        .filter(|s| !s.is_empty())
                        .or_else(|| uris.iter().find(|u| u.starts_with("tel:")).cloned())
                        .or_else(|| uris.first().cloned())
                        .unwrap_or_default();
                    let mut service_certs = store.service_certs().clone();
                    if service_certs.is_empty() {
                        service_certs = load_imsg_config(dir).service_certs;
                    }
                    service_certs
                        .entry(MADRID_SERVICE.to_owned())
                        .or_insert_with(|| existing.clone());
                    return Ok(MultiHandleRegistration {
                        registered_uris: uris,
                        default_handle,
                        cert_der: existing,
                        service_certs,
                    });
                }
            }
        }
    }

    let client = load_client(dir)?;
    let dsid = client
        .login_session()
        .map(|l| l.dsid.clone())
        .ok_or_else(|| IMessageError::Auth("missing login session".into()))?;
    let user_id = format!("D:{dsid}");

    let auth = IdsAuthMaterial::load_json(&dir.join("ids_auth.json"))?
        .ok_or_else(|| IMessageError::Auth("missing ids_auth.json".into()))?;
    let push = PushIdentity::load_json(&dir.join("push_identity.json"))?
        .ok_or_else(|| IMessageError::Apns("missing push_identity.json".into()))?;
    if push.token.is_empty() {
        return Err(IMessageError::Apns(
            "push_identity.json has an empty push token".into(),
        ));
    }

    let msg_ec_path = dir.join("msg_ec.der");
    let msg_rsa_path = dir.join("msg_rsa.der");
    let msg_id = if msg_ec_path.exists() && msg_rsa_path.exists() {
        IdsMessageIdentity::from_der(
            &std::fs::read(&msg_ec_path)?,
            &std::fs::read(&msg_rsa_path)?,
        )?
    } else {
        let fresh = IdsMessageIdentity::generate()?;
        write_atomic_0600(&msg_ec_path, fresh.signing_pkcs8())
            .map_err(|e| IMessageError::Storage(format!("write msg_ec.der: {e}")))?;
        write_atomic_0600(&msg_rsa_path, &fresh.encryption_pkcs1())
            .map_err(|e| IMessageError::Storage(format!("write msg_rsa.der: {e}")))?;
        fresh
    };

    let ngm = match NgmIdentity::load_json(&ngm_path)? {
        Some(existing) => existing,
        None => {
            let fresh = NgmIdentity::generate()?;
            fresh.save_json(&ngm_path)?;
            fresh
        }
    };
    ngm.save_json(&ngm_path)?;

    let baa_signer = build_baa_signer(baa_url, baa_cmd)?;
    if let Some(ref signer) = baa_signer {
        let _ = signer.baa_cert_chain()?;
        let _ = signer.sign_ecdsa_sha256(b"imsg-baa-preflight")?;
    }

    let mut nac = PureRustNacProvider::new();
    let vd_b64 = nac.generate_validation_data()?;
    let vd = base64_decode_standard(vd_b64.trim())?;

    let mut fallbacks = Vec::new();
    if let Some(fb) = fallback_handle.map(normalize_handle).filter(|s| !s.is_empty()) {
        fallbacks.push(fb);
    }

    let reg = register_all_handles(
        &client,
        &user_id,
        &auth,
        &push,
        &msg_id,
        &ngm,
        &vd,
        baa_signer.as_deref(),
        &fallbacks,
        preferred_default,
        None,
    )?;

    write_atomic_0600(&ids_cert_path, &reg.cert_der)
        .map_err(|e| IMessageError::Storage(format!("write ids_cert.der: {e}")))?;
    write_atomic_0600(&dir.join("ids_key.der"), auth.reg_key.pkcs1_der())
        .map_err(|e| IMessageError::Storage(format!("write ids_key.der: {e}")))?;

    let now_s = now_unix_secs();
    let renew_at_s = cert_validity_unix(&reg.cert_der)
        .ok()
        .map(|(_, na)| na.saturating_sub(7 * 86_400).max(now_s + 3600))
        .unwrap_or(now_s + 30 * 86_400);
    store.set_registration_schedule(now_s, renew_at_s);
    store.set_cert_der(reg.cert_der.clone());
    if !reg.service_certs.is_empty() {
        store.set_service_certs(reg.service_certs.clone());
    }
    let _ = store.save();
    Ok(reg)
}

// ---------------------------------------------------------------------------
// Background iCloud Contacts (CardDAV) & CloudKit/Media/Nicknames workers
// ---------------------------------------------------------------------------

fn run_carddav_sync_task(
    state_dir: &Path,
    apple_id_email: Option<&str>,
) -> ImsgResult<(HashMap<String, ContactEntry>, usize)> {
    let (mut client, mut ani, mut mme_token) = ensure_mme_client(state_dir)?;
    let (headers, _) = device_identity(state_dir)?;

    let mut contacts_url = client
        .cloudkit_session()
        .and_then(|ck| ck.contacts_url.clone())
        .filter(|u| !u.trim().is_empty());
    if contacts_url.is_none() {
        let bundle = client.fetch_and_cache_account_settings(&mut *ani)?;
        contacts_url = bundle.contacts_url();
        let _ = client.save_state(&client_state_path(state_dir));
    }
    let mut base_url = contacts_url.ok_or_else(|| {
        IMessageError::Auth("iCloud account settings missing CardDAV contacts URL".into())
    })?;
    let mut dsid = client
        .cloudkit_session()
        .map(|ck| ck.dsid.clone())
        .ok_or_else(|| IMessageError::Auth("missing iCloud DSID".into()))?;

    let mut tmp_contacts = ContactsStore::empty(state_dir);
    let prev_token = tmp_contacts.load_carddav_sync_token();
    let carddav = CardDavClient::new();

    let ani_data = ani.get_data()?;
    let sync_res = match carddav.sync_vcards(
        &base_url,
        &dsid,
        &mme_token,
        &ani_data,
        prev_token.as_deref(),
    ) {
        Ok(res) => res,
        Err(IMessageError::Auth(ref msg)) if msg.contains("401") || msg.contains("403") => {
            // Retry once after refreshing MME delegate token via `mme_login`.
            let email = apple_id_email
                .map(str::to_owned)
                .or_else(|| load_imsg_config(state_dir).apple_id_email)
                .ok_or_else(|| IMessageError::Auth("missing Apple ID email for CardDAV retry".into()))?;
            let ck_sess = client.mme_login(&email, &headers.unique_device_id, &mut *ani)?;
            mme_token = ck_sess.mme_auth_token.clone();
            dsid = ck_sess.dsid.clone();
            if let Ok(bundle) = client.fetch_and_cache_account_settings(&mut *ani) {
                if let Some(u) = bundle.contacts_url() {
                    base_url = u;
                }
            }
            let _ = client.save_state(&client_state_path(state_dir));
            let retry_ani = ani.get_data()?;
            carddav.sync_vcards(&base_url, &dsid, &mme_token, &retry_ani, prev_token.as_deref())?
        }
        Err(err) => return Err(err),
    };

    let vcard_count = sync_res.entries.len();
    for entry in &sync_res.entries {
        tmp_contacts.import_vcard_with_photo_fetcher(&entry.vcard, |photo_url| {
            let ani_photo = ani.get_data().ok()?;
            carddav
                .fetch_photo_url(photo_url, &dsid, &mme_token, &ani_photo)
                .ok()
        });
    }
    if let Some(tok) = sync_res.sync_token.as_deref() {
        let _ = tmp_contacts.save_carddav_sync_token(Some(tok));
    }

    Ok((tmp_contacts.entries().clone(), vcard_count))
}

struct CachedCloudKitSession {
    ck: CloudKitClient,
    ani: Box<dyn AnisetteProvider>,
    owner: String,
    svc_priv: Vec<u8>,
    raw_pcs_key: Vec<u8>,
    zone_keys: HashMap<String, (Vec<u8>, Vec<u8>, Vec<u8>)>,
    ck_nicknames: Option<CloudKitClient>,
}

impl Drop for CachedCloudKitSession {
    fn drop(&mut self) {
        wipe_bytes(&mut self.svc_priv);
        wipe_bytes(&mut self.raw_pcs_key);
        for (_, (mut zm, mut zp, mut rk)) in self.zone_keys.drain() {
            wipe_bytes(&mut zm);
            wipe_bytes(&mut zp);
            wipe_bytes(&mut rk);
        }
    }
}

impl CachedCloudKitSession {
    fn connect(state_dir: &Path) -> ImsgResult<Self> {
        let key_path = pcs_messages3_path(state_dir);
        let raw_pcs_key = std::fs::read(&key_path).map_err(|e| {
            IMessageError::CloudKit(format!("PCS key missing ({}): {e}", key_path.display()))
        })?;
        let (_pubx, svc_priv) = imsg::pcs_zone::parse_pcs_private_key(&raw_pcs_key)?;
        let (client, mut ani, mme_token) = ensure_mme_client(state_dir)?;
        let mut ck = client.cloudkit_messages_client()?;
        let ani_data = ani.get_data()?;
        ck.ck_app_init(&mme_token, &ani_data)?;
        let owner = ck.owner_id();
        Ok(Self {
            ck,
            ani,
            owner,
            svc_priv,
            raw_pcs_key,
            zone_keys: HashMap::new(),
            ck_nicknames: None,
        })
    }

    fn ensure_zone_record_key(&mut self, zone_name: &str) -> ImsgResult<Vec<u8>> {
        let target_zone = if zone_name.is_empty() {
            ATTACHMENT_MANATEE_ZONE
        } else {
            zone_name
        };
        if let Some((_, _, rk)) = self.zone_keys.get(target_zone) {
            return Ok(rk.clone());
        }
        let zone_obj = self.ck.fetch_zone(&mut *self.ani, target_zone, &self.owner)?;
        let zone_pi = zone_obj
            .protection_info
            .as_ref()
            .and_then(|p| p.protection_info.clone())
            .ok_or_else(|| {
                IMessageError::CloudKit("attachment zone has no protection info".into())
            })?;
        let (zone_master, zone_priv) = imsg::pcs_zone::unwrap_zone(&zone_pi, &self.svc_priv)?;
        let record_key = zone_obj
            .record_protection_info
            .as_ref()
            .and_then(|p| p.protection_info.clone())
            .and_then(|der| imsg::pcs_zone::unwrap_record(&der, &zone_priv).ok())
            .unwrap_or_else(|| zone_master.clone());
        self.zone_keys.insert(
            target_zone.to_owned(),
            (zone_master, zone_priv, record_key.clone()),
        );
        Ok(record_key)
    }

    fn download_attachment(
        &mut self,
        state_dir: &Path,
        zone_name: &str,
        record_name: &str,
        msg_guid: &str,
        filename_opt: Option<&str>,
        mime_opt: Option<&str>,
    ) -> ImsgResult<PathBuf> {
        let target_zone = if zone_name.is_empty() {
            ATTACHMENT_MANATEE_ZONE
        } else {
            zone_name
        };
        let record_key = self.ensure_zone_record_key(target_zone)?;
        let agent = imsg::mmcs::mmcs_agent();
        let (field_name, plaintext) = imsg::mmcs::download_record_asset(
            &agent,
            &self.ck,
            &mut *self.ani,
            &record_key,
            target_zone,
            &self.owner,
            record_name,
            None,
        )?;
        let att_dir = state_dir.join(ATTACHMENTS_DIRNAME);
        let fallback_name = format!("{record_name}_{field_name}.bin");
        let name = filename_opt.unwrap_or(&fallback_name);
        let saved = save_downloaded_attachment(&att_dir, msg_guid, 0, name, &plaintext)
            .map_err(|e| IMessageError::Storage(format!("save attachment: {e}")))?;
        let final_path = maybe_convert_heic_to_png(&saved, mime_opt, &plaintext);
        // Best-effort poster thumbnail for downloaded videos so `paint_video_card` renders immediately.
        let _ = maybe_generate_video_thumbnail(&final_path, mime_opt);
        Ok(final_path)
    }
}

fn run_cloudkit_media_worker(
    state_dir: PathBuf,
    rx: Receiver<MediaJob>,
    bg_tx: Sender<BgResult>,
    event_tx: Sender<BackendEvent>,
    waker: Option<Waker>,
) {
    let mut cached: Option<CachedCloudKitSession> = None;

    let emit_progress = |count: usize, running: bool, status: &str| {
        let _ = event_tx.send(BackendEvent::CloudKitSyncProgress {
            synced_messages: count,
            running,
            status_text: status.to_owned(),
        });
        if let Some(w) = &waker {
            w.wake();
        }
    };

    while let Ok(job) = rx.recv() {
        match job {
            MediaJob::Shutdown => break,

            MediaJob::CloudKitSyncFast { self_handle } => {
                if cached.is_none() {
                    match CachedCloudKitSession::connect(&state_dir) {
                        Ok(s) => cached = Some(s),
                        Err(err) => {
                            let _ = bg_tx.send(BgResult::CloudKitSyncFailed {
                                store: None,
                                error: err.to_string(),
                            });
                            continue;
                        }
                    }
                }
                let mut bg_store = match LocalStore::open(&state_dir) {
                    Ok(s) => s,
                    Err(err) => {
                        let _ = bg_tx.send(BgResult::CloudKitSyncFailed {
                            store: None,
                            error: err.to_string(),
                        });
                        continue;
                    }
                };
                let sess = cached.as_mut().expect("checked cached.is_some()");
                match sync_recent_messages_fast(
                    &sess.ck,
                    &sess.raw_pcs_key,
                    &mut bg_store,
                    self_handle.as_deref(),
                    &mut *sess.ani,
                    FAST_SYNC_MSG_PAGES,
                    FAST_SYNC_ATT_PAGES,
                    |count, running, status| emit_progress(count, running, status),
                ) {
                    Ok(fast_summary) => {
                        let _ = bg_tx.send(BgResult::CloudKitFastDone {
                            store: bg_store,
                            touched_chat_ids: fast_summary.touched_chat_ids,
                        });
                    }
                    Err(err) => {
                        log::warn!("Fast CloudKit sync pass failed ({err}); continuing to full sync");
                        let _ = bg_tx.send(BgResult::CloudKitFastDone {
                            store: bg_store,
                            touched_chat_ids: Vec::new(),
                        });
                    }
                }
            }

            MediaJob::CloudKitSyncFull { self_handle } => {
                if cached.is_none() {
                    match CachedCloudKitSession::connect(&state_dir) {
                        Ok(s) => cached = Some(s),
                        Err(err) => {
                            let _ = bg_tx.send(BgResult::CloudKitSyncFailed {
                                store: None,
                                error: err.to_string(),
                            });
                            continue;
                        }
                    }
                }
                let mut bg_store = match LocalStore::open(&state_dir) {
                    Ok(s) => s,
                    Err(err) => {
                        let _ = bg_tx.send(BgResult::CloudKitSyncFailed {
                            store: None,
                            error: err.to_string(),
                        });
                        continue;
                    }
                };
                let sess = cached.as_mut().expect("checked cached.is_some()");
                match sync_messages_from_icloud(
                    &sess.ck,
                    &sess.raw_pcs_key,
                    &mut bg_store,
                    self_handle.as_deref(),
                    &mut *sess.ani,
                    |count, running, status| emit_progress(count, running, status),
                ) {
                    Ok(summary) => {
                        let _ = bg_tx.send(BgResult::CloudKitFullDone {
                            store: bg_store,
                            summary,
                        });
                    }
                    Err(err) => {
                        // Drop cached session on error so next attempt re-authenticates cleanly.
                        cached = None;
                        let _ = bg_tx.send(BgResult::CloudKitSyncFailed {
                            store: Some(bg_store),
                            error: err.to_string(),
                        });
                    }
                }
            }

            MediaJob::DownloadCloudKitAttachment {
                chat_id,
                msg_guid,
                attachment_guid,
                zone_name,
                record_name,
                filename,
                mime_type,
                is_prefetch,
            } => {
                let dedup_key = format!("{}:{}", msg_guid.to_uppercase(), attachment_guid);
                if cached.is_none() {
                    match CachedCloudKitSession::connect(&state_dir) {
                        Ok(s) => cached = Some(s),
                        Err(err) => {
                            let _ = bg_tx.send(BgResult::AttachmentDownloadFailed {
                                dedup_key,
                                msg_guid,
                                attachment_guid,
                                error: err.to_string(),
                                is_prefetch,
                            });
                            continue;
                        }
                    }
                }
                let sess = cached.as_mut().expect("checked cached.is_some()");
                match sess.download_attachment(
                    &state_dir,
                    &zone_name,
                    &record_name,
                    &msg_guid,
                    filename.as_deref(),
                    mime_type.as_deref(),
                ) {
                    Ok(local_path) => {
                        let _ = bg_tx.send(BgResult::AttachmentDownloaded {
                            dedup_key,
                            chat_id,
                            msg_guid,
                            attachment_guid,
                            local_path,
                            mime_type,
                        });
                    }
                    Err(err) => {
                        let err_str = err.to_string();
                        if err_str.contains("401") || err_str.contains("403") {
                            cached = None;
                        }
                        let _ = bg_tx.send(BgResult::AttachmentDownloadFailed {
                            dedup_key,
                            msg_guid,
                            attachment_guid,
                            error: err_str,
                            is_prefetch,
                        });
                    }
                }
            }

            MediaJob::FetchNickname {
                sender,
                record_id,
                record_key,
            } => {
                let res: ImsgResult<(Option<String>, Option<PathBuf>)> = (|| {
                    let (ck_nick_owned, mut ani_owned);
                    let (ck_nick, ani): (&CloudKitClient, &mut dyn AnisetteProvider) =
                        if let Some(sess) = cached.as_mut() {
                            if sess.ck_nicknames.is_none() {
                                if let Ok((client, _, mme_token)) = ensure_mme_client(&state_dir) {
                                    if let Ok(mut ck_n) = client.cloudkit_nicknames_client() {
                                        if let Ok(ani_data) = sess.ani.get_data() {
                                            if ck_n.ck_app_init(&mme_token, &ani_data).is_ok() {
                                                sess.ck_nicknames = Some(ck_n);
                                            }
                                        }
                                    }
                                }
                            }
                            if let Some(ref ck_n) = sess.ck_nicknames {
                                (ck_n, &mut *sess.ani)
                            } else {
                                let (client, mut a, mme_token) = ensure_mme_client(&state_dir)?;
                                let mut ck_n = client.cloudkit_nicknames_client()?;
                                let ani_data = a.get_data()?;
                                ck_n.ck_app_init(&mme_token, &ani_data)?;
                                ck_nick_owned = ck_n;
                                ani_owned = a;
                                (&ck_nick_owned, &mut *ani_owned)
                            }
                        } else {
                            let (client, mut a, mme_token) = ensure_mme_client(&state_dir)?;
                            let mut ck_n = client.cloudkit_nicknames_client()?;
                            let ani_data = a.get_data()?;
                            ck_n.ck_app_init(&mme_token, &ani_data)?;
                            ck_nick_owned = ck_n;
                            ani_owned = a;
                            (&ck_nick_owned, &mut *ani_owned)
                        };

                    let shared = fetch_shared_nickname(ck_nick, ani, &record_id, &record_key)?;
                    let display_name = match (
                        shared.first_name.as_deref().map(str::trim).filter(|s| !s.is_empty()),
                        shared.last_name.as_deref().map(str::trim).filter(|s| !s.is_empty()),
                    ) {
                        (Some(f), Some(l)) => Some(format!("{f} {l}")),
                        (Some(f), None) => Some(f.to_owned()),
                        (None, Some(l)) => Some(l.to_owned()),
                        (None, None) => None,
                    };
                    let avatar_path = shared.avatar_bytes.as_deref().and_then(|bytes| {
                        ContactsStore::empty(&state_dir)
                            .save_nickname_avatar_bytes(&record_id, bytes)
                            .ok()
                    });
                    Ok((display_name, avatar_path))
                })();

                if let Ok((display_name, avatar_path)) = res {
                    if display_name.is_some() || avatar_path.is_some() {
                        let _ = bg_tx.send(BgResult::NicknameFetched {
                            sender,
                            display_name,
                            avatar_path,
                        });
                    }
                }
            }

            MediaJob::GenerateVideoThumb {
                msg_guid,
                attachment_guid,
                video_path,
                mime_type,
            } => {
                if maybe_generate_video_thumbnail(&video_path, mime_type.as_deref()).is_some() {
                    let _ = bg_tx.send(BgResult::VideoThumbReady {
                        msg_guid,
                        attachment_guid,
                        video_path,
                    });
                }
            }
        }
    }
}

pub(crate) fn open_courier_bundle(dir: &Path, handle: &str) -> ImsgResult<CourierBundle> {
    let (push_cert, push_key, push_token, push_from_json, sep_baa_active) =
        if let Some(push) = PushIdentity::load_json(&dir.join("push_identity.json"))? {
            let is_sep = push.is_aurora_sep_baa();
            let tok = if push.token.is_empty() {
                None
            } else {
                Some(push.token)
            };
            (push.cert_der, push.key, tok, true, is_sep)
        } else {
            let push_cert = std::fs::read(dir.join("push_cert.der")).map_err(|_| {
                IMessageError::Apns(format!(
                    "missing {} or push_cert.der",
                    dir.join("push_identity.json").display()
                ))
            })?;
            let push_key = PushKey::Rsa(RsaPrivateKey::from_pkcs1_der(&std::fs::read(
                dir.join("push_key.der"),
            )?)?);
            let push_token = std::fs::read(dir.join("push_token.bin")).ok();
            (push_cert, push_key, push_token, false, false)
        };

    let ids_cert = std::fs::read(dir.join("ids_cert.der"))?;
    let ids_key = RsaPrivateKey::from_pkcs1_der(&std::fs::read(dir.join("ids_key.der"))?)?;
    let msg_id = IdsMessageIdentity::from_der(
        &std::fs::read(dir.join("msg_ec.der"))?,
        &std::fs::read(dir.join("msg_rsa.der"))?,
    )?;

    let loaded_token = push_token.clone();
    let mut lifecycle =
        CourierLifecycle::new_with_push_key(push_cert.clone(), push_key.clone(), push_token);
    let mut topics: Vec<String> = vec!["com.apple.private.alloy.sms".into()];
    for t in DEFAULT_APNS_TOPICS {
        if !topics.iter().any(|existing| existing == t) {
            topics.push((*t).to_owned());
        }
    }
    lifecycle.set_topics(&topics);
    let courier = lifecycle.connect()?;
    if let Some(tok) = lifecycle.token() {
        if loaded_token.as_deref() != Some(tok) {
            if push_from_json {
                let updated = PushIdentity {
                    key: push_key,
                    cert_der: push_cert,
                    token: tok.to_vec(),
                };
                let _ = updated.save_json(&dir.join("push_identity.json"));
            } else {
                let _ = write_atomic_0600(&dir.join("push_token.bin"), tok);
            }
        }
    }

    let mut messenger = Messenger::new(courier, msg_id, handle.to_owned())?;
    messenger.set_mmcs_config(build_mmcs_config(dir));
    if let Some(ngm) = NgmIdentity::load_json(&dir.join("ngm_identity.json"))? {
        messenger.set_ngm(ngm);
    }
    let state_load_outcome = load_messenger_state(dir, &mut messenger).map_err(|err| {
        IMessageError::Storage(format!(
            "transient I/O error reading {MESSENGER_STATE_FILENAME}: {err}"
        ))
    })?;
    Ok(CourierBundle {
        lifecycle,
        messenger,
        ids_cert,
        ids_key,
        sep_baa_active,
        state_load_outcome,
    })
}

/// Outcome of loading `<state_dir>/messenger_state.json`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MessengerStateLoadOutcome {
    /// File did not exist yet (first run or pre-migration state directory).
    Missing,
    /// File existed and parsed cleanly.
    Loaded,
    /// File existed but contained corrupt JSON (quarantined to `.corrupt-<ts>`).
    Corrupt,
}

/// Persisted PQ3/Tetra ratchet and NGM-EC counter snapshot stored atomically in
/// `<state_dir>/messenger_state.json` (`0600`).
///
/// Redacts key material in `Debug` and zeroizes all string fields on drop.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PersistedMessengerState {
    #[serde(default)]
    pub(crate) tetra_sessions: String,
    #[serde(default)]
    pub(crate) ec_counters: String,
    #[serde(default)]
    pub(crate) ec_recv_windows: String,
}

impl std::fmt::Debug for PersistedMessengerState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PersistedMessengerState")
            .field("tetra_sessions_bytes", &self.tetra_sessions.len())
            .field("ec_counters_bytes", &self.ec_counters.len())
            .field("ec_recv_windows_bytes", &self.ec_recv_windows.len())
            .finish()
    }
}

impl Drop for PersistedMessengerState {
    fn drop(&mut self) {
        wipe_string(&mut self.tetra_sessions);
        wipe_string(&mut self.ec_counters);
        wipe_string(&mut self.ec_recv_windows);
    }
}

/// Path to `<state_dir>/messenger_state.json`.
pub(crate) fn messenger_state_path(state_dir: &Path) -> PathBuf {
    state_dir.join(MESSENGER_STATE_FILENAME)
}

/// Atomically write a [`PersistedMessengerState`] to `<state_dir>/messenger_state.json` (`0600`).
pub(crate) fn save_persisted_messenger_state_atomic(
    state_dir: &Path,
    payload: &PersistedMessengerState,
) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(payload)
        .map_err(|e| io::Error::other(format!("encode {MESSENGER_STATE_FILENAME}: {e}")))?;
    let res = write_atomic_0600(&messenger_state_path(state_dir), &bytes);
    wipe_bytes(&mut bytes);
    res
}

/// Atomically persist `messenger`'s Tetra/PQ3 sessions, EC send counters, and EC
/// receive replay windows to `<state_dir>/messenger_state.json` (`0600` temp + fsync + rename).
pub(crate) fn save_messenger_state_atomic(
    state_dir: &Path,
    messenger: &Messenger,
) -> io::Result<()> {
    let tetra_sessions = messenger.dump_tetra_sessions().map_err(|e| {
        io::Error::other(format!("dump_tetra_sessions: {e}"))
    })?;
    let payload = PersistedMessengerState {
        tetra_sessions,
        ec_counters: messenger.dump_ec_counters(),
        ec_recv_windows: messenger.dump_ec_recv_windows(),
    };
    save_persisted_messenger_state_atomic(state_dir, &payload)
}

/// Read and parse `<state_dir>/messenger_state.json`.
///
/// - Missing file -> `Ok((MessengerStateLoadOutcome::Missing, None))`.
/// - Corrupt JSON -> quarantines file to `messenger_state.json.corrupt-<ts>` and
///   returns `Ok((MessengerStateLoadOutcome::Corrupt, None))`.
/// - Transient filesystem I/O error (`EIO`, `EMFILE`, etc.) -> `Err(io::Error)`
///   so callers retry instead of overwriting a healthy file with empty state.
pub(crate) fn read_persisted_messenger_state(
    state_dir: &Path,
) -> io::Result<(MessengerStateLoadOutcome, Option<PersistedMessengerState>)> {
    let path = messenger_state_path(state_dir);
    let mut text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok((MessengerStateLoadOutcome::Missing, None));
        }
        Err(err) => return Err(err),
    };
    let parsed: Result<PersistedMessengerState, _> = serde_json::from_str(&text);
    wipe_string(&mut text);
    match parsed {
        Ok(s) => Ok((MessengerStateLoadOutcome::Loaded, Some(s))),
        Err(err) => {
            let quarantine =
                state_dir.join(format!("{MESSENGER_STATE_FILENAME}.corrupt-{}", now_unix_secs()));
            let _ = std::fs::rename(&path, &quarantine);
            log::warn!(
                "Corrupt {} ({err}); quarantined to {} and continuing cleanly",
                path.display(),
                quarantine.display()
            );
            Ok((MessengerStateLoadOutcome::Corrupt, None))
        }
    }
}

/// Load `<state_dir>/messenger_state.json` into `messenger` if present.
///
/// Distinguishes missing, loaded, corrupt (quarantined), and transient I/O errors.
pub(crate) fn load_messenger_state(
    state_dir: &Path,
    messenger: &mut Messenger,
) -> io::Result<MessengerStateLoadOutcome> {
    let (outcome, state_opt) = read_persisted_messenger_state(state_dir)?;
    let Some(state) = state_opt else {
        return Ok(outcome);
    };
    if !state.ec_counters.is_empty() {
        messenger.load_ec_counters(&state.ec_counters);
    }
    if !state.ec_recv_windows.is_empty() {
        if let Err(err) = messenger.load_ec_recv_windows(&state.ec_recv_windows) {
            log::warn!(
                "Failed to restore ec_recv_windows from {}: {err}",
                messenger_state_path(state_dir).display()
            );
        }
    }
    if !state.tetra_sessions.is_empty() {
        if let Err(err) = messenger.load_tetra_sessions(&state.tetra_sessions) {
            log::warn!(
                "Failed to restore tetra_sessions from {}: {err}",
                messenger_state_path(state_dir).display()
            );
        }
    }
    Ok(MessengerStateLoadOutcome::Loaded)
}

/// Migrate legacy `store.json` messenger ratchet state into `messenger_state.json`
/// ONLY when `messenger_state.json` was missing (never overwrites loaded state, and
/// never replays stale Tetra send chains after a corrupt file was quarantined).
pub(crate) fn restore_messenger_state_with_legacy_fallback(
    state_dir: &Path,
    store: &LocalStore,
    messenger: &mut Messenger,
    outcome: MessengerStateLoadOutcome,
) {
    if outcome != MessengerStateLoadOutcome::Missing {
        return;
    }
    match store.restore_messenger(messenger) {
        Ok(true) => {
            log::info!(
                "Migrated legacy ratchet state from store.json to {MESSENGER_STATE_FILENAME}"
            );
            if let Err(err) = save_messenger_state_atomic(state_dir, messenger) {
                log::warn!("Failed to write migrated {MESSENGER_STATE_FILENAME}: {err}");
            }
        }
        Ok(false) => {}
        Err(err) => {
            log::warn!("Failed to migrate legacy messenger state from store.json: {err}");
        }
    }
}

// ---------------------------------------------------------------------------
// CloudKit & Escrow session helpers
// ---------------------------------------------------------------------------

fn pcs_messages3_path(dir: &Path) -> PathBuf {
    std::env::var("KC_MSG_KEY")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| dir.join("pcs_messages3.bin"))
}

fn wipe_bytes(buf: &mut Vec<u8>) {
    for b in buf.iter_mut() {
        // SAFETY: volatile write to valid mutable reference prevents dead-store elimination.
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    buf.clear();
}

fn wipe_string(s: &mut String) {
    // SAFETY: writing 0x00 bytes into UTF-8 buffer before immediately clearing is valid.
    unsafe {
        for b in s.as_bytes_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    s.clear();
}

fn ensure_mme_client(dir: &Path) -> ImsgResult<(Client, Box<dyn AnisetteProvider>, String)> {
    let (headers, adi_identifier) = device_identity(dir)?;
    let mut ani = anisette(dir, &adi_identifier)?;
    let mut client = load_client(dir)?;
    let mme_token = if let Some(ck_sess) = client.cloudkit_session() {
        ck_sess.mme_auth_token.clone()
    } else {
        let email = load_imsg_config(dir)
            .apple_id_email
            .ok_or_else(|| IMessageError::Auth("missing Apple ID email".into()))?;
        let tok = client
            .mme_login(&email, &headers.unique_device_id, &mut *ani)?
            .mme_auth_token
            .clone();
        client.save_state(&client_state_path(dir))?;
        tok
    };
    Ok((client, ani, mme_token))
}

#[cfg(test)]
mod tests {
    use super::*;
    use messages_types::ContactEntry;

    fn temp_dir(name: &str) -> PathBuf {
        let (_, id) = random_uuid();
        let dir = std::env::temp_dir().join(format!("enclave-msg-backend-{name}-{}", &id[..8]));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn path_traversal_sanitization_blocks_escape_and_sets_0600() {
        let dir = temp_dir("att-san");
        let att_dir = dir.join("attachments");

        assert_eq!(sanitize_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_filename("..\\..\\windows\\system32\\cmd.exe"), "cmd.exe");
        assert_eq!(sanitize_filename("..."), "attachment.bin");
        assert_eq!(sanitize_filename("/"), "attachment.bin");
        assert_eq!(sanitize_filename(".hidden.png"), "hidden.png");
        assert_eq!(sanitize_message_id("../evil/guid:123"), "evil_guid_123");

        let saved = save_downloaded_attachment(
            &att_dir,
            "../../MSG-123",
            0,
            "../../../etc/shadow",
            b"safe-bytes",
        )
        .expect("sanitized save succeeds inside att_dir");
        assert_eq!(saved.parent(), Some(att_dir.as_path()));
        assert_eq!(
            saved.file_name().and_then(|s| s.to_str()),
            Some("MSG-123_0_shadow")
        );
        assert_eq!(std::fs::read(&saved).unwrap(), b"safe-bytes");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&saved).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn local_store_projects_chat_summary_and_message_items_with_reactions_edits_and_receipts() {
        let dir = temp_dir("projection");
        let mut store = LocalStore::open(&dir).unwrap();
        let mut contacts = ContactsStore::empty(&dir);
        contacts.upsert(ContactEntry {
            uri: "mailto:alice@example.com".to_owned(),
            display_name: "Alice Chen".to_owned(),
            nickname: None,
            avatar_path: None,
            color_seed: 1,
        });

        let msg = StoredMessage {
            guid: "MSG-001".to_owned(),
            chat_id: "mailto:alice@example.com".to_owned(),
            sender: "mailto:me@example.com".to_owned(),
            text: Some("Updated text".to_owned()),
            subject: Some("Subject".to_owned()),
            timestamp_ns: Some(1_798_062_000_000_000_000),
            is_from_me: true,
            verified: Some(true),
            reply_to_guid: Some("MSG-000".to_owned()),
            effect_id: Some(MessageEffect::Confetti.as_id().to_owned()),
            is_audio_message: false,
            balloon_bundle_id: None,
            balloon_payload_b64: None,
            attachments: Vec::new(),
            reactions: vec![
                StoredReaction {
                    sender: Some("mailto:alice@example.com".to_owned()),
                    reaction_label: "Heart".to_owned(),
                    part_index: 0,
                    removed: false,
                    timestamp_ns: Some(10),
                },
                StoredReaction {
                    sender: Some("mailto:alice@example.com".to_owned()),
                    reaction_label: "Like".to_owned(),
                    part_index: 0,
                    removed: false,
                    timestamp_ns: Some(20),
                },
                StoredReaction {
                    sender: Some("mailto:alice@example.com".to_owned()),
                    reaction_label: "Like".to_owned(),
                    part_index: 0,
                    removed: true,
                    timestamp_ns: Some(30),
                },
                StoredReaction {
                    sender: Some("mailto:me@example.com".to_owned()),
                    reaction_label: format!("{:?}", Reaction::Emoji("🔥".to_owned())),
                    part_index: 0,
                    removed: false,
                    timestamp_ns: Some(40),
                },
            ],
            edits: vec![StoredEdit {
                text: "Original text".to_owned(),
                part_index: 0,
                timestamp_ns: Some(5),
            }],
            unsent: false,
            delivered_by: vec!["mailto:alice@example.com".to_owned()],
            read_by: vec!["mailto:alice@example.com".to_owned()],
            played_by: Vec::new(),
        };
        store.upsert_message(msg);
        store.save().unwrap();

        let conv = store.conversations()[0];
        let summary = project_chat_summary(
            conv,
            &store,
            &contacts,
            Some("mailto:me@example.com"),
            &HashMap::new(),
        );
        assert_eq!(summary.display_title, "Alice Chen");
        assert!(!summary.is_group);
        assert_eq!(summary.last_preview, "Updated text");
        assert_eq!(summary.encryption, EncryptionTier::Pq3Tetra);

        let stored = store.get_message("MSG-001").unwrap();
        let item = project_message_item(stored, Some("mailto:me@example.com"), None, Vec::new());
        assert!(item.is_from_me);
        assert_eq!(item.effect, Some(MessageEffect::Confetti));
        assert_eq!(item.delivery, DeliveryStatus::Read { timestamp_ns: None });
        assert_eq!(item.edits.len(), 1);
        // Like was added then removed -> only Heart (from Alice) and Emoji("🔥") (from me) remain.
        assert_eq!(item.active_reactions.len(), 2);
        assert!(item
            .active_reactions
            .iter()
            .any(|r| !r.is_from_me && r.reaction == Reaction::Heart));
        assert!(item
            .active_reactions
            .iter()
            .any(|r| r.is_from_me && r.reaction == Reaction::Emoji("🔥".to_owned())));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn doctor_report_and_live_backend_on_empty_state_dir_emit_needs_setup() {
        let dir = temp_dir("empty-doctor");
        ensure_dir_0700(&dir).unwrap();

        let report = compute_doctor_report(&dir, false);
        assert_eq!(report.state_dir, dir);
        assert!(!report.adi_provisioned);
        assert!(report.login_dsid.is_none());
        assert!(!report.mme_present);
        assert!(report.ids_auth_valid_days.is_none());
        assert!(report.push_mode.is_none());
        assert!(report.ids_cert_valid_days.is_none());
        assert!(report.pq3_fingerprint.is_none());
        assert!(report.live_ids_verified.is_none());

        // Start LiveImsgBackend against empty state dir and confirm InitialSnapshot arrives immediately.
        let backend = LiveImsgBackend::with_state_dir(dir.clone(), None);
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut snapshot = None;
        while Instant::now() < deadline {
            if let Some(ev) = backend.try_recv() {
                if let BackendEvent::InitialSnapshot {
                    chats,
                    connection,
                    doctor,
                    ..
                } = ev
                {
                    snapshot = Some((chats, connection, doctor));
                    break;
                }
            }
            thread::sleep(Duration::from_millis(10));
        }

        let (chats, connection, doc) = snapshot.expect("InitialSnapshot received promptly");
        assert!(chats.is_empty());
        assert!(matches!(
            connection,
            ConnectionState::NeedsSetup(SetupStep::WelcomeProvision)
        ));
        assert!(!doc.adi_provisioned);

        // Verify contact upsert works while in NeedsSetup without spinning or crashing.
        backend.send(BackendCommand::UpsertContact(ContactEntry {
            uri: "alice@example.com".to_owned(),
            display_name: "Alice Chen".to_owned(),
            nickname: None,
            avatar_path: None,
            color_seed: 1,
        }));
        let deadline2 = Instant::now() + Duration::from_secs(2);
        let mut updated_contacts = None;
        while Instant::now() < deadline2 {
            if let Some(BackendEvent::ContactsUpdated(map)) = backend.try_recv() {
                updated_contacts = Some(map);
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let map = updated_contacts.expect("ContactsUpdated emitted");
        assert!(map.contains_key("mailto:alice@example.com"));

        drop(backend);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn audio_peaks_and_reaction_label_parsing_work_offline() {
        let fallback = compute_audio_peaks("AUDIO-GUID-1", None);
        assert_eq!(fallback.len(), 36);
        assert!(fallback.iter().all(|&v| (0.12..=0.98).contains(&v)));

        // Minimal valid 16-bit PCM WAV header + 72 samples (144 bytes)
        let mut wav = Vec::new();
        let data_bytes = 72u32 * 2;
        wav.extend_from_slice(b"RIFF");
        wav.extend_from_slice(&(36u32 + data_bytes).to_le_bytes());
        wav.extend_from_slice(b"WAVE");
        wav.extend_from_slice(b"fmt ");
        wav.extend_from_slice(&16u32.to_le_bytes());
        wav.extend_from_slice(&1u16.to_le_bytes()); // PCM
        wav.extend_from_slice(&1u16.to_le_bytes()); // mono
        wav.extend_from_slice(&8000u32.to_le_bytes());
        wav.extend_from_slice(&16000u32.to_le_bytes());
        wav.extend_from_slice(&2u16.to_le_bytes());
        wav.extend_from_slice(&16u16.to_le_bytes());
        wav.extend_from_slice(b"data");
        wav.extend_from_slice(&data_bytes.to_le_bytes());
        for i in 0..72i16 {
            let sample: i16 = if i % 4 == 0 { 24_000 } else { 4_000 };
            wav.extend_from_slice(&sample.to_le_bytes());
        }
        let dir = temp_dir("audio");
        ensure_dir_0700(&dir).unwrap();
        let wav_path = dir.join("clip.wav");
        std::fs::write(&wav_path, &wav).unwrap();

        let decoded = compute_audio_peaks("AUDIO-GUID-2", Some(&wav_path));
        assert_eq!(decoded.len(), 36);
        assert!(decoded.iter().all(|&v| (0.12..=0.98).contains(&v)));

        assert_eq!(parse_reaction_label("Heart"), Some(Reaction::Heart));
        assert_eq!(parse_reaction_label("Emphasize"), Some(Reaction::Emphasize));
        assert_eq!(
            parse_reaction_label(r#"Emoji("\u{1f525}")"#),
            Some(Reaction::Emoji("🔥".to_owned()))
        );
        assert_eq!(
            parse_reaction_label("Emoji(\"🚀\")"),
            Some(Reaction::Emoji("🚀".to_owned()))
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_backend_loads_existing_local_store_and_handles_chat_history_and_delete() {
        let dir = temp_dir("existing-store");
        let mut store = LocalStore::open(&dir).unwrap();
        store.upsert_message(StoredMessage {
            guid: "HIST-1".to_owned(),
            chat_id: "mailto:maya@example.com".to_owned(),
            sender: "mailto:maya@example.com".to_owned(),
            text: Some("Hello from LocalStore".to_owned()),
            timestamp_ns: Some(1_798_062_100_000_000_000),
            is_from_me: false,
            verified: Some(true),
            ..Default::default()
        });
        store.save().unwrap();

        let backend = LiveImsgBackend::with_state_dir(dir.clone(), None);
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut got_snapshot = false;
        while Instant::now() < deadline {
            if let Some(BackendEvent::InitialSnapshot {
                chats,
                active_chat_messages,
                ..
            }) = backend.try_recv()
            {
                assert_eq!(chats.len(), 1);
                assert_eq!(chats[0].id, "mailto:maya@example.com");
                let (active_id, msgs) = active_chat_messages.expect("active messages loaded");
                assert_eq!(active_id, "mailto:maya@example.com");
                assert_eq!(msgs.len(), 1);
                assert_eq!(msgs[0].text.as_deref(), Some("Hello from LocalStore"));
                got_snapshot = true;
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(got_snapshot);

        backend.request_chat_history("mailto:maya@example.com");
        let deadline2 = Instant::now() + Duration::from_secs(2);
        let mut got_history = false;
        while Instant::now() < deadline2 {
            if let Some(BackendEvent::ChatMessagesLoaded { chat_id, messages }) = backend.try_recv()
            {
                assert_eq!(chat_id, "mailto:maya@example.com");
                assert_eq!(messages.len(), 1);
                got_history = true;
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(got_history);

        backend.send(BackendCommand::DeleteConversationLocal {
            chat_id: "mailto:maya@example.com".to_owned(),
        });
        backend.send(BackendCommand::Shutdown);
        drop(backend);

        // Reopen backend: locally deleted conversation should stay hidden.
        let backend2 = LiveImsgBackend::with_state_dir(dir.clone(), None);
        let deadline3 = Instant::now() + Duration::from_secs(3);
        let mut chats_after_delete = None;
        while Instant::now() < deadline3 {
            if let Some(BackendEvent::InitialSnapshot { chats, .. }) = backend2.try_recv() {
                chats_after_delete = Some(chats);
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(chats_after_delete.expect("second snapshot").is_empty());

        drop(backend2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lowercase_cloudkit_tapback_labels_parse_cleanly() {
        assert_eq!(parse_reaction_label("love"), Some(Reaction::Heart));
        assert_eq!(parse_reaction_label("heart"), Some(Reaction::Heart));
        assert_eq!(parse_reaction_label("like"), Some(Reaction::Like));
        assert_eq!(parse_reaction_label("dislike"), Some(Reaction::Dislike));
        assert_eq!(parse_reaction_label("laugh"), Some(Reaction::Laugh));
        assert_eq!(parse_reaction_label("emphasis"), Some(Reaction::Emphasize));
        assert_eq!(parse_reaction_label("emphasize"), Some(Reaction::Emphasize));
        assert_eq!(parse_reaction_label("question"), Some(Reaction::Question));
        assert_eq!(
            parse_reaction_label("emoji"),
            Some(Reaction::Emoji("✨".to_owned()))
        );
        assert_eq!(
            parse_reaction_label("Emoji(\"🎉\")"),
            Some(Reaction::Emoji("🎉".to_owned()))
        );
    }

    #[test]
    fn multi_alias_self_detection_chat_unification_and_c102_self_read() {
        let dir = temp_dir("multi-alias");
        let mut store = LocalStore::open(&dir).unwrap();

        // Seed existing CloudKit 1:1 and group conversations
        store.upsert_conversation_metadata(
            "tel:+14155550101",
            None,
            &["tel:+14155550101".to_owned(), "tel:+4915123456789".to_owned()],
            None,
        );
        store.upsert_conversation_metadata(
            "chat-cloudkit-group-42",
            Some("Kernel Squad".to_owned()),
            &[
                "mailto:alice@example.com".to_owned(),
                "mailto:bob@example.com".to_owned(),
                "mailto:me@icloud.com".to_owned(),
            ],
            Some("chat-cloudkit-group-42"),
        );
        store.upsert_message(StoredMessage {
            guid: "INCOMING-1".to_owned(),
            chat_id: "tel:+14155550101".to_owned(),
            sender: "tel:+14155550101".to_owned(),
            text: Some("Unread ping".to_owned()),
            timestamp_ns: Some(1_798_062_200_000_000_000),
            is_from_me: false,
            ..Default::default()
        });
        assert_eq!(
            store.get_conversation("tel:+14155550101").unwrap().unread_count,
            1
        );

        let mut aliases = HashSet::new();
        insert_alias(&mut aliases, "mailto:me@icloud.com");
        insert_alias(&mut aliases, "tel:+4915123456789");

        // Multi-alias matching (email, E.164 phone, national suffix)
        assert!(is_handle_in_set("MAILTO:ME@ICLOUD.COM", &aliases));
        assert!(is_handle_in_set("tel:+4915123456789", &aliases));
        assert!(is_handle_in_set("015123456789", &aliases));
        assert!(!is_handle_in_set("tel:+14155550101", &aliases));

        // 1:1 carbon copy sent from secondary alias joins existing CloudKit 1:1 thread
        let cc_chat = resolve_incoming_chat_id_for_store(
            &store,
            "RANDOM-LIVE-GID",
            &["tel:+4915123456789".to_owned(), "tel:+14155550101".to_owned()],
            "mailto:me@icloud.com",
            Some("tel:+14155550101"),
            &aliases,
        );
        assert_eq!(cc_chat, "tel:+14155550101");

        // Live group message with different wire group_id unifies with existing CloudKit group thread
        let grp_chat = resolve_incoming_chat_id_for_store(
            &store,
            "LIVE-GROUP-UUID-99",
            &[
                "mailto:alice@example.com".to_owned(),
                "mailto:bob@example.com".to_owned(),
                "tel:+4915123456789".to_owned(),
            ],
            "mailto:alice@example.com",
            None,
            &aliases,
        );
        assert_eq!(grp_chat, "chat-cloudkit-group-42");

        // Process c=102 Read receipt from one of our own aliases -> marks chat read, does NOT add self to read_by
        let (_cmd_tx, cmd_rx) = unbounded();
        let (event_tx, event_rx) = unbounded();
        let mut worker = BackendWorker::new(dir.clone(), cmd_rx, event_tx, None);
        worker.store = store;
        worker.self_aliases = aliases;

        let read_ev = ReceivedEvent::Read {
            uuid: Some("INCOMING-1".to_owned()),
            sender: Some("mailto:me@icloud.com".to_owned()),
            timestamp_ns: Some(1_798_062_300_000_000_000),
        };
        worker.process_received_events(vec![read_ev]);

        assert_eq!(
            worker
                .store
                .get_conversation("tel:+14155550101")
                .unwrap()
                .unread_count,
            0
        );
        assert!(
            worker
                .store
                .get_message("INCOMING-1")
                .unwrap()
                .read_by
                .is_empty(),
            "self-read c=102 must not add self to msg.read_by"
        );
        let mut saw_summary = false;
        while let Ok(ev) = event_rx.try_recv() {
            if let BackendEvent::GroupMetadataUpdated { chat } = ev {
                if chat.id == "tel:+14155550101" && chat.unread_count == 0 {
                    saw_summary = true;
                }
            }
        }
        assert!(saw_summary);
        worker.shutdown_media_worker();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn link_preview_hero_thumbnail_caching_and_sidebar_title_preview() {
        let dir = temp_dir("link-preview");
        let att_dir = dir.join(ATTACHMENTS_DIRNAME);

        let fake_png: Vec<u8> = vec![
            0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, b'I', b'H', b'D', b'R',
            0, 0, 0, 1,
        ];
        let balloon = ParsedBalloon::UrlPreview(UrlPreviewPayload {
            url: "https://enclave.dev/post".to_owned(),
            original_url: Some("https://enclave.dev/post".to_owned()),
            title: Some("Enclave M4 Max Notes".to_owned()),
            summary: Some("Deep dive into native Linux support".to_owned()),
            site_name: Some("enclave.dev".to_owned()),
            image_data: Some(fake_png.clone()),
            participants: Vec::new(),
            group_id: None,
            group_name: None,
        });

        let cached = cache_link_preview_image(&att_dir, "MSG-LP-42", &balloon)
            .expect("hero thumbnail written");
        assert!(cached.exists());
        assert_eq!(
            cached.file_name().and_then(|s| s.to_str()),
            Some("lp_MSG-LP-42.png")
        );
        assert_eq!(std::fs::read(&cached).unwrap(), fake_png);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&cached).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Subsequent call with `image_data: None` still hits on-disk cache
        let balloon_no_bytes = ParsedBalloon::UrlPreview(UrlPreviewPayload {
            url: "https://enclave.dev/post".to_owned(),
            original_url: None,
            title: Some("Enclave M4 Max Notes".to_owned()),
            summary: None,
            site_name: Some("enclave.dev".to_owned()),
            image_data: None,
            participants: Vec::new(),
            group_id: None,
            group_name: None,
        });
        let cached2 = cache_link_preview_image(&att_dir, "MSG-LP-42", &balloon_no_bytes)
            .expect("reuses cached hero thumbnail");
        assert_eq!(cached2, cached);

        // Sidebar preview uses link title instead of raw URL when text equals URL
        let mut store = LocalStore::open(&dir).unwrap();
        let contacts = ContactsStore::empty(&dir);
        store.upsert_message(StoredMessage {
            guid: "MSG-LP-42".to_owned(),
            chat_id: "mailto:alice@example.com".to_owned(),
            sender: "mailto:alice@example.com".to_owned(),
            text: Some("https://enclave.dev/post".to_owned()),
            timestamp_ns: Some(1_798_062_500_000_000_000),
            ..Default::default()
        });
        let mut balloons = HashMap::new();
        balloons.insert("MSG-LP-42".to_owned(), balloon_no_bytes);
        let conv = store.get_conversation("mailto:alice@example.com").unwrap();
        let summary = project_chat_summary(conv, &store, &contacts, None, &balloons);
        assert_eq!(summary.last_preview, "Enclave M4 Max Notes");

        // Reconstructing AttachmentXml from persisted hex metadata works across restarts
        let persisted_att = StoredAttachment {
            guid: "photo.heic".to_owned(),
            filename: Some("photo.heic".to_owned()),
            mime_type: Some("image/heic".to_owned()),
            uti: Some("public.heic".to_owned()),
            mmcs_url: Some("https://p01-content.icloud.com/test".to_owned()),
            mmcs_owner: Some("owner-1".to_owned()),
            size: Some(1234),
            local_path: None,
            mmcs_signature_hex: Some(hex_encode(&[0xab, 0xcd, 0xef])),
            decryption_key_hex: Some(hex_encode(&[0x42u8; 32])),
            has_cloud_asset: None,
        };
        let xml = reconstruct_attachment_xml(&persisted_att).expect("reconstructs AttachmentXml");
        assert_eq!(xml.signature, vec![0xab, 0xcd, 0xef]);
        assert_eq!(xml.decryption_key, [0x42u8; 32]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn optimistic_send_confirmation_transitions_in_place_without_duplication() {
        let mut ui = messages_types::UiState::new();
        ui.messages_by_chat.insert(
            "mailto:alice@example.com".to_owned(),
            vec![MessageItem {
                guid: "TEMP-LOCAL-000001".to_owned(),
                chat_id: "mailto:alice@example.com".to_owned(),
                sender: "mailto:me@example.com".to_owned(),
                is_from_me: true,
                text: Some("Hello!".to_owned()),
                subject: None,
                rich_runs: Vec::new(),
                timestamp_ns: Some(1_798_062_000_000_000_000),
                verified_pq3: true,
                reply_to_guid: None,
                effect: None,
                is_audio_message: false,
                audio_peaks: None,
                attachments: Vec::new(),
                balloon: None,
                link_preview_image_path: None,
                active_reactions: Vec::new(),
                edits: Vec::new(),
                unsent: false,
                delivery: DeliveryStatus::Sending,
                read_by: Vec::new(),
            }],
        );

        ui.apply_backend_event(BackendEvent::MessageSendConfirmed {
            chat_id: "mailto:alice@example.com".to_owned(),
            client_temp_guid: "TEMP-LOCAL-000001".to_owned(),
            wire_guid: "WIRE-UUID-9999".to_owned(),
        });
        ui.apply_backend_event(BackendEvent::MessageUpserted {
            chat_id: "mailto:alice@example.com".to_owned(),
            message: MessageItem {
                guid: "WIRE-UUID-9999".to_owned(),
                chat_id: "mailto:alice@example.com".to_owned(),
                sender: "mailto:me@example.com".to_owned(),
                is_from_me: true,
                text: Some("Hello!".to_owned()),
                subject: None,
                rich_runs: Vec::new(),
                timestamp_ns: Some(1_798_062_000_000_000_000),
                verified_pq3: true,
                reply_to_guid: None,
                effect: None,
                is_audio_message: false,
                audio_peaks: None,
                attachments: Vec::new(),
                balloon: None,
                link_preview_image_path: None,
                active_reactions: Vec::new(),
                edits: Vec::new(),
                unsent: false,
                delivery: DeliveryStatus::Sent,
                read_by: Vec::new(),
            },
            is_new_incoming: false,
        });

        let msgs = ui.messages_by_chat.get("mailto:alice@example.com").unwrap();
        assert_eq!(msgs.len(), 1, "optimistic bubble must never duplicate");
        assert_eq!(msgs[0].guid, "WIRE-UUID-9999");
        assert_eq!(msgs[0].delivery, DeliveryStatus::Sent);
    }

    #[test]
    fn project_message_item_normalizes_reply_guid_and_strips_obj_char() {
        let parent_uuid = "A1B2C3D4-E5F6-7890-ABCD-EF1234567890";

        // 1. Photo attachment with pure U+FFFC text -> text becomes None + normalized reply_to_guid.
        let photo_msg = StoredMessage {
            guid: "MSG-PHOTO-OBJ".to_owned(),
            chat_id: "mailto:alice@example.com".to_owned(),
            sender: "mailto:alice@example.com".to_owned(),
            is_from_me: false,
            text: Some("\u{FFFC}".to_owned()),
            reply_to_guid: Some(format!("r:0:0:39:{parent_uuid}")),
            attachments: vec![StoredAttachment {
                guid: "ATT-1".to_owned(),
                filename: Some("img.jpg".to_owned()),
                mime_type: Some("image/jpeg".to_owned()),
                ..Default::default()
            }],
            ..Default::default()
        };
        let proj = project_message_item(&photo_msg, None, None, Vec::new());
        assert_eq!(proj.reply_to_guid.as_deref(), Some(parent_uuid));
        assert_eq!(proj.text, None);
        assert_eq!(preview_for_message(&proj), "Photo");

        // 2. Caption + U+FFFC strips only U+FFFC and keeps caption.
        let caption_msg = StoredMessage {
            guid: "MSG-CAP-OBJ".to_owned(),
            chat_id: "mailto:alice@example.com".to_owned(),
            sender: "mailto:alice@example.com".to_owned(),
            is_from_me: false,
            text: Some("\u{FFFC} Sunset on M4 Max".to_owned()),
            reply_to_guid: Some(format!("p:0/{parent_uuid}")),
            attachments: vec![StoredAttachment {
                guid: "ATT-2".to_owned(),
                filename: Some("sunset.jpg".to_owned()),
                mime_type: Some("image/jpeg".to_owned()),
                ..Default::default()
            }],
            ..Default::default()
        };
        let proj_cap = project_message_item(&caption_msg, None, None, Vec::new());
        assert_eq!(proj_cap.reply_to_guid.as_deref(), Some(parent_uuid));
        assert_eq!(proj_cap.text.as_deref(), Some("Sunset on M4 Max"));

        // 3. Orphan U+FFFC with no attachments/balloon/audio/subject -> clean muted placeholder.
        let orphan_msg = StoredMessage {
            guid: "MSG-ORPHAN-OBJ".to_owned(),
            chat_id: "mailto:alice@example.com".to_owned(),
            sender: "mailto:alice@example.com".to_owned(),
            is_from_me: false,
            text: Some("\u{FFFC}\u{FFFC}".to_owned()),
            reply_to_guid: Some(format!("bp:{parent_uuid}")),
            ..Default::default()
        };
        let proj_orphan = project_message_item(&orphan_msg, None, None, Vec::new());
        assert_eq!(proj_orphan.reply_to_guid.as_deref(), Some(parent_uuid));
        assert_eq!(proj_orphan.text.as_deref(), Some("Attachment unavailable"));
    }

    #[test]
    fn recoverable_send_transport_error_classification_and_retry_helper() {
        assert!(is_recoverable_send_transport_error(&IMessageError::Apns(
            "packed kcache index 39 out of range".into()
        )));
        assert!(is_recoverable_send_transport_error(&IMessageError::Network(
            "courier EOF".into()
        )));
        assert!(is_recoverable_send_transport_error(&IMessageError::Io(
            io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe")
        )));
        assert!(!is_recoverable_send_transport_error(&IMessageError::Protocol(
            "peer requires PQ3/Tetra".into()
        )));
        assert!(!is_recoverable_send_transport_error(&IMessageError::Auth(
            "expired token".into()
        )));
        assert!(!is_recoverable_send_transport_error(&IMessageError::Storage(
            "missing attachment file".into()
        )));

        // Non-transport error must never trigger a reconnect or drop a worker.
        let dir = temp_dir("send-retry-classify");
        let (_cmd_tx, cmd_rx) = unbounded();
        let (event_tx, _event_rx) = unbounded();
        let mut worker = BackendWorker::new(dir.clone(), cmd_rx, event_tx, None);
        assert!(
            !worker.reconnect_for_send_retry("text send", &IMessageError::Protocol("bad".into()))
        );
        assert_eq!(worker.reconnect_attempt, 0);
        // Disconnected worker hitting a transport error enters backoff and reports not ready to retry.
        assert!(
            !worker.reconnect_for_send_retry("text send", &IMessageError::Network("eof".into()))
        );
        assert_eq!(worker.reconnect_attempt, 1);
        worker.shutdown_media_worker();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn facetime_service_certs_persistence_and_graceful_missing_creds() {
        let dir = temp_dir("ft-service-certs");
        std::fs::create_dir_all(&dir).unwrap();

        // 1. Legacy config.json without service_certs loads cleanly.
        std::fs::write(
            dir.join("config.json"),
            r#"{"apple_id_email":"user@example.com","default_handle":"tel:+14155550100"}"#,
        )
        .unwrap();
        let legacy = load_imsg_config(&dir);
        assert!(legacy.service_certs.is_empty());

        // 2. Saving multi-service certs in config.json is transparently loaded into LocalStore.
        let mut cfg = legacy;
        cfg.service_certs
            .insert(MADRID_SERVICE.to_owned(), vec![1, 2, 3, 4]);
        cfg.service_certs
            .insert(FACETIME_MULTI_SERVICE.to_owned(), vec![5, 6, 7, 8]);
        cfg.service_certs
            .insert(FACETIME_ESS_SERVICE.to_owned(), vec![9, 10, 11, 12]);
        save_imsg_config(&dir, &cfg).unwrap();

        let (_cmd_tx, cmd_rx) = unbounded();
        let (event_tx, _event_rx) = unbounded();
        let mut worker = BackendWorker::new(dir.clone(), cmd_rx, event_tx, None);
        let multi = worker
            .ensure_facetime_service_cert(FACETIME_MULTI_SERVICE)
            .expect("must load persisted facetime.multi cert without network");
        assert_eq!(multi, vec![5, 6, 7, 8]);
        assert_eq!(
            worker.store.service_cert(FACETIME_MULTI_SERVICE),
            Some(&[5, 6, 7, 8][..])
        );

        // 3. Missing service cert with no Apple credentials returns a clear non-crashing error.
        let missing_err = worker
            .ensure_facetime_service_cert("com.apple.private.alloy.missing.test")
            .unwrap_err();
        assert!(missing_err.contains("FaceTime IDS certificate unavailable"));

        // 4. Missing NGM identity returns a clear error instead of allowing unsigned QR uploads.
        assert!(worker.load_local_ngm_signing_scalar().is_err());

        // 5. Real NgmIdentity persisted to ngm_identity.json loads exact 32-byte scalar.
        let ngm = NgmIdentity::generate().unwrap();
        ngm.save_json(&dir.join("ngm_identity.json")).unwrap();
        assert_eq!(
            worker.load_local_ngm_signing_scalar().unwrap(),
            *ngm.device_scalar()
        );

        worker.shutdown_media_worker();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn c120_outbound_retry_cache_caps_retries_and_targets_only_failing_device() {
        let mut cache = OutboundRetryCache::default();
        let mut msg = IMMessage::new_text(
            "hello multi-device",
            vec!["mailto:peer@example.com".into()],
            "mailto:me@example.com".into(),
        );
        msg.id = "aaaa1111-2222-4333-8444-555566667777".into();
        cache.record(&msg);

        let dev_a = vec![0xAA; 32];
        let dev_b = vec![0xBB; 32];

        // Non-Tetra error (status != 200 and no "Tetra" substring) must NOT trigger retry.
        assert!(
            cache
                .plan_c120_retry(
                    Some("AAAA1111-2222-4333-8444-555566667777"),
                    Some(500),
                    Some("transient server fault"),
                    Some("mailto:peer@example.com"),
                    Some(&dev_a),
                )
                .is_none()
        );

        // First c=120 Tetra error for dev_a produces a retry plan (case-insensitive GUID).
        let plan_a = cache
            .plan_c120_retry(
                Some("AAAA1111-2222-4333-8444-555566667777"),
                Some(200),
                Some("TetraAKE-0 missingRegisteredKeysHash"),
                Some("mailto:peer@example.com"),
                Some(&dev_a),
            )
            .expect("first c=120 for dev_a must plan retry");
        assert_eq!(plan_a.guid, "AAAA1111-2222-4333-8444-555566667777");
        assert_eq!(plan_a.sender.as_deref(), Some("mailto:peer@example.com"));
        assert_eq!(plan_a.sender_token, dev_a);
        assert_eq!(plan_a.msg.text, "hello multi-device");

        // Second c=120 for the SAME (guid, dev_a) MUST be suppressed (1 retry max!).
        assert!(
            cache
                .plan_c120_retry(
                    Some("AAAA1111-2222-4333-8444-555566667777"),
                    Some(200),
                    Some("TetraRatchetingErrors"),
                    Some("mailto:peer@example.com"),
                    Some(&dev_a),
                )
                .is_none()
        );

        // A sibling device dev_b for the same GUID still gets its single retry via error.contains("Tetra").
        let plan_b = cache
            .plan_c120_retry(
                Some("aaaa1111-2222-4333-8444-555566667777"),
                None,
                Some("secondary-TetraRatchetingErrors"),
                Some("mailto:peer@example.com"),
                Some(&dev_b),
            )
            .expect("sibling device dev_b gets its own single retry");
        assert_eq!(plan_b.sender_token, dev_b);

        // Token filtering selects ONLY the failing device and never resends to healthy siblings.
        let peer_id = IdsMessageIdentity::generate().unwrap();
        let make_target = |tok: Vec<u8>| DeviceTarget {
            participant: "mailto:peer@example.com".into(),
            push_token: tok,
            session_token: vec![1, 2, 3],
            identity: peer_id.public_identity(),
            ngm: None,
            tetra: None,
            capabilities: imsg::messages::PeerCapabilities::default(),
            linked_uris: vec![],
        };
        let filtered = filter_targets_for_token(
            vec![make_target(dev_a.clone()), make_target(dev_b.clone())],
            &dev_a,
        );
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].push_token, dev_a);

        // Bounded ring eviction at RECENT_OUTBOUND_RETRY_CAP (32) drops oldest entry and prunes retried set.
        for idx in 0..RECENT_OUTBOUND_RETRY_CAP {
            let mut m = msg.clone();
            m.id = format!("RING-MSG-{idx:04}");
            cache.record(&m);
        }
        assert_eq!(cache.entries.len(), RECENT_OUTBOUND_RETRY_CAP);
        assert!(
            cache.retried.is_empty(),
            "evicting oldest GUID must prune its entries from retried set"
        );
        assert!(
            cache
                .plan_c120_retry(
                    Some("AAAA1111-2222-4333-8444-555566667777"),
                    Some(200),
                    Some("Tetra"),
                    Some("mailto:peer@example.com"),
                    Some(&vec![0xCC; 32]),
                )
                .is_none(),
            "evicted GUID must no longer trigger retry"
        );
    }

    #[test]
    fn messenger_state_json_roundtrip_survives_handoff_and_kem768_continuation() {
        use imsg::messages::TOPIC_MADRID;
        use imsg::tetra_session::{TetraConversationIds, TetraSessionState};

        let (_, id) = random_uuid();
        let dir = std::env::temp_dir().join(format!("enclave-msg-state-rt-{}", &id[..8]));
        let _ = std::fs::remove_dir_all(&dir);
        ensure_dir_0700(&dir).unwrap();

        // Missing file is tolerated cleanly.
        assert_eq!(
            read_persisted_messenger_state(&dir).unwrap(),
            (MessengerStateLoadOutcome::Missing, None)
        );

        // Corrupt file is quarantined to `.corrupt-<ts>` and tolerated cleanly without panicking.
        std::fs::write(messenger_state_path(&dir), b"{not valid json").unwrap();
        assert_eq!(
            read_persisted_messenger_state(&dir).unwrap(),
            (MessengerStateLoadOutcome::Corrupt, None)
        );
        assert!(
            !messenger_state_path(&dir).exists(),
            "corrupt messenger_state.json must be quarantined"
        );
        let quarantined = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(&format!("{MESSENGER_STATE_FILENAME}.corrupt-"))
            });
        assert!(quarantined, "quarantined .corrupt-* backup must exist");

        // Real PQ3 session across simulated daemon -> GUI -> daemon handoff.
        let alice_ngm = NgmIdentity::generate().unwrap();
        let bob_ngm = NgmIdentity::generate().unwrap();
        let alice_pub = alice_ngm.device_public_compact();
        let bob_pub = bob_ngm.device_public_compact();
        let bob_bundle = imsg::tetra::bundle_for(&bob_ngm, &bob_pub).unwrap();
        let alice_tok = vec![0xA1; 32];
        let bob_tok = vec![0xB2; 32];

        let ids = TetraConversationIds {
            sender_uri: b"mailto:alice@example.com".to_vec(),
            sender_push_token: alice_tok.clone(),
            sender_id_pub: alice_pub.to_vec(),
            receiver_uri: b"mailto:bob@example.com".to_vec(),
            receiver_push_token: bob_tok,
            receiver_id_pub: bob_pub.to_vec(),
        };
        let mut alice = TetraSessionState::from_sender(&alice_ngm, &bob_bundle, &ids).unwrap();

        // 1. Daemon receives msg 1 (initiation), saves messenger_state.json atomically (0600).
        let msg1 = alice
            .seal_message_with_aad(&alice_ngm, b"hello init", TOPIC_MADRID.as_bytes())
            .unwrap();
        let mut bob_daemon =
            TetraSessionState::from_receiver_wire(&bob_ngm, msg1.wire(), &ids, &alice_pub)
                .unwrap();
        assert_eq!(
            bob_daemon
                .open_message_with_aad(&msg1, TOPIC_MADRID.as_bytes())
                .unwrap(),
            b"hello init"
        );
        let state_after_daemon = PersistedMessengerState {
            tetra_sessions: bob_daemon.dump_state().unwrap(),
            ec_counters: "{\"a1\":3}".to_owned(),
            ec_recv_windows: "{}".to_owned(),
        };
        save_persisted_messenger_state_atomic(&dir, &state_after_daemon).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(messenger_state_path(&dir))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "messenger_state.json must be mode 0600");
        }
        drop(bob_daemon);

        // 2. GUI loads messenger_state.json, decrypts continuation msg 2 (no registered keys),
        //    sends a reply (publishing ML-KEM-768 key), and flushes before closing.
        let (outcome_gui, loaded_gui_opt) = read_persisted_messenger_state(&dir).unwrap();
        assert_eq!(outcome_gui, MessengerStateLoadOutcome::Loaded);
        let loaded_gui = loaded_gui_opt.expect("GUI loads messenger_state");
        // Verify Debug redacts serialized ratchet key material.
        let dbg_str = format!("{loaded_gui:?}");
        assert!(!dbg_str.contains("rootKey"), "Debug must redact ratchet keys");
        assert_eq!(loaded_gui.ec_counters, "{\"a1\":3}");
        let mut bob_gui = TetraSessionState::load_state(&loaded_gui.tetra_sessions).unwrap();
        let msg2 = alice
            .seal_message_with_aad(&alice_ngm, b"continuation after handoff", TOPIC_MADRID.as_bytes())
            .unwrap();
        assert_eq!(
            bob_gui
                .open_message_with_aad(&msg2, TOPIC_MADRID.as_bytes())
                .unwrap(),
            b"continuation after handoff"
        );
        let gui_reply = bob_gui
            .seal_message_with_aad(&bob_ngm, b"reply from gui", TOPIC_MADRID.as_bytes())
            .unwrap();
        let state_after_gui = PersistedMessengerState {
            tetra_sessions: bob_gui.dump_state().unwrap(),
            ec_counters: "{\"a1\":4}".to_owned(),
            ec_recv_windows: "{}".to_owned(),
        };
        save_persisted_messenger_state_atomic(&dir, &state_after_gui).unwrap();
        drop(bob_gui);

        // 3. Alice processes GUI's reply and sends msg 3 carrying a 1088-byte ML-KEM-768 encap
        //    with used_registered_keys = None. Resumed daemon reloads and decrypts cleanly!
        assert_eq!(
            alice
                .open_message_with_aad(&gui_reply, TOPIC_MADRID.as_bytes())
                .unwrap(),
            b"reply from gui"
        );
        let msg3 = alice
            .seal_message_with_aad(&alice_ngm, b"kem768 after reboot", TOPIC_MADRID.as_bytes())
            .unwrap();
        assert!(msg3.wire().used_registered_keys.is_none());
        assert_eq!(msg3.wire().kem_encap.as_deref().map(<[u8]>::len), Some(1088));

        let (outcome_d2, loaded_daemon2_opt) = read_persisted_messenger_state(&dir).unwrap();
        assert_eq!(outcome_d2, MessengerStateLoadOutcome::Loaded);
        let loaded_daemon2 = loaded_daemon2_opt.expect("Daemon reloads messenger_state");
        assert_eq!(loaded_daemon2.ec_counters, "{\"a1\":4}");
        let mut bob_daemon2 =
            TetraSessionState::load_state(&loaded_daemon2.tetra_sessions).unwrap();
        assert_eq!(
            bob_daemon2
                .open_message_with_aad(&msg3, TOPIC_MADRID.as_bytes())
                .unwrap(),
            b"kem768 after reboot"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
