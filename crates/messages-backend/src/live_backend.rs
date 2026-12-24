//! Live `aurora-imsg` backend worker (`LiveImsgBackend`), `LocalStore` projection,
//! MMCS attachment transfers, CloudKit Messages-in-iCloud sync, Doctor diagnostics,
//! and guided 4-step account setup with Aurora SEP BAA auto-detection.

use std::collections::{HashMap, HashSet};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crossbeam_channel::{Receiver, RecvTimeoutError, Sender, unbounded};
use imsg::adi_provision::{DeviceHeaders, provision_direct};
use imsg::anisette::{AnisetteConfig, AnisetteProvider, DirectAnisette, MacAnisetteProvider};
use imsg::apns::{
    CourierLifecycle, PushIdentity, PushKey, RsaPrivateKey, obtain_push_identity,
    obtain_push_identity_aurora_sep,
};
use imsg::aurora_baa::AuroraBaaClient;
use imsg::balloons::{ParsedBalloon, classify_balloon};
use imsg::client::{AuthOutcome, Client};
use imsg::cloud_records::{
    ATTACHMENT_MANATEE_ZONE, CLOUD_ENRICHMENT_VERSION, sync_messages_from_icloud,
    sync_recent_messages_fast,
};
use imsg::csr::{IdsRegistrationRsaKeyPair, cert_validity_unix};
use imsg::error::{IMessageError, Result as ImsgResult};
use imsg::ids::{
    AuthSignatureMaterial, BaaSigner, IdsAuthMaterial, IdsClient, RemoteBaaSigner,
    build_register_request, device_ua, local_hardware_serial,
};
use imsg::keychain_recovery::{
    is_pet_reauth_required, list_escrow_devices, recover_messages3_pcs_key_with_pet,
};
use imsg::message_ops::{
    AttachmentXml, GroupPhotoPayload, MessageEffect, ParticipantChange, Reaction, ReactionPayload,
    RenamePayload, RichTextRun, TypingPayload, UrlPreviewPayload,
};
use imsg::messages::{
    DeviceTarget, IMMessage, IdSigningKey, IdsMessageIdentity, Messenger, ReceivedEvent,
    TOPIC_MADRID, TOPIC_PRIVATE_IDS, random_uuid,
};
use imsg::mmcs_upload::{MmcsConfig, parse_image_dimensions, prepare_attachment, upload_attachment};
use imsg::nac::{NacProvider, PureRustNacProvider};
use imsg::ngm::NgmIdentity;
use imsg::pcs_zone;
use imsg::recover::RecoverySecret;
use imsg::store::{
    LocalStore, StoredAttachment, StoredCapabilities, StoredConversation, StoredEdit,
    StoredMessage, StoredPeerDevice, StoredReaction,
};
use messages_types::{
    ActiveReaction, BackendCommand, BackendEvent, BackendHandle, ChatSummary, ConnectionState,
    DeliveryStatus, DoctorReport, EncryptionTier, EscrowDeviceSummary, MessageItem,
    ReachabilityState, ReceiptKind, SendMessageReq, SetupStep, normalize_handle,
    preview_for_message,
};
use rust_glass::Waker;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::contacts::ContactsStore;
use crate::desktop::{DesktopNotifier, ensure_dir_0700, load_ui_prefs, write_atomic_0600};

const MSG_ZONE: &str = "messageManateeZone";
const ATTACHMENTS_DIRNAME: &str = "attachments";
const DELETED_CHATS_FILENAME: &str = "deleted_chats.json";
const APPLE_EPOCH_OFFSET_SECS: u64 = 978_307_200;
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(240);

/// Internal command envelope sent from UI thread to the background worker thread.
enum WorkerMsg {
    Command(BackendCommand),
    RequestChatHistory(String),
}

/// Persisted `imsg` CLI-compatible `config.json` layout.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct ImsgConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    apple_id_email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    default_handle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    baa_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    baa_cmd: Option<String>,
}

/// Active APNs courier + IDS signing key bundle.
struct CourierBundle {
    lifecycle: CourierLifecycle,
    messenger: Messenger,
    ids_cert: Vec<u8>,
    ids_key: RsaPrivateKey,
    sep_baa_active: bool,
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

/// Live `aurora-imsg` backend owning a dedicated worker thread, `LocalStore`, `ContactsStore`,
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
            .name("aurora-imsg-worker".to_owned())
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

struct BackendWorker {
    state_dir: PathBuf,
    cmd_rx: Receiver<WorkerMsg>,
    event_tx: Sender<BackendEvent>,
    waker: Option<Waker>,

    store: LocalStore,
    contacts: ContactsStore,
    notifier: DesktopNotifier,
    muted_chat_ids: HashSet<String>,
    deleted_chat_ids: HashSet<String>,
    self_handle: Option<String>,

    /// Runtime caches for fields not persisted directly in `LocalStore`.
    msg_balloons: HashMap<String, ParsedBalloon>,
    msg_rich_runs: HashMap<String, Vec<RichTextRun>>,
    attachment_xml_cache: HashMap<(String, String), AttachmentXml>,
    device_target_cache: HashMap<String, Vec<DeviceTarget>>,

    window_focused: bool,
    user_typing: bool,
    auto_sync_icloud: bool,
    pending_2fa: PendingTwoFa,
    pending_pcs_auth: PendingPcsRecoveryAuth,

    bundle: Option<CourierBundle>,
    needs_setup: bool,
    reconnect_attempt: u32,
    next_reconnect_at: Option<Instant>,
    last_keepalive_at: Instant,
    shutdown: bool,
}

impl BackendWorker {
    fn new(
        state_dir: PathBuf,
        cmd_rx: Receiver<WorkerMsg>,
        event_tx: Sender<BackendEvent>,
        waker: Option<Waker>,
    ) -> Self {
        let _ = ensure_dir_0700(&state_dir);
        let store = LocalStore::open(&state_dir).unwrap_or_else(|err| {
            log::warn!(
                "Failed to open LocalStore at {}: {err}; starting with fresh store",
                state_dir.display()
            );
            let fallback = state_dir.join("recovery-store");
            LocalStore::open(&fallback).expect("fallback LocalStore open")
        });
        let contacts = ContactsStore::load(&state_dir).unwrap_or_else(|err| {
            log::warn!("Failed to load contacts.json: {err}; starting empty");
            ContactsStore::empty(&state_dir)
        });
        let ui_prefs = load_ui_prefs(&state_dir);
        let notifier = DesktopNotifier::from_prefs(&ui_prefs);
        let deleted_chat_ids = load_deleted_chats(&state_dir);
        let self_handle = resolve_handle_opt(&state_dir);

        Self {
            state_dir,
            cmd_rx,
            event_tx,
            waker,
            store,
            contacts,
            notifier,
            muted_chat_ids: ui_prefs.muted_chat_ids,
            deleted_chat_ids,
            self_handle,
            msg_balloons: HashMap::new(),
            msg_rich_runs: HashMap::new(),
            attachment_xml_cache: HashMap::new(),
            device_target_cache: HashMap::new(),
            window_focused: true,
            user_typing: false,
            auto_sync_icloud: ui_prefs.auto_sync_icloud,
            pending_2fa: PendingTwoFa::default(),
            pending_pcs_auth: PendingPcsRecoveryAuth::default(),
            bundle: None,
            needs_setup: false,
            reconnect_attempt: 0,
            next_reconnect_at: None,
            last_keepalive_at: Instant::now(),
            shutdown: false,
        }
    }

    fn emit(&self, event: BackendEvent) {
        let _ = self.event_tx.send(event);
        if let Some(w) = &self.waker {
            w.wake();
        }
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
            self.attempt_connect();
            // Default automatic Messages-in-iCloud past chat sync on startup when enabled
            // and pcs_messages3.bin is already unlocked.
            if self.auto_sync_icloud && pcs_present {
                self.cmd_cloudkit_sync();
            }
        }

        // 2. Main event/command loop (zero busy-spin).
        while !self.shutdown {
            // Drain all pending UI commands first.
            while let Ok(msg) = self.cmd_rx.try_recv() {
                self.handle_worker_msg(msg);
                if self.shutdown {
                    return;
                }
            }

            if self.needs_setup {
                // Block indefinitely in the kernel waiting for Setup/Contact/Doctor/Shutdown commands.
                match self.cmd_rx.recv() {
                    Ok(msg) => self.handle_worker_msg(msg),
                    Err(_) => return,
                }
                continue;
            }

            if self.bundle.is_none() {
                // Reconnecting with exponential backoff while staying instantly responsive to commands.
                let wait = self
                    .next_reconnect_at
                    .map(|at| at.saturating_duration_since(Instant::now()))
                    .unwrap_or(Duration::ZERO);
                if !wait.is_zero() {
                    match self.cmd_rx.recv_timeout(wait) {
                        Ok(msg) => {
                            self.handle_worker_msg(msg);
                            continue;
                        }
                        Err(RecvTimeoutError::Timeout) => {}
                        Err(RecvTimeoutError::Disconnected) => return,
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
            let poll_slice = if self.user_typing {
                Duration::from_millis(150)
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
        self.emit(BackendEvent::ConnectionChanged(ConnectionState::Connecting));

        match open_courier_bundle(&self.state_dir, &handle) {
            Ok(mut bundle) => {
                let _ = self.store.restore_messenger(&mut bundle.messenger);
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
                    let _ = self.store.save();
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
            }
            Err(err) => {
                self.handle_transport_drop(&err.to_string());
            }
        }
    }

    fn handle_transport_drop(&mut self, error: &str) {
        // Attempt one fast in-place APNs reconnect preserving the existing CourierLifecycle
        // (and PQ3/Tetra ratchet state) before dropping into exponential backoff.
        if let Some(bundle) = self.bundle.as_mut() {
            let _ = self.store.snapshot_messenger(&bundle.messenger);
            let _ = self.store.save();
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

        self.bundle = None;
        self.reconnect_attempt = self.reconnect_attempt.saturating_add(1);
        let backoff_secs = (1u64 << self.reconnect_attempt.min(5)).min(30);
        self.next_reconnect_at = Some(Instant::now() + Duration::from_secs(backoff_secs));
        self.emit(BackendEvent::ConnectionChanged(
            ConnectionState::Reconnecting {
                attempt: self.reconnect_attempt,
                last_error: error.to_owned(),
            },
        ));
    }

    fn handle_worker_msg(&mut self, msg: WorkerMsg) {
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
                if let Some(bundle) = self.bundle.as_ref() {
                    let _ = self.store.snapshot_messenger(&bundle.messenger);
                    let _ = self.store.save();
                }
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
                    self.emit(BackendEvent::Toast {
                        is_warning: true,
                        message: format!("vCard import failed: {err}"),
                    });
                }
            },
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

    fn cmd_send_message(&mut self, req: SendMessageReq) {
        let Some(handle) = self.self_handle.clone() else {
            self.emit(BackendEvent::MessageSendFailed {
                chat_id: req.chat_id,
                guid: req.client_temp_guid,
                error: "Account not configured".to_owned(),
            });
            return;
        };
        if self.bundle.is_none() {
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

        let result: ImsgResult<(String, Vec<StoredAttachment>, Option<ParsedBalloon>)> = (|| {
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
                    let msg_id = random_positive_i32();
                    let uploaded = {
                        let bundle = self.bundle.as_mut().ok_or_else(|| {
                            IMessageError::Network("APNs courier disconnected".into())
                        })?;
                        upload_attachment(
                            &mut bundle.messenger.courier,
                            &agent,
                            &mmcs_cfg,
                            &prepared,
                            msg_id,
                        )?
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

                let bundle = self
                    .bundle
                    .as_mut()
                    .ok_or_else(|| IMessageError::Network("APNs courier disconnected".into()))?;
                let signer = IdSigningKey::Rsa {
                    key: &bundle.ids_key,
                    cert_der: &bundle.ids_cert,
                };
                let wire_guid = bundle.messenger.send_with_5032_retry(
                    &msg,
                    &norm_recipients,
                    &signer,
                    Duration::from_secs(4),
                )?;
                Ok((wire_guid, stored_atts, None))
            } else if let Some(url) = &req.url_preview {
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
                    participants: participants.clone(),
                    group_id: Some(group_id.clone()),
                    group_name: req.group_name.clone(),
                };
                let bundle = self
                    .bundle
                    .as_mut()
                    .ok_or_else(|| IMessageError::Network("APNs courier disconnected".into()))?;
                let wire_guid = bundle.messenger.send_url_preview(&payload, &targets)?;
                Ok((
                    wire_guid,
                    Vec::new(),
                    Some(ParsedBalloon::UrlPreview(payload)),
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

                let bundle = self
                    .bundle
                    .as_mut()
                    .ok_or_else(|| IMessageError::Network("APNs courier disconnected".into()))?;
                let signer = IdSigningKey::Rsa {
                    key: &bundle.ids_key,
                    cert_der: &bundle.ids_cert,
                };
                let wire_guid = bundle.messenger.send_with_5032_retry(
                    &msg,
                    &norm_recipients,
                    &signer,
                    Duration::from_secs(4),
                )?;
                Ok((wire_guid, Vec::new(), None))
            }
        })();

        match result {
            Ok((wire_guid, stored_atts, balloon)) => {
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
                if let Some(b) = balloon.clone() {
                    self.msg_balloons.insert(stored.guid.clone(), b);
                }
                if !req.rich_runs.is_empty() {
                    self.msg_rich_runs
                        .insert(stored.guid.clone(), req.rich_runs.clone());
                }
                if let Some(bundle) = self.bundle.as_ref() {
                    let _ = self.store.snapshot_messenger(&bundle.messenger);
                }
                let _ = self.store.save();

                let item = project_message_item(
                    &stored,
                    self.self_handle.as_deref(),
                    balloon,
                    req.rich_runs,
                );
                if let Some(chat) = self.project_chat_by_id(&chat_id) {
                    self.emit(BackendEvent::GroupMetadataUpdated { chat });
                }
                self.emit(BackendEvent::MessageUpserted {
                    chat_id: chat_id.clone(),
                    message: item,
                    is_new_incoming: false,
                });
                self.emit(BackendEvent::MessageSendConfirmed {
                    chat_id,
                    client_temp_guid: req.client_temp_guid,
                    wire_guid: stored.guid,
                });
            }
            Err(err) => {
                let err_str = err.to_string();
                log::warn!("SendMessage failed: {err_str}");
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
        let _ = self.store.save();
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
        // Return immediately if already cached on disk, and detect CloudKit-backed attachments.
        let mut cloudkit_locator: Option<(String, String, Option<String>, Option<String>)> = None;
        if let Some(msg) = self.store.get_message(&msg_guid) {
            if let Some(att) = msg.attachments.iter().find(|a| a.guid == attachment_guid) {
                if let Some(existing_path) = att.local_path.as_deref() {
                    let p = PathBuf::from(existing_path);
                    if p.exists() {
                        self.emit(BackendEvent::AttachmentReady {
                            msg_guid,
                            attachment_guid,
                            local_path: p,
                        });
                        return;
                    }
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
            }
        }

        if let Some((zone_name, rec_name, filename_opt, mime_opt)) = cloudkit_locator {
            self.emit(BackendEvent::AttachmentProgress {
                msg_guid: msg_guid.clone(),
                attachment_guid: attachment_guid.clone(),
                fraction: 0.25,
            });
            match self.download_cloudkit_attachment(
                &zone_name,
                &rec_name,
                &msg_guid,
                filename_opt.as_deref(),
                mime_opt.as_deref(),
            ) {
                Ok(out_path) => {
                    self.update_attachment_local_path(
                        &chat_id,
                        &msg_guid,
                        &attachment_guid,
                        &out_path,
                    );
                    self.emit(BackendEvent::AttachmentProgress {
                        msg_guid: msg_guid.clone(),
                        attachment_guid: attachment_guid.clone(),
                        fraction: 1.0,
                    });
                    self.emit(BackendEvent::AttachmentReady {
                        msg_guid,
                        attachment_guid,
                        local_path: out_path,
                    });
                }
                Err(err) => {
                    self.emit(BackendEvent::Toast {
                        is_warning: true,
                        message: format!("iCloud attachment download failed: {err}"),
                    });
                }
            }
            return;
        }

        let key = (msg_guid.to_uppercase(), attachment_guid.clone());
        let Some(att_xml) = self.attachment_xml_cache.get(&key).cloned() else {
            self.emit(BackendEvent::Toast {
                is_warning: true,
                message: "Attachment download metadata unavailable for this message".to_owned(),
            });
            return;
        };

        self.emit(BackendEvent::AttachmentProgress {
            msg_guid: msg_guid.clone(),
            attachment_guid: attachment_guid.clone(),
            fraction: 0.25,
        });

        let mmcs_cfg = build_mmcs_config(&self.state_dir);
        let download_res = match self.bundle.as_mut() {
            Some(bundle) => bundle.messenger.download_attachment(&att_xml, &mmcs_cfg),
            None => Err(IMessageError::Network("not connected to APNs".into())),
        };

        match download_res {
            Ok(bytes) => {
                let att_dir = self.state_dir.join(ATTACHMENTS_DIRNAME);
                match save_downloaded_attachment(&att_dir, &msg_guid, 0, &att_xml.name, &bytes) {
                    Ok(out_path) => {
                        self.update_attachment_local_path(
                            &chat_id,
                            &msg_guid,
                            &attachment_guid,
                            &out_path,
                        );
                        self.emit(BackendEvent::AttachmentProgress {
                            msg_guid: msg_guid.clone(),
                            attachment_guid: attachment_guid.clone(),
                            fraction: 1.0,
                        });
                        self.emit(BackendEvent::AttachmentReady {
                            msg_guid,
                            attachment_guid,
                            local_path: out_path,
                        });
                    }
                    Err(err) => {
                        self.emit(BackendEvent::Toast {
                            is_warning: true,
                            message: format!("Failed to save attachment: {err}"),
                        });
                    }
                }
            }
            Err(err) => {
                self.emit(BackendEvent::Toast {
                    is_warning: true,
                    message: format!("Attachment download failed: {err}"),
                });
            }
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
                } => {
                    let is_from_me = self.self_handle.as_deref().is_some_and(|me| {
                        normalize_handle(&sender).eq_ignore_ascii_case(&normalize_handle(me))
                    });
                    let chat_id = resolve_incoming_chat_id(
                        &msg.group_id,
                        &msg.participants,
                        &sender,
                        self.self_handle.as_deref(),
                    );
                    self.deleted_chat_ids.remove(&chat_id);

                    let msg_guid = msg.id.to_uppercase();
                    if !msg.rich_text.is_empty() {
                        self.msg_rich_runs
                            .insert(msg_guid.clone(), msg.rich_text.clone());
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
                                if let Ok(bytes) =
                                    bundle.messenger.download_attachment(att, &mmcs_cfg)
                                {
                                    if let Ok(saved_path) = save_downloaded_attachment(
                                        &att_dir, &msg_guid, idx, &att.name, &bytes,
                                    ) {
                                        local_path =
                                            Some(saved_path.to_string_lossy().into_owned());
                                        self.emit(BackendEvent::AttachmentReady {
                                            msg_guid: msg_guid.clone(),
                                            attachment_guid: att_guid.clone(),
                                            local_path: saved_path,
                                        });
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
                        });
                    }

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
                        timestamp_ns: Some(now_unix_ns()),
                        is_from_me,
                        verified,
                        reply_to_guid: msg.reply_to_guid.clone(),
                        effect_id: msg.effect.clone(),
                        is_audio_message: msg.is_audio_message,
                        attachments: stored_attachments,
                        ..Default::default()
                    };
                    let is_new = self.store.upsert_message(stored.clone());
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

                    // Send automatic delivery receipt (`c = 101`) when requested by peer.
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
                    let is_from_me = self.self_handle.as_deref().is_some_and(|me| {
                        normalize_handle(&sender).eq_ignore_ascii_case(&normalize_handle(me))
                    });
                    let chat_id = resolve_incoming_chat_id(
                        payload.sender_guid.as_deref().unwrap_or(""),
                        &payload.participants,
                        &sender,
                        self.self_handle.as_deref(),
                    );
                    let guid = meta
                        .uuid
                        .clone()
                        .unwrap_or_else(|| random_uuid().1)
                        .to_uppercase();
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
                        ..Default::default()
                    };
                    let is_new = self.store.upsert_message(stored.clone());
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
                    if !sender.is_empty() {
                        let chat_id = resolve_incoming_chat_id(
                            payload.group_id.as_deref().unwrap_or(""),
                            &payload.participants,
                            &sender,
                            self.self_handle.as_deref(),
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
                ReceivedEvent::Delivered { ref uuid, .. }
                | ReceivedEvent::Read { ref uuid, .. }
                | ReceivedEvent::Played { ref uuid, .. } => {
                    if self.store.apply_event(&ev) {
                        mutated = true;
                        if let Some(u) = uuid {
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
                } => {
                    let detail = error.unwrap_or_else(|| format!("status={status:?}"));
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
                ReceivedEvent::RegistrationRefreshRequired { command } => {
                    log::warn!("IDS server requested registration refresh (command={command})");
                    self.emit(BackendEvent::Toast {
                        is_warning: true,
                        message: "Apple requested IDS registration refresh".to_owned(),
                    });
                }
                _ => {}
            }
        }

        if mutated {
            self.persist_messenger_state();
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
        self.emit(BackendEvent::CloudKitSyncProgress {
            synced_messages: 0,
            running: true,
            status_text: "Connecting to iCloud Messages...".to_owned(),
        });

        let key_path = pcs_messages3_path(&self.state_dir);
        let mut raw_key = match std::fs::read(&key_path) {
            Ok(bytes) => bytes,
            Err(err) => {
                let msg = format!(
                    "PCS Messages3 key not found at {} ({err}) — unlock iCloud Keychain to sync history",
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
        };

        let (client, mut ani, mme_token) = match ensure_mme_client(&self.state_dir) {
            Ok(tuple) => tuple,
            Err(err) => {
                wipe_bytes(&mut raw_key);
                let msg = format!("CloudKit sync unavailable: {err}");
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
        };

        let mut ck = match client.cloudkit_messages_client() {
            Ok(ck) => ck,
            Err(err) => {
                wipe_bytes(&mut raw_key);
                let msg = format!("CloudKit client init failed: {err}");
                self.emit(BackendEvent::CloudKitSyncProgress {
                    synced_messages: 0,
                    running: false,
                    status_text: msg.clone(),
                });
                return;
            }
        };

        let init_res = ani
            .get_data()
            .and_then(|ani_data| ck.ck_app_init(&mme_token, &ani_data));
        if let Err(err) = init_res {
            wipe_bytes(&mut raw_key);
            let msg = format!("CloudKit auth failed: {err}");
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
            let _ = self.store.save();
            self.emit(BackendEvent::CloudKitSyncProgress {
                synced_messages: 0,
                running: true,
                status_text: "Repairing & re-syncing iCloud chats cleanly...".into(),
            });
            self.emit(BackendEvent::Toast {
                is_warning: false,
                message: "Repairing & re-syncing iCloud chat history cleanly...".into(),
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

        // If history was synced before attachments/balloons/tapbacks were supported,
        // run a fast ~5-second newest-first enrichment pass FIRST so recent photos,
        // links, tapbacks, and replies appear live immediately without wiping history!
        if self.store.cloud_enrichment_version() < CLOUD_ENRICHMENT_VERSION {
            let event_tx = self.event_tx.clone();
            let waker = self.waker.clone();
            if let Ok(fast_summary) = sync_recent_messages_fast(
                &ck,
                &raw_key,
                &mut self.store,
                self.self_handle.as_deref(),
                &mut *ani,
                6,
                4,
                |count, running, status| {
                    let _ = event_tx.send(BackendEvent::CloudKitSyncProgress {
                        synced_messages: count,
                        running,
                        status_text: status.to_owned(),
                    });
                    if let Some(w) = &waker {
                        w.wake();
                    }
                },
            ) {
                let _ = self.store.save();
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
                let _ = fast_summary;
            }
        }

        let event_tx = self.event_tx.clone();
        let waker = self.waker.clone();
        let sync_res = sync_messages_from_icloud(
            &ck,
            &raw_key,
            &mut self.store,
            self.self_handle.as_deref(),
            &mut *ani,
            |count, running, status| {
                let _ = event_tx.send(BackendEvent::CloudKitSyncProgress {
                    synced_messages: count,
                    running,
                    status_text: status.to_owned(),
                });
                if let Some(w) = &waker {
                    w.wake();
                }
            },
        );
        wipe_bytes(&mut raw_key);

        match sync_res {
            Ok(summary) => {
                if let Some(tok) = self.store.sync_token(MSG_ZONE) {
                    let _ = write_atomic_0600(&self.state_dir.join("sync_token"), &tok);
                }
                let _ = self.store.save();

                for chat_id in &summary.touched_chat_ids {
                    self.deleted_chat_ids.remove(chat_id);
                }
                self.emit_all_chat_summaries();
                // Eagerly refresh message lists for the most recent chats (others load on demand).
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
            Err(err) => {
                let _ = self.store.save();
                let msg = format!("CloudKit sync error: {err}");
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
        }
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

        let res: ImsgResult<()> = (|| {
            ensure_ids_auth_cert(&self.state_dir, &mut self.store)?;
            ensure_push_identity(&self.state_dir)?;
            register_ids_device(
                &self.state_dir,
                &norm_handle,
                clean_url.as_deref(),
                clean_cmd.as_deref(),
                &mut self.store,
            )?;

            let mut cfg = load_imsg_config(&self.state_dir);
            cfg.default_handle = Some(norm_handle.clone());
            cfg.baa_url = clean_url.clone();
            cfg.baa_cmd = clean_cmd.clone();
            save_imsg_config(&self.state_dir, &cfg)?;
            Ok(())
        })();

        match res {
            Ok(()) => {
                self.self_handle = Some(norm_handle);
                self.needs_setup = false;
                let doctor = compute_doctor_report(&self.state_dir, false);
                let pcs_present = doctor.pcs_messages3_present;
                self.emit(BackendEvent::DoctorUpdated(doctor));
                self.emit(BackendEvent::SetupStepChanged(SetupStep::Complete));
                self.attempt_connect();
                if self.auto_sync_icloud && pcs_present {
                    self.cmd_cloudkit_sync();
                }
            }
            Err(err) => {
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
            let _ = self.store.save();
            let item = self.project_stored_message(&msg);
            self.emit(BackendEvent::MessageUpserted {
                chat_id: chat_id.to_owned(),
                message: item,
                is_new_incoming: false,
            });
        }
    }

    fn persist_messenger_state(&mut self) {
        if let Some(bundle) = self.bundle.as_ref() {
            let _ = self.store.snapshot_messenger(&bundle.messenger);
        }
        let _ = self.store.save();
    }

    fn download_cloudkit_attachment(
        &self,
        zone_name: &str,
        record_name: &str,
        msg_guid: &str,
        filename_opt: Option<&str>,
        mime_opt: Option<&str>,
    ) -> ImsgResult<PathBuf> {
        let key_path = pcs_messages3_path(&self.state_dir);
        let mut raw_key = std::fs::read(&key_path).map_err(|e| {
            IMessageError::CloudKit(format!("PCS key missing ({}): {e}", key_path.display()))
        })?;
        let (_pubx, svc_priv) = imsg::pcs_zone::parse_pcs_private_key(&raw_key)?;
        wipe_bytes(&mut raw_key);

        let (client, mut ani, mme_token) = ensure_mme_client(&self.state_dir)?;
        let mut ck = client.cloudkit_messages_client()?;
        let ani_data = ani.get_data()?;
        ck.ck_app_init(&mme_token, &ani_data)?;
        let owner = ck.owner_id();

        let target_zone = if zone_name.is_empty() {
            ATTACHMENT_MANATEE_ZONE
        } else {
            zone_name
        };
        let zone_obj = ck.fetch_zone(&mut *ani, target_zone, &owner)?;
        let zone_pi = zone_obj
            .protection_info
            .as_ref()
            .and_then(|p| p.protection_info.clone())
            .ok_or_else(|| IMessageError::CloudKit("attachment zone has no protection info".into()))?;
        let (zone_master, zone_priv) = imsg::pcs_zone::unwrap_zone(&zone_pi, &svc_priv)?;
        let record_key = zone_obj
            .record_protection_info
            .as_ref()
            .and_then(|p| p.protection_info.clone())
            .and_then(|der| imsg::pcs_zone::unwrap_record(&der, &zone_priv).ok())
            .unwrap_or(zone_master);

        let agent = imsg::mmcs::mmcs_agent();
        let (field_name, plaintext) = imsg::mmcs::download_record_asset(
            &agent,
            &ck,
            &mut *ani,
            &record_key,
            target_zone,
            &owner,
            record_name,
            None,
        )?;
        let att_dir = self.state_dir.join(ATTACHMENTS_DIRNAME);
        let fallback_name = format!("{record_name}_{field_name}.bin");
        let name = filename_opt.unwrap_or(&fallback_name);
        let saved = save_downloaded_attachment(&att_dir, msg_guid, 0, name, &plaintext)
            .map_err(|e| IMessageError::Storage(format!("save attachment: {e}")))?;

        Ok(maybe_convert_heic_to_png(&saved, mime_opt, &plaintext))
    }

    fn prefetch_recent_cloud_images(&mut self, chat_id: &str, max_count: usize) {
        let candidates: Vec<(String, String, String, String, Option<String>, Option<String>)> = self
            .store
            .messages_for_chat(chat_id)
            .into_iter()
            .rev()
            .take(60)
            .flat_map(|m| {
                let mg = m.guid.clone();
                m.attachments.iter().filter_map(move |a| {
                    if a.local_path.as_deref().is_some_and(|p| Path::new(p).exists()) {
                        return None;
                    }
                    let is_img = a
                        .mime_type
                        .as_deref()
                        .is_some_and(|mt| mt.starts_with("image/"))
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
            if let Ok(out_path) = self.download_cloudkit_attachment(
                &zone,
                &rec,
                &msg_guid,
                fname.as_deref(),
                mime.as_deref(),
            ) {
                self.update_attachment_local_path(chat_id, &msg_guid, &att_guid, &out_path);
                self.emit(BackendEvent::AttachmentReady {
                    msg_guid,
                    attachment_guid: att_guid,
                    local_path: out_path,
                });
            }
        }
    }

    fn project_stored_message(&self, stored: &StoredMessage) -> MessageItem {
        let key = stored.guid.to_uppercase();
        let balloon = self
            .msg_balloons
            .get(&key)
            .cloned()
            .or_else(|| decode_stored_balloon(stored));
        project_message_item(
            stored,
            self.self_handle.as_deref(),
            balloon,
            self.msg_rich_runs.get(&key).cloned().unwrap_or_default(),
        )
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
                project_chat_summary(
                    conv,
                    &self.store,
                    &self.contacts,
                    self.self_handle.as_deref(),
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
                project_chat_summary(
                    conv,
                    &self.store,
                    &self.contacts,
                    self.self_handle.as_deref(),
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

/// Compute a [`DoctorReport`] inspecting all `imsg` state artifacts and the Aurora SEP BAA socket.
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
                    "aurora-sep-baa".to_owned()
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

    let aurora_sep_available = AuroraBaaClient::default_socket().is_available();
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
        aurora_sep_available,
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
    let self_norm = self_handle.map(normalize_handle);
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
            self_norm
                .as_deref()
                .is_none_or(|me| !normalize_handle(trimmed).eq_ignore_ascii_case(me))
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
            let item = project_message_item(
                m,
                self_handle,
                balloons.get(&m.guid.to_uppercase()).cloned(),
                Vec::new(),
            );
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
    let self_norm = self_handle.map(normalize_handle);
    let is_from_me = stored.is_from_me
        || self_norm
            .as_deref()
            .is_some_and(|me| normalize_handle(&stored.sender).eq_ignore_ascii_case(me));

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

    let active_reactions = reduce_stored_reactions(&stored.reactions, self_norm.as_deref());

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

    MessageItem {
        guid: stored.guid.clone(),
        chat_id: stored.chat_id.clone(),
        sender: stored.sender.clone(),
        is_from_me,
        text: stored.text.clone(),
        subject: stored.subject.clone(),
        rich_runs,
        timestamp_ns: stored.timestamp_ns.map(normalize_timestamp_ns),
        verified_pq3: stored.verified.unwrap_or(false),
        reply_to_guid: stored.reply_to_guid.clone(),
        effect: stored.effect_id.as_deref().map(MessageEffect::from_id),
        is_audio_message,
        audio_peaks,
        attachments: stored.attachments.clone(),
        balloon,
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
    let mut active: Vec<ActiveReaction> = Vec::new();
    for sr in reactions {
        let Some(reaction) = parse_reaction_label(&sr.reaction_label) else {
            continue;
        };
        let sender = sr.sender.clone().unwrap_or_default();
        let sender_norm = normalize_handle(&sender);
        let is_from_me = self_norm.is_some_and(|me| sender_norm.eq_ignore_ascii_case(me));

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

/// Parse `StoredReaction.reaction_label` (`format!("{:?}", Reaction)`) back into a [`Reaction`].
pub fn parse_reaction_label(label: &str) -> Option<Reaction> {
    let trimmed = label.trim();
    match trimmed {
        "Heart" => Some(Reaction::Heart),
        "Like" => Some(Reaction::Like),
        "Dislike" => Some(Reaction::Dislike),
        "Laugh" => Some(Reaction::Laugh),
        "Emphasize" => Some(Reaction::Emphasize),
        "Question" => Some(Reaction::Question),
        "Sticker" => Some(Reaction::Sticker),
        _ => {
            let inner = trimmed.strip_prefix("Emoji(")?.strip_suffix(')')?;
            let unquoted = inner
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(inner);
            let decoded = unescape_rust_debug_str(unquoted);
            (!decoded.is_empty()).then_some(Reaction::Emoji(decoded))
        }
    }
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

/// Sanitize a message GUID for safe attachment filenames (matches `aurora-imsg`).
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
pub fn compute_audio_peaks(guid: &str, local_path: Option<&Path>) -> Vec<f32> {
    const BARS: usize = 36;
    if let Some(path) = local_path {
        if let Ok(bytes) = std::fs::read(path) {
            if let Some(peaks) = decode_wav_pcm16_peaks(&bytes, BARS) {
                return peaks;
            }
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
// Internal aurora-imsg session, CloudKit, IDS & setup helpers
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

/// Convert Apple HEIC/HEIF photos downloaded from `attachmentManateeZone` into
/// PNG (`0600`) using `heif-dec` or `ffmpeg` so inline image textures decode natively.
fn maybe_convert_heic_to_png(saved: &Path, mime_opt: Option<&str>, bytes: &[u8]) -> PathBuf {
    let is_heic_ext = saved
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("heic") || e.eq_ignore_ascii_case("heif"));
    let is_heic_mime = mime_opt
        .is_some_and(|m| m.to_ascii_lowercase().contains("heic") || m.to_ascii_lowercase().contains("heif"));
    let is_heic_magic = bytes.len() >= 12
        && &bytes[4..8] == b"ftyp"
        && matches!(&bytes[8..12], b"heic" | b"heix" | b"hevc" | b"mif1" | b"msf1");
    if !(is_heic_ext || is_heic_mime || is_heic_magic) {
        return saved.to_path_buf();
    }
    let png_path = saved.with_extension("png");
    if png_path.exists() {
        return png_path;
    }
    let converted = std::process::Command::new("heif-dec")
        .arg(saved)
        .arg(&png_path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success() && png_path.exists())
        || std::process::Command::new("ffmpeg")
            .args(["-y", "-loglevel", "error", "-i"])
            .arg(saved)
            .args(["-frames:v", "1"])
            .arg(&png_path)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success() && png_path.exists());
    if converted {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = std::fs::set_permissions(&png_path, std::fs::Permissions::from_mode(0o600));
        }
        return png_path;
    }
    saved.to_path_buf()
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn now_unix_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// Convert Apple Cocoa epoch nanoseconds (since 2001-01-01) to Unix epoch nanoseconds if needed.
fn normalize_timestamp_ns(ts: u64) -> u64 {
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

fn hex_encode(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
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

fn resolve_handle_opt(dir: &Path) -> Option<String> {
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

fn has_courier_credentials(dir: &Path) -> bool {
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
                sep_detected: doctor.aurora_sep_available,
                error: None,
            },
        },
        Err(_) => SetupStep::AppleIdCredentials {
            adi_ready: true,
            sep_detected: doctor.aurora_sep_available,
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

fn resolve_incoming_chat_id(
    group_id: &str,
    participants: &[String],
    sender: &str,
    self_handle: Option<&str>,
) -> String {
    if !group_id.is_empty() && participants.len() > 2 {
        return group_id.to_owned();
    }
    if let Some(me) = self_handle {
        let me_norm = normalize_handle(me);
        if normalize_handle(sender).eq_ignore_ascii_case(&me_norm) {
            if let Some(other) = participants
                .iter()
                .find(|p| !normalize_handle(p).eq_ignore_ascii_case(&me_norm))
            {
                return other.clone();
            }
        }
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

fn register_ids_device(
    dir: &Path,
    handle: &str,
    baa_url: Option<&str>,
    baa_cmd: Option<&str>,
    store: &mut LocalStore,
) -> ImsgResult<()> {
    let ids_cert_path = dir.join("ids_cert.der");
    let ngm_path = dir.join("ngm_identity.json");

    // Protect Apple's ~10/serial cap if a valid cert already exists.
    if ids_cert_path.exists() && ngm_path.exists() {
        if let Ok(existing) = std::fs::read(&ids_cert_path) {
            if let Ok((_, na)) = cert_validity_unix(&existing) {
                if na > now_unix_secs() + 3600 {
                    return Ok(());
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
    let prekey_data = ngm.build_prekey_data()?;
    let kt_loggable = ngm.kt_loggable_data()?;
    ngm.save_json(&ngm_path)?;

    let baa_signer = build_baa_signer(baa_url, baa_cmd)?;
    if let Some(ref signer) = baa_signer {
        let _ = signer.baa_cert_chain()?;
        let _ = signer.sign_ecdsa_sha256(b"imsg-baa-preflight")?;
    }

    let mut nac = PureRustNacProvider::new();
    let vd_b64 = nac.generate_validation_data()?;
    let vd = base64_decode_standard(vd_b64.trim())?;

    let mut req = build_register_request(
        &user_id,
        &[handle.to_owned()],
        &vd,
        &msg_id.encode_public(),
        &prekey_data,
        &kt_loggable,
        None,
        None,
        None,
    )?;
    let reg_rsa = RsaPrivateKey::from_pkcs1_der(auth.reg_key.pkcs1_der())?;
    let push_sig = push.try_push_signature_material(&req.body_bytes)?;
    let auth_sig = AuthSignatureMaterial::from_rsa_key(
        &reg_rsa,
        &auth.auth_cert_der,
        &req.body_bytes,
        &push.token,
    );
    req = req.with_signatures(Some(&push_sig), Some(&auth_sig));
    if baa_signer.is_some() {
        req.headers.push(("absinthe-baa".into(), "true".into()));
    }

    let ids_client = IdsClient::new();
    let resp = ids_client.register_with_baa(&req, &push.token, baa_signer.as_deref(), true)?;
    let dict = resp
        .as_dictionary()
        .ok_or_else(|| IMessageError::Ids("id-register response is not a dict".into()))?;
    let top_status = dict
        .get("status")
        .and_then(|v| v.as_signed_integer())
        .unwrap_or(-1);
    if top_status != 0 {
        return Err(IMessageError::Ids(format!(
            "id-register top status {top_status}"
        )));
    }
    let svc = dict
        .get("services")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|v| v.as_dictionary())
        .ok_or_else(|| IMessageError::Ids("id-register missing services[0]".into()))?;
    let svc_status = svc
        .get("status")
        .and_then(|v| v.as_signed_integer())
        .unwrap_or(-1);
    if svc_status != 0 {
        return Err(IMessageError::Ids(format!(
            "id-register service status {svc_status}"
        )));
    }
    let user = svc
        .get("users")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|v| v.as_dictionary())
        .ok_or_else(|| IMessageError::Ids("id-register missing users[0]".into()))?;
    let user_status = user
        .get("status")
        .and_then(|v| v.as_signed_integer())
        .unwrap_or(-1);
    if user_status != 0 {
        return Err(IMessageError::Ids(format!(
            "id-register user status {user_status}"
        )));
    }
    let cert_der = user
        .get("cert")
        .and_then(|v| v.as_data())
        .ok_or_else(|| IMessageError::Ids("id-register missing issued cert".into()))?;

    write_atomic_0600(&ids_cert_path, cert_der)
        .map_err(|e| IMessageError::Storage(format!("write ids_cert.der: {e}")))?;
    write_atomic_0600(&dir.join("ids_key.der"), auth.reg_key.pkcs1_der())
        .map_err(|e| IMessageError::Storage(format!("write ids_key.der: {e}")))?;

    let now_s = now_unix_secs();
    let renew_at_s = cert_validity_unix(cert_der)
        .ok()
        .map(|(_, na)| na.saturating_sub(7 * 86_400).max(now_s + 3600))
        .unwrap_or(now_s + 30 * 86_400);
    store.set_registration_schedule(now_s, renew_at_s);
    let _ = store.save();
    Ok(())
}

fn open_courier_bundle(dir: &Path, handle: &str) -> ImsgResult<CourierBundle> {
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
    lifecycle.set_topics(&[
        "com.apple.private.alloy.sms".into(),
        TOPIC_MADRID.into(),
        TOPIC_PRIVATE_IDS.into(),
    ]);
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
    if let Some(ngm) = NgmIdentity::load_json(&dir.join("ngm_identity.json"))? {
        messenger.set_ngm(ngm);
    }
    Ok(CourierBundle {
        lifecycle,
        messenger,
        ids_cert,
        ids_key,
        sep_baa_active,
    })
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
        let dir = std::env::temp_dir().join(format!("aurora-msg-backend-{name}-{}", &id[..8]));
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
}
