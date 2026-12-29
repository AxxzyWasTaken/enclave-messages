//! Top-level [`EnclaveApp`] implementing [`rust_glass::App`] for macOS 26 Tahoe Liquid Glass
//! layout, keyboard shortcuts, drag-and-drop staging, preferences persistence, and backend wiring.

use std::collections::{HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::time::Duration;

use messages_backend::{
    DesktopNotifier, LiveImsgBackend, PersistedUiPrefs, load_ui_prefs, save_ui_prefs,
};
use messages_sidebar_modals::{
    FaceTimeUiState, SidebarModalsState, commit_recipient_tokens, paint_facetime_ui,
    paint_group_info_sheet, paint_header_capsule, paint_icloud_unlock_modal, paint_lightbox,
    paint_settings_modal, paint_setup_wizard, paint_sidebar,
};
use messages_theme::{BubblePainter, FontBootstrap, ScreenEffectsEngine, TextureCache, VisualStyle};
use messages_timeline_composer::{
    ComposerState, TapbackOverlayState, TimelineState, is_screen_effect, paint_composer_capsule,
    paint_tapback_overlay, paint_timeline,
};
use messages_types::{
    AppearanceMode, BackendCommand, BackendEvent, BackendHandle, ConnectionState, MessageItem,
    MockBackend, ParsedBalloon, QualityPreset, UiState, extract_core_guid,
};
use rust_glass::App;
use rust_glass::app::FrameInfo;
use rust_glass::input::Key;
use rust_glass::prelude::{Context, Icon, Id, Order, Quality, Ui, rect, vec2};

const COMPACT_BREAKPOINT_PT: f32 = 740.0;
const PREFS_DEBOUNCE_S: f64 = 0.75;
const MAX_SEEN_EFFECT_GUIDS: usize = 4096;
const MAX_REQUESTED_LINK_METADATA_GUIDS: usize = 512;
const MAX_LINK_FETCHES_PER_CHAT_LOAD: usize = 8;
const VISUAL_STYLE_FILE: &str = "visual_style.json";

/// Load the persisted visual chrome preset (`TahoeGlass` or `NativeFlat`) from `<dir>/visual_style.json`.
pub fn load_visual_style(dir: &Path) -> VisualStyle {
    let path = dir.join(VISUAL_STYLE_FILE);
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return VisualStyle::default();
    };
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
        return match val.get("visual_style").and_then(|v| v.as_str()) {
            Some("native_flat" | "NativeFlat") => VisualStyle::NativeFlat,
            _ => VisualStyle::TahoeGlass,
        };
    }
    VisualStyle::TahoeGlass
}

/// Atomically persist the selected visual chrome preset to `<dir>/visual_style.json`.
pub fn save_visual_style(dir: &Path, style: VisualStyle) -> std::io::Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    std::fs::create_dir_all(dir)?;
    let payload = match style {
        VisualStyle::TahoeGlass => "{\"visual_style\":\"tahoe_glass\"}\n",
        VisualStyle::NativeFlat => "{\"visual_style\":\"native_flat\"}\n",
    };
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".visual_style.json.{}.{n}.tmp", std::process::id()));
    let dst = dir.join(VISUAL_STYLE_FILE);
    std::fs::write(&tmp, payload)?;
    std::fs::rename(&tmp, &dst)
}

enum BackendSlot {
    PendingLive(Option<PathBuf>),
    Ready(Box<dyn BackendHandle>),
}

/// Root application state owning all UI controllers, media caches, effects engine, and backend handle.
pub struct EnclaveApp {
    backend: BackendSlot,
    pub state: UiState,
    pub sidebar_modals: SidebarModalsState,
    pub facetime: FaceTimeUiState,
    pub timeline: TimelineState,
    pub composer: ComposerState,
    pub tapback_overlay: TapbackOverlayState,
    pub bubbles: BubblePainter,
    pub textures: TextureCache,
    pub effects: ScreenEffectsEngine,
    pub state_dir: Option<PathBuf>,
    pub is_mock: bool,
    pub is_headless: bool,
    pub system_dark: bool,
    pub compact_sidebar_open: bool,
    setup_wizard_dismissed: bool,
    seen_effect_guids: HashSet<String>,
    seen_effect_order: VecDeque<String>,
    requested_link_metadata_guids: HashSet<String>,
    requested_link_metadata_order: VecDeque<String>,
    checked_sms_forwarding_on_connect: bool,
    last_window_size: Option<(f32, f32)>,
    last_prefs_fingerprint: u64,
    last_saved_visual_style: Option<VisualStyle>,
    prefs_dirty_since: Option<f64>,
    last_selected_chat: Option<String>,
    requested_history_chat: Option<String>,
    last_window_focused: Option<bool>,
    suspended_focus_on_blur: Option<Id>,
    last_user_typing: bool,
    last_header_inset: f32,
}

impl EnclaveApp {
    /// Construct a live-mode application that starts [`LiveImsgBackend`] during [`App::setup`]
    /// with the real window [`rust_glass::Waker`] attached.
    pub fn new_live(state_dir: Option<PathBuf>) -> Self {
        Self::build(BackendSlot::PendingLive(state_dir), None, false, false)
    }

    /// Open directly into the guided Setup Wizard modal on startup (e.g. from `--setup`).
    pub fn with_setup_wizard(mut self, open: bool) -> Self {
        if open {
            self.state.setup_wizard_open = true;
        }
        self
    }

    /// Construct an application backed by an already-instantiated [`BackendHandle`] (e.g. [`MockBackend`]).
    pub fn with_backend(
        backend: Box<dyn BackendHandle>,
        state_dir: Option<PathBuf>,
        is_mock: bool,
        is_headless: bool,
    ) -> Self {
        Self::build(BackendSlot::Ready(backend), state_dir, is_mock, is_headless)
    }

    fn build(
        backend: BackendSlot,
        state_dir: Option<PathBuf>,
        is_mock: bool,
        is_headless: bool,
    ) -> Self {
        let state = UiState::new();
        let fp = prefs_fingerprint(&state, VisualStyle::default());
        Self {
            backend,
            state,
            sidebar_modals: SidebarModalsState::new(),
            facetime: FaceTimeUiState::new(),
            timeline: TimelineState::new(),
            composer: ComposerState::new(),
            tapback_overlay: TapbackOverlayState::new(),
            bubbles: BubblePainter::new(),
            textures: TextureCache::new(None),
            effects: ScreenEffectsEngine::new(),
            state_dir,
            is_mock,
            is_headless,
            system_dark: true,
            compact_sidebar_open: false,
            setup_wizard_dismissed: false,
            seen_effect_guids: HashSet::new(),
            seen_effect_order: VecDeque::new(),
            requested_link_metadata_guids: HashSet::new(),
            requested_link_metadata_order: VecDeque::new(),
            checked_sms_forwarding_on_connect: false,
            last_window_size: None,
            last_prefs_fingerprint: fp,
            last_saved_visual_style: None,
            prefs_dirty_since: None,
            last_selected_chat: None,
            requested_history_chat: None,
            last_window_focused: None,
            suspended_focus_on_blur: None,
            last_user_typing: false,
            last_header_inset: 80.0,
        }
    }

    fn any_modal_or_transient_input_open(&self) -> bool {
        self.state.setup_wizard_open
            || self.state.icloud_unlock_open
            || self.state.settings_open
            || self.state.group_info_open
            || self.sidebar_modals.sidebar.editing_contact_uri.is_some()
            || self
                .state
                .active_draft()
                .is_some_and(|d| d.show_subject)
    }

    fn active_focused_chrome_text_id(&self) -> Option<Id> {
        if let Some(id) = self.sidebar_modals.sidebar.focused_input_id() {
            Some(id)
        } else {
            self.sidebar_modals.header.focused_input_id()
        }
    }

    /// Borrow the active backend once initialized.
    pub fn backend(&self) -> Option<&dyn BackendHandle> {
        match &self.backend {
            BackendSlot::Ready(b) => Some(b.as_ref()),
            BackendSlot::PendingLive(_) => None,
        }
    }

    /// Record an effect GUID in a bounded FIFO set; returns `true` only if newly seen.
    fn record_seen_effect_guid(&mut self, guid_lower: String) -> bool {
        if !self.seen_effect_guids.insert(guid_lower.clone()) {
            return false;
        }
        self.seen_effect_order.push_back(guid_lower);
        while self.seen_effect_order.len() > MAX_SEEN_EFFECT_GUIDS {
            if let Some(evicted) = self.seen_effect_order.pop_front() {
                self.seen_effect_guids.remove(&evicted);
            }
        }
        true
    }

    /// Record a message GUID whose bare URL link metadata was already requested in a bounded
    /// FIFO set so chat reloads or redraws never spam `BackendCommand::FetchLinkMetadata`.
    fn record_requested_link_metadata_guid(&mut self, guid_key: String) -> bool {
        if !self.requested_link_metadata_guids.insert(guid_key.clone()) {
            return false;
        }
        self.requested_link_metadata_order.push_back(guid_key);
        while self.requested_link_metadata_order.len() > MAX_REQUESTED_LINK_METADATA_GUIDS {
            if let Some(evicted) = self.requested_link_metadata_order.pop_front() {
                self.requested_link_metadata_guids.remove(&evicted);
            }
        }
        true
    }

    /// Queue a single bounded `FetchLinkMetadata` request for a bare HTTP(S) URL message that
    /// lacks resolved preview metadata (skipped in headless QA captures so fixtures stay stable).
    fn maybe_queue_link_metadata(
        &mut self,
        chat_id: &str,
        msg: &MessageItem,
        out: &mut Vec<(String, String, String)>,
    ) {
        if self.is_headless || msg.unsent {
            return;
        }
        let candidate_url = match &msg.balloon {
            None => {
                if !msg.attachments.is_empty() {
                    return;
                }
                msg.text.as_deref().and_then(extract_bare_http_url)
            }
            Some(ParsedBalloon::UrlPreview(lp)) => {
                let has_real_title = lp
                    .title
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|t| !t.is_empty() && !t.eq_ignore_ascii_case(lp.url.trim()));
                let has_summary = lp
                    .summary
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|s| !s.is_empty());
                let resolved_without_html = lp.title.is_none()
                    && lp
                        .site_name
                        .as_deref()
                        .map(str::trim)
                        .is_some_and(|s| !s.is_empty());
                if has_real_title
                    || has_summary
                    || resolved_without_html
                    || msg.link_preview_image_path.is_some()
                {
                    return;
                }
                sanitize_http_url_candidate(&lp.url)
            }
            Some(_) => return,
        };
        let Some(url) = candidate_url else {
            return;
        };
        let key = extract_core_guid(&msg.guid).to_ascii_uppercase();
        if key.is_empty() || !self.record_requested_link_metadata_guid(key) {
            return;
        }
        out.push((chat_id.to_owned(), msg.guid.clone(), url));
    }

    /// Commit recipient tokens into `state.new_chat_recipients` and trigger IDS reachability queries.
    pub fn commit_new_chat_recipients(&mut self, raw: &str) -> usize {
        let BackendSlot::Ready(backend) = &self.backend else {
            return 0;
        };
        commit_recipient_tokens(&mut self.state, backend.as_ref(), raw)
    }

    /// Drain all pending [`BackendEvent`]s immediately (useful during setup and headless QA).
    pub fn drain_backend_events(&mut self, ctx: &mut Context) -> usize {
        let mut events = Vec::new();
        if let Some(backend) = self.backend() {
            while let Some(ev) = backend.try_recv() {
                events.push(ev);
            }
        }
        if events.is_empty() {
            return 0;
        }
        let drained = events.len();
        let now_s = ctx.time;
        let mut history_requests: Vec<String> = Vec::new();
        let mut link_metadata_requests: Vec<(String, String, String)> = Vec::new();
        let mut check_sms_forwarding = false;

        for ev in events {
            match &ev {
                BackendEvent::InitialSnapshot {
                    connection,
                    active_chat_messages,
                    ..
                } => {
                    if let Some((cid, msgs)) = active_chat_messages {
                        for m in msgs {
                            if m.effect.is_some() {
                                self.record_seen_effect_guid(m.guid.to_ascii_lowercase());
                            }
                        }
                        let mut queued = 0usize;
                        for m in msgs.iter().rev() {
                            if queued >= MAX_LINK_FETCHES_PER_CHAT_LOAD {
                                break;
                            }
                            let before = link_metadata_requests.len();
                            self.maybe_queue_link_metadata(cid, m, &mut link_metadata_requests);
                            if link_metadata_requests.len() > before {
                                queued += 1;
                            }
                        }
                    }
                    if matches!(connection, ConnectionState::Connected { .. })
                        && !self.is_headless
                        && !self.checked_sms_forwarding_on_connect
                    {
                        self.checked_sms_forwarding_on_connect = true;
                        check_sms_forwarding = true;
                    }
                    if matches!(connection, ConnectionState::NeedsSetup(_))
                        && !self.is_mock
                        && !self.setup_wizard_dismissed
                    {
                        self.state.setup_wizard_open = true;
                    }
                }
                BackendEvent::ChatMessagesLoaded { chat_id, messages } => {
                    if self.requested_history_chat.as_deref() == Some(chat_id.as_str()) {
                        self.requested_history_chat = None;
                    }
                    for m in messages {
                        if m.effect.is_some() {
                            self.record_seen_effect_guid(m.guid.to_ascii_lowercase());
                        }
                    }
                    let mut queued = 0usize;
                    for m in messages.iter().rev() {
                        if queued >= MAX_LINK_FETCHES_PER_CHAT_LOAD {
                            break;
                        }
                        let before = link_metadata_requests.len();
                        self.maybe_queue_link_metadata(chat_id, m, &mut link_metadata_requests);
                        if link_metadata_requests.len() > before {
                            queued += 1;
                        }
                    }
                }
                BackendEvent::ConnectionChanged(conn) => {
                    if !matches!(conn, ConnectionState::NeedsSetup(_)) {
                        self.setup_wizard_dismissed = false;
                    }
                    if matches!(conn, ConnectionState::Connected { .. }) {
                        if !self.is_headless && !self.checked_sms_forwarding_on_connect {
                            self.checked_sms_forwarding_on_connect = true;
                            check_sms_forwarding = true;
                        }
                    } else {
                        self.checked_sms_forwarding_on_connect = false;
                    }
                }
                BackendEvent::MessageUpserted {
                    chat_id,
                    message,
                    is_new_incoming,
                } => {
                    if link_metadata_requests.len() < MAX_LINK_FETCHES_PER_CHAT_LOAD {
                        self.maybe_queue_link_metadata(chat_id, message, &mut link_metadata_requests);
                    }
                    if let Some(fx) = &message.effect {
                        let key = message.guid.to_ascii_lowercase();
                        let is_fresh = self.record_seen_effect_guid(key);
                        let is_active =
                            self.state.selected_chat_id.as_deref() == Some(chat_id.as_str());
                        if is_fresh && is_active {
                            if is_screen_effect(fx) {
                                self.effects.trigger(fx.clone(), now_s);
                                self.state.active_screen_effect = Some((fx.clone(), now_s));
                            } else {
                                self.timeline
                                    .trigger_bubble_effect(message.guid.clone(), now_s);
                            }
                        }
                    }
                    // Send read receipt when a new incoming message arrives in the already-focused active chat.
                    if *is_new_incoming
                        && self.last_window_focused == Some(true)
                        && self.state.selected_chat_id.as_deref() == Some(chat_id.as_str())
                    {
                        if let Some(chat) = self.state.chats.iter().find(|c| &c.id == chat_id) {
                            if let Some(b) = self.backend() {
                                b.send(BackendCommand::SendReceipt {
                                    chat_id: chat_id.clone(),
                                    recipients: chat.participants.clone(),
                                    latest_guid: message.guid.clone(),
                                    kind: messages_types::ReceiptKind::Read,
                                    emit_wire_receipt: self.state.send_read_receipts,
                                });
                            }
                        }
                    }
                }
                BackendEvent::Toast {
                    is_warning,
                    message,
                } => {
                    let icon = if *is_warning {
                        Icon::Warning
                    } else {
                        Icon::Info
                    };
                    ctx.toast(Some(icon), message.clone());
                }
                BackendEvent::FocusChatFromNotification { chat_id } => {
                    self.compact_sidebar_open = false;
                    if !self.state.messages_by_chat.contains_key(chat_id) {
                        history_requests.push(chat_id.clone());
                    }
                }
                BackendEvent::IncomingFaceTimeCall(info) => {
                    if !self.is_headless
                        && self.last_window_focused == Some(false)
                        && self.facetime.notified_incoming_uuid.as_deref()
                            != Some(info.call_uuid.as_str())
                    {
                        self.facetime.notified_incoming_uuid = Some(info.call_uuid.clone());
                        let notifier = DesktopNotifier::new(
                            self.state.notifications_enabled,
                            self.state.show_notification_previews,
                        );
                        let _ = notifier
                            .notify_incoming_facetime(&info.display_name, info.is_video());
                    }
                }
                BackendEvent::FaceTimeLinkCreated { url, .. } => {
                    ctx.copy_text(url.clone());
                    ctx.toast(Some(Icon::Check), "FaceTime Link copied to clipboard");
                }
                BackendEvent::FaceTimeCallEnded { reason, .. } => {
                    if !reason.is_empty()
                        && reason != "Call Ended"
                        && reason != "Declined"
                    {
                        ctx.toast(Some(Icon::Info), format!("FaceTime: {reason}"));
                    }
                }
                BackendEvent::AttachmentReady { local_path, .. } => {
                    self.timeline.path_cache.invalidate_all();
                    self.sidebar_modals.group_info.invalidate_path_cache();
                    self.textures.invalidate_failed_path(local_path);
                    let thumb_path = messages_timeline_composer::video_thumbnail_path(local_path);
                    self.textures.invalidate_failed_path(&thumb_path);
                }
                _ => {}
            }

            self.facetime.apply_event(&ev, ctx);

            let was_wizard_open = self.state.setup_wizard_open;
            let suppress_auto_wizard = self.is_mock || self.setup_wizard_dismissed;
            self.state.apply_backend_event(ev);
            if suppress_auto_wizard && !was_wizard_open && self.state.setup_wizard_open {
                self.state.setup_wizard_open = false;
            }
        }

        let queued_follow_up = !history_requests.is_empty()
            || !link_metadata_requests.is_empty()
            || check_sms_forwarding;
        if let Some(backend) = self.backend() {
            for cid in history_requests {
                backend.request_chat_history(&cid);
            }
            for (chat_id, msg_guid, url) in link_metadata_requests {
                backend.send(BackendCommand::FetchLinkMetadata {
                    chat_id,
                    msg_guid,
                    url,
                });
            }
            if check_sms_forwarding {
                backend.send(BackendCommand::CheckSmsForwarding);
            }
        }
        // `drain_backend_events` runs at the top of `update()` before painting, so newly applied
        // events render in this exact frame; only request an extra frame if we synchronously
        // enqueued follow-up history requests (e.g. MockBackend without a host waker).
        if queued_follow_up {
            ctx.request_repaint();
        }
        drained
    }

    /// Flush `ui_state.json` and `visual_style.json` synchronously when in live mode with a valid `state_dir`.
    pub fn flush_prefs_now(&mut self) {
        if self.is_mock {
            return;
        }
        let Some(dir) = &self.state_dir else {
            return;
        };
        let prefs = PersistedUiPrefs::from_ui_state(&self.state, self.last_window_size);
        if let Err(err) = save_ui_prefs(dir, &prefs) {
            log::warn!("Failed to save ui_state.json to {}: {err}", dir.display());
        }
        let cur_style = self.sidebar_modals.settings.visual_style;
        if self.last_saved_visual_style != Some(cur_style) {
            match save_visual_style(dir, cur_style) {
                Ok(()) => self.last_saved_visual_style = Some(cur_style),
                Err(err) => {
                    log::warn!("Failed to save {VISUAL_STYLE_FILE} to {}: {err}", dir.display());
                }
            }
        }
        self.prefs_dirty_since = None;
        self.last_prefs_fingerprint =
            prefs_fingerprint(&self.state, self.sidebar_modals.settings.visual_style);
    }

    fn check_and_debounce_prefs(&mut self, ctx: &mut Context) {
        if self.is_mock || self.state_dir.is_none() {
            return;
        }
        let fp = prefs_fingerprint(&self.state, self.sidebar_modals.settings.visual_style);
        if fp != self.last_prefs_fingerprint {
            self.last_prefs_fingerprint = fp;
            self.prefs_dirty_since = Some(ctx.time);
        }
        if let Some(since) = self.prefs_dirty_since {
            let elapsed = ctx.time - since;
            if elapsed >= PREFS_DEBOUNCE_S {
                self.flush_prefs_now();
            } else {
                let rem = (PREFS_DEBOUNCE_S - elapsed).max(0.05);
                ctx.request_repaint_after(Duration::from_secs_f64(rem));
            }
        }
    }

    fn handle_global_shortcuts(&mut self, ctx: &mut Context, compact: bool) {
        // 1. Escape priority stack (handled before widgets so only the topmost layer closes).
        if ctx.input.key(Key::Escape) {
            let mut handled = false;
            if self.facetime.is_full_video_stage() {
                self.facetime.minimized = true;
                handled = true;
            } else if self.facetime.created_link_banner.take().is_some() {
                handled = true;
            } else if self.state.lightbox_target.take().is_some() {
                handled = true;
            } else if self.state.active_tapback_target.take().is_some()
                || self.tapback_overlay.details_target.is_some()
            {
                self.tapback_overlay.reset();
                handled = true;
            } else if self.composer.cancel_voice_recording() {
                handled = true;
            } else if self.composer.close_popovers() {
                handled = true;
            } else if self.state.icloud_unlock_open && !self.state.pcs_recovery_running {
                if self.state.pcs_recovery_needs_twofa {
                    if let BackendSlot::Ready(ref b) = self.backend {
                        b.send(BackendCommand::CancelPcsRecoveryAuth);
                    }
                }
                self.state.icloud_unlock_open = false;
                self.state.pcs_recovery_needs_apple_password = false;
                self.state.pcs_recovery_needs_twofa = false;
                self.sidebar_modals.icloud_unlock.reset_on_close();
                handled = true;
            } else if self.state.setup_wizard_open {
                self.state.setup_wizard_open = false;
                self.setup_wizard_dismissed = true;
                handled = true;
            } else if self.state.settings_open {
                self.state.settings_open = false;
                handled = true;
            } else if self.state.group_info_open {
                self.state.group_info_open = false;
                handled = true;
            } else if self.state.in_chat_search_query.take().is_some() {
                handled = true;
            } else {
                let has_banner = self
                    .state
                    .active_draft()
                    .is_some_and(|d| d.reply_to_guid.is_some() || d.editing_guid.is_some());
                if has_banner {
                    let draft = self.state.active_draft_mut();
                    draft.reply_to_guid = None;
                    if draft.editing_guid.take().is_some() {
                        draft.text.clear();
                    }
                    handled = true;
                } else if self.state.composing_new_chat {
                    self.state.composing_new_chat = false;
                    self.state.new_chat_recipients.clear();
                    self.state.new_chat_input.clear();
                    handled = true;
                }
            }
            if handled {
                ctx.input.take_key(Key::Escape);
                ctx.request_repaint();
            }
        }

        // 2. Command/Ctrl modifier shortcuts (never interfere with plain typing).
        let mut consumed_indices = Vec::new();
        let mut select_slot: Option<usize> = None;

        for (idx, &(key, mods)) in ctx.input.keys.iter().enumerate() {
            if !(mods.command || mods.ctrl) || mods.alt {
                continue;
            }
            match key {
                Key::Char('n') => {
                    self.state.composing_new_chat = true;
                    self.state.group_info_open = false;
                    self.state.active_tapback_target = None;
                    self.tapback_overlay.reset();
                    self.sidebar_modals.header.focus_to_input_req = true;
                    self.compact_sidebar_open = false;
                    consumed_indices.push(idx);
                }
                Key::Char('k') => {
                    self.sidebar_modals.sidebar.focus_search_req = true;
                    if compact {
                        self.compact_sidebar_open = true;
                    }
                    consumed_indices.push(idx);
                }
                Key::Char('f') => {
                    if !self.state.composing_new_chat && self.state.selected_chat_id.is_some() {
                        if self.state.in_chat_search_query.is_some() {
                            self.state.in_chat_search_query = None;
                        } else {
                            self.state.in_chat_search_query = Some(String::new());
                            self.sidebar_modals.header.focus_in_chat_search_req = true;
                        }
                    }
                    consumed_indices.push(idx);
                }
                Key::Char(',') => {
                    self.state.settings_open = !self.state.settings_open;
                    consumed_indices.push(idx);
                }
                Key::Char(d @ '1'..='9') => {
                    select_slot = Some((d as u8 - b'1') as usize);
                    consumed_indices.push(idx);
                }
                _ => {}
            }
        }

        if !consumed_indices.is_empty() {
            for idx in consumed_indices.into_iter().rev() {
                ctx.input.keys.remove(idx);
            }
            ctx.request_repaint();
        }

        if let Some(slot) = select_slot {
            self.select_conversation_by_slot(slot);
            if compact {
                self.compact_sidebar_open = false;
            }
        }
    }

    fn select_conversation_by_slot(&mut self, slot: usize) {
        let mut ordered_ids: Vec<String> = Vec::with_capacity(self.state.chats.len());
        for pid in &self.state.pinned_chat_ids {
            if self.state.chats.iter().any(|c| &c.id == pid)
                && !ordered_ids.iter().any(|id| id == pid)
            {
                ordered_ids.push(pid.clone());
            }
        }
        for chat in &self.state.chats {
            if !ordered_ids.iter().any(|id| id == &chat.id) {
                ordered_ids.push(chat.id.clone());
            }
        }
        if let Some(chat_id) = ordered_ids.get(slot).cloned() {
            self.state.composing_new_chat = false;
            self.state.selected_chat_id = Some(chat_id.clone());
            self.state.active_tapback_target = None;
            self.tapback_overlay.reset();
            if !self.state.messages_by_chat.contains_key(&chat_id)
                && let Some(backend) = self.backend()
            {
                backend.request_chat_history(&chat_id);
            }
        }
    }

    fn sync_theme_and_quality(&self, ctx: &mut Context) -> (bool, messages_types::ThemeTokens, messages_types::GlassPresets) {
        let dark = match self.state.appearance {
            AppearanceMode::Light => false,
            AppearanceMode::Dark => true,
            AppearanceMode::Auto => self.system_dark,
        };
        let style = self.sidebar_modals.settings.visual_style;
        let tokens = messages_theme::tokens_for(dark, style);
        let glass = messages_theme::glass_presets_for(
            dark,
            self.state.quality_preset,
            self.state.glass_tint,
            style,
        );

        ctx.clear_color = tokens.canvas_backdrop;
        ctx.theme.dark = dark;
        ctx.theme.accent = tokens.imessage_blue_solid;
        ctx.theme.glass_tint = if tokens.is_flat() {
            0.0
        } else {
            self.state.glass_tint
        };
        ctx.theme.reduce_transparency =
            matches!(self.state.quality_preset, QualityPreset::ReducedTransparency)
                || tokens.is_flat();
        ctx.theme.regular = glass.header_capsule;
        ctx.theme.thick = glass.modal_sheet;
        ctx.quality = if tokens.is_flat() {
            Quality::Low
        } else {
            match self.state.quality_preset {
                QualityPreset::Ultra => Quality::Full,
                QualityPreset::Balanced => {
                    if self.is_headless {
                        Quality::Full
                    } else {
                        Quality::Auto
                    }
                }
                QualityPreset::ReducedTransparency => Quality::Low,
            }
        };

        (dark, tokens, glass)
    }

    fn sync_activity_hint(&mut self, ctx: &Context) {
        let focused = ctx.input.focused;
        let typing = self
            .state
            .active_draft()
            .is_some_and(|d| !d.text.trim().is_empty());
        if self.last_window_focused != Some(focused) || self.last_user_typing != typing {
            self.last_window_focused = Some(focused);
            self.last_user_typing = typing;
            if let Some(backend) = self.backend() {
                backend.send(BackendCommand::SetActivityHint {
                    window_focused: focused,
                    user_typing: typing,
                });
            }
        }
    }
}

impl App for EnclaveApp {
    fn window_created(&mut self, window: &rust_glass::winit::window::Window) {
        window.set_title("Enclave");
        if let Some(theme) = window.theme() {
            self.system_dark = matches!(theme, rust_glass::winit::window::Theme::Dark);
        }
    }

    fn setup(&mut self, ctx: &mut Context) {
        FontBootstrap::install_fonts(ctx);
        let waker = ctx.waker();
        self.textures.set_waker(waker.clone());
        self.timeline.video.set_waker(waker.clone());

        if matches!(self.backend, BackendSlot::PendingLive(_)) {
            if let BackendSlot::PendingLive(dir_override) =
                std::mem::replace(&mut self.backend, BackendSlot::PendingLive(None))
            {
                let live = LiveImsgBackend::start(dir_override, waker);
                let dir = live.state_dir().to_path_buf();
                let prefs = load_ui_prefs(&dir);
                prefs.apply_to_ui_state(&mut self.state);
                let loaded_style = load_visual_style(&dir);
                self.sidebar_modals.settings.visual_style = loaded_style;
                self.last_saved_visual_style = Some(loaded_style);
                self.state.diagnostic_log_path = Some(messages_backend::enclave_log_path(&dir));
                self.state_dir = Some(dir);
                self.backend = BackendSlot::Ready(Box::new(live));
            }
        } else if let Some(dir) = self.state_dir.clone() {
            let prefs = load_ui_prefs(&dir);
            prefs.apply_to_ui_state(&mut self.state);
            let loaded_style = load_visual_style(&dir);
            self.sidebar_modals.settings.visual_style = loaded_style;
            self.last_saved_visual_style = Some(loaded_style);
        }

        if self.is_mock && self.state.pinned_chat_ids.is_empty() {
            self.state.pinned_chat_ids = MockBackend::default_pinned_chat_ids();
        }

        self.drain_backend_events(ctx);
        self.last_prefs_fingerprint =
            prefs_fingerprint(&self.state, self.sidebar_modals.settings.visual_style);
        self.last_selected_chat = self.state.selected_chat_id.clone();
    }

    fn update(&mut self, ctx: &mut Context, _info: &FrameInfo) {
        // 0. Clear per-frame widget marks so scrolled-off bubbles and closed modals never leak
        //    unbounded entries into `state.marks` or expose stale geometry.
        self.state.marks.0.clear();

        // 1. Drain backend events, keep contact lookup index fresh, & upload decoded images (max 2/frame).
        self.drain_backend_events(ctx);
        self.state.sync_contact_index();
        if self.textures.pump_uploads(ctx) > 0 {
            ctx.request_repaint();
        }

        // Clear any pending blur-restore if a pointer press arrived.
        if ctx.input.pressed {
            self.suspended_focus_on_blur = None;
        }
        // On the OS window blur transition, suspend focus ONLY for main-chrome `rust-glass::TextEdit`
        // fields whose exact Id we can restore (sidebar search, header search, header "To:").
        // Never clear modal/2FA/subject inputs (so Alt+Tabbing to read a 2FA code preserves focus)
        // and never clear the Composer (its own `ComposerEditState` gates caret blinking on
        // `ui.ctx.input.focused`).
        let now_focused = ctx.input.focused;
        if self.last_window_focused == Some(true) && !now_focused {
            if !self.any_modal_or_transient_input_open()
                && let Some(id) = self.active_focused_chrome_text_id()
            {
                self.suspended_focus_on_blur = Some(id);
                ctx.set_focus(None);
            }
        } else if self.last_window_focused == Some(false) && now_focused {
            if let Some(id) = self.suspended_focus_on_blur.take()
                && !self.any_modal_or_transient_input_open()
                && !ctx.input.pressed
                && !ctx.input.down
            {
                ctx.set_focus(Some(id));
            }
        }

        let viewport = ctx.screen;
        if viewport.width() > 1.0 && viewport.height() > 1.0 {
            self.last_window_size = Some((viewport.width(), viewport.height()));
        }

        // 2. Sync theme tokens, glass presets, and quality settings.
        let (_dark, tokens, glass) = self.sync_theme_and_quality(ctx);
        let compact = viewport.width() < COMPACT_BREAKPOINT_PT;

        // 3. Handle global shortcuts & Escape priority stack.
        self.handle_global_shortcuts(ctx, compact);
        self.sync_activity_hint(ctx);

        // 4. Full-window ambient backdrop (`Order::Background`) so floating Liquid Glass
        // refracts rich dimensional color across both sidebar and conversation stage.
        {
            let full = viewport.expand(64.0);
            let mut bg = ctx.background();
            bg.fill(full, 0.0, tokens.canvas_backdrop);
            bg.gradient(
                viewport,
                0.0,
                tokens.stage_ambient_top,
                tokens.stage_ambient_bottom,
                vec2(0.0, 1.0),
            );
        }

        // 5. Compute Tahoe floating split / NativeFlat docked split / compact geometry.
        let sidebar_w = self.state.sidebar_width.clamp(240.0, 380.0);
        let inset = tokens.panel_inset;
        let gap = tokens.stage_gap;
        let (sidebar_rect, stage_rect) = if compact {
            let drawer_w = (viewport.width() - inset * 2.0).clamp(240.0, 320.0);
            let srect = rect(
                inset,
                inset,
                drawer_w,
                (viewport.height() - inset * 2.0).max(160.0),
            );
            (srect, viewport)
        } else {
            let srect = rect(
                inset,
                inset,
                sidebar_w,
                (viewport.height() - inset * 2.0).max(160.0),
            );
            let stage_x = srect.max.x + gap;
            let st_rect = rect(
                stage_x,
                0.0,
                (viewport.width() - stage_x).max(260.0),
                viewport.height(),
            );
            (srect, st_rect)
        };

        self.sidebar_modals.header.compact_show_back = compact;

        // Track wizard dismissal if user clicks the wizard's close button directly.
        let wizard_was_open = self.state.setup_wizard_open;

        // Borrow backend via split fields on `self`.
        let BackendSlot::Ready(backend_box) = &self.backend else {
            return;
        };
        let backend: &dyn BackendHandle = backend_box.as_ref();

        // 6. Floating Sidebar (`Order::Bar`, always shown in split view or when compact drawer is open).
        let show_sidebar = !compact || self.compact_sidebar_open;
        if show_sidebar {
            paint_sidebar(
                ctx,
                &mut self.sidebar_modals.sidebar,
                &mut self.state,
                backend,
                &mut self.textures,
                &tokens,
                &glass,
                sidebar_rect,
            );
        } else {
            self.sidebar_modals.sidebar.clear_focus_tracking();
        }

        // Route Doctor status pill click -> Settings modal on the Doctor tab.
        if let Some(tab) = self.sidebar_modals.sidebar.take_requested_settings_tab() {
            self.sidebar_modals.settings.active_tab = tab;
            self.state.settings_open = true;
            ctx.request_repaint();
        }

        // 7. Floating Header Capsule (`Order::Bar`, returns actual rect for exact timeline top inset).
        let header_rect = paint_header_capsule(
            ctx,
            &mut self.sidebar_modals.header,
            &mut self.state,
            backend,
            &mut self.textures,
            &tokens,
            &glass,
            stage_rect,
        );
        if compact && self.sidebar_modals.header.compact_back_clicked {
            self.compact_sidebar_open = true;
            ctx.request_repaint();
        }
        let header_inset = if tokens.is_flat() {
            (header_rect.max.y - stage_rect.min.y).max(54.0)
        } else {
            (header_rect.max.y - stage_rect.min.y + 12.0).max(80.0)
        };
        self.last_header_inset = header_inset;

        // 8. Conversation Stage: Composer (`Order::Bar`), Virtualized Timeline + Screen Effects (`Order::Content`),
        //    and Tapback Overlay (`Order::Popup`).
        let stage_layer = ctx.layer(Id::new("enclave_stage_content"), Order::Content);
        {
            let mut ui = Ui::new(ctx, stage_layer, Id::new("enclave_stage_ui"), stage_rect);

            let compose_h = paint_composer_capsule(
                &mut ui,
                &mut self.composer,
                &mut self.state,
                backend,
                &mut self.textures,
                &tokens,
                &glass,
                stage_rect,
            );

            let compose_inset = if tokens.is_flat() {
                compose_h
            } else {
                compose_h + 24.0
            };

            paint_timeline(
                &mut ui,
                &mut self.timeline,
                &mut self.state,
                backend,
                &mut self.textures,
                &mut self.bubbles,
                &mut self.effects,
                &tokens,
                &glass,
                stage_rect,
                header_inset,
                compose_inset,
            );

            paint_tapback_overlay(
                &mut ui,
                &mut self.tapback_overlay,
                &mut self.state,
                backend,
                &tokens,
                &glass,
                viewport,
            );
        }

        // Dispatch one-shot `c = 103` Played receipts for newly started incoming audio messages.
        for (chat_id, guid) in self.timeline.take_pending_played_receipts() {
            let recipients = self
                .state
                .chats
                .iter()
                .find(|c| c.id == chat_id)
                .map(|c| c.participants.clone())
                .unwrap_or_else(|| vec![chat_id.clone()]);
            backend.send(BackendCommand::SendPlayedReceipt {
                chat_id,
                recipients,
                guid,
            });
        }

        // Wire Tapback context-menu "Replay Effect" request into ScreenEffectsEngine or TimelineState.
        if let Some(guid) = self.tapback_overlay.replay_effect_req.take() {
            let effect = self
                .state
                .selected_chat_id
                .as_deref()
                .and_then(|cid| self.state.message_by_guid(cid, &guid))
                .and_then(|m| m.effect.clone());
            if let Some(fx) = effect {
                if is_screen_effect(&fx) {
                    self.effects.trigger(fx.clone(), ctx.time);
                    self.state.active_screen_effect = Some((fx, ctx.time));
                } else {
                    self.timeline.trigger_bubble_effect(guid, ctx.time);
                }
                ctx.request_repaint();
            }
        }

        // Expire stale peer typing indicators (`> 60s`) with zero idle polling when empty.
        if !self.is_headless && !self.state.active_typers.is_empty() {
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            let (pruned, earliest) = self.state.prune_expired_typers(now_ms);
            if pruned {
                ctx.request_repaint();
            } else if let Some(exp) = earliest {
                let wait_ms = exp.saturating_sub(now_ms).clamp(250, 60_000);
                ctx.request_repaint_after(Duration::from_millis(wait_ms));
            }
        }

        // 9. Modal Overlays (`Order::Modal`): Group Info, Lightbox, Settings, Setup Wizard.
        paint_group_info_sheet(
            ctx,
            &mut self.sidebar_modals.group_info,
            &mut self.state,
            backend,
            &mut self.textures,
            &tokens,
            &glass,
            viewport,
        );
        paint_lightbox(
            ctx,
            &mut self.sidebar_modals.lightbox,
            &mut self.state,
            &mut self.textures,
            &tokens,
            &glass,
            viewport,
        );
        if self.state.settings_open && self.sidebar_modals.settings.active_tab == 3 {
            let err_total = messages_backend::total_error_count();
            if err_total != self.state.diagnostic_error_count
                || (err_total > 0 && self.state.diagnostic_recent_errors.is_empty())
            {
                self.state.diagnostic_error_count = err_total;
                self.state.diagnostic_recent_errors = messages_backend::recent_error_lines(4);
            }
        }
        paint_settings_modal(
            ctx,
            &mut self.sidebar_modals.settings,
            &mut self.state,
            backend,
            &mut self.textures,
            &tokens,
            &glass,
            viewport,
        );
        if self.sidebar_modals.settings.copy_diagnostic_log_req {
            self.sidebar_modals.settings.copy_diagnostic_log_req = false;
            let text = if let Some(dir) =
                (!self.is_mock).then_some(self.state_dir.as_deref()).flatten()
            {
                let tail = messages_backend::tail_enclave_log(dir, 120);
                if tail.is_empty() {
                    messages_backend::recent_error_lines(120).join("\n")
                } else {
                    tail
                }
            } else {
                messages_backend::recent_error_lines(120).join("\n")
            };
            let payload = if text.trim().is_empty() {
                "No diagnostic log entries recorded yet.".to_owned()
            } else {
                text
            };
            ctx.copy_text(payload);
            ctx.toast(Some(Icon::Check), "Copied recent diagnostic log");
        }
        paint_setup_wizard(
            ctx,
            &mut self.sidebar_modals.setup_wizard,
            &mut self.state,
            backend,
            &tokens,
            &glass,
            viewport,
        );
        paint_icloud_unlock_modal(
            ctx,
            &mut self.sidebar_modals.icloud_unlock,
            &mut self.state,
            backend,
            &tokens,
            &glass,
            viewport,
        );
        paint_facetime_ui(
            ctx,
            &mut self.facetime,
            &mut self.state,
            backend,
            &mut self.textures,
            &tokens,
            &glass,
            viewport,
        );

        if wizard_was_open
            && !self.state.setup_wizard_open
            && matches!(self.state.connection, ConnectionState::NeedsSetup(_))
        {
            self.setup_wizard_dismissed = true;
        }

        // Ensure the currently selected conversation is always loaded in the backend's
        // `loaded_ui_chats` set (e.g. when `GroupMetadataUpdated` auto-selects a chat on an
        // initially empty store), so live `MessageUpserted` updates are never dropped.
        if let Some(cid) = self.state.selected_chat_id.clone() {
            if self.state.messages_by_chat.contains_key(&cid) {
                if self.requested_history_chat.as_deref() == Some(cid.as_str()) {
                    self.requested_history_chat = None;
                }
            } else if self.requested_history_chat.as_deref() != Some(cid.as_str()) {
                self.requested_history_chat = Some(cid.clone());
                backend.request_chat_history(&cid);
            }
        } else {
            self.requested_history_chat = None;
        }

        // Auto-close compact sidebar drawer after picking a conversation or starting a new chat.
        if self.state.selected_chat_id != self.last_selected_chat {
            if compact {
                self.compact_sidebar_open = false;
            }
            self.last_selected_chat = self.state.selected_chat_id.clone();
        } else if compact && self.state.composing_new_chat {
            self.compact_sidebar_open = false;
        }

        // 10. Debounced `ui_state.json` persistence (0% idle CPU once flushed).
        self.check_and_debounce_prefs(ctx);
    }

    fn file_dropped(&mut self, ctx: &mut Context, path: &Path) {
        let p = path.to_path_buf();
        let filename = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("attachment")
            .to_owned();
        let is_img = p
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| {
                matches!(
                    e.to_ascii_lowercase().as_str(),
                    "png" | "jpg" | "jpeg" | "gif" | "webp" | "heic"
                )
            });

        let draft = self.state.active_draft_mut();
        if !draft.staged_files.contains(&p) {
            draft.staged_files.push(p);
        }
        let icon = if is_img { Icon::Photo } else { Icon::Folder };
        ctx.toast(Some(icon), format!("Attached {filename}"));
        ctx.request_repaint();
    }

    fn close_requested(&mut self, ctx: &mut Context) -> bool {
        self.composer.cancel_voice_recording();
        if let Some(call) = self.facetime.active_call.take() {
            if let Some(backend) = self.backend() {
                backend.send(BackendCommand::EndFaceTimeCall {
                    call_uuid: call.call_uuid,
                });
            }
        }
        self.facetime.incoming_call = None;
        self.facetime.free_textures(ctx);
        self.flush_prefs_now();
        if let Some(backend) = self.backend() {
            backend.send(BackendCommand::Shutdown);
        }
        true
    }
}

/// Fast zero-allocation fingerprint of persisted UI preferences to debounce `ui_state.json` writes.
fn prefs_fingerprint(state: &UiState, visual_style: VisualStyle) -> u64 {
    let mut h = std::hash::DefaultHasher::new();
    state.sidebar_width.to_bits().hash(&mut h);
    state.pinned_chat_ids.hash(&mut h);

    let mut muted_xor = 0u64;
    let mut muted_sum = 0u64;
    for id in &state.muted_chat_ids {
        let mut ih = std::hash::DefaultHasher::new();
        id.hash(&mut ih);
        let v = ih.finish();
        muted_xor ^= v;
        muted_sum = muted_sum.wrapping_add(v);
    }
    state.muted_chat_ids.len().hash(&mut h);
    muted_xor.hash(&mut h);
    muted_sum.hash(&mut h);

    (state.appearance as u8).hash(&mut h);
    (visual_style as u8).hash(&mut h);
    (state.quality_preset as u8).hash(&mut h);
    state.glass_tint.to_bits().hash(&mut h);
    state.send_read_receipts.hash(&mut h);
    state.notifications_enabled.hash(&mut h);
    state.show_notification_previews.hash(&mut h);
    state.auto_sync_icloud.hash(&mut h);

    let mut draft_count = 0usize;
    let mut draft_xor = 0u64;
    let mut draft_sum = 0u64;
    for (k, d) in &state.drafts {
        if d.is_empty() && d.reply_to_guid.is_none() && d.editing_guid.is_none() {
            continue;
        }
        let mut dh = std::hash::DefaultHasher::new();
        k.hash(&mut dh);
        d.text.hash(&mut dh);
        d.subject.hash(&mut dh);
        d.show_subject.hash(&mut dh);
        d.reply_to_guid.hash(&mut dh);
        d.editing_guid.hash(&mut dh);
        d.staged_files.hash(&mut dh);
        d.pending_effect.hash(&mut dh);
        let v = dh.finish();
        draft_count += 1;
        draft_xor ^= v;
        draft_sum = draft_sum.wrapping_add(v);
    }
    draft_count.hash(&mut h);
    draft_xor.hash(&mut h);
    draft_sum.hash(&mut h);
    h.finish()
}

fn is_control_or_bidi(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{061C}'
        )
}

/// Validate a candidate HTTP(S) URL before enqueuing `FetchLinkMetadata`.
/// Rejects control/bidi chars, whitespace, embedded `@` userinfo, and missing/invalid hosts.
fn sanitize_http_url_candidate(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() <= 10
        || trimmed.chars().any(|c| c.is_whitespace() || is_control_or_bidi(c))
    {
        return None;
    }
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))?;
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let host = if let Some(v6_rest) = authority.strip_prefix('[') {
        let close = v6_rest.find(']')?;
        let v6 = &v6_rest[..close];
        let tail = &v6_rest[close + 1..];
        if !tail.is_empty() {
            let port = tail.strip_prefix(':')?;
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
        }
        v6
    } else {
        match authority.rsplit_once(':') {
            Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
            Some(_) => return None,
            None => authority,
        }
    };
    let host = host.trim_end_matches('.');
    if host.is_empty() || host.contains("..") {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Extract the first valid `http://` or `https://` URL token from plain message text,
/// preserving balanced internal parentheses (e.g. Wikipedia links) while stripping outer
/// punctuation and rejecting malformed/userinfo/control-char URLs.
fn extract_bare_http_url(text: &str) -> Option<String> {
    for tok in text.split_whitespace() {
        let mut s = tok;
        loop {
            let prev = s;
            s = s.trim_start_matches(['(', '<', '"', '\'', '[', ',', ';']);
            s = s.trim_end_matches(['.', '!', '?', ',', ';', ':', '"', '\'', '>', ']']);
            if let Some(stripped) = s.strip_suffix(')') {
                let opens = stripped.bytes().filter(|&b| b == b'(').count();
                let closes = stripped.bytes().filter(|&b| b == b')').count();
                if closes >= opens {
                    s = stripped;
                }
            }
            if s == prev {
                break;
            }
        }
        if let Some(valid) = sanitize_http_url_candidate(s) {
            return Some(valid);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use messages_types::{MOCK_ALICE_CHAT, MOCK_GROUP_CHAT};
    use rust_glass::input::{Event, Modifiers};

    fn run_frame(app: &mut EnclaveApp, ctx: &mut Context, size: (f32, f32), t: f64, ev: &[Event]) {
        ctx.begin_frame(vec2(size.0, size.1), 2.0, t, ev);
        app.update(ctx, &FrameInfo::default());
        ctx.end_frame();
    }

    #[test]
    fn global_shortcuts_escape_stack_and_file_drop_work() {
        let mock = MockBackend::with_base_unix_s(1_798_062_120);
        let photo = mock.alice_photo_path();
        let mut app = EnclaveApp::with_backend(Box::new(mock), None, true, true);
        let mut ctx = Context::new();
        app.setup(&mut ctx);

        let mut t = 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);
        assert_eq!(app.state.selected_chat_id.as_deref(), Some(MOCK_ALICE_CHAT));

        let ctrl = Modifiers {
            ctrl: true,
            command: true,
            ..Default::default()
        };

        // Ctrl+2 switches to 2nd pinned chat (Silicon Linux Team)
        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[Event::Modifiers(ctrl), Event::Key(Key::Char('2'))]);
        assert_eq!(app.state.selected_chat_id.as_deref(), Some(MOCK_GROUP_CHAT));

        // Ctrl+F toggles in-chat search on, then Escape closes it
        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[Event::Modifiers(ctrl), Event::Key(Key::Char('f'))]);
        assert!(app.state.in_chat_search_query.is_some());

        // Drain group chat history so we have a real message GUID for Tapback overlay test
        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);
        let real_guid = app
            .state
            .active_messages()
            .first()
            .map(|m| m.guid.clone())
            .expect("group chat messages should be loaded");

        // Stack every modal/overlay and verify strict Escape priority unwinding!
        app.state.composing_new_chat = true;
        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);
        app.state.active_draft_mut().reply_to_guid = Some(real_guid.clone());
        app.state.group_info_open = true;
        app.state.settings_open = true;
        app.state.setup_wizard_open = true;
        app.composer.plus_menu_open = true;
        app.state.active_tapback_target = Some((real_guid, rect(100.0, 100.0, 100.0, 40.0)));
        app.state.lightbox_target = Some(("MSG-1".to_owned(), "ATT-1".to_owned(), photo.clone()));

        let esc = [Event::Modifiers(Modifiers::default()), Event::Key(Key::Escape)];
        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &esc);
        assert!(app.state.lightbox_target.is_none());
        assert!(app.state.active_tapback_target.is_some());

        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &esc);
        assert!(app.state.active_tapback_target.is_none());
        assert!(app.composer.plus_menu_open);

        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &esc);
        assert!(!app.composer.plus_menu_open);
        assert!(app.state.setup_wizard_open);

        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &esc);
        assert!(!app.state.setup_wizard_open);
        assert!(app.state.settings_open);

        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &esc);
        assert!(!app.state.settings_open);
        assert!(app.state.group_info_open);

        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &esc);
        assert!(!app.state.group_info_open);
        assert!(app.state.in_chat_search_query.is_some());

        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &esc);
        assert!(app.state.in_chat_search_query.is_none());
        assert!(app.state.active_draft().unwrap().reply_to_guid.is_some());

        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &esc);
        assert!(app.state.active_draft().unwrap().reply_to_guid.is_none());
        assert!(app.state.composing_new_chat);

        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &esc);
        assert!(!app.state.composing_new_chat);

        // File drop stages and deduplicates cleanly
        app.file_dropped(&mut ctx, &photo);
        app.file_dropped(&mut ctx, &photo);
        assert_eq!(app.state.active_draft().unwrap().staged_files.len(), 1);

        // Compact narrow viewport enables back button
        t += 0.016;
        run_frame(&mut app, &mut ctx, (640.0, 720.0), t, &[]);
        assert!(app.sidebar_modals.header.compact_show_back);
    }

    #[test]
    fn app_dispatches_one_shot_played_receipt_when_timeline_audio_starts() {
        let mock = MockBackend::with_base_unix_s(1_798_062_120);
        let mut app = EnclaveApp::with_backend(Box::new(mock), None, true, true);
        let mut ctx = Context::new();
        app.setup(&mut ctx);

        let mut t = 0.016;
        app.state.selected_chat_id = Some(MOCK_GROUP_CHAT.to_owned());
        if let Some(b) = app.backend() {
            b.request_chat_history(MOCK_GROUP_CHAT);
        }
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);

        // Simulate audio pill queuing Played receipt for incoming group voice message.
        assert!(
            app.timeline
                .audio
                .queue_played_receipt(MOCK_GROUP_CHAT, "MSG-GRP-AUDIO")
        );
        // Duplicate queue for same GUID is ignored.
        assert!(
            !app.timeline
                .audio
                .queue_played_receipt(MOCK_GROUP_CHAT, "MSG-GRP-AUDIO")
        );

        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);
        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);

        let msg = app
            .state
            .message_by_guid(MOCK_GROUP_CHAT, "MSG-GRP-AUDIO")
            .expect("incoming audio message present");
        assert!(
            matches!(msg.delivery, messages_types::DeliveryStatus::Played { .. }),
            "EnclaveApp must dispatch SendPlayedReceipt and mark incoming audio Played"
        );
    }

    #[test]
    fn app_facetime_full_lifecycle_streaming_textures_zero_idle_and_close_cleanup() {
        let mock = MockBackend::with_base_unix_s(1_798_062_120);
        let inc_uuid = mock.simulate_incoming_facetime_call(
            Some(MOCK_ALICE_CHAT),
            MOCK_ALICE_CHAT,
            messages_types::FaceTimeCallKind::Video,
        );
        let mut app = EnclaveApp::with_backend(Box::new(mock), None, true, true);
        let mut ctx = Context::new();
        app.setup(&mut ctx);

        let mut t = 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);
        assert!(app.facetime.incoming_call.is_some());
        assert!(app.state.marks.get("facetime_incoming_banner").is_some());
        assert!(app.state.marks.get("header_facetime_video_btn").is_some());
        assert!(app.state.marks.get("header_facetime_audio_btn").is_some());
        assert!(app.state.marks.get("header_facetime_link_btn").is_some());

        // Accept as Audio -> Mute -> Upgrade to Video
        app.backend()
            .unwrap()
            .send(BackendCommand::AcceptFaceTimeCall {
                call_uuid: inc_uuid.clone(),
                with_video: false,
            });
        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);
        assert!(app.facetime.incoming_call.is_none());
        assert!(app.facetime.active_call.is_some());
        assert!(app.state.marks.get("facetime_audio_card").is_some());

        app.backend()
            .unwrap()
            .send(BackendCommand::ToggleFaceTimeMute {
                call_uuid: inc_uuid.clone(),
            });
        app.backend()
            .unwrap()
            .send(BackendCommand::UpgradeFaceTimeToVideo {
                call_uuid: inc_uuid.clone(),
            });
        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);
        assert!(app.facetime.active_call.as_ref().unwrap().is_muted);
        assert!(app.facetime.active_call.as_ref().unwrap().is_video());
        assert!(app.facetime.remote_video_tex.is_some());
        assert!(app.facetime.local_video_tex.is_some());
        assert!(app.state.marks.get("facetime_video_overlay").is_some());
        assert!(app.state.marks.get("facetime_local_pip").is_some());
        assert!(app.state.marks.get("facetime_video_dock").is_some());

        // Escape minimizes full-stage Video to corner PiP card
        t += 0.016;
        run_frame(
            &mut app,
            &mut ctx,
            (1180.0, 780.0),
            t,
            &[Event::Modifiers(Modifiers::default()), Event::Key(Key::Escape)],
        );
        assert!(app.facetime.minimized);
        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);
        assert!(app.state.marks.get("facetime_minimized_video_card").is_some());

        // End call frees streaming textures and returns to 0 idle repaints
        app.backend()
            .unwrap()
            .send(BackendCommand::EndFaceTimeCall {
                call_uuid: inc_uuid,
            });
        for _ in 0..90 {
            t += 0.016;
            run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);
        }
        assert!(app.facetime.active_call.is_none());
        assert!(app.facetime.remote_video_tex.is_none());
        assert!(app.facetime.local_video_tex.is_none());
        assert!(
            !ctx.wants_repaint(),
            "settled app after FaceTime call ends must emit zero idle repaints"
        );

        // Start another Video call and verify close_requested frees both streaming textures
        app.backend()
            .unwrap()
            .send(BackendCommand::StartFaceTimeCall {
                chat_id: Some(MOCK_ALICE_CHAT.to_owned()),
                recipients: vec![MOCK_ALICE_CHAT.to_owned()],
                kind: messages_types::FaceTimeCallKind::Video,
            });
        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);
        assert!(app.facetime.remote_video_tex.is_some());
        assert!(app.facetime.local_video_tex.is_some());

        assert!(app.close_requested(&mut ctx));
        assert!(app.facetime.active_call.is_none());
        assert!(app.facetime.remote_video_tex.is_none());
        assert!(app.facetime.local_video_tex.is_none());
    }

    #[test]
    fn bench_large_chat_scroll_and_power_profile() {
        use messages_types::{
            ChatSummary, ContactEntry, DeliveryStatus, EncryptionTier, MessageEffect, MessageItem,
            RichTextRun, StoredAttachment,
        };
        use std::time::Instant;

        let mock = MockBackend::with_base_unix_s(1_798_062_120);
        let mut app = EnclaveApp::with_backend(Box::new(mock), None, true, true);
        let mut ctx = Context::new();
        app.setup(&mut ctx);

        // Populate 200 chats, 300 contacts, and a 20,000-message active group chat with replies,
        // rich text, attachments, and unsaved senders to stress every hot path.
        let bench_chat = "chat:bench-20k".to_owned();
        app.state.contacts.clear();
        for c in 0..300usize {
            let uri = if c % 2 == 0 {
                format!("tel:+1415555{:04}", c)
            } else {
                format!("mailto:contact{c}@example.com")
            };
            app.state.contacts.insert(
                uri.clone(),
                ContactEntry {
                    uri,
                    display_name: format!("Contact {c}"),
                    nickname: None,
                    avatar_path: None,
                    color_seed: (c % 7) as u8,
                },
            );
        }

        let base_ns = 1_798_000_000_000_000_000u64;
        app.state.chats.clear();
        app.state.pinned_chat_ids.clear();
        for i in 0..200usize {
            let id = if i == 0 {
                bench_chat.clone()
            } else {
                format!("mailto:peer{i}@example.com")
            };
            if i < 6 {
                app.state.pinned_chat_ids.push(id.clone());
            }
            app.state.chats.push(ChatSummary {
                id,
                display_title: format!("Conversation {i}"),
                participants: vec![
                    "tel:+14155550002".to_owned(),
                    "mailto:unsaved-member@example.org".to_owned(),
                    "tel:+19995550199".to_owned(),
                ],
                is_group: i == 0,
                group_id: (i == 0).then(|| "GRP-BENCH".to_owned()),
                group_version: 1,
                group_photo_path: None,
                last_message_ns: Some(base_ns + ((200 - i) as u64) * 60_000_000_000),
                last_preview: format!("Latest message preview #{i} with enough text to wrap"),
                unread_count: u64::from(i % 7 == 0),
                encryption: EncryptionTier::Pq3Tetra,
                peer_devices: Vec::new(),
            });
        }

        let mut msgs = Vec::with_capacity(20_000);
        for i in 0..20_000usize {
            let is_from_me = i % 3 == 0;
            // Deliberately mix saved phone (different formatting) and unsaved handles
            let sender = if is_from_me {
                "mailto:me@example.com".to_owned()
            } else if i % 4 == 1 {
                "tel:+19995550199".to_owned() // unsaved -> tests contact-miss hot path!
            } else {
                "(415) 555-0002".to_owned() // phone suffix match -> tests normalization hot path!
            };
            let reply_to_guid = (i > 10 && i % 5 == 0).then(|| format!("BENCH-MSG-{}", i - 2));
            let rich_runs = if i % 8 == 0 {
                vec![
                    RichTextRun {
                        text: "Check out ".to_owned(),
                        bold: false,
                        italic: false,
                        underline: false,
                        strikethrough: false,
                        effect: None,
                        mention_uri: None,
                    },
                    RichTextRun {
                        text: "this bold detail".to_owned(),
                        bold: true,
                        italic: true,
                        underline: false,
                        strikethrough: false,
                        effect: None,
                        mention_uri: None,
                    },
                ]
            } else {
                Vec::new()
            };
            let mut attachments = Vec::new();
            if i % 10 == 0 {
                attachments.push(StoredAttachment {
                    guid: format!("BENCH-FILE-{i}"),
                    filename: Some(format!("quarterly_report_{i}.pdf")),
                    mime_type: Some("application/pdf".to_owned()),
                    size: Some(245_760),
                    local_path: Some(format!("/nonexistent/bench_file_{i}.pdf")),
                    ..Default::default()
                });
            } else if i % 15 == 0 {
                attachments.push(StoredAttachment {
                    guid: format!("BENCH-VID-{i}"),
                    filename: Some(format!("clip_{i}.mov")),
                    mime_type: Some("video/quicktime".to_owned()),
                    size: Some(12_400_000),
                    local_path: Some(format!("/nonexistent/bench_clip_{i}.mov")),
                    ..Default::default()
                });
            }
            msgs.push(MessageItem {
                guid: format!("BENCH-MSG-{i}"),
                chat_id: bench_chat.clone(),
                sender,
                is_from_me,
                text: Some(format!(
                    "Bench message #{i}: testing 120fps scrolling performance across twenty thousand messages."
                )),
                subject: None,
                rich_runs,
                timestamp_ns: Some(base_ns + (i as u64) * 5_000_000_000),
                verified_pq3: true,
                reply_to_guid,
                effect: (i == 19_998).then_some(MessageEffect::InvisibleInk),
                is_audio_message: false,
                audio_peaks: None,
                attachments,
                balloon: None,
                link_preview_image_path: None,
                active_reactions: Vec::new(),
                edits: Vec::new(),
                unsent: false,
                delivery: DeliveryStatus::Delivered,
                read_by: Vec::new(),
            });
        }
        app.state.messages_by_chat.insert(bench_chat.clone(), msgs);
        app.state.selected_chat_id = Some(bench_chat.clone());

        let mut t = 0.0;
        let dt = 1.0 / 120.0;
        let stage_pt = vec2(740.0, 390.0);
        // Warm up initial layout + settle at bottom
        for _ in 0..6 {
            t += dt;
            run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[Event::PointerMoved(stage_pt)]);
        }

        // Measure 240 scroll frames (wheel upward 120 frames, rapid fling, then downward 120 frames)
        // while injecting background-chat messages & typing events to verify ZERO active-chat rebuilds.
        let rebuilds_before_scroll = app.timeline.rebuild_count();
        let mut frame_us = Vec::with_capacity(240);
        let mut blank_fling_frames = 0usize;
        for f in 0..240usize {
            t += dt;
            if f % 12 == 3 {
                // Inject unrelated background-chat message + typing event mid-scroll.
                app.state.apply_backend_event(BackendEvent::MessageUpserted {
                    chat_id: "mailto:peer5@example.com".to_owned(),
                    message: MessageItem {
                        guid: format!("BG-LIVE-{f}"),
                        chat_id: "mailto:peer5@example.com".to_owned(),
                        sender: "mailto:peer5@example.com".to_owned(),
                        is_from_me: false,
                        text: Some(format!("Background ping #{f}")),
                        subject: None,
                        rich_runs: Vec::new(),
                        timestamp_ns: Some(base_ns + ((300 + f) as u64) * 60_000_000_000),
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
                        delivery: DeliveryStatus::Delivered,
                        read_by: Vec::new(),
                    },
                    is_new_incoming: true,
                });
                app.state.apply_backend_event(BackendEvent::PeerTyping {
                    chat_id: "mailto:peer7@example.com".to_owned(),
                    sender: "mailto:peer7@example.com".to_owned(),
                    is_typing: true,
                    expires_at_unix_ms: u64::MAX,
                });
            }
            app.state.marks.0.clear();
            let ev: Vec<Event> = if f < 100 {
                // Smooth upward touchpad scroll
                vec![Event::PointerMoved(stage_pt), Event::Scroll(vec2(0.0, 85.0))]
            } else if f == 100 {
                // Big fling impulse (creates huge target vs offset.value gap!)
                vec![Event::PointerMoved(stage_pt), Event::Scroll(vec2(0.0, 2600.0))]
            } else if f < 140 {
                // Glide coasting frames
                vec![Event::PointerMoved(stage_pt)]
            } else {
                // Downward scroll back toward recent
                vec![Event::PointerMoved(stage_pt), Event::Scroll(vec2(0.0, -90.0))]
            };
            let t0 = Instant::now();
            run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &ev);
            let us = t0.elapsed().as_micros() as u64;
            frame_us.push(us);

            // Check whether at least one rendered bubble intersects the visible viewport
            let visible_bubbles = app
                .state
                .marks
                .0
                .iter()
                .filter(|(k, r)| {
                    k.starts_with("bubble_BENCH-MSG-") && r.max.y > 90.0 && r.min.y < 690.0
                })
                .count();
            if (100..140).contains(&f) && visible_bubbles == 0 {
                blank_fling_frames += 1;
            }
        }

        let rebuilds_during_scroll = app.timeline.rebuild_count() - rebuilds_before_scroll;

        frame_us.sort_unstable();
        let avg_us = frame_us.iter().sum::<u64>() as f64 / frame_us.len() as f64;
        let p50_us = frame_us[frame_us.len() / 2];
        let p95_us = frame_us[(frame_us.len() * 95) / 100];
        let p99_us = frame_us[(frame_us.len() * 99) / 100];
        let max_us = *frame_us.last().unwrap();

        // Benchmark 500 HeightIndex::update_height calls near the top of 20k rows
        let hi_t0 = Instant::now();
        for k in 0..500usize {
            let idx = (k * 3) % app.timeline.index.len().max(1);
            let h = 60.0 + (k % 17) as f32 * 5.0;
            let _ = app.timeline.index.update_height(idx, h);
        }
        let hi_us = hi_t0.elapsed().as_micros();

        // Check idle quiescence diagnostics after full spring & scrollbar fade settle (> 2.0s)
        app.timeline.scroll_to_bottom();
        for _ in 0..140 {
            t += 0.016;
            run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);
        }
        let inv_ink_wants_repaint = ctx.wants_repaint();
        let inv_ink_deadline = ctx.repaint_deadline().is_some();

        // Focus composer, then blur OS window and confirm 0 Hz background quiescence
        let comp_pt = app.state.marks.get("composer_input").unwrap().center();
        t += 0.016;
        run_frame(
            &mut app,
            &mut ctx,
            (1180.0, 780.0),
            t,
            &[Event::PointerMoved(comp_pt), Event::PointerDown],
        );
        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[Event::PointerUp]);
        assert!(app.composer.is_focused(), "composer should hold focus after click");

        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[Event::Focus(false)]);
        for _ in 0..45 {
            t += 0.016;
            run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);
        }
        let unfocused_comp_wants = ctx.wants_repaint();
        let unfocused_comp_deadline = ctx.repaint_deadline().is_some();

        // Refocus OS window -> composer focus must seamlessly restore!
        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[Event::Focus(true)]);
        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);
        assert!(
            app.composer.is_focused(),
            "composer focus should restore cleanly when OS window regains focus"
        );

        // Focus Sidebar Search TextEdit, then blur OS window -> 0 Hz background quiescence!
        let search_pt = app.state.marks.get("sidebar_search").unwrap().center();
        t += 0.016;
        run_frame(
            &mut app,
            &mut ctx,
            (1180.0, 780.0),
            t,
            &[Event::PointerMoved(search_pt), Event::PointerDown],
        );
        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[Event::PointerUp]);
        assert!(
            app.sidebar_modals.sidebar.focused_input_id().is_some(),
            "sidebar search should hold focus after click"
        );

        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[Event::Focus(false)]);
        for _ in 0..45 {
            t += 0.016;
            run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);
        }
        let unfocused_search_wants = ctx.wants_repaint();
        let unfocused_search_deadline = ctx.repaint_deadline().is_some();

        // Refocus OS window -> sidebar search focus restores cleanly!
        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[Event::Focus(true)]);
        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);
        assert!(
            app.sidebar_modals.sidebar.focused_input_id().is_some(),
            "sidebar search focus should restore cleanly when OS window regains focus"
        );

        // Active TypingIndicator while unfocused -> 0 Hz; while focused & visible -> paced 30fps timer!
        app.state.active_typers.insert(
            bench_chat.clone(),
            vec![("tel:+14155550002".to_owned(), u64::MAX)],
        );
        app.state.data_revision = app.state.data_revision.wrapping_add(1);
        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[Event::Focus(false)]);
        for _ in 0..140 {
            t += 0.016;
            run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);
        }
        let unfocused_typing_wants = ctx.wants_repaint();
        let unfocused_typing_deadline = ctx.repaint_deadline().is_some();

        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[Event::Focus(true)]);
        for _ in 0..40 {
            t += 0.016;
            run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);
        }
        let focused_typing_wants = ctx.wants_repaint();
        let focused_typing_deadline = ctx.repaint_deadline().is_some();

        println!(
            "PERF_PROFILE: avg={avg_us:.1}us p50={p50_us}us p95={p95_us}us p99={p99_us}us max={max_us}us | blank_fling_frames={blank_fling_frames}/40 | bg_scroll_rebuilds={rebuilds_during_scroll} | height_index_500_updates={hi_us}us | inv_ink=(repaint:{inv_ink_wants_repaint},dl:{inv_ink_deadline}) | unfocused_comp=(repaint:{unfocused_comp_wants},dl:{unfocused_comp_deadline}) | unfocused_search=(repaint:{unfocused_search_wants},dl:{unfocused_search_deadline}) | unfocused_typing=(repaint:{unfocused_typing_wants},dl:{unfocused_typing_deadline}) | focused_typing=(repaint:{focused_typing_wants},dl:{focused_typing_deadline})"
        );

        assert_eq!(
            rebuilds_during_scroll, 0,
            "background-chat messages and typing events must never trigger O(N) active-chat rebuilds"
        );
        assert_eq!(blank_fling_frames, 0, "rapid flings must never produce blank viewport frames");
        assert!(
            !inv_ink_wants_repaint && !inv_ink_deadline,
            "settled timeline with InvisibleInk must emit 0 Hz idle wakeups"
        );
        assert!(
            !unfocused_comp_wants && !unfocused_comp_deadline,
            "unfocused window with Composer focused must emit 0 Hz wakeups"
        );
        assert!(
            !unfocused_search_wants && !unfocused_search_deadline,
            "unfocused window with Sidebar Search focused must emit 0 Hz wakeups"
        );
        assert!(
            !unfocused_typing_wants && !unfocused_typing_deadline,
            "unfocused window with active TypingIndicator must emit 0 Hz wakeups"
        );
        assert!(
            !focused_typing_wants && focused_typing_deadline,
            "focused visible TypingIndicator should schedule paced 30fps timer rather than 120Hz repaint"
        );
    }

    #[test]
    fn prefs_fingerprint_order_independent_and_detects_mutations() {
        let mut a = UiState::new();
        let mut b = UiState::new();
        for id in ["chat-a", "chat-b", "chat-c"] {
            a.muted_chat_ids.insert(id.to_owned());
        }
        for id in ["chat-c", "chat-a", "chat-b"] {
            b.muted_chat_ids.insert(id.to_owned());
        }
        a.drafts.entry("chat-1".to_owned()).or_default().text = "hello".to_owned();
        a.drafts.entry("chat-2".to_owned()).or_default().text = "world".to_owned();
        b.drafts.entry("chat-2".to_owned()).or_default().text = "world".to_owned();
        b.drafts.entry("chat-1".to_owned()).or_default().text = "hello".to_owned();
        // Empty draft must not affect fingerprint
        b.drafts.entry("chat-empty".to_owned()).or_default();

        let fp_a = prefs_fingerprint(&a, VisualStyle::TahoeGlass);
        assert_eq!(fp_a, prefs_fingerprint(&b, VisualStyle::TahoeGlass));
        assert_ne!(fp_a, prefs_fingerprint(&a, VisualStyle::NativeFlat));

        a.muted_chat_ids.insert("chat-d".to_owned());
        assert_ne!(fp_a, prefs_fingerprint(&a, VisualStyle::TahoeGlass));
        a.muted_chat_ids.remove("chat-d");
        assert_eq!(fp_a, prefs_fingerprint(&a, VisualStyle::TahoeGlass));

        a.drafts.entry("chat-1".to_owned()).or_default().text.push('!');
        assert_ne!(fp_a, prefs_fingerprint(&a, VisualStyle::TahoeGlass));
    }

    #[test]
    fn modal_2fa_focus_survives_window_blur_and_refocus() {
        let mock = MockBackend::with_base_unix_s(1_798_062_120);
        let mut app = EnclaveApp::with_backend(Box::new(mock), None, true, true);
        let mut ctx = Context::new();
        app.setup(&mut ctx);

        app.state.setup_wizard_open = true;
        app.sidebar_modals.setup_wizard.step_override =
            Some(messages_types::SetupStep::TwoFactorCode {
                email: "me@example.com".to_owned(),
                error: None,
            });
        app.sidebar_modals.setup_wizard.two_fa_code = "48291".to_owned();

        let mut t = 0.016;
        for _ in 0..4 {
            t += 0.016;
            run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);
        }
        let field_pt = app
            .state
            .marks
            .get("setup_wizard_2fa_input")
            .expect("2FA input mark present")
            .center();

        // Click into the 2FA code input.
        t += 0.016;
        run_frame(
            &mut app,
            &mut ctx,
            (1180.0, 780.0),
            t,
            &[Event::PointerMoved(field_pt), Event::PointerDown],
        );
        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[Event::PointerUp]);

        // Alt-tab away to read the 2FA code, then alt-tab back and type the final digit.
        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[Event::Focus(false)]);
        for _ in 0..10 {
            t += 0.016;
            run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);
        }
        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[Event::Focus(true)]);
        t += 0.016;
        run_frame(
            &mut app,
            &mut ctx,
            (1180.0, 780.0),
            t,
            &[Event::Text("6".to_owned())],
        );

        assert_eq!(
            app.sidebar_modals.setup_wizard.two_fa_code, "482916",
            "modal 2FA TextEdit must retain keyboard focus across OS window blur/refocus"
        );
    }

    #[test]
    fn marks_stay_bounded_across_rapid_chat_switching_and_10k_scrolling() {
        use messages_types::{ChatSummary, DeliveryStatus, EncryptionTier, MessageItem};

        let mock = MockBackend::with_base_unix_s(1_798_062_120);
        let photo = mock.alice_photo_path();
        let mut app = EnclaveApp::with_backend(Box::new(mock), None, true, true);
        let mut ctx = Context::new();
        app.setup(&mut ctx);

        let base_ns = 1_798_000_000_000_000_000u64;
        app.state.chats.clear();
        app.state.messages_by_chat.clear();
        for c in 0..40usize {
            let cid = format!("mailto:rapid{c}@example.com");
            app.state.chats.push(ChatSummary {
                id: cid.clone(),
                display_title: format!("Rapid Chat {c}"),
                participants: vec![cid.clone()],
                is_group: false,
                group_id: None,
                group_version: 0,
                group_photo_path: None,
                last_message_ns: Some(base_ns + c as u64 * 60_000_000_000),
                last_preview: format!("Preview {c}"),
                unread_count: 0,
                encryption: EncryptionTier::Pq3Tetra,
                peer_devices: Vec::new(),
            });
            let count = if c == 0 { 10_000 } else { 30 };
            let mut msgs = Vec::with_capacity(count);
            for i in 0..count {
                msgs.push(MessageItem {
                    guid: format!("R-{c}-{i}"),
                    chat_id: cid.clone(),
                    sender: cid.clone(),
                    is_from_me: i % 2 == 0,
                    text: Some(format!("msg {i}")),
                    subject: None,
                    rich_runs: Vec::new(),
                    timestamp_ns: Some(base_ns + i as u64 * 5_000_000_000),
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
                    delivery: DeliveryStatus::Delivered,
                    read_by: Vec::new(),
                });
            }
            app.state.messages_by_chat.insert(cid, msgs);
        }

        let mut t = 0.016;
        // Rapidly switch across all 40 chats while toggling modals open and closed.
        for c in 0..40usize {
            app.state.selected_chat_id = Some(format!("mailto:rapid{c}@example.com"));
            app.state.settings_open = c % 4 == 1;
            app.state.group_info_open = c % 4 == 2;
            app.state.lightbox_target = (c % 4 == 3).then(|| {
                ("R-0-1".to_owned(), "ATT-1".to_owned(), photo.clone())
            });
            t += 0.016;
            run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);
        }

        // Close all modals and scroll through the 10k chat.
        app.state.selected_chat_id = Some("mailto:rapid0@example.com".to_owned());
        app.state.settings_open = false;
        app.state.group_info_open = false;
        app.state.lightbox_target = None;
        let stage_pt = vec2(740.0, 390.0);
        for _ in 0..40 {
            t += 0.016;
            run_frame(
                &mut app,
                &mut ctx,
                (1180.0, 780.0),
                t,
                &[Event::PointerMoved(stage_pt), Event::Scroll(vec2(0.0, 600.0))],
            );
        }

        assert!(
            app.state.marks.get("settings_modal").is_none(),
            "closed settings modal mark must clear immediately"
        );
        assert!(
            app.state.marks.get("group_info_sheet").is_none(),
            "closed group info mark must clear immediately"
        );
        assert!(
            app.state.marks.get("lightbox_close_btn").is_none(),
            "closed lightbox mark must clear immediately"
        );
        assert!(
            app.state.marks.0.len() <= 160,
            "marks map must stay strictly bounded during 10k scrolling (got {} marks)",
            app.state.marks.0.len()
        );
    }

    #[test]
    fn bench_hot_paths_and_power_profile() {
        use messages_sidebar_modals::{GroupInfoTab, filter_chats_and_messages};
        use messages_theme::ImageRole;
        use messages_types::{
            ChatSummary, ContactEntry, DeliveryStatus, EncryptionTier, MessageItem,
            StoredAttachment,
        };
        use std::time::Instant;

        let mock = MockBackend::with_base_unix_s(1_798_062_120);
        let photo = mock.alice_photo_path();
        let mut app = EnclaveApp::with_backend(Box::new(mock), None, true, true);
        let mut ctx = Context::new();
        app.setup(&mut ctx);

        // Seed 20k-message active group chat + 2000 contacts.
        let bench_chat = "chat:hot-20k".to_owned();
        let base_ns = 1_798_000_000_000_000_000u64;
        app.state.contacts.clear();
        for c in 0..2000usize {
            let uri = format!("mailto:c{c:04}@example.com");
            app.state.contacts.insert(
                uri.clone(),
                ContactEntry {
                    uri,
                    display_name: format!("Contact Name {c:04}"),
                    nickname: (c == 42).then(|| "HotBenchNick".to_owned()),
                    avatar_path: None,
                    color_seed: (c % 7) as u8,
                },
            );
        }
        app.state.chats.clear();
        app.state.chats.push(ChatSummary {
            id: bench_chat.clone(),
            display_title: "Hot Bench 20k".to_owned(),
            participants: vec!["mailto:c0001@example.com".into(), "mailto:c0002@example.com".into()],
            is_group: true,
            group_id: Some("GRP-HOT".into()),
            group_version: 1,
            group_photo_path: None,
            last_message_ns: Some(base_ns + 20_000 * 5_000_000_000),
            last_preview: "latest".to_owned(),
            unread_count: 0,
            encryption: EncryptionTier::Pq3Tetra,
            peer_devices: Vec::new(),
        });
        let mut msgs = Vec::with_capacity(20_000);
        for i in 0..20_000usize {
            let mut atts = Vec::new();
            if i % 80 == 0 {
                atts.push(StoredAttachment {
                    guid: format!("HOT-ATT-{i}"),
                    filename: Some(format!("photo_{i}.png")),
                    mime_type: Some("image/png".to_owned()),
                    local_path: Some(photo.to_string_lossy().into_owned()),
                    ..Default::default()
                });
            }
            msgs.push(MessageItem {
                guid: format!("HOT-MSG-{i}"),
                chat_id: bench_chat.clone(),
                sender: if i % 2 == 0 {
                    "mailto:me@example.com".to_owned()
                } else {
                    "mailto:c0001@example.com".to_owned()
                },
                is_from_me: i % 2 == 0,
                text: Some(if i == 19_900 {
                    "Quarterly Liquid Glass milestone with https://enclave.example.org/perf".to_owned()
                } else {
                    format!("Message #{i} payload for Enclave UI benchmark")
                }),
                subject: None,
                rich_runs: Vec::new(),
                timestamp_ns: Some(base_ns + i as u64 * 5_000_000_000),
                verified_pq3: true,
                reply_to_guid: None,
                effect: None,
                is_audio_message: false,
                audio_peaks: None,
                attachments: atts,
                balloon: None,
                link_preview_image_path: None,
                active_reactions: Vec::new(),
                edits: Vec::new(),
                unsent: false,
                delivery: DeliveryStatus::Delivered,
                read_by: Vec::new(),
            });
        }
        app.state.messages_by_chat.insert(bench_chat.clone(), msgs);
        app.state.selected_chat_id = Some(bench_chat.clone());

        let mut t = 0.016;
        for _ in 0..4 {
            t += 0.016;
            run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);
        }
        let rebuilds0 = app.timeline.rebuild_count();

        // 1. Live typing toggle on 20k chat (60 toggles)
        let t0 = Instant::now();
        for i in 0..60usize {
            if i % 2 == 0 {
                app.state.active_typers.insert(bench_chat.clone(), vec![("mailto:c0001@example.com".into(), u64::MAX)]);
            } else {
                app.state.active_typers.remove(&bench_chat);
            }
            t += 0.016;
            run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);
        }
        let typing_us = t0.elapsed().as_micros() as f64 / 60.0;
        let typing_rebuilds = app.timeline.rebuild_count() - rebuilds0;

        // 2. Live tail append on 20k chat (40 messages)
        let rebuilds1 = app.timeline.rebuild_count();
        let t1 = Instant::now();
        for i in 0..40usize {
            let ts = base_ns + (20_000 + i as u64) * 5_000_000_000;
            app.state.messages_by_chat.get_mut(&bench_chat).unwrap().push(MessageItem {
                guid: format!("HOT-LIVE-{i}"),
                chat_id: bench_chat.clone(),
                sender: "mailto:c0001@example.com".to_owned(),
                is_from_me: false,
                text: Some(format!("Live incoming message #{i}")),
                subject: None,
                rich_runs: Vec::new(),
                timestamp_ns: Some(ts),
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
                delivery: DeliveryStatus::Delivered,
                read_by: Vec::new(),
            });
            *app.state.chat_revisions.entry(bench_chat.clone()).or_insert(0) += 1;
            t += 0.016;
            run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);
        }
        let append_us = t1.elapsed().as_micros() as f64 / 40.0;
        let append_rebuilds = app.timeline.rebuild_count() - rebuilds1;

        // 3. In-place delivery receipt update on 20k chat (40 updates)
        let rebuilds2 = app.timeline.rebuild_count();
        let t2 = Instant::now();
        for i in 0..40usize {
            let list = app.state.messages_by_chat.get_mut(&bench_chat).unwrap();
            let target = list.len() - 2;
            list[target].delivery = if i % 2 == 0 {
                DeliveryStatus::Read { timestamp_ns: Some(base_ns + i as u64) }
            } else {
                DeliveryStatus::Delivered
            };
            *app.state.chat_revisions.entry(bench_chat.clone()).or_insert(0) += 1;
            t += 0.016;
            run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);
        }
        let receipt_us = t2.elapsed().as_micros() as f64 / 40.0;
        let receipt_rebuilds = app.timeline.rebuild_count() - rebuilds2;

        // 4. Group Info sheet on 20k chat (60 steady frames on Media tab)
        app.state.group_info_open = true;
        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);
        app.sidebar_modals.group_info.active_tab = GroupInfoTab::Media;
        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);
        let t3 = Instant::now();
        for _ in 0..60 {
            t += 0.016;
            run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);
        }
        let group_info_us = t3.elapsed().as_micros() as f64 / 60.0;
        app.state.group_info_open = false;

        // 5. Settings Contacts tab with 2000 contacts (60 steady frames)
        app.state.settings_open = true;
        app.sidebar_modals.settings.active_tab = 1; // Contacts tab
        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);
        let t4 = Instant::now();
        for _ in 0..60 {
            t += 0.016;
            run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);
        }
        let contacts_2k_us = t4.elapsed().as_micros() as f64 / 60.0;
        app.state.settings_open = false;

        // 6. Full-text search across 20k messages (20 queries)
        let t5 = Instant::now();
        for _ in 0..20 {
            let res = filter_chats_and_messages(&app.state, "milestone", 50);
            assert_eq!(res.message_hits.len(), 1);
        }
        let search_20k_us = t5.elapsed().as_micros() as f64 / 20.0;

        // 7. TextureCache hit lookup speed (100,000 lookups)
        let _ = app.textures.get_or_request(&mut ctx, &photo, ImageRole::TimelineThumb);
        let dl = Instant::now() + Duration::from_secs(3);
        while app.textures.stats().pending_jobs > 0 && Instant::now() < dl {
            std::thread::sleep(Duration::from_millis(2));
            app.textures.pump_uploads(&mut ctx);
        }
        let t6 = Instant::now();
        let mut hits = 0usize;
        for _ in 0..100_000 {
            if matches!(
                app.textures.get_or_request(&mut ctx, &photo, ImageRole::TimelineThumb),
                messages_theme::TextureState::Ready(_)
            ) {
                hits += 1;
            }
        }
        let tex_hit_ns = t6.elapsed().as_nanos() as f64 / 100_000.0;
        assert_eq!(hits, 100_000);

        println!(
            "HOT_PATH_BENCH: typing_20k={typing_us:.1}us(rebuilds={typing_rebuilds}) | tail_append_20k={append_us:.1}us(rebuilds={append_rebuilds}) | receipt_20k={receipt_us:.1}us(rebuilds={receipt_rebuilds}) | group_info_20k={group_info_us:.1}us | contacts_2k={contacts_2k_us:.1}us | search_20k={search_20k_us:.1}us | tex_hit={tex_hit_ns:.1}ns"
        );

        assert_eq!(typing_rebuilds, 0);
        assert_eq!(append_rebuilds, 0);
        assert_eq!(receipt_rebuilds, 0);
    }

    #[test]
    fn cross_crate_attachment_failure_eviction_and_video_thumb_recovery() {
        use messages_theme::{ImageRole, TextureState};
        use messages_types::{
            ATTACHMENT_PROGRESS_EVICTED, DeliveryStatus, MessageItem, StoredAttachment,
        };
        use std::sync::{Arc, Mutex};

        struct RecordingBackend {
            events: Arc<Mutex<VecDeque<BackendEvent>>>,
            cmds: Arc<Mutex<Vec<BackendCommand>>>,
        }
        impl BackendHandle for RecordingBackend {
            fn send(&self, cmd: BackendCommand) {
                self.cmds.lock().unwrap().push(cmd);
            }
            fn try_recv(&self) -> Option<BackendEvent> {
                self.events.lock().unwrap().pop_front()
            }
            fn request_chat_history(&self, _chat_id: &str) {}
        }

        let events = Arc::new(Mutex::new(VecDeque::new()));
        let push_event = |ev: BackendEvent| events.lock().unwrap().push_back(ev);
        let cmds = Arc::new(Mutex::new(Vec::new()));
        let rec = RecordingBackend {
            events: Arc::clone(&events),
            cmds: Arc::clone(&cmds),
        };
        let mut app = EnclaveApp::with_backend(Box::new(rec), None, true, true);
        let mut ctx = Context::new();
        app.setup(&mut ctx);

        let chat_id = "mailto:seam-test@example.com".to_owned();
        app.state.chats.push(messages_types::ChatSummary {
            id: chat_id.clone(),
            display_title: "Seam Test".to_owned(),
            participants: vec![chat_id.clone()],
            is_group: false,
            group_id: None,
            group_version: 0,
            group_photo_path: None,
            last_message_ns: Some(1_798_062_100_000_000_000),
            last_preview: "Photo".to_owned(),
            unread_count: 0,
            encryption: messages_types::EncryptionTier::Pq3Tetra,
            peer_devices: Vec::new(),
        });
        app.state.selected_chat_id = Some(chat_id.clone());
        app.state.messages_by_chat.insert(
            chat_id.clone(),
            vec![MessageItem {
                guid: "MSG-SEAM-PHOTO".to_owned(),
                chat_id: chat_id.clone(),
                sender: chat_id.clone(),
                is_from_me: false,
                text: None,
                subject: None,
                rich_runs: Vec::new(),
                timestamp_ns: Some(1_798_062_100_000_000_000),
                verified_pq3: true,
                reply_to_guid: None,
                effect: None,
                is_audio_message: false,
                audio_peaks: None,
                attachments: vec![StoredAttachment {
                    guid: "ATT-SEAM-FAIL".to_owned(),
                    filename: Some("photo.jpg".to_owned()),
                    mime_type: Some("image/jpeg".to_owned()),
                    mmcs_url: Some("cloudkit:attachmentManateeZone:rec-fail".to_owned()),
                    ..Default::default()
                }],
                balloon: None,
                link_preview_image_path: None,
                active_reactions: Vec::new(),
                edits: Vec::new(),
                unsent: false,
                delivery: DeliveryStatus::Delivered,
                read_by: Vec::new(),
            }],
        );

        let count_downloads = || {
            cmds.lock()
                .unwrap()
                .iter()
                .filter(|c| matches!(c, BackendCommand::DownloadAttachment { .. }))
                .count()
        };

        // Frame 1: visible photo auto-requests download exactly once.
        let mut t = 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);
        assert_eq!(count_downloads(), 1);
        assert!(app.state.auto_download_requested.contains("ATT-SEAM-FAIL"));

        // Actual download failure (`-1.0`) clears progress WITHOUT causing an infinite auto-retry loop.
        push_event(BackendEvent::AttachmentProgress {
            msg_guid: "MSG-SEAM-PHOTO".to_owned(),
            attachment_guid: "ATT-SEAM-FAIL".to_owned(),
            fraction: 0.25,
        });
        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);
        assert_eq!(
            app.state.downloading_attachments.get("ATT-SEAM-FAIL"),
            Some(&0.25)
        );

        push_event(BackendEvent::AttachmentProgress {
            msg_guid: "MSG-SEAM-PHOTO".to_owned(),
            attachment_guid: "ATT-SEAM-FAIL".to_owned(),
            fraction: -1.0,
        });
        for _ in 0..3 {
            t += 0.016;
            run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);
        }
        assert!(!app.state.downloading_attachments.contains_key("ATT-SEAM-FAIL"));
        assert_eq!(
            count_downloads(),
            1,
            "failed download (-1.0) must NOT re-trigger an infinite auto-download loop"
        );

        // Queue eviction (`ATTACHMENT_PROGRESS_EVICTED = -2.0`) clears `auto_download_requested`
        // so returning to the attachment later re-requests it cleanly.
        push_event(BackendEvent::AttachmentProgress {
            msg_guid: "MSG-SEAM-PHOTO".to_owned(),
            attachment_guid: "ATT-SEAM-FAIL".to_owned(),
            fraction: ATTACHMENT_PROGRESS_EVICTED,
        });
        t += 0.016;
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), t, &[]);
        assert_eq!(
            count_downloads(),
            2,
            "queue eviction (-2.0) must allow auto-download to re-request when visible"
        );

        // AttachmentReady for a video path must also invalidate any failed decode entry for its
        // companion `<video>.thumb.png` poster so VideoThumbReady recovers immediately.
        let video_path = std::env::temp_dir().join("enclave-seam-video-nonexistent.mov");
        let thumb_path = messages_timeline_composer::video_thumbnail_path(&video_path);
        let _ = std::fs::remove_file(&video_path);
        let _ = std::fs::remove_file(&thumb_path);
        let _ = app
            .textures
            .get_or_request(&mut ctx, &thumb_path, ImageRole::TimelineThumb);
        let dl = std::time::Instant::now() + Duration::from_secs(2);
        while app.textures.stats().pending_jobs > 0 && std::time::Instant::now() < dl {
            std::thread::sleep(Duration::from_millis(2));
            app.textures.pump_uploads(&mut ctx);
        }
        assert_eq!(
            app.textures
                .get_or_request(&mut ctx, &thumb_path, ImageRole::TimelineThumb),
            TextureState::Failed
        );

        push_event(BackendEvent::AttachmentReady {
            msg_guid: "MSG-SEAM-PHOTO".to_owned(),
            attachment_guid: "ATT-SEAM-FAIL".to_owned(),
            local_path: video_path,
        });
        app.drain_backend_events(&mut ctx);
        assert_eq!(
            app.textures
                .get_or_request(&mut ctx, &thumb_path, ImageRole::TimelineThumb),
            TextureState::Pending,
            "AttachmentReady on video_path must clear TextureCache failure state for <video>.thumb.png"
        );
    }

    #[test]
    fn auto_selected_chat_from_group_metadata_requests_history_once() {
        use std::sync::{Arc, Mutex};

        struct RecordingBackend {
            events: Arc<Mutex<VecDeque<BackendEvent>>>,
            history_reqs: Arc<Mutex<Vec<String>>>,
        }
        impl BackendHandle for RecordingBackend {
            fn send(&self, _cmd: BackendCommand) {}
            fn try_recv(&self) -> Option<BackendEvent> {
                self.events.lock().unwrap().pop_front()
            }
            fn request_chat_history(&self, chat_id: &str) {
                self.history_reqs.lock().unwrap().push(chat_id.to_owned());
            }
        }

        let events = Arc::new(Mutex::new(VecDeque::new()));
        let history_reqs = Arc::new(Mutex::new(Vec::new()));
        let backend = RecordingBackend {
            events: Arc::clone(&events),
            history_reqs: Arc::clone(&history_reqs),
        };
        let mut app = EnclaveApp::with_backend(Box::new(backend), None, true, true);
        let mut ctx = Context::new();
        app.setup(&mut ctx);

        // Start with no selected chat and receive a chat summary via GroupMetadataUpdated.
        events
            .lock()
            .unwrap()
            .push_back(BackendEvent::GroupMetadataUpdated {
                chat: messages_types::ChatSummary {
                    id: "mailto:auto@icloud.com".to_owned(),
                    display_title: "Auto Peer".to_owned(),
                    is_group: false,
                    group_id: None,
                    group_version: 0,
                    participants: vec!["mailto:auto@icloud.com".to_owned()],
                    group_photo_path: None,
                    last_preview: "hello".to_owned(),
                    last_message_ns: Some(1_000),
                    unread_count: 1,
                    encryption: messages_types::EncryptionTier::Pq3Tetra,
                    peer_devices: Vec::new(),
                },
            });

        run_frame(&mut app, &mut ctx, (1180.0, 780.0), 0.016, &[]);
        assert_eq!(
            app.state.selected_chat_id.as_deref(),
            Some("mailto:auto@icloud.com")
        );
        assert_eq!(
            history_reqs.lock().unwrap().as_slice(),
            &["mailto:auto@icloud.com".to_owned()],
            "auto-selected chat missing from messages_by_chat must trigger request_chat_history"
        );

        // Second frame while waiting for ChatMessagesLoaded must not spam duplicate requests.
        run_frame(&mut app, &mut ctx, (1180.0, 780.0), 0.032, &[]);
        assert_eq!(history_reqs.lock().unwrap().len(), 1);
    }

    #[test]
    fn visual_style_persistence_roundtrip_and_native_flat_idle_quiescence() {
        let dir = std::env::temp_dir().join(format!(
            "enclave-visual-style-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(load_visual_style(&dir), VisualStyle::TahoeGlass);

        save_visual_style(&dir, VisualStyle::NativeFlat).expect("save NativeFlat");
        assert_eq!(load_visual_style(&dir), VisualStyle::NativeFlat);

        save_visual_style(&dir, VisualStyle::TahoeGlass).expect("save TahoeGlass");
        assert_eq!(load_visual_style(&dir), VisualStyle::TahoeGlass);
        let _ = std::fs::remove_dir_all(&dir);

        // Full EnclaveApp smoke in NativeFlat (Light & Dark, wide & compact) -> zero idle repaints.
        let mock = MockBackend::with_base_unix_s(1_798_062_120);
        let mut app = EnclaveApp::with_backend(Box::new(mock), None, true, true);
        let mut ctx = Context::new();
        app.setup(&mut ctx);
        app.sidebar_modals.settings.visual_style = VisualStyle::NativeFlat;

        let mut t = 0.016;
        for (appearance, size) in [
            (AppearanceMode::Light, (1180.0_f32, 780.0_f32)),
            (AppearanceMode::Dark, (1180.0_f32, 780.0_f32)),
            (AppearanceMode::Dark, (520.0_f32, 680.0_f32)),
        ] {
            app.state.appearance = appearance;
            for _ in 0..16 {
                t += 0.05;
                run_frame(&mut app, &mut ctx, size, t, &[]);
            }
            assert!(
                app.state.marks.get("header_identity_btn").is_some(),
                "header_identity_btn mark missing for {appearance:?} @ {size:?}"
            );
            assert!(
                app.state.marks.get("composer_capsule").is_some(),
                "composer_capsule mark missing for {appearance:?} @ {size:?}"
            );
            assert!(
                !ctx.wants_repaint(),
                "NativeFlat {appearance:?} @ {size:?} must settle to 0% idle repaints"
            );
        }
    }

    #[test]
    fn bare_url_triggers_deduped_link_metadata_fetch_and_connected_checks_sms() {
        use std::sync::{Arc, Mutex};

        struct RecordingBackend {
            events: Arc<Mutex<VecDeque<BackendEvent>>>,
            cmds: Arc<Mutex<Vec<BackendCommand>>>,
        }
        impl BackendHandle for RecordingBackend {
            fn send(&self, cmd: BackendCommand) {
                self.cmds.lock().unwrap().push(cmd);
            }
            fn try_recv(&self) -> Option<BackendEvent> {
                self.events.lock().unwrap().pop_front()
            }
            fn request_chat_history(&self, _chat_id: &str) {}
        }

        let events = Arc::new(Mutex::new(VecDeque::new()));
        let cmds = Arc::new(Mutex::new(Vec::new()));
        let backend = RecordingBackend {
            events: Arc::clone(&events),
            cmds: Arc::clone(&cmds),
        };
        // Non-headless live-shaped app so link-metadata + SMS forwarding triggers run.
        let mut app = EnclaveApp::with_backend(Box::new(backend), None, false, false);
        let mut ctx = Context::new();
        app.setup(&mut ctx);

        let url_msg = messages_types::MessageItem {
            guid: "URL-GUID-1".into(),
            chat_id: "mailto:peer@icloud.com".into(),
            sender: "mailto:peer@icloud.com".into(),
            is_from_me: false,
            text: Some("https://example.org/enclave".into()),
            subject: None,
            rich_runs: Vec::new(),
            timestamp_ns: Some(1_798_062_100_000_000_000),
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
            delivery: messages_types::DeliveryStatus::Delivered,
            read_by: Vec::new(),
        };

        {
            let mut q = events.lock().unwrap();
            let connected = messages_types::ConnectionState::Connected {
                handle: "mailto:me@icloud.com".into(),
                pq3_active: true,
                sep_baa_active: false,
            };
            q.push_back(BackendEvent::ConnectionChanged(connected.clone()));
            q.push_back(BackendEvent::ConnectionChanged(connected));
            q.push_back(BackendEvent::ChatMessagesLoaded {
                chat_id: "mailto:peer@icloud.com".into(),
                messages: vec![url_msg.clone()],
            });
            q.push_back(BackendEvent::ChatMessagesLoaded {
                chat_id: "mailto:peer@icloud.com".into(),
                messages: vec![url_msg.clone()],
            });
            q.push_back(BackendEvent::MessageUpserted {
                chat_id: "mailto:peer@icloud.com".into(),
                message: url_msg,
                is_new_incoming: true,
            });
        }

        let drained = app.drain_backend_events(&mut ctx);
        assert_eq!(drained, 5);

        let recorded = cmds.lock().unwrap();
        let sms_checks = recorded
            .iter()
            .filter(|c| matches!(c, BackendCommand::CheckSmsForwarding))
            .count();
        assert_eq!(
            sms_checks, 1,
            "transition to Connected must dispatch CheckSmsForwarding once"
        );
        let link_fetches: Vec<_> = recorded
            .iter()
            .filter(|c| {
                matches!(
                    c,
                    BackendCommand::FetchLinkMetadata {
                        msg_guid,
                        url,
                        ..
                    } if msg_guid == "URL-GUID-1" && url == "https://example.org/enclave"
                )
            })
            .collect();
        assert_eq!(
            link_fetches.len(),
            1,
            "bare URL message must dispatch FetchLinkMetadata exactly once across reloads/upserts"
        );
    }

    #[test]
    fn extract_bare_http_url_handles_balanced_parens_punctuation_and_rejects_bad_urls() {
        assert_eq!(
            extract_bare_http_url("See (https://en.wikipedia.org/wiki/Rust_(programming_language))."),
            Some("https://en.wikipedia.org/wiki/Rust_(programming_language)".to_owned())
        );
        assert_eq!(
            extract_bare_http_url("Check https://example.com/a: now"),
            Some("https://example.com/a".to_owned())
        );
        assert_eq!(
            extract_bare_http_url("(https://example.com/a)."),
            Some("https://example.com/a".to_owned())
        );
        assert_eq!(
            extract_bare_http_url("https://user:pass@evil.example/login"),
            None
        );
        assert_eq!(
            extract_bare_http_url("https://example.com/\u{202E}spoof"),
            None
        );
        assert_eq!(extract_bare_http_url("javascript:alert(1)"), None);
    }
}

