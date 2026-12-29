//! Floating Liquid Glass Group & Contact Info Sheet: header avatar/title, 3-tab Tahoe pill
//! switcher (`Info` / `Media` / `Links & Docs`), PQ3/Tetra ML-KEM per-device security inspector,
//! participant management, and shared media/links/documents gallery.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use messages_theme::{AvatarPainter, ImageRole, MsgIcon, TextureCache, TextureState, paint_icon};
use messages_types::{
    BackendCommand, BackendHandle, ContactEntry, EncryptionTier, GlassPresets, MessageItem,
    ParsedBalloon, StoredAttachment, StoredPeerDevice, ThemeTokens, UiState, normalize_handle,
    pretty_handle,
};
use rust_glass::context::{Cursor, HostCommand};
use rust_glass::input::Key;
use rust_glass::prelude::{
    Button, Color, Context, Corner, Glass, Icon, Id, Order, Rect, ScrollArea, Sense, TextEdit,
    TextStyle, Ui, Vec2, Weight, vec2,
};

use crate::helpers::{
    color_seed_for, contains_ascii_ignore_case, cover_crop_uv, ends_with_ignore_ascii_case,
    find_contact, format_bytes, modal_card_fill, modal_card_stroke, open_local_file,
    paint_chat_avatar, starts_with_ignore_ascii_case, truncate_chars, try_texture,
    video_thumbnail_path,
};

const GROUP_PATH_CACHE_POS_TTL_S: f64 = 2.0;
const GROUP_PATH_CACHE_NEG_TTL_S: f64 = 0.5;
const GROUP_PATH_CACHE_MAX_ENTRIES: usize = 512;

/// Active top-level tab inside the Group / Contact Info sheet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GroupInfoTab {
    #[default]
    Info,
    Media,
    LinksAndDocs,
}

/// Media category inside the Info sheet's shared `Media` grid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SharedMediaKind {
    Photo,
    Video,
}

/// A shared photo or video item collected from a conversation's messages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedMediaItem {
    pub msg_guid: String,
    pub chat_id: String,
    pub att_guid: String,
    pub kind: SharedMediaKind,
    pub filename: String,
    pub size: Option<u64>,
    pub local_path: Option<PathBuf>,
    pub mmcs_url: Option<String>,
    pub has_cloud_asset: Option<bool>,
    pub timestamp_ns: Option<u64>,
}

/// A shared link collected from `ParsedBalloon::UrlPreview` or inline message URLs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedLinkItem {
    pub msg_guid: String,
    pub title: String,
    pub domain: String,
    pub url: String,
    pub timestamp_ns: Option<u64>,
}

/// A shared non-media, non-audio document attachment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedDocumentItem {
    pub msg_guid: String,
    pub chat_id: String,
    pub att_guid: String,
    pub filename: String,
    pub size: Option<u64>,
    pub local_path: Option<PathBuf>,
    pub mmcs_url: Option<String>,
    pub has_cloud_asset: Option<bool>,
    pub timestamp_ns: Option<u64>,
}

/// Aggregated shared gallery items for a conversation, ordered newest-first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SharedGallery {
    pub media: Vec<SharedMediaItem>,
    pub links: Vec<SharedLinkItem>,
    pub documents: Vec<SharedDocumentItem>,
}

impl SharedGallery {
    /// Total count of shared links and documents combined.
    pub fn links_and_docs_count(&self) -> usize {
        self.links.len() + self.documents.len()
    }
}

/// Returns `true` when `att` represents an image attachment.
pub fn is_image_attachment(att: &StoredAttachment) -> bool {
    if let Some(mime) = att.mime_type.as_deref()
        && starts_with_ignore_ascii_case(mime, b"image/")
    {
        return true;
    }
    if let Some(uti) = att.uti.as_deref()
        && (contains_ascii_ignore_case(uti, "heic")
            || contains_ascii_ignore_case(uti, "heif")
            || contains_ascii_ignore_case(uti, "jpeg")
            || contains_ascii_ignore_case(uti, "png")
            || contains_ascii_ignore_case(uti, "gif")
            || contains_ascii_ignore_case(uti, "webp")
            || contains_ascii_ignore_case(uti, "tiff")
            || contains_ascii_ignore_case(uti, "bmp")
            || uti.eq_ignore_ascii_case("public.image"))
    {
        return true;
    }
    if let Some(name) = att.filename.as_deref() {
        return ends_with_ignore_ascii_case(name, b".png")
            || ends_with_ignore_ascii_case(name, b".jpg")
            || ends_with_ignore_ascii_case(name, b".jpeg")
            || ends_with_ignore_ascii_case(name, b".webp")
            || ends_with_ignore_ascii_case(name, b".gif")
            || ends_with_ignore_ascii_case(name, b".heic")
            || ends_with_ignore_ascii_case(name, b".heif")
            || ends_with_ignore_ascii_case(name, b".bmp")
            || ends_with_ignore_ascii_case(name, b".tif")
            || ends_with_ignore_ascii_case(name, b".tiff");
    }
    false
}

/// Returns `true` when `att` represents an audio attachment or voice note.
pub fn is_audio_attachment(att: &StoredAttachment) -> bool {
    if let Some(mime) = att.mime_type.as_deref()
        && starts_with_ignore_ascii_case(mime, b"audio/")
    {
        return true;
    }
    if let Some(uti) = att.uti.as_deref()
        && (contains_ascii_ignore_case(uti, "audio")
            || contains_ascii_ignore_case(uti, "coreaudio")
            || contains_ascii_ignore_case(uti, "mp3")
            || contains_ascii_ignore_case(uti, "aac")
            || contains_ascii_ignore_case(uti, "opus")
            || contains_ascii_ignore_case(uti, "waveform")
            || contains_ascii_ignore_case(uti, "aiff")
            || contains_ascii_ignore_case(uti, "amr"))
    {
        return true;
    }
    if let Some(name) = att.filename.as_deref() {
        return ends_with_ignore_ascii_case(name, b".caf")
            || ends_with_ignore_ascii_case(name, b".m4a")
            || ends_with_ignore_ascii_case(name, b".mp3")
            || ends_with_ignore_ascii_case(name, b".wav")
            || ends_with_ignore_ascii_case(name, b".aac")
            || ends_with_ignore_ascii_case(name, b".ogg")
            || ends_with_ignore_ascii_case(name, b".opus")
            || ends_with_ignore_ascii_case(name, b".amr")
            || ends_with_ignore_ascii_case(name, b".aiff")
            || ends_with_ignore_ascii_case(name, b".flac");
    }
    false
}

/// Returns `true` when `att` represents a video attachment (excluding audio-only MPEG-4).
pub fn is_video_attachment(att: &StoredAttachment) -> bool {
    if is_audio_attachment(att) {
        return false;
    }
    if let Some(mime) = att.mime_type.as_deref()
        && starts_with_ignore_ascii_case(mime, b"video/")
    {
        return true;
    }
    if let Some(uti) = att.uti.as_deref()
        && (contains_ascii_ignore_case(uti, "movie")
            || contains_ascii_ignore_case(uti, "quicktime")
            || contains_ascii_ignore_case(uti, "video")
            || (contains_ascii_ignore_case(uti, "mpeg-4")
                && !contains_ascii_ignore_case(uti, "audio")))
    {
        return true;
    }
    if let Some(name) = att.filename.as_deref() {
        return ends_with_ignore_ascii_case(name, b".mov")
            || ends_with_ignore_ascii_case(name, b".mp4")
            || ends_with_ignore_ascii_case(name, b".m4v")
            || ends_with_ignore_ascii_case(name, b".webm")
            || ends_with_ignore_ascii_case(name, b".mkv")
            || ends_with_ignore_ascii_case(name, b".avi")
            || ends_with_ignore_ascii_case(name, b".3gp");
    }
    false
}

/// Extract a clean display domain (without scheme, path, port, or `www.`) from a URL.
pub fn extract_url_domain(url: &str) -> String {
    let trimmed = url.trim();
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .or_else(|| trimmed.strip_prefix("HTTPS://"))
        .or_else(|| trimmed.strip_prefix("HTTP://"))
        .unwrap_or(trimmed);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = host_port.split(':').next().unwrap_or(host_port);
    host.strip_prefix("www.").unwrap_or(host).to_owned()
}

/// Extract `http://` and `https://` URLs from plain message text without per-word heap allocations.
pub fn extract_urls_from_text(text: &str) -> Vec<String> {
    let mut urls = Vec::new();
    if !text.contains("://") {
        return urls;
    }
    for raw_token in text.split_whitespace() {
        let token = raw_token.trim_start_matches(['(', '[', '<', '"', '\'']);
        if !(starts_with_ignore_ascii_case(token, b"https://")
            || starts_with_ignore_ascii_case(token, b"http://"))
        {
            continue;
        }
        let cleaned = token.trim_end_matches(['.', ',', '!', '?', ';', ':', ')', ']', '>', '"', '\'']);
        let domain = extract_url_domain(cleaned);
        if !domain.is_empty() && (domain.contains('.') || domain.eq_ignore_ascii_case("localhost")) {
            urls.push(cleaned.to_owned());
        }
    }
    urls
}

/// Collect shared photos, videos, links, and documents from `messages`, sorted newest-first,
/// skipping unsent messages and excluding audio messages / voice notes.
pub fn collect_shared_gallery(messages: &[MessageItem]) -> SharedGallery {
    // Fast path: most chats are already sorted non-decreasing by timestamp, so iterating in
    // reverse yields exact newest-first order with zero `order: Vec<usize>` allocation or sort.
    let monotonic = messages
        .windows(2)
        .all(|w| w[0].timestamp_ns.unwrap_or(0) <= w[1].timestamp_ns.unwrap_or(0));

    let mut gallery = SharedGallery::default();
    let mut seen_urls: HashSet<String> = HashSet::new();

    let mut visit = |m: &MessageItem| {
        if m.unsent {
            return;
        }

        // Attachments: split into Photo, Video, or Document; exclude all audio messages/attachments.
        for att in &m.attachments {
            if is_image_attachment(att) {
                gallery.media.push(SharedMediaItem {
                    msg_guid: m.guid.clone(),
                    chat_id: m.chat_id.clone(),
                    att_guid: att.guid.clone(),
                    kind: SharedMediaKind::Photo,
                    filename: att.filename.clone().unwrap_or_else(|| "Photo".to_owned()),
                    size: att.size,
                    local_path: att.local_path.as_deref().map(PathBuf::from),
                    mmcs_url: att.mmcs_url.clone(),
                    has_cloud_asset: att.has_cloud_asset,
                    timestamp_ns: m.timestamp_ns,
                });
            } else if is_audio_attachment(att) || m.is_audio_message {
                continue;
            } else if is_video_attachment(att) {
                gallery.media.push(SharedMediaItem {
                    msg_guid: m.guid.clone(),
                    chat_id: m.chat_id.clone(),
                    att_guid: att.guid.clone(),
                    kind: SharedMediaKind::Video,
                    filename: att.filename.clone().unwrap_or_else(|| "Video".to_owned()),
                    size: att.size,
                    local_path: att.local_path.as_deref().map(PathBuf::from),
                    mmcs_url: att.mmcs_url.clone(),
                    has_cloud_asset: att.has_cloud_asset,
                    timestamp_ns: m.timestamp_ns,
                });
            } else {
                gallery.documents.push(SharedDocumentItem {
                    msg_guid: m.guid.clone(),
                    chat_id: m.chat_id.clone(),
                    att_guid: att.guid.clone(),
                    filename: att
                        .filename
                        .clone()
                        .unwrap_or_else(|| "Attachment".to_owned()),
                    size: att.size,
                    local_path: att.local_path.as_deref().map(PathBuf::from),
                    mmcs_url: att.mmcs_url.clone(),
                    has_cloud_asset: att.has_cloud_asset,
                    timestamp_ns: m.timestamp_ns,
                });
            }
        }

        // Shared Links: URL preview balloons first, then any additional inline http(s) URLs in text.
        if let Some(ParsedBalloon::UrlPreview(preview)) = &m.balloon {
            let raw_url = if !preview.url.trim().is_empty() {
                preview.url.trim()
            } else {
                preview.original_url.as_deref().unwrap_or("").trim()
            };
            if (starts_with_ignore_ascii_case(raw_url, b"https://")
                || starts_with_ignore_ascii_case(raw_url, b"http://"))
                && seen_urls.insert(raw_url.to_owned())
            {
                let domain = extract_url_domain(raw_url);
                let title = preview
                    .title
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        preview
                            .site_name
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    })
                    .map(str::to_owned)
                    .unwrap_or_else(|| {
                        if !domain.is_empty() {
                            domain.clone()
                        } else {
                            raw_url.to_owned()
                        }
                    });
                let display_domain = if domain.is_empty() {
                    raw_url.to_owned()
                } else {
                    domain
                };
                gallery.links.push(SharedLinkItem {
                    msg_guid: m.guid.clone(),
                    title,
                    domain: display_domain,
                    url: raw_url.to_owned(),
                    timestamp_ns: m.timestamp_ns,
                });
            }
        }

        if let Some(text) = m.text.as_deref()
            && text.contains("://")
        {
            let cleaned: Cow<'_, str> = if text.contains('\u{FFFC}') {
                Cow::Owned(text.replace('\u{FFFC}', " "))
            } else {
                Cow::Borrowed(text)
            };
            for url in extract_urls_from_text(&cleaned) {
                if seen_urls.insert(url.clone()) {
                    let domain = extract_url_domain(&url);
                    let title = if !domain.is_empty() {
                        domain.clone()
                    } else {
                        url.clone()
                    };
                    gallery.links.push(SharedLinkItem {
                        msg_guid: m.guid.clone(),
                        title,
                        domain,
                        url,
                        timestamp_ns: m.timestamp_ns,
                    });
                }
            }
        }
    };

    if monotonic {
        for m in messages.iter().rev() {
            visit(m);
        }
    } else {
        let mut order: Vec<usize> = (0..messages.len()).collect();
        order.sort_by(|&a, &b| {
            messages[b]
                .timestamp_ns
                .unwrap_or(0)
                .cmp(&messages[a].timestamp_ns.unwrap_or(0))
                .then_with(|| b.cmp(&a))
        });
        for idx in order {
            visit(&messages[idx]);
        }
    }

    gallery
}

/// Persistent UI controller state for the Group & Contact Info Liquid Glass sheet.
#[derive(Clone, Debug, Default)]
pub struct GroupInfoState {
    /// Editable group title (or 1:1 contact display name).
    pub name_input: String,
    /// Editable 1:1 contact nickname.
    pub nickname_input: String,
    /// Input field for adding a new group participant URI / handle.
    pub add_participant_input: String,
    /// Chat ID currently synced into the edit fields.
    synced_chat_id: Option<String>,
    /// Set of participant URIs whose cryptographic device cards are expanded.
    pub expanded_participants: HashSet<String>,
    /// Active top-level tab (`Info`, `Media`, or `LinksAndDocs`).
    pub active_tab: GroupInfoTab,
    /// Memoized shared gallery keyed by `(chat_id, msg_len, chat_rev, edge_fp)`.
    cached_gallery_key: Option<(String, usize, u64, u64)>,
    cached_gallery: SharedGallery,
    /// Bounded TTL cache for local attachment path existence (eliminates per-frame stat() storms).
    path_cache: HashMap<PathBuf, (f64, bool)>,
}

impl GroupInfoState {
    /// Create a fresh [`GroupInfoState`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Clear the bounded path existence cache (called on `BackendEvent::AttachmentReady`).
    pub fn invalidate_path_cache(&mut self) {
        self.path_cache.clear();
    }

    fn sync_gallery(&mut self, chat_id: &str, messages: &[MessageItem], chat_rev: u64) {
        let mut edge_fp: u64 = 0xcbf2_9ce4_8422_2325;
        let mix = |h: &mut u64, v: u64| {
            *h ^= v;
            *h = h.wrapping_mul(0x0000_0100_0000_01b3);
        };
        if let Some(first) = messages.first() {
            mix(&mut edge_fp, first.attachments.len() as u64);
            mix(&mut edge_fp, u64::from(first.unsent));
            mix(&mut edge_fp, u64::from(first.balloon.is_some()));
        }
        if let Some(last) = messages.last() {
            mix(&mut edge_fp, last.attachments.len() as u64);
            mix(&mut edge_fp, u64::from(last.unsent));
            mix(&mut edge_fp, u64::from(last.balloon.is_some()));
            mix(&mut edge_fp, last.timestamp_ns.unwrap_or(0));
        }

        let cache_hit = self
            .cached_gallery_key
            .as_ref()
            .is_some_and(|(cid, len, rev, fp)| {
                cid == chat_id && *len == messages.len() && *rev == chat_rev && *fp == edge_fp
            });
        if !cache_hit {
            self.cached_gallery = collect_shared_gallery(messages);
            self.cached_gallery_key =
                Some((chat_id.to_owned(), messages.len(), chat_rev, edge_fp));
        }
    }
}

/// Paint the floating Liquid Glass Group & Contact Info sheet in `Order::Modal`.
#[allow(clippy::too_many_arguments)]
pub fn paint_group_info_sheet(
    ctx: &mut Context,
    sheet: &mut GroupInfoState,
    state: &mut UiState,
    backend: &dyn BackendHandle,
    textures: &mut TextureCache,
    tokens: &ThemeTokens,
    glass: &GlassPresets,
    viewport: Rect,
) {
    if !state.group_info_open {
        sheet.synced_chat_id = None;
        return;
    }

    let Some(chat) = state.active_chat().cloned() else {
        state.group_info_open = false;
        return;
    };

    // Sync editable fields & default-expand first participant with devices whenever chat changes.
    if sheet.synced_chat_id.as_deref() != Some(chat.id.as_str()) {
        sheet.synced_chat_id = Some(chat.id.clone());
        sheet.active_tab = GroupInfoTab::Info;
        sheet.add_participant_input.clear();
        sheet.expanded_participants.clear();
        if chat.is_group {
            sheet.name_input = chat.display_title.clone();
            sheet.nickname_input.clear();
        } else if let Some(uri) = chat.participants.first() {
            let contact = find_contact(state, uri);
            sheet.name_input = contact
                .map(|c| c.display_name.clone())
                .unwrap_or_else(|| chat.display_title.clone());
            sheet.nickname_input = contact.and_then(|c| c.nickname.clone()).unwrap_or_default();
        }
        if let Some(first_with_dev) = chat
            .participants
            .iter()
            .find(|p| chat.peer_devices.iter().any(|d| &d.participant == *p))
            .or_else(|| chat.participants.first())
        {
            sheet.expanded_participants.insert(first_with_dev.clone());
        }
    }

    let id = Id::new("messages_group_info_sheet");
    let layer = ctx.layer(id, Order::Modal);
    let sheet_w = 468.0_f32.min((viewport.width() - 32.0).max(320.0));
    let sheet_h = (viewport.height() - 44.0).clamp(320.0, 690.0);
    let sheet_rect = Rect::from_center_size(viewport.center(), vec2(sheet_w, sheet_h))
        .snap(ctx.pixels_per_point);

    // Backdrop dim & outside-click / Escape dismissal
    let dim_resp = ctx.interact(id.with("dim"), viewport, Rect::EVERYTHING, layer, Sense::Click);
    ctx.interact(id.with("block"), sheet_rect, Rect::EVERYTHING, layer, Sense::Hover);

    let modal_corner = tokens.modal_corner();
    let pill_corner = tokens.pill_corner();
    let is_flat = tokens.is_flat();

    let mut g = Glass::new(sheet_rect, modal_corner, glass.modal_sheet);
    let backdrop = ctx.prepare_glass(id, &mut g, false);
    {
        let mut p = ctx.painter(layer, viewport.expand(64.0));
        p.fill(viewport.expand(64.0), 0.0, Color::black(0.32));
        p.glass(&g);
        if is_flat {
            p.stroke(sheet_rect, modal_corner, 1.0, tokens.card_stroke);
        }
    }

    state.marks.set("group_info_sheet", sheet_rect);

    let mut close_sheet = dim_resp.clicked || ctx.input.take_key(Key::Escape);
    let mut open_search_in_chat = false;
    let mut open_lightbox: Option<(String, String, PathBuf)> = None;
    let mut open_local_paths: Vec<PathBuf> = Vec::new();
    let mut download_cmds: Vec<(String, String, String)> = Vec::new();
    let mut auto_download_cmds: Vec<(String, String, String)> = Vec::new();
    let mut remove_participant_uri: Option<String> = None;
    let mut add_participant_now = false;
    let mut refresh_pq3 = false;
    let mut save_group_name = false;
    let mut save_contact = false;
    let mut pick_group_photo = false;
    let mut clear_group_photo = false;
    let mut toggle_mute = false;
    let mut toggle_pin = false;

    let chat_rev = state.chat_revision(&chat.id);
    sheet.sync_gallery(&chat.id, state.active_messages(), chat_rev);

    let inner = sheet_rect.shrink(18.0);
    let mut ui = Ui::new(ctx, layer, id, inner);
    ui.surface = backdrop.surface();
    ui.clip = sheet_rect.shrink(2.0);
    ui.spacing = 10.0;

    // ---- Top Sheet Bar ----
    let bar_w = ui.available_width();
    let bar_r = ui.allocate(vec2(bar_w, 28.0));
    let header_title = if chat.is_group {
        "Group Info"
    } else {
        "Contact Info"
    };
    let hl = ui.layout_text(header_title, &TextStyle::new(16.0).weight(Weight::Semibold));
    let tc = ui.surface.text_color();
    ui.painter().text(
        vec2(bar_r.min.x + 2.0, bar_r.center().y - hl.size.y * 0.5),
        &hl,
        tc,
    );
    let close_r = Rect::from_min_size(vec2(bar_r.max.x - 28.0, bar_r.min.y), Vec2::splat(28.0));
    let close_resp = ui.interact(id.with("close_btn"), close_r, Sense::Click);
    if close_resp.hovered {
        ui.ctx.cursor = Cursor::Pointer;
    }
    let close_bg = ui
        .surface
        .fill_color()
        .fade(if close_resp.hovered { 1.1 } else { 0.7 });
    let close_fg = ui.surface.text_color();
    ui.painter().fill(close_r, pill_corner, close_bg);
    ui.painter().icon(close_r.center(), 13.0, Icon::Close, close_fg);
    if close_resp.clicked {
        close_sheet = true;
    }

    // ---- Compact Hero Avatar + Title / Subtitle (both 1:1 and Group chats) ----
    let hero_w = ui.available_width();
    let hero_r = ui.allocate(vec2(hero_w, 96.0));
    let av_rect = Rect::from_center_size(vec2(hero_r.center().x, hero_r.min.y + 30.0), Vec2::splat(58.0));
    paint_chat_avatar(&mut ui, textures, state, &chat, av_rect, tokens);
    let title_str = truncate_chars(&chat.display_title, 32);
    let title_l = ui.layout_text(&title_str, &TextStyle::new(15.5).weight(Weight::Semibold));
    let title_c = ui.surface.text_color();
    ui.painter().text(
        vec2(hero_r.center().x - title_l.size.x * 0.5, av_rect.max.y + 5.0),
        &title_l,
        title_c,
    );
    let subtitle_str = if chat.is_group {
        if chat.participants.len() == 1 {
            "1 participant".to_owned()
        } else {
            format!("{} participants", chat.participants.len())
        }
    } else {
        chat.participants
            .first()
            .map(|u| pretty_handle(u))
            .unwrap_or_default()
    };
    if !subtitle_str.is_empty() {
        let sub_l = ui.layout_text(&truncate_chars(&subtitle_str, 38), &TextStyle::new(11.5));
        let sub_c = ui.surface.secondary_color();
        ui.painter().text(
            vec2(
                hero_r.center().x - sub_l.size.x * 0.5,
                av_rect.max.y + 5.0 + title_l.size.y + 1.0,
            ),
            &sub_l,
            sub_c,
        );
    }

    // ---- Surface-Filled 3-Tab Segmented Control (zero Glass-on-Glass) ----
    let tab_w = ui.available_width();
    let tab_bar_r = ui.allocate(vec2(tab_w, 34.0));
    let track_bg = ui.surface.fill_color();
    ui.painter().fill(tab_bar_r, pill_corner, track_bg);
    if is_flat {
        ui.painter()
            .stroke(tab_bar_r, pill_corner, 0.75, tokens.card_stroke);
    }

    let media_label = if sheet.cached_gallery.media.is_empty() {
        "Media".to_owned()
    } else {
        format!("Media ({})", sheet.cached_gallery.media.len())
    };
    let links_docs_count = sheet.cached_gallery.links_and_docs_count();
    let links_docs_label = if links_docs_count == 0 {
        "Links & Docs".to_owned()
    } else {
        format!("Links & Docs ({links_docs_count})")
    };
    let tabs = [
        (GroupInfoTab::Info, "Info".to_owned(), "group_info_tab_info"),
        (GroupInfoTab::Media, media_label, "group_info_tab_media"),
        (
            GroupInfoTab::LinksAndDocs,
            links_docs_label,
            "group_info_tab_links_docs",
        ),
    ];
    let seg_w = (tab_w - 6.0) / tabs.len() as f32;
    for (idx, (tab_kind, label, mark_name)) in tabs.iter().enumerate() {
        let seg_r = Rect::from_min_size(
            vec2(tab_bar_r.min.x + 3.0 + idx as f32 * seg_w, tab_bar_r.min.y + 3.0),
            vec2(seg_w, 28.0),
        );
        state.marks.set(*mark_name, seg_r);
        let seg_resp = ui.interact(id.with(("info_tab", idx)), seg_r, Sense::Click);
        if seg_resp.hovered {
            ui.ctx.cursor = Cursor::Pointer;
        }
        let active = sheet.active_tab == *tab_kind;
        if active {
            let pill_bg = if is_flat {
                if tokens.dark {
                    Color::hex(0x31363B)
                } else {
                    Color::WHITE
                }
            } else if tokens.dark {
                Color::white(0.22)
            } else {
                Color::WHITE
            };
            ui.painter().fill(seg_r, pill_corner, pill_bg);
            if is_flat {
                ui.painter()
                    .stroke(seg_r, pill_corner, 0.75, tokens.card_stroke);
            }
        } else if seg_resp.hovered {
            let hover_bg = ui.surface.fill_color().fade(0.65);
            ui.painter().fill(seg_r, pill_corner, hover_bg);
        }
        let fg = if active {
            ui.surface.text_color()
        } else {
            ui.surface.secondary_color()
        };
        let tl = ui.layout_text(
            label,
            &TextStyle::new(12.0).weight(if active { Weight::Semibold } else { Weight::Medium }),
        );
        ui.painter().text_centered(seg_r, &tl, fg, 1.0);
        if seg_resp.clicked && sheet.active_tab != *tab_kind {
            sheet.active_tab = *tab_kind;
            ui.ctx.request_repaint();
        }
    }

    let scroll_h = ui.available_height().max(120.0);
    let scroll_id = match sheet.active_tab {
        GroupInfoTab::Info => "group_info_scroll_info",
        GroupInfoTab::Media => "group_info_scroll_media",
        GroupInfoTab::LinksAndDocs => "group_info_scroll_links_docs",
    };

    ScrollArea::new()
        .id(scroll_id)
        .height(scroll_h)
        .insets(0.0, 12.0)
        .fade(8.0, 14.0)
        .show(&mut ui, |ui| {
            ui.spacing = 12.0;

            match sheet.active_tab {
                GroupInfoTab::Info => {
                    // ---- 1. Quick Action Pill Buttons ----
                    let is_muted = state.is_muted(&chat.id);
                    let is_pinned = state.is_pinned(&chat.id);
                    let qa_w = ui.available_width();
                    let gap = 8.0_f32;
                    let pill_w = ((qa_w - gap * 3.0) / 4.0).max(72.0);
                    let qa_rect = ui.allocate(vec2(qa_w, 54.0));
                    let quick_items = [
                        (
                            "qa_mute",
                            if is_muted { "Alerts Off" } else { "Hide Alerts" },
                            is_muted,
                            QuickIcon::Bell,
                        ),
                        (
                            "qa_pin",
                            if is_pinned { "Pinned" } else { "Pin" },
                            is_pinned,
                            QuickIcon::Pin,
                        ),
                        ("qa_search", "Search", false, QuickIcon::Search),
                        ("qa_pq3", "Refresh PQ3", false, QuickIcon::Pq3),
                    ];
                    for (idx, (key, label, active, icon_kind)) in quick_items.iter().enumerate() {
                        let pr = Rect::from_min_size(
                            vec2(qa_rect.min.x + idx as f32 * (pill_w + gap), qa_rect.min.y),
                            vec2(pill_w, 52.0),
                        );
                        let resp = ui.interact(id.with(*key), pr, Sense::Click);
                        if resp.hovered {
                            ui.ctx.cursor = Cursor::Pointer;
                        }
                        let bg = if *active {
                            tokens.imessage_blue_solid
                        } else if resp.hovered {
                            ui.surface.strong_fill_color()
                        } else {
                            modal_card_fill(tokens)
                        };
                        let fg = if *active {
                            Color::WHITE
                        } else {
                            ui.surface.text_color()
                        };
                        let icon_c = if *active {
                            Color::WHITE
                        } else {
                            tokens.imessage_blue_solid
                        };
                        ui.painter().fill(pr, Corner::Radius(14.0), bg);
                        ui.painter()
                            .stroke(pr, Corner::Radius(14.0), 1.0, modal_card_stroke(tokens));
                        let ic_center = vec2(pr.center().x, pr.min.y + 19.0);
                        match icon_kind {
                            QuickIcon::Bell => {
                                if is_muted {
                                    paint_icon(ui, ic_center, 16.0, MsgIcon::BellSlash, icon_c);
                                } else {
                                    ui.painter().icon(ic_center, 16.0, Icon::Bell, icon_c);
                                }
                            }
                            QuickIcon::Pin => paint_icon(ui, ic_center, 15.0, MsgIcon::Pin, icon_c),
                            QuickIcon::Search => {
                                ui.painter().icon(ic_center, 16.0, Icon::Search, icon_c);
                            }
                            QuickIcon::Pq3 => {
                                paint_icon(
                                    ui,
                                    ic_center,
                                    16.0,
                                    MsgIcon::ShieldCheckPq3,
                                    tokens.pq3_verified_pill_fg,
                                );
                            }
                        }
                        let ll = ui.layout_text(label, &TextStyle::new(11.0).weight(Weight::Medium));
                        ui.painter().text(
                            vec2(pr.center().x - ll.size.x * 0.5, pr.max.y - 18.0),
                            &ll,
                            fg,
                        );
                        if resp.clicked {
                            match idx {
                                0 => toggle_mute = true,
                                1 => toggle_pin = true,
                                2 => open_search_in_chat = true,
                                3 => refresh_pq3 = true,
                                _ => {}
                            }
                        }
                    }

                    // ---- 2. Group Name/Photo Editor OR 1:1 Inline Contact Card Editor ----
                    if chat.is_group {
                        ui.horizontal_centered(|ui| {
                            ui.spacing = 8.0;
                            if ui.add(Button::new("Change Photo…").icon(Icon::Photo).small()).clicked
                            {
                                pick_group_photo = true;
                            }
                            if chat.group_photo_path.is_some()
                                && ui.add(Button::new("Remove Photo").small().plain()).clicked
                            {
                                clear_group_photo = true;
                            }
                        });

                        ui.horizontal(|ui| {
                            ui.spacing = 8.0;
                            let fw = (ui.available_width() - 78.0).max(140.0);
                            let r = ui.add(
                                TextEdit::new(&mut sheet.name_input)
                                    .hint("Group Name")
                                    .width(fw),
                            );
                            if r.focused && ui.ctx.input.take_key(Key::Enter) {
                                save_group_name = true;
                            }
                            if ui.add(Button::new("Save").prominent().width(70.0)).clicked {
                                save_group_name = true;
                            }
                        });
                    } else {
                        let card_w = ui.available_width();
                        let card_r = ui.allocate(vec2(card_w, 108.0));
                        ui.painter()
                            .fill(card_r, Corner::Radius(16.0), modal_card_fill(tokens));
                        ui.painter().stroke(
                            card_r,
                            Corner::Radius(16.0),
                            1.0,
                            modal_card_stroke(tokens),
                        );
                        ui.in_rect("contact_inline_editor", card_r.shrink(12.0), |ui| {
                            ui.spacing = 8.0;
                            ui.horizontal(|ui| {
                                ui.spacing = 8.0;
                                let half = (ui.available_width() - 8.0) * 0.5;
                                ui.add(
                                    TextEdit::new(&mut sheet.name_input)
                                        .hint("Display Name")
                                        .width(half),
                                );
                                ui.add(
                                    TextEdit::new(&mut sheet.nickname_input)
                                        .hint("Nickname")
                                        .width(half),
                                );
                            });
                            ui.horizontal_right(|ui| {
                                if ui.add(Button::new("Save Contact").small().prominent()).clicked {
                                    save_contact = true;
                                }
                            });
                        });
                    }

                    // ---- 3. Participants & PQ3 / Tetra Device Security Inspector ----
                    ui.horizontal(|ui| {
                        ui.strong(&format!("Participants ({})", chat.participants.len()));
                        let (enc_lbl, enc_bg, enc_fg) = match chat.encryption {
                            EncryptionTier::Pq3Tetra => (
                                "PQ3 / Tetra ML-KEM",
                                tokens.pq3_verified_pill_bg,
                                tokens.pq3_verified_pill_fg,
                            ),
                            EncryptionTier::NgmEc => (
                                "NGM-EC P-256",
                                tokens.imessage_blue_solid.alpha(0.16),
                                tokens.imessage_blue_solid,
                            ),
                            EncryptionTier::LegacyPair => (
                                "Legacy Pair",
                                tokens.status_warning.alpha(0.18),
                                tokens.status_warning,
                            ),
                            EncryptionTier::Unknown => (
                                "Unverified",
                                modal_card_fill(tokens),
                                ui.surface.secondary_color(),
                            ),
                        };
                        let el = ui
                            .layout_text(enc_lbl, &TextStyle::new(10.5).weight(Weight::Semibold));
                        let br = ui.allocate(vec2(el.size.x + 18.0, 20.0));
                        ui.painter().fill(br, Corner::Capsule, enc_bg);
                        ui.painter().text_centered(br, &el, enc_fg, 1.0);
                    });

                    for uri in &chat.participants {
                        let devices: Vec<&StoredPeerDevice> = chat
                            .peer_devices
                            .iter()
                            .filter(|d| &d.participant == uri)
                            .collect();
                        let expanded = sheet.expanded_participants.contains(uri);
                        let name = state.display_name_for(uri);
                        let pretty = pretty_handle(uri);
                        let av_path =
                            find_contact(state, uri).and_then(|c| c.avatar_path.as_deref());
                        let av_img = try_texture(ui.ctx, textures, av_path, ImageRole::Avatar);

                        let row_w = ui.available_width();
                        let row_r = ui.allocate(vec2(row_w, 48.0));
                        let row_resp =
                            ui.interact(id.with(("part_row", uri)), row_r, Sense::Click);
                        if row_resp.hovered {
                            ui.ctx.cursor = Cursor::Pointer;
                        }
                        let card_bg = if row_resp.hovered {
                            ui.surface.fill_color()
                        } else {
                            modal_card_fill(tokens)
                        };
                        ui.painter().fill(row_r, Corner::Radius(14.0), card_bg);
                        ui.painter().stroke(
                            row_r,
                            Corner::Radius(14.0),
                            1.0,
                            modal_card_stroke(tokens),
                        );

                        let av_r = Rect::from_min_size(
                            vec2(row_r.min.x + 10.0, row_r.center().y - 16.0),
                            Vec2::splat(32.0),
                        );
                        AvatarPainter::paint_avatar(ui, av_r, &name, uri, av_img, tokens);

                        let tc = ui.surface.text_color();
                        let sc = ui.surface.secondary_color();
                        let nl = ui.layout_text(
                            &truncate_chars(&name, 22),
                            &TextStyle::new(13.5).weight(Weight::Semibold),
                        );
                        let pl =
                            ui.layout_text(&truncate_chars(&pretty, 26), &TextStyle::new(11.0));
                        ui.painter()
                            .text(vec2(av_r.max.x + 10.0, row_r.min.y + 7.0), &nl, tc);
                        ui.painter()
                            .text(vec2(av_r.max.x + 10.0, row_r.min.y + 25.0), &pl, sc);

                        let mut rx = row_r.max.x - 10.0;
                        let chev_icon = if expanded {
                            Icon::ChevronDown
                        } else {
                            Icon::ChevronRight
                        };
                        ui.painter()
                            .icon(vec2(rx - 7.0, row_r.center().y), 13.0, chev_icon, sc);
                        rx -= 22.0;

                        if chat.is_group && chat.participants.len() >= 3 {
                            let rm_r = Rect::from_center_size(
                                vec2(rx - 11.0, row_r.center().y),
                                Vec2::splat(22.0),
                            );
                            let rm_resp =
                                ui.interact(id.with(("rm_part", uri)), rm_r, Sense::Click);
                            if rm_resp.hovered {
                                ui.ctx.cursor = Cursor::Pointer;
                                ui.painter().fill(
                                    rm_r,
                                    Corner::Capsule,
                                    tokens.destructive_red.alpha(0.18),
                                );
                            }
                            ui.painter().icon(
                                rm_r.center(),
                                12.0,
                                Icon::Minus,
                                tokens.destructive_red,
                            );
                            if rm_resp.clicked {
                                remove_participant_uri = Some(uri.clone());
                            }
                            rx -= 28.0;
                        }

                        let dev_badge = if devices.is_empty() {
                            "No keys".to_owned()
                        } else if devices.len() == 1 {
                            "1 device".to_owned()
                        } else {
                            format!("{} devices", devices.len())
                        };
                        let dl = ui
                            .layout_text(&dev_badge, &TextStyle::new(11.0).weight(Weight::Medium));
                        let has_pq3 = devices.iter().any(|d| d.supports_tetra);
                        let d_bg = if has_pq3 {
                            tokens.pq3_verified_pill_bg
                        } else {
                            ui.surface.fill_color()
                        };
                        let d_fg = if has_pq3 {
                            tokens.pq3_verified_pill_fg
                        } else {
                            sc
                        };
                        let dr = Rect::from_min_size(
                            vec2(rx - dl.size.x - 14.0, row_r.center().y - 10.0),
                            vec2(dl.size.x + 14.0, 20.0),
                        );
                        ui.painter().fill(dr, Corner::Capsule, d_bg);
                        ui.painter().text_centered(dr, &dl, d_fg, 1.0);

                        if row_resp.clicked {
                            if expanded {
                                sheet.expanded_participants.remove(uri);
                            } else {
                                sheet.expanded_participants.insert(uri.clone());
                            }
                        }

                        if expanded {
                            if devices.is_empty() {
                                ui.caption(
                                    "  No cached IDS prekeys — click Refresh PQ3 to query.",
                                );
                            } else {
                                for (dev_idx, dev) in devices.iter().enumerate() {
                                    paint_peer_device_card(ui, dev, dev_idx + 1, tokens);
                                }
                            }
                        }
                    }

                    // Add participant bar for group chats
                    if chat.is_group {
                        ui.horizontal(|ui| {
                            ui.spacing = 8.0;
                            let fw = (ui.available_width() - 86.0).max(140.0);
                            let r = ui.add(
                                TextEdit::new(&mut sheet.add_participant_input)
                                    .hint("Add email or phone…")
                                    .width(fw),
                            );
                            if r.focused && ui.ctx.input.take_key(Key::Enter) {
                                add_participant_now = true;
                            }
                            if ui
                                .add(Button::new("Add").icon(Icon::Plus).small().width(78.0))
                                .clicked
                            {
                                add_participant_now = true;
                            }
                        });
                    }
                }

                GroupInfoTab::Media => {
                    let media = &sheet.cached_gallery.media;
                    paint_shared_media_tab(
                        ui,
                        id,
                        media,
                        &mut sheet.path_cache,
                        state,
                        textures,
                        tokens,
                        &mut open_lightbox,
                        &mut open_local_paths,
                        &mut download_cmds,
                        &mut auto_download_cmds,
                    );
                }

                GroupInfoTab::LinksAndDocs => {
                    let links = &sheet.cached_gallery.links;
                    let documents = &sheet.cached_gallery.documents;
                    paint_links_and_docs_tab(
                        ui,
                        id,
                        links,
                        documents,
                        &mut sheet.path_cache,
                        state,
                        tokens,
                        &mut open_local_paths,
                        &mut download_cmds,
                    );
                }
            }
        });

    // Apply deferred actions outside UI borrow
    for (chat_id, msg_guid, att_guid) in auto_download_cmds {
        if state.auto_download_requested.insert(att_guid.clone()) {
            backend.send(BackendCommand::DownloadAttachment {
                chat_id,
                msg_guid,
                attachment_guid: att_guid,
            });
        }
    }
    for (chat_id, msg_guid, att_guid) in download_cmds {
        backend.send(BackendCommand::DownloadAttachment {
            chat_id,
            msg_guid,
            attachment_guid: att_guid,
        });
    }
    for path in open_local_paths {
        open_local_file(&path);
    }
    if toggle_mute {
        state.toggle_mute(&chat.id);
    }
    if toggle_pin {
        state.toggle_pin(&chat.id);
    }
    if open_search_in_chat {
        state.in_chat_search_query = Some(String::new());
        close_sheet = true;
    }
    if refresh_pq3 {
        for uri in &chat.participants {
            backend.send(BackendCommand::QueryHandle { uri: uri.clone() });
        }
        ctx.toast(Some(Icon::Check), "Refreshing PQ3 prekeys…");
    }
    if save_group_name && chat.is_group {
        let new_name = sheet.name_input.trim().to_owned();
        if !new_name.is_empty() {
            backend.send(BackendCommand::RenameGroup {
                chat_id: chat.id.clone(),
                recipients: chat.participants.clone(),
                group_id: chat.group_id.clone().unwrap_or_else(|| chat.id.clone()),
                new_name: new_name.clone(),
            });
            if let Some(c) = state.chats.iter_mut().find(|c| c.id == chat.id) {
                c.display_title = new_name;
            }
        }
    }
    if save_contact && !chat.is_group {
        if let Some(uri) = chat.participants.first().cloned() {
            let existing = find_contact(state, &uri).cloned();
            let entry = ContactEntry {
                uri: uri.clone(),
                display_name: sheet.name_input.trim().to_owned(),
                nickname: {
                    let n = sheet.nickname_input.trim();
                    if n.is_empty() {
                        None
                    } else {
                        Some(n.to_owned())
                    }
                },
                avatar_path: existing.as_ref().and_then(|e| e.avatar_path.clone()),
                color_seed: existing
                    .map(|e| e.color_seed)
                    .unwrap_or_else(|| color_seed_for(&uri)),
            };
            state.contacts.insert(uri.clone(), entry.clone());
            state.contacts_revision = state.contacts_revision.wrapping_add(1);
            let new_title = state.display_name_for(&uri);
            if let Some(c) = state.chats.iter_mut().find(|c| c.id == chat.id) {
                c.display_title = new_title;
            }
            state.chats_revision = state.chats_revision.wrapping_add(1);
            state.data_revision = state.data_revision.wrapping_add(1);
            backend.send(BackendCommand::UpsertContact(entry));
            ctx.toast(Some(Icon::Check), "Contact saved");
        }
    }
    if pick_group_photo && chat.is_group {
        if let Some(path) = rfd::FileDialog::new()
            .set_title("Choose Group Photo")
            .add_filter("Images", &["png", "jpg", "jpeg", "webp"])
            .pick_file()
        {
            backend.send(BackendCommand::SetGroupPhoto {
                chat_id: chat.id.clone(),
                recipients: chat.participants.clone(),
                group_id: chat.group_id.clone().unwrap_or_else(|| chat.id.clone()),
                group_version: chat.group_version,
                photo_path: Some(path.clone()),
            });
            if let Some(c) = state.chats.iter_mut().find(|c| c.id == chat.id) {
                c.group_photo_path = Some(path);
            }
        }
    }
    if clear_group_photo && chat.is_group {
        backend.send(BackendCommand::SetGroupPhoto {
            chat_id: chat.id.clone(),
            recipients: chat.participants.clone(),
            group_id: chat.group_id.clone().unwrap_or_else(|| chat.id.clone()),
            group_version: chat.group_version,
            photo_path: None,
        });
        if let Some(c) = state.chats.iter_mut().find(|c| c.id == chat.id) {
            c.group_photo_path = None;
        }
    }
    if let Some(rm_uri) = remove_participant_uri {
        let mut new_list = chat.participants.clone();
        new_list.retain(|p| p != &rm_uri);
        backend.send(BackendCommand::UpdateGroupParticipants {
            chat_id: chat.id.clone(),
            old_recipients: chat.participants.clone(),
            new_recipients: new_list,
            group_id: chat.group_id.clone().unwrap_or_else(|| chat.id.clone()),
            group_version: chat.group_version,
            group_name: Some(chat.display_title.clone()),
        });
    }
    if add_participant_now && chat.is_group {
        let norm = normalize_handle(&sheet.add_participant_input);
        if !norm.is_empty() && !chat.participants.iter().any(|p| p.eq_ignore_ascii_case(&norm)) {
            let mut new_list = chat.participants.clone();
            new_list.push(norm.clone());
            backend.send(BackendCommand::UpdateGroupParticipants {
                chat_id: chat.id.clone(),
                old_recipients: chat.participants.clone(),
                new_recipients: new_list,
                group_id: chat.group_id.clone().unwrap_or_else(|| chat.id.clone()),
                group_version: chat.group_version,
                group_name: Some(chat.display_title.clone()),
            });
            backend.send(BackendCommand::QueryHandle { uri: norm });
            sheet.add_participant_input.clear();
        }
    }
    if let Some(target) = open_lightbox {
        state.lightbox_target = Some(target);
        close_sheet = true;
        ctx.request_repaint();
    }
    if close_sheet {
        state.group_info_open = false;
    }
}

fn group_path_exists(
    path_cache: &mut HashMap<PathBuf, (f64, bool)>,
    path: &Path,
    now_s: f64,
) -> bool {
    if let Some(&(checked_at, exists)) = path_cache.get(path) {
        let ttl = if exists {
            GROUP_PATH_CACHE_POS_TTL_S
        } else {
            GROUP_PATH_CACHE_NEG_TTL_S
        };
        let age = now_s - checked_at;
        if age >= 0.0 && age < ttl {
            return exists;
        }
    }
    let exists = path.exists();
    if path_cache.len() >= GROUP_PATH_CACHE_MAX_ENTRIES && !path_cache.contains_key(path) {
        path_cache.retain(|_, &mut (checked_at, ex)| {
            let ttl = if ex {
                GROUP_PATH_CACHE_POS_TTL_S
            } else {
                GROUP_PATH_CACHE_NEG_TTL_S
            };
            let age = now_s - checked_at;
            age >= 0.0 && age < ttl
        });
        if path_cache.len() >= GROUP_PATH_CACHE_MAX_ENTRIES {
            path_cache.clear();
        }
    }
    path_cache.insert(path.to_path_buf(), (now_s, exists));
    exists
}

#[allow(clippy::too_many_arguments)]
fn paint_shared_media_tab(
    ui: &mut Ui,
    sheet_id: Id,
    media: &[SharedMediaItem],
    path_cache: &mut HashMap<PathBuf, (f64, bool)>,
    state: &UiState,
    textures: &mut TextureCache,
    tokens: &ThemeTokens,
    open_lightbox: &mut Option<(String, String, PathBuf)>,
    open_local_paths: &mut Vec<PathBuf>,
    download_cmds: &mut Vec<(String, String, String)>,
    auto_download_cmds: &mut Vec<(String, String, String)>,
) {
    if media.is_empty() {
        let empty_w = ui.available_width();
        let empty_r = ui.allocate(vec2(empty_w, 150.0));
        let sc = ui.surface.secondary_color();
        ui.painter()
            .icon(empty_r.center() - vec2(0.0, 18.0), 28.0, Icon::Photo, sc.fade(0.75));
        let lbl = ui.layout_text(
            "No shared photos or videos yet.",
            &TextStyle::new(13.0).weight(Weight::Medium),
        );
        ui.painter().text(
            vec2(empty_r.center().x - lbl.size.x * 0.5, empty_r.center().y + 10.0),
            &lbl,
            sc,
        );
        return;
    }

    let grid_w = ui.available_width();
    let col_gap = 6.0_f32;
    let cols = 3usize;
    let cell_size = ((grid_w - col_gap * (cols as f32 - 1.0)) / cols as f32).max(78.0);
    let rows = media.len().div_ceil(cols);
    let grid_h = rows as f32 * cell_size + (rows.saturating_sub(1)) as f32 * col_gap;
    let grid_rect = ui.allocate(vec2(grid_w, grid_h));

    // O(1) visible-row virtualization: only touch cells intersecting `ui.clip` so media-heavy
    // chats never thrash the 64 MiB TextureCache or run off-screen stat() calls.
    let stride = cell_size + col_gap;
    let first_row = (((ui.clip.min.y - grid_rect.min.y) / stride).floor().max(0.0) as usize).min(rows);
    let last_row = ((((ui.clip.max.y - grid_rect.min.y) / stride).ceil().max(0.0) as usize) + 1).min(rows);
    let start_idx = first_row * cols;
    let end_idx = (last_row * cols).min(media.len());
    let now_s = ui.ctx.time;

    for (idx, item) in media.iter().enumerate().take(end_idx).skip(start_idx) {
        let c = idx % cols;
        let r = idx / cols;
        let cell = Rect::from_min_size(
            vec2(
                grid_rect.min.x + c as f32 * stride,
                grid_rect.min.y + r as f32 * stride,
            ),
            Vec2::splat(cell_size),
        );
        if !ui.clip.intersects(&cell) {
            continue;
        }

        let ready_path = item
            .local_path
            .as_deref()
            .filter(|p| group_path_exists(path_cache, p, now_s));
        let is_ready = ready_path.is_some();
        let dl_progress = state.downloading_attachments.get(&item.att_guid).copied();
        let is_downloading = !is_ready && dl_progress.is_some();
        let is_unavailable = !is_ready
            && !is_downloading
            && (item.has_cloud_asset == Some(false) || item.mmcs_url.is_none());

        let sense = if is_unavailable || is_downloading {
            Sense::Hover
        } else {
            Sense::Click
        };
        let resp = ui.interact(sheet_id.with(("shared_media", &item.att_guid, idx)), cell, sense);
        if resp.hovered && !is_unavailable && !is_downloading {
            ui.ctx.cursor = Cursor::Pointer;
        }

        let radius = Corner::Radius(10.0);

        match item.kind {
            SharedMediaKind::Photo => {
                // Auto-request undownloaded cloud photos when visible in the grid.
                if !is_ready
                    && !is_downloading
                    && item.has_cloud_asset != Some(false)
                    && item.mmcs_url.as_deref().is_some_and(|u| !u.trim().is_empty())
                    && !state.auto_download_requested.contains(&item.att_guid)
                    && ui.clip.intersects(&cell)
                    && auto_download_cmds.len() < 6
                {
                    auto_download_cmds.push((
                        item.chat_id.clone(),
                        item.msg_guid.clone(),
                        item.att_guid.clone(),
                    ));
                }

                let tex_state = match ready_path {
                    Some(p) => textures.get_or_request(ui.ctx, p, ImageRole::TimelineThumb),
                    None => TextureState::Pending,
                };

                match tex_state {
                    TextureState::Ready(entry) => {
                        let uv = cover_crop_uv(entry.width, entry.height, cell.width(), cell.height());
                        ui.painter()
                            .image(cell, radius, entry.image_id, uv, Color::WHITE);
                        ui.painter().stroke(
                            cell,
                            radius,
                            0.75,
                            if tokens.dark {
                                Color::white(0.10)
                            } else {
                                Color::black(0.08)
                            },
                        );
                    }
                    TextureState::Pending | TextureState::Failed => {
                        let sc = ui.surface.secondary_color();
                        ui.painter().fill(cell, radius, modal_card_fill(tokens));
                        ui.painter().stroke(cell, radius, 1.0, modal_card_stroke(tokens));
                        let icon_y = if is_unavailable {
                            cell.center().y - 10.0
                        } else {
                            cell.center().y
                        };
                        ui.painter().icon(
                            vec2(cell.center().x, icon_y),
                            22.0,
                            Icon::Photo,
                            if is_unavailable { sc.fade(0.55) } else { sc },
                        );
                        if is_unavailable {
                            let lbl = ui.layout_text(
                                "Not in iCloud",
                                &TextStyle::new(9.5).weight(Weight::Medium),
                            );
                            ui.painter().text(
                                vec2(cell.center().x - lbl.size.x * 0.5, cell.center().y + 8.0),
                                &lbl,
                                sc.fade(0.75),
                            );
                        } else if let Some(frac) = dl_progress.filter(|_| is_downloading) {
                            paint_tile_progress_bar(ui, cell, frac, tokens);
                        }
                    }
                }

                if resp.hovered && !is_unavailable && !is_downloading {
                    ui.painter()
                        .stroke(cell, radius, 2.0, tokens.imessage_blue_solid);
                }

                if resp.clicked && !is_unavailable && !is_downloading {
                    if let Some(p) = ready_path {
                        *open_lightbox = Some((
                            item.msg_guid.clone(),
                            item.att_guid.clone(),
                            p.to_path_buf(),
                        ));
                    } else {
                        download_cmds.push((
                            item.chat_id.clone(),
                            item.msg_guid.clone(),
                            item.att_guid.clone(),
                        ));
                    }
                }
            }

            SharedMediaKind::Video => {
                let thumb_path = ready_path
                    .map(video_thumbnail_path)
                    .filter(|p| group_path_exists(path_cache, p, now_s));
                let tex_state = match thumb_path.as_deref() {
                    Some(p) => textures.get_or_request(ui.ctx, p, ImageRole::TimelineThumb),
                    None => TextureState::Pending,
                };

                match tex_state {
                    TextureState::Ready(entry) => {
                        let uv = cover_crop_uv(entry.width, entry.height, cell.width(), cell.height());
                        ui.painter()
                            .image(cell, radius, entry.image_id, uv, Color::WHITE);
                        ui.painter().fill(cell, radius, Color::black(0.22));
                    }
                    _ => {
                        let (top_c, bot_c) = if is_unavailable {
                            if tokens.dark {
                                (Color::hex(0x191A1F), Color::hex(0x131418))
                            } else {
                                (Color::hex(0x373942), Color::hex(0x282A31))
                            }
                        } else if tokens.dark {
                            (Color::hex(0x232530), Color::hex(0x121318))
                        } else {
                            (Color::hex(0x323542), Color::hex(0x1C1E26))
                        };
                        ui.painter()
                            .gradient(cell, radius, top_c, bot_c, vec2(0.0, 1.0));
                    }
                }
                ui.painter().stroke(
                    cell,
                    radius,
                    0.75,
                    Color::white(if is_unavailable { 0.08 } else { 0.14 }),
                );

                // Circular Play / Download badge
                if !is_unavailable {
                    let hovered_action = resp.hovered && !is_downloading;
                    let badge_d = if hovered_action { 34.0 } else { 30.0 };
                    let badge_r = Rect::from_center_size(
                        cell.center() - vec2(0.0, 4.0),
                        Vec2::splat(badge_d),
                    );
                    ui.painter().fill(
                        badge_r,
                        Corner::Capsule,
                        Color::black(if hovered_action { 0.66 } else { 0.52 }),
                    );
                    ui.painter().stroke(
                        badge_r,
                        Corner::Capsule,
                        1.0,
                        Color::white(if is_downloading { 0.22 } else { 0.34 }),
                    );
                    let glyph = if is_ready { Icon::Play } else { Icon::Download };
                    let offset = if is_ready { vec2(1.5, 0.0) } else { Vec2::ZERO };
                    ui.painter().icon(
                        badge_r.center() + offset,
                        14.0,
                        glyph,
                        if is_downloading {
                            Color::white(0.55)
                        } else {
                            Color::WHITE
                        },
                    );
                }

                // Bottom size / status overlay pill
                let overlay_text = if is_unavailable {
                    "Not in iCloud".to_owned()
                } else if is_downloading {
                    "Downloading…".to_owned()
                } else if let Some(sz) = item.size {
                    format_bytes(sz)
                } else {
                    "Video".to_owned()
                };
                let ol = ui.layout_text(&overlay_text, &TextStyle::new(9.5).weight(Weight::Medium));
                let pill_w = (ol.size.x + 10.0).min(cell.width() - 8.0);
                let pill_bottom = if is_downloading { 13.0 } else { 5.0 };
                let pill_r = Rect::from_min_size(
                    vec2(cell.max.x - pill_w - 4.0, cell.max.y - 16.0 - pill_bottom),
                    vec2(pill_w, 16.0),
                );
                ui.painter().fill(
                    pill_r,
                    Corner::Capsule,
                    Color::black(if is_unavailable { 0.45 } else { 0.58 }),
                );
                ui.painter().text_centered(
                    pill_r,
                    &ol,
                    if is_unavailable {
                        Color::white(0.70)
                    } else {
                        Color::WHITE
                    },
                    1.0,
                );

                if let Some(frac) = dl_progress.filter(|_| is_downloading) {
                    paint_tile_progress_bar(ui, cell, frac, tokens);
                }

                if resp.hovered && !is_unavailable && !is_downloading {
                    ui.painter()
                        .stroke(cell, radius, 2.0, tokens.imessage_blue_solid);
                }

                if resp.clicked && !is_unavailable && !is_downloading {
                    if let Some(p) = ready_path {
                        open_local_paths.push(p.to_path_buf());
                    } else {
                        download_cmds.push((
                            item.chat_id.clone(),
                            item.msg_guid.clone(),
                            item.att_guid.clone(),
                        ));
                    }
                }
            }
        }
    }
}

fn paint_tile_progress_bar(ui: &mut Ui, cell: Rect, frac: f32, tokens: &ThemeTokens) {
    let track = Rect::from_min_size(
        vec2(cell.min.x + 6.0, cell.max.y - 8.0),
        vec2((cell.width() - 12.0).max(16.0), 3.5),
    );
    let fill_w = (track.width() * frac.clamp(0.08, 1.0)).max(6.0);
    let fill = Rect::from_min_size(track.min, vec2(fill_w, track.height()));
    ui.painter().fill(track, Corner::Capsule, Color::white(0.22));
    ui.painter()
        .fill(fill, Corner::Capsule, tokens.imessage_blue_solid);
}

#[allow(clippy::too_many_arguments)]
fn paint_links_and_docs_tab(
    ui: &mut Ui,
    sheet_id: Id,
    links: &[SharedLinkItem],
    documents: &[SharedDocumentItem],
    path_cache: &mut HashMap<PathBuf, (f64, bool)>,
    state: &UiState,
    tokens: &ThemeTokens,
    open_local_paths: &mut Vec<PathBuf>,
    download_cmds: &mut Vec<(String, String, String)>,
) {
    if links.is_empty() && documents.is_empty() {
        let empty_w = ui.available_width();
        let empty_r = ui.allocate(vec2(empty_w, 150.0));
        let sc = ui.surface.secondary_color();
        ui.painter()
            .icon(empty_r.center() - vec2(0.0, 18.0), 26.0, Icon::Link, sc.fade(0.75));
        let lbl = ui.layout_text(
            "No shared links or documents yet.",
            &TextStyle::new(13.0).weight(Weight::Medium),
        );
        ui.painter().text(
            vec2(empty_r.center().x - lbl.size.x * 0.5, empty_r.center().y + 10.0),
            &lbl,
            sc,
        );
        return;
    }

    let hdr_style = TextStyle::new(11.0).weight(Weight::Semibold);
    let hdr_color = ui.surface.secondary_color();

    // ---- Section 1: Shared Links ----
    ui.styled_text(
        &format!("SHARED LINKS ({})", links.len()),
        hdr_style,
        hdr_color,
    );
    if links.is_empty() {
        ui.caption("No shared links in this conversation.");
    } else {
        for (idx, link) in links.iter().enumerate() {
            let lw = ui.available_width();
            let lr = ui.allocate(vec2(lw, 52.0));
            if !ui.clip.intersects(&lr) {
                continue;
            }
            let resp = ui.interact(sheet_id.with(("shared_link", idx)), lr, Sense::Click);
            if resp.hovered {
                ui.ctx.cursor = Cursor::Pointer;
            }
            let bg = if resp.hovered {
                ui.surface.fill_color()
            } else {
                modal_card_fill(tokens)
            };
            ui.painter().fill(lr, Corner::Radius(12.0), bg);
            ui.painter()
                .stroke(lr, Corner::Radius(12.0), 1.0, modal_card_stroke(tokens));

            let badge_r = Rect::from_min_size(
                vec2(lr.min.x + 10.0, lr.center().y - 16.0),
                Vec2::splat(32.0),
            );
            ui.painter().fill(
                badge_r,
                Corner::Radius(9.0),
                tokens.imessage_blue_solid.alpha(0.16),
            );
            ui.painter()
                .icon(badge_r.center(), 15.0, Icon::Link, tokens.imessage_blue_solid);

            let tc = ui.surface.text_color();
            let sc = ui.surface.secondary_color();
            let tl = ui.layout_text(
                &truncate_chars(&link.title, 34),
                &TextStyle::new(13.0).weight(Weight::Medium),
            );
            let dl = ui.layout_text(&truncate_chars(&link.domain, 38), &TextStyle::new(11.5));
            ui.painter()
                .text(vec2(badge_r.max.x + 10.0, lr.min.y + 8.0), &tl, tc);
            ui.painter().text(
                vec2(badge_r.max.x + 10.0, lr.min.y + 27.0),
                &dl,
                tokens.imessage_blue_solid,
            );
            ui.painter()
                .icon(vec2(lr.max.x - 16.0, lr.center().y), 12.0, Icon::ChevronRight, sc);

            if resp.clicked {
                ui.ctx.host_commands.push(HostCommand::OpenUrl(link.url.clone()));
            }
        }
    }

    ui.space(4.0);

    // ---- Section 2: Documents ----
    ui.styled_text(
        &format!("DOCUMENTS ({})", documents.len()),
        hdr_style,
        hdr_color,
    );
    if documents.is_empty() {
        ui.caption("No shared documents in this conversation.");
    } else {
        let now_s = ui.ctx.time;
        for (idx, doc) in documents.iter().enumerate() {
            let fw = ui.available_width();
            let fr = ui.allocate(vec2(fw, 54.0));
            if !ui.clip.intersects(&fr) {
                continue;
            }
            let ready_path = doc
                .local_path
                .as_deref()
                .filter(|p| group_path_exists(path_cache, p, now_s));
            let is_ready = ready_path.is_some();
            let dl_progress = state.downloading_attachments.get(&doc.att_guid).copied();
            let is_downloading = !is_ready && dl_progress.is_some();
            let is_unavailable = !is_ready
                && !is_downloading
                && (doc.has_cloud_asset == Some(false) || doc.mmcs_url.is_none());

            let sense = if is_unavailable || is_downloading {
                Sense::Hover
            } else {
                Sense::Click
            };
            let resp = ui.interact(
                sheet_id.with(("shared_doc", &doc.att_guid, idx)),
                fr,
                sense,
            );
            let interactive_hover = resp.hovered && !is_unavailable && !is_downloading;
            if interactive_hover {
                ui.ctx.cursor = Cursor::Pointer;
            }
            let bg = if interactive_hover {
                ui.surface.fill_color()
            } else {
                modal_card_fill(tokens)
            };
            ui.painter().fill(fr, Corner::Radius(12.0), bg);
            ui.painter()
                .stroke(fr, Corner::Radius(12.0), 1.0, modal_card_stroke(tokens));

            // Colored extension badge (`PDF`, `ZIP`, `DOC`, etc.)
            let ext = doc
                .filename
                .rsplit('.')
                .next()
                .filter(|e| e.len() <= 4 && !e.is_empty())
                .unwrap_or("FILE")
                .to_ascii_uppercase();
            let ext_color = match ext.as_str() {
                "PDF" => Color::hex(0xFF3B30),
                "ZIP" | "TAR" | "GZ" | "XZ" => Color::hex(0xFF9500),
                "DOC" | "DOCX" | "TXT" | "MD" | "RS" => Color::hex(0x007AFF),
                _ => Color::hex(0x636366),
            };
            let badge_r = Rect::from_min_size(
                vec2(fr.min.x + 10.0, fr.center().y - 17.0),
                Vec2::splat(34.0),
            );
            ui.painter()
                .fill(badge_r, Corner::Radius(9.0), ext_color.alpha(0.18));
            let ext_l = ui.layout_text(&ext, &TextStyle::new(9.5).weight(Weight::Bold));
            ui.painter().text_centered(badge_r, &ext_l, ext_color, 1.0);

            // Right status badge pill
            let (status_lbl, status_bg, status_fg) = if is_ready {
                (
                    "Ready".to_owned(),
                    tokens.pq3_verified_pill_bg,
                    tokens.pq3_verified_pill_fg,
                )
            } else if is_downloading {
                let pct = (dl_progress.unwrap_or(0.0).clamp(0.0, 1.0) * 100.0).round() as u32;
                (
                    if pct > 0 && pct < 100 {
                        format!("{pct}%")
                    } else {
                        "Downloading…".to_owned()
                    },
                    tokens.imessage_blue_solid.alpha(0.16),
                    tokens.imessage_blue_solid,
                )
            } else if is_unavailable {
                (
                    "Not in iCloud".to_owned(),
                    ui.surface.fill_color(),
                    ui.surface.secondary_color(),
                )
            } else {
                (
                    "Download".to_owned(),
                    tokens.imessage_blue_solid.alpha(0.16),
                    tokens.imessage_blue_solid,
                )
            };
            let st_l = ui.layout_text(&status_lbl, &TextStyle::new(10.5).weight(Weight::Semibold));
            let st_w = st_l.size.x + 16.0;
            let st_r = Rect::from_min_size(
                vec2(fr.max.x - 10.0 - st_w, fr.center().y - 10.0),
                vec2(st_w, 20.0),
            );
            ui.painter().fill(st_r, Corner::Capsule, status_bg);
            ui.painter().text_centered(st_r, &st_l, status_fg, 1.0);

            // Filename + formatted size
            let text_x = badge_r.max.x + 10.0;
            let max_text_w = (st_r.min.x - 8.0 - text_x).max(40.0);
            let max_chars = ((max_text_w / 7.2).floor() as usize).max(8);
            let tc = ui.surface.text_color();
            let sc = ui.surface.secondary_color();
            let nl = ui.layout_text(
                &truncate_chars(&doc.filename, max_chars),
                &TextStyle::new(13.0).weight(Weight::Medium),
            );
            let size_str = doc
                .size
                .map(format_bytes)
                .unwrap_or_else(|| "Document".to_owned());
            let sl = ui.layout_text(&size_str, &TextStyle::new(11.0));
            ui.painter().text(vec2(text_x, fr.min.y + 9.0), &nl, tc);
            ui.painter().text(vec2(text_x, fr.min.y + 28.0), &sl, sc);

            if resp.clicked && !is_unavailable && !is_downloading {
                if let Some(p) = ready_path {
                    open_local_paths.push(p.to_path_buf());
                } else {
                    download_cmds.push((
                        doc.chat_id.clone(),
                        doc.msg_guid.clone(),
                        doc.att_guid.clone(),
                    ));
                }
            }
        }
    }
}

fn paint_peer_device_card(
    ui: &mut Ui,
    dev: &StoredPeerDevice,
    device_num: usize,
    tokens: &ThemeTokens,
) {
    let w = ui.available_width();
    let card_r = ui.allocate(vec2(w, 78.0));
    let inset_r = Rect {
        min: vec2(card_r.min.x + 14.0, card_r.min.y),
        max: card_r.max,
    };
    ui.painter()
        .fill(inset_r, Corner::Radius(12.0), modal_card_fill(tokens));
    ui.painter()
        .stroke(inset_r, Corner::Radius(12.0), 1.0, modal_card_stroke(tokens));

    let x0 = inset_r.min.x + 10.0;
    let y0 = inset_r.min.y + 8.0;

    // Row 1: Device # + PQ3 / Tetra ML-KEM badge
    let dev_lbl = format!("Apple Device #{device_num}");
    let dl = ui.layout_text(&dev_lbl, &TextStyle::new(12.0).weight(Weight::Semibold));
    let tc = ui.surface.text_color();
    let sc = ui.surface.secondary_color();
    ui.painter().text(vec2(x0, y0), &dl, tc);

    let (tier_lbl, tier_bg, tier_fg, show_shield) = if dev.supports_tetra {
        (
            "PQ3 / Tetra ML-KEM",
            tokens.pq3_verified_pill_bg,
            tokens.pq3_verified_pill_fg,
            true,
        )
    } else if dev.supports_ngm {
        (
            "NGM-EC P-256",
            tokens.imessage_blue_solid.alpha(0.16),
            tokens.imessage_blue_solid,
            false,
        )
    } else {
        (
            "Legacy Pair",
            tokens.status_warning.alpha(0.18),
            tokens.status_warning,
            false,
        )
    };
    let tl = ui.layout_text(tier_lbl, &TextStyle::new(10.5).weight(Weight::Semibold));
    let pad_l = if show_shield { 20.0 } else { 8.0 };
    let badge_w = tl.size.x + pad_l + 8.0;
    let badge_r = Rect::from_min_size(
        vec2(inset_r.max.x - 10.0 - badge_w, y0 - 2.0),
        vec2(badge_w, 18.0),
    );
    ui.painter().fill(badge_r, Corner::Capsule, tier_bg);
    if show_shield {
        paint_icon(
            ui,
            vec2(badge_r.min.x + 10.0, badge_r.center().y),
            10.5,
            MsgIcon::ShieldCheckPq3,
            tier_fg,
        );
    }
    ui.painter().text(
        vec2(badge_r.min.x + pad_l, badge_r.center().y - tl.size.y * 0.5),
        &tl,
        tier_fg,
    );

    // Row 2: NGM version · KT version · Push token prefix (monospace)
    let token_prefix: String = dev.push_token_hex.chars().take(12).collect();
    let ngm_str = dev
        .capabilities
        .ngm_version
        .map(|v| format!("NGM v{v}"))
        .unwrap_or_else(|| "NGM n/a".to_owned());
    let kt_str = dev
        .capabilities
        .kt_version
        .map(|v| format!("KT v{v}"))
        .unwrap_or_else(|| "KT n/a".to_owned());
    let meta = format!("{ngm_str} · {kt_str} · Push {token_prefix}…");
    let ml = ui.layout_text(&meta, &TextStyle::new(11.0).mono());
    ui.painter().text(vec2(x0, y0 + 21.0), &ml, sc);

    // Row 3: Capability pills
    let caps = &dev.capabilities;
    let mut cap_tags: Vec<&str> = Vec::new();
    if caps.supports_emoji_tapbacks {
        cap_tags.push("Emoji Tapbacks");
    }
    if caps.supports_typing {
        cap_tags.push("Typing");
    }
    if caps.supports_media_v2 {
        cap_tags.push("Media v2");
    }
    if caps.supports_balloons {
        cap_tags.push("Balloons");
    }
    if caps.supports_certified_delivery {
        cap_tags.push("Cert Delivery");
    }

    let mut cx = x0;
    let cy = y0 + 44.0;
    let cap_bg = ui.surface.fill_color();
    for tag in cap_tags {
        let cl = ui.layout_text(tag, &TextStyle::new(10.0).weight(Weight::Medium));
        let pw = cl.size.x + 12.0;
        if cx + pw > inset_r.max.x - 8.0 {
            break;
        }
        let pr = Rect::from_min_size(vec2(cx, cy), vec2(pw, 18.0));
        ui.painter().fill(pr, Corner::Capsule, cap_bg);
        ui.painter().text_centered(pr, &cl, sc, 1.0);
        cx += pw + 5.0;
    }
}

enum QuickIcon {
    Bell,
    Pin,
    Search,
    Pq3,
}
