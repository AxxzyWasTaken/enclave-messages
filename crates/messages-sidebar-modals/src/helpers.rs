//! Shared layout, avatar, formatting, search, and recipient-chip helpers for sidebar & modals.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use messages_theme::{AvatarPainter, ImageRole, TextureCache, TextureState};
use messages_types::{
    BackendCommand, BackendHandle, ChatSummary, ContactEntry, ReachabilityState, ThemeTokens,
    UiState, normalize_handle, pretty_handle,
};
use rust_glass::prelude::{Color, Context, ImageId, Rect, Ui, Vec2, rect, vec2};

/// A single full-text message search hit returned by [`filter_chats_and_messages`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageSearchHit {
    pub chat_id: String,
    pub chat_title: String,
    pub msg_guid: String,
    pub sender_name: String,
    pub timestamp_ns: Option<u64>,
    pub snippet: String,
    /// Byte offset `(start, end)` of the matched query substring inside `snippet`.
    pub match_range: (usize, usize),
}

/// Combined conversation + full-text message search results.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SearchResults {
    pub matching_chat_ids: Vec<String>,
    pub message_hits: Vec<MessageSearchHit>,
}

/// Pure layout metrics for the 3×3 Pinned Conversations avatar grid.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PinnedGridLayout {
    pub item_count: usize,
    pub columns: usize,
    pub rows: usize,
    pub cell_width: f32,
    pub cell_height: f32,
    pub avatar_size: f32,
    pub col_gap: f32,
    pub row_gap: f32,
    pub total_height: f32,
}

impl PinnedGridLayout {
    /// Compute the local rectangle of pinned tile `index` (`0..self.item_count`) relative to `origin`.
    pub fn cell_rect(&self, origin: Vec2, index: usize) -> Rect {
        let cols = self.columns.max(1);
        let col = index % cols;
        let row = index / cols;
        let x = origin.x + col as f32 * (self.cell_width + self.col_gap);
        let y = origin.y + row as f32 * (self.cell_height + self.row_gap);
        Rect::from_min_size(vec2(x, y), vec2(self.cell_width, self.cell_height))
    }
}

/// Compute exact geometry for up to 9 pinned conversations in a 3-column macOS Messages grid.
pub fn compute_pinned_grid_layout(pinned_count: usize, avail_width: f32) -> PinnedGridLayout {
    let item_count = pinned_count.min(9);
    let columns = 3usize;
    let col_gap = 10.0_f32;
    let row_gap = 10.0_f32;
    let width = avail_width.max(120.0);
    let cell_width = ((width - col_gap * (columns as f32 - 1.0)) / columns as f32).max(48.0);
    let avatar_size = 54.0_f32.min((cell_width - 6.0).max(36.0));
    let cell_height = avatar_size + 26.0;
    let rows = if item_count == 0 {
        0
    } else {
        item_count.div_ceil(columns)
    };
    let total_height = if rows == 0 {
        0.0
    } else {
        rows as f32 * cell_height + (rows.saturating_sub(1)) as f32 * row_gap
    };
    PinnedGridLayout {
        item_count,
        columns,
        rows,
        cell_width,
        cell_height,
        avatar_size,
        col_gap,
        row_gap,
        total_height,
    }
}

/// Filter conversations (by title, contact name/nickname, and handles) and search full message text
/// across `state.messages_by_chat`, ranking message hits newest-first and capping to `max_msg_hits`.
pub fn filter_chats_and_messages(
    state: &UiState,
    raw_query: &str,
    max_msg_hits: usize,
) -> SearchResults {
    let q = raw_query.trim();
    if q.is_empty() {
        return SearchResults::default();
    }
    let needle = q.to_ascii_lowercase();

    let mut matching_chat_ids = Vec::new();
    for chat in &state.chats {
        let mut matched = chat.display_title.to_ascii_lowercase().contains(&needle)
            || chat.id.to_ascii_lowercase().contains(&needle);
        if !matched {
            for uri in &chat.participants {
                if uri.to_ascii_lowercase().contains(&needle)
                    || pretty_handle(uri).to_ascii_lowercase().contains(&needle)
                    || state.display_name_for(uri).to_ascii_lowercase().contains(&needle)
                {
                    matched = true;
                    break;
                }
                if let Some(c) = state.contacts.get(uri) {
                    if c.display_name.to_ascii_lowercase().contains(&needle)
                        || c.nickname
                            .as_deref()
                            .is_some_and(|n| n.to_ascii_lowercase().contains(&needle))
                    {
                        matched = true;
                        break;
                    }
                }
            }
        }
        if matched {
            matching_chat_ids.push(chat.id.clone());
        }
    }

    let mut hits = Vec::new();
    for (chat_id, msgs) in &state.messages_by_chat {
        let chat_title = state
            .chats
            .iter()
            .find(|c| &c.id == chat_id)
            .map(|c| c.display_title.clone())
            .unwrap_or_else(|| state.display_name_for(chat_id));

        for msg in msgs {
            if msg.unsent {
                continue;
            }
            let cleaned_body = msg.text.as_deref().map(|s| s.replace('\u{FFFC}', ""));
            let Some(body) = cleaned_body
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let lower = body.to_ascii_lowercase();
            if let Some(pos) = lower.find(&needle) {
                let (snippet, match_range) = build_match_snippet(body, pos, needle.len(), 64);
                let sender_name = if msg.is_from_me {
                    "You".to_owned()
                } else {
                    state.display_name_for(&msg.sender)
                };
                hits.push(MessageSearchHit {
                    chat_id: chat_id.clone(),
                    chat_title: chat_title.clone(),
                    msg_guid: msg.guid.clone(),
                    sender_name,
                    timestamp_ns: msg.timestamp_ns,
                    snippet,
                    match_range,
                });
            }
        }
    }

    hits.sort_by(|a, b| {
        b.timestamp_ns
            .unwrap_or(0)
            .cmp(&a.timestamp_ns.unwrap_or(0))
            .then_with(|| a.msg_guid.cmp(&b.msg_guid))
    });
    hits.truncate(max_msg_hits);

    SearchResults {
        matching_chat_ids,
        message_hits: hits,
    }
}

/// Extract a UTF-8 safe snippet centered around byte range `[match_pos .. match_pos + match_len]`.
pub fn build_match_snippet(
    body: &str,
    match_pos: usize,
    match_len: usize,
    max_chars: usize,
) -> (String, (usize, usize)) {
    let single_line: String = body
        .chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .collect();
    let total_chars = single_line.chars().count();
    let safe_pos = clamp_char_boundary(&single_line, match_pos);
    let safe_end = clamp_char_boundary(&single_line, match_pos.saturating_add(match_len));

    if total_chars <= max_chars {
        return (single_line, (safe_pos, safe_end));
    }

    let match_char_start = single_line[..safe_pos].chars().count();
    let context_before = max_chars / 3;
    let start_char = match_char_start.saturating_sub(context_before);
    let end_char = (start_char + max_chars).min(total_chars);
    let start_byte = single_line
        .char_indices()
        .nth(start_char)
        .map(|(i, _)| i)
        .unwrap_or(0);
    let end_byte = single_line
        .char_indices()
        .nth(end_char)
        .map(|(i, _)| i)
        .unwrap_or(single_line.len());

    let mut out = String::new();
    let prefix_len = if start_char > 0 {
        out.push('…');
        '…'.len_utf8()
    } else {
        0
    };
    out.push_str(&single_line[start_byte..end_byte]);
    if end_char < total_chars {
        out.push('…');
    }

    let out_len = out.len();
    let rel_start = (prefix_len + safe_pos.saturating_sub(start_byte)).min(out_len);
    let rel_end = (prefix_len + safe_end.saturating_sub(start_byte)).min(out_len);
    (out, (rel_start, rel_end))
}

fn clamp_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

/// Split raw `"To:"` input on commas, semicolons, or newlines, normalize each handle to Apple IDS
/// URI form (`mailto:` / `tel:`), and deduplicate while preserving insertion order.
pub fn parse_and_dedup_recipients(raw: &str, existing: &[String]) -> Vec<String> {
    let mut seen: HashSet<String> = existing
        .iter()
        .map(|u| normalize_handle(u).to_ascii_lowercase())
        .collect();
    let mut added = Vec::new();
    for piece in raw.split(|c| matches!(c, ',' | ';' | '\n' | '\r')) {
        let norm = normalize_handle(piece);
        if norm.is_empty() {
            continue;
        }
        let key = norm.to_ascii_lowercase();
        if seen.insert(key) {
            added.push(norm);
        }
    }
    added
}

/// Commit one or more raw recipient tokens into `state.new_chat_recipients`, firing
/// `BackendCommand::QueryHandle` for each newly added handle and auto-matching any existing chat.
pub fn commit_recipient_tokens(
    state: &mut UiState,
    backend: &dyn BackendHandle,
    raw: &str,
) -> usize {
    let new_uris = parse_and_dedup_recipients(raw, &state.new_chat_recipients);
    let count = new_uris.len();
    for uri in new_uris {
        state.new_chat_recipients.push(uri.clone());
        if !state.reachability_cache.contains_key(&uri) {
            state
                .reachability_cache
                .insert(uri.clone(), ReachabilityState::Querying);
        }
        backend.send(BackendCommand::QueryHandle { uri });
    }
    if count > 0 {
        sync_new_chat_preview(state, backend);
    }
    count
}

/// If `state.new_chat_recipients` matches an existing conversation's participant set, select that
/// conversation so its history previews live underneath the `"To:"` bar.
pub fn sync_new_chat_preview(state: &mut UiState, backend: &dyn BackendHandle) {
    if state.new_chat_recipients.is_empty() {
        return;
    }
    let want: HashSet<String> = state
        .new_chat_recipients
        .iter()
        .map(|u| normalize_handle(u).to_ascii_lowercase())
        .collect();
    let matched_id = state
        .chats
        .iter()
        .find(|chat| {
            let have: HashSet<String> = chat
                .participants
                .iter()
                .map(|p| normalize_handle(p).to_ascii_lowercase())
                .collect();
            !have.is_empty() && have == want
        })
        .map(|c| c.id.clone());

    if let Some(chat_id) = matched_id {
        if !state.messages_by_chat.contains_key(&chat_id) {
            backend.request_chat_history(&chat_id);
        }
        state.selected_chat_id = Some(chat_id);
    }
}

/// Truncate `text` safely to at most `max_chars` Unicode scalar values, adding `"…"` if cut.
pub fn truncate_chars(text: &str, max_chars: usize) -> String {
    let clean = text.trim();
    if max_chars == 0 {
        return String::new();
    }
    let mut iter = clean.chars();
    let mut out = String::new();
    for _ in 0..max_chars {
        match iter.next() {
            Some(ch) => out.push(if ch == '\n' || ch == '\r' { ' ' } else { ch }),
            None => return out,
        }
    }
    if iter.next().is_some() {
        out.pop();
        out.push('…');
    }
    out
}

/// Return the concise first-name label used underneath pinned grid avatars.
pub fn first_name_label(display_name: &str) -> String {
    let trimmed = display_name.trim();
    if trimmed.is_empty() {
        return "Chat".to_owned();
    }
    let first = trimmed.split_whitespace().next().unwrap_or(trimmed);
    truncate_chars(first, 12)
}

/// Format a byte count into a clean human-readable string (`"420 B"`, `"18.4 KB"`, `"2.3 MB"`).
pub fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

/// Resolve an uploaded [`ImageId`] for `path` through [`TextureCache`] without blocking.
pub fn try_texture(
    ctx: &mut Context,
    textures: &mut TextureCache,
    path: Option<&Path>,
    role: ImageRole,
) -> Option<ImageId> {
    let p = path?;
    match textures.get_or_request(ctx, p, role) {
        TextureState::Ready(entry) => Some(entry.image_id),
        TextureState::Pending | TextureState::Failed => None,
    }
}

/// Paint a circular 1:1 avatar, group photo, or multi-member group collage for `chat`.
pub fn paint_chat_avatar(
    ui: &mut Ui,
    textures: &mut TextureCache,
    state: &UiState,
    chat: &ChatSummary,
    rect: Rect,
    tokens: &ThemeTokens,
) {
    if chat.is_group {
        if let Some(photo_path) = chat.group_photo_path.as_deref() {
            let img = try_texture(ui.ctx, textures, Some(photo_path), ImageRole::Avatar);
            if img.is_some() {
                AvatarPainter::paint_avatar(ui, rect, &chat.display_title, &chat.id, img, tokens);
                return;
            }
        }
        let members: Vec<(String, String, Option<ImageId>)> = chat
            .participants
            .iter()
            .take(4)
            .map(|uri| {
                let name = state.display_name_for(uri);
                let avatar_path = find_contact(state, uri).and_then(|c| c.avatar_path.as_deref());
                let img = try_texture(ui.ctx, textures, avatar_path, ImageRole::Avatar);
                (name, uri.clone(), img)
            })
            .collect();
        AvatarPainter::paint_group_collage(ui, rect, &members, tokens);
    } else {
        let uri = chat
            .participants
            .first()
            .map(String::as_str)
            .unwrap_or(chat.id.as_str());
        let avatar_path = find_contact(state, uri).and_then(|c| c.avatar_path.as_deref());
        let img = try_texture(ui.ctx, textures, avatar_path, ImageRole::Avatar);
        let name = if !chat.display_title.trim().is_empty() {
            chat.display_title.as_str()
        } else {
            uri
        };
        AvatarPainter::paint_avatar(ui, rect, name, uri, img, tokens);
    }
}

/// Extract the trailing digits of a phone-like handle for national/E.164 suffix matching.
fn phone_digits_suffix(uri: &str) -> Option<String> {
    let raw = uri.strip_prefix("tel:").unwrap_or(uri);
    if raw.contains('@') {
        return None;
    }
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() >= 9 {
        let start = digits.len().saturating_sub(10);
        Some(digits[start..].to_owned())
    } else {
        None
    }
}

/// Look up an existing [`ContactEntry`] by raw URI, normalized URI, case-insensitive email,
/// or unambiguous last-10-digit phone suffix.
pub fn find_contact<'a>(state: &'a UiState, uri: &str) -> Option<&'a ContactEntry> {
    if let Some(c) = state.contacts.get(uri) {
        return Some(c);
    }
    let norm = normalize_handle(uri);
    if let Some(c) = state.contacts.get(&norm) {
        return Some(c);
    }
    if let Some((_, c)) = state
        .contacts
        .iter()
        .find(|(k, _)| normalize_handle(k).eq_ignore_ascii_case(&norm))
    {
        return Some(c);
    }
    if let Some(suffix) = phone_digits_suffix(&norm) {
        let mut matched: Option<&ContactEntry> = None;
        for (k, c) in &state.contacts {
            if phone_digits_suffix(k).as_deref() == Some(suffix.as_str()) {
                if matched.is_some() {
                    return None; // ambiguous suffix
                }
                matched = Some(c);
            }
        }
        return matched;
    }
    None
}

/// Deterministic color seed (`0..7`) from a handle string.
pub fn color_seed_for(uri: &str) -> u8 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in uri.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    (h % 7) as u8
}

/// Subtle translucent card fill appropriate inside a Liquid Glass sheet/modal (never nested glass).
pub fn modal_card_fill(tokens: &ThemeTokens) -> Color {
    if tokens.dark {
        Color::rgba(1.0, 1.0, 1.0, 0.065)
    } else {
        Color::rgba(0.0, 0.0, 0.0, 0.042)
    }
}

/// Subtle hairline stroke for cards and pills inside a Liquid Glass sheet/modal.
pub fn modal_card_stroke(tokens: &ThemeTokens) -> Color {
    if tokens.dark {
        Color::rgba(1.0, 1.0, 1.0, 0.11)
    } else {
        Color::rgba(0.0, 0.0, 0.0, 0.08)
    }
}

/// Open a locally cached attachment file with the system default handler
/// (`xdg-open` on Linux, `open` on macOS), detached with null stdio.
pub fn open_local_file(path: &Path) {
    #[cfg(target_os = "macos")]
    let program = "open";
    #[cfg(not(target_os = "macos"))]
    let program = "xdg-open";

    if let Err(err) = Command::new(program)
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        log::warn!("Failed to open {} with {program}: {err}", path.display());
    }
}

/// Companion thumbnail path generated for downloaded videos (`<video>.thumb.png`).
pub fn video_thumbnail_path(video_path: &Path) -> PathBuf {
    let mut os = video_path.as_os_str().to_os_string();
    os.push(".thumb.png");
    PathBuf::from(os)
}

/// Compute normalized UV coordinates (`0..=1`) that center-crop an image of size
/// `(img_w, img_h)` to cover a destination rectangle of size `(target_w, target_h)`.
pub fn cover_crop_uv(img_w: u32, img_h: u32, target_w: f32, target_h: f32) -> Rect {
    if img_w == 0 || img_h == 0 || target_w <= 0.0 || target_h <= 0.0 {
        return rect(0.0, 0.0, 1.0, 1.0);
    }
    let img_aspect = img_w as f32 / img_h as f32;
    let dst_aspect = target_w / target_h;
    if (img_aspect - dst_aspect).abs() < 0.001 {
        rect(0.0, 0.0, 1.0, 1.0)
    } else if img_aspect > dst_aspect {
        let u_span = dst_aspect / img_aspect;
        let u_pad = (1.0 - u_span) * 0.5;
        rect(u_pad, 0.0, u_span, 1.0)
    } else {
        let v_span = img_aspect / dst_aspect;
        let v_pad = (1.0 - v_span) * 0.5;
        rect(0.0, v_pad, 1.0, v_span)
    }
}
