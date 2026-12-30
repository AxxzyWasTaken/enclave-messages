//! One-way import of the Stage 1 (`enclave-messages`) history into `enclave-stage2.db`.
//!
//! Stage 1's files are only ever opened for reading. The import runs before `enclave-imagent`
//! starts, takes a watermark of every source file, and returns straight away when nothing changed.

mod db;
mod handles;
mod plan;
mod source;

use std::collections::HashSet;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::de::DeserializeOwned;

use crate::media::{is_available, picture_size, MediaDirs};
use db::{Changes, Extras, ImportDb};
use handles::{ContactBook, SelfHandles};
use plan::{bare_name, build_plan, build_prefs, Aliases, Plan, IMPORT_VERSION};
use source::{
    parse_aliases, read_stage1_file, stage1_stamp, Config, ContactRecord, Pairs, StoreFile, StoredMessage, UiState,
};

const STORE: &str = "store.json";
const CONTACTS: &str = "contacts.json";
const UI_STATE: &str = "ui_state.json";
const DELETED: &str = "deleted_chats.json";
const ALIASES: &str = "cloud_chat_aliases.json";
const CONFIG: &str = "config.json";
const SOURCES: [&str; 6] = [STORE, CONTACTS, UI_STATE, DELETED, ALIASES, CONFIG];

/// Result of one import run.
#[derive(Debug, Default)]
pub struct ImportReport {
    /// Stage 1 has a store in this directory.
    pub found: bool,
    /// Nothing had changed since the previous import.
    pub up_to_date: bool,
    pub changes: Changes,
    pub chats_total: usize,
    pub messages_total: usize,
    /// Entries that could not be decoded, and messages without anything to show.
    pub damaged: usize,
    pub empty: usize,
    /// Problems with the smaller files; the history itself was imported.
    pub warnings: Vec<String>,
    /// The user's own handle, for `--self`.
    pub self_handle: Option<String>,
    pub elapsed: Duration,
}

impl ImportReport {
    /// One line for the log and for `--import-stage1`. Counts only, no names or handles.
    pub fn summary(&self) -> String {
        let ms = self.elapsed.as_millis();
        if !self.found {
            return "no Stage 1 history found".to_owned();
        }
        if self.up_to_date {
            return format!("Stage 1 history already up to date ({ms} ms)");
        }
        let mut line = format!(
            "imported Stage 1 history: {} new conversations, {} new and {} updated messages \
             ({} conversations and {} messages in Stage 1, {ms} ms)",
            self.changes.chats_added,
            self.changes.messages_added,
            self.changes.messages_updated,
            self.chats_total,
            self.messages_total,
        );
        if self.damaged + self.empty > 0 {
            line.push_str(&format!("; skipped {} unreadable and {} empty entries", self.damaged, self.empty));
        }
        line
    }
}

fn watermark(stamps: &[String], env_handle: Option<&str>) -> String {
    format!("{IMPORT_VERSION}|{}|{}", stamps.join("|"), env_handle.unwrap_or_default())
}

/// Read and decode one of the smaller files. A missing or damaged file gives `None`.
fn load_small<T: DeserializeOwned>(dir: &Path, name: &str, stamp: &mut String, warnings: &mut Vec<String>) -> Option<T> {
    load_bytes(dir, name, stamp, warnings).and_then(|bytes| {
        serde_json::from_slice(&bytes)
            .map_err(|e| warnings.push(format!("{name} is not readable ({:?} error); keeping what was known", e.classify())))
            .ok()
    })
}

fn load_bytes(dir: &Path, name: &str, stamp: &mut String, warnings: &mut Vec<String>) -> Option<Vec<u8>> {
    match read_stage1_file(&dir.join(name)) {
        Ok(Some((bytes, s))) => {
            *stamp = s;
            Some(bytes)
        }
        Ok(None) => None,
        Err(e) => {
            warnings.push(e);
            None
        }
    }
}

/// Bring `db_path` up to date with the Stage 1 files in `state_dir`.
///
/// `init_db` must create or upgrade the store at the given path; it runs only when there is
/// something to import. `env_handle` overrides the configured own handle, as in Stage 1.
pub fn import_stage1<F>(state_dir: &Path, db_path: &Path, env_handle: Option<&str>, init_db: F) -> Result<ImportReport, String>
where
    F: FnOnce(&Path) -> Result<(), String>,
{
    let started = Instant::now();
    let mut stamps: Vec<String> = SOURCES.iter().map(|f| stage1_stamp(&state_dir.join(f))).collect();
    let mut report = ImportReport { found: stamps[0] != "-", ..ImportReport::default() };

    if db_path.exists() {
        // An unreadable or older store is handled by `init_db` below.
        if let Ok(db) = ImportDb::open(db_path) {
            report.self_handle = db.self_handle();
            if report.found && db.watermark().as_deref() == Some(watermark(&stamps, env_handle).as_str()) {
                report.up_to_date = true;
                report.elapsed = started.elapsed();
                return Ok(report);
            }
        }
    }
    if !report.found {
        report.elapsed = started.elapsed();
        return Ok(report);
    }

    let Some((mut store_bytes, store_stamp)) = read_stage1_file(&state_dir.join(STORE))? else {
        report.found = false;
        return Ok(report);
    };
    stamps[0] = store_stamp;
    let warnings = &mut report.warnings;
    let contacts: Option<Pairs<ContactRecord>> = load_small(state_dir, CONTACTS, &mut stamps[1], warnings);
    let ui: Option<UiState> = load_small(state_dir, UI_STATE, &mut stamps[2], warnings);
    let deleted: Option<HashSet<String>> = load_small(state_dir, DELETED, &mut stamps[3], warnings);
    let alias_pairs = load_bytes(state_dir, ALIASES, &mut stamps[4], warnings)
        .and_then(|b| parse_aliases(&b).map_err(|_| warnings.push(format!("{ALIASES} is not readable; ignoring it"))).ok());
    let config: Config = load_small(state_dir, CONFIG, &mut stamps[5], warnings).unwrap_or_default();

    let (plan, me, prefs, contact_file, book, deleted) = {
        let store: StoreFile<'_> = serde_json::from_slice(&store_bytes)
            .map_err(|e| format!("{STORE} is not readable (line {}, column {})", e.line(), e.column()))?;
        let me = own_handles(&store, &config, env_handle);
        let aliases = Aliases::new(alias_pairs.unwrap_or_default());
        init_db(db_path)?;
        let contact_file = contacts.is_some();
        let book = match contacts {
            Some(mut c) => {
                let folder = &MediaDirs::in_state_dir(state_dir).avatars;
                for (_, rec) in &mut c.0 {
                    rec.avatar_path = bare_name(rec.avatar_path.as_deref()).filter(|n| is_available(folder, n));
                }
                ContactBook::new(c.0)
            }
            None => known_contacts(db_path)?,
        };
        let mut plan = build_plan(&store, &book, &me, &aliases);
        link_files(&mut plan, &MediaDirs::in_state_dir(state_dir).attachments);
        let prefs = ui.map(|u| build_prefs(u, &aliases));
        let deleted: Option<HashSet<String>> =
            deleted.map(|d| d.iter().map(|id| aliases.resolve(id).to_owned()).collect());
        (plan, me, prefs, contact_file, book, deleted)
    };
    // The file also holds Stage 1's session keys: do not leave them lying around in freed memory.
    store_bytes.fill(0);
    drop(std::hint::black_box(store_bytes));

    let now_unix_s = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()) as i64;
    let extras = Extras {
        contacts: contact_file.then_some(&book),
        prefs: prefs.as_ref(),
        deleted: deleted.as_ref(),
        self_handle: me.primary(),
        watermark: &watermark(&stamps, env_handle),
        now_unix_s,
    };
    report.changes = ImportDb::open(db_path)?.apply(&plan, &extras)?;
    report.chats_total = plan.chats.len();
    report.messages_total = plan.messages.len();
    report.damaged = plan.damaged;
    report.empty = plan.empty;
    if let Some(own) = me.primary() {
        report.self_handle = Some(own.to_owned());
    }
    report.elapsed = started.elapsed();
    Ok(report)
}

/// Keep only links to files that are still in Stage 1's attachment folder, with picture/video sizes.
fn link_files(plan: &mut Plan, folder: &Path) {
    for a in plan.messages.iter_mut().flat_map(|m| &mut m.attachments).filter(|a| !a.local_name.is_empty()) {
        if !is_available(folder, &a.local_name) {
            a.local_name.clear();
        } else if matches!(a.kind, "photo" | "screenshot" | "video") {
            a.size_px = picture_size(folder, &a.local_name).unwrap_or_default();
        }
    }
}

fn known_contacts(db_path: &Path) -> Result<ContactBook, String> {
    let names = ImportDb::open(db_path)?.contact_names()?;
    let records = names.into_iter().map(|(uri, display_name)| {
        (uri.clone(), ContactRecord { uri, display_name, nickname: None, avatar_path: None })
    });
    Ok(ContactBook::new(records.collect()))
}

/// Own handles from the environment and the Stage 1 configuration, or else the most frequent
/// sender of outgoing messages.
fn own_handles(store: &StoreFile<'_>, config: &Config, env_handle: Option<&str>) -> SelfHandles {
    let configured: Vec<String> = env_handle
        .map(str::to_owned)
        .into_iter()
        .chain(config.default_handle.clone())
        .chain(config.confirmed_handles.iter().cloned())
        .chain(config.apple_id_email.clone())
        .collect();
    let me = SelfHandles::new(configured);
    if me.primary().is_some() {
        return me;
    }
    let mut counts: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for (_, raw) in &store.messages {
        if let Ok(m) = serde_json::from_str::<StoredMessage>(raw.get()) {
            if m.is_from_me && !m.sender.trim().is_empty() {
                *counts.entry(m.sender).or_default() += 1;
            }
        }
    }
    SelfHandles::new(counts.into_iter().max_by_key(|(_, n)| *n).map(|(handle, _)| handle))
}

#[cfg(test)]
mod tests;
