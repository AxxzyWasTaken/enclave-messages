//! Message clustering and date/time divider engine matching Apple Messages rules.
//!
//! - Inserts a centered `DateDivider` before the first message, whenever the gap between
//!   consecutive messages exceeds **15 minutes** (`900s`), or whenever the calendar day changes.
//! - Clusters consecutive messages from the same sender when the gap is `<= 2 minutes` (`120s`),
//!   neither message is unsent, no divider sits between them, and the following message is not a
//!   threaded inline reply (`reply_to_guid.is_none()`).
//! - Marks `show_sender_label` on `First`/`Solo` incoming messages in group chats, and
//!   `show_avatar` on `Last`/`Solo` incoming messages in group chats.
//! - Appends `TimelineRow::TypingIndicator` when peers are actively typing.

use std::time::{SystemTime, UNIX_EPOCH};

use messages_types::{ChatSummary, ClusterPos, MessageItem, TimelineRow};

/// Gap threshold (`15 minutes`) above which a centered Date/Time divider is inserted.
pub const DATE_DIVIDER_GAP_NS: u64 = 15 * 60 * 1_000_000_000;

/// Maximum gap (`2 minutes`) between consecutive messages from the same sender to cluster them.
pub const CLUSTER_GAP_NS: u64 = 2 * 60 * 1_000_000_000;

/// Intra-cluster vertical gap between tightly stacked bubbles (`First -> Middle -> Last`).
pub const INTRA_CLUSTER_GAP_PT: f32 = 2.0;

/// Inter-sender vertical gap after a `Solo` or `Last` bubble.
pub const INTER_CLUSTER_GAP_PT: f32 = 12.0;

/// Build flattened [`TimelineRow`]s for `messages` using the current wall-clock time as reference.
pub fn build_timeline_rows(
    chat: Option<&ChatSummary>,
    messages: &[MessageItem],
    active_typers: &[String],
) -> Vec<TimelineRow> {
    let now_unix_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_798_062_120);
    build_timeline_rows_at(chat, messages, active_typers, now_unix_s)
}

/// Deterministic variant of [`build_timeline_rows`] anchored at `now_unix_s` (for tests & QA).
pub fn build_timeline_rows_at(
    chat: Option<&ChatSummary>,
    messages: &[MessageItem],
    active_typers: &[String],
    now_unix_s: u64,
) -> Vec<TimelineRow> {
    let is_group = chat.is_some_and(|c| c.is_group);
    let n = messages.len();
    let mut rows = Vec::with_capacity(n + n / 4 + 2);

    // Precompute which indices have a DateDivider inserted immediately before them.
    let mut has_divider_before = vec![false; n];
    for i in 0..n {
        if i == 0 {
            has_divider_before[i] = messages[i].timestamp_ns.is_some();
        } else {
            has_divider_before[i] = needs_date_divider(
                messages[i - 1].timestamp_ns,
                messages[i].timestamp_ns,
            );
        }
    }

    for i in 0..n {
        let msg = &messages[i];
        if has_divider_before[i] {
            if let Some(ts_ns) = msg.timestamp_ns {
                let (label_bold, label_time) = format_divider_labels(ts_ns, now_unix_s);
                rows.push(TimelineRow::DateDivider {
                    label_bold,
                    label_time,
                });
            }
        }

        let prev_linked = i > 0
            && !has_divider_before[i]
            && same_cluster(&messages[i - 1], msg);
        let next_linked = i + 1 < n
            && !has_divider_before[i + 1]
            && same_cluster(msg, &messages[i + 1]);

        let cluster = match (prev_linked, next_linked) {
            (false, false) => ClusterPos::Solo,
            (false, true) => ClusterPos::First,
            (true, true) => ClusterPos::Middle,
            (true, false) => ClusterPos::Last,
        };

        let show_sender_label = is_group
            && !msg.is_from_me
            && !msg.unsent
            && matches!(cluster, ClusterPos::Solo | ClusterPos::First);

        let show_avatar = is_group
            && !msg.is_from_me
            && !msg.unsent
            && matches!(cluster, ClusterPos::Solo | ClusterPos::Last);

        rows.push(TimelineRow::Message {
            item: msg.clone(),
            cluster,
            show_sender_label,
            show_avatar,
        });
    }

    if !active_typers.is_empty() {
        rows.push(TimelineRow::TypingIndicator {
            senders: active_typers.to_vec(),
        });
    }

    rows
}

/// Returns `true` when two adjacent messages belong to the same tight visual bubble cluster.
pub fn same_cluster(prev: &MessageItem, curr: &MessageItem) -> bool {
    if prev.unsent || curr.unsent {
        return false;
    }
    if curr.reply_to_guid.is_some() {
        return false;
    }
    if prev.is_from_me != curr.is_from_me {
        return false;
    }
    if !prev.sender.eq_ignore_ascii_case(&curr.sender) {
        return false;
    }
    match (prev.timestamp_ns, curr.timestamp_ns) {
        (Some(a), Some(b)) => b.abs_diff(a) <= CLUSTER_GAP_NS,
        // If timestamps are absent on either message, keep conservative clustering within same sender.
        _ => true,
    }
}

/// Returns `true` if a centered date/time divider should separate `prev_ns` and `curr_ns`.
pub fn needs_date_divider(prev_ns: Option<u64>, curr_ns: Option<u64>) -> bool {
    let (Some(a), Some(b)) = (prev_ns, curr_ns) else {
        return false;
    };
    if b.abs_diff(a) > DATE_DIVIDER_GAP_NS {
        return true;
    }
    let day_a = (a / 1_000_000_000) / 86_400;
    let day_b = (b / 1_000_000_000) / 86_400;
    day_a != day_b
}

/// Vertical spacing below a message bubble based on its [`ClusterPos`].
pub fn vertical_gap_after_cluster(cluster: ClusterPos) -> f32 {
    match cluster {
        ClusterPos::First | ClusterPos::Middle => INTRA_CLUSTER_GAP_PT,
        ClusterPos::Solo | ClusterPos::Last => INTER_CLUSTER_GAP_PT,
    }
}

/// Format a centered Apple Messages divider into `(bold_date_part, regular_time_part)`,
/// e.g. `("Today", "10:42 PM")`, `("Yesterday", "9:15 AM")`, or `("Mon, Dec 21", "8:05 PM")`.
pub fn format_divider_labels(ts_ns: u64, now_unix_s: u64) -> (String, String) {
    let ts_s = ts_ns / 1_000_000_000;
    let ts_day = ts_s / 86_400;
    let now_day = now_unix_s / 86_400;
    let time_str = format_clock_time(ts_s);

    let date_str = if ts_day == now_day {
        "Today".to_owned()
    } else if now_day == ts_day + 1 {
        "Yesterday".to_owned()
    } else {
        let (_year, month, day, weekday) = civil_from_days(ts_day as i64);
        const WD: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
        const MON: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        let wd = WD[weekday as usize % 7];
        let mon = MON[(month.saturating_sub(1) as usize).min(11)];
        format!("{wd}, {mon} {day}")
    };

    (date_str, time_str)
}

/// Format a Unix timestamp in seconds into 12-hour clock time (`"10:42 PM"`).
pub fn format_clock_time(unix_s: u64) -> String {
    let secs_of_day = unix_s % 86_400;
    let hour24 = (secs_of_day / 3600) as u32;
    let minute = ((secs_of_day % 3600) / 60) as u32;
    let (hour12, suffix) = match hour24 {
        0 => (12, "AM"),
        1..=11 => (hour24, "AM"),
        12 => (12, "PM"),
        _ => (hour24 - 12, "PM"),
    };
    format!("{hour12}:{minute:02} {suffix}")
}

/// Howard Hinnant's civil-from-days algorithm (UTC days since 1970-01-01).
/// Returns `(year, month 1..=12, day 1..=31, weekday where 0=Thu..6=Wed)`.
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    let weekday = days_since_epoch.rem_euclid(7) as u32;
    (year, m as u32, d as u32, weekday)
}

#[cfg(test)]
mod tests {
    use super::*;
    use messages_types::{DeliveryStatus, EncryptionTier};

    fn dummy_msg(guid: &str, sender: &str, is_from_me: bool, ts_s: u64) -> MessageItem {
        MessageItem {
            guid: guid.to_owned(),
            chat_id: "chat".to_owned(),
            sender: sender.to_owned(),
            is_from_me,
            text: Some(guid.to_owned()),
            subject: None,
            rich_runs: Vec::new(),
            timestamp_ns: Some(ts_s * 1_000_000_000),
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
        }
    }

    fn group_chat() -> ChatSummary {
        ChatSummary {
            id: "group:test".to_owned(),
            display_title: "Kernel Team".to_owned(),
            participants: vec!["a".into(), "b".into(), "c".into()],
            is_group: true,
            group_id: Some("group:test".into()),
            group_version: 1,
            group_photo_path: None,
            last_message_ns: None,
            last_preview: String::new(),
            unread_count: 0,
            encryption: EncryptionTier::Pq3Tetra,
            peer_devices: Vec::new(),
        }
    }

    #[test]
    fn clusters_within_two_minutes_and_splits_at_fifteen_minute_divider() {
        let base = 1_798_060_000u64;
        let msgs = vec![
            dummy_msg("m1", "alice", false, base),
            dummy_msg("m2", "alice", false, base + 40),
            dummy_msg("m3", "alice", false, base + 90),
            // Gap of 150s (> 120s) breaks cluster, but < 900s so no divider.
            dummy_msg("m4", "alice", false, base + 240),
            // Gap of 1000s (> 900s) inserts DateDivider.
            dummy_msg("m5", "me", true, base + 1240),
        ];

        let chat = group_chat();
        let rows = build_timeline_rows_at(Some(&chat), &msgs, &["bob".to_owned()], base + 1300);

        // Expect: Divider, m1(First), m2(Middle), m3(Last), m4(Solo), Divider, m5(Solo), TypingIndicator
        assert_eq!(rows.len(), 8);
        assert!(matches!(rows[0], TimelineRow::DateDivider { .. }));
        match &rows[1] {
            TimelineRow::Message { cluster, show_sender_label, show_avatar, .. } => {
                assert_eq!(*cluster, ClusterPos::First);
                assert!(*show_sender_label);
                assert!(!*show_avatar);
            }
            other => panic!("expected message at 1, got {other:?}"),
        }
        match &rows[2] {
            TimelineRow::Message { cluster, show_sender_label, show_avatar, .. } => {
                assert_eq!(*cluster, ClusterPos::Middle);
                assert!(!*show_sender_label);
                assert!(!*show_avatar);
            }
            other => panic!("expected message at 2, got {other:?}"),
        }
        match &rows[3] {
            TimelineRow::Message { cluster, show_sender_label, show_avatar, .. } => {
                assert_eq!(*cluster, ClusterPos::Last);
                assert!(!*show_sender_label);
                assert!(*show_avatar);
            }
            other => panic!("expected message at 3, got {other:?}"),
        }
        match &rows[4] {
            TimelineRow::Message { cluster, show_sender_label, show_avatar, .. } => {
                assert_eq!(*cluster, ClusterPos::Solo);
                assert!(*show_sender_label);
                assert!(*show_avatar);
            }
            other => panic!("expected message at 4, got {other:?}"),
        }
        assert!(matches!(rows[5], TimelineRow::DateDivider { .. }));
        match &rows[6] {
            TimelineRow::Message { cluster, show_sender_label, show_avatar, .. } => {
                assert_eq!(*cluster, ClusterPos::Solo);
                assert!(!*show_sender_label);
                assert!(!*show_avatar);
            }
            other => panic!("expected message at 6, got {other:?}"),
        }
        assert!(matches!(rows[7], TimelineRow::TypingIndicator { .. }));
    }

    #[test]
    fn unsent_and_replies_never_merge_into_cluster() {
        let base = 1_798_060_000u64;
        let m1 = dummy_msg("m1", "alice", false, base);
        let mut m2 = dummy_msg("m2", "alice", false, base + 10);
        m2.unsent = true;
        let m3 = dummy_msg("m3", "alice", false, base + 20);
        let mut m4 = dummy_msg("m4", "alice", false, base + 30);
        m4.reply_to_guid = Some("m1".to_owned());

        let rows = build_timeline_rows_at(None, &[m1, m2, m3, m4], &[], base + 60);
        let clusters: Vec<ClusterPos> = rows
            .iter()
            .filter_map(|r| match r {
                TimelineRow::Message { cluster, .. } => Some(*cluster),
                _ => None,
            })
            .collect();
        assert_eq!(
            clusters,
            vec![ClusterPos::Solo, ClusterPos::Solo, ClusterPos::Solo, ClusterPos::Solo]
        );
    }

    #[test]
    fn divider_formats_today_yesterday_and_date() {
        // 2026-12-23 22:42:00 UTC
        let day_now = 20_810u64 * 86_400 + 22 * 3600 + 42 * 60;
        let (d0, t0) = format_divider_labels(day_now * 1_000_000_000, day_now);
        assert_eq!(d0, "Today");
        assert_eq!(t0, "10:42 PM");

        let yest = day_now - 86_400;
        let (d1, _) = format_divider_labels(yest * 1_000_000_000, day_now);
        assert_eq!(d1, "Yesterday");

        let older = day_now - 3 * 86_400;
        let (d2, _) = format_divider_labels(older * 1_000_000_000, day_now);
        assert!(d2.contains(','), "expected weekday, month day format, got {d2}");
    }
}
