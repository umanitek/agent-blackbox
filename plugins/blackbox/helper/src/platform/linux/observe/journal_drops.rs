//! Messages journald dropped from a person's programs (DOM-006 N12.12, LOOP-012 G1.4).
//!
//! A refused agent action leaves a mark in the person's journal, the record the dashboard reads when
//! the hook's spooled note is gone. journald limits how fast one unit may log (`RateLimitBurst`, per
//! the sender's SYSTEM unit) and drops the rest: an agent that floods the journal first gets the real
//! mark dropped with its own lines. journald says so itself, in its own driver message
//! ("Suppressed N messages from UNIT", MESSAGE_ID [`JOURNAL_DROPPED`], `N_DROPPED`), written by
//! journald (`_TRANSPORT=driver`, `_UID=0`: fields no client can set). This watch reads those, from
//! a cursor, and reports each one about a person's unit (`user@UID.service`, `user-UID.slice`, a
//! login session `session-N.scope`) as a `journal-dropped` event: could-not-tell for the marks of that
//! person, never a finding of its own. WHY not the agent's scope: journald names the system unit,
//! and every agent of the person runs under the same one.
//!
//! The first read only sets the place (the newest entry): drops before the helper watched are history.

use std::path::Path;
use std::process::Command;

use serde_json::{json, Value};

use crate::command;

use super::ssh_sessions::JOURNALCTL;

/// journald's "messages were dropped" driver message (systemd `SD_MESSAGE_JOURNAL_DROPPED`).
pub const JOURNAL_DROPPED: &str = "a596d6fe7bfa4994828e72309e95d61e";
/// The event kind the plugin must announce it reads before one is sent (LES-226).
pub const KIND: &str = "journal-dropped";
/// Where logind keeps each session's state (`UID=` names its person).
pub const SESSIONS: &str = "/run/systemd/sessions";
/// The most drop messages one look reads (each names one unit's burst).
const MAX_ENTRIES: &str = "200";
const SMALL: u64 = 16 * 1024;

/// One drop journald reported: how many messages, from which system unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dropped {
    pub dropped: u64,
    pub unit: String,
}

/// The journalctl arguments for the drop messages: on the *first* look only the newest (it sets the
/// place), then every one after *cursor* (all of them while the journal has held none yet).
pub fn args(first: bool, cursor: Option<&str>) -> Vec<String> {
    let mut args: Vec<String> = ["--no-pager", "-o", "json", "-n", if first { "1" } else { MAX_ENTRIES },
                                 &format!("MESSAGE_ID={JOURNAL_DROPPED}"), "_TRANSPORT=driver", "_UID=0"]
        .iter().map(|arg| arg.to_string()).collect();
    if let Some(cursor) = cursor {
        args.push(format!("--after-cursor={cursor}"));
    }
    args
}

/// The drops in `journalctl -o json` *output*, and its last cursor. Only journald's own driver
/// messages count (belt and braces for the query's fields).
pub fn parse(output: &str) -> (Vec<Dropped>, Option<String>) {
    let mut drops = Vec::new();
    let mut cursor = None;
    for line in output.lines() {
        let Ok(entry) = serde_json::from_str::<Value>(line) else { continue };
        cursor = entry["__CURSOR"].as_str().map(str::to_string).or(cursor);
        if entry["_TRANSPORT"].as_str() != Some("driver") || entry["_UID"].as_str() != Some("0")
            || entry["MESSAGE_ID"].as_str() != Some(JOURNAL_DROPPED) {
            continue;
        }
        let message = entry["MESSAGE"].as_str().unwrap_or("");
        let Some(unit) = message.rsplit_once(" messages from ").map(|(_, unit)| unit.trim().to_string()) else { continue };
        let dropped = entry["N_DROPPED"].as_str().and_then(|count| count.parse().ok())
            .or_else(|| message.split_whitespace().nth(1).and_then(|count| count.parse().ok())).unwrap_or(0);
        drops.push(Dropped { dropped, unit });
    }
    (drops, cursor)
}

/// The person a system unit belongs to: `user@UID.service`, `user-UID.slice`, or a login session
/// `session-N.scope` (its logind state file, under *sessions*); None for any other unit.
pub fn uid_of(unit: &str, sessions: &Path) -> Option<u32> {
    if let Some(uid) = unit.strip_prefix("user@").and_then(|rest| rest.strip_suffix(".service")) {
        return uid.parse().ok();
    }
    if let Some(uid) = unit.strip_prefix("user-").and_then(|rest| rest.strip_suffix(".slice")) {
        return uid.parse().ok();
    }
    let id = unit.strip_prefix("session-")?.strip_suffix(".scope")?;
    if id.is_empty() || !id.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return None;
    }
    let bytes = crate::safe_read::read_regular(&sessions.join(id), SMALL)?;
    String::from_utf8_lossy(&bytes).lines().find_map(|line| line.strip_prefix("UID=")).and_then(|uid| uid.trim().parse().ok())
}

/// The events for *drops*: one per drop from a person's unit, at *at*.
pub fn events(drops: &[Dropped], sessions: &Path, at: u64) -> Vec<Value> {
    drops.iter().filter_map(|drop| uid_of(&drop.unit, sessions).map(|uid| json!({"kind": KIND, "ts": at, "dropped": drop.dropped, "uid": uid})))
        .collect()
}

/// The watch: whether the place is set, and the cursor it reads on from (None while the journal has
/// held no drop message).
#[derive(Debug, Default)]
pub struct JournalDrops {
    started: bool,
    cursor: Option<String>,
}

impl JournalDrops {
    /// The `journal-dropped` events since the last look (none on the first: it sets the place). A
    /// journal that can not be read leaves the place where it was.
    pub fn tick(&mut self, at: u64) -> Vec<Value> {
        let first = !self.started;
        let Some(out) = command::output(Command::new(JOURNALCTL).args(args(first, self.cursor.as_deref())), command::TIMEOUT).ok()
            .filter(|out| out.status.success()) else { return vec![] };
        let (drops, cursor) = self.take(&String::from_utf8_lossy(&out.stdout));
        if first || cursor.is_none() && drops.is_empty() {
            return vec![];
        }
        events(&drops, Path::new(SESSIONS), at)
    }

    /// Moves the place past *output* and answers its drops (none on the first look).
    fn take(&mut self, output: &str) -> (Vec<Dropped>, Option<String>) {
        let first = !self.started;
        self.started = true;
        let (drops, cursor) = parse(output);
        if cursor.is_some() {
            self.cursor = cursor.clone();
        }
        (if first { vec![] } else { drops }, cursor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn line(message: &str, dropped: &str, transport: &str, uid: &str) -> String {
        json!({"__CURSOR": "s=1", "MESSAGE": message, "N_DROPPED": dropped, "_TRANSPORT": transport, "_UID": uid,
               "MESSAGE_ID": JOURNAL_DROPPED}).to_string()
    }

    #[test]
    fn journalds_own_drop_messages_are_read_with_their_count_and_unit() {
        let output = [line("Suppressed 9876 messages from user@1000.service", "9876", "driver", "0"),
                      line("Suppressed 5 messages from user@1001.service", "5", "journal", "1000"),   // forged by a person
                      line("Suppressed 7 messages from session-3.scope", "7", "driver", "0")].join("\n");
        let (drops, cursor) = parse(&output);
        assert_eq!(drops, vec![Dropped { dropped: 9876, unit: "user@1000.service".into() },
                               Dropped { dropped: 7, unit: "session-3.scope".into() }]);
        assert_eq!(cursor.as_deref(), Some("s=1"));
    }

    #[test]
    fn a_drop_is_reported_for_the_person_whose_unit_it_names_and_never_for_a_system_service() {
        let dir = std::env::temp_dir().join(format!("bb-sessions-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("3"), "# This is private data. Do not parse.\nUID=1002\nUSER=me\n").unwrap();
        assert_eq!(uid_of("user@1000.service", &dir), Some(1000));
        assert_eq!(uid_of("user-1001.slice", &dir), Some(1001));
        assert_eq!(uid_of("session-3.scope", &dir), Some(1002));
        assert_eq!(uid_of("session-../3.scope", &dir), None, "a session id is a name, never a path");
        assert_eq!(uid_of("nginx.service", &dir), None);
        let events = events(&[Dropped { dropped: 12, unit: "user@1000.service".into() }, Dropped { dropped: 3, unit: "cron.service".into() }], &dir, 99);
        assert_eq!(events, vec![json!({"kind": "journal-dropped", "ts": 99, "dropped": 12, "uid": 1000})]);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_first_look_asks_only_for_the_newest_and_later_ones_read_on_from_the_cursor() {
        let first = args(true, None);
        assert!(first.windows(2).any(|pair| pair == ["-n", "1"]));
        assert!(first.iter().any(|arg| arg == "_TRANSPORT=driver") && first.iter().any(|arg| arg == "_UID=0"));
        assert!(args(false, Some("s=abc")).iter().any(|arg| arg == "--after-cursor=s=abc"));
        assert!(!args(false, None).iter().any(|arg| arg.starts_with("--after-cursor")), "no drop yet: read them all");
    }

    #[test]
    fn a_drop_before_the_first_look_is_history_and_one_after_it_is_read() {
        let mut watch = JournalDrops::default();
        let old = line("Suppressed 50 messages from user@1000.service", "50", "driver", "0");
        assert!(watch.take(&old).0.is_empty(), "the first look only sets the place");
        let (drops, _) = watch.take(&line("Suppressed 8 messages from user@1000.service", "8", "driver", "0"));
        assert_eq!(drops, vec![Dropped { dropped: 8, unit: "user@1000.service".into() }]);
        assert_eq!(watch.cursor.as_deref(), Some("s=1"));
    }
}
