//! The login records (`utmp`, `wtmp`, `btmp`) as Linux's C library writes them: fixed-size records,
//! read from bytes here (the platform reads the files). Pure, so it is tested anywhere.
//!
//! The record's shape depends on the machine ([`Layout`], [`NATIVE`]): x86_64 (and 32-bit systems)
//! keep 384-byte records with a 32-bit login time at byte 340; aarch64 and the other 64-bit systems
//! write 400-byte records with a 64-bit time at byte 344. WHY (live round 3, 2026-12-10): read with
//! the 384-byte shape on an aarch64 Ubuntu 24.04, every record after the first was misaligned:
//! failed logins came out as one "local" source dated 2031, and logins were lost.
//!
//! Failed logins (`btmp`) are reported per SOURCE only, as counts: the name typed at a failed
//! login is sometimes the person's password typed into the wrong field, so it is never reported.

use std::collections::BTreeMap;

use serde_json::{json, Value};

use super::answer::plain;

/// Where a record's login time is and how big a record is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    pub size: usize,
    pub time_at: usize,
    /// The time is 64-bit (else 32-bit).
    pub wide_time: bool,
}

/// x86_64 (glibc keeps 32-bit times there for compatibility) and 32-bit systems.
pub const NARROW: Layout = Layout { size: 384, time_at: 340, wide_time: false };
/// aarch64 and the other 64-bit systems.
pub const WIDE: Layout = Layout { size: 400, time_at: 344, wide_time: true };
/// This machine's layout.
#[cfg(any(target_arch = "x86_64", not(target_pointer_width = "64")))]
pub const NATIVE: Layout = NARROW;
#[cfg(all(target_pointer_width = "64", not(target_arch = "x86_64")))]
pub const NATIVE: Layout = WIDE;
/// One record's size on this machine.
pub const RECORD: usize = NATIVE.size;
pub const LOGIN_PROCESS: i16 = 6;
pub const USER_PROCESS: i16 = 7;
/// The most records read from the end of a file.
pub const MAX_RECORDS: usize = 20_000;
/// The most failed-login sources listed.
pub const MAX_SOURCES: usize = 200;

/// One login record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Login {
    pub kind: i16,
    pub pid: i32,
    pub line: String,
    pub user: String,
    pub host: String,
    pub at: u64,
}

fn text(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    plain(&String::from_utf8_lossy(&bytes[..end]), 256)
}

fn i16_at(bytes: &[u8], at: usize) -> i16 {
    i16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn i32_at(bytes: &[u8], at: usize) -> i32 {
    i32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// Every whole record in *bytes* (this machine's [`NATIVE`] layout; a trailing partial record is
/// ignored), at most the LAST [`MAX_RECORDS`].
pub fn parse(bytes: &[u8]) -> Vec<Login> {
    parse_as(bytes, NATIVE)
}

/// [`parse`] with the records in *layout*.
pub fn parse_as(bytes: &[u8], layout: Layout) -> Vec<Login> {
    let whole = bytes.len() / layout.size;
    let skip = whole.saturating_sub(MAX_RECORDS);
    bytes.chunks_exact(layout.size).skip(skip).map(|record| Login {
        kind: i16_at(record, 0),
        pid: i32_at(record, 4),
        line: text(&record[8..40]),
        user: text(&record[44..76]),
        host: text(&record[76..332]),
        at: if layout.wide_time {
            u64::try_from(i64::from_le_bytes(record[layout.time_at..layout.time_at + 8].try_into().unwrap_or([0; 8]))).unwrap_or(0)
        } else {
            u64::try_from(i32_at(record, layout.time_at)).unwrap_or(0)
        },
    }).collect()
}

/// A logged-in session as an item (`kind` "current" or "recent").
pub fn login_item(login: &Login, kind: &str) -> Value {
    json!({"kind": kind, "user": login.user, "line": login.line, "host": login.host, "at": login.at, "pid": login.pid})
}

/// The newest *most* user logins of a `wtmp`, newest first, at *since* or later (0: any time).
pub fn recent(records: &[Login], most: usize) -> Vec<Value> {
    records.iter().rev().filter(|login| login.kind == USER_PROCESS && !login.user.is_empty()).take(most)
        .map(|login| login_item(login, "recent")).collect()
}

/// Failed logins (a `btmp`) at *since* or later, counted per source: `{kind: "failed", source,
/// count, last_at, accounts}` (accounts = how many different names were tried, never the names),
/// the busiest first, at most [`MAX_SOURCES`].
pub fn failed_by_source(records: &[Login], since: u64) -> Vec<Value> {
    let mut by_source: BTreeMap<String, (u64, u64, std::collections::BTreeSet<String>)> = BTreeMap::new();
    for login in records.iter().filter(|login| login.at >= since) {
        let source = if login.host.is_empty() { "local".to_string() } else { login.host.clone() };
        let entry = by_source.entry(source).or_default();
        entry.0 += 1;
        entry.1 = entry.1.max(login.at);
        entry.2.insert(login.user.clone());
    }
    let mut rows: Vec<(String, u64, u64, usize)> = by_source.into_iter().map(|(source, (count, last, names))| (source, count, last, names.len())).collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    rows.into_iter().take(MAX_SOURCES)
        .map(|(source, count, last_at, accounts)| json!({"kind": "failed", "source": source, "count": count, "last_at": last_at, "accounts": accounts}))
        .collect()
}

#[cfg(test)]
pub fn record(kind: i16, pid: i32, line: &str, user: &str, host: &str, at: i32) -> Vec<u8> {
    record_as(NATIVE, kind, pid, line, user, host, at)
}

#[cfg(test)]
pub fn record_as(layout: Layout, kind: i16, pid: i32, line: &str, user: &str, host: &str, at: i32) -> Vec<u8> {
    let mut bytes = vec![0u8; layout.size];
    bytes[0..2].copy_from_slice(&kind.to_le_bytes());
    bytes[4..8].copy_from_slice(&pid.to_le_bytes());
    bytes[8..8 + line.len()].copy_from_slice(line.as_bytes());
    bytes[44..44 + user.len()].copy_from_slice(user.as_bytes());
    bytes[76..76 + host.len()].copy_from_slice(host.as_bytes());
    if layout.wide_time {
        bytes[layout.time_at..layout.time_at + 8].copy_from_slice(&i64::from(at).to_le_bytes());
    } else {
        bytes[layout.time_at..layout.time_at + 4].copy_from_slice(&at.to_le_bytes());
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_read_back_and_a_partial_tail_is_ignored() {
        let mut bytes = record(USER_PROCESS, 812, "pts/0", "ops", "10.0.0.2", 1_700_000_000);
        bytes.extend(record(8, 812, "pts/0", "", "", 1_700_000_100));
        bytes.extend([1, 2, 3]);
        let logins = parse(&bytes);
        assert_eq!(logins.len(), 2);
        assert_eq!((logins[0].user.as_str(), logins[0].host.as_str(), logins[0].line.as_str(), logins[0].at, logins[0].pid),
                   ("ops", "10.0.0.2", "pts/0", 1_700_000_000, 812));
        let recent = recent(&logins, 50);
        assert_eq!(recent.len(), 1, "only user logins");
        assert_eq!(recent[0]["kind"], json!("recent"));
    }

    /// Live round 3: an aarch64 Ubuntu 24.04's btmp (400-byte records, 64-bit time at 344) read as
    /// 384-byte records gave one "local" source dated 2031. Both shapes read back exactly.
    #[test]
    fn both_record_shapes_read_back_every_record_with_its_time() {
        for layout in [NARROW, WIDE] {
            let mut bytes = Vec::new();
            for (user, host, at) in [("root", "198.51.100.7", 1_796_909_855), ("admin", "203.0.113.9", 1_796_909_900), ("x", "198.51.100.7", 1_796_910_000)] {
                bytes.extend(record_as(layout, LOGIN_PROCESS, 900, "ssh:notty", user, host, at));
            }
            let logins = parse_as(&bytes, layout);
            assert_eq!(logins.len(), 3, "{layout:?}");
            let rows = failed_by_source(&logins, 0);
            assert_eq!(rows[0], json!({"kind": "failed", "source": "198.51.100.7", "count": 2, "last_at": 1_796_910_000, "accounts": 2}), "{layout:?}");
            assert_eq!(rows[1]["source"], json!("203.0.113.9"), "{layout:?}");
        }
    }

    /// The machine's own layout: aarch64 writes the wide one (seen on Ubuntu 24.04, glibc 2.39).
    #[test]
    fn this_machine_reads_the_shape_its_c_library_writes() {
        let expected = if cfg!(target_arch = "x86_64") || cfg!(not(target_pointer_width = "64")) { NARROW } else { WIDE };
        assert_eq!(NATIVE, expected);
        assert_eq!(RECORD, expected.size);
    }

    #[test]
    fn failed_logins_are_counts_per_source_and_never_the_names_tried() {
        let mut bytes = Vec::new();
        for (user, host, at) in [("root", "198.51.100.7", 100), ("MyS3cretPass!", "198.51.100.7", 200), ("admin", "203.0.113.9", 150),
                                 ("root", "198.51.100.7", 10)] {
            bytes.extend(record(LOGIN_PROCESS, 1, "ssh:notty", user, host, at));
        }
        let rows = failed_by_source(&parse(&bytes), 50);
        assert_eq!(rows[0], json!({"kind": "failed", "source": "198.51.100.7", "count": 2, "last_at": 200, "accounts": 2}));
        assert_eq!(rows[1]["source"], json!("203.0.113.9"));
        assert!(!serde_json::to_string(&rows).unwrap().contains("MyS3cret"), "a name typed at a failed login is never reported");
    }
}
