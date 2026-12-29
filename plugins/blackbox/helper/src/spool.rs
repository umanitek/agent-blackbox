//! Security events the plugin has not taken yet, kept on disk until it does (LES-226).
//!
//! WHY: a sandbox refusal is posted once it is read. While the dashboard was stopped the post failed and
//! the batch was dropped: the refusal held, its trace was lost. A [`Spool`] writes each event to a
//! root-only file before anything is posted, so neither the dashboard's absence nor the helper's own end
//! loses one, and hands them out oldest first.
//!
//! It is bounded ([`MAX_EVENTS`], [`MAX_BYTES`]). Past a bound the label that fills it most (`refused`) loses
//! events, the oldest of the program that has the most of them, so a flood pushes out neither another kind's nor
//! another program's; what is dropped is counted per label in an event of its own ([`DROPPED`]) that is delivered like the rest, and logged.
//!
//! Usage:
//! ```text
//! let mut spool = Spool::open(&home.join("refusals.jsonl"));
//! spool.add(vec![json!({"kind": "denied", "path": "/p", "ts": 7})]);
//! let batch = spool.oldest(200);            // post it …
//! spool.taken(batch.len());                 // … and only when it was taken, forget it
//! ```

use std::cmp::Reverse;
use std::collections::{BTreeMap, VecDeque};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::{private_files, safe_read};

/// The most events kept, and the most bytes they take on disk.
pub const MAX_EVENTS: usize = 2_000;
pub const MAX_BYTES: usize = 1024 * 1024;
/// How far a full spool is cut, in tenths of its bounds. WHY below the bound: each cut rewrites the file, and
/// a flood would rewrite it for every event.
const CUT_TO_TENTHS: usize = 9;
/// The largest file read back (a file this helper wrote stays under it).
const MAX_READ: u64 = 4 * MAX_BYTES as u64;
/// The event that says how many of one label were dropped: `{"kind", "ts", "refused": label, "count"}`.
pub const DROPPED: &str = "sandbox_refusals_dropped";
/// The label of an event that names none: a refusal inside a protected item (`denied`).
const PROTECTED: &str = "protected";
/// The label under which lines that could not be read back are counted.
const UNREADABLE: &str = "unreadable";
/// The most labels counted apart (the sandbox profile's kinds are a dozen); more share [`OTHER`].
const MAX_LABELS: usize = 32;
const OTHER: &str = "other";

fn size(event: &Value) -> usize {
    event.to_string().len() + 1   // its line and the line's end
}

fn label(event: &Value) -> &str {
    event["refused"].as_str().unwrap_or(PROTECTED)
}

/// Whether *event* is a refusal itself, which a full spool may drop. A count or a gap is already the summary
/// of what is missing, and there are few of them.
fn is_refusal(event: &Value) -> bool {
    event["count"].is_null() && event["since"].is_null()
}

/// The refusals of one label a full spool may drop: their bytes, and where each program's are, oldest first.
#[derive(Default)]
struct OfLabel<'a> {
    bytes: usize,
    programs: BTreeMap<&'a str, VecDeque<usize>>,
}

impl OfLabel<'_> {
    /// Where the oldest refusal of the program with the most is, no longer counted here; among programs with as
    /// many each, the oldest of them all. WHY by program (BB-404): a few `lsof` runs fill the spool alone, and the
    /// one refused key read before them, of the same label, was the oldest and dropped first.
    fn take_oldest_of_the_fullest(&mut self) -> Option<usize> {
        self.programs.values_mut().max_by_key(|places| (places.len(), Reverse(places.front().copied())))?.pop_front()
    }
}

/// The undelivered events, oldest first, in memory and in the file.
pub struct Spool {
    path: PathBuf,
    events: Vec<Value>,
    bytes: usize,
    /// The last write failed: the file is written whole at the next change.
    stale: bool,
}

impl Spool {
    /// The spool kept at *path*, with what an earlier run of the helper left there. A line that can not be
    /// read back is counted as dropped, never passed over in silence.
    pub fn open(path: &Path) -> Spool {
        let mut spool = Spool { path: path.to_path_buf(), events: Vec::new(), bytes: 0, stale: false };
        if std::fs::symlink_metadata(path).is_err() {
            return spool;
        }
        let mut unreadable = 0;
        match safe_read::read_regular(path, MAX_READ) {
            None => unreadable = 1,
            Some(bytes) => for line in bytes.split(|byte| *byte == b'\n').filter(|line| !line.is_empty()) {
                match serde_json::from_slice::<Value>(line) {
                    Ok(event) if event["kind"].is_string() => spool.push(event),
                    _ => unreadable += 1,
                }
            },
        }
        if unreadable > 0 {
            eprintln!("blackbox-netd: {unreadable} kept refusal record(s) could not be read back");
            spool.count_dropped(UNREADABLE, unreadable, crate::state::now());
            spool.rewrite();
        }
        spool
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    /// The oldest *most* events, still kept.
    pub fn oldest(&self, most: usize) -> Vec<Value> {
        self.events[..most.min(self.events.len())].to_vec()
    }

    /// Keeps *events* after the ones already kept, on disk when this returns. An event that carries a `count`
    /// is added to a waiting one of its kind and label.
    pub fn add(&mut self, events: Vec<Value>) {
        if events.is_empty() {
            return;
        }
        let mut lines = String::new();
        let mut merged = false;
        for event in events {
            if self.merge(&event) {
                merged = true;
                continue;
            }
            lines.push_str(&event.to_string());
            lines.push('\n');
            self.push(event);
        }
        let cut = self.cut();
        if merged || cut || self.stale {
            self.rewrite();
        } else if let Err(error) = self.append(lines.as_bytes()) {
            eprintln!("blackbox-netd: undelivered refusals could not be saved ({error}); kept in memory");
            self.stale = true;
        }
    }

    /// Forgets the oldest *count* events: the plugin took them.
    pub fn taken(&mut self, count: usize) {
        for event in self.events.drain(..count.min(self.events.len())) {
            self.bytes -= size(&event);
        }
        self.rewrite();
    }

    /// Drops the oldest *count* events, counted per label: the plugin refuses them for good.
    pub fn refused(&mut self, count: usize) {
        let gone: Vec<Value> = self.events.drain(..count.min(self.events.len())).collect();
        self.bytes -= gone.iter().map(size).sum::<usize>();
        self.say_dropped(gone, "the plugin can not read them");
        self.rewrite();
    }

    /// Drops every event *keep* says no to, and answers how many of each kind there were.
    pub fn retain(&mut self, keep: impl Fn(&Value) -> bool) -> BTreeMap<String, u64> {
        let mut gone = BTreeMap::new();
        self.events.retain(|event| {
            let kept = keep(event);
            if !kept {
                *gone.entry(event["kind"].as_str().unwrap_or_default().to_string()).or_insert(0) += 1;
            }
            kept
        });
        if !gone.is_empty() {
            self.bytes = self.events.iter().map(size).sum();
            self.rewrite();
        }
        gone
    }

    fn push(&mut self, event: Value) {
        self.bytes += size(&event);
        self.events.push(event);
    }

    /// Adds *event*'s count to the waiting event of the same kind and label; false when there is none.
    fn merge(&mut self, event: &Value) -> bool {
        let Some(more) = event["count"].as_u64() else { return false };
        let Some(held) = self.events.iter_mut().find(|held| held["kind"] == event["kind"] && held["refused"] == event["refused"]
                                                     && held["count"].is_u64()) else { return false };
        self.bytes -= size(held);
        held["count"] = json!(held["count"].as_u64().unwrap_or(0).saturating_add(more));
        held["ts"] = event["ts"].clone();
        self.bytes += size(held);
        true
    }

    /// Brings the spool back under its bounds; whether it dropped anything.
    fn cut(&mut self) -> bool {
        if self.events.len() <= MAX_EVENTS && self.bytes <= MAX_BYTES {
            return false;
        }
        let (most_events, most_bytes) = (MAX_EVENTS * CUT_TO_TENTHS / 10, MAX_BYTES * CUT_TO_TENTHS / 10);
        let mut waiting: BTreeMap<&str, OfLabel> = BTreeMap::new();
        for (at, event) in self.events.iter().enumerate().filter(|(_, event)| is_refusal(event)) {
            let of_label = waiting.entry(label(event)).or_default();
            of_label.bytes += size(event);
            of_label.programs.entry(event["program"].as_str().unwrap_or_default()).or_default().push_back(at);
        }
        let mut gone: Vec<usize> = Vec::new();
        let mut bytes = self.bytes;
        while self.events.len() - gone.len() > most_events || bytes > most_bytes {
            // Always from the label that fills the spool most at that moment, and in it from the program that does.
            let Some(of_label) = waiting.values_mut().max_by_key(|of_label| of_label.bytes) else { break };
            let Some(at) = of_label.take_oldest_of_the_fullest() else { break };
            let freed = size(&self.events[at]);
            bytes -= freed;
            of_label.bytes -= freed;
            gone.push(at);
        }
        gone.sort_unstable();
        let mut dropped = Vec::with_capacity(gone.len());
        let mut at = 0;
        let mut out = gone.iter().peekable();
        for event in std::mem::take(&mut self.events) {
            if out.peek() == Some(&&at) {
                out.next();
                dropped.push(event);
            } else {
                self.events.push(event);
            }
            at += 1;
        }
        self.bytes = bytes;
        self.say_dropped(dropped, "the store for undelivered refusals is full");
        true
    }

    /// Counts *gone* per label, in the spool and in the log.
    fn say_dropped(&mut self, gone: Vec<Value>, why: &str) {
        let mut counts: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        for event in &gone {
            let entry = counts.entry(label(event).to_string()).or_insert((0, 0));
            *entry = (entry.0 + event["count"].as_u64().unwrap_or(1), entry.1.max(event["ts"].as_u64().unwrap_or(0)));
        }
        for (name, (count, ts)) in counts {
            eprintln!("blackbox-netd: {count} {name} sandbox refusal(s) dropped: {why}");
            self.count_dropped(&name, count, ts);
        }
    }

    fn count_dropped(&mut self, name: &str, count: u64, ts: u64) {
        let labels = self.events.iter().filter(|event| event["kind"] == DROPPED).count();
        let known = self.events.iter().any(|event| event["kind"] == DROPPED && event["refused"] == name);
        let name = if labels >= MAX_LABELS && !known { OTHER } else { name };
        let event = json!({"kind": DROPPED, "ts": ts, "refused": name, "count": count});
        if !self.merge(&event) {
            self.push(event);
        }
    }

    fn append(&self, lines: &[u8]) -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new().append(true).create(true).mode(private_files::FILE_MODE)
            .custom_flags(libc::O_NOFOLLOW).open(&self.path)?;
        file.write_all(lines)?;
        file.sync_data()
    }

    /// Writes the whole file again; one that can not be written is logged once and tried at every change.
    fn rewrite(&mut self) {
        let lines: String = self.events.iter().map(|event| format!("{event}\n")).collect();
        let result = private_files::write(&self.path, lines.as_bytes());
        if let (Err(error), false) = (&result, self.stale) {
            eprintln!("blackbox-netd: undelivered refusals could not be saved ({error}); kept in memory");
        }
        self.stale = result.is_err();
    }
}

#[cfg(test)]
mod tests;
