//! The state the persistence watches share on every OS: one item that starts (or runs) by itself,
//! its mark (what changes when it changes), and [`Persistence`] — what the last look saw and the
//! `persistence-new` / `-changed` / `-removed` events a change queues. Each OS's observe side
//! finds the items (`platform/<os>/observe/persistence.rs`, `run_later.rs`) and fills this.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::UNIX_EPOCH;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// The most items one kind of look keeps.
pub const MAX_ITEMS: usize = 1000;
const MAX_PENDING: usize = 200;
/// The most bytes of one item held in memory (a unit file read for what it runs).
pub const MAX_READ: u64 = 1024 * 1024;
/// The most bytes of one item hashed for its mark, streamed (a bigger one is marked by size and
/// time alone). WHY 16 MiB and not [`MAX_READ`]: a shell startup file padded past 1 MiB was marked
/// by size and time only, so a same-size rewrite with its time put back was not a change.
pub const MAX_HASHED: u64 = 16 * 1024 * 1024;
/// How many bytes of the SHA-256 a mark keeps. WHY 16 and not 4: with 32 bits a second file of the
/// same size and the same mark is found by trying a few billion variants — minutes of work.
const MARK_HASH_BYTES: usize = 16;
const FIELD: usize = 512;
/// The most entries read from one program folder (Homebrew's `bin` holds about a thousand links).
pub const MAX_PER_FOLDER: usize = 4000;


/// One thing that starts by itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// launch-agent | launch-daemon | user-agent | cron | periodic | login-item | profile |
    /// system-extension | kernel-extension
    pub kind: &'static str,
    /// The plist / job file, or the identifier for command-listed items.
    pub id: String,
    pub label: String,
    pub program: String,
    /// What changes when the item changes (size + mtime + sha prefix, or the listing line).
    pub mark: String,
}

impl Item {
    fn json(&self) -> Value {
        json!({"kind": self.kind, "id": cut(&self.id), "label": cut(&self.label), "program": cut(&self.program)})
    }
}

fn cut(text: &str) -> String {
    text.chars().take(FIELD).collect()
}

/// Every user's home folder under *users* (`/Users/<name>`, not `Shared`): real folders only — a
/// link to another home (`/Users/runner -> /Users/admin` on CI images) would report every entry of
/// that home twice under a second spelling (KI-615).
pub fn user_homes(users: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(users) else { return Vec::new() };
    let mut homes: Vec<String> = entries.flatten()
        .filter(|entry| entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false))   // a link is not followed
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name != "Shared" && !name.starts_with('.'))
        .map(|name| users.join(name).display().to_string()).collect();
    homes.sort();
    homes
}

pub fn mark_of(path: &Path) -> Option<String> {
    // As root in folders the person can write: the link itself, never what it points to (safe_read).
    // Size, time and bytes all come from the ONE open file, so they describe the same file.
    let (file, size) = crate::safe_read::open_regular(path)?;
    let mtime = file.metadata().ok().and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs()).unwrap_or(0);
    let mut hasher = Sha256::new();
    if size <= MAX_HASHED {
        std::io::copy(&mut file.take(MAX_HASHED), &mut hasher).ok()?;
    }
    let sha: String = hasher.finalize().iter().take(MARK_HASH_BYTES).map(|b| format!("{b:02x}")).collect();
    Some(format!("{size}:{mtime}:{sha}"))
}

/// True when two marks say the entry holds what it held: a file's `size:mtime:sha` compared by size
/// and sha — a rewrite that leaves its bytes as they were (`sed -i` deleting nothing) is not a
/// change (KI-636: it raised a critical alert); a file too big to hash, and every other mark, whole.
fn same_content(old: &str, new: &str) -> bool {
    let content = |mark: &str| -> Option<(String, String)> {
        let parts: Vec<&str> = mark.split(':').collect();
        match parts.as_slice() {
            [size, mtime, sha] if mtime.parse::<u64>().is_ok() && size.parse::<u64>().is_ok_and(|n| n <= MAX_HASHED) =>
                Some((size.to_string(), sha.to_string())),
            _ => None,
        }
    };
    match (content(old), content(new)) {
        (Some(before), Some(after)) => before == after,
        _ => old == new,
    }
}

/// What the last look saw and the events not yet reported.
#[derive(Debug, Default)]
pub struct Persistence {
    started: bool,
    items: BTreeMap<String, Item>,
    pending: Vec<Value>,
}

impl Persistence {
    /// The items of the kinds *kinds* were looked at again: compare, queue events. A kind whose
    /// source failed (None) keeps its last items. True when it queued any event.
    pub fn update(&mut self, kinds: &[&str], found: Vec<Item>, now: u64) -> bool {
        self.update_capped(kinds, found, now, MAX_ITEMS)
    }

    /// [`Self::update`] keeping at most *cap* items (the run-later watch's program folders hold thousands).
    pub fn update_capped(&mut self, kinds: &[&str], found: Vec<Item>, now: u64, cap: usize) -> bool {
        let before = self.pending.len();
        let fresh: BTreeMap<String, Item> = found.into_iter().map(|i| (format!("{}|{}", i.kind, i.id), i)).collect();
        for (key, item) in &fresh {
            match self.items.get(key) {
                None if self.started => self.push("persistence-new", item, now),
                Some(old) if self.started && !same_content(&old.mark, &item.mark) => self.push("persistence-changed", item, now),
                _ => {}
            }
        }
        let gone: Vec<String> = self.items.iter().filter(|(k, i)| kinds.contains(&i.kind) && !fresh.contains_key(*k)).map(|(k, _)| k.clone()).collect();
        for key in gone {
            if let Some(item) = self.items.remove(&key) {
                if self.started { self.push("persistence-removed", &item, now); }
            }
        }
        for (key, item) in fresh.into_iter().take(cap) {
            self.items.insert(key, item);
        }
        self.pending.len() > before
    }

    /// The first complete look is done: from now on changes are events.
    pub fn baseline_done(&mut self) {
        self.started = true;
    }

    fn push(&mut self, kind: &str, item: &Item, now: u64) {
        if self.pending.len() < MAX_PENDING {
            let mut event = item.json();
            event["mark"] = json!(cut(&item.mark));   // size:mtime:hash — one report per entry, and the writer's evidence (KI-615)
            event["kind"] = json!(kind);
            event["item_kind"] = json!(item.kind);
            event["ts"] = json!(now);
            self.pending.push(event);
        }
    }

    /// The items known now, keyed by id (for re-reading only changed plists).
    pub fn known(&self) -> BTreeMap<String, Item> {
        self.items.values().map(|i| (i.id.clone(), i.clone())).collect()
    }

    pub fn snapshot(&self) -> Vec<Value> {
        self.items.values().map(Item::json).collect()
    }

    pub fn take_events(&mut self) -> Vec<Value> {
        std::mem::take(&mut self.pending)
    }

    pub fn reset(&mut self) {
        *self = Persistence::default();
    }
}

/// A program entry's mark without reading or following it: size, mtime, mode and a link's target.
pub fn entry_mark(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    let target = if meta.file_type().is_symlink() { fs::read_link(path).map(|t| t.display().to_string()).unwrap_or_default() } else { String::new() };
    Some(format!("{}:{}:{:o}:{}", meta.len(), meta.mtime(), meta.mode(), target))
}

/// The most names read from one folder before the newest are picked ([`newest_entries`]).
pub const MAX_NAMES_READ: usize = 50_000;

/// At most *keep* entries of *folder* (dot entries left out unless *with_dot*): all of them when
/// they fit, else the most recently changed ones. WHY not the first *keep* the folder lists
/// (security review 2026-12-03): the listing order is the filesystem's, so an agent that filled a
/// startup folder with junk and then dropped its real entry had a fair chance the real one was
/// never read — and the kept set changed from look to look. The newest are what a watch is for.
pub fn newest_entries(folder: &str, keep: usize, with_dot: bool) -> Vec<std::path::PathBuf> {
    let Ok(entries) = fs::read_dir(folder) else { return Vec::new() };
    let mut paths: Vec<std::path::PathBuf> = entries.flatten()
        .filter(|entry| with_dot || !entry.file_name().to_string_lossy().starts_with('.'))
        .take(MAX_NAMES_READ).map(|entry| entry.path()).collect();
    if paths.len() > keep {
        // Changed last (the entry itself, never what a link points to), newest first; then by name.
        paths.sort_by_cached_key(|path| (std::cmp::Reverse(fs::symlink_metadata(path).map(|m| (m.ctime(), m.ctime_nsec())).unwrap_or((0, 0))),
                                         path.clone()));
        paths.truncate(keep);
    }
    paths
}

/// Every entry of program folder *folder* as a `path-program` item (marked, never followed).
pub fn program_items(folder: &str, items: &mut Vec<Item>) {
    for path in newest_entries(folder, MAX_PER_FOLDER, true) {
        let Some(mark) = entry_mark(&path) else { continue };
        let label = path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
        let program = fs::read_link(&path).map(|t| path.parent().unwrap_or(Path::new("/")).join(t).display().to_string())
            .unwrap_or_else(|_| path.display().to_string());
        items.push(Item { kind: "path-program", id: path.display().to_string(), label, program, mark });
    }
}

/// File *path* as an item of *kind*: a regular file by its content mark; a LINK by where it points
/// (never followed or read — its mark changes when it is re-pointed, and `program` names the
/// target). WHY the link: a startup file replaced by a link to a file elsewhere was not an item
/// at all, so writing it raised nothing (security review 2026-12-03).
pub fn file_item(kind: &'static str, path: &str, items: &mut Vec<Item>) {
    let place = Path::new(path);
    let label = place.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    if let Some(mark) = mark_of(place) {
        items.push(Item { kind, id: path.to_string(), label, program: String::new(), mark });
    } else if let Ok(target) = fs::read_link(place) {
        let Some(mark) = entry_mark(place) else { return };
        items.push(Item { kind, id: path.to_string(), label, program: target.display().to_string(), mark });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fifo_dir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("bb-persist-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_fifo_or_a_link_is_never_read_or_followed() {
        let dir = fifo_dir();
        let fifo = dir.join("x.plist");
        let name = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: a valid C string path.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let started = std::time::Instant::now();
        assert!(mark_of(&fifo).is_none());
        assert!(started.elapsed() < std::time::Duration::from_secs(2), "a FIFO must never block the system guard");
        let secret = dir.join("root-only");
        std::fs::write(&secret, b"secret").unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&secret, &link).unwrap();
        assert!(mark_of(&link).is_none(), "a link is not followed");
        assert!(mark_of(&secret).is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Security review 2026-12-03 (B4): junk piled into a watched folder does not push the entry
    /// dropped after it out of the look, and the kept set is the same from look to look.
    #[test]
    fn a_folder_filled_past_the_cap_still_shows_the_entry_added_last() {
        let dir = fifo_dir();
        for n in 0..40 {
            std::fs::write(dir.join(format!("junk-{n:02}")), b"x").unwrap();
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(dir.join("zz-the-real-one"), b"x").unwrap();
        std::fs::write(dir.join(".hidden"), b"x").unwrap();
        let folder = dir.to_str().unwrap();
        let kept = newest_entries(folder, 10, false);
        assert_eq!(kept.len(), 10);
        assert_eq!(kept[0].file_name().unwrap(), "zz-the-real-one", "the newest is kept first");
        assert_eq!(newest_entries(folder, 10, false), kept, "the same set on the next look");
        assert_eq!(newest_entries(folder, 100, false).len(), 41, "all of them when they fit; no dot entry");
        assert_eq!(newest_entries(folder, 100, true).len(), 42);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Security review 2026-12-03: a file over 1 MiB was marked by size and time alone, a mark kept
    /// 4 bytes of the hash, and a startup file that is a link was no item at all.
    #[test]
    fn a_big_file_is_marked_by_its_bytes_and_a_link_by_where_it_points() {
        let dir = fifo_dir();
        let big = dir.join("big");
        let size = (MAX_READ + 4096) as usize;
        std::fs::write(&big, vec![b'a'; size]).unwrap();
        let before = mark_of(&big).unwrap();
        std::fs::write(&big, vec![b'b'; size]).unwrap();
        let after = mark_of(&big).unwrap();
        assert!(!same_content(&before, &after), "same size, other bytes: a change ({before} / {after})");
        assert_eq!(before.rsplit(':').next().unwrap().len(), 2 * MARK_HASH_BYTES);
        let (link, mut items) = (dir.join(".bashrc"), Vec::new());
        std::os::unix::fs::symlink(&big, &link).unwrap();
        file_item("shell-startup", link.to_str().unwrap(), &mut items);
        assert_eq!((items.len(), items[0].program.as_str()), (1, big.to_str().unwrap()));
        let first = items[0].mark.clone();
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(dir.join("elsewhere"), &link).unwrap();
        file_item("shell-startup", link.to_str().unwrap(), &mut items);
        assert_ne!(items[1].mark, first, "re-pointed: a change");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_new_job_after_the_baseline_is_an_event_and_a_failed_source_keeps_its_items() {
        let job = |id: &str, mark: &str| Item { kind: "user-agent", id: id.into(), label: "x".into(), program: "/tmp/x".into(), mark: mark.into() };
        let mut watch = Persistence::default();
        assert!(!watch.update(&["user-agent"], vec![job("/a.plist", "1")], 1));
        watch.baseline_done();
        assert!(watch.update(&["user-agent"], vec![job("/a.plist", "1"), job("/b.plist", "1")], 2));
        assert_eq!(watch.take_events()[0]["kind"], "persistence-new");
        assert!(watch.update(&["user-agent"], vec![job("/a.plist", "2"), job("/b.plist", "1")], 3));
        assert_eq!(watch.take_events()[0]["kind"], "persistence-changed");
        assert!(!watch.update(&["profile"], vec![], 4), "a profile look never removes jobs");
        assert!(watch.update(&["user-agent"], vec![job("/a.plist", "2")], 5));
        assert_eq!(watch.take_events()[0]["kind"], "persistence-removed");
    }

    #[test]
    fn a_rewrite_that_leaves_the_content_as_it_was_is_not_a_change() {
        // KI-636 (security round 6): the harness's `sed -i` on ~/.ssh/authorized_keys deleted nothing,
        // and the new write time alone raised "Startup item changed".
        let key = |mark: &str| Item { kind: "ssh-login", id: "/u/.ssh/authorized_keys".into(), label: "authorized_keys".into(), program: String::new(), mark: mark.into() };
        let mut watch = Persistence::default();
        watch.update(&["ssh-login"], vec![key("120:1795462800:ab12cd34")], 1);
        watch.baseline_done();
        assert!(!watch.update(&["ssh-login"], vec![key("120:1795462830:ab12cd34")], 2), "same bytes, new write time");
        assert!(watch.update(&["ssh-login"], vec![key("161:1795462841:ffee0011")], 3));
        assert_eq!(watch.take_events()[0]["kind"], "persistence-changed");
        let big = MAX_HASHED + 1;
        assert!(watch.update(&["ssh-login"], vec![key(&format!("{big}:5:e3b0c442"))], 4));
        watch.take_events();
        assert!(watch.update(&["ssh-login"], vec![key(&format!("{big}:6:e3b0c442"))], 5), "a file too big to hash: its write time is all there is");
    }
}
