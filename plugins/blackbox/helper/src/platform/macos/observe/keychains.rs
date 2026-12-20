//! The person's keychains, watched for being REPLACED (observing only; what the macOS agent sandbox
//! leaves to this watch, private security finding (2026-12-14)).
//!
//! An agent inside the sandbox can replace an existing keychain the way saving does (its own
//! `<keychain>.sb-…` renamed onto it): Seatbelt sees the same operations as the person's own tool. A save
//! keeps the keychain's IDENTITY and a replacement does not: every keychain database carries one DbBlob
//! (CommonBlob magic `fa de 07 11`, version, start of its encrypted part, total length, then a 16-byte
//! random signature made when the keychain was created). Measured on macOS 27.2.1 (2026-12-14, temporary
//! home): the signature stays the same across item saves and a password change, and differs between two
//! keychains made with the same password. The item key blobs that follow it in a used keychain have a
//! larger start (760 against 120), so the DbBlob is the blob with the smallest start.
//!
//! Each keychain in `~/Library/Keychains` (top level, regular files) is an item of kind [`KIND`] whose mark
//! is that signature (or [`NO_IDENTITY`] for a file with none): a changed mark is `persistence-changed`, a
//! keychain replaced, graded high by the plugin; a new one is `persistence-new`. The file is read only to
//! find the blob (bounded, [`MAX_KEYCHAIN_BYTES`]), never kept or sent.
//!
//! What it does NOT see (stated; decided by the PM 2026-12-14): the signature is not secret. An agent can read
//! the person's keychain, copy its 16-byte signature into the DbBlob of a keychain of its own and rename that
//! onto the person's: the mark is unchanged, so that replacement raises nothing. The 16-byte mark is kept
//! anyway, because a stronger mark (the encrypted part, the salt) changes on a password change and would raise
//! a false HIGH. The hook rule refusing an agent's rm / mv / cp / ln of `~/Library/Keychains/*` is the layer that
//! sees the command itself.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use std::os::unix::fs::MetadataExt;

use super::persistence::Item;

pub const KIND: &str = "keychain";
pub const KEYCHAINS: &str = "Library/Keychains";
/// The most of a keychain read to find its DbBlob (a person's login keychain is a few MiB at most).
pub const MAX_KEYCHAIN_BYTES: u64 = 64 * 1024 * 1024;
/// The mark of a keychain file in which no DbBlob was found (garbage put in its place is a change too).
pub const NO_IDENTITY: &str = "no-keychain-identity";
/// The most keychains looked at per home.
pub const MAX_KEYCHAINS: usize = 64;
const BLOB_MAGIC: [u8; 4] = [0xfa, 0xde, 0x07, 0x11];

fn word(bytes: &[u8], at: usize) -> Option<u32> {
    bytes.get(at..at + 4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

/// The keychain's random signature, as hex: the 16 bytes after the header of the blob with the smallest
/// start of its encrypted part (the DbBlob). None when no well-formed blob is found.
pub fn identity(bytes: &[u8]) -> Option<String> {
    let mut best: Option<(u32, usize)> = None;
    let mut from = 0;
    while let Some(found) = bytes[from..].windows(4).position(|w| w == BLOB_MAGIC) {
        let at = from + found;
        from = at + 1;
        let (Some(start), Some(total)) = (word(bytes, at + 8), word(bytes, at + 12)) else { break };
        if start < 32 || start >= total || at + total as usize > bytes.len() { continue; }
        if best.map_or(true, |(smallest, _)| start < smallest) { best = Some((start, at)); }
    }
    let (_, at) = best?;
    Some(bytes[at + 16..at + 32].iter().map(|b| format!("{b:02x}")).collect())
}

/// Each keychain's identity, by path, with the file's stamp it was read at: the file is read again only when
/// the stamp changes (the folders are looked at every few seconds; saves are rare). WHY inode and ctime in
/// the stamp: an agent can give a replacement the same size and copy the mtime (`touch -r`), but a rename
/// brings a new inode and no user can set the ctime.
static SEEN: OnceLock<Mutex<HashMap<String, (String, String)>>> = OnceLock::new();

fn stamp(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    Some(format!("{}:{}:{}.{}:{}.{}", meta.ino(), meta.len(), meta.mtime(), meta.mtime_nsec(), meta.ctime(), meta.ctime_nsec()))
}

fn mark_of(path: &Path) -> Option<String> {
    let entry = stamp(path)?;
    let key = path.display().to_string();
    let seen = SEEN.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some((was, mark)) = seen.lock().ok()?.get(&key) {
        if *was == entry { return Some(mark.clone()); }
    }
    let bytes = crate::safe_read::read_regular(path, MAX_KEYCHAIN_BYTES)?;
    let mark = identity(&bytes).map(|sig| format!("signature:{sig}")).unwrap_or_else(|| NO_IDENTITY.to_string());
    if let Ok(mut seen) = seen.lock() {
        if seen.len() > 4 * MAX_KEYCHAINS { seen.clear(); }
        seen.insert(key, (entry, mark.clone()));
    }
    Some(mark)
}

/// Every keychain file in each home's keychains folder, marked by its identity.
pub fn items(homes: &[String]) -> Vec<Item> {
    let mut items = Vec::new();
    for home in homes {
        let folder = Path::new(home).join(KEYCHAINS);
        let Ok(entries) = fs::read_dir(&folder) else { continue };
        for entry in entries.flatten().take(MAX_KEYCHAINS) {
            let name = entry.file_name().to_string_lossy().into_owned();
            let is_file = entry.file_type().map(|kind| kind.is_file()).unwrap_or(false);
            if !is_file || !(name.ends_with(".keychain-db") || name.ends_with(".keychain")) { continue; }
            let Some(mark) = mark_of(&entry.path()) else { continue };
            items.push(Item { kind: KIND, id: entry.path().display().to_string(), label: name, program: String::new(), mark });
        }
    }
    items
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::macos::observe::persistence::Persistence;

    /// A keychain-shaped file: padding, then a DbBlob (start 120) with *signature*, then *keys* key blobs (start 760).
    fn keychain(signature: u8, keys: usize, filler: u8) -> Vec<u8> {
        fn blob(start: u32, total: u32, fill: u8) -> Vec<u8> {
            let mut b = BLOB_MAGIC.to_vec();
            b.extend(0x200u32.to_be_bytes());
            b.extend(start.to_be_bytes());
            b.extend(total.to_be_bytes());
            b.resize(total as usize, fill);
            b
        }
        let mut file = b"kych".to_vec();
        file.resize(512, filler);
        for _ in 0..keys { file.extend(blob(760, 808, filler)); }
        file.extend(blob(120, 168, signature));
        file
    }

    fn temp_home() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("bb-keychains-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        fs::create_dir_all(dir.join(KEYCHAINS)).unwrap();
        dir
    }

    #[test]
    fn the_identity_is_the_dbblobs_signature_whatever_items_follow() {
        assert_eq!(identity(&keychain(0xab, 0, 0)), identity(&keychain(0xab, 3, 7)), "a save adds key blobs, same keychain");
        assert_ne!(identity(&keychain(0xab, 0, 0)), identity(&keychain(0xcd, 0, 0)), "another keychain");
        assert_eq!(identity(&keychain(0xab, 0, 0)).unwrap(), "ab".repeat(16));
        assert_eq!(identity(b"not a keychain"), None);
    }

    #[test]
    fn a_save_is_quiet_and_a_replaced_keychain_is_a_change() {
        let home = temp_home();
        let login = home.join(KEYCHAINS).join("login.keychain-db");
        fs::write(&login, keychain(0x11, 0, 0)).unwrap();
        let homes = vec![home.display().to_string()];
        let mut watch = Persistence::default();
        watch.update(&[KIND], items(&homes), 1);
        watch.baseline_done();
        fs::write(&login, keychain(0x11, 2, 9)).unwrap();                    // what saving does: same identity
        assert!(!watch.update(&[KIND], items(&homes), 2), "a save raises nothing");
        fs::write(&login, keychain(0x22, 0, 0)).unwrap();                    // another keychain renamed onto it
        assert!(watch.update(&[KIND], items(&homes), 3));
        let events = watch.take_events();
        assert_eq!(events[0]["kind"], "persistence-changed");
        assert_eq!(events[0]["item_kind"], KIND);
        fs::write(&login, b"garbage").unwrap();
        assert!(watch.update(&[KIND], items(&homes), 4), "a file with no keychain identity in its place is a change too");
        // A forged replacement: the same size and the copied mtime, renamed onto it (a new inode).
        fs::write(&login, keychain(0x11, 0, 0)).unwrap();
        assert!(watch.update(&[KIND], items(&homes), 5));
        let _ = watch.take_events();
        let forged = home.join(KEYCHAINS).join("login.keychain-db.sb-x");
        fs::write(&forged, keychain(0x33, 0, 0)).unwrap();
        let times = fs::metadata(&login).unwrap();
        let mtime = std::time::UNIX_EPOCH + std::time::Duration::new(times.mtime() as u64, times.mtime_nsec() as u32);
        fs::File::options().write(true).open(&forged).unwrap().set_modified(mtime).unwrap();
        fs::rename(&forged, &login).unwrap();
        assert!(watch.update(&[KIND], items(&homes), 6), "same size and mtime, renamed onto it: still read again");
        let _ = fs::remove_dir_all(&home);
    }
}
