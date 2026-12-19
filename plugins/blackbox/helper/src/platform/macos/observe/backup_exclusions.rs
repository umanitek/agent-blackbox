//! Items newly excluded from Time Machine in the person's folders (observing only; DOM-007 N11.6; the PM's
//! decision 2026-12-14: the DEFAULT protection against an agent excluding the person's files, with the hooks;
//! the sandbox refuses the exclusion only in the opt-in strict profile, because it breaks copying excluded
//! caches).
//!
//! The agent attack: `tmutil addexclusion` (or `NSURLIsExcludedFromBackupKey`, or writing the attribute) needs
//! no administrator and silently drops an item from every later backup; an already-excluded item can also be
//! reused by rename. Either way the item ends up carrying [`ATTRIBUTE`].
//!
//! What is looked at, every [`super::persistence::FOLDERS_EVERY`], bounded by [`MAX_PER_HOME`]: each home's own
//! entries, and one level into each of them that is not a privacy-protected or system folder
//! ([`NOT_WALKED`]: macOS refuses even root their contents without Full Disk Access; the folders THEMSELVES are
//! looked at), plus `~/Library/Keychains` and its entries (the keychain watch points the person to Time
//! Machine). An excluded item is an item of kind [`KIND`] (mark `excluded`): a new one after the baseline is
//! `persistence-new`, which the plugin grades high, or info for a build cache's own name ([`BUILD_CACHES`]: cargo
//! marks every new `target/` excluded). Renaming a person's folder to such a name to hide it moves it away from
//! where they keep it (stated). The attribute is read with `getxattr(XATTR_NOFOLLOW)`, never followed through a
//! link and never read for its value.

use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use super::persistence::Item;

pub const KIND: &str = "backup-exclusion";
/// The attribute Time Machine's per-item exclusion is kept in (what `tmutil addexclusion` writes).
pub const ATTRIBUTE: &str = "com.apple.metadata:com_apple_backup_excludeItem";
/// A home's folders whose contents are not walked (privacy-protected, or the system's own); the folders
/// themselves are still looked at.
pub const NOT_WALKED: &[&str] = &["Documents", "Desktop", "Downloads", "Library", "Pictures", "Movies", "Music", ".Trash"];
/// Folders looked at with their entries besides the home's (the way back the keychain watch points to).
pub const ALSO: &[&str] = &["Library/Keychains"];
/// The names build tools mark excluded themselves (graded info by the plugin, which holds the same list).
pub const BUILD_CACHES: &[&str] = &["target", "node_modules", ".build", "DerivedData", ".gradle", "__pycache__", ".venv"];
/// The most entries looked at per home.
pub const MAX_PER_HOME: usize = 4000;

/// True when *path* itself (never a link's target) carries [`ATTRIBUTE`].
pub fn excluded(path: &Path) -> bool {
    let (Ok(name), Ok(attribute)) = (CString::new(path.as_os_str().as_bytes()), CString::new(ATTRIBUTE)) else { return false };
    // SAFETY: both are valid C strings; a null buffer of size 0 only asks the attribute's size.
    unsafe { libc::getxattr(name.as_ptr(), attribute.as_ptr(), std::ptr::null_mut(), 0, 0, libc::XATTR_NOFOLLOW) >= 0 }
}

fn entries(folder: &Path, room: &mut usize) -> Vec<std::path::PathBuf> {
    let Ok(listing) = fs::read_dir(folder) else { return Vec::new() };
    let found: Vec<_> = listing.flatten().take(*room).map(|entry| entry.path()).collect();
    *room = room.saturating_sub(found.len());
    found
}

/// Every excluded item in each home's looked-at places (see the module doc).
pub fn items(homes: &[String]) -> Vec<Item> {
    let mut items = Vec::new();
    for home in homes {
        let home = Path::new(home);
        let mut room = MAX_PER_HOME;
        let mut looked = Vec::new();
        for entry in entries(home, &mut room) {
            let name = entry.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let walk = !NOT_WALKED.contains(&name.as_str()) && fs::symlink_metadata(&entry).map(|m| m.is_dir()).unwrap_or(false);
            if walk { looked.extend(entries(&entry, &mut room)); }
            looked.push(entry);
        }
        for folder in ALSO {
            let place = home.join(folder);
            looked.extend(entries(&place, &mut room));
            looked.push(place);
        }
        for path in looked.into_iter().filter(|path| excluded(path)) {
            let label = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            items.push(Item { kind: KIND, id: path.display().to_string(), label, program: String::new(), mark: "excluded".into() });
        }
    }
    items
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::macos::observe::persistence::Persistence;

    fn exclude(path: &Path) {
        let (name, attribute) = (CString::new(path.as_os_str().as_bytes()).unwrap(), CString::new(ATTRIBUTE).unwrap());
        let value = b"com.apple.backupd";
        // SAFETY: valid C strings and a valid buffer of its length.
        let done = unsafe { libc::setxattr(name.as_ptr(), attribute.as_ptr(), value.as_ptr().cast(), value.len(), 0, 0) };
        assert_eq!(done, 0, "setxattr");
    }

    fn temp_home() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("bb-backup-excl-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        for folder in ["projects/app", "Documents/Taxes", "Library/Keychains", "Old"] { fs::create_dir_all(dir.join(folder)).unwrap(); }
        dir
    }

    #[test]
    fn a_newly_excluded_item_in_the_persons_folders_is_an_event_and_an_old_one_is_not() {
        let home = temp_home();
        exclude(&home.join("Old"));                                   // excluded before the baseline: never said
        let homes = vec![home.display().to_string()];
        let mut watch = Persistence::default();
        watch.update(&[KIND], items(&homes), 1);
        watch.baseline_done();
        assert!(!watch.update(&[KIND], items(&homes), 2), "nothing new");
        exclude(&home.join("projects/app"));                          // one level into a home folder
        exclude(&home.join("Documents"));                             // a protected folder itself
        fs::write(home.join("Library/Keychains/login.keychain-db"), b"kc").unwrap();
        exclude(&home.join("Library/Keychains/login.keychain-db"));   // the keychains, looked at by name
        assert!(watch.update(&[KIND], items(&homes), 3));
        let labels: Vec<String> = watch.take_events().iter().filter(|e| e["kind"] == "persistence-new")
            .map(|e| e["label"].as_str().unwrap().to_string()).collect();
        for label in ["app", "Documents", "login.keychain-db"] { assert!(labels.contains(&label.to_string()), "{label} in {labels:?}"); }
        assert!(!labels.contains(&"Old".to_string()));
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn a_protected_folders_contents_are_never_walked() {
        let home = temp_home();
        exclude(&home.join("Documents/Taxes"));
        assert!(!items(&[home.display().to_string()]).iter().any(|item| item.label == "Taxes"), "Documents' contents are not read");
        let _ = fs::remove_dir_all(&home);
    }
}
