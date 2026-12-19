//! A cheap mark of what SSH access judges, so a change is judged within a second instead of at the
//! next full look (`daemon::access::ACCESS_EVERY`, 15 s).
//!
//! The full look spawns `sshd -T` and reads every account's keys files, so it runs on its own
//! pace. This mark costs a `/proc` scan and a few `stat` calls: the privileged sshd session
//! processes (pid + start: a login or a logout), and the metadata (inode, size, change time) of
//! every account's `~/.ssh` folder and default keys files, the keys files the last look read
//! (sshd's own patterns may name others), and sshd's configuration and drop-in folder. When it
//! differs from the last one, the access cycle looks at once.
//!
//! WHY (live round 3, 2026-12-10): a planted key was judged 10 s after it was written and a
//! maximum machine left an unapproved login up to ~15 s before it froze. Nothing here reads a
//! file's contents.

use std::collections::hash_map::DefaultHasher;
use std::fs;
use std::hash::{Hash, Hasher};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::platform::linux::observe::ssh_sessions;
use crate::platform::linux::procfs;
use crate::platform::ssh_keys::{passwd_accounts, DEFAULT_FILES};

const PASSWD: &str = "/etc/passwd";
const SSHD_PLACES: &[&str] = &["/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d"];
/// The most accounts looked at (a machine with more is still judged on the full look's pace).
const MAX_ACCOUNTS: usize = 2000;

/// Hashes what each of *paths* is now (absent counts too) and the *sessions* (pid, start).
pub fn mark_of(paths: &[PathBuf], sessions: &[(u32, u64)]) -> u64 {
    let mut hasher = DefaultHasher::new();
    for path in paths {
        path.hash(&mut hasher);
        match fs::symlink_metadata(path) {
            Ok(meta) => (meta.ino(), meta.len(), meta.mtime(), meta.mtime_nsec(), meta.ctime(), meta.ctime_nsec(), meta.mode()).hash(&mut hasher),
            Err(_) => 0u8.hash(&mut hasher),
        }
    }
    sessions.hash(&mut hasher);
    hasher.finish()
}

/// The places the mark covers: sshd's files, each account's `~/.ssh` and default keys files, and
/// *files* (the keys files the last full look read).
pub fn places(files: &[String]) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = SSHD_PLACES.iter().map(PathBuf::from).collect();
    if let Ok(entries) = fs::read_dir(SSHD_PLACES[1]) {
        let mut inside: Vec<PathBuf> = entries.flatten().map(|entry| entry.path()).collect();
        inside.sort();
        paths.extend(inside);
    }
    let text = crate::safe_read::read_regular(Path::new(PASSWD), 4 << 20).map(|bytes| String::from_utf8_lossy(&bytes).into_owned()).unwrap_or_default();
    for account in passwd_accounts(&text).into_iter().take(MAX_ACCOUNTS) {
        paths.push(account.home.join(".ssh"));
        paths.extend(DEFAULT_FILES.iter().map(|file| account.home.join(file)));
    }
    paths.extend(files.iter().map(PathBuf::from));
    paths
}

/// The mark now, for the keys *files* the last full look read.
pub fn mark(files: &[String]) -> u64 {
    mark_of(&places(files), &ssh_sessions::session_pids(Path::new(procfs::PROC)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_planted_key_a_new_keys_file_or_a_login_changes_the_mark_and_nothing_else_does() {
        let dir = std::env::temp_dir().join(format!("bb-ssh-mark-{}", std::process::id()));
        let ssh = dir.join(".ssh");
        fs::create_dir_all(&ssh).unwrap();
        let keys = ssh.join("authorized_keys");
        fs::write(&keys, "ssh-ed25519 AAAA laptop\n").unwrap();
        let paths = vec![ssh.clone(), keys.clone(), ssh.join("authorized_keys2")];
        let before = mark_of(&paths, &[(100, 5)]);
        assert_eq!(mark_of(&paths, &[(100, 5)]), before, "nothing changed: the same mark");

        fs::write(&keys, "ssh-ed25519 AAAA laptop\nssh-ed25519 BBBB planted\n").unwrap();
        let planted = mark_of(&paths, &[(100, 5)]);
        assert_ne!(planted, before, "a key appended to a keys file changes the mark");

        fs::write(ssh.join("authorized_keys2"), "ssh-ed25519 CCCC other\n").unwrap();
        let second_file = mark_of(&paths, &[(100, 5)]);
        assert_ne!(second_file, planted, "a new keys file changes the mark");

        assert_ne!(mark_of(&paths, &[(100, 5), (200, 9)]), second_file, "a new login changes the mark");
        fs::remove_dir_all(&dir).unwrap();
    }
}
