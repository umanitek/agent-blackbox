//! Reading every account's `authorized_keys` as root, and taking one key out of one — the same on
//! Linux and macOS once each OS has listed its accounts. Files are opened without following a
//! link and bounded ([`crate::safe_read`]): an account's file is the account's to plant, so a link
//! to `/etc/shadow` reads as "not a key file", never as its contents. A file under the account's
//! home is reached through [`crate::home_folder`] (N16, CWE-59): a `~/.ssh` made a link into a
//! folder the account does not own is never read nor rewritten as theirs.

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate::home_folder::{open_below, NotOpened};

use crate::ssh_access::keys::{parse_file, Inventory};

/// sshd's default `AuthorizedKeysFile`.
pub const DEFAULT_FILES: &[&str] = &[".ssh/authorized_keys", ".ssh/authorized_keys2"];
/// The largest keys file read.
const MAX_FILE: u64 = 1 << 20;
/// The most keys reported.
const MAX_KEYS: usize = 2000;

/// One account: its name, uid and home folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub name: String,
    /// The uid a link under the home may lead to (only into this account's own folders; never root's).
    pub uid: u32,
    pub home: PathBuf,
}

/// The accounts of `/etc/passwd`'s *text* (name, uid and home; lines that do not parse are skipped).
pub fn passwd_accounts(text: &str) -> Vec<Account> {
    text.lines().filter_map(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 7 || fields[0].is_empty() || !fields[5].starts_with('/') {
            return None;
        }
        Some(Account { name: fields[0].to_string(), uid: fields[2].parse().ok()?, home: PathBuf::from(fields[5]) })
    }).collect()
}

/// *path* as (folder below the home, file name) when it lies under *account*'s home.
fn in_home(account: &Account, path: &Path) -> Option<(String, String)> {
    let below = path.strip_prefix(&account.home).ok()?;
    let name = below.file_name()?.to_string_lossy().into_owned();
    let folder = below.parent().map(|parent| parent.to_string_lossy().into_owned()).unwrap_or_default();
    Some((folder, name))
}

/// sshd's `AuthorizedKeysFile` patterns from `sshd -T`'s *effective* output (the defaults when absent).
pub fn patterns_from(effective: &str) -> Vec<String> {
    effective.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        words.next().filter(|word| word.eq_ignore_ascii_case("authorizedkeysfile")).map(|_| words.map(str::to_string).collect::<Vec<_>>())
    }).filter(|found| !found.is_empty()).unwrap_or_else(|| DEFAULT_FILES.iter().map(|item| item.to_string()).collect())
}

/// *pattern* for *account* (`%h`, `%u`, `%%`; relative to the home folder); None for a token it can not expand.
pub fn expand(pattern: &str, account: &Account) -> Option<PathBuf> {
    let mut out = String::new();
    let mut chars = pattern.chars();
    while let Some(char) = chars.next() {
        if char != '%' {
            out.push(char);
            continue;
        }
        match chars.next()? {
            'h' => out.push_str(&account.home.to_string_lossy()),
            'u' => out.push_str(&account.name),
            '%' => out.push('%'),
            _ => return None,
        }
    }
    Some(if out.starts_with('/') { PathBuf::from(out) } else { account.home.join(out) })
}

/// Every key of every account's files at *now*. A file that exists but can not be read (a link, a
/// FIFO, too large) makes the inventory incomplete, with why — never "no keys".
pub fn read(accounts: &[Account], patterns: &[String], now: u64) -> Inventory {
    let mut inventory = Inventory { complete: true, read_at: now, ..Default::default() };
    for account in accounts {
        for path in patterns.iter().filter_map(|pattern| expand(pattern, account)) {
            let read = match in_home(account, &path) {
                Some((folder, name)) => match open_below(&account.home, &folder, account.uid) {
                    Err(NotOpened::Missing) => continue,
                    Err(NotOpened::Refused(why)) => {
                        inventory.complete = false;
                        inventory.reason = format!("{} could not be read: {why}", path.display());
                        continue;
                    }
                    Ok(held) if held.stat(&name).is_none() => continue,
                    Ok(held) => held.read_regular(&name, MAX_FILE),
                },
                None if fs::symlink_metadata(&path).is_err() => continue,
                None => crate::safe_read::read_regular(&path, MAX_FILE),
            };
            match read {
                Some(bytes) => inventory.keys.extend(parse_file(&account.name, &path.to_string_lossy(), &String::from_utf8_lossy(&bytes))),
                None => {
                    inventory.complete = false;
                    inventory.reason = format!("{} could not be read (a link, not a file, or too large)", path.display());
                }
            }
        }
    }
    if inventory.keys.len() > MAX_KEYS {
        inventory.keys.truncate(MAX_KEYS);
        inventory.complete = false;
        inventory.reason = format!("more than {MAX_KEYS} keys: only the first are shown");
    }
    inventory
}

/// Takes every line holding *fingerprint* out of *account*'s keys file *path* (under its home),
/// keeping its other lines, owner and mode. Answers how many lines went (0 when the file is
/// missing). The folder is held ([`crate::home_folder`]); the new file is created in it (never
/// through a link) and swapped in by rename.
pub fn remove_key(account: &Account, path: &Path, fingerprint: &str) -> Result<usize, String> {
    let (folder, name) = in_home(account, path).ok_or_else(|| format!("{} is not under {}'s home", path.display(), account.name))?;
    let held = match open_below(&account.home, &folder, account.uid) {
        Ok(held) => held,
        Err(NotOpened::Missing) => return Ok(0),
        Err(NotOpened::Refused(why)) => return Err(format!("{} was not changed: {why}", path.display())),
    };
    let Some(facts) = held.stat(&name) else { return Ok(0) };
    let bytes = held.read_regular(&name, MAX_FILE).ok_or_else(|| format!("{} is not a readable keys file", path.display()))?;
    let text = String::from_utf8_lossy(&bytes);
    let mut gone = 0;
    let kept: String = text.split_inclusive('\n').filter(|line| {
        let hit = crate::ssh_access::keys::parse_line("", "", line).is_some_and(|key| key.fingerprint == fingerprint);
        gone += usize::from(hit);
        !hit
    }).collect();
    if gone == 0 {
        return Ok(0);
    }
    let aside = format!("{name}.blackbox-new");
    held.remove(&aside).map_err(|error| error.to_string())?;
    let mut file = held.create_new(&aside, 0o600).map_err(|error| error.to_string())?;
    file.write_all(kept.as_bytes()).and_then(|_| file.sync_all()).map_err(|error| error.to_string())?;
    std::os::unix::fs::fchown(&file, Some(facts.st_uid), Some(facts.st_gid)).map_err(|error| error.to_string())?;
    file.set_permissions(fs::Permissions::from_mode(u32::from(facts.st_mode) & 0o7777)).map_err(|error| error.to_string())?;
    held.rename(&aside, &name).map_err(|error| error.to_string())?;
    Ok(gone)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    fn ops(home: &Path) -> Account {
        // SAFETY: getuid has no failure mode.
        Account { name: "ops".into(), uid: unsafe { libc::getuid() }, home: home.to_path_buf() }
    }

    const LAPTOP: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL06HzReaXIJpmjhfpz2hVDqGVjsTsAGJ41BcfiSHFvA laptop";
    const LAPTOP_FP: &str = "SHA256:K+saOvCuCHNdu2ozdsc/Uf3iorV0y8+y5TXImCSp4YQ";
    const CA: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHwp/mxeZyfcH//aRReihS1OV2FGaeE6ivPOxvP4nLqr ca";

    fn home(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("bb-keys-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".ssh")).unwrap();
        dir
    }

    #[test]
    fn accounts_patterns_and_tokens_are_read() {
        let accounts = passwd_accounts("root:x:0:0:root:/root:/bin/bash\nops:x:1000:1000::/home/ops:/bin/sh\nbroken line\n");
        assert_eq!(accounts.iter().map(|a| a.name.as_str()).collect::<Vec<_>>(), ["root", "ops"]);
        assert_eq!(patterns_from("port 22\nauthorizedkeysfile .ssh/authorized_keys /etc/keys/%u\n"), [".ssh/authorized_keys", "/etc/keys/%u"]);
        assert_eq!(patterns_from("port 22\n"), DEFAULT_FILES);
        assert_eq!(expand("/etc/keys/%u", &accounts[1]), Some(PathBuf::from("/etc/keys/ops")));
        assert_eq!(expand(".ssh/authorized_keys", &accounts[1]), Some(PathBuf::from("/home/ops/.ssh/authorized_keys")));
        assert_eq!(expand("%i", &accounts[1]), None);
    }

    #[test]
    fn a_planted_link_makes_the_inventory_incomplete_not_empty() {
        let dir = home("link");
        fs::write(dir.join(".ssh/authorized_keys"), format!("{LAPTOP}\n")).unwrap();
        std::os::unix::fs::symlink("/etc/hosts", dir.join(".ssh/authorized_keys2")).unwrap();
        let found = read(&[ops(&dir)], &patterns_from(""), 5);
        assert_eq!(found.keys.len(), 1);
        assert!(!found.complete && found.reason.contains("authorized_keys2"));
    }

    /// N16 (CWE-59): `~/.ssh` made a link into a folder the account does not own (root's /etc) is
    /// never read as the account's keys: the inventory says why, never "complete".
    #[test]
    fn a_linked_ssh_folder_into_roots_folder_is_not_read() {
        let dir = home("linked-dir");
        fs::remove_dir_all(dir.join(".ssh")).unwrap();
        std::os::unix::fs::symlink("/etc", dir.join(".ssh")).unwrap();
        let found = read(&[ops(&dir)], &[".ssh/hosts".to_string()], 5);
        assert!(!found.complete && found.reason.contains(".ssh"), "read through a linked ~/.ssh: {found:?}");
    }

    /// Round 7 (the Linux tester): a `~/.ssh` that is a link the reader can not follow (here dangling)
    /// reads no keys AND says the inventory is incomplete, never "complete, no keys".
    #[test]
    fn a_linked_ssh_folder_that_can_not_be_followed_is_incomplete_not_empty() {
        let dir = home("dangling");
        fs::remove_dir_all(dir.join(".ssh")).unwrap();
        std::os::unix::fs::symlink(dir.join("nowhere"), dir.join(".ssh")).unwrap();
        let found = read(&[ops(&dir)], &patterns_from(""), 5);
        assert!(found.keys.is_empty() && !found.complete && found.reason.contains(".ssh"), "{found:?}");
    }

    /// N16 (CWE-59): a key removal never rewrites a keys file reached through a linked `~/.ssh`
    /// into a folder its account does not own.
    #[test]
    fn a_key_is_never_removed_through_a_linked_ssh_folder() {
        let dir = home("linked-remove");
        let elsewhere = dir.with_extension("elsewhere");
        let _ = fs::remove_dir_all(&elsewhere);
        fs::create_dir_all(&elsewhere).unwrap();
        fs::write(elsewhere.join("authorized_keys"), format!("{LAPTOP}\n")).unwrap();
        fs::remove_dir_all(dir.join(".ssh")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, dir.join(".ssh")).unwrap();
        let other = Account { uid: ops(&dir).uid + 1, ..ops(&dir) };
        assert!(remove_key(&other, &dir.join(".ssh/authorized_keys"), LAPTOP_FP).is_err(), "refused, said");
        assert_eq!(fs::read_to_string(elsewhere.join("authorized_keys")).unwrap(), format!("{LAPTOP}\n"), "rewritten through the link");
    }

    #[test]
    fn removing_a_key_keeps_every_other_line_and_the_mode() {
        let dir = home("remove");
        let file = dir.join(".ssh/authorized_keys");
        fs::write(&file, format!("# mine\n{LAPTOP}\n{CA}\n")).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(remove_key(&ops(&dir), &file, LAPTOP_FP), Ok(1));
        assert_eq!(fs::read_to_string(&file).unwrap(), format!("# mine\n{CA}\n"));
        assert_eq!(fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
        assert_eq!(remove_key(&ops(&dir), &file, LAPTOP_FP), Ok(0));
        assert_eq!(remove_key(&ops(&dir), &dir.join(".ssh/missing"), LAPTOP_FP), Ok(0));
        assert!(remove_key(&ops(&dir), Path::new("/etc/hosts"), LAPTOP_FP).is_err(), "only a file under the home");
    }
}
