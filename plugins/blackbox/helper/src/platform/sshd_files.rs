//! sshd's files for SSH access, the same on Linux and macOS (both read
//! `/etc/ssh/sshd_config.d/*.conf`): the drop-in, the root-owned keys / principals / authorities
//! / revoked files under [`BASE`], and the `Include` line in `sshd_config` when it has none.
//!
//! **Never a broken sshd** ([`write`]): every file is written aside and swapped in by rename, then
//! sshd's own check (`sshd -t`, the caller's *test*) must pass; if it does not, EVERY file is put
//! back as it was and nothing is reloaded. Undo ([`remove`]) takes out exactly what was added —
//! the `Include` line only when Blackbox added it. The system tools (`sshd -t`, the reload, the
//! revoked list's `ssh-keygen -k`) are each OS's; they are handed in, so this file names none and
//! its tests run anywhere on a temporary root.
//!
//! **sshd's other ways in** (review round 3, E2). The drop-in closes every login path that does not
//! go through Blackbox's files: key and principal COMMANDS (a cloud's instance-connect, LDAP),
//! GSSAPI/Kerberos tickets and host-based logins, besides passwords. What is IN EFFECT is proven
//! per account ([`in_effect`] over `sshd -T -C user=…` answers, the OS's part), because a `Match`
//! block evaluates only per connection; and a `Match` block in any OTHER file that sets one of the
//! [`GUARDED`] keywords is named by [`foreign_overrides`] and read as not in effect. Scope
//! (LES-207): `sshd_config` and the files in `sshd_config.d`; a file included from elsewhere is
//! covered only by the per-account answers. [`Written::others`] fingerprints those files, so a
//! change someone else makes to them is seen ([`intact`]).

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::ssh_access::Control;

pub const SSHD_CONFIG: &str = "etc/ssh/sshd_config";
pub const DROPIN_DIR: &str = "etc/ssh/sshd_config.d";
pub const DROPIN: &str = "etc/ssh/sshd_config.d/00-blackbox.conf";
/// Where Blackbox's sshd files live (written into the drop-in as an absolute path).
pub const BASE: &str = "etc/blackbox/ssh";
const BASE_AUTHORIZED: &str = "etc/blackbox/ssh/authorized";
const BASE_PRINCIPALS: &str = "etc/blackbox/ssh/principals";
const BASE_PARENT: &str = "etc/blackbox";
pub const INCLUDE_LINE: &str = "Include /etc/ssh/sshd_config.d/*.conf";
const FILE_MODE: u32 = 0o644;
const DIR_MODE: u32 = 0o755;
/// The largest sshd_config read (a real one is a few KB).
const MAX_CONFIG: u64 = 1 << 20;

/// Where the files are: `/` on a real system, a temporary folder in tests.
#[derive(Debug, Clone)]
pub struct Root(pub PathBuf);

impl Root {
    pub fn system() -> Root {
        Root(PathBuf::from("/"))
    }

    fn at(&self, relative: &str) -> PathBuf {
        self.0.join(relative)
    }

    /// The absolute folder sshd is told about (always `/etc/blackbox/ssh` on a real system).
    pub fn base_text(&self) -> String {
        self.at(BASE).to_string_lossy().into_owned()
    }
}

/// What a [`write`] did: whether it added the `Include` line (only then does undo remove it) and
/// the digest of what sshd was given.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Written {
    pub include_added: bool,
    pub digest: String,
    /// The `blackbox-inspect` account was made by Blackbox (only then is it removed).
    pub inspect_account_added: bool,
    /// The collector program was placed by Blackbox.
    pub inspect_program_placed: bool,
    /// [`others_digest`] after the write: sshd_config and every other drop-in as they were then
    /// ("" in a record from an older helper: not compared until the next write).
    pub others: String,
}

/// The keywords a `Match` block elsewhere must not set: each could let someone in another way.
pub const GUARDED: &[&str] = &["authorizedkeysfile", "authorizedkeyscommand", "authorizedkeyscommanduser", "authorizedprincipalsfile",
                               "authorizedprincipalscommand", "authorizedprincipalscommanduser", "passwordauthentication",
                               "kbdinteractiveauthentication", "challengeresponseauthentication", "gssapiauthentication",
                               "kerberosauthentication", "hostbasedauthentication", "trustedusercakeys", "revokedkeys",
                               "permitemptypasswords", "authenticationmethods"];

/// What `sshd -T` must answer for an account while the control is in force: (keyword, value).
/// A keyword sshd does not print (built without it, e.g. no GSSAPI) is not there to open anything.
pub const IN_FORCE: &[(&str, &str)] = &[("passwordauthentication", "no"), ("kbdinteractiveauthentication", "no"),
                                        ("authorizedkeyscommand", "none"), ("authorizedprincipalscommand", "none"),
                                        ("gssapiauthentication", "no"), ("hostbasedauthentication", "no")];

/// Every file Blackbox writes for *control*: path -> contents (None = must not exist).
fn files(root: &Root, control: &Control, krl: Option<Vec<u8>>) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    let mut out = BTreeMap::new();
    // WHY principals/ is still listed: an older helper wrote principals files; they go now.
    let no_principals = BTreeMap::new();
    for (folder, wanted) in [("authorized", &control.authorized), ("principals", &no_principals)] {
        let dir = root.at(BASE).join(folder);
        for existing in fs::read_dir(&dir).into_iter().flatten().flatten() {
            out.insert(existing.path(), None);   // an account no longer given keys loses its file
        }
        for (user, text) in wanted {
            out.insert(dir.join(user), Some(text.clone().into_bytes()));
        }
    }
    out.insert(root.at(BASE).join("ca.pub"), (!control.authorities.is_empty()).then(|| control.authorities.clone().into_bytes()));
    out.insert(root.at(BASE).join("revoked"), krl);
    out.insert(root.at(DROPIN), Some(control.dropin(&root.base_text()).into_bytes()));
    out
}

/// Creates *dir* and every missing folder above it, each widened to [`DIR_MODE`] (LES-206): sshd
/// opens a keys file AS THE ACCOUNT (and `StrictModes` checks every folder above it), so a level
/// created 0700 under a tight umask would lock every account out.
fn make_dirs(dir: &Path) -> std::io::Result<()> {
    let missing: Vec<&Path> = dir.ancestors().take_while(|level| !level.exists()).collect();
    fs::create_dir_all(dir)?;
    for level in missing.iter().chain(std::iter::once(&dir)) {
        fs::set_permissions(level, fs::Permissions::from_mode(DIR_MODE))?;
    }
    Ok(())
}

fn put(path: &Path, bytes: Option<&[u8]>) -> std::io::Result<()> {
    let Some(bytes) = bytes else {
        return match fs::remove_file(path) { Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error), _ => Ok(()) };
    };
    if let Some(parent) = path.parent() {
        make_dirs(parent)?;
    }
    let aside = path.with_extension("blackbox-new");
    let _ = fs::remove_file(&aside);
    let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(FILE_MODE).open(&aside)?;
    // WHY set again: `mode()` is filtered by the umask, and the helper's unit runs with UMask=0077.
    // sshd opens an account's keys file AS THAT ACCOUNT: a 0600 root file would lock everyone out.
    file.set_permissions(fs::Permissions::from_mode(FILE_MODE))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&aside, path)
}

fn read(path: &Path) -> Option<Vec<u8>> {
    crate::safe_read::read_regular(path, MAX_CONFIG)
}

/// Whether *config* already includes the drop-in folder.
pub fn includes_dropins(config: &str) -> bool {
    config.lines().any(|line| {
        let mut words = line.split_whitespace();
        words.next().is_some_and(|word| word.eq_ignore_ascii_case("include")) && words.any(|word| word.contains("sshd_config.d"))
    })
}

/// The other files sshd reads at start: `sshd_config` and each drop-in but Blackbox's, by name.
fn others(root: &Root) -> Vec<(String, Vec<u8>)> {
    let mut found: Vec<(String, Vec<u8>)> = fs::read_dir(root.at(DROPIN_DIR)).into_iter().flatten().flatten()
        .map(|entry| entry.path()).filter(|path| path != &root.at(DROPIN) && path.extension().is_none_or(|ext| ext != "blackbox-new"))
        .filter_map(|path| Some((path.file_name()?.to_string_lossy().into_owned(), read(&path)?)))
        .collect();
    found.sort();
    found.extend(read(&root.at(SSHD_CONFIG)).map(|bytes| ("sshd_config".to_string(), bytes)));
    found
}

/// One digest of [`others`] (names and contents).
pub fn others_digest(root: &Root) -> String {
    let mut hash = Sha256::new();
    for (name, bytes) in others(root) {
        hash.update(format!("{name}\0{}\0", bytes.len()));
        hash.update(&bytes);
    }
    hex::encode(hash.finalize())
}

/// The `Match` blocks in *texts* (`(file name, contents)`) that set a [`GUARDED`] keyword, as
/// `file: keyword` — each lets some connections past Blackbox's rules.
pub fn foreign_overrides(texts: &[(String, String)]) -> Vec<String> {
    let mut found = vec![];
    for (name, text) in texts {
        let mut in_match = false;
        for line in text.lines() {
            let mut words = line.split(|c: char| c.is_whitespace() || c == '=').filter(|word| !word.is_empty());
            let Some(keyword) = words.next().map(str::to_ascii_lowercase) else { continue };
            if keyword.starts_with('#') {
                continue;
            }
            if keyword == "match" {
                in_match = true;
            } else if in_match && GUARDED.contains(&keyword.as_str()) {
                found.push(format!("{name}: {keyword}"));
            }
        }
    }
    found
}

/// [`foreign_overrides`] in the files sshd reads on this system (Blackbox's own drop-in excluded).
pub fn foreign_overrides_at(root: &Root) -> Vec<String> {
    let texts: Vec<(String, String)> = others(root).into_iter().map(|(name, bytes)| (name, String::from_utf8_lossy(&bytes).into_owned())).collect();
    foreign_overrides(&texts)
}

/// Swaps every planned file in; on any failure, or when *test* fails, puts back what was there.
fn swap(planned: BTreeMap<PathBuf, Option<Vec<u8>>>, test: &dyn Fn() -> Result<(), String>) -> Result<(), String> {
    let before: Vec<(PathBuf, Option<Vec<u8>>)> = planned.keys().map(|path| (path.clone(), read(path))).collect();
    let mut result = Ok(());
    for (path, bytes) in &planned {
        if let Err(error) = put(path, bytes.as_deref()) {
            result = Err(format!("{}: {error}", path.display()));
            break;
        }
    }
    let result = result.and_then(|_| test());
    if result.is_err() {
        for (path, bytes) in &before {
            let _ = put(path, bytes.as_deref());
        }
    }
    result
}

/// Gives sshd *control* (see the module doc). *krl*: the revoked list built by the OS (None when
/// there is none). *earlier*: what the last write did (default when nothing is written): an
/// `Include` line an earlier write added stays Blackbox's to take out, though this write finds it
/// already there. *test*: sshd's own check of the files now in place.
pub fn write(root: &Root, control: &Control, krl: Option<Vec<u8>>, earlier: &Written,
             test: &dyn Fn() -> Result<(), String>) -> Result<Written, String> {
    let mut planned = files(root, control, krl);
    let config_path = root.at(SSHD_CONFIG);
    let config = read(&config_path).map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .ok_or_else(|| "sshd_config could not be read: SSH access was not tightened".to_string())?;
    let include_added = !includes_dropins(&config);
    if include_added {
        planned.insert(config_path, Some(format!("{INCLUDE_LINE}\n{config}").into_bytes()));
    }
    swap(planned, test).map_err(|error| format!("sshd's configuration was left as it was: {error}"))?;
    // WHY carried: a second write finds the line the first one added and would otherwise forget
    // it was Blackbox's, and undo would then leave it in sshd_config.
    Ok(Written { include_added: include_added || earlier.include_added, digest: control.digest(&root.base_text()),
                 others: others_digest(root), ..Default::default() })
}

/// Takes out what [`write`] added (the `Include` line only when *written* says it added it), and
/// the folders it made once they are empty (live round 1: undo left `/etc/blackbox/ssh/…`).
pub fn remove(root: &Root, written: &Written, test: &dyn Fn() -> Result<(), String>) -> Result<(), String> {
    let mut planned = files(root, &Control::default(), None);
    planned.insert(root.at(DROPIN), None);
    if written.include_added {
        if let Some(config) = read(&root.at(SSHD_CONFIG)).map(|bytes| String::from_utf8_lossy(&bytes).into_owned()) {
            if let Some(rest) = config.strip_prefix(&format!("{INCLUDE_LINE}\n")) {
                planned.insert(root.at(SSHD_CONFIG), Some(rest.as_bytes().to_vec()));
            }
        }
    }
    swap(planned, test)?;
    // remove_dir takes out only an EMPTY folder: anything another program keeps there stays.
    for folder in [BASE_AUTHORIZED, BASE_PRINCIPALS, BASE, BASE_PARENT] {
        let _ = fs::remove_dir(root.at(folder));
    }
    Ok(())
}

/// Whether sshd still has what *control* gave it (the drop-in, every keys file, the `Include`) and
/// its other files are as *written* left them; cheap: a few small reads.
pub fn intact(root: &Root, control: &Control, krl_present: bool, written: &Written) -> bool {
    let config_ok = read(&root.at(SSHD_CONFIG)).is_some_and(|bytes| includes_dropins(&String::from_utf8_lossy(&bytes)))
        && (written.others.is_empty() || written.others == others_digest(root));
    config_ok && files(root, control, None).into_iter().all(|(path, wanted)| match wanted {
        Some(bytes) => read(&path).as_deref() == Some(bytes.as_slice()),
        None if path.ends_with("revoked") => krl_present == read(&path).is_some(),
        None => !path.exists(),
    })
}

/// Whether one `sshd -T` answer (*effective*, global or for one account with `-C`) shows the
/// control in force: Blackbox's keys files and every [`IN_FORCE`] value.
pub fn in_effect(root: &Root, effective: &str) -> bool {
    let wanted = format!("authorizedkeysfile {}/authorized/%u", root.base_text().trim_end_matches('/')).to_ascii_lowercase();
    let lines: Vec<String> = effective.lines().map(|line| line.trim().to_ascii_lowercase()).collect();
    let value = |keyword: &str| lines.iter().find_map(|line| line.strip_prefix(keyword)?.strip_prefix(' ').map(str::trim));
    lines.iter().any(|line| line == &wanted)
        && IN_FORCE.iter().all(|(keyword, wanted)| match value(keyword) {
            Some(found) => found == *wanted,
            None => *keyword != "passwordauthentication" && *keyword != "kbdinteractiveauthentication",
        })
}

#[cfg(test)]
#[path = "sshd_files_tests.rs"]
mod tests;
