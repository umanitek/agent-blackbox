//! What environment.d sets for one person, worked out as systemd does (environment.d(5)): the
//! expected value of a watched loader key that [`super::user_environment`] keeps.
//!
//! Files come from the system's folders and the person's own `~/.config/environment.d`. A file name
//! met in a higher-priority folder hides the same name in a lower one (the person's highest), and
//! the files are then read in name order, each `KEY=VALUE` line able to use what earlier lines set:
//! `$KEY`, `${KEY}`, `${KEY:-default}`, `${KEY:+alternate}`.
//!
//! Review (link following, N16): the root helper reads the person's folder through
//! [`places::open_no_links`]: no link anywhere on the path is followed, so `~/.config` or
//! `~/.config/environment.d` made a link into root's files reads nothing. A stow-style linked
//! `~/.config` therefore gives no own values (DEC-199's rule for every root read below a home).
//! The system's folders are root's own and are read following links (review: Debian and Ubuntu
//! ship `/usr/lib/environment.d/99-environment.conf` as a link to `/etc/environment`).
//!
//! A value is [`Own::Set`] only when every variable it uses is known: the passwd entry's HOME, USER
//! and LOGNAME, the person's XDG_RUNTIME_DIR and what earlier lines set. Anything else (a variable
//! the manager got from elsewhere, a backslash, a quote inside) is [`Own::Unresolved`]: the caller
//! then takes the value as the manager shows it — the stated residual.
//!
//! Usage:
//! ```text
//! let own = environment_d::own_values(&home, "me", 1000, &environment_d::read_no_links);
//! ```

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use super::super::inspect::places;

/// The system's folders, lowest priority first; the person's own comes last (highest).
pub const SYSTEM_FOLDERS: &[&str] = &["/usr/lib/environment.d", "/usr/local/lib/environment.d", "/run/environment.d", "/etc/environment.d"];
/// The person's own folder below their home.
pub const OWN_FOLDER: &str = ".config/environment.d";
const MAX_FILE: u64 = 64 * 1024;
const MAX_FILES: usize = 256;

/// A key environment.d sets: its value worked out, or set in a way this can not work out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Own {
    Set(String),
    Unresolved,
}

/// A file's bytes, read without following any link on its path, at most [`MAX_FILE`].
pub fn read_no_links(path: &Path) -> Option<Vec<u8>> {
    let file = places::open_no_links(path.to_str()?).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_FILE).read_to_end(&mut bytes).ok()?;
    Some(bytes)
}

/// A system file's bytes (root's own folders: a link there is the system's), at most [`MAX_FILE`].
fn read_system(path: &Path) -> Option<Vec<u8>> {
    crate::safe_read::read_regular(&std::fs::canonicalize(path).ok()?, MAX_FILE)
}

/// Every key environment.d sets for the person (*name*, *uid*, *home*); the person's own files are
/// read by *read* ([`read_no_links`]), the system's by [`read_system`].
pub fn own_values(home: &Path, name: &str, uid: u32, read: &dyn Fn(&Path) -> Option<Vec<u8>>) -> BTreeMap<String, Own> {
    let system: Vec<PathBuf> = SYSTEM_FOLDERS.iter().map(PathBuf::from).collect();
    own_values_in(&system, home, name, uid, read)
}

/// [`own_values`] with the system's folders given (tests).
pub fn own_values_in(system: &[PathBuf], home: &Path, name: &str, uid: u32, read: &dyn Fn(&Path) -> Option<Vec<u8>>) -> BTreeMap<String, Own> {
    let mut files: BTreeMap<String, (PathBuf, bool)> = BTreeMap::new();
    let folders = system.iter().map(|folder| (folder.clone(), false)).chain(std::iter::once((home.join(OWN_FOLDER), true)));
    for (folder, persons) in folders {
        let Ok(entries) = std::fs::read_dir(&folder) else { continue };
        for entry in entries.flatten().take(MAX_FILES) {
            let file_name = entry.file_name().to_string_lossy().into_owned();
            if file_name.ends_with(".conf") {
                files.insert(file_name, (entry.path(), persons));   // a later (higher) folder hides the same name
            }
        }
    }
    let mut known: BTreeMap<String, String> = [("HOME", home.to_string_lossy().into_owned()), ("USER", name.to_string()),
        ("LOGNAME", name.to_string()), ("XDG_RUNTIME_DIR", format!("/run/user/{uid}"))]
        .into_iter().map(|(key, value)| (key.to_string(), value)).collect();
    let mut out = BTreeMap::new();
    for (path, persons) in files.values() {
        let Some(bytes) = (if *persons { read(path) } else { read_system(path) }) else { continue };
        for line in String::from_utf8_lossy(&bytes).lines() {
            let line = line.trim();
            let Some((key, value)) = line.split_once('=').filter(|_| !line.starts_with('#')) else { continue };
            let key = key.trim().to_string();
            match expand(value.trim(), &known) {
                Some(value) => {
                    known.insert(key.clone(), value.clone());
                    out.insert(key, Own::Set(value));
                }
                None => {
                    known.remove(&key);
                    out.insert(key, Own::Unresolved);
                }
            }
        }
    }
    out
}

/// *value* with its outer quotes removed and every variable replaced from *known*, or None when a
/// variable is unknown or the value uses quoting this does not work out.
pub fn expand(value: &str, known: &BTreeMap<String, String>) -> Option<String> {
    let value = ['"', '\''].iter().find_map(|q| value.strip_prefix(*q).and_then(|v| v.strip_suffix(*q))).unwrap_or(value);
    if value.contains(['"', '\'', '\\', '`']) {
        return None;
    }
    let mut out = String::new();
    let mut rest = value;
    while let Some(at) = rest.find('$') {
        out.push_str(&rest[..at]);
        rest = &rest[at + 1..];
        if let Some(inner) = rest.strip_prefix('{') {
            let end = inner.find('}')?;
            let (body, after) = (&inner[..end], &inner[end + 1..]);
            out.push_str(&braced(body, known)?);
            rest = after;
        } else {
            let length = rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(rest.len());
            if length == 0 || rest.starts_with(|c: char| c.is_ascii_digit()) {
                out.push('$');
                continue;
            }
            out.push_str(known.get(&rest[..length])?);
            rest = &rest[length..];
        }
    }
    out.push_str(rest);
    Some(out)
}

fn braced(body: &str, known: &BTreeMap<String, String>) -> Option<String> {
    if let Some((key, default)) = body.split_once(":-") {
        return Some(match known.get(key) { Some(value) if !value.is_empty() => value.clone(), _ if known.contains_key(key) => expand(default, known)?, _ => return None });
    }
    if let Some((key, alternate)) = body.split_once(":+") {
        return Some(match known.get(key) { Some(value) if !value.is_empty() => expand(alternate, known)?, Some(_) => String::new(), None => return None });
    }
    known.get(body).cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn known() -> BTreeMap<String, String> {
        [("HOME", "/home/me"), ("EMPTY", "")].into_iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    /// Review: a value written with `${HOME}` is compared as systemd expands it.
    #[test]
    fn variables_expand_as_systemd_does_and_an_unknown_one_is_unresolved() {
        let known = known();
        assert_eq!(expand("${HOME}/lib/a.so", &known).as_deref(), Some("/home/me/lib/a.so"));
        assert_eq!(expand("$HOME/lib/a.so", &known).as_deref(), Some("/home/me/lib/a.so"));
        assert_eq!(expand("\"/usr/lib/jemalloc.so\"", &known).as_deref(), Some("/usr/lib/jemalloc.so"));
        assert_eq!(expand("${EMPTY:-/usr/lib/d.so}", &known).as_deref(), Some("/usr/lib/d.so"));
        assert_eq!(expand("${HOME:+/x.so}", &known).as_deref(), Some("/x.so"));
        assert_eq!(expand("${ELSEWHERE}/x.so", &known), None, "a variable the manager got from elsewhere");
        assert_eq!(expand("${ELSEWHERE:-/d.so}", &known), None, "unknown whether it is set");
        assert_eq!(expand("/a\\ b.so", &known), None);
    }

    #[test]
    fn the_persons_file_wins_and_lines_build_on_each_other() {
        let home = std::env::temp_dir().join(format!("bb-environment-d-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(home.join(OWN_FOLDER)).unwrap();
        std::fs::write(home.join(OWN_FOLDER).join("10-a.conf"), "# comment\n  LIB=${HOME}/lib\nLD_PRELOAD=$LIB/a.so\nLD_AUDIT=${SOMEWHERE}/x.so\n").unwrap();
        std::fs::write(home.join(OWN_FOLDER).join("notes.txt"), "BASH_ENV=/x\n").unwrap();
        let read = |path: &Path| std::fs::read(path).ok();
        let own = own_values(&home, "me", 1000, &read);
        assert_eq!(own.get("LD_PRELOAD"), Some(&Own::Set(format!("{}/lib/a.so", home.display()))));
        assert_eq!(own.get("LD_AUDIT"), Some(&Own::Unresolved));
        assert_eq!(own.get("BASH_ENV"), None, "only .conf files count");
        let _ = std::fs::remove_dir_all(&home);
    }

    /// Review (N16): root never reads the person's environment.d through a link they planted.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_linked_config_folder_is_never_read_through() {
        let base = std::env::temp_dir().join(format!("bb-environment-d-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (home, elsewhere) = (base.join("home"), base.join("elsewhere"));
        std::fs::create_dir_all(elsewhere.join("environment.d")).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(elsewhere.join("environment.d/10-a.conf"), "LD_PRELOAD=/elsewhere.so\n").unwrap();
        std::os::unix::fs::symlink(&elsewhere, home.join(".config")).unwrap();
        let own = own_values(&home, "me", 1000, &read_no_links);
        assert_eq!(own.get("LD_PRELOAD"), None, "the linked ~/.config was read: {own:?}");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Verifier (Medium): a system file that is a link (Debian's 99-environment.conf -> /etc/environment)
    /// is read; only the person's own files go through the no-link reader.
    #[test]
    fn a_linked_system_file_is_read_and_a_linked_own_file_is_not() {
        let base = std::env::temp_dir().join(format!("bb-environment-d-sys-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (system, home) = (base.join("usr-lib-environment.d"), base.join("home"));
        std::fs::create_dir_all(&system).unwrap();
        std::fs::create_dir_all(home.join(OWN_FOLDER)).unwrap();
        std::fs::write(base.join("environment"), "LD_AUDIT=/usr/lib/audit.so\n").unwrap();
        std::os::unix::fs::symlink(base.join("environment"), system.join("99-environment.conf")).unwrap();
        std::fs::write(base.join("planted"), "LD_PRELOAD=/planted.so\n").unwrap();
        std::os::unix::fs::symlink(base.join("planted"), home.join(OWN_FOLDER).join("10-a.conf")).unwrap();
        let no_links = |path: &Path| std::fs::symlink_metadata(path).ok().filter(|m| m.file_type().is_file()).and_then(|_| std::fs::read(path).ok());
        let own = own_values_in(&[system], &home, "me", 1000, &no_links);
        assert_eq!(own.get("LD_AUDIT"), Some(&Own::Set("/usr/lib/audit.so".into())), "the system's linked file: {own:?}");
        assert_eq!(own.get("LD_PRELOAD"), None, "the person's linked file: {own:?}");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// ONE shared test vector (review of 25c09587bb): the plugin's kernel/persistence_places/xdg_homes
    /// reads the same file, so the two readers work environment.d out alike.
    #[test]
    fn environment_d_is_worked_out_as_the_plugin_works_it_out() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!("../../../../tests/environment_d_vectors.json")).unwrap();
        for case in vectors["cases"].as_array().unwrap() {
            let known: BTreeMap<String, String> = case["known"].as_object().unwrap().iter()
                .map(|(key, value)| (key.clone(), value.as_str().unwrap().to_string())).collect();
            let expected = case["expected"].as_str().map(String::from);
            assert_eq!(expand(case["value"].as_str().unwrap(), &known), expected, "{case}");
        }
    }
}
