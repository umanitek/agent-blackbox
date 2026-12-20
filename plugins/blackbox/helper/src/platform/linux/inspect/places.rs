//! The login records, SSH, what starts by itself, recently changed files, Blackbox's findings logs
//! and the journal, read for an inspection directly from the files (and the journal's own reader)
//! — never from Blackbox's state. Paths are this OS's; the parsing is `crate::inspect`'s.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::{self, File};
use std::os::unix::fs::MetadataExt;
use std::io::{Read, Seek, SeekFrom};
use std::os::fd::FromRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{json, Value};

use crate::command;
use crate::inspect::answer::{plain, redact, Section};
use crate::inspect::files::{self, item_at, Place};
use crate::inspect::held;
use crate::inspect::host_keys;
use crate::inspect::utmp;
use crate::platform::linux::observe::{persistence, run_later, ssh_sessions};
use crate::platform::ssh_keys;
use crate::platform::system_watch::items::Item;

pub const UTMP: &[&str] = &["/run/utmp", "/var/run/utmp"];
pub const WTMP: &str = "/var/log/wtmp";
pub const BTMP: &str = "/var/log/btmp";
/// The most recent logins listed.
pub const RECENT_LOGINS: usize = 50;
/// Where sshd's own configuration is.
pub const SSHD_CONFIG_FILES: &[&str] = &["/etc/ssh/sshd_config"];
pub const SSHD_CONFIG_DIRS: &[&str] = &["/etc/ssh/sshd_config.d"];
/// Blackbox's sshd files (what sshd reads under SSH access control).
pub const BLACKBOX_SSH: &str = "/etc/blackbox/ssh";
/// Where Blackbox keeps its logs under a home by default (a moved home is not found: the section says so).
pub const BLACKBOX_LOGS: &str = ".hermes/blackbox";
pub const JOURNALCTL: &str = "journalctl";
/// The most persistence items listed.
pub const MAX_PERSISTENCE: usize = 3000;
const MAX_LOGIN_FILE: u64 = (utmp::RECORD * utmp::MAX_RECORDS) as u64;

/// The system folders looked at for recently changed files (label, folder, levels).
pub const RECENT_SYSTEM: &[(&str, &str, usize)] = &[
    ("etc", "/etc", 3), ("usr-local", "/usr/local/bin", 1), ("usr-local", "/usr/local/sbin", 1), ("usr-local", "/usr/local/lib", 2),
    ("system-programs", "/usr/bin", 1), ("system-programs", "/usr/sbin", 1), ("opt", "/opt", 3), ("tmp", "/tmp", 3),
    ("tmp", "/var/tmp", 3), ("tmp", "/dev/shm", 3), ("cron", "/var/spool/cron", 3), ("root", "/root", 2),
    ("systemd", "/usr/lib/systemd/system", 1), ("systemd", "/lib/systemd/system", 1),
];
/// The folders under each home looked at (label, relative folder, levels); "" is the home's own files.
pub const RECENT_HOME: &[(&str, &str, usize)] = &[
    ("home", "", 1), ("home-ssh", ".ssh", 1), ("home-config", ".config", 3), ("home-programs", ".local/bin", 1),
    ("home-programs", "bin", 1), ("home-startup", ".local/share/systemd", 3),
];

/// Every home (root's and each under `/home`).
pub fn homes() -> Vec<String> {
    persistence::homes()
}

fn tail(path: &str, cap: u64) -> Result<Vec<u8>, String> {
    let (mut file, size) = crate::safe_read::open_regular(Path::new(path)).ok_or_else(|| format!("{path} is not readable"))?;
    let start = size.saturating_sub(cap);
    let start = start - start % utmp::RECORD as u64;   // a whole record
    file.seek(SeekFrom::Start(start)).map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    file.take(cap).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    Ok(bytes)
}

/// Who is logged in now (`utmp`), the last logins (`wtmp`) and failed logins at *since* or later
/// per source (`btmp`).
pub fn logins(since: u64) -> Section {
    let mut section = Section::of(Vec::new());
    match UTMP.iter().find_map(|path| tail(path, MAX_LOGIN_FILE).ok()) {
        Some(bytes) => section.items.extend(utmp::parse(&bytes).iter()
            .filter(|login| login.kind == utmp::USER_PROCESS && Path::new("/proc").join(login.pid.to_string()).exists())
            .map(|login| utmp::login_item(login, "current"))),
        None => section = section.incomplete("the current logins (utmp) could not be read"),
    }
    match tail(WTMP, MAX_LOGIN_FILE) {
        Ok(bytes) => section.items.extend(utmp::recent(&utmp::parse(&bytes), RECENT_LOGINS)),
        Err(why) => section = section.incomplete(&format!("the recent logins could not be read: {why}")),
    }
    match tail(BTMP, MAX_LOGIN_FILE) {
        Ok(bytes) => section.items.extend(utmp::failed_by_source(&utmp::parse(&bytes), since)),
        Err(why) => section = section.incomplete(&format!("the failed logins could not be read: {why}")),
    }
    section
}

fn accounts() -> Vec<ssh_keys::Account> {
    crate::safe_read::read_regular(Path::new("/etc/passwd"), 4 << 20)
        .map(|bytes| ssh_keys::passwd_accounts(&String::from_utf8_lossy(&bytes))).unwrap_or_default()
}

fn files_in(folder: &str) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(folder).into_iter().flatten().flatten().map(|entry| entry.path()).collect();
    found.sort();
    found
}

/// Every key that can log in (the accounts' own files and Blackbox's), the live sessions, and
/// sshd's and Blackbox's SSH files with their hashes; the machine's host public keys as `host_keys` (for pinning).
pub fn ssh(now: u64) -> Section {
    let accounts = accounts();
    if accounts.is_empty() {
        return Section::unread("the accounts (/etc/passwd) could not be read");
    }
    let mut patterns: Vec<String> = ssh_keys::DEFAULT_FILES.iter().map(|p| p.to_string()).collect();
    patterns.push(format!("{BLACKBOX_SSH}/authorized/%u"));
    let inventory = ssh_keys::read(&accounts, &patterns, now);
    let mut section = Section::of(inventory.keys.iter().map(|key| {
        let mut item = key.report();
        item["kind"] = json!("key");
        item["comment"] = json!(plain(&key.comment, 120));
        item
    }).collect());
    if !inventory.complete {
        section = section.incomplete(&inventory.reason);
    }
    section.items.extend(ssh_sessions::live().into_iter().map(|session| json!({
        "kind": "session", "pid": session.pid, "user": session.user, "remote_ip": session.remote_ip, "method": session.method,
        "fingerprint": session.fingerprint, "ca_fingerprint": session.ca_fingerprint, "started": session.started})));
    let mut config: Vec<PathBuf> = SSHD_CONFIG_FILES.iter().map(PathBuf::from).collect();
    config.extend(SSHD_CONFIG_DIRS.iter().flat_map(|dir| files_in(dir)));
    config.extend(files_in(BLACKBOX_SSH));
    config.extend(files_in(&format!("{BLACKBOX_SSH}/principals")));
    for path in config {
        if let Some(mut item) = item_at(&path) {
            item["kind"] = json!("file");
            section.items.push(item);
        }
    }
    let (keys, reason) = host_keys::read(Path::new(host_keys::HOST_KEY_DIR));
    if !reason.is_empty() {
        section = section.incomplete(&reason);
    }
    section.host_keys = Some(keys);
    section
}

/// What starts by itself (systemd units, autostart, cron, root configuration, shell startup
/// files, at jobs, programs on the PATH): each with its hash and whether it changed at *since* or later.
pub fn persistence_section(since: u64) -> Section {
    let homes = homes();
    let mut items: Vec<Item> = persistence::file_items(&homes, &BTreeMap::new());
    items.extend(run_later::items(&homes));
    let mut section = Section::of(items.iter().map(|item| {
        let mut out = json!({"kind": item.kind, "path": plain(&item.id, 1024), "label": plain(&item.label, 128),
                             "program": plain(&item.program, 1024)});
        if let Some(file) = item_in_homes(&homes, &item.id) {
            out["sha256"] = file["sha256"].clone();
            out["size"] = file["size"].clone();
            out["mtime"] = file["mtime"].clone();
            out["changed_in_window"] = json!(file["mtime"].as_u64().unwrap_or(0) >= since);
        }
        out
    }).collect());
    section = section.capped(MAX_PERSISTENCE, "items");
    section
}

/// The folder *relative* below *home*, opened part by part with a link followed only into the home
/// owner's own folder (`crate::home_folder`), as a File the readers hold (N32, CWE-59).
fn home_folder(home: &str, relative: &str) -> Option<File> {
    let person = fs::metadata(home).ok()?.uid();
    held::dup_of(&crate::home_folder::open_below(Path::new(home), relative, person).ok()?)
}

/// *path* as an item ([`item_at`]); one under a home is opened in its folder held by the no-link
/// home walk, never by its path (a person's link above it is never followed into another's folder).
fn item_in_homes(homes: &[String], path: &str) -> Option<serde_json::Value> {
    let Some((home, relative)) = homes.iter().find_map(|home| path.strip_prefix(&format!("{}/", home.trim_end_matches('/'))).map(|rest| (home, rest))) else {
        return item_at(Path::new(path));
    };
    let (folder, name) = relative.rsplit_once('/').unwrap_or(("", relative));
    let (file, meta) = held::open_file_at(&home_folder(home, folder)?, std::ffi::OsStr::new(name))?;
    Some(files::file_item(path, file, &meta))
}

/// The regular files changed at *since* or later in the watched places: the system's opened by
/// their path (root's own), each home's through the no-link home walk.
pub fn recent_files(since: u64) -> Section {
    let mut places: Vec<Place> = RECENT_SYSTEM.iter().filter_map(|(label, folder, levels)| {
        held::open_root(Path::new(folder)).map(|held| (label.to_string(), PathBuf::from(folder), *levels, held))
    }).collect();
    for home in homes() {
        for (label, relative, levels) in RECENT_HOME {
            let shown = if relative.is_empty() { PathBuf::from(&home) } else { Path::new(&home).join(relative) };
            if let Some(held) = home_folder(&home, relative) {
                places.push((label.to_string(), shown, *levels, held));
            }
        }
    }
    files::recent(places, since)
}

/// Blackbox's findings logs in every home's default place, each folder held by the no-link home walk.
pub fn findings(since: f64) -> Section {
    let logs: Vec<(PathBuf, File)> = homes().iter()
        .filter_map(|home| home_folder(home, BLACKBOX_LOGS).map(|held| (Path::new(home).join(BLACKBOX_LOGS), held))).collect();
    if logs.is_empty() {
        return Section::unread("no Blackbox findings log was found in the default places (each home's .hermes/blackbox)");
    }
    files::findings(&logs, since)
}

/// The last *lines* journal entries of *unit*, each message redacted (the journal's own reader,
/// started without a shell, with an empty environment, the unit passed as one `--unit=` word).
pub fn journal(unit: &str, lines: u32) -> Section {
    let mut journalctl = Command::new(JOURNALCTL);
    journalctl.env_clear().args([format!("--unit={unit}"), format!("--lines={lines}"), "--output=json".into(), "--no-pager".into(), "--quiet".into()]);
    let out = match command::output(&mut journalctl, command::TIMEOUT) {
        Ok(out) if out.status.success() => out,
        Ok(out) => return Section::unread(&format!("the journal could not be read: {}", plain(String::from_utf8_lossy(&out.stderr).trim(), 200))),
        Err(error) => return Section::unread(&format!("the journal could not be read: {error}")),
    };
    let items = String::from_utf8_lossy(&out.stdout).lines().filter_map(|line| serde_json::from_str::<Value>(line).ok()).map(|entry| {
        let micros: u64 = entry["__REALTIME_TIMESTAMP"].as_str().and_then(|t| t.parse().ok()).unwrap_or(0);
        json!({"at": micros / 1_000_000, "unit": unit, "priority": entry["PRIORITY"].as_str().and_then(|p| p.parse::<u8>().ok()),
               "pid": entry["_PID"].as_str().and_then(|p| p.parse::<u32>().ok()), "comm": plain(entry["_COMM"].as_str().unwrap_or(""), 64),
               "message": redact(entry["MESSAGE"].as_str().unwrap_or("[not text]"))})
    }).collect();
    Section::of(items)
}

/// *path* opened for reading without following ANY link on the way (each folder opened with
/// `O_NOFOLLOW` from the one before it, the file itself too) and only if it is a regular file, or why not.
///
/// WHY the last part is first opened with `O_PATH`: an `O_PATH` descriptor never opens the file
/// itself (no driver's open runs), so a device, FIFO or socket is refused from its `fstat` before
/// anything can act — a watchdog device arms on open and reboots the machine when closed (review
/// round 3, #13). Only a regular file is then opened for reading, through `/proc/self/fd/N`: the
/// very file that was checked, never a name that could have been swapped since.
pub fn open_no_links(path: &str) -> Result<File, String> {
    let open = |dir: libc::c_int, name: &str, flags: libc::c_int| -> Result<libc::c_int, String> {
        let name = CString::new(name).map_err(|_| "a path holds no NUL".to_string())?;
        // SAFETY: a valid C string relative to an open directory descriptor (or AT_FDCWD for "/").
        let fd = unsafe { libc::openat(dir, name.as_ptr(), flags | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        if fd < 0 { Err(std::io::Error::last_os_error().to_string()) } else { Ok(fd) }
    };
    let close = |fd: libc::c_int| unsafe { libc::close(fd) };   // SAFETY: our own descriptor
    let parts: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    if parts.is_empty() {
        return Err("not a regular file".into());
    }
    let mut dir = open(libc::AT_FDCWD, "/", libc::O_PATH | libc::O_DIRECTORY)?;
    for (index, part) in parts.iter().enumerate() {
        let last = index + 1 == parts.len();
        let flags = if last { libc::O_PATH } else { libc::O_PATH | libc::O_DIRECTORY };
        let next = open(dir, part, flags).map_err(|why| {
            close(dir);
            if why.contains("os error 40") || why.contains("os error 20") { "a part of the path is a link: links are never followed".to_string() } else { why }
        })?;
        close(dir);
        dir = next;
    }
    // SAFETY: dir is an open O_PATH descriptor we own from here on; dropping it closes it.
    let handle = unsafe { File::from_raw_fd(dir) };
    if !handle.metadata().map(|m| m.file_type().is_file()).unwrap_or(false) {
        return Err("not a regular file: only regular files are opened".into());
    }
    let reopen = format!("/proc/self/fd/{dir}");
    std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC).open(&reopen)
        .map_err(|error| format!("the file could not be opened for reading: {error}"))
}

/// `file-hash <path>`: the file's size, time, mode, owner and SHA-256.
pub fn file_hash(path: &str) -> Section {
    match open_no_links(path) {
        Ok(file) => match file.metadata() {
            Ok(meta) => Section::of(vec![files::file_item(path, file, &meta)]),
            Err(error) => Section::unread(&error.to_string()),
        },
        Err(why) => Section::unread(&why),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Review round 3, #13: only a regular file is ever opened for `file-hash`; anything else is
    /// refused from an `O_PATH` look, before any open could act (a FIFO here stands for a device).
    #[test]
    fn file_hash_opens_a_regular_file_and_refuses_a_fifo_and_a_device() {
        let dir = std::env::temp_dir().join(format!("bb-places-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("plain");
        std::fs::write(&file, b"abc").unwrap();
        let section = file_hash(file.to_str().unwrap());
        assert!(section.complete, "{}", section.reason);
        assert_eq!(section.items[0]["size"], json!(3));
        let fifo = dir.join("fifo");
        let name = CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        for refused in [fifo.to_str().unwrap(), "/dev/null"] {
            let section = file_hash(refused);
            assert!(!section.complete && section.reason.contains("only regular files"), "{refused}: {}", section.reason);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
