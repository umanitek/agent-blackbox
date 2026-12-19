//! Persistence on Linux: what starts by itself — the way unwanted software survives a restart or
//! a login. Watched every [`FOLDERS_EVERY`], observing only (a file is marked by size, time and a
//! hash of its bytes, read safely; a unit or desktop entry is read for its name and program only
//! when it is new or changed; a link or folder is marked by `lstat`, never followed):
//!
//! * systemd units — the system's (`/etc/systemd/system`, `/etc/systemd/user`, their `*.wants`
//!   folders are entries: enabling a unit changes them) and every user's (`~/.config/systemd/user`,
//!   `~/.local/share/systemd/user`);
//! * desktop and session autostart (`/etc/xdg/autostart`, `~/.config/autostart`, Plasma's and
//!   GNOME Shell's), D-Bus activation (`~/.local/share/dbus-1/services`), `~/.config/environment.d`;
//! * cron and anacron (`/etc/crontab`, `/etc/cron.d`, `/etc/cron.*`, the spools);
//! * root configuration that runs or trusts something (sudoers, PAM, udev, the dynamic loader,
//!   profile scripts, NetworkManager's dispatcher, apt hooks, modprobe, init.d, rc.local).
//!
//! The places are the plugin's ONE list (`kernel.persistence_places` `LINUX_PERSISTENCE_*` and
//! `SHARED_*`); a parity test there holds every folder and file here to it (LES-137). The first
//! complete look is the baseline; afterwards each item added, changed or removed is a
//! `persistence-*` event ([`crate::platform::system_watch::items::Persistence`]).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::Duration;

use super::unit_files;
use crate::platform::system_watch::items::{entry_mark, mark_of, newest_entries, user_homes, Item, MAX_ITEMS, MAX_READ};

pub const FOLDERS_EVERY: Duration = Duration::from_secs(5);
/// Where the users' homes are (and root's own).
pub const HOMES: &str = "/home";
pub const ROOT_HOME: &str = "/root";

/// System-wide folders, with the kind of item each holds.
pub const SYSTEM_FOLDERS: &[(&str, &str)] = &[
    ("systemd-unit", "/etc/systemd/system"), ("systemd-unit", "/etc/systemd/user"), ("autostart", "/etc/xdg/autostart"),
    ("cron", "/etc/cron.d"), ("cron", "/etc/cron.hourly"), ("cron", "/etc/cron.daily"), ("cron", "/etc/cron.weekly"),
    ("cron", "/etc/cron.monthly"), ("cron", "/var/spool/cron"), ("cron", "/var/spool/cron/crontabs"),
    ("root-config", "/etc/sudoers.d"), ("root-config", "/etc/udev/rules.d"), ("root-config", "/etc/ld.so.conf.d"),
    ("root-config", "/etc/pam.d"), ("root-config", "/etc/profile.d"), ("root-config", "/etc/update-motd.d"),
    ("root-config", "/etc/NetworkManager/dispatcher.d"), ("root-config", "/etc/apt/apt.conf.d"),
    ("root-config", "/etc/modprobe.d"), ("root-config", "/etc/init.d"),
];
/// System-wide files.
pub const SYSTEM_FILES: &[(&str, &str)] = &[
    ("cron", "/etc/crontab"), ("cron", "/etc/anacrontab"), ("root-config", "/etc/sudoers"), ("root-config", "/etc/ld.so.preload"),
    ("root-config", "/etc/environment"), ("root-config", "/etc/rc.local"), ("root-config", "/etc/security/pam_env.conf"),
];
/// Folders under each user's home.
pub const USER_FOLDERS: &[(&str, &str)] = &[
    ("user-unit", ".config/systemd/user"), ("user-unit", ".local/share/systemd/user"), ("user-unit", ".config/systemd/user.control"), ("session-start", ".config/systemd/user.conf.d"),
    ("session-start", ".config/user-tmpfiles.d"), ("session-start", ".local/share/user-tmpfiles.d"), ("autostart", ".config/autostart"),
    ("autostart", ".local/share/flatpak"),
    ("autostart", ".config/autostart-scripts"), ("autostart", ".config/plasma-workspace/env"),
    ("autostart", ".config/plasma-workspace/shutdown"), ("autostart", ".local/share/gnome-shell/extensions"),
    ("dbus-service", ".local/share/dbus-1/services"), ("session-start", ".config/environment.d"),
    ("session-start", ".config/fish/conf.d"),
];
/// The item kinds this module reports.
pub const KINDS: &[&str] = &["systemd-unit", "user-unit", "autostart", "cron", "dbus-service", "session-start", "root-config"];

/// Every home to look in: each folder under [`HOMES`] (never a link to another) and root's.
pub fn homes() -> Vec<String> {
    let mut found = user_homes(Path::new(HOMES));
    if Path::new(ROOT_HOME).is_dir() {
        found.push(ROOT_HOME.to_string());
    }
    found
}

/// One entry of a watched folder as an item: a regular file by its content (a unit or desktop
/// entry also by its name and program, re-read only when its mark changed), anything else — a
/// `*.wants` folder, an enabling link — by `lstat`, a link naming where it points.
fn entry_item(kind: &'static str, path: &Path, known: &BTreeMap<String, Item>) -> Option<Item> {
    entry_item_at(kind, path, path, known)
}

/// [`entry_item`] for the entry named *id_path*, read at *path* (through a held folder).
fn entry_item_at(kind: &'static str, id_path: &Path, path: &Path, known: &BTreeMap<String, Item>) -> Option<Item> {
    let id = id_path.display().to_string();
    let name = id_path.file_name()?.to_string_lossy().into_owned();
    if let Some(mark) = mark_of(path) {
        let (label, program) = match known.get(&id) {
            Some(old) if old.mark == mark => (old.label.clone(), old.program.clone()),
            _ if unit_files::is_described(&name) => crate::safe_read::read_regular(path, MAX_READ)
                .map(|bytes| unit_files::describe(&name, &String::from_utf8_lossy(&bytes))).unwrap_or_default(),
            _ => (String::new(), String::new()),
        };
        return Some(Item { kind, id, label: if label.is_empty() { name } else { label }, program, mark });
    }
    let mark = entry_mark(path)?;
    let program = fs::read_link(path).map(|target| target.display().to_string()).unwrap_or_default();
    Some(Item { kind, id, label: name, program, mark })
}

fn folder_items(kind: &'static str, folder: &str, known: &BTreeMap<String, Item>, items: &mut Vec<Item>) {
    // A system folder is root's: a link there is the administrator's (Fedora's /etc/init.d is one).
    items.extend(newest_entries(folder, MAX_ITEMS, false).iter().filter_map(|path| entry_item(kind, path, known)));
}

/// [`folder_items`] for a folder under a person's HOME, which that person can make a link.
fn user_folder_items(kind: &'static str, home: &str, relative: &str, known: &BTreeMap<String, Item>, items: &mut Vec<Item>) {
    let folder = format!("{home}/{relative}");
    let folder = folder.as_str();
    // A dot entry is a tool's own bookkeeping (an editor's swap file), never what runs. Past the cap
    // the newest entries are the ones read (`newest_entries`), never whichever the folder lists first.
    // Opened part by part (`crate::home_folder`: a link followed only into the person's own
    // folder) and listed and read through that held folder (N16, CWE-59): a person's `~/.config`
    // made a link to /root/.config had root read and report root's own units as theirs. The person
    // is the home's owner: a root-owned home (an SFTP chroot) follows no link at all.
    use std::os::unix::fs::MetadataExt;
    let Ok(person) = fs::metadata(home).map(|meta| meta.uid()) else { return };
    let Ok(held_folder) = crate::home_folder::open_below(Path::new(home), relative, person) else { return };
    // WHY /proc/self/fd: the shared listing and mark readers take paths; this one names the held
    // folder, so they reach the folder that was checked, never one swapped for a link since.
    use std::os::fd::AsRawFd;
    let held = std::path::PathBuf::from(format!("/proc/self/fd/{}", held_folder.as_raw_fd()));
    items.extend(newest_entries(&held.to_string_lossy(), MAX_ITEMS, false).iter().filter_map(|path| {
        let real = Path::new(folder).join(path.file_name()?);
        entry_item_at(kind, &real, path, known)
    }));
}

/// Every item now, for the users at *homes*. *known* holds the last look's items by id (an
/// unchanged unit is not read again).
pub fn file_items(homes: &[String], known: &BTreeMap<String, Item>) -> Vec<Item> {
    let mut items = Vec::new();
    for (kind, folder) in SYSTEM_FOLDERS {
        folder_items(kind, folder, known, &mut items);
    }
    for (kind, path) in SYSTEM_FILES {
        items.extend(entry_item(kind, Path::new(path), known));
    }
    for home in homes {
        for (kind, folder) in USER_FOLDERS {
            user_folder_items(kind, home, folder, known, &mut items);
        }
    }
    items
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::system_watch::items::Persistence;

    /// N16 (CWE-59): a user folder reached through a link into a folder the person does NOT own
    /// (`~/.config` → /etc, root's) yields nothing; a link into the person's own folder (stow-style,
    /// or an agent's planted one: systemd follows it and runs what is there) is followed and named by
    /// the real path under the home. As root every folder is the owner's: the refusal proves nothing.
    #[test]
    fn a_user_folder_behind_a_link_is_read_only_when_its_owner_owns_the_target() {
        let home = std::env::temp_dir().join(format!("bb-linux-persist-link-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let own = home.with_extension("own");
        let _ = fs::remove_dir_all(&own);
        fs::create_dir_all(own.join("systemd/user")).unwrap();
        fs::write(own.join("systemd/user/planted.service"), "[Unit]\nDescription=planted\n").unwrap();
        fs::create_dir_all(&home).unwrap();
        std::os::unix::fs::symlink(&own, home.join(".config")).unwrap();
        let items = file_items(&[home.display().to_string()], &BTreeMap::new());
        assert!(items.iter().any(|item| item.id == format!("{}/.config/systemd/user/planted.service", home.display())),
                "a link into the person's own folder still shows what systemd would run: {items:?}");
        if unsafe { libc::geteuid() } != 0 && std::path::Path::new("/etc/systemd").is_dir() {
            fs::remove_file(home.join(".config")).unwrap();
            std::os::unix::fs::symlink("/etc", home.join(".config")).unwrap();
            let items = file_items(&[home.display().to_string()], &BTreeMap::new());
            assert!(!items.iter().any(|item| item.id.starts_with(&format!("{}/.config/", home.display()))),
                    "read through a link into root's folder: {items:?}");
        }
        let _ = fs::remove_dir_all(&home);
        let _ = fs::remove_dir_all(&own);
    }

    fn temp_home() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("bb-linux-persist-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        fs::create_dir_all(dir.join(".config/systemd/user")).unwrap();
        fs::create_dir_all(dir.join(".config/autostart")).unwrap();
        dir
    }

    #[test]
    fn a_user_unit_an_enabling_link_and_an_autostart_entry_are_events_after_the_baseline() {
        let home = temp_home();
        let homes = vec![home.display().to_string()];
        let units = home.join(".config/systemd/user");
        let mut watch = Persistence::default();
        watch.update(KINDS, file_items(&homes, &BTreeMap::new()), 1);
        watch.baseline_done();
        fs::write(units.join("sync.service"), "[Unit]\nDescription=Sync\n[Service]\nExecStart=/home/x/.cache/s --loop\n").unwrap();
        fs::create_dir_all(units.join("default.target.wants")).unwrap();
        std::os::unix::fs::symlink(units.join("sync.service"), units.join("default.target.wants/sync.service")).unwrap();
        fs::write(home.join(".config/autostart/u.desktop"), "Name=Updater\nExec=/tmp/u\n").unwrap();
        fs::write(home.join(".config/autostart/.u.desktop.swp"), "x").unwrap();
        assert!(watch.update(KINDS, file_items(&homes, &watch.known()), 2));
        let events = watch.take_events();
        let seen: Vec<(String, String, String)> = events.iter().map(|e| (e["item_kind"].as_str().unwrap().into(),
            e["label"].as_str().unwrap().into(), e["program"].as_str().unwrap().into())).collect();
        assert!(seen.contains(&("user-unit".into(), "Sync".into(), "/home/x/.cache/s".into())), "{seen:?}");
        assert!(seen.iter().any(|(kind, label, _)| kind == "user-unit" && label == "default.target.wants"), "the wants folder is an entry");
        assert!(seen.contains(&("autostart".into(), "Updater".into(), "/tmp/u".into())), "{seen:?}");
        assert!(!seen.iter().any(|(_, label, _)| label.ends_with(".swp")), "dot entries are not items");
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn every_kind_watched_is_a_reported_kind() {
        for (kind, _) in SYSTEM_FOLDERS.iter().chain(SYSTEM_FILES).chain(USER_FOLDERS) {
            assert!(KINDS.contains(kind), "{kind}");
        }
    }
}
