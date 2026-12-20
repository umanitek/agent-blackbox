//! The `blackbox-inspect` account and program, kept only while an organisation enables
//! inspections (an organisation authority naming the account, `ssh_access::control`), and taken
//! out exactly as they were added.
//!
//! * **The account**: a system account with no password that can ever match (`*`, which sshd does
//!   not read as locked), home `/` (root's, so nothing can be written there), and this program as
//!   its login shell — so sshd's `<shell> -c <forced command>` runs the collector itself and no
//!   shell is ever reached. It joins `systemd-journal` when that group exists, so `journal <unit>`
//!   can read the system journal. An account of that name that Blackbox did not create is used,
//!   never changed and never removed.
//! * **The program**: a copy of the installed helper beside it ([`PROGRAM`], started under that
//!   name it is the collector), owned by root and the account's group, mode 0750 (nobody else may
//!   run it), with the file capabilities `cap_dac_read_search` and `cap_sys_ptrace` (read every
//!   file and every process's `/proc` entries; nothing else — it never writes). Written aside and
//!   swapped in by rename, like every file the helper writes for sshd.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

use crate::command;
use crate::inspect::INSPECT_USER;

/// Where the collector is placed (the ForceCommand and the account's shell).
pub const PROGRAM: &str = "/usr/local/libexec/blackbox/blackbox-inspect";
pub const PASSWD: &str = "/etc/passwd";
pub const GROUP: &str = "/etc/group";
pub const JOURNAL_GROUP: &str = "systemd-journal";
pub const USERADD: &str = "useradd";
pub const USERDEL: &str = "userdel";
const PROGRAM_MODE: u32 = 0o750;
/// `security.capability`, revision 2, effective: CAP_DAC_READ_SEARCH (2) and CAP_SYS_PTRACE (19).
const VFS_CAP_REVISION_2: u32 = 0x0200_0000;
const VFS_CAP_FLAGS_EFFECTIVE: u32 = 0x1;
const CAPS: u32 = (1 << 2) | (1 << 19);

/// What [`ensure`] added (only that is ever removed).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Placed {
    pub account_added: bool,
    pub program_placed: bool,
    /// What did not work but did not stop the rest (the capabilities on a file system without them).
    pub note: Option<String>,
}

/// The `security.capability` value for [`CAPS`] (little-endian `vfs_cap_data`).
pub fn capability_bytes() -> Vec<u8> {
    [VFS_CAP_REVISION_2 | VFS_CAP_FLAGS_EFFECTIVE, CAPS, 0, 0, 0].iter().flat_map(|word| word.to_le_bytes()).collect()
}

/// The account's line in *passwd*: (uid, gid, shell), when there is one.
pub fn account_in(passwd: &str) -> Option<(u32, u32, String)> {
    passwd.lines().find_map(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        (fields.len() >= 7 && fields[0] == INSPECT_USER).then(|| Some((fields[2].parse().ok()?, fields[3].parse().ok()?, fields[6].to_string()))).flatten()
    })
}

/// Whether *groups* (`/etc/group`) has a group named *name*.
pub fn has_group(groups: &str, name: &str) -> bool {
    groups.lines().any(|line| line.split(':').next() == Some(name))
}

fn read(path: &str) -> String {
    crate::safe_read::read_regular(Path::new(path), 4 << 20).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default()
}

fn run(program: &str, args: &[&str]) -> Result<(), String> {
    let out = command::output(Command::new(program).env_clear().args(args), command::TIMEOUT).map_err(|e| format!("{program}: {e}"))?;
    if out.status.success() { Ok(()) } else { Err(format!("{program}: {}", String::from_utf8_lossy(&out.stderr).trim())) }
}

/// The `useradd` arguments for the account (*journal*: the journal group exists).
pub fn useradd_args(journal: bool) -> Vec<&'static str> {
    let mut args = vec!["--system", "--no-create-home", "--home-dir", "/", "--shell", PROGRAM, "--user-group", "--password", "*",
                        "--comment", "Blackbox read-only inspections"];
    if journal {
        args.extend(["--groups", JOURNAL_GROUP]);
    }
    args.push(INSPECT_USER);
    args
}

fn place_program(gid: u32) -> Result<Option<String>, String> {
    let source = std::env::current_exe().map_err(|e| format!("the helper's own program: {e}"))?;
    let bytes = fs::read(&source).map_err(|e| format!("{}: {e}", source.display()))?;
    let target = Path::new(PROGRAM);
    let aside = target.with_extension("blackbox-new");
    let _ = fs::remove_file(&aside);
    let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o700).open(&aside).map_err(|e| e.to_string())?;
    file.write_all(&bytes).and_then(|_| file.sync_all()).map_err(|e| e.to_string())?;
    drop(file);
    std::os::unix::fs::chown(&aside, Some(0), Some(gid)).map_err(|e| e.to_string())?;
    fs::set_permissions(&aside, fs::Permissions::from_mode(PROGRAM_MODE)).map_err(|e| e.to_string())?;
    // After chown (a chown clears file capabilities).
    let name = std::ffi::CString::new(aside.to_string_lossy().as_bytes()).map_err(|e| e.to_string())?;
    let caps = capability_bytes();
    // SAFETY: a valid path and a buffer of its own length.
    let set = unsafe { libc::setxattr(name.as_ptr(), c"security.capability".as_ptr(), caps.as_ptr().cast(), caps.len(), 0) };
    let note = (set != 0).then(|| format!("the collector's read capabilities could not be set ({}): it reads only what its account may",
                                         std::io::Error::last_os_error()));
    fs::rename(&aside, target).map_err(|e| e.to_string())?;
    Ok(note)
}

/// Makes the account and the program exist. *owned*: what an earlier [`ensure`] added (kept so
/// undo still removes it).
pub fn ensure(owned: &Placed) -> Result<Placed, String> {
    let mut added_now = false;
    if account_in(&read(PASSWD)).is_none() {
        run(USERADD, &useradd_args(has_group(&read(GROUP), JOURNAL_GROUP)))?;
        added_now = true;
    }
    let placed = account_in(&read(PASSWD)).ok_or_else(|| "the blackbox-inspect account was not found after it was made".to_string())
        .and_then(|(_, gid, _)| place_program(gid));
    match placed {
        Ok(note) => Ok(Placed { account_added: owned.account_added || added_now, program_placed: true, note }),
        Err(error) => {
            if added_now {
                let _ = run(USERDEL, &[INSPECT_USER]);   // only what this call added is taken back
            }
            Err(error)
        }
    }
}

/// Takes out what *placed* says was added: the program, then the account (only Blackbox's own).
pub fn remove(placed: &Placed) -> Result<(), String> {
    if placed.program_placed {
        match fs::remove_file(PROGRAM) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(format!("{PROGRAM}: {error}")),
            _ => {}
        }
    }
    if placed.account_added && account_in(&read(PASSWD)).is_some() {
        run(USERDEL, &[INSPECT_USER])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_account_is_a_system_account_whose_shell_is_the_collector_and_has_no_usable_password() {
        let args = useradd_args(true);
        let joined = args.join(" ");
        assert!(joined.contains("--system --no-create-home --home-dir / --shell /usr/local/libexec/blackbox/blackbox-inspect"));
        assert!(joined.contains("--password *") && joined.ends_with("--groups systemd-journal blackbox-inspect"));
        assert!(!useradd_args(false).contains(&"--groups"));
    }

    #[test]
    fn the_capability_value_is_revision_2_effective_with_read_search_and_ptrace_only() {
        let bytes = capability_bytes();
        assert_eq!(bytes.len(), 20);
        assert_eq!(u32::from_le_bytes(bytes[0..4].try_into().unwrap()), 0x0200_0001);
        assert_eq!(u32::from_le_bytes(bytes[4..8].try_into().unwrap()), (1 << 2) | (1 << 19));
        assert!(bytes[8..].iter().all(|b| *b == 0), "nothing inheritable, nothing above bit 31");
    }

    #[test]
    fn the_account_and_groups_are_read_from_their_files() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\nblackbox-inspect:x:998:997:Blackbox:/:/usr/local/libexec/blackbox/blackbox-inspect\n";
        assert_eq!(account_in(passwd), Some((998, 997, PROGRAM.to_string())));
        assert_eq!(account_in("root:x:0:0:root:/root:/bin/bash\n"), None);
        assert!(has_group("adm:x:4:\nsystemd-journal:x:101:\n", JOURNAL_GROUP) && !has_group("adm:x:4:\n", JOURNAL_GROUP));
    }
}
