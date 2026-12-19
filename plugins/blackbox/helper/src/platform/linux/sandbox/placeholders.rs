//! Placeholders made at EVERY agent start (BB-LINUX-PENDING-7649fb, HIGH): a closed place is
//! closed by a mount over it, and a missing one gets none. The plugin makes them when it syncs
//! (`shields/files/sandbox/platform/linux/placeholders.py`), but a person who later deleted one
//! (`~/.bash_profile`, `~/.ssh/rc`) left it creatable by the next agent, and their next login ran it.
//! The policy names each one with its "no-op" contents (`placeholder <mode> <hex> <path>`,
//! `placeholder-dir <path>`); this launcher makes every missing one, as the person, before it plans
//! its mounts, so the mount that closes it always has something to cover.
//!
//! Only under the person's home (passwd's, never `$HOME`), each part below it opened with
//! `O_NOFOLLOW`: a part that is a link is not followed and that placeholder is skipped (fail-open:
//! the hooks still refuse the write). Missing folders on the way are made 0700. Never over anything
//! there (`O_EXCL`); the mode is set with `fchmod`, whatever the umask.

use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use super::policy::Placeholder;

/// Makes each of *files* and *folders* that is missing under *home*; answers how many it made.
pub fn make(home: &str, files: &[Placeholder], folders: &[String]) -> usize {
    let mut made = 0;
    for folder in folders {
        if let Some(relative) = below(home, folder) {
            made += usize::from(open_folder(home, relative, true).map(|(_, created)| created).unwrap_or(false));
        }
    }
    for file in files {
        let Some(relative) = below(home, &file.path) else { continue };
        let (parent, name) = relative.rsplit_once('/').unwrap_or(("", relative));
        let Ok((dir, _)) = open_folder(home, parent, true) else { continue };
        made += usize::from(create(&dir, name, file).is_ok());
    }
    made
}

/// The part of *path* below *home* ("" never: a placeholder is never the home itself).
fn below<'a>(home: &str, path: &'a str) -> Option<&'a str> {
    let rest = path.strip_prefix(home.trim_end_matches('/'))?.strip_prefix('/')?;
    (!rest.is_empty() && !rest.split('/').any(|part| part.is_empty() || part == "." || part == "..")).then_some(rest)
}

/// *home* opened as named, then each part of *relative* with no link followed (made 0700 when
/// missing and *make* is true); answers the folder and whether a part was made.
fn open_folder(home: &str, relative: &str, make: bool) -> Result<(OwnedFd, bool), ()> {
    let open = |dir: libc::c_int, name: &CString, follow: bool| {
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | if follow { 0 } else { libc::O_NOFOLLOW };
        // SAFETY: a valid C string relative to an open directory (or AT_FDCWD for the home).
        let fd = unsafe { libc::openat(dir, name.as_ptr(), flags) };
        // SAFETY: fd is ours when non-negative.
        (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd) }).ok_or(())
    };
    let mut held = open(libc::AT_FDCWD, &CString::new(home).map_err(|_| ())?, true)?;
    let mut created = false;
    for part in relative.split('/').filter(|part| !part.is_empty()) {
        let name = CString::new(part).map_err(|_| ())?;
        if make {
            // SAFETY: a valid C string relative to our open directory; EEXIST is fine.
            if unsafe { libc::mkdirat(held.as_raw_fd(), name.as_ptr(), 0o700) } == 0 {
                created = true;
            }
        }
        held = open(held.as_raw_fd(), &name, false)?;
    }
    Ok((held, created))
}

fn create(dir: &OwnedFd, name: &str, file: &Placeholder) -> Result<(), ()> {
    let name = CString::new(name).map_err(|_| ())?;
    // SAFETY: a valid C string relative to our open directory.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(),
                                   libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC, file.mode) };
    if fd < 0 {
        return Err(());
    }
    // SAFETY: fd is ours.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: fchmod and write on our own descriptor and buffer.
    let wrote = unsafe { libc::fchmod(owned.as_raw_fd(), file.mode as libc::mode_t) } == 0
        && unsafe { libc::write(owned.as_raw_fd(), file.bytes.as_ptr().cast(), file.bytes.len()) } == file.bytes.len() as isize;
    if !wrote {
        // A cut placeholder is not "the file's absence": taken back (an empty .bash_profile stops .profile).
        // SAFETY: a valid C string relative to our open directory.
        unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) };
        return Err(());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("bb-sandbox-placeholders-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// BB-LINUX-PENDING-7649fb: a placeholder the person deleted is made again at the next start,
    /// with its contents and mode; one there is never touched; a linked folder is never followed.
    #[test]
    fn every_start_makes_each_missing_placeholder_again() {
        use std::os::unix::fs::PermissionsExt;
        let home = scratch("home");
        let home_text = home.display().to_string();
        let rc = Placeholder { path: format!("{home_text}/.ssh/rc"), mode: 0o600, bytes: b"# no-op\n".to_vec() };
        let profile = Placeholder { path: format!("{home_text}/.bash_profile"), mode: 0o644, bytes: b"# mine\n".to_vec() };
        std::fs::write(home.join(".bash_profile"), "the person's own\n").unwrap();
        let elsewhere = scratch("elsewhere");
        std::os::unix::fs::symlink(&elsewhere, home.join(".config")).unwrap();
        let linked = Placeholder { path: format!("{home_text}/.config/autostart/x.desktop"), mode: 0o644, bytes: Vec::new() };
        let made = make(&home_text, &[rc, profile, linked], &[format!("{home_text}/.config2/autostart")]);
        assert_eq!(std::fs::read(home.join(".ssh/rc")).unwrap(), b"# no-op\n");
        assert_eq!(std::fs::metadata(home.join(".ssh/rc")).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(home.join(".ssh")).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(std::fs::read_to_string(home.join(".bash_profile")).unwrap(), "the person's own\n", "never over a file there");
        assert!(std::fs::read_dir(&elsewhere).unwrap().next().is_none(), "never through a linked folder");
        assert!(home.join(".config2/autostart").is_dir());
        assert_eq!(made, 2, "the .ssh/rc file and the .config2/autostart folder");
        assert_eq!(make(&home_text, &[], &[format!("{home_text}/../etc"), "/etc/x".into()]), 0, "never outside the home");
        let _ = std::fs::remove_dir_all(&home);
        let _ = std::fs::remove_dir_all(&elsewhere);
    }
}
