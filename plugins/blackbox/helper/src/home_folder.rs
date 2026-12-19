//! A folder under a person's home, opened by root part by part and held (LOOP-003 N16, CWE-59).
//!
//! [`crate::safe_read`] refuses a link only as the LAST part of a path: every folder before it is
//! followed. A person who made `~/.ssh` or `~/.config` a link to a root folder had root read (and,
//! for a key removal, rewrite) root's own files as theirs. [`open_below`] opens the home as the
//! system names it (a home may sit behind a system link: Silverblue's /home is /var/home), then
//! each part below it with `O_NOFOLLOW`. A part that is a link is followed only into a folder the
//! PERSON owns (their own stow-style dotfiles, or an agent's planted folder: what runs from there
//! must still be seen), never when the person is root (a root-owned SFTP-chroot home), and never
//! into anyone else's folder. Everything after is done on the held descriptor (`openat`,
//! `fstatat`, `renameat`), so a folder swapped for a link after the walk is never reached.
//!
//! Hard links: a person can not hard-link a root file into their home while the kernel's
//! `fs.protected_hardlinks` is on (every major distribution's default; macOS has no such switch,
//! but a person can only hard-link files on the same volume they can already read). The readers
//! here do not defend against it beyond that setting.
//!
//! Usage:
//! ```text
//! let folder = home_folder::open_below(Path::new("/home/me"), ".ssh", 1000)?;
//! let bytes = folder.read_regular("authorized_keys", 1 << 20);
//! ```

use std::ffi::CString;
use std::fs::File;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::path::Path;

/// Why a folder was not opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotOpened {
    /// A part of it does not exist (nothing to look at).
    Missing,
    /// A part is a link into a folder the person does not own, not a folder, or unreadable.
    Refused(String),
}

/// A folder held open; its entries are named relative to it.
#[derive(Debug)]
pub struct HomeFolder {
    dir: File,
}

impl AsRawFd for HomeFolder {
    fn as_raw_fd(&self) -> RawFd {
        self.dir.as_raw_fd()
    }
}

/// Opens *base* (absolute; links in it followed: the system's own), then the folder *relative*
/// below it part by part. A link below the base is followed only into a folder owned by *person*
/// (a uid), never when *person* is 0.
pub fn open_below(base: &Path, relative: &str, person: u32) -> Result<HomeFolder, NotOpened> {
    if !base.is_absolute() || relative.starts_with('/') {
        return Err(NotOpened::Refused("an absolute base and a relative folder".into()));
    }
    let base_c = c_name(&base.to_string_lossy())?;
    // SAFETY: a valid C string; the descriptor is owned by `held` at once.
    let fd = unsafe { libc::open(base_c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(not_opened(std::io::Error::last_os_error()));
    }
    // SAFETY: fd is ours; File closes it on every path from here.
    let mut held = unsafe { File::from_raw_fd(fd) };
    for part in relative.split('/').filter(|part| !part.is_empty() && *part != ".") {
        if part == ".." {
            return Err(NotOpened::Refused("a path holds no ..".into()));
        }
        let next = match open_dir_at(held.as_raw_fd(), part, true) {
            Ok(fd) => fd,
            // ELOOP: a link; ENOTDIR: a link to a non-folder, or a file. Followed only into the person's own folder.
            Err(error) if matches!(error.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) => {
                // A link whose target can not be opened (dangling, or unreadable) is REFUSED, never
                // "missing" (review, the Linux tester's round 7): read as missing, a linked ~/.ssh read
                // no keys and the inventory still said it was complete.
                let fd = open_dir_at(held.as_raw_fd(), part, false)
                    .map_err(|error| NotOpened::Refused(format!("{part} is a link that could not be followed: {error}")))?;
                // SAFETY: fd is ours; dropping the File closes it.
                let reached = unsafe { File::from_raw_fd(fd) };
                if person == 0 || owner(&reached) != Some(person) {
                    return Err(NotOpened::Refused(format!("{part} is a link to a folder its person does not own: not followed")));
                }
                held = reached;
                continue;
            }
            Err(error) => return Err(not_opened(error)),
        };
        // SAFETY: next is ours; the previous File is closed by the assignment.
        held = unsafe { File::from_raw_fd(next) };
    }
    Ok(HomeFolder { dir: held })
}

impl HomeFolder {
    /// The facts of the entry *name* itself (a link is not followed); None when it is missing.
    pub fn stat(&self, name: &str) -> Option<libc::stat> {
        let name = c_name(name).ok()?;
        // SAFETY: fstatat into a zeroed buffer owned here, on our open directory.
        let mut facts: libc::stat = unsafe { std::mem::zeroed() };
        let done = unsafe { libc::fstatat(self.dir.as_raw_fd(), name.as_ptr(), &mut facts, libc::AT_SYMLINK_NOFOLLOW) };
        (done == 0).then_some(facts)
    }

    /// The bytes of the entry *name* if it is a regular file (never a link, FIFO, device or
    /// folder) no larger than *cap*; None otherwise.
    pub fn read_regular(&self, name: &str, cap: u64) -> Option<Vec<u8>> {
        let file = self.open_at(name, libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK, 0).ok()?;
        let meta = file.metadata().ok()?;
        if !meta.file_type().is_file() || meta.len() > cap {
            return None;
        }
        let mut bytes = Vec::with_capacity(meta.len() as usize);
        file.take(cap).read_to_end(&mut bytes).ok()?;
        Some(bytes)
    }

    /// A new file *name* with *mode*, never through a link and never over an existing entry.
    pub fn create_new(&self, name: &str, mode: u32) -> std::io::Result<File> {
        self.open_at(name, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW, mode)
    }

    /// Removes the entry *name* (a file or link, never a folder); a missing one is fine.
    pub fn remove(&self, name: &str) -> std::io::Result<()> {
        let name = c_name(name).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
        // SAFETY: a valid C string relative to our open directory.
        if unsafe { libc::unlinkat(self.dir.as_raw_fd(), name.as_ptr(), 0) } == 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ENOENT) { Ok(()) } else { Err(error) }
    }

    /// Renames *from* to *to*, both in this folder (atomic: the swap of an aside file).
    pub fn rename(&self, from: &str, to: &str) -> std::io::Result<()> {
        let (from, to) = (c_name(from), c_name(to));
        let (Ok(from), Ok(to)) = (from, to) else { return Err(std::io::Error::from_raw_os_error(libc::EINVAL)) };
        let fd = self.dir.as_raw_fd();
        // SAFETY: valid C strings relative to our open directory.
        if unsafe { libc::renameat(fd, from.as_ptr(), fd, to.as_ptr()) } == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
    }

    fn open_at(&self, name: &str, flags: libc::c_int, mode: u32) -> std::io::Result<File> {
        if name.is_empty() || name.contains('/') || name == "." || name == ".." {
            return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
        }
        let name = c_name(name).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
        // SAFETY: a valid C string relative to our open directory.
        let fd = unsafe { libc::openat(self.dir.as_raw_fd(), name.as_ptr(), flags | libc::O_CLOEXEC, mode as libc::c_uint) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: fd is ours.
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}

fn open_dir_at(dir: RawFd, name: &str, no_follow: bool) -> std::io::Result<RawFd> {
    let name = c_name(name).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | if no_follow { libc::O_NOFOLLOW } else { 0 };
    // SAFETY: a valid C string relative to an open directory descriptor.
    let fd = unsafe { libc::openat(dir, name.as_ptr(), flags) };
    if fd < 0 { Err(std::io::Error::last_os_error()) } else { Ok(fd) }
}

fn owner(file: &File) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    file.metadata().ok().map(|meta| meta.uid())
}

fn c_name(name: &str) -> Result<CString, NotOpened> {
    CString::new(name).map_err(|_| NotOpened::Refused("a path holds no NUL".into()))
}

fn not_opened(error: std::io::Error) -> NotOpened {
    if error.raw_os_error() == Some(libc::ENOENT) { NotOpened::Missing } else { NotOpened::Refused(error.to_string()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, MetadataExt};

    fn me() -> u32 {
        // SAFETY: getuid has no failure mode.
        unsafe { libc::getuid() }
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("bb-home-folder-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("home")).unwrap();
        dir
    }

    #[test]
    fn a_link_is_followed_only_into_the_persons_own_folder() {
        let root = scratch("own");
        std::fs::create_dir_all(root.join("dotfiles/ssh")).unwrap();
        std::fs::write(root.join("dotfiles/ssh/authorized_keys"), "k\n").unwrap();
        symlink(root.join("dotfiles/ssh"), root.join("home/.ssh")).unwrap();
        let home = root.join("home");
        let folder = open_below(&home, ".ssh", me()).unwrap();
        assert_eq!(folder.read_regular("authorized_keys", 64).as_deref(), Some(&b"k\n"[..]), "the person's own stow-style link");
        // Keyed on the person, never on whoever owns the base: another uid (or root) follows nothing.
        assert!(matches!(open_below(&home, ".ssh", me() + 1), Err(NotOpened::Refused(_))), "not that person's folder");
        assert!(matches!(open_below(&home, ".ssh", 0), Err(NotOpened::Refused(_))), "root follows no link");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_link_into_roots_folder_is_refused_and_a_missing_part_is_missing() {
        let root = scratch("root");
        let home = root.join("home");
        let etc_owner = std::fs::metadata("/etc").unwrap().uid();
        symlink("/etc", home.join(".ssh")).unwrap();
        if etc_owner != me() {
            assert!(matches!(open_below(&home, ".ssh", me()), Err(NotOpened::Refused(_))), "a link into /etc");
        }
        assert_eq!(open_below(&home, ".config/systemd/user", me()).unwrap_err(), NotOpened::Missing);
        // A DANGLING link is refused, never missing: a reader must say it could not tell.
        symlink(root.join("nowhere"), home.join(".gnupg")).unwrap();
        assert!(matches!(open_below(&home, ".gnupg", me()), Err(NotOpened::Refused(_))), "a dangling link");
        assert!(matches!(open_below(&home, "../home", me()), Err(NotOpened::Refused(_))));
        assert!(matches!(open_below(Path::new("relative"), "x", me()), Err(NotOpened::Refused(_))));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn entries_are_read_created_and_renamed_through_the_held_folder() {
        let root = scratch("ops");
        let home = root.join("home");
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        std::fs::write(home.join(".ssh/keys"), "a\n").unwrap();
        symlink("/etc/hosts", home.join(".ssh/linked")).unwrap();
        let folder = open_below(&home, ".ssh", me()).unwrap();
        assert!(folder.read_regular("linked", 1 << 20).is_none(), "a final link is never read");
        assert!(folder.stat("linked").is_some() && folder.stat("gone").is_none());
        assert!(folder.create_new("linked", 0o600).is_err(), "never created through a link");
        use std::io::Write;
        folder.create_new("keys.new", 0o600).unwrap().write_all(b"b\n").unwrap();
        folder.rename("keys.new", "keys").unwrap();
        assert_eq!(std::fs::read_to_string(home.join(".ssh/keys")).unwrap(), "b\n");
        folder.remove("linked").unwrap();
        folder.remove("linked").unwrap();
        assert!(folder.read_regular("../home/.ssh/keys", 64).is_none(), "one entry name only");
        std::fs::remove_dir_all(&root).unwrap();
    }
}
