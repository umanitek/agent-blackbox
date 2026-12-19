//! Folders and files read by held descriptor: listed and opened relative to a folder already open,
//! never by path again, so nothing below it can be swapped for a link between a check and a read
//! (N32, CWE-59: the inspection's recent files and findings logs read by name went through links a
//! person planted in their home or in /tmp into root's folders).
//!
//! Usage: open a place's root once ([`open_root`] for the system's own folders, or the no-link home
//! walk `crate::home_folder::open_below` then [`dup_of`]), then [`names`] lists it, [`stat_at`]
//! says what an entry is (never following it), [`open_dir_at`] goes one folder down and
//! [`open_file_at`] opens a regular file — every open is `O_NOFOLLOW | O_NONBLOCK`, so a link is
//! refused and a FIFO never blocks. Portable (`fdopendir`, `openat`, `fstatat`): macOS runs the tests.

use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::{File, Metadata};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// The folder at *path*, a system place whose own path is root's (a link in it is the
/// administrator's); None when it is not a folder.
pub fn open_root(path: &Path) -> Option<File> {
    let name = CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: a valid C string; the descriptor is owned by the File at once.
    let fd = unsafe { libc::open(name.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NONBLOCK) };
    // SAFETY: fd is ours when non-negative.
    (fd >= 0).then(|| unsafe { File::from_raw_fd(fd) })
}

/// A File of its own for the open folder *held* (a duplicate descriptor).
pub fn dup_of(held: &impl AsRawFd) -> Option<File> {
    // SAFETY: duplicating an open descriptor; the copy is owned by the File at once.
    let fd = unsafe { libc::fcntl(held.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    // SAFETY: fd is ours when non-negative.
    (fd >= 0).then(|| unsafe { File::from_raw_fd(fd) })
}

/// The names in the folder held by *dir* (never `.` or `..`): its own listing, read through a copy
/// of its descriptor.
pub fn names(dir: &File) -> Vec<OsString> {
    let Some(copy) = dup_of(dir) else { return Vec::new() };
    let fd = std::os::fd::IntoRawFd::into_raw_fd(copy);
    // SAFETY: fd is an open folder descriptor we own; fdopendir takes it over (closedir closes it).
    let stream = unsafe { libc::fdopendir(fd) };
    if stream.is_null() {
        // SAFETY: fdopendir failed, so the descriptor is still ours to close.
        unsafe { libc::close(fd) };
        return Vec::new();
    }
    // SAFETY: a valid stream; the copy shares the folder's offset, so start from the beginning.
    unsafe { libc::rewinddir(stream) };
    let mut out = Vec::new();
    loop {
        // SAFETY: a valid stream; an entry is valid until the next readdir on it.
        let entry = unsafe { libc::readdir(stream) };
        if entry.is_null() {
            break;
        }
        // SAFETY: d_name is a NUL-terminated name inside the entry readdir returned.
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
        if name != b"." && name != b".." {
            out.push(OsStr::from_bytes(name).to_os_string());
        }
    }
    // SAFETY: closes the stream and the descriptor it owns.
    unsafe { libc::closedir(stream) };
    out
}

/// What the entry *name* in *dir* is (a link is described, never followed).
pub fn stat_at(dir: &File, name: &OsStr) -> Option<libc::stat> {
    let name = CString::new(name.as_bytes()).ok()?;
    // SAFETY: an all-zero stat is a valid value for fstatat to fill.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: a valid folder descriptor, C string and out pointer.
    (unsafe { libc::fstatat(dir.as_raw_fd(), name.as_ptr(), &mut stat, libc::AT_SYMLINK_NOFOLLOW) } == 0).then_some(stat)
}

fn open_at(dir: &File, name: &OsStr, flags: libc::c_int) -> Option<File> {
    let name = CString::new(name.as_bytes()).ok()?;
    if name.as_bytes().contains(&b'/') {
        return None;   // one name, never a path
    }
    // SAFETY: a valid folder descriptor and C string; the descriptor is owned by the File at once.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC) };
    // SAFETY: fd is ours when non-negative.
    (fd >= 0).then(|| unsafe { File::from_raw_fd(fd) })
}

/// The folder *name* in *dir*, opened one level down (a link is refused).
pub fn open_dir_at(dir: &File, name: &OsStr) -> Option<File> {
    open_at(dir, name, libc::O_RDONLY | libc::O_DIRECTORY)
}

/// The regular file *name* in *dir* and its metadata (a link, a FIFO or a device is refused).
pub fn open_file_at(dir: &File, name: &OsStr) -> Option<(File, Metadata)> {
    let file = open_at(dir, name, libc::O_RDONLY)?;
    let meta = file.metadata().ok()?;
    meta.is_file().then_some((file, meta))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn a_held_folder_is_listed_and_opened_below_without_following_a_link() {
        let dir = std::env::temp_dir().join(format!("bb-held-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("file"), b"abc").unwrap();
        std::os::unix::fs::symlink("/etc", dir.join("link")).unwrap();
        let root = open_root(&dir).unwrap();
        let mut found = names(&root);
        found.sort();
        assert_eq!(found, ["file", "link", "sub"].map(OsString::from));
        assert!(open_file_at(&root, OsStr::new("file")).is_some());
        assert!(open_dir_at(&root, OsStr::new("sub")).is_some());
        assert!(open_dir_at(&root, OsStr::new("link")).is_none(), "a link is never gone through");
        assert!(open_file_at(&root, OsStr::new("link")).is_none());
        let link = stat_at(&root, OsStr::new("link")).unwrap();
        assert_eq!(link.st_mode & libc::S_IFMT, libc::S_IFLNK);
        assert_eq!(names(&root).len(), 3, "listing twice reads the whole folder again");
        let _ = fs::remove_dir_all(&dir);
    }
}
