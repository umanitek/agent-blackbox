//! One place by descriptor: what is at a path NOW, with no link followed on the way or at its end, and what
//! the kernel says about it. [`super::covers`] mounts from and onto these descriptors, never onto a name it
//! would look up a second time: whoever can change the folder could make the name mean another file.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// A file, a folder or a link, held open without reading it.
pub struct Exact {
    fd: OwnedFd,
    pub seen: Seen,
}

/// What `statx` says about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seen {
    /// The mount it was reached through, and whether it is that mount's top.
    pub mount: u64,
    pub mount_top: bool,
    /// Which file it is: device (major, minor) and inode.
    pub file: (u32, u32, u64),
    pub mode: u32,
    /// How many names it has (0: deleted).
    pub names: u32,
    /// When its name or its attributes last changed, since the epoch.
    pub changed: std::time::Duration,
}

impl Seen {
    fn kind(&self) -> u32 {
        self.mode & libc::S_IFMT as u32
    }
    pub fn is_folder(&self) -> bool {
        self.kind() == libc::S_IFDIR as u32
    }
    pub fn is_link(&self) -> bool {
        self.kind() == libc::S_IFLNK as u32
    }
}

impl Exact {
    /// Opens what is at absolute *path*. `ELOOP`: a folder on the way is a link. A link at the end is
    /// opened as the link it is ([`Seen::is_link`]).
    pub fn open(path: &str) -> io::Result<Exact> {
        let name = CString::new(path)?;
        // struct open_how of include/uapi/linux/openat2.h: flags, mode, resolve (Linux 5.6).
        let how: [u64; 3] = [(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64, 0, RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS];
        // SAFETY: a NUL-terminated path and a struct of the size given; the descriptor is owned below.
        let fd = unsafe { libc::syscall(SYS_OPENAT2, libc::AT_FDCWD, name.as_ptr(), how.as_ptr(), std::mem::size_of_val(&how)) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) };
        let seen = seen(fd.as_raw_fd(), c"", libc::AT_EMPTY_PATH)?;
        Ok(Exact { fd, seen })
    }

    /// What is at *path*, cheaply: a link at its end is not followed, one on the way is. Only to compare with
    /// what [`Exact::open`] found before.
    pub fn look(path: &str) -> io::Result<Seen> {
        seen(libc::AT_FDCWD, &CString::new(path)?, 0)
    }

    /// Its path for a mount call, from the launcher's stage ([`super::system::stage_over`] has the host's
    /// `/proc` there: the agent's own one covers `/proc` in this namespace too).
    pub fn stage_path(&self) -> String {
        format!("{}/self/fd/{}", super::system::STAGE_PROC, self.fd.as_raw_fd())
    }

    /// The same before the stage is there, from the host's `/proc`.
    pub fn proc_path(&self) -> String {
        format!("/proc/self/fd/{}", self.fd.as_raw_fd())
    }
}

const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
/// `openat2` and `statx` by number where the libc crate names them for some targets only (openat2 has one
/// number on every architecture).
const SYS_OPENAT2: libc::c_long = 437;
const STATX_BASIC_STATS: u32 = 0x7ff;
const STATX_MNT_ID: u32 = 0x1000;
const STATX_ATTR_MOUNT_ROOT: u64 = 0x2000;

/// What is at *path* from *fd*. `Unsupported` on a kernel that does not tell mounts (before Linux 5.8).
fn seen(fd: libc::c_int, path: &std::ffi::CStr, flags: libc::c_int) -> io::Result<Seen> {
    // struct statx of include/uapi/linux/stat.h, 256 bytes.
    let mut answer = [0u64; 32];
    // SAFETY: an open descriptor (or AT_FDCWD), a NUL-terminated path and a buffer of the struct's size, aligned for its widest field.
    let done = unsafe {
        libc::syscall(libc::SYS_statx, fd, path.as_ptr(), flags | libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT, STATX_BASIC_STATS | STATX_MNT_ID,
                      answer.as_mut_ptr())
    };
    if done != 0 {
        return Err(io::Error::last_os_error());
    }
    let word = |byte: usize| {
        let whole = answer[byte / 8].to_ne_bytes();
        u32::from_ne_bytes([whole[byte % 8], whole[byte % 8 + 1], whole[byte % 8 + 2], whole[byte % 8 + 3]])
    };
    let mode = { let whole = answer[3].to_ne_bytes(); u32::from(u16::from_ne_bytes([whole[4], whole[5]])) };
    if word(0) & STATX_MNT_ID == 0 || answer[7] & STATX_ATTR_MOUNT_ROOT == 0 {
        return Err(io::Error::from(io::ErrorKind::Unsupported));
    }
    Ok(Seen { mount: answer[18], mount_top: answer[1] & STATX_ATTR_MOUNT_ROOT != 0, file: (word(136), word(140), answer[4]), mode, names: word(16),
              changed: std::time::Duration::new(answer[12] as i64 as u64, word(104)) })
}

/// Whether this kernel can do what keeping the covers needs: `openat2` (5.6) and mounts told by `statx` (5.8).
pub fn supported() -> bool {
    Exact::open("/").is_ok()
}
