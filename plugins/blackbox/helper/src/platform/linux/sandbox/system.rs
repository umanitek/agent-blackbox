//! Every kernel call the sandbox launcher makes, each a thin wrapper answering why it failed.
//! The decisions live in `policy.rs`, `plan.rs`, `filter.rs` and `scope.rs` (pure, tested on any
//! OS); this file only carries them out, and its behaviour is proven by the Linux-only tests in
//! `tests/sandbox_linux.rs` and the VM checklist.
//!
//! Called from a single-threaded process only: `unshare(CLONE_NEWUSER)` refuses a threaded one,
//! and the launcher never starts a thread.

use std::ffi::{CString, OsStr};
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use super::filter::Instruction;
use super::plan::{Disk, Keep, KeepKind, Kind};

fn c_path(path: &str) -> Result<CString, String> {
    CString::new(path).map_err(|_| format!("a path holds a NUL byte: {path:?}"))
}

/// The last call's error in words. Every kernel call of this file that fails says why through here or
/// [`mount`], so a call that failed for want of something is remembered ([`ran_short`]).
fn last_error(what: &str) -> String {
    let error = io::Error::last_os_error();
    note_short(&error);
    format!("{what}: {error}")
}

/// Remembers *error* for [`ran_short`] when it is a want of something.
pub fn note_short(error: &io::Error) {
    if matches!(error.raw_os_error(), Some(libc::EAGAIN | libc::ENOMEM | libc::ENOSPC | libc::EMFILE | libc::ENFILE | libc::EUSERS)) {
        SHORT.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

static SHORT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether a call of this process (or of the one that forked it, before the fork) failed because the
/// machine ran short of processes, memory, mounts, namespaces or handles.
///
/// WHY it matters: a protection lost that way is not this machine's nature, and no agent starts with less
/// than the full sandbox.
/// `user.max_user_namespaces` of 0 is the exception: a machine set up to allow none answers the same error.
pub fn ran_short() -> bool {
    SHORT.load(std::sync::atomic::Ordering::Relaxed)
        && fs::read_to_string("/proc/sys/user/max_user_namespaces").map_or(true, |most| most.trim() != "0")
}

/// [`note_short`] for the call that just failed.
pub fn note_last_error() {
    note_short(&io::Error::last_os_error());
}

/// Notes a failed `fork` for [`ran_short`]; its reason in words.
pub fn fork_failed(what: &str) -> String {
    last_error(what)
}

/// The disk as it is, links followed (what a mount covers).
pub struct SystemDisk;

impl Disk for SystemDisk {
    fn kind(&self, path: &str) -> Option<Kind> {
        fs::metadata(path).ok().map(|meta| if meta.is_dir() { Kind::Folder } else { Kind::Other })
    }
    fn names(&self, path: &str) -> Vec<String> {
        fs::read_dir(path).map(|entries| {
            entries.filter_map(Result::ok).filter_map(|entry| entry.file_name().to_str().map(String::from)).collect()
        }).unwrap_or_default()
    }
}

/// The person's ids, mapped to themselves inside every namespace the launcher makes (never to
/// root: a process that is not uid 0 in its namespace loses every capability when it execs).
#[derive(Debug, Clone, Copy)]
pub struct Ids {
    pub uid: u32,
    pub gid: u32,
}

impl Ids {
    pub fn current() -> Ids {
        // SAFETY: getuid / getgid have no preconditions.
        unsafe { Ids { uid: libc::getuid(), gid: libc::getgid() } }
    }
}

fn write_proc(file: &str, text: &str) -> Result<(), String> {
    fs::write(Path::new("/proc/self").join(file), text).map_err(|error| format!("writing /proc/self/{file}: {error}"))
}

/// A new user namespace (plus *extra* namespaces, e.g. a mount namespace), the person mapped to themselves.
pub fn enter_namespaces(ids: Ids, extra: libc::c_int) -> Result<(), String> {
    // SAFETY: unshare takes flags only.
    if unsafe { libc::unshare(libc::CLONE_NEWUSER | extra) } != 0 {
        return Err(last_error("unshare (user namespace)"));
    }
    write_proc("setgroups", "deny")?;
    write_proc("uid_map", &format!("{0} {0} 1\n", ids.uid))?;
    write_proc("gid_map", &format!("{0} {0} 1\n", ids.gid))
}

fn mount(source: Option<&str>, target: &str, fstype: Option<&str>, flags: libc::c_ulong, data: Option<&str>) -> Result<(), String> {
    try_mount(source, target, fstype, flags, data).map_err(|error| {
        note_short(&error);
        format!("mount on {target}: {error}")
    })
}

/// [`mount`] with the kernel's own error, for a caller that must tell one from another.
fn try_mount(source: Option<&str>, target: &str, fstype: Option<&str>, flags: libc::c_ulong, data: Option<&str>) -> io::Result<()> {
    let text = |text: &str| CString::new(text).map_err(io::Error::from);
    let source = source.map(text).transpose()?;
    let target_c = text(target)?;
    let fstype = fstype.map(text).transpose()?;
    let data = data.map(text).transpose()?;
    let pointer = |value: &Option<CString>| value.as_ref().map_or(std::ptr::null(), |c| c.as_ptr());
    // SAFETY: every pointer is a NUL-terminated string that outlives the call, or null.
    let done = unsafe { libc::mount(pointer(&source), target_c.as_ptr(), pointer(&fstype), flags, pointer(&data).cast()) };
    if done != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Makes every mount below `/` a slave of the person's: their new mounts (a USB stick) still
/// appear inside, and nothing the sandbox mounts ever leaks out.
pub fn make_root_slave() -> Result<(), String> {
    mount(None, "/", None, libc::MS_SLAVE | libc::MS_REC, None)
}

/// Makes every mount below `/` pass new mounts on to the copies made from it (the agent's, and this
/// process's own): [`super::covers`]. Still slaves of the person's ([`make_root_slave`]): nothing goes up.
pub fn make_root_shared() -> Result<(), String> {
    mount(None, "/", None, libc::MS_SHARED | libc::MS_REC, None)
}

/// A mount namespace of this process's own, in the same user namespace.
pub fn own_mount_namespace() -> Result<(), String> {
    // SAFETY: unshare takes flags only.
    if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
        return Err(last_error("unshare (mount namespace)"));
    }
    Ok(())
}

const STAGE_FOLDER: &str = "stage-folder";
const STAGE_FILE: &str = "stage-file";
const MASK_FOLDER: &str = "mask-folder";
const MASK_FILE: &str = "mask-file";
/// The host's `/proc` on the stage ([`super::exact::Exact::stage_path`]).
pub const STAGE_PROC: &str = "proc";

/// Makes the place covers are prepared at, in this process's own mount namespace and nowhere else: a
/// read-only tmpfs over the mount at *at*, which stops passing mounts on first. It becomes the working
/// folder and is only used through it, by the names above: a mount made over *at* later hides nothing.
pub fn stage_over(at: &str) -> Result<(), String> {
    mount(None, at, None, libc::MS_PRIVATE, None)?;
    let quiet = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
    mount(Some("tmpfs"), at, Some("tmpfs"), quiet, Some("mode=0700,size=16k,nr_inodes=8"))?;
    std::env::set_current_dir(at).map_err(|error| format!("{at}: {error}"))?;
    let made = |error: io::Error| format!("the stage for covers: {error}");
    for folder in [STAGE_FOLDER, MASK_FOLDER, STAGE_PROC] {
        fs::create_dir(folder).map_err(made)?;
    }
    for file in [STAGE_FILE, MASK_FILE] {
        fs::File::create(file).map_err(made)?;
    }
    for mask in [MASK_FOLDER, MASK_FILE] {
        fs::set_permissions(mask, std::os::unix::fs::PermissionsExt::from_mode(0)).map_err(made)?;
    }
    mount(Some("/proc"), STAGE_PROC, None, libc::MS_BIND | libc::MS_REC, None)?;
    mount(None, STAGE_PROC, None, libc::MS_PRIVATE | libc::MS_REC, None)?;
    mount(None, ".", None, libc::MS_REMOUNT | libc::MS_RDONLY | quiet, None)
}

/// The stage's mask for a place of *kind*.
pub fn stage_mask(kind: Kind) -> &'static str {
    if kind == Kind::Folder { MASK_FOLDER } else { MASK_FILE }
}

/// Binds *from* (a path of [`super::exact::Exact::stage_path`]) onto the stage, with every mount below it,
/// linked to no other mount; answers the stage's path. [`clear_stage`] clears it.
pub fn stage(from: &str, kind: Kind) -> io::Result<&'static str> {
    let stage = if kind == Kind::Folder { STAGE_FOLDER } else { STAGE_FILE };
    try_mount(Some(from), stage, None, libc::MS_BIND | libc::MS_REC, None)?;
    // WHY private: a stage that stayed a peer of the mount it came from would take the new cover away
    // with it when it is cleared.
    try_mount(None, stage, None, libc::MS_PRIVATE | libc::MS_REC, None)?;
    Ok(stage)
}

/// Attaches the prepared *stage*, or the stage's mask, onto *onto* (an `Exact`'s path, never a name); the
/// agent's namespace receives it as it is.
pub fn attach(stage: &str, onto: &str) -> io::Result<()> {
    try_mount(Some(stage), onto, None, libc::MS_BIND | libc::MS_REC, None)
}

/// Takes what [`stage`] bound away again.
pub fn clear_stage(stage: &'static str) {
    if let Ok(stage) = c_path(stage) {
        // SAFETY: umount2 on a NUL-terminated path in this process's own stage.
        unsafe { libc::umount2(stage.as_ptr(), libc::MNT_DETACH) };
    }
}

/// Whether the mount at *path* (an `Exact`'s path) is read-only.
pub fn is_read_only(path: &str) -> bool {
    let Ok(path) = c_path(path) else { return false };
    // SAFETY: statvfs fills the zeroed struct it is handed.
    let mut stats: libc::statvfs = unsafe { std::mem::zeroed() };
    unsafe { libc::statvfs(path.as_ptr(), &mut stats) == 0 && stats.f_flag & libc::ST_RDONLY != 0 }
}

/// A session of this process's own: no signal sent to the terminal's, or the agent's, process group reaches
/// it. The caller was forked, so it leads no group and this can not be refused.
pub fn own_session() -> Result<(), String> {
    // SAFETY: setsid has no arguments.
    if unsafe { libc::setsid() } < 0 { Err(last_error("setsid")) } else { Ok(()) }
}

/// The flags a read-only remount must keep: in a user namespace, a mount's nosuid / nodev /
/// noexec / atime flags are locked, and a remount that drops one is refused.
fn kept_flags(path: &str) -> Result<libc::c_ulong, String> {
    let target = c_path(path)?;
    // SAFETY: statvfs fills the zeroed struct it is handed.
    let mut stats: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(target.as_ptr(), &mut stats) } != 0 {
        return Err(last_error(&format!("statvfs {path}")));
    }
    Ok(LOCKED_FLAGS.iter().filter(|(st, _)| stats.f_flag & st != 0).fold(0, |flags, (_, ms)| flags | ms))
}

/// Each locked mount flag as `statvfs` reports it (`ST_*`) and as `mount` takes it (`MS_*`).
/// WHY literals for two: the kernel's own values (include/linux/statfs.h, include/uapi/linux/mount.h).
/// The libc crate names `ST_RELATIME` for glibc only, so the musl release targets did not build
/// (KI-667); and `nosymfollow` (Linux 5.10) is `ST_NOSYMFOLLOW` 0x2000 in statvfs but
/// `MS_NOSYMFOLLOW` 256 for mount — the two are not the same number.
const ST_RELATIME: libc::c_ulong = 0x1000;
const ST_NOSYMFOLLOW: libc::c_ulong = 0x2000;
const MS_NOSYMFOLLOW: libc::c_ulong = 256;
const LOCKED_FLAGS: [(libc::c_ulong, libc::c_ulong); 7] = [
    (ST_NOSYMFOLLOW, MS_NOSYMFOLLOW), (libc::ST_NOSUID, libc::MS_NOSUID), (libc::ST_NODEV, libc::MS_NODEV),
    (libc::ST_NOEXEC, libc::MS_NOEXEC), (libc::ST_NOATIME, libc::MS_NOATIME), (libc::ST_NODIRATIME, libc::MS_NODIRATIME),
    (ST_RELATIME, libc::MS_RELATIME),
];

/// Binds *path* onto itself, with every mount below it (a pin: renaming or removing it is `EBUSY`).
pub fn bind_self(path: &str) -> Result<(), String> {
    mount(Some(path), path, None, libc::MS_BIND | libc::MS_REC, None)
}

/// The same for exactly what an `Exact`'s path names, a link included (its path is no link to follow).
pub fn bind_onto_itself(path: &str) -> Result<(), String> {
    mount(Some(path), path, None, libc::MS_BIND, None)
}

/// Makes the mount at *path* writable again (a bind inside a read-only one inherits its flag).
pub fn remount_writable(path: &str) -> Result<(), String> {
    let kept = kept_flags(path)?;
    mount(None, path, None, libc::MS_BIND | libc::MS_REMOUNT | kept, None)
}

/// Makes the mount at *path* read-only (`EROFS` for every change through it).
pub fn remount_read_only(path: &str) -> Result<(), String> {
    let kept = kept_flags(path)?;
    mount(None, path, None, libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | kept, None)
}

/// The two masks every hidden place is covered with: an empty folder and an empty file, both mode
/// 0000, on a small read-only tmpfs (so even their owner can not `chmod` them: `EROFS`).
pub struct Masks {
    root: String,
    pub folder: String,
    pub file: String,
}

/// Which files the two masks are (folder, file): how a cover is told from any other mount.
pub type MaskFiles = [(u32, u32, u64); 2];

impl Masks {
    /// Makes the masks (inside the new mount namespace: the tmpfs never shows outside). WHY in /dev/shm:
    /// that is this launch's own new tmpfs ([`private_shm`], made before), which no other launch shares.
    pub fn create() -> Result<Masks, String> {
        let mut template = *b"/dev/shm/blackbox-sandbox-XXXXXX\0";
        // SAFETY: mkdtemp rewrites the NUL-terminated template in place.
        if unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) }.is_null() {
            return Err(last_error("mkdtemp"));
        }
        let root = String::from_utf8_lossy(&template[..template.len() - 1]).into_owned();
        let quiet = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
        mount(Some("tmpfs"), &root, Some("tmpfs"), quiet, Some("mode=0755,size=16k,nr_inodes=8"))?;
        let masks = Masks { folder: format!("{root}/folder"), file: format!("{root}/file"), root };
        fs::create_dir(&masks.folder).map_err(|error| format!("mask folder: {error}"))?;
        fs::File::create(&masks.file).map_err(|error| format!("mask file: {error}"))?;
        for mask in [&masks.folder, &masks.file] {
            let path = c_path(mask)?;
            // SAFETY: chmod on a NUL-terminated path.
            if unsafe { libc::chmod(path.as_ptr(), 0) } != 0 {
                return Err(last_error("chmod mask"));
            }
        }
        mount(None, &masks.root, None, libc::MS_REMOUNT | libc::MS_RDONLY | quiet, None)?;
        Ok(masks)
    }

    /// Covers *target* with the mask of its *kind* (read-only, like the tmpfs it comes from).
    pub fn cover(&self, target: &str, kind: Kind) -> Result<(), String> {
        let source = if kind == Kind::Folder { &self.folder } else { &self.file };
        mount(Some(source), target, None, libc::MS_BIND, None)?;
        mount(None, target, None, libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC, None)
    }

    pub fn files(&self) -> Result<MaskFiles, String> {
        let file = |path: &str| super::exact::Exact::open(path).map(|mask| mask.seen.file).map_err(|error| format!("{path}: {error}"));
        Ok([file(&self.folder)?, file(&self.file)?])
    }

    /// Detaches the tmpfs from its temporary folder and removes the folder: the masks already
    /// bound stay (a bind keeps its file system alive), and nothing is left in the agent's `/dev/shm`.
    pub fn finish(self) {
        if let Ok(root) = c_path(&self.root) {
            // SAFETY: umount2 / rmdir on a NUL-terminated path; failure only leaves an empty folder.
            unsafe {
                libc::umount2(root.as_ptr(), libc::MNT_DETACH);
                libc::rmdir(root.as_ptr());
            }
        }
    }
}

/// Gives this mount namespace its own copy of the shared folder *target* (`/tmp`, or the person's
/// runtime folder): the agent's folder *name* in `<sandbox>/<kind>/` (*kind*:
/// [`super::plan::AGENT_TMP_FOLDER`] or [`super::plan::AGENT_RUN_FOLDER`]; *sandbox* is the Blackbox
/// home's sandbox folder, [`super::plan::agent_tmp`]), bound onto *target*, with each of *keeps*
/// (below *target*: [`super::plan::tmp_keeps`], [`super::plan::runtime_keeps`]) bound into it from
/// the person's own. Returns the keeps that could not be bound (missing, of another kind, or a link
/// on the way: none is an error). Err when the agent's own folder can not be made safely: the caller
/// then does NOT start the agent (the shared folder, with its session servers, is the escape).
///
/// WHY descriptors all the way (review): every level from *sandbox* down is opened `O_NOFOLLOW`,
/// checked to be the person's own and, when its mode is looser than it must be (a umask of 002),
/// set right through that same descriptor ([`super::plan::repair`], BB-LINUX-064); a folder of
/// another owner or a link is refused. Every bind is made FROM and ONTO `/proc/self/fd/<n>` of what
/// was checked — never a path looked up twice. The agent writes its own folder between launches
/// (and a process of an earlier launch may still run), so a link it leaves where a keep goes must
/// never steer a bind.
pub fn private_folder(sandbox: &str, kind: &str, name: &str, target: &str, keeps: &[Keep]) -> Result<Vec<String>, String> {
    let uid = unsafe { libc::getuid() };
    let mut opened = Fds::default();
    let top = opened.keep(open_folder(libc::AT_FDCWD, sandbox, false)?);
    made_right(top, uid, super::plan::Level::Kept).map_err(|why| format!("{sandbox}: {why}"))?;
    let mut at = top;
    for level in [kind, name] {
        let folder = opened.keep(open_folder(at, level, true)?);
        made_right(folder, uid, super::plan::Level::Private).map_err(|why| format!("{sandbox}/…/{level}: {why}"))?;
        at = folder;
    }
    let mut sources = Vec::new();
    for keep in keeps {
        let Ok(fd) = open_path(&keep.path) else { continue };
        let fd = opened.keep(fd);
        let wanted = match keep.kind {
            KeepKind::Folder => libc::S_IFDIR,
            KeepKind::Socket => libc::S_IFSOCK,
            KeepKind::File => libc::S_IFREG,
        };
        if file_type(fd) == Some(wanted) {
            sources.push((keep, fd));
        }
    }
    mount(Some(&fd_path(at)), target, None, libc::MS_BIND, None)?;
    let shared = opened.keep(open_path(target)?);
    let mut lost = Vec::new();
    for (keep, source) in sources {
        let folder = keep.kind == KeepKind::Folder;
        let flags = if folder { libc::MS_BIND | libc::MS_REC } else { libc::MS_BIND };
        let bound = placeholder(shared, target, &keep.path, folder, &mut opened)
            .and_then(|target| mount(Some(&fd_path(source)), &fd_path(target), None, flags, None));
        if bound.is_err() {
            lost.push(keep.path.clone());
        }
    }
    Ok(lost)
}

/// Descriptors opened for one [`private_folder`], closed together when it returns.
#[derive(Default)]
struct Fds(Vec<libc::c_int>);

impl Fds {
    fn keep(&mut self, fd: libc::c_int) -> libc::c_int {
        self.0.push(fd);
        fd
    }
}

impl Drop for Fds {
    fn drop(&mut self) {
        close_all(&self.0);
    }
}

fn fd_path(fd: libc::c_int) -> String {
    format!("/proc/self/fd/{fd}")
}

/// Opens *path* itself (`O_PATH | O_NOFOLLOW`: a link is opened as the link, never followed).
fn open_path(path: &str) -> Result<libc::c_int, String> {
    let target = c_path(path)?;
    // SAFETY: open on a NUL-terminated path; O_PATH reads nothing from the place itself.
    let fd = unsafe { libc::open(target.as_ptr(), libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(last_error(path));
    }
    Ok(fd)
}

/// Opens the real folder *name* in the folder *at* (`AT_FDCWD`: a path) for reading, so its mode can
/// be set through the descriptor; with *make*, made first (mode 0700) when missing. A link or
/// anything but a folder is refused (`O_NOFOLLOW | O_DIRECTORY`).
fn open_folder(at: libc::c_int, name: &str, make: bool) -> Result<libc::c_int, String> {
    let part = c_path(name)?;
    // SAFETY: *at() calls on a descriptor this file opened (or AT_FDCWD) and a NUL-terminated name.
    if make {
        unsafe { libc::mkdirat(at, part.as_ptr(), 0o700) };
    }
    let fd = unsafe { libc::openat(at, part.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(last_error(&format!("folder {name}")));
    }
    Ok(fd)
}

/// Makes the open folder *fd* what *level* needs ([`super::plan::repair`]): its mode set through the
/// descriptor when looser, then read again to prove it. Err when it is not the person's own.
fn made_right(fd: libc::c_int, uid: u32, level: super::plan::Level) -> Result<(), String> {
    let (owner, mode) = owner_mode(fd).ok_or("its owner can not be read")?;
    if let Some(wanted) = super::plan::repair(uid, owner, mode, level)? {
        // SAFETY: fchmod on a descriptor this file opened for reading.
        if unsafe { libc::fchmod(fd, wanted as libc::mode_t) } != 0 {
            return Err(last_error("its mode could not be set"));
        }
        let (owner, mode) = owner_mode(fd).ok_or("its owner can not be read")?;
        if super::plan::repair(uid, owner, mode, level)?.is_some() {
            return Err(format!("its mode is still {mode:o}"));
        }
    }
    Ok(())
}

/// Opens (making it, mode 0700, when missing) the real folder *name* in the folder *at*: a link
/// or anything else there is refused (`O_NOFOLLOW | O_DIRECTORY`).
fn folder_at(at: libc::c_int, name: &str) -> Result<libc::c_int, String> {
    let part = c_path(name)?;
    // SAFETY: *at() calls on a descriptor this file opened and a NUL-terminated name.
    unsafe { libc::mkdirat(at, part.as_ptr(), 0o700) };
    let fd = unsafe { libc::openat(at, part.as_ptr(), libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(last_error(&format!("folder {name}")));
    }
    Ok(fd)
}

/// The owner and permission bits of the open *fd*.
fn owner_mode(fd: libc::c_int) -> Option<(u32, u32)> {
    // SAFETY: fstat fills the zeroed struct it is handed.
    let mut stats: libc::stat = unsafe { std::mem::zeroed() };
    (unsafe { libc::fstat(fd, &mut stats) } == 0).then_some((stats.st_uid, stats.st_mode & 0o7777))
}

/// The file type bits (`S_IFMT`) of the open *fd*, None when it can not be read.
fn file_type(fd: libc::c_int) -> Option<libc::mode_t> {
    // SAFETY: fstat fills the zeroed struct it is handed.
    let mut stats: libc::stat = unsafe { std::mem::zeroed() };
    (unsafe { libc::fstat(fd, &mut stats) } == 0).then_some(stats.st_mode & libc::S_IFMT)
}

/// The mount point for a keep at *path* inside the agent's own copy of *target* (open as *tmp*),
/// walked one name at a time from *tmp* with `O_NOFOLLOW`: every folder on the way made when missing (0700), then
/// the folder or an empty file itself. Returns the descriptor to mount ONTO. A link anywhere, or a
/// place of the other kind, refuses the keep.
fn placeholder(tmp: libc::c_int, target: &str, path: &str, folder: bool, opened: &mut Fds) -> Result<libc::c_int, String> {
    let Some(below) = path.strip_prefix(target).filter(|rest| rest.starts_with('/')) else {
        return Err(format!("{path}: not below {target}"));
    };
    let parts: Vec<&str> = below.split('/').filter(|part| !part.is_empty()).collect();
    let Some((last, above)) = parts.split_last() else { return Err(format!("{path}: nothing to keep")) };
    let mut at = tmp;
    for part in above {
        at = opened.keep(folder_at(at, part)?);
    }
    if folder {
        return Ok(opened.keep(folder_at(at, last)?));
    }
    let name = c_path(last)?;
    // SAFETY: *at() calls on a descriptor this file opened and a NUL-terminated name. O_EXCL makes
    // a new empty file or fails; an existing place is then opened as itself and its kind checked.
    let made = unsafe { libc::openat(at, name.as_ptr(), libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC, 0o600) };
    if made >= 0 {
        close_all(&[made]);
    }
    let fd = unsafe { libc::openat(at, name.as_ptr(), libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(last_error(path));
    }
    let fd = opened.keep(fd);
    match file_type(fd) {
        Some(kind) if kind != libc::S_IFDIR && kind != libc::S_IFLNK => Ok(fd),
        _ => Err(format!("{path}: a link or a folder where a kept file goes")),
    }
}

/// Closes each descriptor (failure only leaks one into a process that execs soon after).
fn close_all(fds: &[libc::c_int]) {
    for fd in fds {
        // SAFETY: each is a descriptor this file opened and closes once.
        unsafe { libc::close(*fd) };
    }
}

/// The agent's own minimal `/dev` ([`super::dev`]): the host nodes *kept* (paths below `/dev`) are
/// opened FIRST, then a fresh tmpfs covers `/dev` and each is bound into it from its descriptor,
/// with the fixed links, `pts`, a plain `ptmx` (the fresh devpts's is bound onto it next) and the
/// agent's own `/dev/shm`; the tmpfs is then made read-only. Returns the kept nodes that could not
/// be bound (none is an error). Err always leaves the host's `/dev` as it was (review: a step that
/// failed after the tmpfs was mounted left a half-built one): the tmpfs, and everything mounted on
/// it, is taken away again, and the caller says the agent runs on the host's `/dev` with its hide lines.
pub fn minimal_dev(kept: &[String]) -> Result<Vec<String>, String> {
    let mut opened = Fds::default();
    let mut sources = Vec::new();
    for path in kept.iter().map(|below| format!("/dev/{below}")) {
        let Ok(fd) = open_path(&path) else { continue };
        let fd = opened.keep(fd);
        match file_type(fd) {
            Some(libc::S_IFCHR) => sources.push((path, fd, false)),
            Some(libc::S_IFDIR) => sources.push((path, fd, true)),
            _ => {}   // a link or anything else is never bound
        }
    }
    mount(Some("tmpfs"), "/dev", Some("tmpfs"), libc::MS_NOSUID | libc::MS_NOEXEC, Some("mode=0755,size=64k"))?;
    let built = fill_dev(sources, &mut opened)
        .map_err(|why| format!("{why}, after its tmpfs was mounted: taken away again"));
    if built.is_err() {
        let dev = c_path("/dev")?;
        // SAFETY: umount2 on a NUL-terminated path; MNT_DETACH takes the tmpfs and its sub-mounts away.
        if unsafe { libc::umount2(dev.as_ptr(), libc::MNT_DETACH) } != 0 {
            unsafe { libc::_exit(126) };   // WHY: a half-built /dev that can not be taken away is neither layer: not started
        }
    }
    built
}

/// Fills the fresh tmpfs on `/dev` ([`minimal_dev`]): the kept nodes bound from *sources*, the
/// folders, `ptmx`, the links, the agent's `/dev/shm`, then read-only.
fn fill_dev(sources: Vec<(String, libc::c_int, bool)>, opened: &mut Fds) -> Result<Vec<String>, String> {
    let dev = opened.keep(open_path("/dev")?);
    let mut lost = Vec::new();
    for (path, source, folder) in sources {
        let flags = if folder { libc::MS_BIND | libc::MS_REC } else { libc::MS_BIND };
        let bound = placeholder(dev, "/dev", &path, folder, opened)
            .and_then(|target| mount(Some(&fd_path(source)), &fd_path(target), None, flags, None));
        if bound.is_err() {
            lost.push(path);
        }
    }
    for folder in super::dev::FOLDERS {
        opened.keep(folder_at(dev, folder)?);
    }
    placeholder(dev, "/dev", &format!("/dev/{}", super::dev::PTMX), false, opened)?;
    let log = std::path::Path::new(super::dev::LOG_SOCKET).exists().then_some(("log", super::dev::LOG_SOCKET));
    for (name, target) in super::dev::LINKS.iter().copied().chain(log) {
        let (name, target) = (c_path(name)?, c_path(target)?);
        // SAFETY: symlinkat with NUL-terminated strings and a descriptor this function opened.
        if unsafe { libc::symlinkat(target.as_ptr(), dev, name.as_ptr()) } != 0 {
            return Err(last_error("a link in the agent's /dev"));
        }
    }
    // pts and shm (made 0700 above) are covered by their own mounts: the fresh devpts next, the
    // agent's own tmpfs here.
    mount(Some("tmpfs"), "/dev/shm", Some("tmpfs"), libc::MS_NOSUID | libc::MS_NODEV, Some("mode=1777,size=25%"))?;
    mount(None, "/dev", None, libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NOEXEC, None)?;
    Ok(lost)
}

/// A pipe, (read end, write end), both closed at an exec.
pub fn pipe() -> Result<(OwnedFd, OwnedFd), String> {
    let mut fds = [0; 2];
    // SAFETY: pipe2 fills two descriptors, owned by what is answered.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(last_error("pipe"));
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// Says "go on" through the pipe *end*.
pub fn say_ready(end: &OwnedFd) {
    // SAFETY: a one-byte write from a static buffer.
    unsafe { libc::write(end.as_raw_fd(), b"1".as_ptr().cast(), 1) };
}

/// Waits for [`say_ready`] on the pipe *end*; false when its other end was closed without it.
pub fn wait_ready(end: &OwnedFd) -> bool {
    let mut byte = [0u8; 1];
    loop {
        // SAFETY: a one-byte read into a local buffer; a signal only makes it start again.
        let size = unsafe { libc::read(end.as_raw_fd(), byte.as_mut_ptr().cast(), 1) };
        if size >= 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return size == 1;
        }
    }
}

/// Whether the other end of the pipe *end* is still open (nothing is read).
pub fn still_open(end: &OwnedFd) -> bool {
    let mut look = libc::pollfd { fd: end.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    // SAFETY: one valid pollfd; answers at once.
    unsafe { libc::poll(&mut look, 1, 0) };
    look.revents & libc::POLLHUP == 0
}

/// The launcher's process in front of the person (the terminal's job): the one the keeper must die with.
static FRONT: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

/// Names *pid* as the launcher's process in front ([`die_with_front`]).
pub fn set_front(pid: libc::pid_t) {
    FRONT.store(pid, std::sync::atomic::Ordering::Relaxed);
}

/// This process is killed when the launcher's process in front ends, however that ends. False when that
/// process is already gone, or is not this one's parent (then nothing would tell its end).
///
/// WHY: the keeper runs in a session of its own, and below Linux 6.12 the agent can send the front's process
/// group a signal. With the front gone and the keeper left, the agent ran on, detached from the terminal.
pub fn die_with_front() -> bool {
    die_with_parent();
    let front = FRONT.load(std::sync::atomic::Ordering::Relaxed);
    // SAFETY: getppid has no preconditions.
    front > 0 && unsafe { libc::getppid() } == front
}

/// This process is killed when the one that forked it ends, however that ends. WHY for the agent's
/// process 1: with the launcher's outer process gone nothing puts a lost cover back; the end of
/// process 1 ends every program of the agent.
pub fn die_with_parent() {
    // SAFETY: prctl with plain arguments.
    unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) };
}

/// The folder *name* (made, 0700, when missing) in the person's folder *path*, open for making files in
/// it: reached without following a link, and the person's own.
pub fn own_folder(path: &str, name: &str) -> Result<OwnedFd, String> {
    let mut opened = Fds::default();
    // SAFETY: getuid has no preconditions.
    let uid = unsafe { libc::getuid() };
    let top = opened.keep(open_folder(libc::AT_FDCWD, path, false)?);
    let folder = open_folder(top, name, true)?;
    // SAFETY: a descriptor just opened, owned from here on.
    let folder = unsafe { OwnedFd::from_raw_fd(folder) };
    made_right(folder.as_raw_fd(), uid, super::plan::Level::Private).map(|()| folder)
}

/// Whether program *pid* has the file (device, inode) open: in any way when *any*, else for writing.
/// What can not be read (a program that just ended) answers false.
pub fn holds_open(pid: u32, file: (u32, u32, u64), any: bool) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let Ok(handles) = fs::read_dir(format!("/proc/{pid}/fd")) else { return false };
    handles.filter_map(Result::ok).any(|handle| {
        // The link's own mode says how it was opened (proc(5)): w for writing.
        let allowed = any || handle.metadata().is_ok_and(|link| link.permissions().mode() & 0o200 != 0);
        allowed && fs::metadata(handle.path()).is_ok_and(|held| (libc::major(held.dev()) as u32, libc::minor(held.dev()) as u32, held.ino()) == file)
    })
}

/// The name of program *pid*, as the kernel shortens it.
pub fn name_of(pid: u32) -> String {
    fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default().trim().to_string()
}

/// The home folder passwd names for *uid* (never `$HOME`: the environment is the caller's to set).
pub fn passwd_home(uid: libc::uid_t) -> Option<String> {
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    let mut buffer = vec![0 as libc::c_char; 16 * 1024];
    // SAFETY: getpwuid_r writes into entry and buffer, both owned here and alive for the call.
    let code = unsafe { libc::getpwuid_r(uid, &mut entry, buffer.as_mut_ptr(), buffer.len(), &mut found) };
    if code != 0 || found.is_null() || entry.pw_dir.is_null() {
        return None;
    }
    // SAFETY: pw_dir points into buffer, a NUL-terminated string.
    let home = unsafe { std::ffi::CStr::from_ptr(entry.pw_dir) }.to_str().ok()?.to_string();
    home.starts_with('/').then_some(home).filter(|home| home != "/")
}


/// A fresh `/proc` for a new PID namespace (process 1 of it calls this): only the namespace's own
/// processes are listed.
pub fn mount_fresh_proc() -> Result<(), String> {
    mount(Some("proc"), "/proc", Some("proc"), libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC, None)
}

/// The kernel's machine-wide files in /proc no agent needs, covered by an empty file (Docker's masked
/// paths, and `kallsyms`: kernel addresses where `kptr_restrict` is 0). DOM-006 N29.
pub const PROC_MASKED_FILES: &[&str] = &["/proc/kcore", "/proc/keys", "/proc/latency_stats", "/proc/timer_list", "/proc/timer_stats",
                                         "/proc/sched_debug", "/proc/kallsyms"];
/// The kernel's machine-wide folders in /proc no agent needs, covered by an empty read-only tmpfs.
pub const PROC_MASKED_FOLDERS: &[&str] = &["/proc/asound", "/proc/acpi", "/proc/scsi"];
/// /proc's places that change the kernel when written, kept readable and made read-only (Docker's).
pub const PROC_READ_ONLY: &[&str] = &["/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger"];

/// Covers the fresh /proc's machine-wide places ([`PROC_MASKED_FILES`], [`PROC_MASKED_FOLDERS`]) and
/// makes [`PROC_READ_ONLY`] read-only, inside the agent's own PID namespace (its /proc is its own
/// mount, so these mounts are allowed). Never with nested sandboxes allowed (see mod.rs). Call it right after [`mount_fresh_proc`] and BEFORE the
/// agent's own /dev (a file is covered by the host's /dev/null, as Docker does: reads come back
/// empty). A place this kernel does not have is skipped; answers the ones that could not be done.
/// WHY (DOM-006 N29, the security head's N2 score): the agent's PID namespace hides other programs,
/// not the kernel's own machine-wide files: the keyrings' list, timers, the scheduler's state and,
/// with `kptr_restrict` 0, kernel addresses.
pub fn mask_proc() -> Vec<String> {
    let mut lost = Vec::new();
    // Only a place the kernel lacks is skipped; any other error is tried, and named when it fails.
    let present = |path: &str| !matches!(fs::symlink_metadata(path), Err(error) if error.kind() == std::io::ErrorKind::NotFound);
    for path in PROC_MASKED_FILES.iter().filter(|path| present(path)) {
        if mount(Some("/dev/null"), path, None, libc::MS_BIND, None).is_err() {
            lost.push(path.to_string());
        }
    }
    for path in PROC_MASKED_FOLDERS.iter().filter(|path| present(path)) {
        if mount(Some("tmpfs"), path, Some("tmpfs"), libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC, Some("mode=0555")).is_err() {
            lost.push(path.to_string());
        }
    }
    for path in PROC_READ_ONLY.iter().filter(|path| present(path)) {
        let done = mount(Some(path), path, None, libc::MS_BIND | libc::MS_REC, None).and_then(|()| {
            mount(None, path, None, libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC, None)
        });
        if done.is_err() {
            lost.push(path.to_string());
        }
    }
    lost
}

/// Marks every descriptor from 3 up close-on-exec (`close_range(3, ~0, CLOSE_RANGE_CLOEXEC)`,
/// Linux 5.11+; else each one listed in /proc/self/fd), so the program the launcher execs inherits
/// only stdin, stdout and stderr: a socket made in the host's network namespace can not follow an
/// agent into its empty one. Cost: an inherited descriptor above stderr the program expected is
/// lost too (Node's NODE_CHANNEL_FD from an IDE, make's jobserver) — only for an agent started alone.
pub fn close_inherited_on_exec() -> Result<(), String> {
    const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;
    // SAFETY: close_range takes integers only; CLOEXEC changes flags and closes nothing now.
    if unsafe { libc::syscall(libc::SYS_close_range, 3 as libc::c_uint, libc::c_uint::MAX, CLOSE_RANGE_CLOEXEC) } == 0 {
        return Ok(());
    }
    let entries = std::fs::read_dir("/proc/self/fd").map_err(|error| format!("/proc/self/fd: {error}"))?;
    let fds: Vec<libc::c_int> = entries.flatten().filter_map(|entry| entry.file_name().to_str()?.parse().ok()).filter(|fd| *fd > 2).collect();
    for fd in fds {
        // SAFETY: fcntl on a descriptor number; one that closed meanwhile only answers EBADF.
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags >= 0 {
                libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
            }
        }
    }
    Ok(())
}

/// Brings the loopback interface of a NEW network namespace up (it starts down), so the agent's own
/// local servers and clients still work inside it. Needs the namespace's CAP_NET_ADMIN, which the
/// launcher holds in its own user namespace.
pub fn loopback_up() -> Result<(), String> {
    // SAFETY: a datagram socket only for the two interface ioctls, closed on every path; the ifreq
    // is zeroed and its name is "lo" with its terminating zero.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(last_error("socket"));
        }
        let mut request: libc::ifreq = std::mem::zeroed();
        for (slot, byte) in request.ifr_name.iter_mut().zip(b"lo\0") {
            *slot = *byte as libc::c_char;
        }
        let result = if libc::ioctl(fd, libc::SIOCGIFFLAGS as _, &mut request) < 0 {
            Err(last_error("SIOCGIFFLAGS lo"))
        } else {
            request.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
            if libc::ioctl(fd, libc::SIOCSIFFLAGS as _, &request) < 0 { Err(last_error("SIOCSIFFLAGS lo")) } else { Ok(()) }
        };
        libc::close(fd);
        result
    }
}

/// A fresh devpts instance of the agent's own on /dev/pts, and /dev/ptmx pointing into it (review,
/// HIGH): the person's OTHER terminals (/dev/pts/N) are out of reach — no reading one (racing its
/// shell for keystrokes: a sudo password typed in another tab) and no painting a fake prompt in it.
/// The agent's own terminal keeps working: its descriptors stay open, and /dev/tty is resolved by
/// the kernel from the controlling terminal, not by a path. New terminals the agent opens (a
/// `script`, an editor's) come from its own instance.
///
/// The agent's OWN terminal keeps its path (review: glibc's ttyname() resolves /dev/pts/N, so
/// `tty`, GNU screen and anything calling ttyname failed): its index is read from the device numbers
/// of fds 0-2 ([`super::plan::pty_index`]); the new instance is filled with placeholder terminals up
/// to that index (their masters stay open in THIS process, close-on-exec, so the agent never holds
/// them; left locked, so their other ends can not be opened), and the agent's terminal is bound over
/// the entry of that index. Err only when the fresh instance itself could not be mounted.
pub fn mount_fresh_devpts(own: Option<OwnTerminal>) -> Result<(), String> {
    mount(Some("devpts"), "/dev/pts", Some("devpts"), libc::MS_NOSUID | libc::MS_NOEXEC,
          Some("newinstance,ptmxmode=0666,mode=0620"))?;
    if std::path::Path::new("/dev/ptmx").exists() {
        mount(Some("/dev/pts/ptmx"), "/dev/ptmx", None, libc::MS_BIND, None)?;
    }
    if let Some(OwnTerminal(fd, index)) = own {
        // The fresh instance is in place: a failure here costs only the agent's own terminal path.
        if let Err(why) = keep_terminal_path(fd.as_raw_fd(), index) {
            eprintln!("blackbox: the agent's own terminal keeps no /dev/pts path ({why}): `tty` and programs that look it up \
                       may say it is not a terminal; the person's other terminals stay out of reach");
        }
    }
    Ok(())
}

/// The agent's own terminal, held by its `/dev/pts/<index>` path in this mount namespace, and its index.
pub struct OwnTerminal(std::fs::File, u32);

/// The agent's terminal, reached by PATH in this mount namespace (BB-LINUX-075, Ubuntu 24.04: its
/// fds 0-2 were opened in the namespace the launcher left, and the kernel refuses a bind from a
/// mount outside the caller's namespace, EINVAL). Called BEFORE the agent's own `/dev` is made
/// (review: [`minimal_dev`] covers `/dev`, so `/dev/pts/<index>` looked up after it is gone and
/// `tty` broke at every start); the held descriptor still names the host's devpts entry after.
pub fn find_own_terminal() -> Option<OwnTerminal> {
    own_terminal().and_then(|(fd, index)| here(fd, index).map(|held| OwnTerminal(held, index)))
}

/// `/dev/pts/<index>` opened by path in THIS mount namespace (`O_PATH`), kept only when it is the
/// SAME terminal as the agent's *fd*: device number, devpts instance (`st_dev`) and inode. The
/// device number alone repeats in every devpts instance (review: an agent started from a container's
/// or a toolbox's terminal would have had the host's terminal of that number bound in); None otherwise.
fn here(fd: libc::c_int, index: u32) -> Option<std::fs::File> {
    use std::os::fd::FromRawFd;
    let path = c_path(&format!("/dev/pts/{index}")).ok()?;
    // SAFETY: open with a valid C string; the descriptor is owned by the File below.
    let raw = unsafe { libc::open(path.as_ptr(), libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if raw < 0 {
        return None;
    }
    // SAFETY: raw is ours.
    let held = unsafe { std::fs::File::from_raw_fd(raw) };
    let rdev = |descriptor: libc::c_int| {
        // SAFETY: fstat into a zeroed buffer owned here.
        let mut facts: libc::stat = unsafe { std::mem::zeroed() };
        (unsafe { libc::fstat(descriptor, &mut facts) } == 0).then_some((facts.st_rdev, facts.st_dev, facts.st_ino))
    };
    (rdev(fd).is_some() && rdev(fd) == rdev(held.as_raw_fd())).then_some(held)
}

/// The first of fds 0-2 that is a pty slave, with its index.
fn own_terminal() -> Option<(libc::c_int, u32)> {
    (0..3).find_map(|fd| {
        // SAFETY: fstat into a zeroed stat buffer owned here.
        let mut facts: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut facts) } != 0 || facts.st_mode & libc::S_IFMT != libc::S_IFCHR {
            return None;
        }
        let (major, minor) = (libc::major(facts.st_rdev), libc::minor(facts.st_rdev));
        super::plan::pty_index(major as u32, minor as u32).map(|index| (fd, index))
    })
}

/// The most placeholder terminals made to reach an index (a person rarely has hundreds open).
const MAX_PLACEHOLDER_TERMINALS: u32 = 512;

/// Makes /dev/pts/<index> exist in the new instance, then binds the terminal behind *fd* over it.
fn keep_terminal_path(fd: libc::c_int, index: u32) -> Result<(), String> {
    if index >= MAX_PLACEHOLDER_TERMINALS {
        return Err(format!("the agent's terminal /dev/pts/{index} is past {MAX_PLACEHOLDER_TERMINALS} placeholders"));
    }
    let ptmx = c_path("/dev/ptmx")?;
    loop {
        // SAFETY: open and ioctl on a descriptor this function owns; it is deliberately kept open
        // (close-on-exec) for the life of this process, the sandbox's first one.
        let master = unsafe { libc::open(ptmx.as_ptr(), libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
        if master < 0 {
            return Err(last_error("/dev/ptmx"));
        }
        // Left LOCKED (review): the agent can not open a placeholder's other end; its /dev/pts entry
        // exists all the same, which is all the bind below needs.
        let mut number: libc::c_uint = 0;
        if unsafe { libc::ioctl(master, libc::TIOCGPTN as _, &mut number) } != 0 {
            return Err(last_error("a placeholder terminal"));
        }
        if number >= index {
            break;
        }
    }
    let path = format!("/dev/pts/{index}");
    mount(Some(&format!("/proc/self/fd/{fd}")), &path, None, libc::MS_BIND, None)
}

/// The agent's own /dev/shm: anyone may make files (1777), at most a quarter of RAM.
pub const SHM_OPTIONS: &str = "mode=1777,size=25%";

/// A fresh tmpfs over `/dev/shm` (L-S-64), and with *own_ipc* (a new IPC namespace) a fresh
/// mqueue over `/dev/mqueue`: the mount there still shows the namespace it was made in, the
/// person's queues. A place that is not there needs nothing.
pub fn private_shm(own_ipc: bool) -> Result<(), String> {
    if std::path::Path::new("/dev/shm").is_dir() {
        // Capped (review): tmpfs is memory; without a cap an agent could fill half the machine's RAM
        // through its own /dev/shm. A quarter is ample for a headless browser's shared memory.
        mount(Some("tmpfs"), "/dev/shm", Some("tmpfs"), libc::MS_NOSUID | libc::MS_NODEV, Some(SHM_OPTIONS))?;
    }
    if own_ipc && std::path::Path::new("/dev/mqueue").is_dir() {
        mount(Some("mqueue"), "/dev/mqueue", Some("mqueue"), libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC, None)?;
    }
    Ok(())
}

/// `PR_SET_NO_NEW_PRIVS`: no setuid or file capability lifts this process or a child above the
/// person (`sudo`, `su`, `pkexec` fail) — and the precondition of seccomp and Landlock.
pub fn no_new_privileges() -> Result<(), String> {
    // SAFETY: prctl with integer arguments.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(last_error("no_new_privs"));
    }
    Ok(())
}

/// Installs *program* as this process's seccomp filter (inherited by every child, never lifted).
pub fn install_filter(program: &[Instruction]) -> Result<(), String> {
    let mut filters: Vec<libc::sock_filter> = program.iter()
        .map(|op| libc::sock_filter { code: op.code, jt: op.jt, jf: op.jf, k: op.k }).collect();
    let fprog = libc::sock_fprog { len: u16::try_from(filters.len()).map_err(|_| "filter too long".to_string())?, filter: filters.as_mut_ptr() };
    // SAFETY: fprog points at `filters`, alive for the call; the kernel copies it.
    if unsafe { libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &fprog as *const libc::sock_fprog) } != 0 {
        return Err(last_error("seccomp"));
    }
    Ok(())
}

/// Clears every capability (and the ambient set) before the program starts: belt and braces —
/// an exec as a non-root uid in a user namespace drops them anyway.
pub fn drop_capabilities() -> Result<(), String> {
    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    const VERSION_3: u32 = 0x2008_0522;
    let mut header = Header { version: VERSION_3, pid: 0 };
    let data = [Data { effective: 0, permitted: 0, inheritable: 0 }; 2];
    // SAFETY: prctl with integers; capset reads the header and two data records.
    unsafe {
        libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
        if libc::syscall(libc::SYS_capset, &mut header as *mut Header, data.as_ptr()) != 0 {
            return Err(last_error("capset"));
        }
    }
    Ok(())
}

/// The Landlock ABI this kernel speaks (0 when it has none or it is off).
pub fn landlock_abi() -> i64 {
    const CREATE_RULESET: libc::c_long = 444;
    const VERSION: u32 = 1;
    // SAFETY: the version query takes no attribute.
    let abi = unsafe { libc::syscall(CREATE_RULESET, std::ptr::null::<u8>(), 0usize, VERSION) };
    abi.max(0)
}

/// Landlock's scopes (ABI 6, kernel 6.12+): no signal to a process outside this domain, no
/// connection to an abstract unix socket made outside it (X11's `@/tmp/.X11-unix/X0`) — and, as
/// for any Landlock domain, no ptrace or `/proc/<pid>` access to a process outside. No file
/// system rights are handled, so mounts and nested sandboxes keep working. ABI 7 also asks the
/// kernel to log each refusal of the program it starts (the audit log).
pub fn landlock_scope(abi: i64) -> Result<(), String> {
    const CREATE_RULESET: libc::c_long = 444;
    const RESTRICT_SELF: libc::c_long = 446;
    const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
    const SCOPE_SIGNAL: u64 = 1 << 1;
    const LOG_NEW_EXEC_ON: u32 = 1 << 1;
    #[repr(C)]
    struct Attr {
        handled_access_fs: u64,
        handled_access_net: u64,
        scoped: u64,
    }
    let attr = Attr { handled_access_fs: 0, handled_access_net: 0, scoped: SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL };
    // SAFETY: attr outlives the call; the size is the struct's.
    let fd = unsafe { libc::syscall(CREATE_RULESET, &attr as *const Attr, std::mem::size_of::<Attr>(), 0u32) };
    if fd < 0 {
        return Err(last_error("landlock ruleset"));
    }
    let flags = if abi >= 7 { LOG_NEW_EXEC_ON } else { 0 };
    // SAFETY: fd is the ruleset just made; closed right after.
    let done = unsafe { libc::syscall(RESTRICT_SELF, fd as libc::c_int, flags) };
    unsafe { libc::close(fd as libc::c_int) };
    if done != 0 {
        return Err(last_error("landlock restrict"));
    }
    Ok(())
}

/// Whether this kernel has seccomp filters at all.
pub fn seccomp_available() -> bool {
    // SAFETY: PR_GET_SECCOMP takes no pointer; EINVAL means the kernel has no seccomp.
    unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) >= 0 }
}

/// The kernel's release (`uname -r`).
pub fn kernel_release() -> String {
    // SAFETY: uname fills the zeroed struct.
    let mut name: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut name) } != 0 {
        return String::new();
    }
    let bytes: Vec<u8> = name.release.iter().take_while(|c| **c != 0).map(|c| *c as u8).collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// A short random id (hex) for a scope's name.
pub fn random_id() -> String {
    let mut bytes = [0u8; 4];
    if getrandom::getrandom(&mut bytes).is_err() {
        // SAFETY: getpid has no preconditions; a pid is unique enough as a fallback.
        return format!("{:x}", unsafe { libc::getpid() });
    }
    hex::encode(bytes)
}

/// The program name for a person-facing line (`claude`, not `/home/me/.local/bin/claude`).
pub fn program_name(program: &OsStr) -> String {
    let bytes = program.as_bytes();
    let base = bytes.rsplit(|b| *b == b'/').next().unwrap_or(bytes);
    String::from_utf8_lossy(base).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_locked_flags_carry_the_kernels_own_numbers() {
        #[cfg(target_env = "gnu")]
        assert_eq!(ST_RELATIME, libc::ST_RELATIME, "glibc's value is the kernel's");
        assert_eq!((ST_NOSYMFOLLOW, MS_NOSYMFOLLOW), (0x2000, 256), "statvfs and mount spell nosymfollow differently");
        assert_eq!(LOCKED_FLAGS.iter().map(|(_, ms)| ms).fold(0, |all, ms| all | ms).count_ones(), 7, "seven distinct mount flags");
    }

    /// The real kernel: a mount that `/proc/self/mountinfo` says is relatime keeps relatime, so a
    /// read-only remount of it is not refused for dropping a locked flag.
    #[test]
    fn a_real_relatime_mount_keeps_relatime() {
        let Ok(mounts) = std::fs::read_to_string("/proc/self/mountinfo") else { return };
        let Some(root) = mounts.lines().find(|line| line.split(' ').nth(4) == Some("/")) else { return };
        if root.split(' ').nth(5).is_some_and(|options| options.split(',').any(|option| option == "relatime")) {
            assert_ne!(kept_flags("/").unwrap() & libc::MS_RELATIME, 0, "{root}");
        }
    }
}
