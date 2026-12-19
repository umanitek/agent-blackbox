//! The machine, its processes and its sockets, read for an inspection straight from the kernel:
//! `/proc` ([`procfs`]), `uname`, and the socket table over netlink ([`sockets`]). Never a command
//! line (its length only), never an environment, never a file's contents.
//!
//! A process's program is hashed through `/proc/<pid>/exe` — the very file it runs, also when it
//! was deleted or replaced on disk since — each distinct file once, within [`HASH_BUDGET`].

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use serde_json::{json, Value};

use crate::inspect::answer::{plain, Section};
use crate::inspect::files::sha256_of;
use crate::platform::linux::{procfs, sock_diag, sockets};
use crate::platform::sockets::Socket;

/// The most processes listed.
pub const MAX_PROCESSES: usize = 4000;
/// The most sockets listed (per section).
pub const MAX_SOCKETS: usize = 4000;
/// The most bytes of programs hashed in one inspection (each distinct program once).
pub const HASH_BUDGET: u64 = 2 * 1024 * 1024 * 1024;
const OS_RELEASE: &[&str] = &["/etc/os-release", "/usr/lib/os-release"];
const UPTIME: &str = "/proc/uptime";

fn clock_ticks() -> u64 {
    // SAFETY: sysconf reads a constant.
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if ticks > 0 { ticks as u64 } else { 100 }
}

fn c_text(bytes: &[libc::c_char]) -> String {
    let raw: Vec<u8> = bytes.iter().take_while(|c| **c != 0).map(|c| *c as u8).collect();
    plain(&String::from_utf8_lossy(&raw), 256)
}

/// The accounts' names by user id, from `/etc/passwd`.
pub fn user_names() -> HashMap<u32, String> {
    let text = crate::safe_read::read_regular(Path::new("/etc/passwd"), 4 << 20).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    text.lines().filter_map(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        (fields.len() >= 7).then(|| Some((fields[2].parse().ok()?, plain(fields[0], 64)))).flatten()
    }).collect()
}

/// `os`, `kernel`, `architecture`, `hostname`, `uptime_seconds`, `boot_time`.
pub fn machine() -> Section {
    // SAFETY: uname and gethostname fill buffers of their own sizes.
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    let named = unsafe { libc::uname(&mut uts) } == 0;
    let os = OS_RELEASE.iter().find_map(|path| crate::safe_read::read_regular(Path::new(path), 64 * 1024)).map(|bytes| {
        String::from_utf8_lossy(&bytes).lines().find_map(|line| line.strip_prefix("PRETTY_NAME=")).unwrap_or("Linux")
            .trim_matches('"').to_string()
    }).unwrap_or_else(|| "Linux".into());
    let uptime = crate::safe_read::read_attribute(Path::new(UPTIME), 128)
        .and_then(|bytes| String::from_utf8_lossy(&bytes).split_whitespace().next()?.parse::<f64>().ok()).unwrap_or(0.0);
    let item = json!({"os": plain(&os, 128), "kernel": if named { format!("{} {}", c_text(&uts.release), c_text(&uts.version)) } else { String::new() },
                      "architecture": if named { c_text(&uts.machine) } else { String::new() },
                      "hostname": if named { c_text(&uts.nodename) } else { String::new() },
                      "uptime_seconds": uptime as u64, "boot_time": procfs::boot_time(Path::new(procfs::PROC))});
    let section = Section::of(vec![item]);
    if named { section } else { section.incomplete("the kernel's name could not be read") }
}

/// Hashes each distinct program once ((device, inode) → hash), within [`HASH_BUDGET`].
#[derive(Default)]
struct Hasher {
    done: HashMap<(u64, u64), Result<String, String>>,
    spent: u64,
}

impl Hasher {
    fn exe(&mut self, pid: u32) -> Result<String, String> {
        let file = File::open(Path::new(procfs::PROC).join(pid.to_string()).join("exe")).map_err(|e| format!("not readable: {e}"))?;
        let meta = file.metadata().map_err(|e| e.to_string())?;
        if let Some(known) = self.done.get(&(meta.dev(), meta.ino())) {
            return known.clone();
        }
        let result = if self.spent + meta.len() > HASH_BUDGET {
            Err("the inspection's hashing allowance was spent".into())
        } else {
            self.spent += meta.len();
            sha256_of(file, meta.len())
        };
        self.done.insert((meta.dev(), meta.ino()), result.clone());
        result
    }
}

fn cmdline_length(root: &Path, pid: u32) -> usize {
    let words = procfs::cmdline(root, pid);
    words.iter().map(String::len).sum::<usize>() + words.len().saturating_sub(1)
}

fn deleted(root: &Path, pid: u32) -> bool {
    fs::read_link(root.join(pid.to_string()).join("exe")).map(|t| t.to_string_lossy().ends_with(" (deleted)")).unwrap_or(false)
}

/// One process as an item, or None when it ended while read.
fn process_item(root: &Path, pid: u32, names: &HashMap<u32, String>, hasher: &mut Hasher, boot: u64) -> Option<Value> {
    let stat = procfs::stat(root, pid)?;
    let uid = procfs::status(root, pid).and_then(|status| status.uid).map(|(real, _)| real);
    let exe = procfs::exe(root, pid);
    let (sha256, note) = if exe.is_empty() { (String::new(), "no program (a kernel thread, or not readable)".to_string()) } else {
        match hasher.exe(pid) { Ok(hash) => (hash, String::new()), Err(why) => (String::new(), why) }
    };
    Some(json!({"pid": pid, "ppid": stat.ppid, "uid": uid, "user": uid.and_then(|u| names.get(&u)).cloned().unwrap_or_default(),
                "name": plain(&stat.comm, 64), "state": stat.state.to_string(), "exe": plain(&exe, 1024), "exe_deleted": deleted(root, pid),
                "sha256": sha256, "hash_note": note, "started": boot + stat.start_ticks / clock_ticks(),
                "cmdline_length": cmdline_length(root, pid)}))
}

/// Every process (at most [`MAX_PROCESSES`]).
pub fn processes() -> Section {
    let root = Path::new(procfs::PROC);
    let (names, boot, mut hasher) = (user_names(), procfs::boot_time(root), Hasher::default());
    let pids = procfs::pids(root);
    if pids.is_empty() {
        return Section::unread("/proc could not be read");
    }
    let total = pids.len();
    let items: Vec<Value> = pids.into_iter().take(MAX_PROCESSES).filter_map(|pid| process_item(root, pid, &names, &mut hasher, boot)).collect();
    let mut section = Section::of(items);
    if total > MAX_PROCESSES {
        section.truncated = true;
        section = section.incomplete(&format!("more than {MAX_PROCESSES} processes: only the first are listed"));
    }
    section
}

/// Every TCP and UDP socket with its process (pid 0 when it could not be told) and whether every
/// owner was looked for.
fn table() -> (Vec<(Socket, u64)>, HashMap<u64, u32>, bool) {
    let mut raw = Vec::new();
    for (family, protocol) in [(sock_diag::AF_INET, sock_diag::IPPROTO_TCP), (sock_diag::AF_INET6, sock_diag::IPPROTO_TCP),
                               (sock_diag::AF_INET, sock_diag::IPPROTO_UDP), (sock_diag::AF_INET6, sock_diag::IPPROTO_UDP)] {
        raw.extend(sockets::listeners_first(sockets::dump(family, protocol).unwrap_or_default(), MAX_SOCKETS));
    }
    let wanted: HashSet<u64> = raw.iter().map(|socket| socket.inode).filter(|inode| *inode != 0).collect();
    let owners = sockets::owners(Path::new(procfs::PROC), &wanted, sockets::LINK_BUDGET);
    let found = raw.iter().map(|socket| (sockets::socket_of(socket, 0), socket.inode)).collect();
    (found, owners.by_inode, !owners.unread)
}

fn serving(socket: &Socket) -> bool {
    socket.listening() || (socket.protocol.starts_with("udp") && socket.remote_port == 0)
}

fn socket_item(socket: &Socket, pid: u32, names: &HashMap<u32, String>) -> Value {
    let root = Path::new(procfs::PROC);
    let process = if pid == 0 { String::new() } else { procfs::stat(root, pid).map(|s| plain(&s.comm, 64)).unwrap_or_default() };
    let user = procfs::status(root, pid).and_then(|s| s.uid).and_then(|(uid, _)| names.get(&uid).cloned()).unwrap_or_default();
    json!({"protocol": socket.protocol, "local_ip": socket.local_ip.to_string(), "local_port": socket.local_port,
           "remote_ip": socket.remote_ip.to_string(), "remote_port": socket.remote_port, "state": socket.state, "pid": pid,
           "process": process, "user": if pid == 0 { String::new() } else { user }})
}

/// The connections (`listening` false) or the listening sockets (`listening` true), each with its
/// process; *only_pid* keeps one process's.
pub fn sockets_section(listening: bool, only_pid: Option<u32>) -> Section {
    let (table, owners, all_owners) = table();
    if table.is_empty() {
        return Section::unread("the kernel's socket table could not be read");
    }
    let names = user_names();
    let items: Vec<Value> = table.iter().filter(|(socket, _)| serving(socket) == listening && (listening || socket.connected()))
        .map(|(socket, inode)| (socket, owners.get(inode).copied().unwrap_or(0)))
        .filter(|(_, pid)| only_pid.is_none_or(|wanted| *pid == wanted))
        .map(|(socket, pid)| socket_item(socket, pid, &names)).collect();
    let section = Section::of(items).capped(MAX_SOCKETS, "sockets");
    if all_owners { section } else { section.incomplete("too many open descriptors to name every socket's process: some read pid 0") }
}

/// One process in depth: its record, its children, cgroup, working folder, open descriptor count
/// and its sockets.
pub fn process(pid: u32) -> Vec<(&'static str, Section)> {
    let root = Path::new(procfs::PROC);
    let names = user_names();
    let Some(mut item) = process_item(root, pid, &names, &mut Hasher::default(), procfs::boot_time(root)) else {
        return vec![("process", Section::unread("no such process (it may have ended)"))];
    };
    let children: Vec<u32> = procfs::pids(root).into_iter().filter(|child| procfs::stat(root, *child).is_some_and(|s| s.ppid == pid)).collect();
    let descriptors = fs::read_dir(root.join(pid.to_string()).join("fd")).map(|entries| entries.take(100_000).count() as i64).unwrap_or(-1);
    item["children"] = json!(children);
    item["cgroup"] = json!(plain(procfs::cgroup(root, pid).lines().next().unwrap_or(""), 256));
    item["cwd"] = json!(fs::read_link(root.join(pid.to_string()).join("cwd")).map(|p| plain(&p.to_string_lossy(), 1024)).unwrap_or_default());
    item["open_descriptors"] = json!(descriptors);
    let mut sockets = sockets_section(false, Some(pid));
    sockets.items.extend(sockets_section(true, Some(pid)).items);
    vec![("process", Section::of(vec![item])), ("sockets", sockets)]
}
