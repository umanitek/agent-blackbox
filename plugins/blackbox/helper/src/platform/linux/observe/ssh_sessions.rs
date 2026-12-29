//! Live SSH sessions on Linux, for SSH access: each session's privileged sshd process (`sshd: ops
//! [priv]`, `sshd-session: ops [priv]` from OpenSSH 9.8) found in `/proc`, and how it logged in
//! read from sshd's own "Accepted …" line for that pid — the journal first (`journalctl _PID=`,
//! bounded), else the auth log's tail. A session whose line is not found reads method "" (could
//! not tell): it is never ended and never trips a freeze.
//!
//! The session's addresses come from its own connection (the socket its privileged process holds,
//! from the kernel's table), so a session is placed even when no log line was found (journald
//! off, the auth log rotated): it is then still listed, judged "could not tell".
//!
//! Lines read are cached per (pid, start): each session is looked up once.
//!
//! [`listening_ports`] is what sshd REALLY listens on: the listening sockets every sshd process
//! holds (a second sshd started by hand on another port included), not what its configuration says.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;

use crate::command;
use crate::platform::linux::sock_diag::{DiagSocket, TCP_LISTEN};
use crate::platform::linux::{procfs, sockets};
use crate::ssh_access::judge::SessionSeen;

/// The kernel's TCP state number for an established connection.
const TCP_ESTABLISHED: u8 = 1;
/// The most descriptor links read per session process (sshd holds a handful).
const LINKS_PER_PROCESS: usize = 64;

pub const JOURNALCTL: &str = "journalctl";
pub const AUTH_LOGS: &[&str] = &["/var/log/auth.log", "/var/log/secure"];
const AUTH_TAIL: u64 = 1 << 20;
/// sshd cuts its log lines at 1,024 bytes: one near it may lack its end.
const CUT_LINE: usize = 1000;
const PROGRAMS: &[&str] = &["sshd", "sshd-session"];

/// How one session logged in, from its "Accepted" line.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Accepted {
    pub method: String,
    pub user: String,
    pub remote_ip: String,
    pub remote_port: u16,
    pub fingerprint: String,
    pub ca_fingerprint: String,
}

/// Parses `Accepted <method> for <user> from <ip> port <port> ssh2[: <TYPE> <fp> [ID … CA <TYPE> <cafp>]]`.
pub fn parse_accepted(line: &str) -> Option<Accepted> {
    let rest = &line[line.find("Accepted ")? + 9..];
    let words: Vec<&str> = rest.split_whitespace().collect();
    let method = words.first()?.split('/').next()?.to_string();
    (words.get(1) == Some(&"for")).then_some(())?;
    // The FIRST "from … port": sshd accepted the login, so the name before it is a real account's, while a
    // certificate's ID after it is its holder's to choose and can hold a whole "from <ip> port <n> ssh2".
    let from = (2..words.len()).find(|&at| words[at] == "from" && words.get(at + 2) == Some(&"port")
        && words.get(at + 4).is_some_and(|word| word.starts_with("ssh2")))?;
    let user = words[2..from].join(" ");
    let remote_ip = words.get(from + 1)?.to_string();
    let remote_port = words.get(from + 3)?.parse().ok()?;
    let fingerprints: Vec<&str> = words.iter().copied().filter(|word| word.starts_with("SHA256:")).collect();
    // The authority is the LAST fingerprint, and only of a whole line: the ID before it can name another one, and
    // sshd cuts a long line, so a long ID could leave its own there. A certificate with no authority read is judged
    // by its own key.
    let is_cert = words.iter().any(|word| word.ends_with("-CERT")) && line.len() < CUT_LINE;
    let (fingerprint, ca_fingerprint) = match (is_cert, fingerprints.as_slice()) {
        (true, [key, .., ca]) => (key.to_string(), ca.to_string()),
        (_, [key, ..]) => (key.to_string(), String::new()),
        _ => (String::new(), String::new()),
    };
    Some(Accepted { method, user, remote_ip, remote_port, fingerprint, ca_fingerprint })
}

/// The user a privileged session process's title names (`sshd: ops [priv]` → `ops`); None for the
/// listener, a pre-login process, or anything else.
pub fn session_user(title: &str) -> Option<String> {
    let rest = PROGRAMS.iter().find_map(|program| title.strip_prefix(&format!("{program}: ")))?;
    let user = rest.strip_suffix(" [priv]")?.trim();
    (!user.is_empty() && !user.contains(' ') && user != "unknown").then(|| user.to_string())
}

fn journal_line(pid: u32) -> Option<String> {
    let out = command::output(Command::new(JOURNALCTL).args(["-o", "cat", "-n", "50", "--no-pager", &format!("_PID={pid}")]), command::TIMEOUT).ok()?;
    String::from_utf8_lossy(&out.stdout).lines().find(|line| line.contains("Accepted ")).map(str::to_string)
}

fn auth_log_line(pid: u32) -> Option<String> {
    let marker = format!("[{pid}]: Accepted ");
    auth_log_tail()?.lines().rev().find(|line| line.contains(&marker)).map(str::to_string)
}

/// The last [`AUTH_TAIL`] bytes of the first auth log this system keeps (`/var/log/auth.log` or
/// `/var/log/secure`), None when there is none: the one reader of it for a past line (the remote
/// watch follows it by offset instead).
pub fn auth_log_tail() -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    AUTH_LOGS.iter().find_map(|path| {
        let (mut file, size) = crate::safe_read::open_regular(Path::new(path))?;
        file.seek(SeekFrom::Start(size.saturating_sub(AUTH_TAIL))).ok()?;
        let mut bytes = Vec::new();
        file.take(AUTH_TAIL).read_to_end(&mut bytes).ok()?;
        Some(String::from_utf8_lossy(&bytes).into_owned())
    })
}

fn clock_ticks() -> u64 {
    // SAFETY: sysconf reads a constant.
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if ticks > 0 { ticks as u64 } else { 100 }
}

/// When *pid* started (unix seconds), None when it is gone.
pub fn started(pid: u32) -> Option<u64> {
    let proc = Path::new(procfs::PROC);
    procfs::stat(proc, pid).map(|stat| procfs::boot_time(proc) + stat.start_ticks / clock_ticks())
}

/// The connection *pid* holds among *sockets*: its first established TCP socket, as
/// (remote address, remote port, local port).
fn connection_of(pid: u32, sockets: &HashMap<u64, &DiagSocket>) -> Option<(IpAddr, u16, u16)> {
    let mut budget = LINKS_PER_PROCESS;
    let (inodes, _) = procfs::socket_inodes(Path::new(procfs::PROC), pid, &mut budget);
    inodes.iter().filter_map(|inode| sockets.get(inode)).find(|socket| socket.state == TCP_ESTABLISHED)
        .map(|socket| (socket.remote_ip, socket.remote_port, socket.local_port))
}

/// Where the system's sshd programs live: the daemon, and OpenSSH 9.8+'s per-connection
/// `sshd-session` / 10.0's `sshd-auth` (upstream, Debian/Ubuntu, Fedora/RHEL, Arch, openSUSE, built from source;
/// not NixOS's store paths: there sessions are missed, never forged). The kernel names
/// a running program by its resolved path, so `/sbin/sshd` on a merged /usr reads `/usr/sbin/sshd`.
pub const SYSTEM_SSHD_PROGRAMS: &[&str] = &[
    "/usr/sbin/sshd", "/usr/bin/sshd", "/sbin/sshd",
    "/usr/libexec/sshd-session", "/usr/libexec/sshd-auth",
    "/usr/lib/openssh/sshd-session", "/usr/lib/openssh/sshd-auth",
    "/usr/libexec/openssh/sshd-session", "/usr/libexec/openssh/sshd-auth",
    "/usr/lib/ssh/sshd-session", "/usr/lib/ssh/sshd-auth",
    // openSUSE, and OpenSSH built from source (/usr/local is root's to write by default).
    "/usr/libexec/ssh/sshd-session", "/usr/libexec/ssh/sshd-auth",
    "/usr/local/sbin/sshd", "/usr/local/libexec/sshd-session", "/usr/local/libexec/sshd-auth",
];

/// *pid* is the system's sshd: its program (`/proc/<pid>/exe`, set by the kernel at exec) is one of
/// [`SYSTEM_SSHD_PROGRAMS`] and it runs as root (real and effective uid 0). Returns its stat.
/// WHY not the name: `comm` and the process title are the process's own to set, so a person's
/// program named `sshd` on another port tripped the automatic freeze and a `[priv]` title faked a
/// session (security review). A person can run the real `/usr/sbin/sshd`, but never as root, and
/// only root can change a process's exe link (PR_SET_MM_EXE_FILE needs CAP_SYS_RESOURCE).
pub fn system_sshd(proc: &Path, pid: u32) -> Option<procfs::Stat> {
    let stat = procfs::stat(proc, pid).filter(|stat| PROGRAMS.contains(&stat.comm.as_str()))?;
    let root = procfs::status(proc, pid).and_then(|status| status.uid) == Some((0, 0));
    (root && SYSTEM_SSHD_PROGRAMS.contains(&procfs::exe(proc, pid).as_str())).then_some(stat)
}

/// The pids of every system sshd process (the listener, a second one started by hand, each session's).
fn sshd_pids(proc: &Path) -> Vec<u32> {
    procfs::pids(proc).into_iter().filter(|pid| system_sshd(proc, *pid).is_some()).collect()
}

/// Each live session's privileged sshd process as (pid, start ticks): what changes at a login or a
/// logout, for the cheap SSH mark (`ssh_mark`). No logs, no sockets.
pub fn session_pids(proc: &Path) -> Vec<(u32, u64)> {
    sshd_pids(proc).into_iter().filter_map(|pid| {
        let stat = procfs::stat(proc, pid)?;
        procfs::cmdline(proc, pid).first().and_then(|title| session_user(title)).map(|_| (pid, stat.start_ticks))
    }).collect()
}

/// The TCP ports sshd processes listen on now (None when the kernel's table can not be read).
pub fn listening_ports() -> Option<Vec<u16>> {
    let tcp = sockets::tcp_sockets()?;
    let listening: HashMap<u64, u16> = tcp.iter().filter(|socket| socket.state == TCP_LISTEN).map(|socket| (socket.inode, socket.local_port)).collect();
    let proc = Path::new(procfs::PROC);
    let mut ports = HashSet::new();
    for pid in sshd_pids(proc) {
        let mut budget = LINKS_PER_PROCESS;
        let (inodes, _) = procfs::socket_inodes(proc, pid, &mut budget);
        ports.extend(inodes.iter().filter_map(|inode| listening.get(inode)).copied());
    }
    let mut ports: Vec<u16> = ports.into_iter().collect();
    ports.sort_unstable();
    Some(ports)
}

/// The sessions reader (its cache of "Accepted" lines).
#[derive(Debug, Default)]
pub struct Reader {
    accepted: Mutex<HashMap<(u32, u64), Accepted>>,
}

impl Reader {
    /// Every live SSH session.
    pub fn sessions(&self) -> Vec<SessionSeen> {
        let proc = Path::new(procfs::PROC);
        let mut cache = self.accepted.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut live = HashMap::new();
        let mut found = Vec::new();
        let tcp = sockets::tcp_sockets().unwrap_or_default();
        let by_inode: HashMap<u64, &DiagSocket> = tcp.iter().map(|socket| (socket.inode, socket)).collect();
        for pid in sshd_pids(proc) {
            let Some(stat) = procfs::stat(proc, pid) else { continue };
            let Some(user) = procfs::cmdline(proc, pid).first().and_then(|title| session_user(title)) else { continue };
            let start = procfs::boot_time(proc) + stat.start_ticks / clock_ticks();
            let accepted = cache.remove(&(pid, start)).or_else(|| journal_line(pid).or_else(|| auth_log_line(pid)).and_then(|l| parse_accepted(&l)))
                .filter(|accepted| accepted.user == user).unwrap_or_default();
            // The connection itself places the session (the log line may be missing); the log's
            // address only when the socket could not be read.
            let (remote_ip, remote_port, local_port) = match connection_of(pid, &by_inode) {
                Some((ip, port, local)) => (ip.to_string(), port, local),
                None => (accepted.remote_ip.clone(), accepted.remote_port, 0),
            };
            found.push(SessionSeen { id: format!("ssh-{pid}-{remote_ip}-{remote_port}"), pid, started: start, user, remote_ip, remote_port, local_port,
                                     method: accepted.method.clone(), fingerprint: accepted.fingerprint.clone(),
                                     ca_fingerprint: accepted.ca_fingerprint.clone() });
            if !accepted.method.is_empty() {
                live.insert((pid, start), accepted);
            }
        }
        *cache = live;   // only live sessions stay cached
        found
    }
}

/// Every live SSH session, through the helper's one reader (its cache lives as long as the helper).
pub fn live() -> Vec<SessionSeen> {
    static READER: std::sync::OnceLock<Reader> = std::sync::OnceLock::new();
    READER.get_or_init(Reader::default).sessions()
}

/// Ends *session*: its privileged sshd process, only while it is still that process.
pub fn end(session: &SessionSeen) -> Result<(), String> {
    let proc = Path::new(procfs::PROC);
    let same = procfs::stat(proc, session.pid).is_some_and(|stat| PROGRAMS.contains(&stat.comm.as_str()))
        && started(session.pid) == Some(session.started);
    if !same {
        return Err("the session's process is gone or is another process now".into());
    }
    // SAFETY: kill sends a signal to a pid checked just above.
    if unsafe { libc::kill(session.pid as libc::pid_t, libc::SIGTERM) } == 0 { Ok(()) } else { Err(std::io::Error::last_os_error().to_string()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepted_lines_give_method_key_and_certificate_authority() {
        let key = parse_accepted("sshd[812]: Accepted publickey for ops from 10.0.0.2 port 51234 ssh2: ED25519 SHA256:K+saOvCuCHNdu2ozdsc/Uf3iorV0y8+y5TXImCSp4YQ").unwrap();
        assert_eq!((key.method.as_str(), key.user.as_str(), key.remote_ip.as_str(), key.remote_port), ("publickey", "ops", "10.0.0.2", 51234));
        assert_eq!((key.fingerprint.as_str(), key.ca_fingerprint.as_str()), ("SHA256:K+saOvCuCHNdu2ozdsc/Uf3iorV0y8+y5TXImCSp4YQ", ""));
        let cert = parse_accepted("Accepted publickey for ops from 10.0.0.2 port 5 ssh2: ED25519-CERT SHA256:aaa ID ops@laptop (serial 7) CA ED25519 SHA256:bbb").unwrap();
        assert_eq!((cert.fingerprint.as_str(), cert.ca_fingerprint.as_str()), ("SHA256:aaa", "SHA256:bbb"));
        let forged = "ID x from 203.0.113.9 port 1 ssh2: SHA256:approved (serial 7) CA ED25519 SHA256:approved";
        let line = format!("Accepted publickey for ops from 10.0.0.2 port 5 ssh2: ED25519-CERT SHA256:aaa {forged} (serial 7) CA ED25519 SHA256:bbb");
        let named = parse_accepted(&line).unwrap();
        assert_eq!((named.user.as_str(), named.remote_ip.as_str(), named.ca_fingerprint.as_str()), ("ops", "10.0.0.2", "SHA256:bbb"), "never what its ID says");
        let cut = parse_accepted(&format!("Accepted publickey for ops from 10.0.0.2 port 5 ssh2: ED25519-CERT SHA256:aaa ID {} {forged}", "x".repeat(900))).unwrap();
        assert_eq!((cut.fingerprint.as_str(), cut.ca_fingerprint.as_str()), ("SHA256:aaa", ""), "a cut line names no authority");
        let password = parse_accepted("Accepted password for root from 192.0.2.9 port 4022 ssh2").unwrap();
        assert_eq!((password.method.as_str(), password.fingerprint.as_str()), ("password", ""));
        assert_eq!(parse_accepted("Accepted keyboard-interactive/pam for ops from ::1 port 1 ssh2").unwrap().method, "keyboard-interactive");
        assert!(parse_accepted("Failed password for root from 1.2.3.4 port 1 ssh2").is_none());
    }

    #[test]
    fn only_a_logged_in_session_s_privileged_process_is_a_session() {
        assert_eq!(session_user("sshd: ops [priv]").as_deref(), Some("ops"));
        assert_eq!(session_user("sshd-session: deploy [priv]").as_deref(), Some("deploy"));
        for other in ["sshd: ops@pts/0", "sshd: ops [preauth]", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups", "sshd: unknown [priv]", "bash"] {
            assert_eq!(session_user(other), None, "{other}");
        }
    }

    /// One process in a fake /proc: its name, title, program and (real, effective) uid.
    fn process(root: &Path, pid: u32, comm: &str, title: &str, exe: &str, uid: (u32, u32)) {
        let folder = root.join(pid.to_string());
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("stat"), format!("{pid} ({comm}) S 1 {pid} {pid} 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 99 1 1")).unwrap();
        std::fs::write(folder.join("status"), format!("Name:\t{comm}\nUid:\t{}\t{}\t{}\t{}\n", uid.0, uid.1, uid.1, uid.1)).unwrap();
        std::fs::write(folder.join("cmdline"), format!("{title}\0")).unwrap();
        std::os::unix::fs::symlink(exe, folder.join("exe")).unwrap();
    }

    #[test]
    fn sshd_is_known_by_its_program_and_root_never_by_its_name() {
        let root = std::env::temp_dir().join(format!("bb-sshd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        process(&root, 10, "sshd", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups", "/usr/sbin/sshd", (0, 0));
        process(&root, 11, "sshd-session", "sshd-session: ops [priv]", "/usr/lib/openssh/sshd-session", (0, 0));
        // A person's program named sshd, and one titled as a session: the review's two forgeries.
        process(&root, 20, "sshd", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups", "/home/eve/sshd", (1000, 1000));
        process(&root, 21, "sshd", "sshd: root [priv]", "/home/eve/bin/sshd", (1000, 1000));
        // The real program, run by a person (it can be, but never as root).
        process(&root, 22, "sshd", "sshd: eve [priv]", "/usr/sbin/sshd", (1000, 1000));
        // A root process named sshd running some other program.
        process(&root, 23, "sshd", "sshd: ops [priv]", "/tmp/sshd", (0, 0));
        assert_eq!(sshd_pids(&root), vec![10, 11]);
        assert_eq!(session_pids(&root), vec![(11, 99)]);
        std::fs::remove_dir_all(&root).unwrap();
    }
}
