//! Ending a remote session — only the one the user chose, and only after checking it is still
//! that session.
//!
//! The plan carries end requests (`remote.end`: session id, serving pid, its start), each put
//! there by the plugin when the user confirmed "End session" for a session the watch reported.
//! The helper ends a session only when ALL hold ([`verify`]): the watch still sees a live
//! session with that id; it is served by that very pid; that pid's process is the same one (same
//! start time, so a reused pid is never hit); the session is a kind that has its own process
//! (SSH, Screen Sharing, Remote Management — never Tailscale SSH or file sharing, whose server
//! serves everyone); and the process is one of the known serving programs. Then SIGTERM to it and
//! to every process the session started (each only while it is still that process), and SIGKILL
//! to any still there after [`GRACE`].
//!
//! Undo: none needed — ending a connection changes nothing that persists; the person can log in
//! again (unless "Lock remote access" or a block says otherwise).

use std::time::{Duration, Instant};

use crate::platform::macos::observe::remote::{Session, SERVING_PROGRAMS};
use crate::platform::EndRequest;

/// How long a session's process has to end after SIGTERM.
pub const GRACE: Duration = Duration::from_secs(2);
/// Kinds of session that have a process of their own to end.
const ENDABLE: [&str; 3] = ["ssh", "screen-sharing", "remote-desktop"];

/// Why a request was refused, or Ok when the process may be ended. *live*: the watch's session
/// with that id; *process*: (name, start) of the pid now.
pub fn verify(request: &EndRequest, live: Option<&Session>, process: Option<(&str, u64)>) -> Result<(), String> {
    let session = live.ok_or("that session has already ended")?;
    if session.pid != request.pid || session.started != request.started || request.pid <= 1 {
        return Err("that is not the session the watch reports".into());
    }
    if !ENDABLE.contains(&session.how) {
        return Err(format!("a {} session has no process of its own to end", session.how));
    }
    let (name, start) = process.ok_or("the session's process has already ended")?;
    if start != session.proc_start || !SERVING_PROGRAMS.contains(&name) {
        return Err("the process is no longer the session's".into());
    }
    Ok(())
}

/// At most this many of a session's own processes are ended with it.
pub const MAX_STARTED: usize = 256;

/// Ends the verified process and the processes the session started (*with*: pid and start, read
/// when the end was verified): SIGTERM to each, then SIGKILL after [`GRACE`] to any still there.
/// A process in *with* is signalled only while it is still that process (same start, see
/// [`start_of`]): a pid reused since is never hit. Ending only the serving process left a
/// session's own programs running, reparented to launchd — a shell or miner an intruder started
/// survived "End session".
pub fn end(pid: u32, with: &[(u32, u64)]) -> Result<(), String> {
    let still = |&(child, start): &(u32, u64)| child > 1 && start_of(child) == Some(start);
    let started: Vec<(u32, u64)> = with.iter().copied().filter(still).collect();
    // SAFETY: plain syscalls on pids the caller verified (the server) or that are still the very
    // processes the verified session started (same start).
    unsafe {
        for &(child, _) in &started {
            libc::kill(child as libc::pid_t, libc::SIGTERM);
        }
        if libc::kill(pid as libc::pid_t, libc::SIGTERM) != 0 {
            return Err(format!("could not end process {pid}"));
        }
        let deadline = Instant::now() + GRACE;
        let alive = |p: u32| libc::kill(p as libc::pid_t, 0) == 0;
        while Instant::now() < deadline && (alive(pid) || started.iter().any(|&(child, _)| alive(child))) {
            std::thread::sleep(Duration::from_millis(100));
        }
        for &(child, start) in &started {
            if start_of(child) == Some(start) {
                libc::kill(child as libc::pid_t, libc::SIGKILL);
            }
        }
        if alive(pid) {
            libc::kill(pid as libc::pid_t, libc::SIGKILL);
        }
    }
    Ok(())
}

/// When *pid*'s process started (unix seconds, as the process table reports it), or None when
/// there is no such process.
pub fn start_of(pid: u32) -> Option<u64> {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: proc_pidinfo writes at most *size* bytes into *info*, which is that size.
    let read = unsafe { libc::proc_pidinfo(pid as libc::c_int, libc::PROC_PIDTBSDINFO, 0, (&mut info as *mut libc::proc_bsdinfo).cast(), size) };
    (read == size).then_some(info.pbi_start_tvsec)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// *check*'s first Some within *limit* (asked every 50 ms), or None.
    fn poll<T>(limit: Duration, mut check: impl FnMut() -> Option<T>) -> Option<T> {
        let deadline = Instant::now() + limit;
        loop {
            if let Some(found) = check() {
                return Some(found);
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn session(how: &'static str) -> Session {
        Session {
            id: "ssh-800-192.168.64.1-52344".into(), how, method: "publickey", fingerprint: String::new(), user: "admin".into(),
            remote_ip: "192.168.64.1".parse().unwrap(), remote_port: 52344, local_port: 22, pid: 800, proc_start: 1800,
            started: 101, processes: vec![],
        }
    }

    fn request() -> EndRequest {
        EndRequest { session_id: "ssh-800-192.168.64.1-52344".into(), pid: 800, started: 101 }
    }

    /// A session's server and what it started: `sh` (the server stand-in) running a `sleep` of its
    /// own. Ending it ends both; the start time the table reports is the one `end` checks.
    #[test]
    fn ending_a_session_ends_the_programs_it_started_too() {
        use crate::platform::macos::observe::remote_procs::{descendants, ProcReader};
        let mut server = std::process::Command::new("/bin/sh").args(["-c", "/bin/sleep 60 & wait"]).spawn().unwrap();
        let pid = server.id();
        let mut reader = ProcReader::default();
        let started = poll(Duration::from_secs(10), || {
            let table = reader.read();
            let under: Vec<(u32, u64)> = descendants(&table, pid, MAX_STARTED).iter().map(|p| (p.pid, p.start)).collect();
            (!under.is_empty()).then_some(under)
        }).expect("the session's own sleep");
        assert_eq!(start_of(started[0].0), Some(started[0].1), "the table's start is the one end checks");
        end(pid, &started).unwrap();
        server.wait().unwrap();
        let gone = |p: u32| unsafe { libc::kill(p as libc::pid_t, 0) } != 0;
        assert!(poll(Duration::from_secs(5), || gone(started[0].0).then_some(())).is_some(), "its sleep ended too");
    }

    #[test]
    fn a_process_that_is_no_longer_the_sessions_is_never_signalled() {
        let mut other = std::process::Command::new("/bin/sleep").arg("60").spawn().unwrap();
        let server = std::process::Command::new("/bin/sleep").arg("60").spawn().unwrap();
        let wrong_start = start_of(other.id()).unwrap() + 1;   // as if the pid were reused since
        end(server.id(), &[(other.id(), wrong_start)]).unwrap();
        assert!(unsafe { libc::kill(other.id() as libc::pid_t, 0) } == 0, "a reused pid is left alone");
        other.kill().unwrap();
        other.wait().unwrap();
    }

    #[test]
    fn only_the_very_session_the_watch_reports_may_be_ended() {
        let live = session("ssh");
        assert!(verify(&request(), Some(&live), Some(("sshd-session", 1800))).is_ok());
        assert!(verify(&request(), None, Some(("sshd-session", 1800))).is_err(), "gone");
        assert!(verify(&EndRequest { pid: 801, ..request() }, Some(&live), Some(("sshd-session", 1800))).is_err(), "another pid");
        assert!(verify(&EndRequest { started: 5, ..request() }, Some(&live), Some(("sshd-session", 1800))).is_err(), "another session");
        assert!(verify(&request(), Some(&live), Some(("sshd-session", 9999))).is_err(), "a reused pid");
        assert!(verify(&request(), Some(&live), Some(("Safari", 1800))).is_err(), "not a server");
        assert!(verify(&request(), Some(&session("tailscale-ssh")), Some(("tailscaled", 1800))).is_err(), "shared server");
        assert!(verify(&EndRequest { pid: 1, ..request() }, Some(&Session { pid: 1, ..live.clone() }), Some(("sshd", 1800))).is_err(), "never launchd");
    }
}
