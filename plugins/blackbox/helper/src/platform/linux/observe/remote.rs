//! Who is in this machine over SSH right now, and who keeps failing to get in — the remote watch
//! on Linux (the macOS one is `platform/macos/observe/remote.rs`; the report's shape is the same,
//! `shields/network/monitor/remote_access/records.py`).
//!
//! Each look ([`Remote::tick`]) takes the live SSH sessions ([`super::ssh_sessions`]: each
//! session's privileged sshd process, placed by its own connection, with how it logged in) and
//! sshd's failed logins since the last look ([`Failures`]: the journal followed by its cursor, else
//! the auth log's new lines), and queues what changed: a session opened or ended, a failed login,
//! Remote Login switched on or off. The first look is the baseline: a restart does not alert on
//! sessions already open, nor on old failures. Observing only.
//!
//! Failed logins are what brute-force auto-block counts (on at SSH access strict and above): one
//! per "Failed <method> for …" line, and one for a connection that gave up while authenticating
//! with no such line (a refused key logs only "Connection closed by authenticating user …").
//! They never freeze anything.

use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;
use std::path::Path;
use std::process::Command;

use serde_json::{json, Value};

use crate::command;
use crate::platform::report_user;
use crate::ssh_access::judge::SessionSeen;

use super::ssh_sessions::{AUTH_LOGS, JOURNALCTL};
/// The most journal entries read per look (a scanner's burst past this is read at the next look).
const MAX_ENTRIES: &str = "1000";
/// The most auth-log bytes read per look.
const MAX_LOG_READ: u64 = 1 << 20;
const MAX_PENDING: usize = 200;
const MAX_SESSIONS: usize = 100;
/// Connections remembered as already counted (their "Failed" line came first).
const MAX_COUNTED: usize = 512;
/// Lines remembered as taken (a few reads' worth).
const MAX_SEEN: usize = 2048;
/// The methods the report knows (anything else reads as "").
const METHODS: &[&str] = &["publickey", "password", "keyboard-interactive"];

/// One failed login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failed {
    pub method: String,
    pub user: String,
    /// The address the failure is charged to — None when it can not be: the line names more than
    /// one "from <ip> port <n>" (client text can hold one), or its sender could not be checked
    /// (the journal is not being written). A failure without an address is reported, never counted
    /// toward an auto-block (the plugin counts only failures with an address).
    pub remote_ip: Option<IpAddr>,
    /// The sshd process of that connection (one connection, one count when it logged no "Failed").
    pub pid: u32,
}

fn method_of(word: &str) -> String {
    let method = word.split('/').next().unwrap_or("");
    if METHODS.contains(&method) { method.to_string() } else { String::new() }
}

/// What one sshd log message says about a failed login: `Some((failed, counts_alone))` — a
/// "Failed …" line counts alone; a "closed/disconnected by authenticating|invalid user … [preauth]"
/// line counts only when its connection logged no "Failed" line.
/// An address as sshd writes it: an IPv4 or IPv6 address, an IPv6 one with its "%scope" (the
/// interface of a link-local address, fe80::1%eth0) taken off.
pub(super) fn address(word: &str) -> Option<IpAddr> {
    word.split_once('%').map_or(word, |(address, _scope)| address).parse().ok()
}

pub fn parse_failure(message: &str, pid: u32) -> Option<(Failed, bool)> {
    let words: Vec<&str> = message.split_whitespace().collect();
    let is_number = |at: usize| words.get(at).is_some_and(|word| word.trim_end_matches(':').parse::<u16>().is_ok());
    // Every "<anything> port <n>" in the line counts as an address position, whether or not the
    // word before "port" reads as an address (review): a link-local fe80::1%eth0 did not parse, so
    // a client on the same link that put "from 10.9.9.9 port 1" in its user name had the ONE
    // parseable address on the line charged. An address that can not be read makes the line
    // ambiguous, never leaves the injected one alone.
    let addresses: Vec<usize> = (0..words.len()).filter(|&at| words.get(at + 1) == Some(&"port") && is_number(at + 2)).collect();
    // WHY only an UNAMBIGUOUS address (review, twice): the client chooses the user name, written
    // BEFORE the address, and a certificate's ID, written AFTER it, and either can hold a whole
    // "from <ip> port <n> ssh2", so no choice of "first" or "last" is safe. With more than one the
    // failure is reported without an address and never counted: an attacker may avoid being
    // counted by its choice of name, but can never charge another address (an auto-block steered
    // onto the organisation's own server, LES-212).
    let only = |positions: &[usize]| -> Option<IpAddr> {
        match positions { [at] => address(words[*at]), _ => None }
    };
    if words.first() == Some(&"Failed") && words.get(2) == Some(&"for") {
        let froms: Vec<usize> = addresses.iter().copied().filter(|&at| at >= 1 && words[at - 1] == "from").collect();
        let first = *froms.first()? - 1;
        let user = words[3..first].iter().copied().filter(|word| !matches!(*word, "invalid" | "user")).collect::<Vec<_>>().join(" ");
        return Some((Failed { method: method_of(words[1]), user, remote_ip: only(&froms), pid }, true));
    }
    let closing = (message.starts_with("Connection closed by ") || message.starts_with("Disconnected from "))
        && message.ends_with("[preauth]");
    let who = words.iter().position(|word| *word == "authenticating" || *word == "invalid")?;
    if !closing || words.get(who + 1) != Some(&"user") || addresses.is_empty() {
        return None;
    }
    let user = words.get(who + 2..addresses[0]).map(|part| part.join(" ")).unwrap_or_default();
    Some((Failed { method: String::new(), user, remote_ip: only(&addresses), pid }, false))
}

/// sshd's failed logins since the last read: the journal by its cursor and the auth log by its
/// offset, both followed ([`source`]). The first read only finds where "now" is (old failures are
/// not news).
#[derive(Debug, Default)]
pub struct Failures {
    cursor: Option<String>,
    log: Option<(String, u64)>,
    started: bool,
    counted: VecDeque<u32>,
    /// The last lines taken, whichever source brought them: a line rsyslog wrote a moment after
    /// the journal gave it is not counted twice.
    seen: VecDeque<(u32, String)>,
    /// The nonce of the last probe line sent to journald, and when ([`Failures::journal_written`]).
    probe: Option<String>,
    probed: Option<std::time::Instant>,
    journal_live: bool,
}

/// How often the journal is proven written, and the tag of the probe line.
pub const PROBE_EVERY: std::time::Duration = std::time::Duration::from_secs(60);
pub const PROBE_TAG: &str = "blackbox-netd-probe";
const JOURNAL_SOCKET: &str = "/run/systemd/journal/socket";

/// The journalctl arguments that find the probe line holding *nonce* sent by process *pid* as root:
/// matches on journald's own fields (`_UID`, `_PID`, set from the sender's credentials) and on the
/// message itself, never on the last lines under a tag.
pub fn probe_readback(nonce: &str, pid: u32) -> Vec<String> {
    vec!["--no-pager".into(), "-o".into(), "cat".into(), "_UID=0".into(), format!("_PID={pid}"),
         format!("SYSLOG_IDENTIFIER={PROBE_TAG}"), format!("MESSAGE={nonce}")]
}

/// Sends journald one line tagged [`PROBE_TAG`] holding a fresh random nonce, by its native
/// socket (no program run); the nonce, None when it could not be sent.
pub(super) fn send_probe() -> Option<String> {
    use std::io::Read;
    let mut bytes = [0u8; 12];
    std::fs::File::open("/dev/urandom").ok()?.read_exact(&mut bytes).ok()?;
    let nonce: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    let socket = std::os::unix::net::UnixDatagram::unbound().ok()?;
    socket.send_to(format!("SYSLOG_IDENTIFIER={PROBE_TAG}\nPRIORITY=7\nMESSAGE={nonce}\n").as_bytes(), JOURNAL_SOCKET).ok()?;
    Some(nonce)
}

/// Whether the journal holds the probe line with *nonce* this helper sent.
pub(super) fn probe_found(nonce: &str) -> bool {
    // The nonce itself, from root and from this helper's own process only (review): the tag is
    // anyone's to log under, so "the last 50 lines tagged" let any person push the nonce out with
    // 50 lines of their own and switch the auto-block off.
    let args = probe_readback(nonce, std::process::id());
    command::output(Command::new(JOURNALCTL).args(&args), command::TIMEOUT).ok().filter(|out| out.status.success())
        .is_some_and(|out| String::from_utf8_lossy(&out.stdout).lines().any(|line| line.trim() == nonce))
}

/// `(message, pid)` of each journal entry in `journalctl -o json` *output*, and the last cursor.
pub fn journal_entries(output: &str) -> (Vec<(String, u32)>, Option<String>) {
    let mut entries = Vec::new();
    let mut cursor = None;
    for line in output.lines() {
        let Ok(entry) = serde_json::from_str::<Value>(line) else { continue };
        cursor = entry["__CURSOR"].as_str().map(str::to_string).or(cursor);
        let pid = entry["_PID"].as_str().and_then(|pid| pid.parse().ok()).unwrap_or(0);
        // Belt and braces for the query's own `_UID=0`: an entry not from root is never counted.
        if entry["_UID"].as_str() != Some("0") {
            continue;
        }
        if let Some(message) = entry["MESSAGE"].as_str() {
            entries.push((message.to_string(), pid));
        }
    }
    (entries, cursor)
}

/// `(message, pid)` of each sshd line of an auth log's *text* (`… sshd[812]: Failed …`).
pub fn log_entries(text: &str) -> Vec<(String, u32)> {
    text.lines().filter_map(|line| {
        let start = line.find("sshd[").or_else(|| line.find("sshd-session["))?;
        let rest = &line[start..];
        let open = rest.find('[')?;
        let close = rest.find("]: ")?;
        Some((rest[close + 3..].to_string(), rest[open + 1..close].parse().ok()?))
    }).collect()
}

/// Which source's new lines to count this read, and whether their senders were checked. The
/// journal's alone whenever the journal is being WRITTEN (*journal_live*, proven by the helper's
/// own probe line coming back — LES-211: a journal that stopped keeping, `Storage=none`, still
/// answers from its old files), even on a read with no new lines; else the auth log's, unchecked.
/// WHY never fall back on an empty read (review: proven): a person's `logger -t 'sshd[<pid>]'` is
/// dropped by the journal's `_UID=0` but lands in the auth log, and the fallback then counted it.
/// The auth log can not say who wrote a line, so its failures are reported, never counted.
pub fn source(journal_live: bool, journal: Option<Vec<(String, u32)>>, auth_log: Vec<(String, u32)>) -> (Vec<(String, u32)>, bool) {
    if journal_live {
        (journal.unwrap_or_default(), true)
    } else {
        (auth_log, false)
    }
}

impl Failures {
    fn journal(&mut self) -> Option<Vec<(String, u32)>> {
        // The first read asks only for the newest entry: its cursor is where "now" is.
        let count = if self.cursor.is_some() { MAX_ENTRIES } else { "1" };
        // `_UID=0` (journald sets it from the sender's credentials, never the sender): only root's
        // sshd counts. WHY (review: macOS BB-055's class): `_COMM` is a process NAME, and any user can
        // run a program named sshd that logs "Failed password … from <address>" to steer the
        // auto-block onto an address of its choice. Fields of one name are ORed, of two names ANDed.
        let mut args: Vec<String> = ["--no-pager", "-o", "json", "-n", count, "_COMM=sshd", "_COMM=sshd-session", "_UID=0"]
            .map(String::from).to_vec();
        if let Some(cursor) = &self.cursor {
            args.push(format!("--after-cursor={cursor}"));
        }
        let out = command::output(Command::new(JOURNALCTL).args(&args), command::TIMEOUT).ok().filter(|out| out.status.success())?;
        let (entries, cursor) = journal_entries(&String::from_utf8_lossy(&out.stdout));
        if cursor.is_none() && self.cursor.is_none() {
            return None;   // nothing in the journal from sshd at all: the auth log is the source
        }
        self.cursor = cursor.or(self.cursor.take());
        Some(entries)
    }

    /// Whether the journal is being written now (LES-211): every [`PROBE_EVERY`] the helper sends
    /// journald a line with a fresh nonce and, at the next probe, looks for the last one; found =
    /// written. Until a first probe has come back the journal does not count as written (no
    /// failure is counted from a source not proven).
    fn journal_written(&mut self) -> bool {
        if self.probed.is_some_and(|at| at.elapsed() < PROBE_EVERY) {
            return self.journal_live;
        }
        if let Some(nonce) = self.probe.take() {
            self.journal_live = probe_found(&nonce);
        }
        self.probe = send_probe();
        self.probed = Some(std::time::Instant::now());
        self.journal_live
    }

    fn auth_log(&mut self) -> Vec<(String, u32)> {
        use std::io::{Read, Seek, SeekFrom};
        for path in AUTH_LOGS {
            let Some((mut file, size)) = crate::safe_read::open_regular(Path::new(path)) else { continue };
            let from = match &self.log {
                Some((was, offset)) if was == path && *offset <= size => *offset,
                Some(_) => 0,   // rotated, or another file now
                None => size,   // first read: from now on
            };
            let mut bytes = Vec::new();
            if file.seek(SeekFrom::Start(from)).is_err() || file.take(MAX_LOG_READ).read_to_end(&mut bytes).is_err() {
                continue;
            }
            let whole = bytes.iter().rposition(|byte| *byte == b'\n').map_or(0, |at| at + 1);
            self.log = Some((path.to_string(), from + whole as u64));
            return log_entries(&String::from_utf8_lossy(&bytes[..whole]));
        }
        vec![]
    }

    /// *entries* minus the lines already taken (remembered: the last [`MAX_SEEN`]).
    fn unseen(&mut self, entries: Vec<(String, u32)>) -> Vec<(String, u32)> {
        let fresh: Vec<_> = entries.into_iter().filter(|(message, pid)| !self.seen.iter().any(|(p, m)| p == pid && m == message)).collect();
        self.seen.extend(fresh.iter().map(|(message, pid)| (*pid, message.clone())));
        let extra = self.seen.len().saturating_sub(MAX_SEEN);
        self.seen.drain(..extra);
        fresh
    }

    /// The failed logins since the last read (none on the first: the baseline).
    pub fn read(&mut self) -> Vec<Failed> {
        let (auth_log, journal) = (self.auth_log(), self.journal());
        let (entries, checked) = source(self.journal_written(), journal, auth_log);
        let entries = self.unseen(entries);
        let first = !self.started;
        self.started = true;
        if first {
            return vec![];
        }
        let mut counted = self.count(entries);
        if !checked {
            for failure in &mut counted {
                failure.remote_ip = None;
            }
        }
        counted
    }

    /// One count per "Failed" line, and per connection that gave up with none.
    pub fn count(&mut self, entries: Vec<(String, u32)>) -> Vec<Failed> {
        let mut out = Vec::new();
        for (message, pid) in entries {
            let Some((failed, alone)) = parse_failure(&message, pid) else { continue };
            if alone {
                self.counted.push_back(pid);
                if self.counted.len() > MAX_COUNTED {
                    self.counted.pop_front();
                }
                out.push(failed);
            } else if !self.counted.contains(&pid) {
                out.push(failed);
            }
        }
        out
    }
}

/// The sessions and Remote Login's state of the last look, and the events not yet reported.
#[derive(Debug, Default)]
pub struct Remote {
    started: bool,
    sessions: BTreeMap<String, (SessionSeen, u64)>,
    listening: Option<bool>,
    pending: Vec<Value>,
}

fn session_event(kind: &str, session: &SessionSeen, now: u64, reason: &str) -> Value {
    json!({"kind": kind, "ts": now, "session_id": session.id, "how": "ssh", "method": method_of(&session.method),
           "user": report_user(&session.user), "remote_ip": session.remote_ip, "remote_port": session.remote_port, "reason": reason})
}

impl Remote {
    /// One look: the *live* SSH sessions (only those placed by an address are reported), the
    /// *failed* logins since the last look, whether sshd *listens* (None: could not tell). Answers
    /// true when it queued news.
    pub fn tick(&mut self, live: Vec<SessionSeen>, failed: Vec<Failed>, listens: Option<bool>, now: u64) -> bool {
        let before = self.pending.len();
        if self.started {
            for failure in &failed {
                // No address when it could not be charged (an ambiguous line, or a sender not
                // checked): the failure is shown, never counted toward an auto-block.
                let mut event = json!({"kind": "remote-auth-failed", "ts": now, "how": "ssh", "method": failure.method,
                                       "user": report_user(&failure.user)});
                if let Some(ip) = failure.remote_ip {
                    event["remote_ip"] = json!(ip.to_string());
                }
                self.push(event);
            }
            if let (Some(was), Some(now_on)) = (self.listening, listens) {
                if was != now_on {
                    self.push(json!({"kind": "remote-service-changed", "ts": now, "service": "remote_login", "on": now_on}));
                }
            }
        }
        let current: BTreeMap<String, (SessionSeen, u64)> = live.into_iter()
            .filter(|session| session.remote_ip.parse::<IpAddr>().is_ok())
            .take(MAX_SESSIONS)
            .map(|session| {
                // When its sshd process started (from /proc), so a helper restart or upgrade never
                // re-dates a login (live round 3: an intruder's session read as starting at the upgrade).
                // The first look's time only when the process start could not be read.
                let first_seen = if session.started > 0 { session.started } else { now };
                let started = self.sessions.get(&session.id).map_or(first_seen, |(_, started)| *started);
                (session.id.clone(), (session, started))
            }).collect();
        if self.started {
            let new: Vec<Value> = current.iter().filter(|(id, _)| !self.sessions.contains_key(*id))
                .map(|(_, (session, _))| session_event("remote-session-new", session, now, "")).collect();
            let gone: Vec<Value> = self.sessions.iter().filter(|(id, _)| !current.contains_key(*id))
                .map(|(_, (session, _))| session_event("remote-session-ended", session, now, "closed")).collect();
            for event in new.into_iter().chain(gone) {
                self.push(event);
            }
        }
        self.sessions = current;
        self.listening = listens.or(self.listening);
        self.started = true;
        self.pending.len() > before
    }

    fn push(&mut self, event: Value) {
        self.pending.push(event);
        let extra = self.pending.len().saturating_sub(MAX_PENDING);
        self.pending.drain(..extra);
    }

    pub fn drain(&mut self) -> Vec<Value> {
        std::mem::take(&mut self.pending)
    }

    /// Puts back events a report could not deliver (ahead of newer ones).
    pub fn requeue(&mut self, events: Vec<Value>) {
        let newer = std::mem::replace(&mut self.pending, events);
        for event in newer {
            self.push(event);
        }
    }

    /// The report's `remote` snapshot; None before the first look.
    pub fn snapshot(&self) -> Option<Value> {
        if !self.started {
            return None;
        }
        let sessions: Vec<Value> = self.sessions.values().map(|(s, started)| json!({
            "id": s.id, "how": "ssh", "method": method_of(&s.method), "fingerprint": s.fingerprint, "ca_fingerprint": s.ca_fingerprint,
            "user": report_user(&s.user), "remote_ip": s.remote_ip, "remote_port": s.remote_port, "local_port": s.local_port,
            "pid": s.pid, "started": started, "processes": [],
        })).collect();
        let mut services = serde_json::Map::new();
        if let Some(on) = self.listening {
            services.insert("remote_login".into(), json!(on));
        }
        Some(json!({"sessions": sessions, "services": services}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(pid: u32, ip: &str, method: &str) -> SessionSeen {
        SessionSeen { id: format!("ssh-{pid}-{ip}-5000"), pid, user: "ops".into(), remote_ip: ip.into(), remote_port: 5000,
                      local_port: 22, method: method.into(), fingerprint: "SHA256:abc".into(), ..Default::default() }
    }

    /// Captured verbatim from sshd on Ubuntu 24.04 (OpenSSH 9.6p1), bench round 1 (LES-145).
    #[test]
    fn sshd_s_failure_lines_are_counted_once_per_attempt() {
        let mut failures = Failures::default();
        let lines = vec![
            ("Failed password for ops from 192.168.64.112 port 40112 ssh2".to_string(), 10),
            ("Failed password for invalid user scan from 192.168.64.112 port 40114 ssh2".to_string(), 11),
            ("Connection closed by authenticating user ops 192.168.64.112 port 40112 [preauth]".to_string(), 10),
            ("Connection closed by authenticating user ops 192.168.64.112 port 40116 [preauth]".to_string(), 12),
            ("Disconnected from invalid user scan 192.168.64.112 port 40118 [preauth]".to_string(), 13),
            ("Accepted publickey for ops from 192.168.64.112 port 40120 ssh2: ED25519 SHA256:abc".to_string(), 14),
            ("Received disconnect from 192.168.64.112 port 40120:11: disconnected by user".to_string(), 14),
        ];
        let counted = failures.count(lines);
        let pids: Vec<u32> = counted.iter().map(|failed| failed.pid).collect();
        assert_eq!(pids, [10, 11, 12, 13], "pid 10's closing line is not a second count; the refused key (12) and the scanner (13) count");
        assert_eq!((counted[1].user.as_str(), counted[1].method.as_str()), ("scan", "password"));
        assert!(counted.iter().all(|failed| failed.remote_ip == Some("192.168.64.112".parse().unwrap())));
    }

    #[test]
    fn journal_and_auth_log_lines_are_read() {
        let json = r#"{"__CURSOR":"s=1;i=2","_PID":"812","_UID":"0","MESSAGE":"Failed password for ops from 10.0.0.9 port 1 ssh2"}
{"__CURSOR":"s=1;i=3","_PID":"813","_UID":"0","MESSAGE":"Server listening on :: port 22."}"#;
        let (entries, cursor) = journal_entries(json);
        assert_eq!((entries.len(), entries[0].1, cursor.as_deref()), (2, 812, Some("s=1;i=3")));
        let log = "2026-12-10T14:13:12.809250+00:00 bb sshd[812]: Failed password for ops from 10.0.0.9 port 1 ssh2\nnot sshd\n";
        assert_eq!(log_entries(log), [("Failed password for ops from 10.0.0.9 port 1 ssh2".to_string(), 812)]);
    }

    /// Live round 3: after an upgrade the helper's new watch dated an intruder's 14-minute-old session
    /// to the moment it restarted; the incident report and the organisation then had the login wrong.
    #[test]
    fn a_session_is_dated_by_its_process_start_not_by_when_the_watch_first_saw_it() {
        let mut remote = Remote::default();
        let mut old = session(7, "192.168.64.112", "publickey");
        old.started = 50;
        remote.tick(vec![old], vec![], Some(true), 900);
        assert_eq!(remote.snapshot().unwrap()["sessions"][0]["started"], 50);
    }

    #[test]
    fn sessions_open_and_end_after_the_baseline_and_failures_are_events() {
        let mut remote = Remote::default();
        assert!(!remote.tick(vec![session(7, "192.168.64.1", "publickey")], vec![], Some(true), 100), "the first look is the baseline");
        let failed = Failed { method: "password".into(), user: "ops".into(), remote_ip: Some("192.168.64.112".parse().unwrap()), pid: 9 };
        assert!(remote.tick(vec![session(7, "192.168.64.1", "publickey"), session(8, "192.168.64.112", "password")], vec![failed], Some(true), 101));
        let kinds: Vec<String> = remote.drain().iter().map(|event| event["kind"].as_str().unwrap().to_string()).collect();
        assert_eq!(kinds, ["remote-auth-failed", "remote-session-new"]);
        let snapshot = remote.snapshot().unwrap();
        assert_eq!(snapshot["sessions"].as_array().unwrap().len(), 2);
        assert_eq!(snapshot["sessions"][0]["started"], 100, "a session keeps the time it was first seen");
        assert_eq!(snapshot["services"]["remote_login"], true);
        remote.tick(vec![], vec![], Some(false), 102);
        let kinds: Vec<String> = remote.drain().iter().map(|event| event["kind"].as_str().unwrap().to_string()).collect();
        assert_eq!(kinds, ["remote-service-changed", "remote-session-ended", "remote-session-ended"]);
    }

    /// The user of a failed login is whatever the person trying typed; the plugin refuses a whole
    /// report over a user it can not take, and what it carried is lost — a scanner trying `a$b` hid
    /// its own failed logins from auto-block (BB-LINUX-049 review).
    #[test]
    fn a_typed_user_name_reaches_the_report_only_in_the_form_the_plugin_takes() {
        let mut failures = Failures::default();
        let counted = failures.count(vec![
            ("Failed password for invalid user a$b{x} from 192.168.64.112 port 40114 ssh2".to_string(), 11),
            ("Failed password for invalid user test name from 192.168.64.112 port 40116 ssh2".to_string(), 12),
        ]);
        let mut remote = Remote::default();
        remote.tick(vec![], vec![], Some(true), 100);
        let mut odd = session(7, "192.168.64.1", "publickey");
        odd.user = "svc$".into();
        remote.tick(vec![odd], counted, Some(true), 101);
        let users: Vec<String> = remote.drain().iter().map(|event| event["user"].as_str().unwrap().to_string()).collect();
        assert_eq!(users, ["a_b_x_", "test_name", "svc_"]);
        assert_eq!(remote.snapshot().unwrap()["sessions"][0]["user"], "svc_");
    }

    #[test]
    fn a_session_no_address_places_is_not_reported_and_odd_methods_read_blank() {
        let mut remote = Remote::default();
        remote.tick(vec![session(7, "", ""), session(8, "10.0.0.2", "gssapi-with-mic")], vec![], None, 1);
        let snapshot = remote.snapshot().unwrap();
        assert_eq!(snapshot["sessions"].as_array().unwrap().len(), 1, "an id without an address would refuse the whole report");
        assert_eq!(snapshot["sessions"][0]["method"], "");
        assert!(snapshot["services"].as_object().unwrap().is_empty(), "could not tell: not reported as off");
    }

    /// Review (macOS BB-055's class and the parser findings): the journal counts only root's
    /// entries; an address is charged only when the line names exactly one "<ip> port <n>" — a
    /// client-chosen user name or a certificate ID holding another makes it unchargeable, never
    /// charged to the address the client chose.
    #[test]
    fn a_crafted_name_or_certificate_id_never_charges_an_address_and_only_roots_entries_count() {
        let ip = |text: &str| Some(text.parse::<IpAddr>().unwrap());
        let plain = "Failed password for invalid user x from 192.168.64.112 port 40114 ssh2";
        assert_eq!(parse_failure(plain, 10).unwrap().0.remote_ip, ip("192.168.64.112"));
        for crafted in ["Failed password for invalid user x from 203.0.113.9 port 1 from 192.168.64.112 port 40114 ssh2",
                        "Failed password for invalid user x from 203.0.113.9 port 1 ssh2: from 192.168.64.112 port 40114 ssh2",
                        "Failed publickey for ops from 192.168.64.112 port 40114 ssh2: ED25519-CERT SHA256:a ID from 203.0.113.9 port 1 ssh2 (serial 0) CA ED25519 SHA256:b"] {
            let (failed, alone) = parse_failure(crafted, 11).unwrap();
            assert!(alone && failed.remote_ip.is_none(), "an ambiguous line is counted without an address: {crafted}");
        }
        // A link-local client: its %scope is taken off, and an address that can not be read still
        // makes the line ambiguous (an injected readable one is never charged alone).
        assert_eq!(parse_failure("Failed password for x from fe80::1%eth0 port 40114 ssh2", 13).unwrap().0.remote_ip, ip("fe80::1"));
        for crafted in ["Failed password for invalid user y from 10.9.9.9 port 1 from fe80::1%eth0 port 40114 ssh2",
                        "Failed password for invalid user y from 10.9.9.9 port 1 from not-an-address port 40114 ssh2"] {
            assert_eq!(parse_failure(crafted, 14).unwrap().0.remote_ip, None, "{crafted}");
        }
        let closing = "Connection closed by invalid user y 203.0.113.9 port 1 192.168.64.112 port 40118 [preauth]";
        assert_eq!(parse_failure(closing, 12).unwrap().0.remote_ip, None);
        let closing = "Connection closed by invalid user y 192.168.64.112 port 40118 [preauth]";
        assert_eq!(parse_failure(closing, 12).unwrap().0.remote_ip, ip("192.168.64.112"));
        let json = concat!(r#"{"__CURSOR":"a","_PID":"5","_UID":"1000","MESSAGE":"Failed password for ops from 10.0.0.9 port 1 ssh2"}"#, "\n",
                           r#"{"__CURSOR":"b","_PID":"6","_UID":"0","MESSAGE":"Failed password for ops from 10.0.0.8 port 1 ssh2"}"#);
        let (entries, cursor) = journal_entries(json);
        assert_eq!(entries, [("Failed password for ops from 10.0.0.8 port 1 ssh2".to_string(), 6)], "a non-root sender never counts");
        assert_eq!(cursor.as_deref(), Some("b"));
    }

    /// Review: the liveness readback asks for the nonce itself, from root and the helper's own pid —
    /// never the last lines under a tag anyone can log under.
    #[test]
    fn the_probe_readback_matches_the_nonce_root_and_the_helpers_pid() {
        let args = probe_readback("abc123", 4242);
        for wanted in ["_UID=0", "_PID=4242", "MESSAGE=abc123", "SYSLOG_IDENTIFIER=blackbox-netd-probe"] {
            assert!(args.iter().any(|arg| arg == wanted), "{wanted} in {args:?}");
        }
        assert!(!args.iter().any(|arg| arg == "-n"), "never a count of last lines: {args:?}");
    }

    /// An event for a failure with no address carries none: the plugin counts only failures with
    /// an address toward an auto-block.
    #[test]
    fn a_failure_without_an_address_is_reported_without_one() {
        let mut remote = Remote::default();
        remote.tick(vec![], vec![], Some(true), 1);
        let failed = Failed { method: "password".into(), user: "x".into(), remote_ip: None, pid: 9 };
        remote.tick(vec![], vec![failed], Some(true), 2);
        let event = remote.pending.iter().find(|event| event["kind"] == "remote-auth-failed").unwrap();
        assert!(event.get("remote_ip").is_none(), "{event}");
    }

    /// LES-211 and the review: the journal is the one source whenever it is being WRITTEN, even on
    /// a read with no new lines (a person's `logger -t 'sshd[<pid>]'` is dropped by its _UID=0 and
    /// must not then be read from the auth log); only a journal not written (Storage=none, live
    /// round 1) hands over to the auth log, whose senders are unchecked.
    #[test]
    fn a_written_journal_is_the_only_source_and_the_auth_log_is_unchecked() {
        let failed = vec![("Invalid user nosuchuser2 from 192.168.64.111 port 39148".to_string(), 130872)];
        assert_eq!(source(true, Some(vec![]), failed.clone()), (vec![], true), "a written journal with nothing new: nothing");
        assert_eq!(source(false, Some(vec![]), failed.clone()), (failed.clone(), false), "a journal not written: the auth log, unchecked");
        assert_eq!(source(false, None, failed.clone()), (failed.clone(), false), "no journal at all: the same");
        let journal = vec![("Failed password for ops from 192.0.2.4 port 1 ssh2".to_string(), 7)];
        assert_eq!(source(true, Some(journal.clone()), failed.clone()), (journal.clone(), true));
        let mut failures = Failures::default();
        assert_eq!(failures.unseen(journal.clone()), journal);
        assert!(failures.unseen(journal).is_empty(), "the same line from the auth log a moment later is not counted again");
        assert_eq!(failures.unseen(failed.clone()), failed);
    }

}
