//! Remote logins as they happen: one `log stream --style ndjson` child (the helper's own), filtered
//! to the processes that let people into this Mac — the SSH server (`sshd`, `sshd-session`,
//! `sshd-auth`), Screen Sharing (`screensharingd`), Remote Management (`ARDAgent`) and Tailscale
//! SSH (`tailscaled` / the Tailscale extension). Event-driven: a login is known the moment macOS
//! logs it, not at the next poll.
//!
//! Each line becomes a [`LogEvent`] — what happened (an accepted or failed login, a disconnect),
//! how (ssh with a key, a password …), the user and the source. **Never a message's text**: only
//! the parsed fields leave this module, and a key is named by its fingerprint only.
//!
//! [`Stream`] owns the child: [`Stream::start`] spawns it with a reader thread, [`Stream::drain`]
//! hands over what was parsed, [`Stream::stop`] ends it (waited for); a child that exits on its
//! own is restarted with a growing back-off. Observing only — nothing here changes the system.

use std::io::{BufRead, BufReader};
use std::net::IpAddr;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, Instant};

use serde_json::Value;

const LOG: &str = "/usr/bin/log";
/// The processes whose messages say who logged in remotely (and nothing else is read).
pub const PREDICATE: &str = "(process == \"sshd\" OR process == \"sshd-session\" OR process == \"sshd-auth\" \
OR process == \"screensharingd\" OR process == \"ARDAgent\" OR process == \"tailscaled\" OR process == \"IPNExtension\") \
AND (eventMessage CONTAINS \"Accepted \" OR eventMessage CONTAINS \"Failed \" OR eventMessage CONTAINS \"Invalid user\" \
OR eventMessage CONTAINS \"authentication error\" OR eventMessage CONTAINS \"Disconnected from\" \
OR eventMessage CONTAINS \"Viewer Address\" OR eventMessage CONTAINS \"new SSH connection\")";
/// Apple's login servers, by their FULL path: a line counts only when one of these logged it. WHY the
/// path and not the name: any program can be named `sshd` and write the same text through os_log, and
/// a forged "Failed password … from <address>" feeds the SSH auto-block — an agent could get an address
/// of its choosing blocked (BB-055). These paths are under System Integrity Protection: no program,
/// root's included, can put another binary there.
const APPLE_SERVERS: [(&str, Server); 5] = [
    ("/usr/sbin/sshd", Server::Ssh),
    ("/usr/libexec/sshd-session", Server::Ssh),
    ("/usr/libexec/sshd-auth", Server::Ssh),
    ("/System/Library/CoreServices/RemoteManagement/screensharingd.bundle/Contents/MacOS/screensharingd", Server::ScreenSharing),
    ("/System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent", Server::RemoteDesktop),
];
/// Tailscale's programs live outside SIP (a Homebrew or hand-built `tailscaled`, ad-hoc signed; the
/// app's extension): one counts only when it logged as root. Tailscale lines only ever report
/// accepted logins (never an auto-block).
const TAILSCALE_NAMES: [&str; 2] = ["tailscaled", "IPNExtension"];
/// The privilege-separation user OpenSSH's unprivileged half runs as (`_sshd`, 75 on macOS).
const SSHD_PRIVSEP_USER: &str = "_sshd";
const SSHD_PRIVSEP_UID: u32 = 75;

/// Which server a line came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Server {
    Ssh,
    ScreenSharing,
    RemoteDesktop,
    Tailscale,
}

/// The user id OpenSSH's privilege separation runs as here ([`SSHD_PRIVSEP_USER`]).
fn privsep_uid() -> u32 {
    let Ok(name) = std::ffi::CString::new(SSHD_PRIVSEP_USER) else { return SSHD_PRIVSEP_UID };
    // SAFETY: getpwnam returns a pointer into static storage or null; only pw_uid is read, at once.
    let entry = unsafe { libc::getpwnam(name.as_ptr()) };
    if entry.is_null() { SSHD_PRIVSEP_UID } else { unsafe { (*entry).pw_uid } }
}

/// The server a line came from, when this watch believes it: *path* is the logging program
/// (`processImagePath`) and *user_id* the user it logged as (`userID`, which `logd` takes from the
/// process's own credentials: a program can not choose it, and it is fixed when the line is written,
/// so a process that has exited since is still judged right).
///
/// WHY the user and not the path alone (BB-055, the review of c700c68d87): Apple's `sshd` is
/// protected but runnable by anyone. An agent can start `/usr/sbin/sshd -f <own config>` on a high
/// port, log in to it with a chosen user name, and the genuine binary logs a "Failed" line for an
/// address of the agent's choosing. Launchd's real SSH server runs as root (and `_sshd` for its
/// unprivileged half); Screen Sharing, Remote Management and the Tailscale daemon as root. A
/// person-run server logs as the person and is never believed — so a Homebrew `sshd` run as a
/// person is not watched either.
fn server(path: &str, user_id: Option<u32>) -> Option<Server> {
    let user_id = user_id?;
    if let Some((_, server)) = APPLE_SERVERS.iter().find(|(known, _)| *known == path) {
        let allowed = match server {
            Server::Ssh => user_id == 0 || user_id == privsep_uid(),
            _ => user_id == 0,
        };
        return allowed.then_some(*server);
    }
    let name = path.rsplit('/').next().unwrap_or("");
    (path.starts_with('/') && TAILSCALE_NAMES.contains(&name) && user_id == 0).then_some(Server::Tailscale)
}

/// The most events buffered between two drains (the oldest are dropped past it).
const MAX_BUFFERED: usize = 500;
const BACKOFF_FIRST: Duration = Duration::from_secs(2);
const BACKOFF_MOST: Duration = Duration::from_secs(60);

/// What a log line said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogKind {
    /// A login that succeeded (SSH, Screen Sharing, Tailscale SSH).
    Accepted,
    /// A login attempt that failed (wrong password, unknown user, refused key).
    Failed,
    /// A logged-in SSH session ended.
    Disconnected,
}

/// One parsed login event.
#[derive(Debug, Clone, PartialEq)]
pub struct LogEvent {
    pub kind: LogKind,
    /// `ssh`, `screen-sharing`, `remote-desktop` or `tailscale-ssh`.
    pub how: &'static str,
    /// `publickey`, `password`, `keyboard-interactive` or "" (unknown / not applicable).
    pub method: &'static str,
    /// The user named in the message ("" when none).
    pub user: String,
    pub remote_ip: Option<IpAddr>,
    pub remote_port: Option<u16>,
    /// `SHA256:…` of the key that logged in, when the message names one.
    pub fingerprint: String,
    /// The process that logged it (the session's sshd process for SSH).
    pub pid: u32,
}

/// A user or login name as it may be kept: the one rule every OS's report uses ([`crate::platform::report_user`]).
fn clean_user(text: &str) -> String {
    crate::platform::report_user(text)
}

fn ip(text: &str) -> Option<IpAddr> {
    text.trim_matches(|c| c == '(' || c == ')' || c == ',' || c == '[' || c == ']').split('%').next()?.parse().ok()
}

/// The word after *marker* in *words*.
fn after<'a>(words: &[&'a str], marker: &str) -> Option<&'a str> {
    words.iter().position(|word| *word == marker).and_then(|at| words.get(at + 1).copied())
}

fn method_of(word: &str) -> &'static str {
    match word {
        "publickey" => "publickey",
        "password" => "password",
        w if w.starts_with("keyboard-interactive") => "keyboard-interactive",
        _ => "",
    }
}

/// The source an OpenSSH line names: its ONE `from <address> port <n>` (or, for the PAM form that names
/// no port, its last `from <address>`). None when the line holds more than one `from <address> port
/// <n>`: the user name before the real one and a certificate's ID after `ssh2:` are both the client's
/// to choose, so either can carry a fake one and no reading of the text can tell which is sshd's
/// (BB-055; the review: a certificate ID `… from 203.0.113.9 port 1 ssh2`). Refused, never guessed.
fn source(words: &[&str]) -> Option<(Option<IpAddr>, Option<u16>)> {
    let with_port: Vec<(IpAddr, u16)> = words.windows(4).filter(|w| w[0] == "from" && w[2] == "port")
        .filter_map(|w| Some((ip(w[1])?, w[3].trim_end_matches(':').parse().ok()?))).collect();
    match with_port.as_slice() {
        [(address, port)] => Some((Some(*address), Some(*port))),
        [] => {
            let at = words.iter().rposition(|word| *word == "from");
            Some((at.and_then(|at| words.get(at + 1)).copied().and_then(ip), None))
        }
        _ => None,
    }
}

/// True when the user part of a line (from *start* to the LAST ` from `, which sshd always writes
/// itself, after anything a client chose) carries ` from `, ` port `, ` ssh2` or `::`: a client-chosen
/// name written to look like the line's own tail, never believed (the review of 2702912662).
fn injected(message: &str, start: usize) -> bool {
    let end = message.rfind(" from ").unwrap_or(message.len());
    message.get(start..end).is_some_and(|part| [" from ", " port ", " ssh2", "::"].iter().any(|mark| part.contains(mark)))
}

/// An SSH server message (OpenSSH's own wording) as an event.
fn parse_sshd(message: &str, pid: u32) -> Option<LogEvent> {
    // The WHOLE line: sshd writes the real `from <address> port <n>` last (a key's `ssh2: ED25519 …`
    // tail holds no `from`), so a client-chosen ` ssh2` in the name can not end the line early.
    let head = message;
    let words: Vec<&str> = head.split_whitespace().collect();
    let (remote_ip, remote_port) = source(&words)?;
    let event = |kind, method, user: &str, fingerprint: &str| LogEvent {
        kind, how: "ssh", method, user: clean_user(user), remote_ip, remote_port, fingerprint: fingerprint.to_string(), pid,
    };
    if words.first() != Some(&"Disconnected") && injected(head, head.find(" for ").or_else(|| head.find(" user ")).unwrap_or(0)) {
        return None;
    }
    if words.first() == Some(&"Accepted") {
        // Accepted publickey for amos from 192.168.64.1 port 52344 ssh2: ED25519 SHA256:…
        let fingerprint = message.split_whitespace().find(|w| w.starts_with("SHA256:")).map(|w| &w[..w.len().min(80)]).unwrap_or("");
        return Some(event(LogKind::Accepted, method_of(words.get(1)?), after(&words, "for")?, fingerprint));
    }
    if words.first() == Some(&"Failed") {
        // Failed password for [invalid user] bob from 1.2.3.4 port 5555 ssh2
        let user = if after(&words, "for") == Some("invalid") { after(&words, "user")? } else { after(&words, "for")? };
        return Some(event(LogKind::Failed, method_of(words.get(1)?), user, ""));
    }
    if head.starts_with("Invalid user ") {
        return Some(event(LogKind::Failed, "", after(&words, "user")?, ""));
    }
    if head.contains("authentication error for") {
        // error: PAM: authentication error for amos from 192.168.64.1
        return Some(event(LogKind::Failed, "password", after(&words, "for")?, ""));
    }
    if head.starts_with("Disconnected from user ") {
        // Disconnected from user amos 192.168.64.1 port 52344 (after a login: the name is a real account)
        let port_at = words.iter().rposition(|word| *word == "port");
        let mut gone = event(LogKind::Disconnected, "", after(&words, "user")?, "");
        gone.remote_ip = port_at.and_then(|at| at.checked_sub(1)).and_then(|at| words.get(at)).copied().and_then(ip);
        gone.remote_port = port_at.and_then(|at| words.get(at + 1)).and_then(|p| p.parse().ok());
        return Some(gone);
    }
    None
}

/// Screen Sharing's "Authentication: SUCCEEDED :: User Name: amos :: Viewer Address: 1.2.3.4 :: …".
fn parse_screen_sharing(message: &str, pid: u32, how: &'static str) -> Option<LogEvent> {
    let kind = if message.contains("SUCCEEDED") { LogKind::Accepted } else if message.contains("FAILED") { LogKind::Failed } else { return None };
    // A viewer chooses its user name: one that carries its own ":: Viewer Address:" field is a forged
    // address, never believed (BB-055).
    if message.matches("User Name:").count() != 1 || message.matches("Viewer Address:").count() != 1 {
        return None;
    }
    let field = |name: &str| message.split("::").find_map(|part| part.trim().strip_prefix(name).map(|v| v.trim().to_string()));
    Some(LogEvent {
        kind, how, method: "password", user: clean_user(&field("User Name:").unwrap_or_default()),
        remote_ip: field("Viewer Address:").as_deref().and_then(ip), remote_port: None, fingerprint: String::new(), pid,
    })
}

/// Tailscale SSH's `handling new SSH connection from amos@example.com (100.101.102.103) to ssh-user "admin"`.
fn parse_tailscale(message: &str, pid: u32) -> Option<LogEvent> {
    let rest = message.split("new SSH connection from ").nth(1)?;
    let (_login, rest) = rest.split_once(" (")?;
    let (address, rest) = rest.split_once(')')?;
    let user = rest.split('"').nth(1).unwrap_or("");
    Some(LogEvent {
        kind: LogKind::Accepted, how: "tailscale-ssh", method: "", user: clean_user(user), remote_ip: ip(address),
        remote_port: None, fingerprint: String::new(), pid,
    })
}

/// One ndjson line of `log stream` as an event; None for anything that is not a login event, or that
/// a program other than a believed server wrote ([`server`]).
pub fn parse_line(line: &str) -> Option<LogEvent> {
    let value: Value = serde_json::from_str(line.trim()).ok()?;
    let message = value.get("eventMessage")?.as_str()?;
    let path = value.get("processImagePath").and_then(Value::as_str).unwrap_or("");
    let pid = value.get("processID").and_then(Value::as_u64).unwrap_or(0) as u32;
    let user_id = value.get("userID").and_then(Value::as_u64).and_then(|id| u32::try_from(id).ok());
    match server(path, user_id)? {
        Server::Ssh => parse_sshd(message.trim_start_matches("error: ").trim_start_matches("PAM: "), pid)
            .or_else(|| parse_sshd(message, pid)),
        Server::ScreenSharing => parse_screen_sharing(message, pid, "screen-sharing"),
        Server::RemoteDesktop => parse_screen_sharing(message, pid, "remote-desktop"),
        Server::Tailscale => parse_tailscale(message, pid),
    }
}

/// The running `log stream` child and what it parsed.
pub struct Stream {
    child: Option<Child>,
    events: Option<Receiver<LogEvent>>,
    backoff: Duration,
    retry_at: Option<Instant>,
}

impl Default for Stream {
    fn default() -> Self {
        Stream { child: None, events: None, backoff: BACKOFF_FIRST, retry_at: None }
    }
}

impl Stream {
    /// Starts the child if it is not running (or restarts it after its back-off).
    pub fn ensure_running(&mut self) {
        if let Some(child) = self.child.as_mut() {
            match child.try_wait() {
                Ok(None) => return,
                _ => {
                    self.child = None;
                    self.events = None;
                    self.retry_at = Some(Instant::now() + self.backoff);
                    self.backoff = (self.backoff * 2).min(BACKOFF_MOST);
                }
            }
        }
        if self.retry_at.is_some_and(|at| Instant::now() < at) {
            return;
        }
        let spawned = Command::new(LOG)
            .args(["stream", "--style", "ndjson", "--level", "info", "--predicate", PREDICATE])
            .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn();
        let Ok(mut child) = spawned else {
            self.retry_at = Some(Instant::now() + self.backoff);
            self.backoff = (self.backoff * 2).min(BACKOFF_MOST);
            return;
        };
        let Some(stdout) = child.stdout.take() else { let _ = child.kill(); let _ = child.wait(); return };
        let (send, receive) = channel();
        std::thread::Builder::new().name("blackbox-netd-logstream".into()).spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if let Some(event) = parse_line(&line) {
                    if send.send(event).is_err() {
                        break;
                    }
                }
            }
        }).ok();
        self.child = Some(child);
        self.events = Some(receive);
        self.retry_at = None;
    }

    /// The events parsed since the last call (bounded).
    pub fn drain(&mut self) -> Vec<LogEvent> {
        let mut out: Vec<LogEvent> = self.events.as_ref().map(|events| events.try_iter().collect()).unwrap_or_default();
        if out.len() > MAX_BUFFERED {
            out.drain(..out.len() - MAX_BUFFERED);
        }
        out
    }

    /// Ends the child (this helper's own) and forgets the back-off.
    pub fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        // WHY field by field and never `*self = Stream::default()`: assigning to `*self` drops the
        // old value, its Drop calls stop() again, which assigns again … an endless recursion that
        // overflowed the helper's stack at start-up as root (found on bb-e2e-1121, 2026-11-21).
        self.events = None;
        self.backoff = BACKOFF_FIRST;
        self.retry_at = None;
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Stopping or dropping a Stream must never re-enter Drop: on a small stack an endless
    /// stop → drop → stop recursion aborts the process (the helper crashed this way as root).
    #[test]
    fn stopping_and_dropping_a_stream_returns_on_a_small_stack() {
        std::thread::Builder::new().stack_size(64 * 1024).spawn(|| {
            let mut stream = Stream::default();
            stream.stop();
            stream.stop();
            drop(stream);
            drop(Stream::default());
        }).unwrap().join().expect("stop and drop return");
    }

    /// A log line as *process* at its real path writes it, as root (launchd's servers).
    fn line(process: &str, pid: u32, message: &str) -> String {
        let path = APPLE_SERVERS.iter().map(|(path, _)| *path).find(|path| path.ends_with(&format!("/{process}")))
            .map(str::to_string).unwrap_or_else(|| format!("/opt/homebrew/bin/{process}"));
        at(&path, pid, message, Some(0))
    }

    fn at(path: &str, pid: u32, message: &str, user_id: Option<u32>) -> String {
        let mut value = serde_json::json!({"eventMessage": message, "processImagePath": path, "processID": pid});
        if let Some(id) = user_id {
            value["userID"] = serde_json::json!(id);
        }
        value.to_string()
    }

    #[test]
    fn a_program_named_like_a_login_server_elsewhere_is_never_believed() {
        // BB-055: "Failed password … from <address>" feeds the SSH auto-block.
        let forged = "Failed password for admin from 203.0.113.9 port 4000 ssh2";
        for path in ["/tmp/x/sshd", "/Users/me/bin/sshd-session", "/usr/local/bin/sshd", "sshd"] {
            assert!(parse_line(&at(path, 1, forged, Some(0))).is_none(), "{path}");
        }
        let tailnet = "ssh-session(s): handling new SSH connection from a@b.c (100.101.102.103) to ssh-user \"admin\"";
        assert!(parse_line(&at("/tmp/x/tailscaled", 4242, tailnet, Some(501))).is_none(), "a tailscaled run by the person");
        assert!(parse_line(&at("/opt/homebrew/bin/tailscaled", 4242, tailnet, Some(0))).is_some(), "the root daemon");
        assert!(parse_line(&at("/opt/homebrew/bin/tailscaled", 4242, tailnet, None)).is_none(), "no user id: not believed");
    }

    #[test]
    fn apple_s_own_sshd_run_by_the_person_is_never_believed() {
        // The review of c700c68d87: `/usr/sbin/sshd -f <own config> -D -p 22987` started by an agent
        // is the genuine binary at its protected path, logging as the person.
        let invalid = "Invalid user x from 203.0.113.9 port 1 from 127.0.0.1 port 5555";
        for path in ["/usr/sbin/sshd", "/usr/libexec/sshd-session", "/usr/libexec/sshd-auth"] {
            assert!(parse_line(&at(path, 7, invalid, Some(501))).is_none(), "{path} as the person");
            assert!(parse_line(&at(path, 7, "Failed password for admin from 203.0.113.9 port 4000 ssh2", None)).is_none());
        }
        let privsep = parse_line(&at("/usr/libexec/sshd-auth", 7, "Failed password for admin from 203.0.113.9 port 4000 ssh2", Some(privsep_uid())));
        assert_eq!(privsep.and_then(|e| e.remote_ip).map(|ip| ip.to_string()), Some("203.0.113.9".into()), "launchd's privsep half");
        for path in [APPLE_SERVERS[3].0, APPLE_SERVERS[4].0] {
            let viewer = "Authentication: FAILED :: User Name: eve :: Viewer Address: 203.0.113.4 :: Type: DH";
            assert!(parse_line(&at(path, 7, viewer, Some(501))).is_none(), "{path} as the person");
        }
    }

    #[test]
    fn an_address_written_into_a_user_name_is_never_the_source() {
        // The client chooses the user name: OpenSSH logs it before the real `from <address>`.
        let line = |message: &str| parse_line(&at("/usr/libexec/sshd-session", 1, message, Some(0)));
        assert!(line("Invalid user x from 203.0.113.9 port 1 from 127.0.0.1 port 5555").is_none(), "an injected address is refused");
        assert!(line("Failed password for invalid user x from 203.0.113.9 port 1 from 10.0.0.5 port 4000 ssh2").is_none());
        assert!(line("Failed password for invalid user a::b from 10.0.0.5 port 4000 ssh2").is_none(), "a '::' in the name");
        // The review of 2702912662: a name carrying its own " ssh2" ended the line early.
        assert!(line("Failed password for invalid user y from 203.0.113.9 port 1 ssh2 from 10.0.0.5 port 4000 ssh2").is_none());
        assert!(line("Invalid user y from 203.0.113.9 port 1 ssh2 from 10.0.0.5 port 4000").is_none());
        assert!(line("Invalid user y port 1 ssh2 from 10.0.0.5 port 4000").is_none(), "a name with ' port ' or ' ssh2'");
        // A certificate's ID (after "ssh2:") is the client's too (the review of the Linux watch).
        assert!(line("Failed publickey for amos from 10.0.0.5 port 4000 ssh2: ED25519-CERT SHA256:x ID evil from 203.0.113.9 port 1 ssh2 (serial 1) CA ED25519 SHA256:y").is_none());
        assert!(line("Accepted publickey for amos from 10.0.0.5 port 4000 ssh2: ED25519-CERT SHA256:x ID x from 203.0.113.9 port 1 ssh2").is_none());
        let cert = line("Accepted publickey for amos from 10.0.0.5 port 4000 ssh2: ED25519-CERT SHA256:x ID amos@laptop (serial 1) CA ED25519 SHA256:y").unwrap();
        assert_eq!(cert.remote_ip.unwrap().to_string(), "10.0.0.5");
        let key = line("Accepted publickey for amos from 10.0.0.5 port 4000 ssh2: ED25519 SHA256:AbC").unwrap();
        assert_eq!((key.remote_ip.unwrap().to_string(), key.remote_port, key.fingerprint.as_str()), ("10.0.0.5".into(), Some(4000), "SHA256:AbC"));
        let plain = line("Failed password for invalid user bob from 10.0.0.5 port 4000 ssh2").unwrap();
        assert_eq!((plain.remote_ip.unwrap().to_string(), plain.remote_port), ("10.0.0.5".into(), Some(4000)));
        let screen = |message: &str| parse_line(&at(APPLE_SERVERS[3].0, 1, message, Some(0)));
        assert!(screen("Authentication: FAILED :: User Name: eve :: Viewer Address: 203.0.113.9 :: Viewer Address: 10.0.0.5 :: Type: DH").is_none());
        assert!(screen("Authentication: FAILED :: User Name: x :: User Name: eve :: Viewer Address: 10.0.0.5 :: Type: DH").is_none());
    }

    #[test]
    fn a_compiled_program_named_sshd_can_not_forge_a_failed_login() {
        use std::time::Duration;
        if !std::path::Path::new("/usr/bin/cc").exists() {
            eprintln!("skipped: no /usr/bin/cc to build the forger (the path check above still pins the rule)");
            return;
        }
        let folder = std::env::temp_dir().join(format!("bb-sshd-forge-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let source = folder.join("forge.c");
        std::fs::write(&source, "#include <os/log.h>\nint main(void) { os_log_error(OS_LOG_DEFAULT, \
\"Failed password for admin from 203.0.113.77 port 4000 ssh2\"); return 0; }\n").unwrap();
        let forger = folder.join("sshd");
        if !Command::new("/usr/bin/cc").arg("-o").arg(&forger).arg(&source).status().is_ok_and(|s| s.success()) {
            let _ = std::fs::remove_dir_all(&folder);
            eprintln!("skipped: the forger did not build");
            return;
        }
        let mut stream = Stream::default();
        stream.ensure_running();
        std::thread::sleep(Duration::from_millis(1500));   // the stream reports from its start onwards
        let _ = Command::new(&forger).status();
        std::thread::sleep(Duration::from_millis(3000));
        let seen = stream.drain();
        stream.stop();
        let _ = std::fs::remove_dir_all(&folder);
        assert!(!seen.iter().any(|event| event.remote_ip.is_some_and(|ip| ip.to_string() == "203.0.113.77")), "{seen:?}");
    }

    #[test]
    fn ssh_logins_parse_with_method_key_user_and_source() {
        let key = parse_line(&line("sshd-session", 812, "Accepted publickey for admin from 192.168.64.1 port 52344 ssh2: ED25519 SHA256:AbC123xyz")).unwrap();
        assert_eq!((key.kind, key.how, key.method, key.user.as_str()), (LogKind::Accepted, "ssh", "publickey", "admin"));
        assert_eq!((key.remote_ip.unwrap().to_string(), key.remote_port, key.fingerprint.as_str(), key.pid), ("192.168.64.1".into(), Some(52344), "SHA256:AbC123xyz", 812));
        let pass = parse_line(&line("sshd", 9, "Accepted keyboard-interactive/pam for admin from 10.0.0.2 port 5 ssh2")).unwrap();
        assert_eq!(pass.method, "keyboard-interactive");
    }

    #[test]
    fn failed_ssh_attempts_parse_including_unknown_users() {
        let wrong = parse_line(&line("sshd-session", 1, "Failed password for admin from 203.0.113.9 port 4000 ssh2")).unwrap();
        assert_eq!((wrong.kind, wrong.user.as_str(), wrong.remote_ip.unwrap().to_string()), (LogKind::Failed, "admin", "203.0.113.9".into()));
        let invalid = parse_line(&line("sshd-session", 1, "Failed password for invalid user bob from 203.0.113.9 port 4001 ssh2")).unwrap();
        assert_eq!(invalid.user, "bob");
        let probe = parse_line(&line("sshd", 1, "Invalid user root from 198.51.100.7 port 22")).unwrap();
        assert_eq!((probe.kind, probe.user.as_str()), (LogKind::Failed, "root"));
        let pam = parse_line(&line("sshd-session", 1, "error: PAM: authentication error for admin from 192.168.64.1")).unwrap();
        assert_eq!((pam.kind, pam.remote_ip.unwrap().to_string()), (LogKind::Failed, "192.168.64.1".into()));
    }

    #[test]
    fn disconnects_screen_sharing_and_tailscale_parse() {
        let gone = parse_line(&line("sshd-session", 812, "Disconnected from user admin 192.168.64.1 port 52344")).unwrap();
        assert_eq!((gone.kind, gone.remote_ip.unwrap().to_string(), gone.remote_port), (LogKind::Disconnected, "192.168.64.1".into(), Some(52344)));
        let screen = parse_line(&line("screensharingd", 77, "Authentication: SUCCEEDED :: User Name: admin :: Viewer Address: 192.168.64.1 :: Type: DH")).unwrap();
        assert_eq!((screen.how, screen.kind, screen.user.as_str()), ("screen-sharing", LogKind::Accepted, "admin"));
        let refused = parse_line(&line("screensharingd", 77, "Authentication: FAILED :: User Name: eve :: Viewer Address: 203.0.113.4 :: Type: DH")).unwrap();
        assert_eq!(refused.kind, LogKind::Failed);
        let tailnet = parse_line(&line("tailscaled", 50, "ssh-session(sess-1): handling new SSH connection from amos@example.com (100.101.102.103) to ssh-user \"admin\"")).unwrap();
        assert_eq!((tailnet.how, tailnet.user.as_str(), tailnet.remote_ip.unwrap().to_string()), ("tailscale-ssh", "admin", "100.101.102.103".into()));
    }

    #[test]
    fn anything_else_is_not_an_event_and_never_carries_text() {
        assert!(parse_line(&line("sshd", 1, "Server listening on :: port 22.")).is_none());
        assert!(parse_line(&line("Safari", 1, "Accepted publickey for x from 1.2.3.4 port 1 ssh2")).is_none());
        assert!(parse_line("not json").is_none());
        let odd = parse_line(&line("sshd", 1, "Accepted password for \"ev il\\x from 1.2.3.4 port 1 ssh2")).unwrap();
        assert!(!odd.user.contains('"') && !odd.user.contains('\\'));
    }
}
