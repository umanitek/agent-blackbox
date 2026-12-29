//! Every login sshd accepted, read from the system journal on from a saved place
//! (`AccessControl::ssh_logins`; what is done with them: `daemon::logins`).
//!
//! **Only root's sshd is believed.** journald sets `_UID` from the sender's kernel credentials, so a person's
//! `logger -t sshd "Accepted …"` is not read. A line whose program is known (`_EXE`) must come from the system's sshd.
//! WHY not `_COMM=sshd`: journald reads a program's name and path from `/proc`, and for a process already gone — the
//! very logins this is for — it has neither. The auth log can not say who wrote a line, so it is never read here.
//!
//! **An empty answer is not "nobody logged in"** (LES-211). Every [`PROVE_EVERY`] a line is sent to journald and
//! read back, and sshd's `LogLevel` is looked at: below INFO it logs no login.

use std::net::IpAddr;
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::command;
use crate::ssh_access::judge::SessionSeen;
use crate::ssh_access::logins::{Login, LoginLog};

use super::remote::{address, probe_found, send_probe};
use super::ssh_sessions::{parse_accepted, JOURNALCTL, SYSTEM_SSHD_PROGRAMS};

/// The most entries read at once (a scanner's burst past it is read at the next look, never skipped).
const MAX_ENTRIES: usize = 1000;
const PROVE_EVERY: Duration = Duration::from_secs(60);
/// How long the journal has to give the proof line back.
const PROVED_WITHIN: Duration = Duration::from_secs(10);
/// sshd's log levels that leave out its "Accepted" lines.
const SILENT_LEVELS: &[&str] = &["quiet", "fatal", "error"];

const NOT_READ: &str = "the system journal could not be read";
const NOT_KEPT: &str = "the system journal is not being kept";

/// Whether the journal is being written and sshd logs its logins, as last proven.
#[derive(Debug, Default)]
struct Proof {
    waiting: Option<(String, Instant)>,
    proved: Option<Instant>,
    journal_silent: bool,
    sshd_silent: Option<String>,
}

impl Proof {
    /// Why logins may be missing from the journal, None when they are not (or it is not known yet).
    fn problem(&mut self, sshd_config: fn() -> Option<String>) -> Option<String> {
        if let Some((nonce, sent)) = self.waiting.take() {
            if probe_found(&nonce) {
                self.journal_silent = false;
            } else if sent.elapsed() < PROVED_WITHIN {
                self.waiting = Some((nonce, sent));
            } else {
                self.journal_silent = true;
            }
        } else if self.proved.is_none_or(|at| at.elapsed() >= PROVE_EVERY) {
            self.proved = Some(Instant::now());
            self.sshd_silent = sshd_config().and_then(|config| silent_level(&config));
            match send_probe() {
                Some(nonce) => self.waiting = Some((nonce, Instant::now())),
                None => self.journal_silent = true,
            }
        }
        if self.journal_silent { Some(NOT_KEPT.into()) } else { self.sshd_silent.clone() }
    }
}

/// Why sshd's effective *config* (`sshd -T`) leaves logins out of its log, None when it does not.
fn silent_level(config: &str) -> Option<String> {
    let level = config.lines().find_map(|line| line.strip_prefix("loglevel "))?.trim();
    SILENT_LEVELS.contains(&level.to_lowercase().as_str()).then(|| format!("sshd does not log logins at its LogLevel {level}"))
}

/// The logins in `journalctl -o json` *output*, and its last entry's place.
fn logins_in(output: &str) -> (Vec<Login>, Option<String>) {
    let (mut logins, mut last) = (Vec::new(), None);
    for entry in output.lines().filter_map(|line| serde_json::from_str::<Value>(line).ok()) {
        let text = |name: &str| entry[name].as_str().unwrap_or("");
        let Some(cursor) = entry["__CURSOR"].as_str() else { continue };
        last = Some(cursor.to_string());
        let program = text("_EXE");
        if text("_UID") != "0" || !(program.is_empty() || SYSTEM_SSHD_PROGRAMS.contains(&program)) || !text("MESSAGE").starts_with("Accepted ") {
            continue;
        }
        let Some(accepted) = parse_accepted(text("MESSAGE")) else { continue };
        let pid = text("_PID").parse().unwrap_or(0);
        let started = text("__REALTIME_TIMESTAMP").parse::<u64>().unwrap_or(0) / 1_000_000;
        let remote_ip = address(&accepted.remote_ip).map(|ip: IpAddr| ip.to_string()).unwrap_or_default();
        let session = SessionSeen { id: format!("ssh-{pid}-{remote_ip}-{}", accepted.remote_port), pid, started, user: accepted.user, remote_ip,
                                    remote_port: accepted.remote_port, local_port: 0, method: accepted.method,
                                    fingerprint: accepted.fingerprint, ca_fingerprint: accepted.ca_fingerprint };
        logins.push(Login { session, cursor: cursor.to_string() });
    }
    (logins, last)
}

fn journal(args: &[String]) -> Option<String> {
    let mut asked = Command::new(JOURNALCTL);
    asked.args(["--no-pager", "-o", "json"]).args(args);
    let out = command::output(&mut asked, command::TIMEOUT).ok().filter(|out| out.status.success())?;
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The logins since the place *after* ("" the first time: then only where the journal ends now, old logins are not news).
/// *sshd_config* answers sshd's effective configuration (`sshd -T`; asked with each proof).
pub fn read(after: &str, sshd_config: fn() -> Option<String>) -> LoginLog {
    static PROOF: Mutex<Option<Proof>> = Mutex::new(None);
    let problem = PROOF.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).get_or_insert_default().problem(sshd_config);
    let args = if after.is_empty() {
        vec!["-n".to_string(), "1".into()]
    } else {
        vec!["-n".to_string(), MAX_ENTRIES.to_string(), "_UID=0".into(), "SYSLOG_IDENTIFIER=sshd".into(),
             "SYSLOG_IDENTIFIER=sshd-session".into(), format!("--after-cursor={after}")]
    };
    let Some(output) = journal(&args) else {
        return LoginLog { unreadable: Some(NOT_READ.into()), ..Default::default() };
    };
    let (logins, cursor) = logins_in(&output);
    LoginLog { logins: if after.is_empty() { vec![] } else { logins }, cursor, unreadable: problem }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(cursor: &str, uid: &str, exe: Option<&str>, message: &str) -> String {
        let mut line = serde_json::json!({"__CURSOR": cursor, "_UID": uid, "_PID": "812", "SYSLOG_IDENTIFIER": "sshd",
                                          "__REALTIME_TIMESTAMP": "1798238053742112", "MESSAGE": message});
        if let Some(exe) = exe { line["_EXE"] = exe.into(); }
        line.to_string()
    }

    #[test]
    fn only_a_login_root_s_sshd_wrote_is_read_with_when_and_who() {
        let accepted = "Accepted publickey for ops from 192.0.2.7 port 40120 ssh2: ED25519 SHA256:abc";
        let output = [entry("a", "0", Some("/usr/sbin/sshd"), accepted), entry("b", "0", None, accepted), entry("c", "1000", None, accepted),
                      entry("d", "0", Some("/usr/bin/python3"), accepted), entry("e", "0", None, &format!("Invalid user {accepted}")),
                      entry("f", "0", None, "Failed password for ops from 192.0.2.7 port 1 ssh2")].join("\n");
        let (logins, last) = logins_in(&output);
        let places: Vec<&str> = logins.iter().map(|login| login.cursor.as_str()).collect();
        assert_eq!((places, last.as_deref()), (vec!["a", "b"], Some("f")), "b: sshd was gone before journald looked");
        let session = &logins[0].session;
        assert_eq!((session.pid, session.started, session.user.as_str(), session.remote_ip.as_str(), session.remote_port, session.fingerprint.as_str()),
                   (812, 1_798_238_053, "ops", "192.0.2.7", 40120, "SHA256:abc"));
        assert_eq!(logins_in(&entry("g", "0", None, "Accepted password for ops from fe80::1%eth0 port 5 ssh2")).0[0].session.remote_ip, "fe80::1");
    }

    #[test]
    fn an_sshd_that_logs_no_login_is_said() {
        assert!(silent_level("port 22\nloglevel ERROR\n").unwrap().contains("ERROR"));
        for level in ["INFO", "VERBOSE", "DEBUG3"] { assert_eq!(silent_level(&format!("loglevel {level}\n")), None); }
    }
}
