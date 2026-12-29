//! Logins read from sshd's own log ([`LoginLog`]) and which were told already ([`Progress`]).
//!
//! WHY the log as well as the live sessions (BB-230): a look is once a second, and a login that runs one command
//! and leaves is gone before the next. sshd logs every login it accepts, however short.
//!
//! A login is one connection: the sshd process that took it and the client's port, at about that time. The live
//! session and the log line of one login name the same, so whichever is read first tells it and the other does not.

use serde::{Deserialize, Serialize};

use super::judge::SessionSeen;

/// The most logins remembered as told.
const MAX_TOLD: usize = 512;
/// A session's process starts before the login is accepted, by up to sshd's `LoginGraceTime` (2 minutes unless
/// changed). Further apart, the same process number and port are another login.
const SAME_LOGIN: u64 = 600;

/// One accepted login, and the log's place just after it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Login {
    /// Who, from where and how; `started` is when sshd accepted it.
    pub session: SessionSeen,
    pub cursor: String,
}

/// What one read of the log gave.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct LoginLog {
    pub logins: Vec<Login>,
    /// The place read to; None: nothing newer, read on from the same place.
    pub cursor: Option<String>,
    /// Why logins can not be read from the log, in words.
    pub unreadable: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Told {
    pid: u32,
    port: u16,
    at: u64,
}

/// How far the log was read and the logins told from it. The helper's saved state holds it as of the last report
/// that was DELIVERED: a restart reads again what nobody was told.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Progress {
    pub cursor: String,
    told: Vec<Told>,
}

impl Progress {
    /// Remembers *session* as told; true the first time.
    pub fn first(&mut self, session: &SessionSeen, now: u64) -> bool {
        let at = if session.started > 0 { session.started } else { now };
        let port = session.remote_port;
        // A port of 0 is one that could not be read: the process number and the time decide.
        let known = self.told.iter().any(|told| told.pid == session.pid && told.at.abs_diff(at) <= SAME_LOGIN
            && (told.port == port || told.port == 0 || port == 0));
        if !known {
            self.told.push(Told { pid: session.pid, port, at });
            let extra = self.told.len().saturating_sub(MAX_TOLD);
            self.told.drain(..extra);
        }
        !known
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(pid: u32, remote_port: u16, started: u64) -> SessionSeen {
        SessionSeen { pid, remote_port, started, ..Default::default() }
    }

    #[test]
    fn one_connection_is_told_once_and_another_one_always() {
        let mut progress = Progress::default();
        assert!(progress.first(&session(7, 5000, 1000), 0));
        assert!(!progress.first(&session(7, 5000, 1100), 0), "its log line, accepted later than its process started");
        assert!(!progress.first(&session(7, 0, 1000), 0), "a port that could not be read");
        assert!(progress.first(&session(7, 5001, 1000), 0));
        assert!(progress.first(&session(8, 5000, 1000), 0));
        assert!(progress.first(&session(7, 5000, 9000), 0), "the numbers used again, hours later");
        for pid in 100..100 + MAX_TOLD as u32 { progress.first(&session(pid, 1, 1), 0); }
        assert_eq!(progress.told.len(), MAX_TOLD);
    }
}
