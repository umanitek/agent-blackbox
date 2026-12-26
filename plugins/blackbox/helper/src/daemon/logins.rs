//! The access cycle's reading of sshd's login log ([`AccessControl::ssh_logins`]): each accepted login that is not
//! approved is told once (`ssh_unapproved_session`), with when it came in, however short it was (BB-230).
//!
//! It only tells: a login that is over can not be ended, and one still open is ended by [`super::access`]'s own look.
//! It trips no automatic freeze either: read again after a restart, an old line would freeze a machine the person
//! had unfrozen.
//!
//! When the log can not be read, that is told too (`ssh_log_unreadable`, once per reason), after a second read
//! found the same (LES-211): a login too short for the live look would then go unseen without a word.

use crate::platform::AccessControl;
use crate::ssh_access::judge::{self, SessionSeen};
use crate::ssh_access::logins::Progress;
use crate::State;

use super::access::{event, Access};

/// How often the log is read (one `journalctl` from the last place on).
const LOGINS_EVERY: u64 = 3;
/// With this many events waiting for a report, reading waits too: the log keeps what the queue would drop.
const MAX_WAITING: usize = 150;
/// How long a live session may be without its line in the log before the log counts as not showing logins.
const LINE_WITHIN: u64 = 10;
const NO_LINE: &str = "a session is open that sshd's log does not show the login of";

/// What the running helper keeps of the login log.
#[derive(Debug, Default)]
pub struct Logins {
    /// None until the saved one was taken over from [`State`].
    progress: Option<Progress>,
    /// The progress as of the report being delivered now.
    offered: Option<Progress>,
    first_read: u64,
    last_read: u64,
    /// A live session's login is not in the log.
    missing: bool,
    doubted: Option<String>,
    said: Option<String>,
}

impl Logins {
    fn progress(&mut self, state: &State) -> &mut Progress {
        self.progress.get_or_insert_with(|| state.ssh_logins.clone())
    }

    /// True when *session* was not told yet (it is from now on).
    pub fn first(&mut self, session: &SessionSeen, state: &State, now: u64) -> bool {
        self.progress(state).first(session, now)
    }

    /// The *live* sessions, looked at for one whose login the log does not hold.
    pub fn compare(&mut self, live: &[SessionSeen], now: u64) {
        self.missing = self.first_read > 0 && live.iter().any(|session| session.method.is_empty() && session.started >= self.first_read
            && now.saturating_sub(session.started) > LINE_WITHIN);
    }

    /// A report takes the events now waiting.
    pub fn offer(&mut self) {
        self.offered = self.progress.clone();
    }

    pub fn not_delivered(&mut self) {
        self.offered = None;
    }

    /// The report was delivered: what it told is saved. True when *state* changed.
    pub fn delivered(&mut self, state: &mut State) -> bool {
        let Some(offered) = self.offered.take().filter(|offered| *offered != state.ssh_logins) else { return false };
        state.ssh_logins = offered;
        true
    }

    /// The reason to say now: one found by two reads in a row and not said yet.
    fn doubt(&mut self, unreadable: Option<String>) -> Option<String> {
        let sure = unreadable.is_some() && self.doubted == unreadable;
        if unreadable.is_none() && self.doubted.is_none() {
            self.said = None;   // readable again: the next failure is news
        }
        self.doubted = unreadable.clone();
        if !sure || self.said == unreadable {
            return None;
        }
        self.said = unreadable.clone();
        unreadable
    }
}

/// Reads the log on from where it was read to, every [`LOGINS_EVERY`].
pub(super) fn read(enforcer: &impl AccessControl, access: &mut Access, state: &mut State, now: u64) {
    if now.abs_diff(access.logins.last_read) < LOGINS_EVERY || access.events.len() >= MAX_WAITING {
        return;
    }
    access.logins.last_read = now;
    let after = access.logins.progress(state).cursor.clone();
    let Some(log) = enforcer.ssh_logins(&after) else { return };
    if access.logins.first_read == 0 {
        access.logins.first_read = now;
    }
    let mut read_to = log.cursor;
    for login in log.logins {
        if access.events.len() >= MAX_WAITING {
            read_to = None;   // the rest at a later read, from the last login taken
            break;
        }
        let session = &login.session;
        // Judged as of when it came in: an entry that ran out since had not then.
        if judge::session_approved(&access.plan, session, session.started) == Some(false) && access.logins.first(session, state, now) {
            access.note(event("ssh_unapproved_session", session.started.min(now), &session.fields()));
        }
        access.logins.progress(state).cursor = login.cursor;
    }
    if let Some(cursor) = read_to {
        access.logins.progress(state).cursor = cursor;
    }
    if after.is_empty() {
        // Where reading began is saved at once: a restart before the first report delivered begins there again.
        state.ssh_logins.cursor = access.logins.progress(state).cursor.clone();
    }
    let unreadable = log.unreadable.or_else(|| access.logins.missing.then(|| NO_LINE.to_string()));
    if let Some(why) = access.logins.doubt(unreadable) {
        eprintln!("blackbox-netd: ssh_access: short SSH logins can not be seen: {why}");
        access.note(event("ssh_log_unreadable", now, &[("what", &why)]));
    }
}

#[cfg(test)]
#[path = "logins_tests.rs"]
mod tests;
