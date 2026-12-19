//! `blackbox-inspect` on Linux: each inspection of `crate::inspect::grammar` answered by the
//! readers in [`system`] (the machine, processes, sockets) and [`places`] (logins, SSH, what
//! starts by itself, recently changed files, findings logs, the journal), and the account and
//! program the helper keeps for it while an organisation enables inspections ([`account`]).
//!
//! The same [`collect`] answers the program and the root helper's collection for the engine's
//! incident report (`report <hours>`).
//!
//! Every section of a report runs on a thread of its own and is waited for at most
//! [`SECTION_SECONDS`] (round 8 606ca6: with a person's `~/.config` a link into root's, the report
//! never answered). A section past it is "could not tell", and the report still answers with the
//! rest. Residual (stated): the stuck thread runs on until its read returns; each request id is
//! collected once, so at most one is left per stuck section and request.

pub mod account;
pub mod places;
pub mod system;

use std::sync::mpsc;
use std::time::Duration;

use serde_json::Value;

use crate::inspect::{self, envelope, Inspection, Section};

fn since(now: u64, hours: u32) -> u64 {
    now.saturating_sub(u64::from(hours) * 3600)
}

/// How long one section of a report is waited for.
pub const SECTION_SECONDS: u64 = 60;

/// *work*'s section, or "could not tell" when it does not finish within *limit* (or its thread
/// can not be started): a read that never answers holds up only its own section.
pub fn within(what: &'static str, limit: Duration, work: impl FnOnce() -> Section + Send + 'static) -> Section {
    let (sender, receiver) = mpsc::channel();
    let started = std::thread::Builder::new().name(format!("inspect-{what}")).spawn(move || {
        let _ = sender.send(work());   // WHY ignored: the receiver is gone only when the wait timed out
    });
    if started.is_err() {
        return Section::unread(&format!("the {what} section could not be started: could not tell"));
    }
    receiver.recv_timeout(limit).unwrap_or_else(|_| {
        Section::unread(&format!("the {what} section did not finish within {} s (a read that never answered, \
                                  such as a home linked into another's files): could not tell", limit.as_secs()))
    })
}

/// The answer to *inspection* at *now*.
pub fn collect(inspection: &Inspection, now: u64) -> Value {
    let sections: Vec<(&str, Section)> = match inspection {
        Inspection::Report { hours } => {
            let (limit, window) = (Duration::from_secs(SECTION_SECONDS), since(now, *hours));
            vec![
                ("machine", within("machine", limit, system::machine)), ("processes", within("processes", limit, system::processes)),
                ("connections", within("connections", limit, || system::sockets_section(false, None))),
                ("listening", within("listening", limit, || system::sockets_section(true, None))),
                ("logins", within("logins", limit, move || places::logins(window))), ("ssh", within("ssh", limit, move || places::ssh(now))),
                ("persistence", within("persistence", limit, move || places::persistence_section(window))),
                ("recent_files", within("recent_files", limit, move || places::recent_files(window))),
                ("findings", within("findings", limit, move || places::findings(window as f64))),
            ]
        }
        Inspection::Processes => vec![("processes", system::processes())],
        Inspection::Process { pid } => system::process(*pid),
        Inspection::Connections => vec![("connections", system::sockets_section(false, None))],
        Inspection::Listening => vec![("listening", system::sockets_section(true, None))],
        Inspection::Logins => vec![("logins", places::logins(since(now, inspect::grammar::DEFAULT_HOURS)))],
        Inspection::Ssh => vec![("ssh", places::ssh(now))],
        Inspection::Persistence => vec![("persistence", places::persistence_section(since(now, inspect::grammar::DEFAULT_HOURS)))],
        Inspection::FileHash { path } => vec![("file", places::file_hash(path))],
        Inspection::RecentFiles { hours } => vec![("recent_files", places::recent_files(since(now, *hours)))],
        Inspection::Findings { hours } => vec![("findings", places::findings(since(now, *hours) as f64))],
        Inspection::Journal { unit, lines } => vec![("journal", places::journal(unit, *lines))],
    };
    envelope(inspection.name(), &inspection.args(), now, sections)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Round 8 606ca6: a section that never answers is "could not tell" within its limit, and a
    /// section that answers is kept as it is.
    #[test]
    fn a_section_that_never_answers_is_could_not_tell_and_the_rest_answer() {
        let started = std::time::Instant::now();
        let stuck = within("stuck", Duration::from_millis(200), || {
            std::thread::park();   // a read that never returns
            Section::unread("never")
        });
        assert!(started.elapsed() < Duration::from_secs(5), "the wait is bounded");
        assert_eq!(stuck, Section::unread("the stuck section did not finish within 0 s (a read that never answered, such as a home linked into another's files): could not tell"));
        let fine = within("fine", Duration::from_secs(5), || Section::unread("answered"));
        assert_eq!(fine, Section::unread("answered"));
    }
}
