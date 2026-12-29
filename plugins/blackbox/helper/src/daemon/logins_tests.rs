//! The login log in the access cycle against a fake system: told once however it was seen, over restarts and
//! undelivered reports, and a log that can not be read said once per reason.

use std::sync::Mutex;

use super::super::access::cycle;
use super::*;
use crate::ssh_access::logins::{Login, LoginLog};
use crate::ssh_access::plan::{AccessPlan, Approved, FreezePlan};

const GOOD: &str = "SHA256:good";
const BAD: &str = "SHA256:bad";

/// sshd's log as (place, login); a place is its number, 1 the first.
#[derive(Default)]
struct Fake {
    log: Mutex<Vec<SessionSeen>>,
    live: Mutex<Vec<SessionSeen>>,
    unreadable: Mutex<Option<String>>,
}

impl AccessControl for Fake {
    fn ssh_supported(&self) -> bool { true }
    fn ssh_sessions(&self) -> Option<Vec<SessionSeen>> { Some(self.live.lock().unwrap().clone()) }
    fn ssh_logins(&self, after: &str) -> Option<LoginLog> {
        let log = self.log.lock().unwrap();
        let from = after.parse().unwrap_or(log.len());
        let logins = log.iter().enumerate().skip(from).map(|(at, session)| Login { session: session.clone(), cursor: (at + 1).to_string() }).collect();
        Some(LoginLog { logins, cursor: Some(log.len().to_string()), unreadable: self.unreadable.lock().unwrap().clone() })
    }
}

fn login(pid: u32, fingerprint: &str, at: u64) -> SessionSeen {
    SessionSeen { id: format!("ssh-{pid}-192.0.2.7-5000"), pid, started: at, user: "ops".into(), remote_ip: "192.0.2.7".into(), remote_port: 5000,
                  method: "publickey".into(), fingerprint: fingerprint.into(), ..Default::default() }
}

/// A helper just started: only *state* is left of the one before.
fn helper(expires_at: u64) -> Access {
    let mut access = Access::default();
    let approved = vec![Approved { fingerprint: GOOD.into(), kind: "key".into(), expires_at, ..Default::default() }];
    access.take_plan(AccessPlan { level: "flag".into(), approved, ..Default::default() }, FreezePlan::default());
    access
}

fn count(access: &Access, kind: &str) -> usize {
    access.events.iter().filter(|event| event["kind"] == kind).count()
}

fn told(access: &Access) -> usize { count(access, "ssh_unapproved_session") }

fn deliver(fake: &Fake, access: &mut Access, state: &mut State) {
    access.report(fake, state);
    access.delivered(state);
}

#[test]
fn a_login_over_before_any_look_is_told_with_when_and_who_and_an_approved_one_is_not() {
    let (fake, mut access, mut state) = (Fake::default(), helper(1500), State::default());
    fake.log.lock().unwrap().push(login(1, BAD, 900));
    cycle(&fake, &mut access, &mut state, 1000);
    assert_eq!(told(&access), 0, "logins from before the first start are not news");
    fake.log.lock().unwrap().extend([login(2, BAD, 1001), login(3, GOOD, 1002)]);
    cycle(&fake, &mut access, &mut state, 2000);
    assert_eq!(told(&access), 1, "approved then, though its approval ran out before the line was read");
    let event = &access.events[0];
    assert_eq!((event["ts"].as_u64(), event["fingerprint"].as_str(), event["remote_ip"].as_str(), event["user"].as_str()),
               (Some(1001), Some(BAD), Some("192.0.2.7"), Some("ops")));
}

#[test]
fn a_login_seen_live_and_in_the_log_is_told_once_whichever_came_first() {
    for live_first in [true, false] {
        let (fake, mut access, mut state) = (Fake::default(), helper(0), State::default());
        cycle(&fake, &mut access, &mut state, 1000);
        let seen = SessionSeen { started: 1010, ..login(2, BAD, 1010) };
        if live_first { fake.live.lock().unwrap().push(seen.clone()) } else { fake.log.lock().unwrap().push(login(2, BAD, 1015)) }
        cycle(&fake, &mut access, &mut state, 1020);
        assert_eq!(told(&access), 1);
        if live_first { fake.log.lock().unwrap().push(login(2, BAD, 1015)) } else { fake.live.lock().unwrap().push(seen) }
        cycle(&fake, &mut access, &mut state, 1040);
        deliver(&fake, &mut access, &mut state);
        let mut access = helper(0);
        cycle(&fake, &mut access, &mut state, 1060);
        assert_eq!(told(&access), 0, "still open after a restart: told already (live first: {live_first})");
    }
}

#[test]
fn a_restart_loses_no_login_and_repeats_none_that_was_delivered() {
    let (fake, mut access, mut state) = (Fake::default(), helper(0), State::default());
    cycle(&fake, &mut access, &mut state, 1000);
    fake.log.lock().unwrap().push(login(2, BAD, 1001));
    cycle(&fake, &mut access, &mut state, 1010);
    // Two reports fail, and the helper ends with the login told to nobody.
    for _ in 0..2 {
        let part = access.report(&fake, &state);
        access.put_back(&part);
    }
    assert_eq!(told(&access), 1);
    let mut access = helper(0);
    fake.log.lock().unwrap().push(login(3, BAD, 1015));
    cycle(&fake, &mut access, &mut state, 1020);
    assert_eq!(told(&access), 2, "the undelivered one and the one made while no helper ran");
    deliver(&fake, &mut access, &mut state);
    let mut access = helper(0);
    cycle(&fake, &mut access, &mut state, 1030);
    assert_eq!(told(&access), 0);
}

#[test]
fn a_burst_the_queue_can_not_hold_waits_in_the_log() {
    let (fake, mut access, mut state) = (Fake::default(), helper(0), State::default());
    cycle(&fake, &mut access, &mut state, 1000);
    fake.log.lock().unwrap().extend((0..400).map(|pid| login(pid + 10, BAD, 1001)));
    let mut all = 0;
    for turn in 1..6 {
        cycle(&fake, &mut access, &mut state, 1000 + turn * 20);
        assert!(access.events.len() <= 200);
        all += told(&access);
        deliver(&fake, &mut access, &mut state);
    }
    assert_eq!(all, 400);
}

#[test]
fn a_log_that_can_not_be_read_is_said_once_after_a_second_look_and_again_when_it_fails_again() {
    let (fake, mut access, mut state) = (Fake::default(), helper(0), State::default());
    let mut now = 1000;
    let mut look = |access: &mut Access, why: Option<&str>| {
        *fake.unreadable.lock().unwrap() = why.map(str::to_string);
        now += 5;
        cycle(&fake, access, &mut state, now);
        count(access, "ssh_log_unreadable")
    };
    assert_eq!([Some("gone"), None, Some("gone"), Some("gone"), Some("gone")].map(|why| look(&mut access, why)), [0, 0, 0, 1, 1]);
    assert_eq!(access.events.last().unwrap()["what"], "gone");
    assert_eq!([None, None, Some("gone"), Some("gone")].map(|why| look(&mut access, why)), [1, 1, 1, 2]);
}

#[test]
fn an_open_session_the_log_does_not_show_means_logins_are_missing_from_it() {
    let (fake, mut access, mut state) = (Fake::default(), helper(0), State::default());
    fake.live.lock().unwrap().push(SessionSeen { method: String::new(), fingerprint: String::new(), ..login(1, "", 500) });
    for now in [1000, 1020, 1040] { cycle(&fake, &mut access, &mut state, now); }
    assert_eq!(count(&access, "ssh_log_unreadable"), 0, "open since before the helper: its line may be long gone");
    fake.live.lock().unwrap().push(SessionSeen { method: String::new(), fingerprint: String::new(), ..login(2, "", 1050) });
    for now in [1070, 1090, 1110] { cycle(&fake, &mut access, &mut state, now); }
    assert_eq!((count(&access, "ssh_log_unreadable"), told(&access)), (1, 0));
}
