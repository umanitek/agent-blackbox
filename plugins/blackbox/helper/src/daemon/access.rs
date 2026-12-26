//! SSH access and the freeze in the running helper: one [`cycle`] per plan loop (bounded to
//! [`ACCESS_EVERY`] unless something was asked), over the OS's [`AccessControl`].
//!
//! Order each cycle: the freeze requests (a freeze, a release, the timer) → sshd's control (the
//! level and the approved keys; the lockout guard) → the keys the person asked removed → what is
//! seen (unapproved keys and sessions, sshd's files changed, an unknown port) and, at maximum,
//! the automatic freeze → the freeze firewall kept in place (`freeze_tampered`). What is reported
//! is MEASURED: control `in_effect` from sshd's effective configuration, the freeze from the
//! firewall's own listing — a freeze that can not be confirmed reads as not in effect.
//!
//! What was asked and REFUSED is an event too, once per reason (BB-019: the organisation was never
//! told): `ssh_control_refused` when sshd was not given the level's rules (the lockout guard, or
//! sshd's own test), `organisation_statement_refused` when the plan's statement did not verify
//! (tampered, signed by another key, for another machine, older than the one held).
//!
//! Pattern: **State** — the freeze record in root's [`State`] is the state; requests are events
//! that move it, each acted on once (`freeze_seen`, the request ids answered).

use std::collections::BTreeSet;

use serde_json::{json, Map, Value};

use crate::platform::{AccessControl, InEffect};
use crate::ssh_access::control::CLOSED_EMPTY;
use crate::ssh_access::{judge, Closing, Control, FreezeRecord, Inventory};
use crate::ssh_access::organisation::{self, Anchor};
use crate::ssh_access::plan::{AccessPlan, AutoFreeze, FreezePlan, OrganisationPart, MAXIMUM, STRICT};
use crate::State;

use super::logins::{self, Logins};
use super::freezing::{freeze_requests, fresh_id, keep_freeze, remember, start_freeze};

/// Why control reads not in effect once giving it again did not help, when sshd could not say why.
pub const NOT_SHOWN: &str = "sshd's files are written, but whether sshd follows them could not be read";

/// How often the whole cycle runs when nothing was asked (it spawns `sshd -T` and reads every
/// account's keys files; the freeze firewall check is cheaper and also runs each time).
pub const ACCESS_EVERY: u64 = 15;
/// How often the daemon runs [`cycle`] on its own thread: the pace of the cheap parts (the mark, the
/// freeze firewall check). WHY its own thread: on the plan loop it ran every 15 s while Network
/// Shield was off (a machine an organisation manages for SSH access only), so a change waited for the loop.
pub const ACCESS_TICK: std::time::Duration = std::time::Duration::from_secs(1);
pub(super) const MAX_SEEN: usize = 64;
const MAX_KEYS_SEEN: usize = 4000;
const MAX_EVENTS: usize = 200;
const MAX_ANSWERED: usize = 16;

/// The event kinds every plugin with SSH access reads (its first `events.py`, 2026-12-10): what a
/// plugin that announces no `event_kinds` in its plan is sent. A kind added since is sent only to a
/// plugin that names it (LES-226: an older plugin refuses the whole report part on an unknown kind).
pub const FIRST_EVENT_KINDS: &[&str] = &["ssh_unapproved_session", "ssh_unapproved_key", "ssh_config_changed", "ssh_session_ended",
                                         "freeze_started", "freeze_ended", "freeze_tampered", "freeze_release_refused"];

/// What the running helper keeps between cycles (the durable part is in [`State`]).
#[derive(Debug, Default)]
pub struct Access {
    pub plan: AccessPlan,
    pub freeze_plan: FreezePlan,
    pub control: Option<Control>,
    pub control_error: Option<String>,
    pub in_effect: bool,
    pub inventory: Option<Inventory>,
    pub freeze_in_effect: bool,
    pub freeze_error: Option<String>,
    /// Request ids acted on, to report (the plugin then forgets them).
    pub answered: Vec<String>,
    /// Request ids already acted on (each once).
    pub handled: BTreeSet<String>,
    pub events: Vec<Value>,
    pub sessions_flagged: BTreeSet<String>,
    pub last_run: u64,
    /// Something was asked: the next cycle runs at once.
    pub due: bool,
    /// A plan has been taken since the helper started. Until then only the freeze firewall is
    /// kept: an empty plan is not "nothing approved" (live round 1: a helper restart while frozen
    /// judged every session against the empty start-up plan and ended the person's approved one;
    /// with the dashboard down, as on a server rebooted with nobody logged in, it would also
    /// have rewritten sshd closed).
    pub planned: bool,
    /// Control was given again because the running sshd had not read it. Once is enough: when
    /// it still can not be proven, it is reported not in effect (with why) rather than reloading
    /// sshd every cycle (live round 1, a machine whose logs could not show the reload).
    pub unread_retried: bool,
    /// The cheap SSH mark at the last look ([`AccessControl::ssh_mark`]): a different one makes the
    /// cycle look at once (a login, a planted key, sshd's files touched), not at [`ACCESS_EVERY`].
    pub mark: Option<u64>,
    /// The freeze's covert-attempt count already reported (the firewall's counter restarts at 0
    /// with each load).
    pub covert_seen: u64,
    /// The person's plan and automatic freeze as the plan gave them; `plan` and
    /// `freeze_plan.auto` are what is enforced ([`Access::settle`]: the organisation's statement
    /// merged in where an organisation is pinned).
    pub asked: AccessPlan,
    pub asked_auto: AutoFreeze,
    /// The plan's `organisation` part (the statement, passed through).
    pub organisation: OrganisationPart,
    /// What root pinned (read from the helper's own folder each cycle; None: not managed).
    pub anchor: Option<Anchor>,
    pub organisation_error: Option<String>,
    /// The statement's addresses that stay reachable in an organisation's freeze.
    pub keep: Vec<String>,
    /// Events held back from the report because the plugin does not read their kind, counted per
    /// kind since the helper started (each also logged when held back).
    pub held_back: std::collections::BTreeMap<String, u64>,
    /// The control refusal last said (`ssh_control_refused`), until a plan is in force again. WHY
    /// apart from `control_error`: writing sshd's files clears that, and a refusal that still stands
    /// was said again on every rewrite (review finding).
    pub refusal_said: Option<String>,
    /// What was read of sshd's login log ([`super::logins`]).
    pub logins: Logins,
}

/// One event, with only the fields given that hold text.
pub fn event(kind: &str, now: u64, fields: &[(&str, &str)]) -> Value {
    let mut event = Map::new();
    event.insert("kind".into(), json!(kind));
    event.insert("ts".into(), json!(now));
    for (name, value) in fields.iter().filter(|(_, value)| !value.is_empty()) {
        event.insert(name.to_string(), json!(value.chars().filter(|c| (' '..='~').contains(c)).take(200).collect::<String>()));
    }
    Value::Object(event)
}

impl Access {
    pub fn note(&mut self, event: Value) {
        self.events.push(event);
        let extra = self.events.len().saturating_sub(MAX_EVENTS);
        self.events.drain(..extra);
    }

    pub(super) fn answer(&mut self, request_id: &str) {
        self.handled.insert(request_id.to_string());
        self.answered.push(request_id.to_string());
    }

    /// A new plan's parts (the next cycle runs at once).
    pub fn take_plan(&mut self, plan: AccessPlan, freeze_plan: FreezePlan) {
        self.due = self.asked != plan || self.freeze_plan.request != freeze_plan.request || self.freeze_plan.unfreeze != freeze_plan.unfreeze
            || self.asked_auto != freeze_plan.auto || self.due || !self.planned;
        self.planned = true;
        self.asked_auto = freeze_plan.auto.clone();
        self.asked = plan.clone();
        self.plan = plan;
        self.freeze_plan = freeze_plan;
    }

    /// The plan's organisation part (taken with the plan; the next cycle settles it).
    pub fn take_organisation(&mut self, part: OrganisationPart) {
        self.due |= self.organisation != part;
        self.organisation = part;
    }

    /// What is enforced this cycle: the person's plan as asked, or — where an organisation is
    /// pinned — that plan under the organisation's verified statement (`ssh_access::organisation`).
    /// A statement refused is said once per reason (`organisation_statement_refused`); the one held stays.
    pub fn settle(&mut self, state: &mut State, now: u64) {
        let (plan, auto) = match self.anchor.clone() {
            None => {
                state.organisation_held = None;   // unpinned: nothing of the organisation's is kept
                self.organisation_error = None;
                self.keep.clear();
                (self.asked.clone(), self.asked_auto.clone())
            }
            Some(anchor) => {
                let (statement, error) = organisation::settle(&anchor, &self.organisation, &mut state.organisation_held);
                // WHY against the last error: the refused part is offered again every cycle until the plan changes.
                if let Some(why) = error.as_ref().filter(|why| self.organisation_error.as_ref() != Some(*why)) {
                    self.note(event("organisation_statement_refused", now, &[("what", why)]));
                }
                self.organisation_error = error.or_else(|| statement.is_none().then(|| "no statement from the organisation verified yet".into()));
                let auto = organisation::merged_auto(&self.asked_auto, &anchor, statement.as_ref());
                self.keep = auto.keep_reachable.clone();
                (organisation::merged(&self.asked, statement.as_ref()), auto)
            }
        };
        self.due |= self.plan != plan || self.freeze_plan.auto != auto;
        self.plan = plan;
        self.freeze_plan.auto = auto;
    }

    /// The report's `ssh_access` part (events and answered ids taken: put back by [`Access::put_back`]).
    pub fn report(&mut self, enforcer: &impl AccessControl, state: &State) -> Value {
        let level = if [STRICT, MAXIMUM].contains(&self.plan.level.as_str()) { self.plan.level.as_str() } else { "flag" };
        let supported = enforcer.ssh_supported();
        let applied = state.sshd_written.is_some();
        let freeze = match &state.freeze {
            Some(record) => record.report(self.freeze_in_effect, enforcer.freeze_supported(), self.freeze_error.clone()),
            None => json!({"frozen": false, "freeze_id": state.freeze_last, "supported": enforcer.freeze_supported(), "applied": false,
                           "in_effect": false, "error": self.freeze_error}),
        };
        self.logins.offer();
        let answered: Vec<String> = self.answered.drain(..self.answered.len().min(MAX_ANSWERED)).collect();
        // `inspections`: sshd holds the organisation's read-only inspection rule (and its account) now.
        let inspections = applied && self.control.as_ref().is_some_and(|control| control.inspect);
        json!({"level": level, "control": {"supported": supported, "applied": applied, "in_effect": applied && self.in_effect, "inspections": inspections,
                                            "error": if supported { self.control_error.clone() } else { Some(crate::platform::access::SSH_NOT_SUPPORTED.to_string()) }},
               "inventory": self.inventory.as_ref().map(Inventory::report), "freeze": freeze, "answered": answered,
               "organisation": {"pinned": self.anchor.is_some(), "machine_id": self.anchor.as_ref().map(|anchor| anchor.machine_id.clone()),
                                "issued_at": state.organisation_held.as_ref().map(|held| held.issued_at), "error": self.organisation_error},
               "events": self.events_the_plugin_reads()})
    }

    /// The events to report: those whose kind the plugin reads (its plan's `event_kinds`, else
    /// [`FIRST_EVENT_KINDS`]). Every other one is held back at the source, logged and counted in
    /// [`Access::held_back`]; one unknown kind must never cost the plugin the whole report part (LES-226).
    fn events_the_plugin_reads(&mut self) -> Vec<Value> {
        let reads = |kind: &str| match &self.asked.event_kinds {
            Some(announced) => announced.iter().any(|known| known == kind),
            None => FIRST_EVENT_KINDS.contains(&kind),
        };
        let (sent, held): (Vec<Value>, Vec<Value>) = std::mem::take(&mut self.events).into_iter()
            .partition(|event| reads(event["kind"].as_str().unwrap_or("")));
        for event in held {
            let kind = event["kind"].as_str().unwrap_or("").to_string();
            eprintln!("blackbox-netd: ssh_access: a {kind} event was not reported: the plugin does not read that kind (an older plugin)");
            *self.held_back.entry(kind).or_default() += 1;
        }
        sent
    }

    /// The report was delivered. True when *state* changed (the logins it told are saved as told).
    pub fn delivered(&mut self, state: &mut State) -> bool {
        self.logins.delivered(state)
    }

    /// Puts back what a report could not deliver.
    pub fn put_back(&mut self, part: &Value) {
        self.logins.not_delivered();
        let mut events: Vec<Value> = part["events"].as_array().cloned().unwrap_or_default();
        events.append(&mut self.events);
        self.events = events;
        let mut answered: Vec<String> = part["answered"].as_array().into_iter().flatten().filter_map(|id| id.as_str().map(str::to_string)).collect();
        answered.append(&mut self.answered);
        self.answered = answered;
    }
}

/// Control not given to sshd: kept as the report's error, and said once per reason while it stands
/// (see the module doc; [`Access::refusal_said`]).
fn refused(access: &mut Access, why: String, now: u64) {
    if access.refusal_said.as_ref() != Some(&why) {
        access.note(event("ssh_control_refused", now, &[("what", &why), ("level", &access.plan.level)]));
        access.refusal_said = Some(why.clone());
    }
    access.control_error = Some(why);
}

/// sshd's control for the level (or a freeze); Some(true) when its files were found changed.
fn control(enforcer: &impl AccessControl, access: &mut Access, state: &mut State, inventory: &Inventory, now: u64) -> bool {
    let wanted = access.plan.controlled() || state.freeze.is_some();
    if !enforcer.ssh_supported() {
        return false;
    }
    if !wanted {
        if let Some(written) = state.sshd_written.clone() {
            match enforcer.ssh_apply(None, &written) {
                Ok(_) => {
                    state.sshd_written = None;
                    state.sshd_given = None;
                    access.control = None;
                    access.control_error = None;
                    access.refusal_said = None;
                }
                Err(error) => access.control_error = Some(error),
            }
        }
        return false;
    }
    // WHY Held while frozen or already held (live round 1, gaps a and c): the lockout guard only
    // stops sshd being CLOSED with nothing approved. A freeze refuses every login not approved even
    // with nothing approved, and a held sshd whose last entry expired or was revoked must drop it,
    // not keep the old files (that kept the expired / revoked key working). A held sshd still
    // refuses a plain tightening nobody could log in under (BB-024, `control::held`).
    let machine = access.anchor.as_ref().map(|anchor| anchor.machine_id.clone());
    let (control, refusal) = if state.freeze.is_none() && state.sshd_written.is_some() {
        crate::ssh_access::control::held(&access.plan, inventory, now, machine.as_deref(), state.sshd_given.as_ref().or(access.control.as_ref()))
    } else {
        let closing = if state.freeze.is_some() { Closing::Held } else { Closing::Fresh };
        match crate::ssh_access::control::build(&access.plan, inventory, now, closing, machine.as_deref()) {
            Ok(control) => (control, None),
            Err(why) => { refused(access, why, now); return false; }   // the lockout guard: sshd stays as it is
        }
    };
    let changed = state.sshd_written.is_some() && access.control.as_ref() == Some(&control) && enforcer.ssh_intact(&control, state.sshd_written.as_ref().unwrap_or(&Default::default())) == Some(false);
    // Written but the running sshd never read it (a reload that did not reach it): written and
    // reloaded again — the files alone are not protection (LES-166).
    let unread = state.sshd_written.is_some() && access.control.as_ref() == Some(&control) && !changed
        && !access.unread_retried && matches!(enforcer.ssh_in_effect(&control), InEffect::Not(_));
    let new_control = access.control.as_ref() != Some(&control) || state.sshd_written.is_none();
    if changed || unread || new_control {
        access.unread_retried = unread;
        match enforcer.ssh_apply(Some(&control), &state.sshd_written.clone().unwrap_or_default()) {
            Ok(written) => {
                state.sshd_written = Some(written);
                state.sshd_given = Some(control.clone());
                access.control = Some(control.clone());
                access.control_error = None;
                if refusal.is_none() {
                    access.refusal_said = None;   // the plan asked is what sshd holds: a new refusal is news
                }
            }
            Err(error) => refused(access, error, now),   // sshd's own test refused it: the files were put back
        }
    }
    let refused_now = refusal.is_some();
    if let Some(why) = refusal {
        refused(access, why, now);   // what was asked is not what sshd holds: said, and not in effect
    }
    if access.control_error.is_none() && control.is_empty() {
        access.control_error = Some(CLOSED_EMPTY.into());
    }
    let verdict = enforcer.ssh_in_effect(&control);
    access.in_effect = verdict == InEffect::Yes && !refused_now;
    if access.in_effect {
        access.unread_retried = false;
    } else if access.unread_retried && access.control_error.is_none() {
        access.control_error = Some(match verdict { InEffect::Not(why) => why, _ => NOT_SHOWN.into() });
    }
    changed
}

/// What a removal's event says. The dashboard tells a failed one by its first words
/// (`ssh_access/events.py` REMOVAL_FAILED, NO_LINE_FOUND): change both together. No line found is a failure:
/// nothing was taken out, and the key may be in a file Blackbox does not read.
fn removal_said(result: Result<usize, String>) -> String {
    match result {
        Ok(0) => "could not be removed: no line holding it was found in the account's own keys files".into(),
        Ok(count) => format!("removed {count} line(s) at the person's request"),
        Err(error) => format!("could not be removed: {error}"),
    }
}

/// The keys the person asked removed (each request once).
fn removals(enforcer: &impl AccessControl, access: &mut Access, now: u64) {
    let asked: Vec<_> = access.plan.remove.iter().filter(|request| !access.handled.contains(&request.request_id)).cloned().collect();
    for request in asked {
        access.answer(&request.request_id);
        let what = removal_said(enforcer.ssh_remove_key(&request.user, &request.fingerprint));
        access.note(event("ssh_config_changed", now, &[("user", &request.user), ("fingerprint", &request.fingerprint), ("what", &what)]));
    }
}

/// New unapproved keys (an event each, once; the count of NEW ones trips a maximum freeze).
fn new_keys(access: &mut Access, state: &mut State, inventory: &Inventory, now: u64) -> usize {
    let unapproved = judge::unapproved_keys(&access.plan, inventory, now);
    let first = state.ssh_keys_seen.is_none();
    let seen = state.ssh_keys_seen.get_or_insert_with(Vec::new);
    let mut new = 0;
    for key in unapproved {
        let id = format!("{} {}", key.user, key.fingerprint);
        if seen.contains(&id) {
            continue;
        }
        remember(seen, &id, MAX_KEYS_SEEN);
        access.note(event("ssh_unapproved_key", now, &[("user", &key.user), ("fingerprint", &key.fingerprint), ("file", &key.file)]));
        new += usize::from(!first);   // what was there before the first look is not "new"
    }
    new
}

/// Live unapproved sessions: flagged once each; ENDED at strict and maximum and while frozen
/// (contract: strict refuses anything unapproved, a key removed from the list stops working and
/// its session ends). The person switching a level on is never cut off by it: the plugin refuses
/// to raise the level while the asker's OWN SSH session is unapproved, and names its key. Answers the method of
/// each judged unapproved and who it was ("ops from 192.0.2.7, key SHA256:…", for a freeze's reason) — a
/// "could not tell" session is never a freeze trigger, and is ended only while frozen: a freeze ends every
/// session not proven approved (LES-159, the unknown takes the protective branch).
fn sessions(enforcer: &impl AccessControl, access: &mut Access, state: &State, now: u64) -> Vec<(String, String)> {
    let Some(live) = enforcer.ssh_sessions() else { return vec![] };
    let frozen = state.freeze.is_some();
    let end = access.plan.controlled() || frozen;
    access.logins.compare(&live, now);
    let mut methods = vec![];
    let judged: Vec<_> = live.iter().map(|session| (session, judge::session_approved(&access.plan, session, now))).collect();
    let unapproved = judged.iter().filter(|(_, verdict)| *verdict == Some(false) || (frozen && verdict.is_none()));
    for (session, verdict) in unapproved {
        if verdict.is_some() {
            let key = if session.fingerprint.is_empty() { String::new() } else { format!(", key {}", session.fingerprint) };
            methods.push((session.method.clone(), format!("{} from {} by {}{key}", session.user, session.remote_ip, session.method)));
        }
        let fields = session.fields();
        // Once per login: also when sshd's log told it already, or a helper before this one did. A session that could
        // not be told is not remembered, so its log line is still judged.
        if access.sessions_flagged.insert(session.id.clone()) && (verdict.is_none() || access.logins.first(session, state, now)) {
            access.note(event("ssh_unapproved_session", now, &fields));
        }
        if end && enforcer.ssh_end(session).is_ok() {
            access.note(event("ssh_session_ended", now, &fields));
        }
    }
    let live_ids: BTreeSet<&String> = live.iter().map(|session| &session.id).collect();
    access.sessions_flagged.retain(|id| live_ids.contains(id));
    methods
}

/// One cycle (see the module doc). Cheap parts every call (the freeze firewall, the SSH mark); the
/// rest every [`ACCESS_EVERY`], when asked, or when the mark changed; before the first plan only the
/// freeze firewall ([`Access::planned`]). The daemon calls it every [`ACCESS_TICK`].
pub fn cycle(enforcer: &impl AccessControl, access: &mut Access, state: &mut State, now: u64) {
    if !access.planned {
        keep_freeze(enforcer, access, state, now);
        return;
    }
    access.settle(state, now);
    logins::read(enforcer, access, state, now);
    freeze_requests(enforcer, access, state, now);
    // WHY the mark (live round 3): on the pace alone a planted key was judged 10 s late, and a
    // maximum machine left an unapproved login up to ACCESS_EVERY before it froze.
    let files: Vec<String> = access.inventory.as_ref().map(|inventory| inventory.keys.iter().map(|key| key.file.clone()).collect()).unwrap_or_default();
    let mark = enforcer.ssh_mark(&files);
    let changed_since = mark.is_some() && access.mark.is_some() && mark != access.mark;
    if access.due || changed_since || now.saturating_sub(access.last_run) >= ACCESS_EVERY {
        access.due = false;
        access.last_run = now;
        // The mark from BEFORE this look: what the look itself changes (sshd's files written, a
        // session ended) makes one more look, never a missed change.
        access.mark = mark;
        let inventory = enforcer.ssh_keys(now);
        let changed = control(enforcer, access, state, &inventory, now);
        if changed {
            access.note(event("ssh_config_changed", now, &[("what", "sshd's files were changed outside Blackbox; put back")]));
        }
        removals(enforcer, access, now);
        let new = if inventory.complete || !inventory.keys.is_empty() { new_keys(access, state, &inventory, now) } else { 0 };
        let unapproved = sessions(enforcer, access, state, now);
        let maximum = access.plan.level == MAXIMUM;
        let ports = if maximum { enforcer.ssh_ports() } else { None };
        let methods = unapproved.iter().map(|(method, _)| method.clone()).collect();
        let seen = judge::Seen { maximum, unapproved_methods: methods, new_unapproved_keys: new, control_changed: changed, ports };
        if let (Some(trigger), None) = (judge::trigger(&seen), &state.freeze) {
            // WHY who (live round 3): the freeze ends the session that tripped it before its report is
            // collected, so the report and the organisation saw "unapproved session" and no session.
            let who: Vec<&str> = unapproved.iter().map(|(_, who)| who.as_str()).collect();
            let record = FreezeRecord::automatic(&access.freeze_plan.auto, trigger, &who.join("; "), fresh_id(), now);
            start_freeze(enforcer, access, state, record, now);
            // The freeze holds sshd and ends what is not approved NOW, not one cycle later.
            control(enforcer, access, state, &inventory, now);
            sessions(enforcer, access, state, now);
        }
        access.inventory = Some(inventory);
    }
    keep_freeze(enforcer, access, state, now);
}

#[cfg(test)]
#[path = "access_tests.rs"]
mod tests;
