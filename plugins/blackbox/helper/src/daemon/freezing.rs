//! The freeze's half of the access cycle ([`super::access::cycle`]): the freeze requests of the
//! plan (a freeze, a release, the timer), starting and lifting a freeze, and keeping its firewall
//! in place. Split from `access` (size); the cycle's order and the State pattern are documented there.

use crate::platform::AccessControl;
use crate::ssh_access::FreezeRecord;
use crate::State;

use super::access::{event, Access, MAX_SEEN};

pub(super) fn remember(list: &mut Vec<String>, id: &str, most: usize) {
    if !list.iter().any(|seen| seen == id) {
        list.push(id.to_string());
        let extra = list.len().saturating_sub(most);
        list.drain(..extra);
    }
}

pub(super) fn fresh_id() -> String {
    let mut bytes = [0u8; 16];
    let _ = getrandom::getrandom(&mut bytes);
    hex::encode(bytes)
}

pub(super) fn freeze_fields(record: &FreezeRecord) -> Vec<(&str, &str)> {
    vec![("freeze_id", record.freeze_id.as_str()), ("level", record.level.as_str()), ("by", record.by.as_str()),
         ("trigger", record.trigger.as_str()), ("reason", record.reason.as_str())]
}

/// Starts *record* (the firewall loaded at once; kept by [`keep_freeze`] when that failed).
pub(super) fn start_freeze(enforcer: &impl AccessControl, access: &mut Access, state: &mut State, record: FreezeRecord, now: u64) {
    remember(&mut state.freeze_seen, &record.freeze_id, MAX_SEEN);
    access.note(event("freeze_started", now, &freeze_fields(&record)));
    let applied = enforcer.freeze_apply(Some(&record));
    access.covert_seen = 0;
    access.freeze_in_effect = applied.is_ok();
    access.freeze_error = applied.err();
    state.freeze = Some(record);
}

/// Lifts the freeze held (*by* who released it).
pub(super) fn end_freeze(enforcer: &impl AccessControl, access: &mut Access, state: &mut State, by: &str, now: u64) {
    let Some(record) = state.freeze.clone() else { return };
    match enforcer.freeze_apply(None) {
        Ok(()) => {
            access.note(event("freeze_ended", now, &[("freeze_id", &record.freeze_id), ("level", &record.level), ("by", by)]));
            state.freeze_last = record.freeze_id;
            state.freeze = None;
            access.freeze_in_effect = false;
            access.freeze_error = None;
        }
        Err(error) => access.freeze_error = Some(format!("the freeze could not be lifted: {error}")),
    }
}

/// A held trusted freeze raised to the organisation's full one (review round 3, K1: before, the
/// organisation's full freeze was dropped silently while the person's trusted one was held, and a
/// trusted freeze lifts for anything the person asks).
fn upgrade(enforcer: &impl AccessControl, access: &mut Access, state: &mut State, record: &FreezeRecord, now: u64) {
    let Some(held) = state.freeze.as_mut() else { return };
    if !held.upgrade(record) {
        return;
    }
    let held = held.clone();
    access.note(event("freeze_upgraded", now, &[("freeze_id", &held.freeze_id), ("level", &held.level), ("by", &held.by)]));
    let applied = enforcer.freeze_apply(Some(&held));   // the organisation's reachable list may differ
    access.covert_seen = 0;
    access.freeze_in_effect = applied.is_ok();
    access.freeze_error = applied.err();
}

/// The freeze requests of the plan: a freeze asked, a release asked, the timer.
pub(super) fn freeze_requests(enforcer: &impl AccessControl, access: &mut Access, state: &mut State, now: u64) {
    if let Some(request) = access.freeze_plan.request.clone() {
        // An organisation's order is acted on once, keyed on its command (signed), never on the
        // freeze id the person's side chose (which it could spend in advance to suppress it).
        let order = format!("order:{}", request.command_id);
        let ordered = access.anchor.is_some() && request.by == "organisation";
        let seen = if ordered { state.freeze_seen.contains(&order) } else { state.freeze_seen.contains(&request.freeze_id) };
        if !seen && (state.freeze.is_none() || ordered) {
            let made = FreezeRecord::from_request(&request, now, access.anchor.as_ref(), &access.keep);
            // A refused order is not spent: the real one may still come with the same command.
            match (ordered, made.is_some()) {
                (true, true) => remember(&mut state.freeze_seen, &order, MAX_SEEN),
                (true, false) => {}
                (false, _) => remember(&mut state.freeze_seen, &request.freeze_id, MAX_SEEN),
            }
            match (made, state.freeze.is_some()) {
                (Some(record), false) => start_freeze(enforcer, access, state, record, now),
                (Some(record), true) => {
                    upgrade(enforcer, access, state, &record, now);
                    // WHY answered (live round 4): the raised freeze keeps the held one's id, so the
                    // person's side never sees this request's id held and carried it on; once the
                    // freeze was lifted it read "frozen, not in effect" (agents paused) for 30 days.
                    access.answered.push(request.freeze_id.clone());
                }
                (None, _) => access.freeze_error = Some(if ordered { "an organisation freeze without the organisation's valid order was refused" }
                                                        else { "a freeze request was not in the expected form and was refused" }.into()),
            }
        }
    }
    if let Some(request) = access.freeze_plan.unfreeze.clone().filter(|request| !access.handled.contains(&request.request_id)) {
        access.answer(&request.request_id);
        if let Some(record) = state.freeze.clone() {
            match record.release(&request, now, access.anchor.as_ref().map(|anchor| anchor.machine_id.as_str())) {
                Ok(by) => end_freeze(enforcer, access, state, &by, now),
                Err(why) => access.note(event("freeze_release_refused", now, &[("freeze_id", &record.freeze_id), ("by", &request.by), ("reason", &why)])),
            }
        }
    }
    if state.freeze.as_ref().is_some_and(|record| record.due(now)) {
        end_freeze(enforcer, access, state, "timer", now);
    }
}

/// The freeze firewall kept in place: loaded again (and `freeze_tampered`) when it is not.
pub(super) fn keep_freeze(enforcer: &impl AccessControl, access: &mut Access, state: &State, now: u64) {
    let Some(record) = &state.freeze else { return };
    let intact = enforcer.freeze_intact(record);
    if intact == Some(true) {
        access.freeze_in_effect = true;
        access.freeze_error = None;
        // Review round 3 (E8): a connection opened from the SSH port while frozen is something
        // getting round the freeze (a server never opens one), refused and reported.
        if let Some(count) = enforcer.freeze_covert().filter(|count| *count > access.covert_seen) {
            access.note(event("freeze_tampered", now, &[("freeze_id", &record.freeze_id),
                ("what", "a connection opened from the SSH port was refused while frozen (a way round the freeze)")]));
            access.covert_seen = count;
        }
        return;
    }
    if access.freeze_in_effect && intact == Some(false) {
        access.note(event("freeze_tampered", now, &[("freeze_id", &record.freeze_id), ("what", "the freeze firewall was changed or removed; put back")]));
    }
    let applied = enforcer.freeze_apply(Some(record));
    access.covert_seen = 0;
    access.freeze_in_effect = applied.is_ok() && enforcer.freeze_intact(record) == Some(true);
    access.freeze_error = applied.err().or_else(|| (!access.freeze_in_effect).then(|| "the freeze could not be confirmed in effect".into()));
}
