//! The access cycle against a fake system: the lockout guard, the freeze's life (asked, refused
//! release, released, replayed, tampered, timed), the automatic freeze at maximum only, sessions,
//! and what was refused said once per reason (BB-019).

use std::sync::Mutex;

use super::*;
use crate::platform::sshd_files::Written;
use crate::ssh_access::judge::SessionSeen;
use crate::ssh_access::keys::parse_file;
use crate::ssh_access::plan::{Approved, AutoFreeze, FreezeRequest, UnfreezeRequest};

const LAPTOP: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL06HzReaXIJpmjhfpz2hVDqGVjsTsAGJ41BcfiSHFvA laptop";
const LAPTOP_FP: &str = "SHA256:K+saOvCuCHNdu2ozdsc/Uf3iorV0y8+y5TXImCSp4YQ";
const OTHER: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHwp/mxeZyfcH//aRReihS1OV2FGaeE6ivPOxvP4nLqr intruder";
const CODE_HASH: &str = "d9f8aa9eaaebb07433ccdaa9eb4ebda7896de24ca291c82826f1668c1088cd35";
const ID: &str = "00112233445566778899aabbccddeeff";
const NOT_RELOADED: &str = "the running sshd was not shown to have read Blackbox's rules";

#[derive(Default)]
struct Fake {
    keys: Mutex<String>,
    applied: Mutex<Vec<Option<Control>>>,
    firewall: Mutex<Vec<bool>>,
    firewall_loaded: Mutex<bool>,
    firewall_fails: bool,
    sessions: Mutex<Vec<SessionSeen>>,
    ended: Mutex<Vec<u32>>,
    /// The running sshd has not read what was written (its reload never reached it).
    sshd_stale: Mutex<bool>,
    /// No write ever shows as read (a machine whose logs can not show the reload).
    sshd_never_reads: bool,
    /// Why sshd says the control is not in force while stale ("" : its reload was not seen).
    stale_why: &'static str,
    /// The cheap SSH mark this system answers (None: no mark).
    mark: Mutex<Option<u64>>,
    /// The freeze firewall's covert-attempt counter.
    covert: Mutex<u64>,
}

impl AccessControl for Fake {
    fn ssh_supported(&self) -> bool { true }
    fn ssh_keys(&self, now: u64) -> Inventory {
        Inventory { keys: parse_file("ops", "/home/ops/.ssh/authorized_keys", &self.keys.lock().unwrap()), complete: true, reason: String::new(), read_at: now }
    }
    fn ssh_apply(&self, control: Option<&Control>, _written: &Written) -> Result<Written, String> {
        self.applied.lock().unwrap().push(control.cloned());
        *self.sshd_stale.lock().unwrap() = self.sshd_never_reads;   // written and reloaded
        Ok(Written { include_added: true, digest: "d".into(), ..Default::default() })
    }
    fn ssh_intact(&self, _control: &Control, _written: &Written) -> Option<bool> { Some(true) }
    fn ssh_in_effect(&self, _control: &Control) -> InEffect {
        match (*self.sshd_stale.lock().unwrap(), self.stale_why) {
            (false, _) => InEffect::Yes,
            (true, "") => InEffect::Not(NOT_RELOADED.into()),
            (true, why) => InEffect::Not(why.into()),
        }
    }
    fn ssh_sessions(&self) -> Option<Vec<SessionSeen>> { Some(self.sessions.lock().unwrap().clone()) }
    fn ssh_end(&self, session: &SessionSeen) -> Result<(), String> { self.ended.lock().unwrap().push(session.pid); Ok(()) }
    fn ssh_mark(&self, _files: &[String]) -> Option<u64> { *self.mark.lock().unwrap() }
    fn freeze_supported(&self) -> bool { true }
    fn freeze_apply(&self, record: Option<&FreezeRecord>) -> Result<(), String> {
        self.firewall.lock().unwrap().push(record.is_some());
        if self.firewall_fails { return Err("the firewall refused".into()); }
        *self.firewall_loaded.lock().unwrap() = record.is_some();
        Ok(())
    }
    fn freeze_intact(&self, _record: &FreezeRecord) -> Option<bool> { Some(*self.firewall_loaded.lock().unwrap()) }
    fn freeze_covert(&self) -> Option<u64> { Some(*self.covert.lock().unwrap()) }
}

fn approved(level: &str) -> AccessPlan {
    AccessPlan { level: level.into(), approved: vec![Approved { fingerprint: LAPTOP_FP.into(), kind: "key".into(), ..Default::default() }], ..Default::default() }
}

fn kinds(access: &Access) -> Vec<String> {
    access.events.iter().map(|event| event["kind"].as_str().unwrap().to_string()).collect()
}

#[test]
fn nothing_approved_at_strict_leaves_sshd_alone_and_says_why() {
    let (fake, mut access, mut state) = (Fake::default(), Access::default(), State::default());
    access.take_plan(AccessPlan { level: "strict".into(), ..Default::default() }, FreezePlan::default());
    cycle(&fake, &mut access, &mut state, 1000);
    assert!(fake.applied.lock().unwrap().is_empty() && state.sshd_written.is_none());
    let report = access.report(&fake, &state);
    assert_eq!(report["control"]["applied"], false);
    assert!(report["control"]["error"].as_str().unwrap().contains("nobody could log in"));
}

#[test]
fn strict_gives_sshd_the_approved_keys_and_flag_takes_them_out() {
    let (fake, mut access, mut state) = (Fake::default(), Access::default(), State::default());
    *fake.keys.lock().unwrap() = format!("{LAPTOP}\n");
    access.take_plan(approved("strict"), FreezePlan::default());
    cycle(&fake, &mut access, &mut state, 1000);
    assert!(fake.applied.lock().unwrap()[0].as_ref().unwrap().authorized["ops"].contains("blackbox-approved"));
    assert!(state.sshd_written.is_some());
    assert_eq!(access.report(&fake, &state)["control"]["in_effect"], true);
    access.take_plan(AccessPlan { level: "flag".into(), ..approved("flag") }, FreezePlan::default());
    cycle(&fake, &mut access, &mut state, 1001);
    assert_eq!(fake.applied.lock().unwrap().last(), Some(&None), "back to flag removes Blackbox's files");
    assert!(state.sshd_written.is_none());
}

fn full_request() -> FreezePlan {
    FreezePlan { request: Some(FreezeRequest { freeze_id: ID.into(), level: "full".into(), by: "organisation".into(),
                                               release_code_hash: CODE_HASH.into(), ..Default::default() }), ..Default::default() }
}

fn unfreeze(request_id: &str, by: &str, code: &str) -> Option<UnfreezeRequest> {
    Some(UnfreezeRequest { request_id: request_id.into(), freeze_id: ID.into(), by: by.into(), release_code: code.into(), ..Default::default() })
}

#[test]
fn a_full_freeze_holds_against_the_person_and_lifts_for_its_code_once() {
    let (fake, mut access, mut state) = (Fake::default(), Access::default(), State::default());
    access.take_plan(AccessPlan::default(), full_request());
    cycle(&fake, &mut access, &mut state, 1000);
    assert!(state.freeze.is_some() && *fake.firewall_loaded.lock().unwrap());
    assert_eq!(access.report(&fake, &state)["freeze"]["in_effect"], true);
    access.take_plan(AccessPlan::default(), FreezePlan { unfreeze: unfreeze("aaaaaaaaaaaaaaaa", "local", ""), ..full_request() });
    cycle(&fake, &mut access, &mut state, 1001);
    assert!(state.freeze.is_some(), "the person can not lift a full freeze");
    assert_eq!(kinds(&access), ["freeze_release_refused"]);
    access.take_plan(AccessPlan::default(), FreezePlan { unfreeze: unfreeze("bbbbbbbbbbbbbbbb", "code", "K7QX-2M9P-WD4R-8TZH"), ..full_request() });
    cycle(&fake, &mut access, &mut state, 1002);
    assert!(state.freeze.is_none() && !*fake.firewall_loaded.lock().unwrap());
    let report = access.report(&fake, &state);
    assert_eq!((report["freeze"]["frozen"].clone(), report["freeze"]["freeze_id"].clone()), (json!(false), json!(ID)));
    assert_eq!(report["answered"], json!(["aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb"]));
    cycle(&fake, &mut access, &mut state, 1003);
    assert!(state.freeze.is_none(), "the same request is never acted on twice");
}

/// A system with no freeze firewall of its own (macOS): the contract's defaults.
struct NoFirewall;
impl AccessControl for NoFirewall {}

/// A person's freeze that this helper has TAKEN (an unfreeze sent earlier never met the helper's own record).
fn taken_without_a_firewall(auto_release_at: f64) -> (Access, State, FreezePlan) {
    let (mut access, mut state) = (Access::default(), State::default());
    let asked = FreezePlan { request: Some(FreezeRequest { freeze_id: ID.into(), level: "trusted".into(), by: "local".into(),
                                                           auto_release_at, ..Default::default() }), ..Default::default() };
    access.take_plan(AccessPlan::default(), asked.clone());
    cycle(&NoFirewall, &mut access, &mut state, 1000);
    let report = access.report(&NoFirewall, &state);
    assert_eq!((report["freeze"]["frozen"].clone(), report["freeze"]["in_effect"].clone(), report["freeze"]["supported"].clone()),
               (json!(true), json!(false), json!(false)), "the freeze is held, and its network part is said not to be there");
    (access, state, asked)
}

fn lifted(access: &mut Access, state: &State) {
    assert!(kinds(access).contains(&"freeze_ended".to_string()));   // before the report, which hands the events over
    let report = access.report(&NoFirewall, state);
    assert!(state.freeze.is_none(), "{:?}", access.freeze_error);
    assert_eq!((report["freeze"]["frozen"].clone(), report["freeze"]["freeze_id"].clone(), report["freeze"]["error"].clone()),
               (json!(false), json!(ID), json!(null)));
}

#[test]
fn a_taken_freeze_lifts_where_the_network_part_is_not_supported() {
    let (mut access, mut state, asked) = taken_without_a_firewall(0.0);
    access.take_plan(AccessPlan::default(), FreezePlan { unfreeze: unfreeze("aaaaaaaaaaaaaaaa", "local", ""), ..asked });
    cycle(&NoFirewall, &mut access, &mut state, 1001);
    lifted(&mut access, &state);
}

#[test]
fn a_freeze_s_timer_lifts_it_where_the_network_part_is_not_supported() {
    let (mut access, mut state, _) = taken_without_a_firewall(1100.0);
    cycle(&NoFirewall, &mut access, &mut state, 1101);
    lifted(&mut access, &state);
}

#[test]
fn a_firewall_that_can_not_be_removed_keeps_the_freeze_held_and_says_why() {
    let (mut fake, mut access, mut state) = (Fake::default(), Access::default(), State::default());
    access.take_plan(AccessPlan::default(), full_request());
    cycle(&fake, &mut access, &mut state, 1000);
    fake.firewall_fails = true;
    access.take_plan(AccessPlan::default(), FreezePlan { unfreeze: unfreeze("bbbbbbbbbbbbbbbb", "code", "K7QX-2M9P-WD4R-8TZH"), ..full_request() });
    cycle(&fake, &mut access, &mut state, 1001);
    assert!(state.freeze.is_some(), "a supported firewall still in place is never reported as lifted");
}

#[test]
fn a_removed_freeze_firewall_is_put_back_and_reported_and_an_unconfirmed_one_is_not_in_effect() {
    let (fake, mut access, mut state) = (Fake::default(), Access::default(), State::default());
    access.take_plan(AccessPlan::default(), full_request());
    cycle(&fake, &mut access, &mut state, 1000);
    *fake.firewall_loaded.lock().unwrap() = false;   // another root program deleted the freeze table
    cycle(&fake, &mut access, &mut state, 1001);
    assert!(kinds(&access).contains(&"freeze_tampered".to_string()) && *fake.firewall_loaded.lock().unwrap());
    let failing = Fake { firewall_fails: true, ..Fake::default() };
    let (mut access, mut state) = (Access::default(), State::default());
    access.take_plan(AccessPlan::default(), full_request());
    cycle(&failing, &mut access, &mut state, 1000);
    let report = access.report(&failing, &state);
    assert_eq!((report["freeze"]["frozen"].clone(), report["freeze"]["in_effect"].clone()), (json!(true), json!(false)));
    assert!(report["freeze"]["error"].is_string());
}

#[test]
fn only_maximum_freezes_on_its_own() {
    let (fake, mut access, mut state) = (Fake::default(), Access::default(), State::default());
    *fake.keys.lock().unwrap() = format!("{LAPTOP}\n");
    let auto = FreezePlan { auto: AutoFreeze { level: "trusted".into(), ..Default::default() }, ..Default::default() };
    access.take_plan(approved("strict"), auto.clone());
    cycle(&fake, &mut access, &mut state, 1000);
    *fake.keys.lock().unwrap() = format!("{LAPTOP}\n{OTHER}\n");
    access.due = true;
    cycle(&fake, &mut access, &mut state, 1001);
    assert!(state.freeze.is_none(), "strict flags a new key, never freezes");
    assert!(kinds(&access).contains(&"ssh_unapproved_key".to_string()));
    *fake.keys.lock().unwrap() = format!("{LAPTOP}\n{OTHER}\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f third\n");
    access.take_plan(approved("maximum"), auto);
    cycle(&fake, &mut access, &mut state, 1002);
    let record = state.freeze.clone().expect("a new unapproved key at maximum freezes");
    assert_eq!((record.by.as_str(), record.trigger.as_str(), record.level.as_str()), ("auto", judge::UNAPPROVED_KEY, "trusted"));
}

#[test]
fn unapproved_sessions_are_ended_at_strict_and_maximum_but_an_unknown_one_only_frozen() {
    let (fake, mut access, mut state) = (Fake::default(), Access::default(), State::default());
    *fake.keys.lock().unwrap() = format!("{LAPTOP}\n");
    *fake.sessions.lock().unwrap() = vec![
        SessionSeen { id: "a".into(), pid: 7, user: "ops".into(), method: "password".into(), remote_ip: "192.0.2.4".into(), ..Default::default() },
        SessionSeen { id: "b".into(), pid: 8, user: "ops".into(), ..Default::default() },
        SessionSeen { id: "c".into(), pid: 9, user: "ops".into(), method: "publickey".into(), fingerprint: LAPTOP_FP.into(), ..Default::default() }];
    access.take_plan(approved("strict"), FreezePlan::default());
    cycle(&fake, &mut access, &mut state, 1000);
    assert_eq!(*fake.ended.lock().unwrap(), [7], "strict ends the password session; unknown (8) and approved (9) stay");
    assert!(state.freeze.is_none(), "strict never freezes");
    fake.ended.lock().unwrap().clear();
    let password = fake.sessions.lock().unwrap().remove(0);
    access.take_plan(approved("maximum"), FreezePlan::default());
    cycle(&fake, &mut access, &mut state, 1001);
    assert!(fake.ended.lock().unwrap().is_empty() && state.freeze.is_none(), "maximum, not frozen: the unknown (8) and approved (9) stay");
    fake.sessions.lock().unwrap().push(password);
    access.due = true;
    cycle(&fake, &mut access, &mut state, 1002);
    assert_eq!(state.freeze.as_ref().map(|record| record.trigger.as_str()), Some(judge::PASSWORD_LOGIN));
    let ended = fake.ended.lock().unwrap().clone();
    assert!(ended.contains(&7) && ended.contains(&8) && !ended.contains(&9), "frozen at once: all but the approved (9) end: {ended:?}");
}

#[test]
fn an_undelivered_report_keeps_its_events_and_answers() {
    let (fake, mut access, state) = (Fake::default(), Access::default(), State::default());
    access.note(event("freeze_started", 5, &[("freeze_id", ID)]));
    access.answered.push("cccccccccccccccc".into());
    let part = access.report(&fake, &state);
    assert!(access.events.is_empty());
    access.put_back(&part);
    assert_eq!((access.events.len(), access.answered.len()), (1, 1));
}

#[test]
fn a_trusted_freeze_with_a_release_time_lifts_when_it_comes() {
    let (fake, mut access, mut state) = (Fake::default(), Access::default(), State::default());
    let request = FreezeRequest { freeze_id: ID.into(), level: "trusted".into(), by: "local".into(), auto_release_at: 1060.0, ..Default::default() };
    access.take_plan(AccessPlan::default(), FreezePlan { request: Some(request), ..Default::default() });
    cycle(&fake, &mut access, &mut state, 1000);
    cycle(&fake, &mut access, &mut state, 1059);
    assert!(state.freeze.is_some());
    cycle(&fake, &mut access, &mut state, 1060);
    assert!(state.freeze.is_none());
    assert_eq!(access.events.last().unwrap()["by"], "timer");
}

/// Live round 1 gap (a): a freeze at flag with nothing approved left sshd as it was (the lockout
/// guard), so passwords and every key still got in, and a session sshd logged no key for stayed.
#[test]
fn a_freeze_with_nothing_approved_closes_sshd_and_ends_every_session_not_proven_approved() {
    let (fake, mut access, mut state) = (Fake::default(), Access::default(), State::default());
    *fake.keys.lock().unwrap() = format!("{OTHER}\n");
    *fake.sessions.lock().unwrap() = vec![
        SessionSeen { id: "a".into(), pid: 7, user: "ops".into(), method: "publickey".into(), fingerprint: "SHA256:intruder".into(), ..Default::default() },
        SessionSeen { id: "b".into(), pid: 8, user: "ops".into(), ..Default::default() }];
    access.take_plan(AccessPlan { level: "flag".into(), ..Default::default() }, FreezePlan::default());
    cycle(&fake, &mut access, &mut state, 1000);
    assert!(fake.applied.lock().unwrap().is_empty() && fake.ended.lock().unwrap().is_empty(), "flag: nothing touched");
    let trusted = FreezeRequest { freeze_id: ID.into(), level: "trusted".into(), by: "local".into(), ..Default::default() };
    access.take_plan(AccessPlan { level: "flag".into(), ..Default::default() }, FreezePlan { request: Some(trusted), ..Default::default() });
    cycle(&fake, &mut access, &mut state, 1001);
    let applied = fake.applied.lock().unwrap().last().cloned().flatten().expect("the freeze gives sshd Blackbox's files");
    assert!(applied.is_empty(), "nothing approved: no key reaches sshd, passwords off");
    assert_eq!(*fake.ended.lock().unwrap(), [7, 8], "the unapproved AND the could-not-tell session end");
    assert!(access.report(&fake, &state)["control"]["error"].as_str().unwrap().contains("refuses every SSH login"));
}

/// Live round 1 gap (c): the last approved entry expiring at strict left it in sshd's files.
#[test]
fn the_last_approved_entry_expiring_takes_it_out_of_sshd_s_files() {
    let (fake, mut access, mut state) = (Fake::default(), Access::default(), State::default());
    *fake.keys.lock().unwrap() = format!("{LAPTOP}\n");
    let expiring = AccessPlan { level: "strict".into(), approved: vec![Approved { fingerprint: LAPTOP_FP.into(), kind: "key".into(), expires_at: 1010, ..Default::default() }], ..Default::default() };
    access.take_plan(expiring, FreezePlan::default());
    cycle(&fake, &mut access, &mut state, 1000);
    assert!(fake.applied.lock().unwrap()[0].as_ref().unwrap().authorized["ops"].contains("blackbox-approved"));
    access.due = true;
    cycle(&fake, &mut access, &mut state, 1011);
    let last = fake.applied.lock().unwrap().last().cloned().flatten().expect("rewritten, not left as it was");
    assert!(last.is_empty(), "the expired key is no longer in sshd's files");
}

/// Live round 1 gap (d): "in effect" came from `sshd -T` (the files), never from the running sshd.
#[test]
fn files_the_running_sshd_never_read_are_not_in_effect_and_are_given_again() {
    let (fake, mut access, mut state) = (Fake::default(), Access::default(), State::default());
    *fake.keys.lock().unwrap() = format!("{LAPTOP}\n");
    access.take_plan(approved("strict"), FreezePlan::default());
    cycle(&fake, &mut access, &mut state, 1000);
    assert_eq!(fake.applied.lock().unwrap().len(), 1);
    *fake.sshd_stale.lock().unwrap() = true;   // e.g. sshd restarted by hand from an old copy, or the reload never arrived
    access.due = true;
    cycle(&fake, &mut access, &mut state, 1001);
    assert_eq!(fake.applied.lock().unwrap().len(), 2, "written and reloaded again");
    assert_eq!(access.report(&fake, &state)["control"]["in_effect"], true);
}

/// Live round 1: a helper restart while frozen ended the person's approved session, judged
/// against the empty plan the helper starts with before it has read the dashboard's.
#[test]
fn before_the_first_plan_only_the_freeze_is_kept_nothing_is_judged_or_rewritten() {
    let (fake, mut access, mut state) = (Fake::default(), Access::default(), State::default());
    *fake.keys.lock().unwrap() = format!("{LAPTOP}\n");
    *fake.sessions.lock().unwrap() = vec![
        SessionSeen { id: "c".into(), pid: 9, user: "ops".into(), method: "publickey".into(), fingerprint: LAPTOP_FP.into(), ..Default::default() }];
    access.take_plan(approved("strict"), full_request());
    cycle(&fake, &mut access, &mut state, 1000);
    assert!(state.freeze.is_some() && fake.ended.lock().unwrap().is_empty());
    let written = fake.applied.lock().unwrap().len();
    let mut restarted = Access::default();   // the helper restarted: State is durable, Access is not
    *fake.firewall_loaded.lock().unwrap() = false;   // and the freeze table went missing meanwhile
    cycle(&fake, &mut restarted, &mut state, 1100);
    assert!(fake.ended.lock().unwrap().is_empty(), "no session is judged against the empty start-up plan");
    assert_eq!(fake.applied.lock().unwrap().len(), written, "sshd is not rewritten from it either");
    assert!(restarted.freeze_in_effect, "the freeze firewall is still kept");
    restarted.take_plan(approved("strict"), full_request());
    cycle(&fake, &mut restarted, &mut state, 1101);
    assert!(fake.ended.lock().unwrap().is_empty(), "the approved session stays once the plan is read");
}

/// Live round 1: on a machine whose logs could not show sshd's reload, "not in effect" made the
/// helper rewrite and reload sshd every cycle. It gives control again once, then reports why.
#[test]
fn control_never_shown_read_is_given_again_once_then_reported_not_reloaded_every_cycle() {
    let fake = Fake { sshd_never_reads: true, ..Default::default() };
    let (mut access, mut state) = (Access::default(), State::default());
    *fake.keys.lock().unwrap() = format!("{LAPTOP}\n");
    access.take_plan(approved("strict"), FreezePlan::default());
    for now in [1000, 1001, 1002, 1003, 1004] {
        access.due = true;
        cycle(&fake, &mut access, &mut state, now);
    }
    assert_eq!(fake.applied.lock().unwrap().len(), 2, "written, then given again once — not every cycle");
    let report = access.report(&fake, &state);
    assert_eq!(report["control"]["in_effect"], false);
    assert_eq!(report["control"]["error"], NOT_RELOADED);
}

/// BB-019 (live round 4, item 3): a Match block planted in sshd_config kept control out of force, and
/// the report blamed a reload that had happened. The report names the reason sshd gave.
#[test]
fn control_kept_out_of_force_by_a_match_block_says_so_and_never_blames_a_reload() {
    let why = "a Match block in sshd's files reopens what Blackbox closes (sshd_config: passwordauthentication)";
    let fake = Fake { sshd_never_reads: true, stale_why: why, ..Default::default() };
    let (mut access, mut state) = (Access::default(), State::default());
    *fake.keys.lock().unwrap() = format!("{LAPTOP}\n");
    access.take_plan(approved("strict"), FreezePlan::default());
    for now in [1000, 1001] {
        access.due = true;
        cycle(&fake, &mut access, &mut state, now);
    }
    let error = access.report(&fake, &state)["control"]["error"].as_str().unwrap().to_string();
    assert_eq!(error, why);
    assert!(!error.contains("reload"), "no reload is blamed: {error}");
}

/// BB-019 (live round 4, item 7): the lockout guard refused a Strict that wrote nothing anyone could
/// use, and nobody but the machine knew. The refusal is an event, once while its reason holds.
#[test]
fn a_refused_tightening_is_an_event_once_per_reason() {
    let (fake, mut access, mut state) = (Fake::default(), Access::default(), State::default());
    access.take_plan(AccessPlan { level: "strict".into(), ..Default::default() }, FreezePlan::default());
    for now in [1000, 1001, 1002] {
        access.due = true;
        cycle(&fake, &mut access, &mut state, now);
    }
    let refused: Vec<_> = access.events.iter().filter(|event| event["kind"] == "ssh_control_refused").collect();
    assert_eq!(refused.len(), 1, "said once, not every cycle: {:?}", access.events);
    assert!(refused[0]["what"].as_str().unwrap().contains("nobody could log in"));
    assert_eq!(refused[0]["level"], "strict");
    assert!(fake.applied.lock().unwrap().is_empty(), "sshd stays as it was");
    *fake.keys.lock().unwrap() = format!("{LAPTOP}\n");
    access.take_plan(approved("strict"), FreezePlan::default());
    cycle(&fake, &mut access, &mut state, 1003);
    access.take_plan(approved("flag"), FreezePlan::default());   // back to flag: sshd let go
    cycle(&fake, &mut access, &mut state, 1004);
    access.take_plan(AccessPlan { level: "strict".into(), ..Default::default() }, FreezePlan::default());
    cycle(&fake, &mut access, &mut state, 1005);
    assert_eq!(kinds(&access).iter().filter(|kind| *kind == "ssh_control_refused").count(), 2, "refused again after it held: said again");
}

const OTHER_FP: &str = "SHA256:NQHDJuCxt9icvkF7hlMInR0fq9kTgwqVINS9BPmo1LE";
const PLUGIN_LOCKOUT: &str = "SSH access can not be strict or maximum with no approved key or certificate authority: nobody could log in. Approve at least one first.";

fn keys_at_strict(fingerprints: &[&str], revoked: &[&str]) -> AccessPlan {
    AccessPlan { level: "strict".into(), revoked: revoked.iter().map(|fp| fp.to_string()).collect(),
                 approved: fingerprints.iter().map(|fp| Approved { fingerprint: fp.to_string(), kind: "key".into(), ..Default::default() }).collect(),
                 ..Default::default() }
}

/// BB-024 (live round 5, F1): with sshd already held, an organisation's Strict that approved nothing a
/// person could use was APPLIED — the operator's key left sshd's files and nobody could log in, with no
/// word to anyone. A held sshd refuses that tightening as a fresh one does (the same sentence, one
/// `ssh_control_refused`, not in effect) and keeps what it was given, while the plan's revocations
/// still take effect: a revocation is never held back.
#[test]
fn a_held_sshd_refuses_a_tightening_nobody_could_log_in_under_but_still_takes_its_revocations() {
    let (fake, mut access, mut state) = (Fake::default(), Access::default(), State::default());
    *fake.keys.lock().unwrap() = format!("{LAPTOP}\n{OTHER}\n");
    access.take_plan(keys_at_strict(&[LAPTOP_FP, OTHER_FP], &[]), FreezePlan::default());
    cycle(&fake, &mut access, &mut state, 1000);
    assert!(state.sshd_written.is_some(), "sshd is held");
    let lockout = AccessPlan { refused: Some(PLUGIN_LOCKOUT.into()), ..keys_at_strict(&[], &[OTHER_FP]) };
    for now in [1001, 1002, 1003] {
        access.take_plan(lockout.clone(), FreezePlan::default());
        access.due = true;
        cycle(&fake, &mut access, &mut state, now);
    }
    let given = fake.applied.lock().unwrap().last().cloned().flatten().expect("sshd keeps Blackbox's files");
    let laptop_key = LAPTOP.split_whitespace().nth(1).unwrap();
    let other_key = OTHER.split_whitespace().nth(1).unwrap();
    assert!(given.authorized["ops"].contains(laptop_key), "the person can still log in: {given:?}");
    assert!(!given.authorized["ops"].contains(other_key), "the revoked key is out of sshd's files");
    assert_eq!(given.revoked, [OTHER_FP], "and refused by sshd");
    let refused: Vec<_> = access.events.iter().filter(|event| event["kind"] == "ssh_control_refused").collect();
    assert_eq!(refused.len(), 1, "said once: {:?}", access.events);
    assert_eq!(refused[0]["what"], PLUGIN_LOCKOUT, "the same sentence as a fresh refusal");
    let report = access.report(&fake, &state);
    assert_eq!((report["control"]["in_effect"].clone(), report["control"]["error"].clone()), (json!(false), json!(PLUGIN_LOCKOUT)));
}

/// BB-024's other side: when a REVOCATION (or an expiry) takes the last way in, it is applied, even
/// though nobody can then log in — never held back by the lockout guard.
#[test]
fn a_held_sshd_takes_a_revocation_of_its_last_key_even_when_nobody_is_left() {
    for last in [keys_at_strict(&[LAPTOP_FP], &[LAPTOP_FP]), keys_at_strict(&[], &[LAPTOP_FP])] {
        let (fake, mut access, mut state) = (Fake::default(), Access::default(), State::default());
        *fake.keys.lock().unwrap() = format!("{LAPTOP}\n");
        access.take_plan(keys_at_strict(&[LAPTOP_FP], &[]), FreezePlan::default());
        cycle(&fake, &mut access, &mut state, 1000);
        access.take_plan(AccessPlan { refused: Some(PLUGIN_LOCKOUT.into()), ..last }, FreezePlan::default());
        cycle(&fake, &mut access, &mut state, 1001);
        let given = fake.applied.lock().unwrap().last().cloned().flatten().expect("rewritten");
        assert!(!given.lets_someone_in() && given.revoked == [LAPTOP_FP], "the revoked key is out: {given:?}");
        assert!(!kinds(&access).contains(&"ssh_control_refused".to_string()), "a revocation is not a refused tightening");
    }
}

/// Live round 3 (2026-12-10): a key planted at strict was judged 10 s late, because the whole look
/// ran only every ACCESS_EVERY. A changed SSH mark makes the very next cycle look.
#[test]
fn a_key_planted_between_looks_is_judged_at_the_next_tick_not_at_the_next_full_look() {
    let (fake, mut access, mut state) = (Fake::default(), Access::default(), State::default());
    *fake.keys.lock().unwrap() = format!("{LAPTOP}\n");
    *fake.mark.lock().unwrap() = Some(1);
    access.take_plan(approved("strict"), FreezePlan::default());
    cycle(&fake, &mut access, &mut state, 1000);
    let first = access.events.len();
    cycle(&fake, &mut access, &mut state, 1001);
    assert_eq!(access.events.len(), first, "nothing changed: the full look keeps its own pace");

    *fake.keys.lock().unwrap() = format!("{LAPTOP}\n{OTHER}\n");
    *fake.mark.lock().unwrap() = Some(2);
    cycle(&fake, &mut access, &mut state, 1002);
    assert!(kinds(&access).contains(&"ssh_unapproved_key".to_string()), "the planted key is judged at once: {:?}", kinds(&access));
}

/// Live round 3: at maximum an unapproved login must freeze the machine within a tick of the login,
/// not up to ACCESS_EVERY later.
#[test]
fn an_unapproved_login_at_maximum_freezes_at_the_next_tick() {
    let (fake, mut access, mut state) = (Fake::default(), Access::default(), State::default());
    *fake.keys.lock().unwrap() = format!("{LAPTOP}\n");
    *fake.mark.lock().unwrap() = Some(1);
    let auto = FreezePlan { auto: AutoFreeze { level: "trusted".into(), ..Default::default() }, ..Default::default() };
    access.take_plan(approved("maximum"), auto);
    cycle(&fake, &mut access, &mut state, 1000);
    assert!(state.freeze.is_none());
    *fake.sessions.lock().unwrap() = vec![SessionSeen { id: "x".into(), pid: 41, user: "ops".into(), method: "publickey".into(),
                                                         fingerprint: "SHA256:intruder".into(), remote_ip: "198.51.100.7".into(), ..Default::default() }];
    *fake.mark.lock().unwrap() = Some(3);
    cycle(&fake, &mut access, &mut state, 1001);
    let record = state.freeze.as_ref().expect("frozen one tick after the login");
    assert_eq!(record.trigger, judge::UNAPPROVED_SESSION);
    assert!(fake.ended.lock().unwrap().contains(&41), "and the intruder's session is ended");
}

/// Live round 3: the freeze ended the intruder's session before its report was collected, so the
/// report and the organisation read "unapproved session" and could not name it. The freeze keeps who.
#[test]
fn an_automatic_freeze_names_the_session_it_ended() {
    let (fake, mut access, mut state) = (Fake::default(), Access::default(), State::default());
    *fake.keys.lock().unwrap() = format!("{LAPTOP}\n");
    let auto = FreezePlan { auto: AutoFreeze { level: "trusted".into(), ..Default::default() }, ..Default::default() };
    access.take_plan(approved("maximum"), auto);
    *fake.sessions.lock().unwrap() = vec![SessionSeen { id: "x".into(), pid: 41, user: "ops".into(), method: "publickey".into(),
                                                         fingerprint: "SHA256:intruder".into(), remote_ip: "198.51.100.7".into(), ..Default::default() }];
    cycle(&fake, &mut access, &mut state, 1000);
    let reason = &state.freeze.as_ref().expect("frozen").reason;
    assert_eq!(reason, "automatic: unapproved session: ops from 198.51.100.7 by publickey, key SHA256:intruder");
}

/// Review round 3 (E8): a connection opened from the SSH port while frozen is reported once per
/// new attempt as `freeze_tampered`.
#[test]
fn a_connection_refused_from_the_ssh_port_while_frozen_is_reported() {
    let (fake, mut access, mut state) = (Fake::default(), Access::default(), State::default());
    *fake.keys.lock().unwrap() = format!("{LAPTOP}\n");
    access.take_plan(approved("strict"), full_request());
    cycle(&fake, &mut access, &mut state, 1000);
    access.events.clear();
    cycle(&fake, &mut access, &mut state, 1001);
    assert!(!kinds(&access).contains(&"freeze_tampered".to_string()), "nothing counted, nothing said");
    *fake.covert.lock().unwrap() = 2;
    cycle(&fake, &mut access, &mut state, 1002);
    cycle(&fake, &mut access, &mut state, 1003);
    let tampered: Vec<_> = access.events.iter().filter(|event| event["kind"] == "freeze_tampered").collect();
    assert_eq!(tampered.len(), 1, "once for the attempts counted, not every cycle");
    assert!(tampered[0]["what"].as_str().unwrap().contains("SSH port"));
}

/// Review round 3 (E3/K1): on a machine root pinned to an organisation, the person's plan can not
/// drop its rules, start a freeze in its name, or keep a trusted freeze when it orders a full one.
mod pinned {
    use super::*;
    use crate::ssh_access::organisation::{order_message, Anchor, STATEMENT_PREFIX};
    use crate::ssh_access::plan::OrganisationPart;
    use ed25519_dalek::{Signer, SigningKey};

    const KEY: &str = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8";

    fn sign(message: &[u8]) -> String {
        hex::encode(SigningKey::from_bytes(&std::array::from_fn(|i| i as u8)).sign(message).to_bytes())
    }

    fn pinned_access() -> Access {
        let mut access = Access { anchor: Some(Anchor { public_key: KEY.into(), machine_id: "m-1".into() }), ..Default::default() };
        let text = serde_json::json!({"machine_id": "m-1", "issued_at": 1, "level": "strict", "local_entries_allowed": false,
            "approved": [{"fingerprint": LAPTOP_FP, "kind": "key", "public_key": LAPTOP.rsplit_once(' ').unwrap().0, "users": ["ops"]}],
            "auto": {"level": "full"}}).to_string();
        access.take_organisation(OrganisationPart { signature_hex: sign(&[STATEMENT_PREFIX, text.as_bytes()].concat()), statement: text });
        access
    }

    /// BB-019 (live round 4, item 4): the person rewrote the statement the plan carries (its signature
    /// kept). The helper kept the one it held, but nobody was told.
    #[test]
    fn a_tampered_statement_is_refused_said_once_and_the_one_held_stays() {
        let (fake, mut state) = (Fake::default(), State::default());
        let mut access = pinned_access();
        access.take_plan(AccessPlan { level: "flag".into(), ..Default::default() }, FreezePlan::default());
        cycle(&fake, &mut access, &mut state, 1000);
        assert!(!kinds(&access).contains(&"organisation_statement_refused".to_string()), "a good statement is no event");
        let mut tampered = access.organisation.clone();
        tampered.statement = tampered.statement.replace("\"strict\"", "\"flag\"");
        access.take_organisation(tampered);
        for now in [1001, 1002, 1003] {
            cycle(&fake, &mut access, &mut state, now);
        }
        let refused: Vec<_> = access.events.iter().filter(|event| event["kind"] == "organisation_statement_refused").collect();
        assert_eq!(refused.len(), 1, "once while the same copy is offered: {:?}", access.events);
        assert!(refused[0]["what"].as_str().unwrap().contains("not signed by the pinned organisation key"));
        assert_eq!(access.plan.level, "strict", "the statement held still rules");
        let report = access.report(&fake, &state);
        assert!(report["organisation"]["error"].as_str().unwrap().contains("not signed"));
    }

    #[test]
    fn the_organisation_s_level_holds_whatever_the_person_s_plan_says() {
        let (fake, mut state) = (Fake::default(), State::default());
        let mut access = pinned_access();
        access.take_plan(AccessPlan { level: "flag".into(), ..Default::default() }, FreezePlan::default());
        cycle(&fake, &mut access, &mut state, 1000);
        let applied = fake.applied.lock().unwrap().last().cloned().flatten().expect("sshd controlled at the organisation's level");
        assert!(applied.authorized["ops"].contains(LAPTOP.rsplit_once(' ').unwrap().0));
        assert_eq!(access.plan.level, "strict");
        let report = access.report(&fake, &state);
        assert_eq!((report["level"].as_str(), report["organisation"]["pinned"].as_bool()), (Some("strict"), Some(true)));
    }

    #[test]
    fn a_freeze_in_the_organisation_s_name_needs_its_order_and_raises_a_trusted_one() {
        let (fake, mut state) = (Fake::default(), State::default());
        let mut access = pinned_access();
        access.take_plan(approved("flag"), full_request());
        cycle(&fake, &mut access, &mut state, 1000);
        assert!(state.freeze.is_none(), "the plan alone can not freeze in the organisation's name");
        let trusted = FreezeRequest { freeze_id: "22".repeat(16), level: "trusted".into(), by: "local".into(), ..Default::default() };
        access.take_plan(approved("flag"), FreezePlan { request: Some(trusted), ..Default::default() });
        cycle(&fake, &mut access, &mut state, 1001);
        assert_eq!(state.freeze.as_ref().map(|record| record.level.as_str()), Some("trusted"));
        let mut ordered = FreezeRequest { freeze_id: ID.into(), level: "full".into(), by: "organisation".into(), command_id: "cmd-9".into(),
                                          order_expires_at: 2000, ..Default::default() };
        ordered.order_signature = sign(&order_message("m-1", &ordered));
        access.take_plan(approved("flag"), FreezePlan { request: Some(ordered), ..Default::default() });
        cycle(&fake, &mut access, &mut state, 1002);
        let held = state.freeze.clone().unwrap();
        assert_eq!((held.level.as_str(), held.freeze_id.as_str(), held.release_public_key.as_str()), ("full", "22".repeat(16).as_str(), KEY));
        assert!(kinds(&access).contains(&"freeze_upgraded".to_string()));
        let report = access.report(&fake, &state);
        assert!(report["answered"].as_array().unwrap().iter().any(|id| id.as_str() == Some(ID)),
                "the order's request is answered, so the person's side stops carrying it (live round 4)");
        access.take_plan(approved("flag"), FreezePlan { unfreeze: unfreeze("cccccccccccccccc", "local", ""), ..Default::default() });
        cycle(&fake, &mut access, &mut state, 1003);
        assert!(state.freeze.is_some(), "the person can no longer lift it");
    }
}

/// Review finding (High, against FIX-0703): a refused tightening keeps what sshd holds, and that kept
/// control carried no expiry. A key the new plan no longer names, approved until a time that has since
/// passed, kept logging in for as long as the tightening stayed refused: an expired key must stop
/// working, held or not.
#[test]
fn a_kept_control_still_drops_a_key_once_its_approval_expires() {
    let (fake, mut access, mut state) = (Fake::default(), Access::default(), State::default());
    *fake.keys.lock().unwrap() = format!("{LAPTOP}\n{OTHER}\n");
    let mut first = keys_at_strict(&[LAPTOP_FP, OTHER_FP], &[]);
    first.approved[1].expires_at = 2000;   // OTHER is approved until 2000, LAPTOP for good
    access.take_plan(first, FreezePlan::default());
    cycle(&fake, &mut access, &mut state, 1000);
    let lockout = AccessPlan { refused: Some(PLUGIN_LOCKOUT.into()), ..keys_at_strict(&[], &[]) };
    access.take_plan(lockout, FreezePlan::default());
    cycle(&fake, &mut access, &mut state, 1001);
    let other_key = OTHER.split_whitespace().nth(1).unwrap();
    let laptop_key = LAPTOP.split_whitespace().nth(1).unwrap();
    let kept = fake.applied.lock().unwrap().last().cloned().flatten().expect("sshd keeps Blackbox's files");
    assert!(kept.authorized["ops"].contains(other_key), "before its expiry the kept key still works");
    access.due = true;
    cycle(&fake, &mut access, &mut state, 2001);
    let given = fake.applied.lock().unwrap().last().cloned().flatten().expect("rewritten");
    assert!(!given.authorized["ops"].contains(other_key), "the expired key is out of sshd's files: {given:?}");
    assert!(given.authorized["ops"].contains(laptop_key), "the key approved for good is still kept (the tightening stays refused)");
    assert!(!access.in_effect, "the refused tightening is still not in effect");
}

/// Review finding (Medium): "only time took the last way in" was judged on the plan with every expiry
/// lifted, so a tightening whose only entry had ALREADY expired when it arrived (sshd never held it)
/// read as an expiry and was applied: sshd closed to everyone, no refusal said. Only a way in sshd
/// actually held can have been taken by time.
#[test]
fn an_entry_already_expired_that_sshd_never_held_does_not_pass_the_lockout_guard() {
    let (fake, mut access, mut state) = (Fake::default(), Access::default(), State::default());
    *fake.keys.lock().unwrap() = format!("{LAPTOP}\n{OTHER}\n");
    access.take_plan(keys_at_strict(&[LAPTOP_FP], &[]), FreezePlan::default());
    cycle(&fake, &mut access, &mut state, 1000);
    let mut stale = AccessPlan { refused: Some(PLUGIN_LOCKOUT.into()), ..keys_at_strict(&[OTHER_FP], &[]) };
    stale.approved[0].expires_at = 500;   // expired before this plan arrived; sshd never held OTHER
    access.take_plan(stale, FreezePlan::default());
    cycle(&fake, &mut access, &mut state, 1001);
    let given = fake.applied.lock().unwrap().last().cloned().flatten().expect("sshd keeps Blackbox's files");
    assert!(given.authorized["ops"].contains(LAPTOP.split_whitespace().nth(1).unwrap()), "the person can still log in: {given:?}");
    let refused: Vec<_> = access.events.iter().filter(|event| event["kind"] == "ssh_control_refused").collect();
    assert_eq!(refused.len(), 1, "the tightening is refused and said: {:?}", access.events);
}

/// The other side of the finding above: a way in sshd DID hold that expires is still applied, even
/// when the plan that lets it expire also changed its sources (the line's text differs; its key not).
#[test]
fn a_held_key_that_expires_is_applied_even_when_its_sources_changed_too() {
    let (fake, mut access, mut state) = (Fake::default(), Access::default(), State::default());
    *fake.keys.lock().unwrap() = format!("{LAPTOP}\n");
    access.take_plan(keys_at_strict(&[LAPTOP_FP], &[]), FreezePlan::default());
    cycle(&fake, &mut access, &mut state, 1000);
    let mut expired = AccessPlan { refused: Some(PLUGIN_LOCKOUT.into()), ..keys_at_strict(&[LAPTOP_FP], &[]) };
    expired.approved[0].expires_at = 1001;
    expired.approved[0].sources = vec!["203.0.113.0/24".into()];
    access.take_plan(expired, FreezePlan::default());
    cycle(&fake, &mut access, &mut state, 1002);
    let given = fake.applied.lock().unwrap().last().cloned().flatten().expect("rewritten");
    assert!(!given.lets_someone_in(), "the expired key is out of sshd's files: {given:?}");
    assert!(!kinds(&access).contains(&"ssh_control_refused".to_string()), "an expiry is not a refused tightening");
}

/// LES-226 (review finding, Medium): BB-019 added `ssh_control_refused` and
/// `organisation_statement_refused`, and an older plugin's report check refuses the WHOLE
/// `ssh_access` part on a kind it does not know: one new event lost every other event, the freeze
/// and control state with it. The helper sends a kind only to a plugin that announced reading it
/// (the plan's `event_kinds`); a plugin that announced nothing reads the kinds from before
/// BB-019. A kind held back is logged and counted per kind, never silently lost.
#[test]
fn an_event_kind_the_plugin_does_not_read_is_held_back_logged_and_counted() {
    for (announced, sent) in [(None, false), (Some(super::FIRST_EVENT_KINDS.iter().map(|k| k.to_string()).collect::<Vec<_>>()), false),
                              (Some(vec!["ssh_control_refused".to_string(), "ssh_unapproved_key".to_string()]), true)] {
        let (fake, mut access, mut state) = (Fake::default(), Access::default(), State::default());
        *fake.keys.lock().unwrap() = format!("{LAPTOP}\n");
        let plan = AccessPlan { refused: Some(PLUGIN_LOCKOUT.into()), event_kinds: announced.clone(), ..keys_at_strict(&[], &[]) };
        access.take_plan(plan, FreezePlan::default());
        cycle(&fake, &mut access, &mut state, 1000);
        assert!(kinds(&access).contains(&"ssh_control_refused".to_string()), "the refusal is noted on the helper's side");
        let report = access.report(&fake, &state);
        let reported: Vec<&str> = report["events"].as_array().unwrap().iter().filter_map(|event| event["kind"].as_str()).collect();
        assert_eq!(reported.contains(&"ssh_control_refused"), sent, "{announced:?}: {reported:?}");
        assert_eq!(access.held_back.get("ssh_control_refused").copied().unwrap_or(0), u64::from(!sent), "{announced:?}: counted when held back");
        assert!(reported.iter().all(|kind| super::FIRST_EVENT_KINDS.contains(kind) || announced.as_ref().is_some_and(|a| a.iter().any(|k| k == kind))));
    }
}

/// Review finding (Low): a refused tightening was said again every time sshd's files were rewritten
/// while it stayed refused (a revocation taken, a reload retried): writing cleared the remembered
/// reason, so the same refusal reached the person and the organisation as a new event each time.
/// It is said once per reason until a plan is in force again.
#[test]
fn a_refusal_is_said_once_while_it_stands_however_often_sshd_is_rewritten() {
    let (fake, mut access, mut state) = (Fake::default(), Access::default(), State::default());
    *fake.keys.lock().unwrap() = format!("{LAPTOP}\n{OTHER}\n");
    access.take_plan(keys_at_strict(&[LAPTOP_FP, OTHER_FP], &[]), FreezePlan::default());
    cycle(&fake, &mut access, &mut state, 1000);
    let refused_with = |revoked: &[&str]| AccessPlan { refused: Some(PLUGIN_LOCKOUT.into()), ..keys_at_strict(&[], revoked) };
    access.take_plan(refused_with(&[]), FreezePlan::default());
    cycle(&fake, &mut access, &mut state, 1001);
    let writes = fake.applied.lock().unwrap().len();
    access.take_plan(refused_with(&[OTHER_FP]), FreezePlan::default());   // a revocation: sshd is rewritten
    cycle(&fake, &mut access, &mut state, 1002);
    *fake.sshd_stale.lock().unwrap() = true;                              // a reload retried: rewritten again
    access.due = true;
    cycle(&fake, &mut access, &mut state, 1003);
    assert!(fake.applied.lock().unwrap().len() >= writes + 2, "sshd was rewritten while the refusal stood");
    let said = kinds(&access).iter().filter(|kind| *kind == "ssh_control_refused").count();
    assert_eq!(said, 1, "said once: {:?}", access.events);
    // once a plan is in force again, a new refusal is news
    access.take_plan(keys_at_strict(&[LAPTOP_FP], &[]), FreezePlan::default());
    cycle(&fake, &mut access, &mut state, 1004);
    access.take_plan(refused_with(&[]), FreezePlan::default());
    cycle(&fake, &mut access, &mut state, 1005);
    assert_eq!(kinds(&access).iter().filter(|kind| *kind == "ssh_control_refused").count(), 2, "{:?}", access.events);
}

/// BB-235: a removal that took nothing out was reported as done.
#[test]
fn a_removal_that_took_no_line_out_is_said_as_a_failure() {
    assert!(removal_said(Ok(0)).starts_with("could not be removed: "));
    assert!(removal_said(Err("Read-only file system".into())).starts_with("could not be removed: Read-only"));
    assert_eq!(removal_said(Ok(1)), "removed 1 line(s) at the person's request");
}
