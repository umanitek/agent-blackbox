//! The system watch on Linux: exposure, persistence, the run-later places, tampering and posture
//! (the phase-A readers in [`super::observe`]), and the DNS tamper guard — the same loop, plan and
//! report as macOS's (the talk with the plugin is every OS's: `platform/system_watch/plan.rs`):
//!
//! * every `PLAN_EVERY`: the small plan (watch, the DNS tamper guard, a fresh posture look);
//! * every `TICK` while watching: listeners (exposure) — then on their own cadence persistence
//!   and the run-later places (5 s), tampering (5 s) and posture (60 s);
//! * a report at once when an event happened, else every `REPORT_EVERY`.
//!
//! Posture fixes are report-only on Linux for now (design decision F8): the plan's
//! `posture_fixes` are read and none is applied, so the report's `fixes` stays empty. The DNS
//! tamper guard (opt-in) re-asserts DNS Shield when someone points the system's DNS elsewhere
//! while it is on (`enforce::dns::drifted` → the same `point` that switched it on); the servers
//! saved when DNS Shield was switched on stay the ones restored later.

use std::collections::BTreeSet;
use std::path::Path;
use std::thread;
use std::time::Instant;

use serde_json::{json, Value};

use super::enforce::dns;
use super::observe::{exposure, home_looks, journal_drops, persistence, posture, run_later, tamper};
use super::sockets::Reader;
use crate::platform::system_watch::plan::{cap_events, keep_undelivered, dns_active, due, now, Client, SystemPlan, PLAN_EVERY, REPORT_EVERY, RUN_LATER_CAP, TICK};
pub use crate::platform::system_watch::plan::STACK_BYTES;

/// Everything the loop remembers between ticks.
#[derive(Default)]
struct Watchers {
    exposure: exposure::Exposure,
    persistence: crate::platform::system_watch::items::Persistence,
    run_later: crate::platform::system_watch::items::Persistence,
    tamper: crate::platform::system_watch::tamper::Tamper,
    home_looks: home_looks::HomeLooks,
    home_listing: home_looks::Listing,
    posture: Value,
    last_posture: Option<Instant>,
    last_folders: Option<Instant>,
    last_tamper: Option<Instant>,
    posture_refresh: u64,
    events: Vec<Value>,
}

/// Whether the tamper guard points DNS at the shield again: it is on, guarded, known not to be in effect
/// (resolvectl not answering is "could not tell": nothing is done), and can work here. WHY
/// *refusal* is asked: else each look restarts systemd-resolved for nothing; the daemon puts DNS back and says why.
fn must_reassert(guard: bool, active: bool, view: &dns::DnsView, refusal: impl FnOnce() -> Option<String>) -> bool {
    guard && active && dns::in_effect(view) == Some(false) && refusal().is_none()
}

/// The tamper guard's answer: DNS Shield re-asserted (or why not) when it is on, guarded and drifted.
pub fn guard_dns(guard: bool, active: bool, view: &dns::DnsView, at: u64) -> Option<Value> {
    if !must_reassert(guard, active, view, || dns::refusal(view)) {
        return None;
    }
    let (actions, _saved) = dns::point(view, &crate::platform::SavedDns::new());   // the original servers stay the ones saved at switch-on
    let errors = dns::run(&actions);
    Some(if errors.is_empty() { json!({"kind": "dns-restored", "ts": at, "was": tamper::dns_servers()}) }
         else { json!({"kind": "dns-restore-failed", "ts": at, "error": errors.join("; ").chars().take(300).collect::<String>()}) })
}

impl Watchers {
    fn tick(&mut self, reader: &mut Reader, plan: &SystemPlan) -> bool {
        let at = now();
        let found = exposure::listeners(&reader.sockets(), &exposure::program_of);
        let ports: BTreeSet<u16> = found.iter().filter(|l| l.protocol.starts_with("tcp")).map(|l| l.port).collect();
        let mut happened = self.exposure.tick(found, at);
        if due(self.last_folders, persistence::FOLDERS_EVERY) {
            self.last_folders = Some(Instant::now());
            // Listed off the main thread too: an automounted /home can hang a listing (review).
            let homes = self.home_listing.homes(home_looks::LOOK_DEADLINE, persistence::homes);
            // The system's own places here; each home on a thread of its own with a deadline, so a
            // home whose read never answers (a FUSE mount) stalls nothing (home_looks).
            let known = self.persistence.known();
            let mut startup = persistence::file_items(&[], &known);
            let mut later = run_later::items(&[]);
            let look = self.home_looks.look(&homes, home_looks::LOOK_DEADLINE, move |home: &str| {
                let one = [home.to_string()];
                (home_looks::under(home, persistence::file_items(&one, &known)), home_looks::under(home, run_later::items(&one)))
            });
            startup.extend(look.persistence);
            later.extend(look.run_later);
            happened |= self.persistence.update(persistence::KINDS, startup, at);
            happened |= self.run_later.update_capped(run_later::KINDS, later, at, RUN_LATER_CAP);
            if plan.reads(home_looks::KIND) && !look.timed_out.is_empty() {
                let passwd = crate::safe_read::read_regular(Path::new("/etc/passwd"), 4 << 20).unwrap_or_default();
                self.events.extend(home_looks::events(&look.timed_out, &home_looks::passwd_uids(&String::from_utf8_lossy(&passwd)), at));
                happened = true;
            }
            self.persistence.baseline_done();
            self.run_later.baseline_done();
        }
        if due(self.last_tamper, tamper::TAMPER_EVERY) {
            self.last_tamper = Some(Instant::now());
            happened |= self.tamper.tick(tamper::look(), at);
            if let Some(event) = guard_dns(plan.tamper_guard, dns_active(Path::new(super::HOME)), &dns::read_view(), at) {
                self.events.push(event);
                happened = true;
            }
        }
        if plan.posture_refresh != self.posture_refresh || due(self.last_posture, posture::POSTURE_EVERY) {
            self.posture_refresh = plan.posture_refresh;
            self.last_posture = Some(Instant::now());
            self.posture = posture::look(&ports);
            happened = true;
        }
        happened
    }

    fn report(&mut self) -> Value {
        let mut events = std::mem::take(&mut self.events);
        events.extend(self.exposure.take_events());
        events.extend(self.persistence.take_events());
        events.extend(self.tamper.take_events());
        events.extend(self.run_later.take_events());
        self.events = cap_events(&mut events);
        json!({"watching": true, "at": now(), "exposure": self.exposure.snapshot(), "persistence": self.persistence.snapshot(),
               "tamper": self.tamper.snapshot(), "posture": self.posture, "fixes": [], "events": events})
    }
}

/// The user managers' environment kept clean ([`super::enforce::user_environment`]): the helper's
/// own protection, in force WHEREVER the helper is installed — never gated on the watch plan
/// (round 8 cce30e, the LES-225 pattern: it ran only while the plan said `watch`, which needs
/// Network Shield on, SSH control or a freeze, so with the install's default it did nothing).
#[derive(Default)]
struct Restorer {
    last: Option<Instant>,
    environment: super::enforce::user_environment::UserEnvironment,
}

impl Restorer {
    /// The restorer's events when its [`super::enforce::user_environment::EVERY`] is due.
    fn tick(&mut self, at: u64) -> Vec<Value> {
        if !due(self.last, super::enforce::user_environment::EVERY) {
            return Vec::new();
        }
        self.last = Some(Instant::now());
        self.environment.look(at)
    }
}

/// What one pass of the loop runs for *plan*: (the restorer, the rest of the watch). The restorer
/// as `user_environment` says (on unless the plugin says otherwise); the watch as `watch` says.
fn cycle_parts(plan: &SystemPlan) -> (bool, bool) {
    (plan.user_environment, plan.watch)
}

/// The report of a pass while the watch is off: only events (the plugin keeps no snapshot from it).
fn quiet_report(events: Vec<Value>) -> Value {
    json!({"watching": false, "at": now(), "events": events})
}

/// Starts the watchers afresh (the watch was switched off) and carries every event they still held
/// (a report not yet delivered, a journald drop) into *quiet*, the not-watching report's queue.
/// WHY (review residual, LES-226): the reset discarded them, so a drop report that had not reached
/// the plugin when Network Shield went off was lost without a trace.
/// The home looks and the homes' listing are kept too (verifier on 74b260b5f7): started afresh, a
/// home still stuck was looked at again on a new thread and named again at every switch-on.
fn reset_keeping_events(watchers: &mut Watchers, quiet: &mut Vec<Value>) {
    quiet.append(&mut watchers.events);
    let (looks, listing) = (std::mem::take(&mut watchers.home_looks), std::mem::take(&mut watchers.home_listing));
    *watchers = Watchers::default();
    (watchers.home_looks, watchers.home_listing) = (looks, listing);
}

/// The event kinds added after the first ones (sent only to a plugin that announced it reads them).
const ANNOUNCED_KINDS: [&str; 2] = [journal_drops::KIND, home_looks::KIND];

/// Drops from *events* every one of an [`ANNOUNCED_KINDS`] kind the plugin's *plan* does not read, and
/// logs how many of each (LES-226: dropped at the source, never on the line, never silently). WHY at
/// the send (verifier on 74b260b5f7): the kinds were checked only when an event was made, so an event
/// kept for resending reached a plugin that no longer announced it; that plugin refuses the WHOLE
/// report, and every report after it, while the event stays first in the queue.
fn drop_unannounced(events: &mut Vec<Value>, plan: &SystemPlan) {
    for kind in ANNOUNCED_KINDS {
        if plan.reads(kind) {
            continue;
        }
        let before = events.len();
        events.retain(|event| event["kind"] != kind);
        if events.len() < before {
            eprintln!("system watch: {} {kind} event(s) not sent: the plugin does not read that kind", before - events.len());
        }
    }
}

/// The loop (started by the helper; runs until the process ends).
pub fn run() {
    let Ok(link) = crate::link::Link::new(Path::new(super::HOME)) else { return };
    let mut client = Client::new(link);
    let mut reader = Reader::default();
    let mut watchers = Watchers::default();
    let mut restorer = Restorer::default();
    let mut quiet_events: Vec<Value> = Vec::new();
    let mut plan = SystemPlan::default();
    let mut drops = journal_drops::JournalDrops::default();
    let (mut last_plan, mut last_report, mut last_drops): (Option<Instant>, Option<Instant>, Option<Instant>) = (None, None, None);
    loop {
        if due(last_plan, PLAN_EVERY) {
            last_plan = Some(Instant::now());
            // An unreachable plugin keeps the last plan; only an explicit "watch": false turns it off.
            if let Some(fresh) = client.plan() { plan = fresh; }
        }
        let (restoring, watching) = cycle_parts(&plan);
        // What runs whatever the watch plan says: the user managers' environment (round 8 cce30e)
        // and journald's drops of a person's messages (a dropped refusal mark matters with every
        // shield), the drops at the tamper pace and only to a plugin that announced them (LES-226).
        let mut own = if restoring { restorer.tick(now()) } else { Vec::new() };
        if plan.reads(journal_drops::KIND) && due(last_drops, tamper::TAMPER_EVERY) {
            last_drops = Some(Instant::now());
            own.extend(drops.tick(now()));
        }
        if !watching {
            reset_keeping_events(&mut watchers, &mut quiet_events);
            quiet_events.extend(own);
            drop_unannounced(&mut quiet_events, &plan);
            if !quiet_events.is_empty() {
                let body = quiet_report(std::mem::take(&mut quiet_events));
                if !client.post(&body) {
                    keep_undelivered(&mut quiet_events, &body);
                }
            }
            thread::sleep(PLAN_EVERY);
            continue;
        }
        let happened = !own.is_empty() | watchers.tick(&mut reader, &plan);
        watchers.events.extend(own);
        watchers.events.append(&mut quiet_events);
        if happened || due(last_report, REPORT_EVERY) {
            last_report = Some(Instant::now());
            drop_unannounced(&mut watchers.events, &plan);
            let body = watchers.report();
            if !client.post(&body) {
                keep_undelivered(&mut watchers.events, &body);
            }
        }
        thread::sleep(TICK);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn switching_the_watch_off_carries_the_undelivered_events_into_the_quiet_report() {
        let mut watchers = super::Watchers::default();
        watchers.events.push(serde_json::json!({"kind": "journal-dropped", "ts": 1, "dropped": 9, "uid": 1000}));
        let mut quiet = vec![serde_json::json!({"kind": "user-environment-restored", "ts": 2})];
        super::reset_keeping_events(&mut watchers, &mut quiet);
        assert!(watchers.events.is_empty());
        assert_eq!(quiet.len(), 2, "nothing the watchers held is lost when the watch goes off (LES-226)");
    }

    #[test]
    fn a_kind_the_plugin_does_not_read_is_dropped_at_the_source_and_the_rest_is_sent() {
        let mut events = vec![serde_json::json!({"kind": "journal-dropped", "ts": 1}), serde_json::json!({"kind": "look-timed-out", "ts": 2}),
                              serde_json::json!({"kind": "dns-restored", "ts": 3})];
        let older: super::SystemPlan = serde_json::from_str(r#"{"watch":true,"event_kinds":["look-timed-out"]}"#).unwrap();
        super::drop_unannounced(&mut events, &older);
        let kinds: Vec<_> = events.iter().map(|event| event["kind"].clone()).collect();
        assert_eq!(kinds, [serde_json::json!("look-timed-out"), serde_json::json!("dns-restored")],
                   "an unread kind never poisons the report; first kinds always go");
    }

    use super::*;

    /// Round 8 cce30e (High): the user-environment restorer runs whatever the watch plan says —
    /// with the install's default plan (`watch` false) it did nothing.
    #[test]
    fn the_environment_restorer_runs_whatever_the_watch_plan_says() {
        assert_eq!(cycle_parts(&SystemPlan::default()), (true, false), "the default plan: the restorer alone");
        let old_plugin: SystemPlan = serde_json::from_str(r#"{"watch": false}"#).unwrap();
        assert!(old_plugin.user_environment, "a plugin that does not name it keeps the restorer on");
        let watching = SystemPlan { watch: true, ..SystemPlan::default() };
        assert_eq!(cycle_parts(&watching), (true, true));
        let quiet = quiet_report(vec![json!({"kind": "user-environment-restored"})]);
        assert_eq!(quiet["watching"], json!(false));
        assert_eq!(quiet["events"][0]["kind"], json!("user-environment-restored"));
    }

    #[test]
    fn the_dns_guard_acts_only_when_guarded_on_and_drifted() {
        let view = dns::DnsView::default();
        assert!(guard_dns(false, true, &view, 1).is_none(), "the guard is opt-in");
        assert!(guard_dns(true, false, &view, 1).is_none(), "DNS Shield off: nothing to guard");
    }

    /// Beside settings DNS Shield can not work with, each look restarted systemd-resolved and reported a restoration.
    #[test]
    fn the_dns_guard_leaves_dns_alone_where_dns_shield_can_not_work() {
        let drifted = dns::DnsView::default();
        assert!(must_reassert(true, true, &drifted, || None));
        assert!(!must_reassert(true, true, &drifted, || Some("encrypted DNS only".into())), "the daemon puts DNS back and says why");
    }

    /// resolvectl not answering is "could not tell": read as drifted, each look restarted systemd-resolved.
    #[test]
    fn the_dns_guard_leaves_dns_alone_when_resolvectl_does_not_answer() {
        let unread = dns::DnsView { resolved_running: true, resolved_drop_in: true, links_unread: true, ..Default::default() };
        assert!(!must_reassert(true, true, &unread, || None));
        assert!(must_reassert(true, true, &dns::DnsView { links_unread: false, ..unread }, || None), "read, and Blackbox's server is not in it");
    }
}
