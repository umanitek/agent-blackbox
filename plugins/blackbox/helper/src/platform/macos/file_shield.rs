//! File Shield's real-time watch: what to watch comes from the plugin, each change goes back to it.
//! Runs in its own thread beside the plan / report loop and the system watch, with its own small
//! plan and report so none waits on another:
//!
//! * every [`PLAN_EVERY`]: `GET …/file-shield/api/watch-plan` (signed for this helper's nonce) →
//!   whether to watch and which absolute paths (every protected item and watched folder);
//! * an FSEvents stream over the paths that exist ([`super::observe::file_watch`]), started again
//!   when the set changes;
//! * beside it, the kernel sandbox's refusals for the same paths, read from the system log
//!   ([`super::observe::sandbox_denials`]) — File Shield Layer 2 — reported the same way (`denied`);
//! * each change, batched for [`BATCH`] (FSEvents delivers in bursts), `POST …/file-report`,
//!   signed — so the person sees it within about a second;
//! * a refusal is kept on disk until the plugin took it ([`super::refusals_kept`]), and a time in which none
//!   were read is reported as that ([`super::refusal_reading`]). A file change is not kept: news only now.
//!
//! An unreachable plugin keeps the last plan (a dashboard restart never stops the watch); only an
//! explicit `"watch": false` stops it. The plugin checks every path again and keeps only those
//! inside its current items and folders: the helper reports, the plugin decides.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use serde_json::{json, Value};

use super::observe::file_watch::{Change, Watch};
use super::observe::sandbox_denials::Denials;
use super::refusal_reading::{alive, Reading};
use super::refusals_kept::Kept;

const PLAN_PATH: &str = "/api/shields/file-shield/api/watch-plan";
const REPORT_PATH: &str = "/api/shields/file-shield/api/file-report";
pub const PLAN_EVERY: Duration = Duration::from_secs(2);
/// How long changes are gathered before one report (FSEvents delivers in bursts).
pub const BATCH: Duration = Duration::from_millis(300);
const TIMEOUT: Duration = Duration::from_secs(10);
/// Most paths one plan may name, and most events one report carries (the plugin's own limit).
pub const MAX_PATHS: usize = 256;
pub const MAX_EVENTS: usize = 200;
const MAX_PATH_CHARS: usize = 1024;

/// The small plan this loop follows (off by default: an old plugin or none means off).
#[derive(Debug, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct WatchPlan {
    pub watch: bool,
    pub paths: Vec<String>,
    /// Where the plugin's launchers record each start (`<sandbox>/started`): a refusal is reported
    /// only when it names one of these launches (sandbox_denials::from_blackbox_launch). "" from an
    /// older plugin: no refusal can be tied to a launch, so none is reported.
    pub started: String,
    /// The event kinds the plugin announces it reads beyond the first ones (`created`, `denied` …).
    /// `sandbox_refusal` turns on the live refusal events (G21.1); a plugin that announces nothing
    /// is never sent one (LES-226: never an event kind the receiver does not read).
    pub event_kinds: Vec<String>,
}

/// The event kind of a live sandbox refusal, sent only to a plugin that announced it.
pub const SANDBOX_REFUSAL: &str = "sandbox_refusal";
/// The event kind of how many refusals of one label the stream held back over its budget
/// ({"refused": label, "count": n}), sent only to a plugin that announced it.
pub const SANDBOX_REFUSAL_HELD: &str = "sandbox_refusal_held";

/// Whether *plan* reads the held-back counts.
pub fn held_wanted(plan: &WatchPlan) -> bool {
    plan.event_kinds.iter().any(|kind| kind == SANDBOX_REFUSAL_HELD)
}

/// The held-back *counts* as events for a plugin that reads them; logged per label otherwise (LES-226:
/// never an unannounced kind on the line, and never a silent loss).
pub fn held_events(counts: Vec<(String, u64)>, wanted: bool) -> Vec<Change> {
    if !wanted {
        for (label, count) in &counts {
            eprintln!("blackbox-netd: {count} {label} sandbox refusal(s) held back over the budget: the plugin does not read the count");
        }
        return vec![];
    }
    counts.into_iter().map(|(refused, count)| Change { kind: SANDBOX_REFUSAL_HELD, refused, count, ..Change::default() }).collect()
}

/// Whether *plan* asks for every Blackbox refusal: the kind announced and the launch records known
/// (without them no refusal can be tied to a Blackbox launch, DEC-171).
pub fn refusals_wanted(plan: &WatchPlan) -> bool {
    plan.watch && !plan.started.is_empty() && plan.event_kinds.iter().any(|kind| kind == SANDBOX_REFUSAL)
}

/// The plan's paths this helper may watch: absolute, not the whole disk, no NUL, bounded — and,
/// unless *all*, only those that exist now (FSEvents watches what is there), sorted, no repeats.
pub fn watchable(plan: &WatchPlan, exists: impl Fn(&str) -> bool) -> Vec<String> {
    if !plan.watch {
        return vec![];
    }
    let mut paths: Vec<String> = plan.paths.iter()
        .filter(|p| p.starts_with('/') && p.as_str() != "/" && p.len() <= MAX_PATH_CHARS && !p.contains('\0'))
        .filter(|p| exists(p))
        .take(MAX_PATHS).cloned().collect();
    paths.sort();
    paths.dedup();
    paths
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// One change as the plugin reads it, at the time it was read (*at* when it carries none).
pub fn event(c: &Change, at: u64) -> Value {
    let mut event = json!({"path": c.path, "kind": c.kind, "ts": if c.at > 0 { c.at } else { at }});
    if !c.program.is_empty() {
        event["program"] = json!(c.program);
    }
    if c.pid > 0 {
        event["pid"] = json!(c.pid);
    }
    if !c.refused.is_empty() {
        event["refused"] = json!(c.refused);
    }
    if !c.host.is_empty() {
        event["host"] = json!(c.host);
    }
    if c.count > 0 {
        event["count"] = json!(c.count);
    }
    if c.path.is_empty() {
        event.as_object_mut().map(|fields| fields.remove("path"));   // a refusal that named no path
    }
    event
}

/// One report's body: each change with its time, at most [`MAX_EVENTS`] (the rest wait for the next).
pub fn report(changes: &mut Vec<Change>, at: u64) -> Value {
    let taken: Vec<Change> = changes.drain(..changes.len().min(MAX_EVENTS)).collect();
    json!({"at": at, "events": taken.iter().map(|change| event(change, at)).collect::<Vec<_>>()})
}

/// Whether *change* is a refusal: kept until the plugin takes it ([`super::refusals_kept`]). A file change is
/// news only now.
fn is_refusal(change: &Change) -> bool {
    matches!(change.kind, "denied" | SANDBOX_REFUSAL)
}

/// The running streams, feeding one channel. Each may fail to start alone.
struct Streams {
    _watch: Option<Watch>,
    /// The refusals inside the watched paths, and every other one: None when not wanted.
    denials: Option<Denials>,
    every: Option<Denials>,
    receiver: Receiver<Change>,
}

impl Streams {
    fn start(watching: &[String], started: &str, refusals: bool) -> Option<Streams> {
        let (sender, receiver) = channel();
        let started = PathBuf::from(started);
        let denials = if watching.is_empty() { None } else { Denials::start(watching, started.clone(), sender.clone()) };
        // The live stream leaves to the protected-paths stream exactly what it reads.
        let covered = if denials.is_some() { watching.to_vec() } else { vec![] };
        let every = if refusals { Denials::start_every(started, covered, sender.clone()) } else { None };
        let watch = if watching.is_empty() { None } else { Watch::start(watching, sender) };
        (watch.is_some() || denials.is_some() || every.is_some()).then_some(Streams { _watch: watch, denials, every, receiver })
    }

    /// Whether every wanted reader of refusals still reads the log.
    fn reading(&mut self, watching: bool, refusals: bool) -> bool {
        let reads = |stream: &mut Option<Denials>| stream.as_mut().is_some_and(Denials::reading);
        (!watching || reads(&mut self.denials)) && (!refusals || reads(&mut self.every))
    }
}

/// Takes what *receiver* hands over within one batch: empty when nothing came in [`PLAN_EVERY`].
fn gather(receiver: &Receiver<Change>) -> Vec<Change> {
    let mut gathered: Vec<Change> = match receiver.recv_timeout(PLAN_EVERY) {
        Ok(change) => vec![change],
        Err(RecvTimeoutError::Timeout) => vec![],
        Err(RecvTimeoutError::Disconnected) => {
            std::thread::sleep(PLAN_EVERY);   // every stream ended: they are started again at the next plan
            vec![]
        }
    };
    let started = Instant::now();
    while !gathered.is_empty() && started.elapsed() < BATCH {
        match receiver.recv_timeout(BATCH.saturating_sub(started.elapsed())) {
            Ok(more) => gathered.push(more),
            Err(_) => break,
        }
    }
    gathered
}

/// The loop (started by the helper; runs until the process ends).
pub fn run() {
    follow(Path::new(super::HOME), crate::link::PLUGIN, &AtomicBool::new(false));
}

/// [`run`] with its files in *home* and the plugin at *base*, until *stop* (a test's own).
fn follow(home: &Path, base: &str, stop: &AtomicBool) {
    let Ok(mut link) = crate::link::Link::new(home) else { return };
    let mut kept = Kept::open(home);
    let mut reading = Reading::new(home, super::enforce::pf::boot_time());
    let mut plan = WatchPlan::default();
    let mut watching: Vec<String> = vec![];
    let mut streams: Option<Streams> = None;
    let mut refusals = false;
    let mut last_plan: Option<Instant> = None;
    // Whether refusals were being read when the streams last ran: a stream started after one that ended, or
    // for the first time, has a gap before it; one started again for a changed plan has none.
    let mut was_reading = false;
    let mut planned = false;
    while !stop.load(Ordering::Relaxed) {
        if last_plan.is_none_or(|at| at.elapsed() >= PLAN_EVERY) {
            last_plan = Some(Instant::now());
            let fetched = match link.plan_from::<WatchPlan>(base, PLAN_PATH, "", TIMEOUT) {
                crate::link::Fetched::Plan(fresh) => { plan = fresh; true }
                crate::link::Fetched::Refused(_) => false,
            };
            planned |= fetched;
            let wanted = watchable(&plan, |p| Path::new(p).exists());
            let want_refusals = refusals_wanted(&plan);
            let any = !wanted.is_empty() || want_refusals;
            let ended = streams.as_mut().is_some_and(|streams| !streams.reading(!watching.is_empty(), refusals));
            if ended && was_reading {
                eprintln!("blackbox-netd: the system log's reader of sandbox refusals ended: started again");
                was_reading = false;
            }
            if wanted != watching || want_refusals != refusals || (any && (ended || streams.is_none())) {
                drop(streams.take());   // stops the old streams first
                watching = wanted;
                refusals = want_refusals;
                streams = if any { Streams::start(&watching, &plan.started, refusals) } else { None };
                if any && !was_reading {
                    reading.starts();
                    was_reading = true;
                }
            }
            if fetched && !any {
                reading.off();
                was_reading = false;
            }
            kept.deliver(planned.then_some(plan.event_kinds.as_slice()), now(), |body| link.send_to(base, REPORT_PATH, body, TIMEOUT));
        }
        let Some(running) = &mut streams else {
            std::thread::sleep(PLAN_EVERY);
            continue;
        };
        let began = now();
        // Refusals are kept until the plugin takes them; a file change is news only now.
        let (denied, mut changed): (Vec<Change>, Vec<Change>) = gather(&running.receiver).into_iter().partition(is_refusal);
        kept.keep(denied.iter().map(|change| event(change, now())).collect());
        // What the live stream held back over a label's budget goes out on every pass, even when no
        // new refusal arrived (a flood that stopped still says how much it was).
        if let Some(every) = &running.every {
            kept.keep(held_events(every.held.take(), held_wanted(&plan)).iter().map(|held| event(held, now())).collect());
        }
        if running.reading(!watching.is_empty(), refusals) {
            if let Some(gap) = reading.tick(began, Path::new(&plan.started), alive) {
                eprintln!("blackbox-netd: sandbox refusals were not read for a time: {gap}");
                kept.keep(vec![gap]);
                reading.told();
            }
        }
        kept.deliver(planned.then_some(plan.event_kinds.as_slice()), now(), |body| link.send_to(base, REPORT_PATH, body, TIMEOUT));
        while !changed.is_empty() {
            let waiting = changed.len();
            if !link.post_to(base, REPORT_PATH, &report(&mut changed, now()), TIMEOUT) {
                eprintln!("blackbox-netd: {waiting} file change(s) not delivered: the dashboard is away");
                break;
            }
        }
    }
}

#[cfg(test)]
mod live_tests;
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_or_older_plan_means_off() {
        let plan: WatchPlan = serde_json::from_str("{}").unwrap();
        assert!(watchable(&plan, |_| true).is_empty());
        let plan: WatchPlan = serde_json::from_str(r#"{"watch":false,"paths":["/Users/me/Downloads"]}"#).unwrap();
        assert!(watchable(&plan, |_| true).is_empty());
    }

    #[test]
    fn only_absolute_existing_bounded_paths_are_watched() {
        let plan = WatchPlan { started: String::new(), watch: true, paths: vec!["/Users/me/Taxes".into(), "relative".into(), "/".into(),
            "/Users/me/a\0b".into(), "/Users/me/Taxes".into(), "/Users/me/gone".into(), format!("/{}", "x".repeat(1100))], ..WatchPlan::default() };
        assert_eq!(watchable(&plan, |p| p != "/Users/me/gone"), vec!["/Users/me/Taxes".to_string()]);
        let many = WatchPlan { watch: true, paths: (0..400).map(|i| format!("/p/{i}")).collect(), ..WatchPlan::default() };
        assert_eq!(watchable(&many, |_| true).len(), MAX_PATHS);
    }

    #[test]
    fn a_report_carries_at_most_the_plugins_limit_and_keeps_the_rest() {
        let mut changes: Vec<Change> = (0..250).map(|i| Change { path: format!("/p/{i}"), kind: "created", ..Change::default() }).collect();
        let body = report(&mut changes, 7);
        assert_eq!(body["events"].as_array().unwrap().len(), MAX_EVENTS);
        assert_eq!(body["events"][0], json!({"path": "/p/0", "kind": "created", "ts": 7}));
        assert_eq!(changes.len(), 50);
        let mut denied = vec![Change { path: "/p/x".into(), kind: "denied", program: "cat".into(), pid: 77, ..Change::default() }];
        assert_eq!(report(&mut denied, 8)["events"][0], json!({"path": "/p/x", "kind": "denied", "ts": 8, "program": "cat", "pid": 77}));
    }

    /// G21.1 / LES-226: the live refusal stream runs only for a plugin that announced `sandbox_refusal`
    /// and named its launch records; an older plugin is never sent the kind.
    #[test]
    fn refusals_are_sent_only_to_a_plugin_that_announced_them() {
        let plan = |kinds: &[&str], started: &str| WatchPlan { watch: true, paths: vec![], started: started.into(),
                                                             event_kinds: kinds.iter().map(|k| k.to_string()).collect() };
        assert!(!refusals_wanted(&WatchPlan::default()), "an older plugin: never");
        assert!(!refusals_wanted(&plan(&[], "/s/started")));
        assert!(!refusals_wanted(&plan(&["sandbox_refusal"], "")), "no launch records: none can be tied to a launch");
        assert!(refusals_wanted(&plan(&["sandbox_refusal"], "/s/started")));
        let off = WatchPlan { watch: false, ..plan(&["sandbox_refusal"], "/s/started") };
        assert!(!refusals_wanted(&off), "watch off: nothing");
        let older: WatchPlan = serde_json::from_str(r#"{"watch":true,"paths":["/a"],"started":"/s"}"#).unwrap();
        assert!(older.event_kinds.is_empty(), "a plan without the field announces nothing");
    }

    #[test]
    fn a_refusal_event_carries_its_kind_and_only_what_it_named() {
        let mut events = vec![Change { kind: "sandbox_refusal", program: "curl".into(), pid: 7, refused: "internet".into(),
                                       host: "93.184.216.34:443".into(), ..Change::default() }];
        assert_eq!(report(&mut events, 9)["events"][0],
                   json!({"kind": "sandbox_refusal", "ts": 9, "program": "curl", "pid": 7, "refused": "internet", "host": "93.184.216.34:443"}));
    }

    /// The review: held-back counts go out per label, as their own announced kind.
    #[test]
    fn held_back_counts_are_sent_per_label_only_to_a_plugin_that_reads_them() {
        let counts = vec![("internet".to_string(), 312), ("keychain".to_string(), 2)];
        assert!(held_events(counts.clone(), false).is_empty(), "not announced: logged, never sent");
        let mut events = held_events(counts, true);
        let body = report(&mut events, 9);
        assert_eq!(body["events"][0], json!({"kind": "sandbox_refusal_held", "ts": 9, "refused": "internet", "count": 312}));
        assert_eq!(body["events"][1]["refused"], "keychain");
        let plan = WatchPlan { event_kinds: vec!["sandbox_refusal".into(), "sandbox_refusal_held".into()], ..WatchPlan::default() };
        assert!(held_wanted(&plan) && !held_wanted(&WatchPlan::default()));
    }
}
