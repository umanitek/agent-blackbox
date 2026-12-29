//! Sandbox refusals on their way to the plugin: written to the helper's root-only [`Spool`] first, sent oldest
//! first with the time each was read, forgotten only when the plugin took them.
//!
//! Usage: `kept.keep(events)` as they are read; `kept.deliver(kinds, now, |body| link.send_to(…))` on every pass
//! with what the plugin's plan announced.

use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::link::Posted;
use crate::spool::Spool;

use super::file_shield::MAX_EVENTS;

const FILE: &str = "sandbox-refusals.jsonl";
/// How long after a failed delivery the next one is tried (a stopped dashboard is asked for its plan as often).
const RETRY_EVERY: Duration = Duration::from_secs(2);
/// The one refusal kind every plugin reads; any other is sent only when announced (LES-226).
const ALWAYS_READ: &str = "denied";

/// The refusals not delivered yet.
pub struct Kept {
    spool: Spool,
    failed_at: Option<Instant>,
    /// How many events the next report carries: fewer after one the plugin called malformed, to find which.
    most: usize,
}

impl Kept {
    /// What an earlier run of the helper left in *home*, and room for more.
    pub fn open(home: &Path) -> Kept {
        Kept { spool: Spool::open(&home.join(FILE)), failed_at: None, most: MAX_EVENTS }
    }

    pub fn keep(&mut self, events: Vec<Value>) {
        self.spool.add(events);
    }

    /// Sends what is kept through *post* until all of it is taken or one report is not. *kinds*: what the
    /// plugin announced it reads; an event of another kind is logged and dropped. None while no plan was read
    /// since the helper started: nobody said what is read, so everything waits.
    pub fn deliver(&mut self, kinds: Option<&[String]>, at: u64, mut post: impl FnMut(&Value) -> Posted) {
        let Some(kinds) = kinds else { return };
        if self.spool.is_empty() || self.failed_at.is_some_and(|failed| failed.elapsed() < RETRY_EVERY) {
            return;
        }
        self.failed_at = None;
        for (kind, count) in self.spool.retain(|event| event["kind"] == ALWAYS_READ || kinds.iter().any(|kind| event["kind"] == kind.as_str())) {
            eprintln!("blackbox-netd: {count} {kind} event(s) not sent: the plugin does not read that kind");
        }
        while !self.spool.is_empty() {
            let events = self.spool.oldest(self.most);
            let count = events.len();
            match post(&json!({"at": at, "events": events})) {
                Posted::Taken => {
                    self.spool.taken(count);
                    self.most = MAX_EVENTS;
                }
                // The plugin refuses a whole report for one malformed event: halve down to that one.
                Posted::Answered(400 | 413 | 422) if count > 1 => self.most = count / 2,
                Posted::Answered(400 | 413 | 422) => {
                    self.spool.refused(1);
                    self.most = MAX_EVENTS;
                }
                Posted::Answered(_) | Posted::NotDelivered => {
                    self.failed_at = Some(Instant::now());
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn home(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("bb-kept-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn refusal(ts: u64) -> Value {
        json!({"kind": "sandbox_refusal", "refused": "internet", "ts": ts, "pid": 7})
    }

    fn kinds() -> Vec<String> {
        ["sandbox_refusal", "sandbox_refusals_dropped"].map(String::from).to_vec()
    }

    /// A plugin that answers each report as *answer* says and remembers the times of what it took.
    fn deliver(kept: &mut Kept, kinds: &[String], took: &mut Vec<u64>, answer: impl Fn(&[Value]) -> Posted) {
        kept.failed_at = None;
        kept.deliver(Some(kinds), 9_999, |body| {
            let events = body["events"].as_array().unwrap();
            assert!(!events.is_empty() && events.len() <= MAX_EVENTS);
            let answered = answer(events);
            if answered == Posted::Taken {
                took.extend(events.iter().filter(|e| e["kind"] == "sandbox_refusal").map(|e| e["ts"].as_u64().unwrap()));
            }
            answered
        });
    }

    #[test]
    fn refusals_made_while_the_dashboard_is_down_arrive_once_in_order_with_their_times() {
        let home = home("down");
        let mut took = vec![];
        let mut kept = Kept::open(&home);
        for ts in 0..450 {
            kept.keep(vec![refusal(ts)]);
        }
        deliver(&mut kept, &kinds(), &mut took, |_| Posted::NotDelivered);
        deliver(&mut kept, &kinds(), &mut took, |_| Posted::Answered(500));   // it starts, and is not ready
        deliver(&mut kept, &kinds(), &mut took, |_| Posted::Answered(404));
        assert!(took.is_empty());
        drop(kept);   // and the helper is restarted before the dashboard is back
        let mut kept = Kept::open(&home);
        deliver(&mut kept, &kinds(), &mut took, |_| Posted::Taken);
        assert_eq!(took, (0..450).collect::<Vec<u64>>());
        deliver(&mut kept, &kinds(), &mut took, |_| panic!("nothing is left to send"));
        assert!(Kept::open(&home).spool.is_empty());
        let _ = std::fs::remove_dir_all(home);
    }

    #[test]
    fn one_event_the_plugin_can_not_read_never_holds_the_others_back() {
        let home = home("malformed");
        let mut kept = Kept::open(&home);
        kept.keep((0..300).map(refusal).collect());
        let mut took = vec![];
        deliver(&mut kept, &kinds(), &mut took,
                |events| if events.iter().any(|e| e["ts"] == 137 && e["count"].is_null()) { Posted::Answered(400) } else { Posted::Taken });
        assert_eq!(took, (0..300).filter(|ts| *ts != 137).collect::<Vec<u64>>());
        assert!(kept.spool.is_empty(), "its count was sent too");
        let _ = std::fs::remove_dir_all(home);
    }

    #[test]
    fn an_older_plugin_is_sent_only_what_it_reads() {
        let home = home("older");
        let mut kept = Kept::open(&home);
        kept.keep(vec![refusal(1), json!({"kind": "sandbox_refusals_gap", "since": 1, "ts": 2, "agents": "none"}),
                       json!({"kind": "denied", "path": "/p", "ts": 3})]);
        kept.deliver(None, 4, |_| panic!("no plan was read yet"));
        assert_eq!(kept.spool.len(), 3, "and nothing is judged unreadable before one is");
        kept.deliver(Some(&[]), 5, |body| {
            assert_eq!(body["events"], json!([{"kind": "denied", "path": "/p", "ts": 3}]));
            Posted::Taken
        });
        assert!(kept.spool.is_empty());
        let _ = std::fs::remove_dir_all(home);
    }

    #[test]
    fn a_stopped_dashboard_is_not_asked_again_at_once() {
        let home = home("pace");
        let mut kept = Kept::open(&home);
        kept.keep(vec![refusal(1)]);
        let mut asked = 0;
        for _ in 0..5 {
            kept.deliver(Some(&kinds()), 5, |_| { asked += 1; Posted::NotDelivered });
        }
        assert_eq!(asked, 1);
        let _ = std::fs::remove_dir_all(home);
    }
}
