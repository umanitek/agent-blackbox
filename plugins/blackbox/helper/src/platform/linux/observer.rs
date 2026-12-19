//! What the helper watches on Linux: the system watch loop ([`super::system_guard`]: exposure,
//! persistence, the run-later places, tampering, posture and the DNS tamper guard) and the remote
//! watch ([`super::observe::remote`]: who is in over SSH, failed logins — what brute-force
//! auto-block counts). File Shield's real-time watch (fanotify) is a later build step (10), and
//! ending a session from the page answers [`NOT_YET`] (SSH access ends unapproved sessions itself).
//!
//! The events the daemon itself records (`connection-cut`, `firewall-restored`) are queued here
//! and go out with the next report (bounded: [`MAX_QUEUED`]). WHY (KI-688 fix wave): the queue was
//! a no-op, so on Linux the person was never told a connection was cut or the firewall put back.

use std::sync::Mutex;
use std::time::Duration;

use serde_json::Value;

use crate::platform::{EndRequest, Observer, SessionProcesses};

use super::observe::remote::{Failures, Remote};
use super::observe::ssh_sessions;
use super::NOT_YET;

/// The most events kept for the next report (the oldest go first past it).
pub const MAX_QUEUED: usize = 200;

/// The Linux observer.
#[derive(Debug, Default)]
pub struct LinuxObserver {
    events: Mutex<Vec<Value>>,
    remote: Mutex<(Remote, Failures)>,
}

impl LinuxObserver {
    fn keep(&self, mut more: Vec<Value>, newer: bool) {
        if let Ok(mut events) = self.events.lock() {
            if newer { events.append(&mut more) } else { more.append(&mut events); *events = more; }
            let extra = events.len().saturating_sub(MAX_QUEUED);
            events.drain(..extra);
        }
    }
}

impl Observer for LinuxObserver {
    const WATCH_EVERY: Duration = Duration::from_secs(60);
    /// WHY 3 s: brute-force auto-block counts failures from here, and a session opening is news.
    const REMOTE_EVERY: Duration = Duration::from_secs(3);
    const SYSTEM_WATCH_STACK: usize = super::system_guard::STACK_BYTES;

    fn look(&self, _watching: bool) -> bool { false }

    /// The agents' internet-limit proxies (N3): the agent guard confines a limited agent to its port.
    fn run_egress(&self, known_bad: crate::egress::serve::KnownBad) {
        super::egress_ports::run(known_bad);
    }
    fn look_remote(&self, watching: bool) -> bool {
        let Ok(mut remote) = self.remote.lock() else { return false };
        if !watching {
            *remote = Default::default();   // stops and forgets: the next watch starts from a new baseline
            return false;
        }
        let (watch, failures) = &mut *remote;
        let failed = failures.read();
        let listens = ssh_sessions::listening_ports().map(|ports| !ports.is_empty());
        watch.tick(ssh_sessions::live(), failed, listens, now())
    }
    fn verify_end(&self, _request: &EndRequest) -> Result<SessionProcesses, String> { Err(NOT_YET.into()) }
    fn record_end(&self, _request: &EndRequest, _result: Result<(), String>) {}
    fn record(&self, event: Value) {
        self.keep(vec![event], true);
    }
    fn watch_snapshot(&self) -> Option<Value> { None }
    fn remote_snapshot(&self) -> Option<Value> {
        self.remote.lock().ok().and_then(|remote| remote.0.snapshot())
    }
    fn drain(&self) -> (Vec<Value>, Vec<Value>) {
        (self.events.lock().map(|mut events| std::mem::take(&mut *events)).unwrap_or_default(),
         self.remote.lock().map(|mut remote| remote.0.drain()).unwrap_or_default())
    }
    /// Events not delivered go back BEFORE any recorded since (the order they happened in).
    fn requeue(&self, watch: Vec<Value>, remote: Vec<Value>) {
        self.keep(watch, false);
        if let Ok(mut held) = self.remote.lock() {
            held.0.requeue(remote);
        }
    }
    fn stop(&self) {
        if let Ok(mut remote) = self.remote.lock() {
            *remote = Default::default();
        }
    }
    fn run_system_watch(&self) {
        super::system_guard::run();
    }
    /// File Shield's real-time watch on Linux (fanotify, build step 10) is not in yet; the watch
    /// plan's other reader, the agent guard (per-agent network rules for sandboxed agents), runs here.
    fn run_file_watch(&self) {
        super::agent_guard::run()
    }
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|since| since.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn recorded_events_go_out_with_the_next_report_and_come_back_when_not_delivered() {
        let observer = LinuxObserver::default();
        observer.record(json!({"kind": "firewall-restored", "ts": 1}));
        let (events, remote) = observer.drain();
        assert_eq!((events.len(), remote.len()), (1, 0));
        assert!(observer.drain().0.is_empty(), "each event goes out once");
        observer.record(json!({"kind": "connection-cut", "ts": 2}));
        observer.requeue(events, vec![]);
        let kinds: Vec<_> = observer.drain().0.iter().map(|event| event["kind"].clone()).collect();
        assert_eq!(kinds, [json!("firewall-restored"), json!("connection-cut")], "undelivered first, in order");
        for ts in 0..(MAX_QUEUED + 5) {
            observer.record(json!({"kind": "connection-cut", "ts": ts}));
        }
        assert_eq!(observer.drain().0.len(), MAX_QUEUED, "bounded");
    }
}
