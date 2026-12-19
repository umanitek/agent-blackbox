//! The engine's incident report, root-only part: when the plan's `incident.request` names a new
//! request id, the helper runs the `inspect` collectors (`report <hours>`: the machine, every
//! process with its program's hash, sockets with their processes, logins, SSH, what starts by
//! itself, recently changed files, findings logs) as root and posts the answer back in parts
//! (`POST …/api/incident-collection`, signed like every report; [`crate::inspect::answer::collection_parts`]).
//!
//! It runs on its own thread ([`Helper::collect_incident`] each second): a collection reads the
//! whole machine and must never hold up the plan loop. Each request id is answered once; a post
//! that fails is tried again on the next pass, at most [`ATTEMPTS`] times. On a system without
//! collectors the one post says `supported: false` with why (LES-160).

#[allow(unused_imports)]
use super::*;
use crate::inspect::{self, Inspection};
use crate::plan::IncidentAsk;

pub(super) const INCIDENT_PATH: &str = "/api/shields/network-shield/api/incident-collection";
pub(super) const ATTEMPTS: u32 = 3;
const POST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_HANDLED: usize = 32;

/// What the collector thread holds: the request asked and the ids already answered.
#[derive(Debug, Default)]
pub struct Incident {
    pub asked: Option<IncidentAsk>,
    pub handled: Vec<String>,
    pub attempts: u32,
}

impl Incident {
    /// A plan's request (a new, valid id becomes the next collection).
    pub fn take(&mut self, asked: Option<IncidentAsk>) {
        if let Some(ask) = asked.filter(|ask| ask.valid() && !self.handled.contains(&ask.request_id)) {
            if self.asked.as_ref().map(|held| &held.request_id) != Some(&ask.request_id) {
                self.attempts = 0;
            }
            self.asked = Some(ask);
        }
    }

    /// The request is answered (or given up): never collected again.
    pub fn done(&mut self, request_id: &str) {
        self.asked = None;
        self.attempts = 0;
        self.handled.push(request_id.to_string());
        let extra = self.handled.len().saturating_sub(MAX_HANDLED);
        self.handled.drain(..extra);
    }
}

/// The posts that answer *ask* on this system at *now*.
pub fn posts_for(ask: &IncidentAsk, now: u64) -> Vec<Value> {
    let answer = crate::platform::collect_inspection(&Inspection::Report { hours: ask.hours }, now);
    if answer["ok"] != json!(true) {
        let why = answer["error"].as_str().unwrap_or(inspect::NOT_SUPPORTED);
        return vec![json!({"request_id": ask.request_id, "hours": ask.hours, "taken_at": now, "supported": false, "error": why})];
    }
    inspect::answer::collection_parts(&answer, &ask.request_id, ask.hours)
}

impl Helper {
    /// One pass of the collector thread: collects and posts the request asked, if any.
    pub(super) fn collect_incident(&self) {
        let Some(ask) = self.incident.lock().ok().and_then(|held| held.asked.clone()) else { return };
        let posts = posts_for(&ask, crate::state::now());
        let delivered = posts.iter().all(|post| self.link.lock().map(|mut link| link.post(INCIDENT_PATH, post, POST_TIMEOUT)).unwrap_or(false));
        if let Ok(mut held) = self.incident.lock() {
            held.attempts += 1;
            if delivered || held.attempts >= ATTEMPTS {
                held.done(&ask.request_id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ask(id: &str, hours: u32) -> Option<IncidentAsk> {
        Some(IncidentAsk { request_id: id.into(), hours })
    }

    #[test]
    fn each_valid_request_is_collected_once() {
        let mut incident = Incident::default();
        incident.take(ask("0123456789abcdef", 24));
        assert_eq!(incident.asked.as_ref().map(|a| a.hours), Some(24));
        incident.done("0123456789abcdef");
        incident.take(ask("0123456789abcdef", 24));
        assert!(incident.asked.is_none(), "an answered request is not collected again");
        for bad in [ask("short", 24), ask("0123456789ABCDEF", 24), ask("0123456789abcdef0", 24), ask("fedcba9876543210", 0),
                    ask("fedcba9876543210", 721)] {
            incident.take(bad);
            assert!(incident.asked.is_none());
        }
    }

    #[test]
    fn a_system_without_collectors_answers_not_supported_never_nothing() {
        let posts = posts_for(&IncidentAsk { request_id: "0123456789abcdef".into(), hours: 24 }, 5);
        assert!(!posts.is_empty());
        if cfg!(not(target_os = "linux")) {
            assert_eq!(posts[0]["supported"], json!(false));
            assert!(posts[0]["error"].as_str().unwrap().contains("not supported"));
        }
    }
}
