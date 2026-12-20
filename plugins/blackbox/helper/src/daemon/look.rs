//! Watching: SSH and login files, who is in this Mac, ending sessions.

#[allow(unused_imports)]
use super::*;
use crate::platform::AccessControl;

impl Helper {
    /// Whether the remote watch runs: while the plan says watch (Network Shield on, SSH access
    /// controlled, frozen), or while SSH access asks for it where this system controls sshd.
    /// WHY (live round 3): at flag with the shield off, the default on an organisation's machine, an
    /// intruder's live session reached neither the engine, the organisation nor the incident report.
    pub(super) fn watching_remote(&self) -> bool {
        self.watching.load(Ordering::SeqCst)
            || (self.access.lock().is_ok_and(|access| access.plan.watch) && self.enforcer.ssh_supported())
    }

    /// One look at SSH and the login files, while the plan says watch; nothing while it does not.
    pub(super) fn look(&self) {
        if self.observer.look(self.watching.load(Ordering::SeqCst)) {
            self.wake.now();
        }
    }

    /// One look at who is in this system and how, while the plan says watch.
    pub(super) fn look_remote(&self) {
        if self.observer.look_remote(self.watching_remote()) {
            self.wake.now();
        }
        self.retry_ends();   // after the look: a session the watch has just seen can be ended now
    }

    /// Takes the plan's end requests the user confirmed and tries them now ([`Helper::retry_ends`]).
    pub(super) fn end_sessions(&self, plan: &Plan) {
        *self.pending_ends.lock().unwrap() = plan.remote.end.clone();
        self.retry_ends();
    }

    /// Tries every pending end request not carried out yet — each only after
    /// [`Observer::verify_end`] says it is still exactly that session — and reports what happened.
    /// WHY again and again: a request was tried once, when its plan arrived; refused then (the
    /// watch had not seen the session yet), it was never tried again while the page said it was
    /// queued. It is now tried on every remote look until it succeeds or the plan drops it, and a
    /// refusal is reported once per reason, not at every look.
    pub(super) fn retry_ends(&self) {
        let pending = self.pending_ends.lock().unwrap().clone();
        let mut ended = self.ended.lock().unwrap();
        ended.retain(|id, _| pending.iter().any(|request| &request.session_id == id));
        for request in &pending {
            if !due(ended.get(&request.session_id)) {
                continue;
            }
            let result = self.observer.verify_end(request).and_then(|with| self.enforcer.end_session(request.pid, &with));
            if news(ended.get(&request.session_id), &result) {
                self.observer.record_end(request, result.clone());
                self.wake.now();
            }
            ended.insert(request.session_id.clone(), result);
        }
    }
}

/// Whether a request whose last outcome is *last* is tried (again): not once it succeeded.
fn due(last: Option<&Result<(), String>>) -> bool {
    !matches!(last, Some(Ok(())))
}

/// Whether *now* is worth reporting: the first outcome, or one that differs from the last.
fn news(last: Option<&Result<(), String>>, now: &Result<(), String>) -> bool {
    last != Some(now)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_end_is_tried_again_and_said_once_per_reason_and_an_ended_one_never_twice() {
        let not_seen: Result<(), String> = Err("that session has already ended".into());
        assert!(due(None) && news(None, &not_seen), "first try, first word");
        assert!(due(Some(&not_seen)), "refused: tried again at the next look");
        assert!(!news(Some(&not_seen), &not_seen.clone()), "the same refusal is not said again");
        assert!(news(Some(&not_seen), &Ok(())), "the end is reported");
        assert!(!due(Some(&Ok(()))), "an ended session is never ended twice");
    }
}
