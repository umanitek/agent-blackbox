//! The helper's start: the last plan it applied, again, before the first one arrives — so a restart or an upgrade leaves
//! no gap in which DNS Shield refuses nothing and the firewall's table is empty (E2E 2026-11-21: ~60 s).
//!
//! The order is the protection (BB-LINUX-168, BB-LINUX-176):
//!
//! 1. [`Helper::load_saved_lists`] — the lists into the resolver BEFORE it serves: a resolver that answers first answers
//!    for a blocked name too;
//! 2. the resolver's thread;
//! 3. [`Helper::apply_saved`] — once the resolver answers, the rest of the plan; a slow one holds the firewall up for no
//!    longer than [`RESOLVER_WAIT`];
//! 4. [`ResolverStart`] — until the resolver has answered once, the loop's checks leave the system's DNS pointed at it.
//!    WHY: they took one still starting (a loaded machine) for a dead one and put the system's own DNS back, which
//!    answers for every blocked name.

#[allow(unused_imports)]
use super::*;

/// The longest the rest of the saved plan (the firewall) waits for the resolver to listen.
const RESOLVER_WAIT: Duration = Duration::from_secs(2);
/// The longest a resolver that neither answers nor stops counts as still starting. WHY there is a limit: until it answers
/// this computer resolves no name at all, and a resolver that hangs must not keep it so.
const RESOLVER_START_LIMIT: Duration = Duration::from_secs(30);
const RESOLVER_POLL: Duration = Duration::from_millis(20);

/// Whether *ready* came true within *limit*; asked at least once.
fn came_up(ready: impl Fn() -> bool, limit: Duration) -> bool {
    let until = std::time::Instant::now() + limit;
    loop {
        if ready() {
            return true;
        }
        if std::time::Instant::now() >= until {
            return false;
        }
        thread::sleep(RESOLVER_POLL);
    }
}

/// Whether the resolver is still coming up after the helper's start; for good over once it answered.
pub(super) struct ResolverStart {
    since: std::time::Instant,
    over: AtomicBool,
}

impl Default for ResolverStart {
    fn default() -> Self {
        ResolverStart { since: std::time::Instant::now(), over: AtomicBool::new(false) }
    }
}

impl ResolverStart {
    /// True while the resolver has not answered yet and still may: it did not stop (*stopped*: its port is held) and
    /// *limit* has not passed. *answers* asks it now.
    fn coming_up(&self, stopped: bool, answers: impl FnOnce() -> bool, limit: Duration) -> bool {
        if self.over.load(Ordering::SeqCst) {
            return false;
        }
        let over = stopped || answers() || self.since.elapsed() >= limit;
        self.over.store(over, Ordering::SeqCst);
        !over
    }
}

impl Helper {
    /// Whether DNS is left as it is because the resolver is still starting ([`ResolverStart`]).
    pub(super) fn resolver_coming_up(&self) -> bool {
        self.resolver_start.coming_up(self.resolver.stopped.load(Ordering::SeqCst), || self.resolver_answers(), RESOLVER_START_LIMIT)
    }

    /// The last plan applied, its lists already in the resolver; None when none was saved.
    pub(super) fn load_saved_lists(&self) -> Option<Plan> {
        let (mut plan, kept) = last_plan::at_start(Path::new(HOME))?;
        plan.remote.end.clear();          // a session the person ended before the restart is not ended again by an old plan
        plan.ssh_access.remove.clear();   // nor a key removed again
        *self.kept.lock().unwrap() = kept;
        self.take_lists(&mut plan);
        Some(plan)
    }

    /// Puts *saved* in force once the resolver listens, can not, or takes longer than [`RESOLVER_WAIT`].
    pub(super) fn apply_saved(&self, saved: Option<Plan>) {
        let resolver = &self.resolver;
        came_up(|| [&resolver.alive, &resolver.stopped, &STOPPING].iter().any(|flag| flag.load(Ordering::SeqCst)), RESOLVER_WAIT);
        if let Some(plan) = saved {
            self.put_in_force(&plan);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn a_resolver_that_is_a_moment_late_is_waited_for_and_one_that_never_comes_is_not() {
        let asked = Cell::new(0);
        assert!(came_up(|| { asked.set(asked.get() + 1); asked.get() == 3 }, Duration::from_secs(10)));
        assert!(!came_up(|| false, Duration::ZERO), "given up at the limit");
    }

    const LONG: Duration = Duration::from_secs(600);

    /// Red-team note on BB-LINUX-168: a resolver slower than the start's wait had the system's own DNS put back.
    #[test]
    fn a_resolver_still_starting_is_not_a_dead_one() {
        let start = ResolverStart::default();
        assert!(start.coming_up(false, || false, LONG) && start.coming_up(false, || false, LONG));
        assert!(!start.coming_up(false, || true, LONG), "it answered");
        assert!(!start.coming_up(false, || false, LONG), "silent after it answered: died, not starting");
    }

    #[test]
    fn a_resolver_that_can_not_start_is_dead_at_once_and_one_that_hangs_at_the_limit() {
        assert!(!ResolverStart::default().coming_up(true, || false, LONG));
        assert!(!ResolverStart::default().coming_up(false, || false, Duration::ZERO));
        let held = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let resolver = dns::Resolver::new(vec![]);
        assert!(dns::serve_on(resolver.clone(), &held.local_addr().unwrap().to_string()).is_err());
        assert!(resolver.stopped.load(Ordering::SeqCst), "a held port reads as stopped, not as starting");
    }
}
