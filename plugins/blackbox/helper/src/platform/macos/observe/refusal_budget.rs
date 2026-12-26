//! Which refusals the live stream ([`super::sandbox_denials`]) sends and which it only counts, so that a flood neither
//! fills the person's record nor hides a refusal.
//!
//! Usage: `if !budgets.allow(message, Instant::now()) { held.add(label) }` for each tagged deny line; the report loop sends
//! `held.take()`.

use super::sandbox_denials::tag;

/// How many DIFFERENT refusals of one kind the live stream sends a minute for one launch of an agent. WHY this many
/// (BB-381): a plain `lsof` is refused at some 300 places at once, and the 60 a minute every refusal of a kind once
/// shared were gone when a key was read right after it. WHY a bound at all: the store they wait in ([`crate::spool`],
/// 2,000 events) drops when full, and one launch must not fill it for the others.
pub const MAX_DIFFERENT_PER_MINUTE: usize = 500;
/// How many REPEATS of them it sends besides (the same program, kind and target; a retry loop starts a new process each
/// time, so the pid does not count). WHY apart: repeats never use up the room for a refusal not seen yet.
/// Past either bound a refusal is held back and COUNTED per label ([`Held`]), sent with the report as
/// `sandbox_refusal_held` events, so a loop reads "312 internet refusals held back", never silence.
pub const MAX_REPEATS_PER_MINUTE: u32 = 60;
const MINUTE: std::time::Duration = std::time::Duration::from_secs(60);
/// Most launches and kinds with a minute of their own at once; more share one.
const MAX_MINUTES: usize = 256;
/// Most distinct labels counted (the profile's kinds are a dozen; a label past this shares "other").
const MAX_LABELS: usize = 32;

/// The held-back counts per kind label, shared by the stream (which adds) and the report loop
/// (which takes them, [`Held::take`]).
#[derive(Clone, Debug, Default)]
pub struct Held(std::sync::Arc<std::sync::Mutex<std::collections::BTreeMap<String, u64>>>);

impl Held {
    pub fn add(&self, label: &str) {
        if let Ok(mut counts) = self.0.lock() {
            let key = if counts.len() >= MAX_LABELS && !counts.contains_key(label) { "other" } else { label };
            *counts.entry(key.to_string()).or_insert(0) += 1;
        }
    }

    /// The counts held back since the last take, and zero again.
    pub fn take(&self) -> Vec<(String, u64)> {
        self.0.lock().map(|mut counts| std::mem::take(&mut *counts).into_iter().collect()).unwrap_or_default()
    }
}

/// What one launch was refused of one kind in the minute that began at `start`.
#[derive(Debug)]
struct Minute {
    start: std::time::Instant,
    seen: std::collections::HashSet<String>,
    repeats: u32,
}

impl Minute {
    fn over(&self, now: std::time::Instant) -> bool {
        now.duration_since(self.start) >= MINUTE
    }

    /// Whether *refusal* is sent: a new one up to [`MAX_DIFFERENT_PER_MINUTE`], a repeat up to [`MAX_REPEATS_PER_MINUTE`].
    fn allow(&mut self, refusal: String) -> bool {
        if self.seen.contains(&refusal) {
            self.repeats += 1;
            return self.repeats <= MAX_REPEATS_PER_MINUTE;
        }
        self.seen.len() < MAX_DIFFERENT_PER_MINUTE && self.seen.insert(refusal)
    }
}

/// The live stream's budgets: a [`Minute`] for each launch and kind, so neither another agent nor another kind uses it up.
#[derive(Debug, Default)]
pub struct Budgets(std::collections::HashMap<(String, String), Minute>);

impl Budgets {
    /// Whether the refusal the tagged *message* says is sent at *now*.
    pub fn allow(&mut self, message: &str, now: std::time::Instant) -> bool {
        let (kind, launch) = tag(message).unwrap_or_default();
        let mut key = (launch.to_string(), kind.to_string());
        if self.0.get(&key).is_none_or(|minute| minute.over(now)) {
            self.0.retain(|_, minute| !minute.over(now));
            if self.0.len() >= MAX_MINUTES {
                key = Default::default();
            }
        }
        let new = || Minute { start: now, seen: Default::default(), repeats: 0 };
        self.0.entry(key).or_insert_with(new).allow(who_and_what(message))
    }
}

/// A deny line's program and whole target, without the pid and the operation. WHY not the event's own target: it is
/// cut to [`super::sandbox_denials::MAX_TARGET_CHARS`] and names no Mach service, so two refusals could read as one.
fn who_and_what(message: &str) -> String {
    let line = message.lines().next().unwrap_or_default();
    let Some((who, what)) = line.split_once(") deny(").and_then(|(who, rest)| Some((who, rest.split_once(") ")?.1))) else {
        return line.to_string();
    };
    let program = who.rsplit_once('(').map_or(who, |(program, _)| program);
    format!("{program} {}", what.split_once(' ').map_or(what, |(_, target)| target))
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::file_watch::Change;
    use super::super::sandbox_denials::{parse_refusal, MAX_TARGET_CHARS};

    const AGENT: &str = "0123456789abcdef";

    /// The *lines* (each a deny's first line, refused in the launch *launch*) the live stream sends, all within one minute.
    fn sent(budgets: &mut Budgets, launch: &str, lines: impl IntoIterator<Item = String>) -> Vec<Change> {
        let now = std::time::Instant::now();
        lines.into_iter().filter_map(|line| {
            let message = format!("{line}\nblackbox:protected:{launch}");
            budgets.allow(&message, now).then(|| parse_refusal(&message).unwrap())
        }).collect()
    }

    fn key_read(pid: usize) -> String {
        format!("Sandbox: cat({pid}) deny(1) file-read-data /Users/me/.ssh/id_ed25519")
    }

    /// What one `lsof` is refused: *places* different places.
    fn lsof(pid: usize, places: usize) -> Vec<String> {
        (0..places).map(|n| format!("Sandbox: lsof({pid}) deny(1) file-read-metadata /Users/me/{n}")).collect()
    }

    /// BB-381: one plain `lsof` is refused about 59 places at once; the budget they shared with every other refusal of
    /// their kind was used up, and an SSH key read right after was only counted, never recorded.
    #[test]
    fn a_refusal_right_after_lsof_is_sent_however_often_lsof_ran() {
        let mut budgets = Budgets::default();
        assert_eq!(sent(&mut budgets, AGENT, lsof(41, 59)).len(), 59, "each names another place");
        for run in 0..20 {
            sent(&mut budgets, AGENT, lsof(100 + run, 59));
        }
        assert_eq!(sent(&mut budgets, AGENT, [key_read(42)]).len(), 1);
        let service = |name: &str| format!("Sandbox: swift(43) deny(1) mach-lookup {name}");
        assert_eq!(sent(&mut budgets, AGENT, [service("com.apple.one"), service("com.apple.two")]).len(), 2, "a service is a target too");
        let long = |end: &str| format!("Sandbox: cat(44) deny(1) file-read-data /{}{end}", "x".repeat(MAX_TARGET_CHARS));
        assert_eq!(sent(&mut budgets, AGENT, [long("a"), long("b")]).len(), 2, "they differ past what an event carries");
    }

    /// Review of 39d1024bf2: a shell loop starts a new process for each try, and every try was sent as a new refusal.
    #[test]
    fn the_same_refusal_from_a_new_process_each_time_is_a_repeat() {
        let mut budgets = Budgets::default();
        let repeats = MAX_REPEATS_PER_MINUTE as usize;
        assert_eq!(sent(&mut budgets, AGENT, (0..2000).map(key_read)).len(), 1 + repeats);
        assert_eq!(sent(&mut budgets, "fedcba9876543210", [key_read(9)]).len(), 1, "another agent's try is its own");
    }

    /// Review of 39d1024bf2: different refusals had no bound before the store, which drops its oldest when full.
    #[test]
    fn a_refusal_before_a_flood_is_still_there_to_deliver() {
        let mut budgets = Budgets::default();
        let mut events = sent(&mut budgets, AGENT, [key_read(42)]);
        events.extend(sent(&mut budgets, AGENT, lsof(41, 2500)));
        assert_eq!(events.len(), MAX_DIFFERENT_PER_MINUTE);
        let home = std::env::temp_dir().join(format!("bb-flooded-{}", std::process::id()));
        std::fs::create_dir_all(&home).unwrap();
        let mut spool = crate::spool::Spool::open(&home.join("refusals.jsonl"));
        spool.add(events.iter().map(|change| crate::platform::macos::file_shield::event(change, 7)).collect());
        assert_eq!(spool.oldest(1)[0]["path"], "/Users/me/.ssh/id_ed25519");
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn a_new_minute_starts_afresh_and_what_is_remembered_is_bounded() {
        let mut budgets = Budgets::default();
        let start = std::time::Instant::now();
        let message = |pid: usize, launch: usize| format!("{}\nblackbox:protected:{launch:016x}", key_read(pid));
        let tries = |budgets: &mut Budgets, at| (0..100).filter(|pid| budgets.allow(&message(*pid, 1), at)).count();
        assert_eq!(tries(&mut budgets, start), 1 + MAX_REPEATS_PER_MINUTE as usize);
        assert_eq!(tries(&mut budgets, start + MINUTE), 1 + MAX_REPEATS_PER_MINUTE as usize);
        for launch in 0..3 * MAX_MINUTES {
            budgets.allow(&message(7, launch), start + MINUTE);
        }
        assert!(budgets.0.len() <= MAX_MINUTES + 1);
        assert!(budgets.allow(&message(7, 9999), start + 2 * MINUTE) && budgets.0.len() == 1, "past minutes are forgotten");
    }

    /// The review: what was held back is counted per label (taken by the report loop, then zero).
    #[test]
    fn each_kind_has_its_own_held_back_count() {
        let held = Held::default();
        held.add("internet");
        held.add("internet");
        held.add("keychain");
        assert_eq!(held.take(), vec![("internet".to_string(), 2), ("keychain".to_string(), 1)]);
        assert!(held.take().is_empty(), "taken: zero again");
        for n in 0..40 {
            held.add(&format!("kind-{n}"));
        }
        let labels = held.take();
        assert!(labels.len() <= MAX_LABELS + 1 && labels.iter().any(|(label, _)| label == "other"), "bounded labels");
    }
}
