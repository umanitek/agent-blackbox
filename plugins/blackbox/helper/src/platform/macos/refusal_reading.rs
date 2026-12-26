//! When the sandbox's refusals were last being read, so a time in which nobody read them is said, never silent.
//!
//! macOS hands a refusal only to a `log stream` that runs when it is made. While the helper is stopped, or its
//! stream ended, refusals are made and not read. [`Reading`] saves every [`SAVE_EVERY`] up to when everything read
//! is in the spool, and whether a sandboxed agent was running. When reading starts again it answers one
//! `{"kind": "sandbox_refusals_gap", "since", "ts", "agents"}`: from the last saved time (the helper may have
//! ended with refusals in hand it had not saved, so never a later one) to when the new stream surely reads.
//!
//! *agents* is `none` only when that is known: none ran at the last save, none runs now, and the launcher
//! recorded no start since. It is `unknown` when the launch records can not be read.
//!
//! Usage: `starts()` whenever the streams are started for the first time or after one ended; `tick(…)` on every
//! pass while all of them read; `off()` when the plugin says not to watch.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, UNIX_EPOCH};

use serde_json::{json, Value};

use crate::{private_files, safe_read};

const FILE: &str = "refusals-read.json";
pub const GAP: &str = "sandbox_refusals_gap";
/// How often the time is saved: a gap starts at most this much too early.
const SAVE_EVERY: Duration = Duration::from_secs(30);
/// How long a new `log stream` takes, at most, before it surely reads (about a second, measured).
const SETTLES: Duration = Duration::from_secs(3);
/// How long after a refusal its line may still come out of the log, in seconds.
const LOG_DELAY: u64 = 2;
/// The most launch records looked at; more than that is not known.
const MAX_LAUNCHES: usize = 10_000;
const MAX_RECORD: u64 = 1024;

/// Whether a sandboxed agent ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Agents {
    Running,
    None,
    Unknown,
}

impl Agents {
    fn word(self) -> &'static str {
        match self { Agents::Running => "running", Agents::None => "none", Agents::Unknown => "unknown" }
    }

    fn of(word: Option<&str>) -> Agents {
        match word { Some("running") => Agents::Running, Some("none") => Agents::None, _ => Agents::Unknown }
    }
}

/// The last saved moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Saved {
    at: u64,
    agents: Agents,
}

/// Whether a sandboxed agent runs now, or was started at or after *since*, by the records the launcher keeps in
/// *started* (`<nonce>`: "<pid> <profile digest>", written at the start). The pid in a record older than *boot* is
/// not looked up: that process ended with the last boot, and its number may be another's.
pub fn agents(started: &Path, since: u64, boot: u64, alive: impl Fn(i32) -> bool) -> Agents {
    let entries = match std::fs::read_dir(started) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && started.is_absolute() => return Agents::None,   // never launched
        Err(_) => return Agents::Unknown,
    };
    let mut known = true;
    for (seen, entry) in entries.enumerate() {
        let made = entry.as_ref().ok().filter(|_| seen < MAX_LAUNCHES).and_then(|entry| entry.metadata().ok())
            .and_then(|meta| meta.modified().ok()).and_then(|at| at.duration_since(UNIX_EPOCH).ok()).map(|at| at.as_secs());
        let (Ok(entry), Some(made)) = (entry, made) else {
            known = false;
            if seen >= MAX_LAUNCHES { break; }
            continue;
        };
        if made >= since {
            return Agents::Running;   // before the last boot too: it ran until then
        }
        if made < boot {
            continue;
        }
        let pid = safe_read::read_regular(&entry.path(), MAX_RECORD).and_then(|bytes| String::from_utf8(bytes).ok())
            .and_then(|text| text.split_whitespace().next().and_then(|word| word.parse::<i32>().ok())).filter(|pid| *pid > 0);
        match pid {
            Some(pid) if alive(pid) => return Agents::Running,
            Some(_) => {}
            None => known = false,
        }
    }
    if known { Agents::None } else { Agents::Unknown }
}

/// Whether process *pid* exists (a number used again counts: the safe side).
pub fn alive(pid: i32) -> bool {
    // SAFETY: signal 0 sends nothing; it only asks.
    unsafe { libc::kill(pid, 0) == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM) }
}

/// The record of when refusals were read (one small root-only file).
pub struct Reading {
    path: PathBuf,
    boot: u64,
    /// The last saved moment, while the gap since it is not told yet.
    gap: Option<Saved>,
    started: Instant,
    saved: Option<Instant>,
}

impl Reading {
    /// *boot*: when this computer started (0: not known).
    pub fn new(home: &Path, boot: u64) -> Reading {
        Reading { path: home.join(FILE), boot, gap: None, started: Instant::now(), saved: None }
    }

    /// The streams start, and nothing was read since the last save (if there ever was one).
    pub fn starts(&mut self) {
        self.started = Instant::now();
        self.saved = None;
        self.gap = self.load();
    }

    /// The plugin wants no refusals: nothing is missing from now on.
    pub fn off(&mut self) {
        self.gap = None;
        self.saved = None;
        if self.path.exists() {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    /// One pass with every stream reading: *upto* is when the pass began, and everything read before it is in the
    /// spool. Answers the gap to report, once, when the streams have settled. The caller spools it, then calls
    /// [`Reading::told`]: until then the file still holds the gap's start.
    pub fn tick(&mut self, upto: u64, started: &Path, alive: impl Fn(i32) -> bool) -> Option<Value> {
        if self.started.elapsed() < SETTLES {
            return None;
        }
        if let Some(last) = self.gap {
            // From the last save even when the computer was restarted since: until it went down an agent may
            // have run, and been refused, with nobody reading.
            let since = last.at.min(upto);
            let now = agents(started, since, self.boot, &alive);
            let ran = match (last.agents, now) {
                (_, Agents::Running) => Agents::Running,
                (Agents::Running, _) => Agents::Running,
                (Agents::None, Agents::None) => Agents::None,
                _ => Agents::Unknown,
            };
            return Some(json!({"kind": GAP, "since": since, "ts": upto, "agents": ran.word()}));
        }
        if self.saved.is_none_or(|at| at.elapsed() >= SAVE_EVERY) {
            self.saved = Some(Instant::now());
            let running = agents(started, u64::MAX, self.boot, &alive);
            let body = json!({"at": upto.saturating_sub(LOG_DELAY), "agents": running.word()});
            if let Err(error) = private_files::write(&self.path, body.to_string().as_bytes()) {
                eprintln!("blackbox-netd: when refusals were last read could not be saved: {error}");
            }
        }
        None
    }

    /// The gap is in the spool.
    pub fn told(&mut self) {
        self.gap = None;
    }

    /// The saved moment; None when nothing was ever saved. A damaged file still says when it was written.
    fn load(&self) -> Option<Saved> {
        let meta = std::fs::symlink_metadata(&self.path).ok()?;
        let saved = safe_read::read_regular(&self.path, MAX_RECORD).and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
        let at = saved.as_ref().and_then(|saved| saved["at"].as_u64());
        let written = || meta.modified().ok().and_then(|at| at.duration_since(UNIX_EPOCH).ok()).map_or(0, |at| at.as_secs());
        Some(Saved { at: at.unwrap_or_else(written), agents: Agents::of(saved.as_ref().and_then(|saved| saved["agents"].as_str())) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Bench(PathBuf);

    impl Bench {
        fn new(name: &str) -> Bench {
            let dir = std::env::temp_dir().join(format!("bb-reading-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("started")).unwrap();
            Bench(dir)
        }

        fn started(&self) -> PathBuf {
            self.0.join("started")
        }

        fn launch(&self, nonce: &str, pid: &str, made: u64) {
            let path = self.started().join(nonce);
            std::fs::write(&path, format!("{pid} abcdef\n")).unwrap();
            let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            file.set_modified(UNIX_EPOCH + Duration::from_secs(made)).unwrap();
        }

        fn saved(&self, at: u64, agents: &str) {
            std::fs::write(self.0.join(FILE), json!({"at": at, "agents": agents}).to_string()).unwrap();
        }

        /// A helper that starts and has read long enough.
        fn starts(&self, boot: u64) -> Reading {
            let mut reading = Reading::new(&self.0, boot);
            reading.starts();
            reading.started = Instant::now() - SETTLES;
            reading
        }

        /// The gap a starting helper tells at 9000, as (since, agents).
        fn gap(&self, boot: u64, alive: impl Fn(i32) -> bool) -> Option<(u64, String)> {
            self.starts(boot).tick(9000, &self.started(), alive).map(|gap| {
                assert_eq!((gap["kind"].as_str(), gap["ts"].as_u64()), (Some(GAP), Some(9000)));
                (gap["since"].as_u64().unwrap(), gap["agents"].as_str().unwrap().to_string())
            })
        }
    }

    impl Drop for Bench {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn told(since: u64, agents: &str) -> Option<(u64, String)> {
        Some((since, agents.to_string()))
    }

    #[test]
    fn the_first_start_ever_has_no_gap_and_a_start_after_one_tells_it_once() {
        let bench = Bench::new("once");
        let mut first = bench.starts(1);
        assert_eq!(first.tick(5000, &bench.started(), |_| false), None);
        let mut second = bench.starts(1);
        let gap = second.tick(9000, &bench.started(), |_| false).unwrap();
        assert_eq!(gap, json!({"kind": GAP, "since": 5000 - LOG_DELAY, "ts": 9000, "agents": "none"}));
        assert!(second.tick(9001, &bench.started(), |_| false).is_some(), "asked again until it is in the spool");
        second.told();
        assert_eq!(second.tick(9002, &bench.started(), |_| false), None);
        assert_eq!(bench.starts(1).tick(9500, &bench.started(), |_| false).unwrap()["since"], json!(9002 - LOG_DELAY));
    }

    #[test]
    fn a_stream_that_has_not_settled_tells_and_saves_nothing() {
        let bench = Bench::new("settle");
        bench.saved(5000, "none");
        let mut reading = Reading::new(&bench.0, 1);
        reading.starts();
        assert_eq!(reading.tick(9000, &bench.started(), |_| false), None);
        assert_eq!(bench.gap(1, |_| false), told(5000, "none"), "the gap still starts where reading ended");
    }

    #[test]
    fn an_agent_counts_however_its_time_overlaps_the_gap() {
        let bench = Bench::new("agents");
        bench.saved(5000, "none");
        bench.launch("aaaa", "41", 4000);
        assert_eq!(bench.gap(1, |_| false), told(5000, "none"), "it had ended before the last save");
        assert_eq!(bench.gap(1, |pid| pid == 41), told(5000, "running"));
        bench.launch("bbbb", "42", 6000);
        assert_eq!(bench.gap(1, |_| false), told(5000, "running"), "started and ended inside the gap");
        std::fs::remove_file(bench.started().join("bbbb")).unwrap();
        bench.saved(5000, "running");
        assert_eq!(bench.gap(1, |_| false), told(5000, "running"), "it ran when reading ended");
    }

    #[test]
    fn what_can_not_be_told_is_unknown_never_none() {
        let bench = Bench::new("unknown");
        bench.saved(5000, "none");
        bench.launch("aaaa", "not-a-pid", 4000);
        assert_eq!(bench.gap(1, |_| false), told(5000, "unknown"));
        std::fs::remove_dir_all(bench.started()).unwrap();
        assert_eq!(bench.gap(1, |_| false), told(5000, "none"), "no agent was ever started");
        std::fs::write(bench.started(), b"not a folder").unwrap();
        assert_eq!(bench.gap(1, |_| false), told(5000, "unknown"));
        assert_eq!(agents(Path::new(""), 0, 0, |_| false), Agents::Unknown, "no folder named");
        std::fs::remove_file(bench.started()).unwrap();
        std::fs::write(bench.0.join(FILE), b"{damaged").unwrap();
        let (since, agents) = bench.starts(1).tick(u64::MAX, &bench.started(), |_| false)
            .map(|gap| (gap["since"].as_u64().unwrap(), gap["agents"].as_str().unwrap().to_string())).unwrap();
        assert!(since > 1_600_000_000 && agents == "unknown", "{since} {agents}");
    }

    /// Reading ends up to one save before the computer does: what ran then may have been refused unread.
    #[test]
    fn a_restart_of_the_computer_never_hides_what_ran_before_it() {
        let bench = Bench::new("boot");
        bench.saved(5000, "none");
        bench.launch("aaaa", "41", 4000);
        assert_eq!(bench.gap(7000, |_| true), told(5000, "none"), "its number is another process's now");
        bench.launch("bbbb", "42", 6000);
        assert_eq!(bench.gap(7000, |_| false), told(5000, "running"), "started after the last save, ended by the restart");
        std::fs::remove_file(bench.started().join("bbbb")).unwrap();
        for before in ["running", "unknown"] {
            bench.saved(5000, before);
            assert_eq!(bench.gap(7000, |_| false), told(5000, before));
        }
        bench.saved(5000, "none");
        bench.launch("cccc", "43", 7500);
        assert_eq!(bench.gap(7000, |_| false), told(5000, "running"), "started after the restart, before reading began");
    }

    #[test]
    fn switched_off_nothing_is_missing() {
        let bench = Bench::new("off");
        bench.saved(5000, "running");
        bench.starts(1).off();
        assert_eq!(bench.gap(1, |_| true), None);
    }

    #[test]
    fn this_process_is_alive_and_a_number_nobody_holds_is_not() {
        assert!(alive(std::process::id() as i32) && alive(1));
        assert!(!alive(i32::MAX));
    }
}
