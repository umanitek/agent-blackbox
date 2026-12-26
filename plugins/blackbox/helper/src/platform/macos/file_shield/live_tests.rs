//! The whole loop on the real kernel: real `sandbox-exec` refusals, the real system log, a stand-in plugin that
//! goes away and comes back, and a helper that is restarted meanwhile.

use std::process::{Command, Stdio};
use std::sync::Arc;

use crate::link::stand_in::{Answer, StandIn};

use super::*;

const KEY: [u8; 32] = [7u8; 32];
/// This test's own: every test reads the one system log.
const LAUNCH: &str = "5bd1e995c6a4a793";
/// Longer than a stream takes to settle and one plan poll.
const PATIENCE: Duration = Duration::from_secs(20);

/// The v1 route the helper asks first for *old*.
fn v1(old: &str) -> &'static str {
    crate::link::V1_ROUTES.iter().find(|(route, _)| *route == old).unwrap().1
}

struct Bench {
    home: PathBuf,
    up: Arc<AtomicBool>,
    plugin: StandIn,
}

impl Bench {
    fn new() -> Bench {
        let home = std::env::temp_dir().join(format!("bb-refusal-loop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(home.join("started")).unwrap();
        let home = home.canonicalize().unwrap();
        crate::private_files::write(&home.join(crate::link::KEY_FILE), &KEY).unwrap();
        std::fs::write(home.join("started").join(LAUNCH), format!("{} abcdef\n", std::process::id())).unwrap();
        let kinds = [SANDBOX_REFUSAL, SANDBOX_REFUSAL_HELD, crate::spool::DROPPED, super::super::refusal_reading::GAP];
        let plan = json!({"watch": true, "paths": [], "started": home.join("started"), "event_kinds": kinds}).to_string();
        let up = Arc::new(AtomicBool::new(true));
        let answers = Arc::clone(&up);
        let plugin = StandIn::start(move |seen| match seen.path.as_str() {
            _ if !answers.load(Ordering::Relaxed) => Answer::status(503),
            path if path == v1(PLAN_PATH) => Answer::signed_plan(&KEY, seen, plan.as_bytes()),
            _ => Answer::json("{}"),
        });
        Bench { home, up, plugin }
    }

    /// Runs the loop as one run of the helper while *act* acts.
    fn helper(&self, act: impl FnOnce()) {
        /// Stops the loop when *act* ends, a failed check included: the scope waits for its thread.
        struct Stops<'a>(&'a AtomicBool);
        impl Drop for Stops<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Relaxed);
            }
        }
        let stop = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let _stops = Stops(&stop);
            scope.spawn(|| follow(&self.home, &self.plugin.base, &stop));
            act();
        });
    }

    /// A sandboxed program of the recorded launch reads *name*, and the kernel refuses it.
    fn refuse(&self, name: &str) {
        let path = self.home.join(name);
        std::fs::write(&path, b"x").unwrap();
        let rule = format!("(version 1)\n(allow default)\n(deny file-read* (literal \"{}\") (with message \"blackbox:keychain:{LAUNCH}\"))\n", path.display());
        let done = Command::new("/usr/bin/sandbox-exec").args(["-p", &rule, "/bin/cat"]).arg(&path)
            .stdout(Stdio::null()).stderr(Stdio::null()).status().unwrap();
        assert!(!done.success(), "the sandbox refused it");
    }

    /// Every event the plugin TOOK, in order (what it was sent while away was not taken).
    fn took(&self, since: usize) -> Vec<Value> {
        self.plugin.seen().iter().skip(since).filter(|seen| seen.path == v1(REPORT_PATH))
            .flat_map(|seen| serde_json::from_slice::<Value>(&seen.body).unwrap()["events"].as_array().unwrap().clone()).collect()
    }

    fn wait(&self, what: &str, met: impl Fn() -> bool) {
        let started = Instant::now();
        while !met() {
            assert!(started.elapsed() < PATIENCE, "{what}");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn kept(&self) -> String {
        std::fs::read_to_string(self.home.join("sandbox-refusals.jsonl")).unwrap_or_default()
    }

    fn reads(&self) -> bool {
        self.home.join("refusals-read.json").exists()
    }
}

/// The names of the files the refusals in *events* are about.
fn refused(events: &[Value]) -> Vec<String> {
    events.iter().filter(|e| e["kind"] == SANDBOX_REFUSAL)
        .map(|e| e["path"].as_str().unwrap().rsplit('/').next().unwrap().to_string()).collect()
}

#[test]
fn refusals_made_while_the_dashboard_is_away_arrive_when_it_is_back_even_after_a_helper_restart() {
    let bench = Bench::new();
    let mut away = 0;
    let mut stopped = 0;
    bench.helper(|| {
        bench.wait("the log is read", || bench.reads());
        bench.refuse("one");
        bench.wait("a live refusal arrives", || refused(&bench.took(0)) == ["one"]);
        bench.up.store(false, Ordering::Relaxed);
        away = now();
        bench.refuse("two");
        bench.refuse("three");
        bench.wait("both are kept", || bench.kept().contains("/two") && bench.kept().contains("/three"));
        stopped = now();
    });
    let before = bench.plugin.seen().len();
    bench.helper(|| {
        bench.wait("the new helper asks", || bench.plugin.seen().len() > before + 1);
        assert!(bench.kept().contains("/two"), "nothing is dropped while no plan was read");
        let back = bench.plugin.seen().len();
        bench.up.store(true, Ordering::Relaxed);
        bench.wait("they arrive", || refused(&bench.took(back)).len() >= 2);
        bench.wait("the gap is told", || bench.took(back).iter().any(|e| e["kind"] == super::super::refusal_reading::GAP));
        bench.refuse("four");
        bench.wait("live again", || refused(&bench.took(back)).contains(&"four".to_string()));
        let took = bench.took(back);
        assert_eq!(refused(&took), ["two", "three", "four"], "each once, oldest first");
        for event in took.iter().filter(|e| e["path"].as_str().is_some_and(|p| p.ends_with("two") || p.ends_with("three"))) {
            assert!((away..=stopped).contains(&event["ts"].as_u64().unwrap()), "{event}");
        }
        let gaps: Vec<&Value> = took.iter().filter(|e| e["kind"] == super::super::refusal_reading::GAP).collect();
        assert_eq!((gaps.len(), gaps[0]["agents"].as_str()), (1, Some("running")));
        assert!(gaps[0]["since"].as_u64().unwrap() <= stopped && gaps[0]["ts"].as_u64().unwrap() >= stopped, "{}", gaps[0]);
    });
    assert_eq!(bench.kept(), "", "all of it was taken");
    let _ = std::fs::remove_dir_all(&bench.home);
}
