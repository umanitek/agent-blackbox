//! A covered place stays covered while an agent runs, on a REAL Linux kernel: the person's own programs
//! replace files while agents run (an atomic save, vim's save, a service restart), and the kernel then
//! drops the mount that closed the place, or takes it along with the old file. The launcher puts it back.
//! One agent lives through each test; what the person does happens outside, in this process.
#![cfg(target_os = "linux")]

use std::cell::Cell;
use std::fs;
use std::path::{Path, PathBuf};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use blackbox_helper::platform::linux::sandbox::scope;

const SANDBOX: &str = env!("CARGO_BIN_EXE_blackbox-sandbox");
const HEADER: &str = "# blackbox-sandbox policy 1\n# test. sha256:0123456789abcdef\n";
/// How long a repair may take here before the test says the cover is lost (a loaded test machine).
const PATIENCE: Duration = Duration::from_secs(5);
/// How long an agent may take to start: the launcher's longest designed wait for its network rules, then a margin
/// for a loaded machine. WHY the launcher's wait (BB-LINUX-128): on a machine where the system protection helper
/// is installed and alive, a scoped launcher waits for the helper's rules for its policy before it starts the agent,
/// at most the longer of `scope::READY_WAIT` and `scope::ALIVE_WAIT` (both measured from the start, `scope::wait_ready`;
/// 15 s today), and the helper never binds a test policy's digest, so every scoped test agent there starts that late.
/// A 10 s deadline failed every such test with "did not start".
fn start_patience() -> Duration {
    scope::READY_WAIT.max(scope::ALIVE_WAIT) + Duration::from_secs(10)
}

fn namespaces_work() -> bool {
    let out = Command::new(SANDBOX).arg("probe").output().expect("probe runs");
    let probe: serde_json::Value = serde_json::from_slice(&out.stdout).expect("probe prints JSON");
    if probe["userns"] == true {
        return true;
    }
    assert!(std::env::var("BLACKBOX_REQUIRE_NETNS").as_deref() != Ok("1"), "namespaces must work here: {probe}");
    eprintln!("skipped: no unprivileged user namespaces here ({})", probe["why"]);
    false
}

/// What a test leaves running is stopped when it ends, passed or failed (BB-LINUX-128): every launcher of *policy*
/// is killed, and every agent scope they ran in is stopped. WHY the scope: the agent's own programs (a `setsid`
/// loop) are in no process group the test can signal, so a test that panicked before its own clean-up left them
/// running for good, in the same slice every later agent shares (they had loaded the test machine to 28).
struct Kept {
    policy: PathBuf,
}

impl Kept {
    fn new(policy: &Path) -> Kept {
        Kept { policy: policy.to_path_buf() }
    }
}

impl Drop for Kept {
    fn drop(&mut self) {
        stop_everything_of(&self.policy);
    }
}

/// The test policy's digest as a scope name carries it ([`HEADER`]'s sha256, cut as `scope::unit_name` cuts it).
const TEST_DIGEST: &str = "0123456789ab";

/// Kills every launcher of *policy* and stops each agent scope they are in (the scope's unit, from the
/// launcher's cgroup), then every EMPTY scope of the test policy's digest: a test that ended its launchers itself
/// leaves its scope empty but listed as active, and with no launcher left there is no other way to it. WHY empty
/// only: an empty scope runs nothing, so a parallel test's agent or another run's is never touched. Answers how
/// many scopes it stopped.
fn stop_everything_of(policy: &Path) -> usize {
    let launchers = launchers(policy);
    let mut units: Vec<String> = launchers.iter().filter_map(|pid| {
        let cgroup = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
        let unit = cgroup.trim().rsplit('/').next()?.to_string();
        (unit.starts_with(scope::UNIT_PREFIX) && unit.ends_with(".scope")).then_some(unit)
    }).collect();
    units.sort();
    units.dedup();
    for pid in launchers {
        // SAFETY: a launcher this test started (its command line names this test's policy).
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }
    units.extend(empty_test_scopes());
    units.sort();
    units.dedup();
    for unit in &units {
        let _ = Command::new("systemctl").args(["--user", "stop", unit]).stdout(Stdio::null()).stderr(Stdio::null()).status();
    }
    units.len()
}

/// Every scope of the test policy's digest that holds no process (its cgroup says `populated 0`).
fn empty_test_scopes() -> Vec<String> {
    let pattern = format!("{}{TEST_DIGEST}-*.scope", scope::UNIT_PREFIX);
    let Ok(listed) = Command::new("systemctl").args(["--user", "list-units", "--type=scope", "--no-legend", "--plain", &pattern]).output()
    else { return Vec::new() };
    String::from_utf8_lossy(&listed.stdout).lines().filter_map(|line| line.split_whitespace().next()).filter(|unit| {
        let group = Command::new("systemctl").args(["--user", "show", "-p", "ControlGroup", "--value", unit]).output();
        let events = group.ok().and_then(|out| fs::read_to_string(format!("/sys/fs/cgroup{}/cgroup.events", String::from_utf8_lossy(&out.stdout).trim())).ok());
        events.is_some_and(|events| events.lines().any(|line| line == "populated 0"))
    }).map(str::to_string).collect()
}

/// A sandboxed agent that runs one shell script after another, as told.
struct Agent {
    root: PathBuf,
    process: Child,
    asked: Cell<usize>,
    _kept: Kept,
}

impl Agent {
    /// Starts it in a fresh folder holding *files* (each with the text `old`), with the policy *lines*
    /// (`{root}` is that folder).
    fn start(name: &str, files: &[&str], lines: &str) -> Agent {
        Agent::start_in(Path::new(env!("CARGO_TARGET_TMPDIR")), name, files, lines)
    }

    fn start_in(base: &Path, name: &str, files: &[&str], lines: &str) -> Agent {
        let root = base.join(format!("bb-covers-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("work")).unwrap();
        fs::create_dir_all(root.join("sandbox")).unwrap();
        let root = fs::canonicalize(&root).unwrap();
        for file in files {
            fs::create_dir_all(root.join(file).parent().unwrap()).unwrap();
            fs::write(root.join(file), "old\n").unwrap();
        }
        let policy = root.join("sandbox/agent.policy");
        fs::write(&policy, format!("{HEADER}{}", lines.replace("{root}", root.to_str().unwrap()))).unwrap();
        let obey = "i=0; while :; do while [ ! -e work/do-$i ]; do sleep 0.01; done; \
                    sh work/do-$i > work/out-$i 2>&1; mv work/out-$i work/done-$i; i=$((i+1)); done";
        // The part that obeys is a program of its own session; the part in front can signal its whole group.
        let obey = &format!("setsid sh -c '{obey}' & while [ ! -e work/stop-the-group ]; do sleep 0.02; done; kill -STOP 0; wait");
        let process = Command::new(SANDBOX).arg("run").arg("--policy").arg(&policy).arg("--").args(["/bin/sh", "-c", obey])
            .current_dir(&root).stdin(Stdio::null()).process_group(0).spawn().unwrap();
        Agent { root, process, asked: Cell::new(0), _kept: Kept::new(&policy) }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    /// Has the agent run *script* (from the test's folder); what it printed.
    fn ask(&self, script: &str) -> String {
        let number = self.asked.replace(self.asked.get() + 1);
        fs::write(self.path("work/next"), script).unwrap();
        fs::rename(self.path("work/next"), self.path(&format!("work/do-{number}"))).unwrap();
        let done = self.path(&format!("work/done-{number}"));
        let end = Instant::now() + Duration::from_secs(30);
        while !done.exists() {
            assert!(Instant::now() < end, "the agent did not answer: {script}");
            std::thread::sleep(Duration::from_millis(5));
        }
        fs::read_to_string(done).unwrap()
    }

    /// Whether the agent can add to *file* (it is put back as it was when it could).
    fn writes(&self, file: &str) -> bool {
        self.ask(&format!("if (echo AGENT >> {file}) 2>/dev/null; then echo WROTE; fi")).contains("WROTE")
    }

    fn reads(&self, file: &str) -> bool {
        self.ask(&format!("cat {file} >/dev/null 2>&1 && echo READ")).contains("READ")
    }

    /// Waits until *closed* holds; panics with *what* when the place stays open.
    fn soon(&self, what: &str, closed: impl Fn(&Agent) -> bool) {
        let end = Instant::now() + PATIENCE;
        while !closed(self) {
            assert!(Instant::now() < end, "{what}");
        }
    }

    /// The first recorded event that *fits*, waited for.
    fn event(&self, fits: impl Fn(&serde_json::Value) -> bool) -> serde_json::Value {
        let end = Instant::now() + PATIENCE;
        loop {
            let names = fs::read_dir(self.path("sandbox/cover-events")).into_iter().flatten().filter_map(Result::ok);
            let mut events = names.filter(|entry| entry.path().extension().is_some_and(|kind| kind == "json"))
                .map(|entry| serde_json::from_str(&fs::read_to_string(entry.path()).unwrap()).unwrap());
            if let Some(event) = events.find(&fits) {
                return event;
            }
            assert!(Instant::now() < end, "no such event was recorded");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// The person's atomic save of *file*: a new file renamed over it.
    fn save(&self, file: &str, text: &str) {
        let new = self.path(&format!("{file}.new"));
        fs::write(&new, text).unwrap();
        fs::rename(new, self.path(file)).unwrap();
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        // SAFETY: the process group this test started: every launcher in front, and the agent's process 1,
        // whose end ends every program of the agent.
        unsafe { libc::kill(-(self.process.id() as i32), libc::SIGKILL) };
        let _ = self.process.wait();
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn a_file_saved_by_a_rename_is_closed_again() {
    if !namespaces_work() {
        return;
    }
    let agent = Agent::start("save", &["config.yaml", "key"], "ro-file {root}/config.yaml\nhide-file {root}/key\n");
    assert!(!agent.writes("config.yaml") && !agent.reads("key"), "the control: closed at the start");
    for round in 0..3 {
        agent.save("config.yaml", &format!("person {round}\n"));
        agent.save("key", &format!("secret {round}\n"));
        agent.soon("a replaced read-only file stays writable", |agent| !agent.writes("config.yaml"));
        agent.soon("a replaced hidden file stays readable", |agent| !agent.reads("key"));
    }
    assert!(agent.ask("cat config.yaml").contains("person 2"), "the agent reads the person's newest version");
}

#[test]
fn a_file_moved_to_a_backup_and_written_again_is_closed_again() {
    if !namespaces_work() {
        return;
    }
    // vim's default save: the old file becomes the backup, with the mount still on it.
    let agent = Agent::start("vim", &["rc", "key"], "ro-file {root}/rc\nhide-file {root}/key\n");
    assert!(!agent.writes("rc") && !agent.reads("key"));
    for name in ["rc", "key"] {
        fs::rename(agent.path(name), agent.path(&format!("{name}~"))).unwrap();
        fs::write(agent.path(name), "new\n").unwrap();
    }
    agent.soon("a read-only file written anew stays writable", |agent| !agent.writes("rc"));
    agent.soon("a hidden file written anew stays readable", |agent| !agent.reads("key"));
}

#[test]
fn a_file_deleted_and_made_again_later_is_closed_again() {
    if !namespaces_work() {
        return;
    }
    let agent = Agent::start("delete", &["rc", "socket"], "ro-file {root}/rc\nhide-socket {root}/socket\n");
    assert!(!agent.writes("rc") && !agent.reads("socket"));
    fs::remove_file(agent.path("rc")).unwrap();
    fs::remove_file(agent.path("socket")).unwrap();
    assert!(agent.ask("test -e rc || echo GONE").contains("GONE"));
    fs::write(agent.path("rc"), "new\n").unwrap();
    fs::write(agent.path("socket"), "new\n").unwrap();
    agent.soon("a read-only file made again stays writable", |agent| !agent.writes("rc"));
    agent.soon("a hidden file made again stays readable", |agent| !agent.reads("socket"));
}

#[test]
fn a_folder_moved_aside_and_made_again_is_closed_again_with_what_is_in_it() {
    if !namespaces_work() {
        return;
    }
    let agent = Agent::start("folder", &["start/item", "start/key", "above/below/rc"],
                             "startup-ro {root}/start\nhide-file {root}/start/key\nro-file {root}/above/below/rc\n");
    assert!(!agent.writes("start/item") && !agent.reads("start/key") && !agent.writes("above/below/rc"));
    for (folder, files) in [("start", &["item", "key"][..]), ("above", &["below/rc"])] {
        fs::rename(agent.path(folder), agent.path(&format!("{folder}.old"))).unwrap();
        for file in files {
            let path = agent.path(folder).join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, "new\n").unwrap();
        }
    }
    agent.soon("a read-only folder made again stays writable", |agent| !agent.writes("start/item"));
    agent.soon("a hidden file in it stays readable", |agent| !agent.reads("start/key"));
    agent.soon("a file under a folder moved aside stays writable", |agent| !agent.writes("above/below/rc"));
    assert!(agent.ask("touch above/below/mine && echo MADE").contains("MADE"), "what was open stays open");
}

#[test]
fn a_repaired_cover_can_not_be_lifted_and_the_person_never_meets_it() {
    if !namespaces_work() {
        return;
    }
    let agent = Agent::start("lift", &["rc", "key"], "ro-file {root}/rc\nhide-file {root}/key\nnested refuse\n");
    assert!(!agent.writes("rc") && !agent.reads("key"), "the control: closed at the start");
    agent.save("rc", "new\n");
    agent.save("key", "new\n");
    agent.soon("not closed again", |agent| !agent.writes("rc") && !agent.reads("key"));
    agent.ask("umount rc key; umount -l rc key; mount -o remount,rw,bind rc; unshare -Urm umount rc key; mv -f work/next rc; rm -f rc key");
    assert!(!agent.writes("rc") && !agent.reads("key"), "the agent lifted a repaired cover");
    let outside = fs::read_to_string("/proc/self/mountinfo").unwrap();
    assert!(!outside.contains("bb-covers-lift"), "a repair reached the person's own mounts: {outside}");
    fs::write(agent.path("rc"), "the person writes\n").unwrap();
}

#[test]
fn many_saves_in_a_row_end_closed() {
    if !namespaces_work() {
        return;
    }
    let agent = Agent::start("many", &["config.yaml"], "ro-file {root}/config.yaml\n");
    assert!(!agent.writes("config.yaml"));
    // WHY this many: a save that lands between the launcher's two calls was taken for a refused mount, and
    // the agent was stopped for nothing.
    for round in 0..5000 {
        agent.save("config.yaml", &format!("person {round}\n"));
    }
    agent.soon("not closed after many saves", |agent| !agent.writes("config.yaml"));
    agent.soon("the agent does not see the last save", |agent| agent.ask("cat config.yaml").contains("person 4999"));
    let mounts = agent.ask("grep -c bb-covers-many /proc/self/mountinfo");
    assert!(mounts.trim().parse::<u32>().unwrap() < 10, "covers pile up: {mounts}");
}

#[test]
fn a_deleted_place_with_a_placeholder_gets_it_back_closed() {
    if !namespaces_work() {
        return;
    }
    // Placeholders are only ever made under the person's own home.
    let home = PathBuf::from(std::env::var("HOME").unwrap());
    let agent = Agent::start_in(&home, "placeholder", &["rc"], "ro-file {root}/rc\nplaceholder 600 23 {root}/rc\n");
    assert!(!agent.writes("rc"));
    fs::remove_file(agent.path("rc")).unwrap();
    let end = Instant::now() + Duration::from_secs(10);
    while !agent.path("rc").exists() {
        assert!(Instant::now() < end, "the placeholder was not made again");
        std::thread::sleep(Duration::from_millis(20));
    }
    agent.soon("the placeholder is open", |agent| !agent.writes("rc"));
    assert_eq!(fs::read_to_string(agent.path("rc")).unwrap(), "#");
}

#[test]
fn a_lost_cover_is_recorded_with_the_place_and_how_long_it_was_open() {
    if !namespaces_work() {
        return;
    }
    let agent = Agent::start("event", &["rc"], "ro-file {root}/rc\nro {root}/sandbox\n");
    assert!(!agent.writes("rc"));
    agent.save("rc", "new\n");
    let event = agent.event(|event| event["place"].as_str().unwrap().ends_with("/rc"));
    assert_eq!((event["cover"].as_str(), event["result"].as_str()), (Some("read-only"), Some("closed")));
    assert!(event["open_ms"].as_u64().is_some_and(|open| open < 5_000), "{event}");
    assert_eq!(event["held"].as_array().map(Vec::len), Some(0));
    assert!(agent.ask("touch sandbox/cover-events/x || echo REFUSED").contains("REFUSED"), "the agent can not write events");
}

#[test]
fn a_program_that_opened_the_place_in_the_gap_is_named() {
    if !namespaces_work() {
        return;
    }
    let agent = Agent::start("held", &["rc"], "ro-file {root}/rc\n");
    agent.ask("cat > work/grab <<'E'\nuntil { exec 7>>rc; } 2>/dev/null; do :; done\ntouch work/got; sleep 60\nE\nbash work/grab >/dev/null 2>&1 &");
    let end = Instant::now() + Duration::from_secs(30);
    while !agent.path("work/got").exists() {
        assert!(Instant::now() < end, "the agent did not open it in 30 s: nothing to test here");
        agent.save("rc", "new\n");
        std::thread::sleep(Duration::from_millis(50));
    }
    let event = agent.event(|event| !event["held"].as_array().unwrap().is_empty());
    assert!(event["held"].as_array().unwrap().iter().any(|one| one["program"] == "bash"), "{event}");
}

#[test]
fn the_agent_ends_with_the_launcher_that_keeps_its_covers() {
    if !namespaces_work() {
        return;
    }
    let agent = Agent::start("end", &["rc"], "ro-file {root}/rc\n");
    agent.ask("(while :; do touch work/alive; sleep 0.05; done) >/dev/null 2>&1 &");
    // Every launcher process of this test that is outside the agent: the started one and, with a user
    // manager, the one inside the scope.
    let policy = agent.path("sandbox/agent.policy");
    let own = fs::read_link("/proc/self/ns/pid").unwrap();
    for entry in fs::read_dir("/proc").unwrap().filter_map(Result::ok) {
        let Some(pid) = entry.file_name().to_str().and_then(|name| name.parse::<i32>().ok()) else { continue };
        let line = fs::read(entry.path().join("cmdline")).unwrap_or_default();
        let outside = fs::read_link(entry.path().join("ns/pid")).is_ok_and(|pids| pids == own);
        if outside && String::from_utf8_lossy(&line).contains(policy.to_str().unwrap()) && pid != std::process::id() as i32 {
            // SAFETY: a launcher this test started.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
    }
    let end = Instant::now() + PATIENCE;
    loop {
        let _ = fs::remove_file(agent.path("work/alive"));
        std::thread::sleep(Duration::from_millis(400));
        if !agent.path("work/alive").exists() {
            break;
        }
        assert!(Instant::now() < end, "the agent runs on without its launcher");
    }
}

/// A watch needs the right to read, and a full policy always names a place of root's the person can not
/// read (a service's socket): the launcher then said this machine had run out of watches.
#[test]
fn a_place_the_person_can_not_read_is_not_taken_for_a_lack_of_watches() {
    if !namespaces_work() {
        return;
    }
    let agent = Agent::start("unread", &["rc"], "ro-file {root}/rc\nhide-file /etc/shadow\n");
    assert!(!agent.writes("rc"));
    let out = Command::new(SANDBOX).arg("run").arg("--policy").arg(agent.path("sandbox/agent.policy")).args(["--", "/bin/true"]).output().unwrap();
    let said = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success() && !said.contains("file watches"), "{said}");
}

/// The launchers of *policy* outside the agent (the one in front, and the one that keeps the covers).
fn launchers(policy: &Path) -> Vec<i32> {
    let own = fs::read_link("/proc/self/ns/pid").unwrap();
    fs::read_dir("/proc").unwrap().filter_map(Result::ok).filter_map(|entry| {
        let pid = entry.file_name().to_str()?.parse::<i32>().ok()?;
        let line = fs::read(entry.path().join("cmdline")).ok()?;
        let outside = fs::read_link(entry.path().join("ns/pid")).is_ok_and(|pids| pids == own);
        (outside && pid != std::process::id() as i32 && String::from_utf8_lossy(&line).contains(policy.to_str()?)).then_some(pid)
    }).collect()
}

impl Agent {
    /// Whether the launcher in front has ended within [`PATIENCE`]; its exit code.
    fn ended(&mut self) -> Option<i32> {
        let end = Instant::now() + PATIENCE;
        while Instant::now() < end {
            if let Some(status) = self.process.try_wait().unwrap() {
                return status.code();
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        None
    }
}

#[test]
fn a_signal_to_the_agents_whole_group_does_not_stop_the_keeping() {
    if !namespaces_work() {
        return;
    }
    let agent = Agent::start("group", &["rc"], "ro-file {root}/rc\n");
    assert!(!agent.writes("rc"));
    fs::write(agent.path("work/stop-the-group"), "").unwrap();
    std::thread::sleep(Duration::from_millis(300));
    agent.save("rc", "new\n");
    agent.soon("the agent stopped its launcher, and a saved file stays open", |agent| !agent.writes("rc"));
}

#[test]
fn a_launcher_stopped_from_outside_goes_on_at_once() {
    if !namespaces_work() {
        return;
    }
    let agent = Agent::start("cont", &["rc"], "ro-file {root}/rc\n");
    assert!(!agent.writes("rc"));
    for pid in launchers(&agent.path("sandbox/agent.policy")).into_iter().filter(|pid| *pid != agent.process.id() as i32) {
        // SAFETY: a launcher this test started.
        unsafe { libc::kill(pid, libc::SIGSTOP) };
    }
    agent.save("rc", "new\n");
    agent.soon("a stopped launcher left a saved file open", |agent| !agent.writes("rc"));
}

#[test]
fn ctrl_z_in_the_terminal_does_not_stop_the_keeping() {
    if !namespaces_work() {
        return;
    }
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("bb-covers-tty-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("sandbox")).unwrap();
    let root = fs::canonicalize(&root).unwrap();
    fs::write(root.join("rc"), "old\n").unwrap();
    let policy = root.join("sandbox/agent.policy");
    fs::write(&policy, format!("{HEADER}ro-file {}/rc\n", root.display())).unwrap();
    let _kept = Kept::new(&policy);
    // The agent in front of the terminal, and a program of its own session that tries the file for ever. An
    // interactive shell starts it: only a job of one is stopped by the terminal.
    fs::write(root.join("agent.sh"), "setsid sh -c 'while :; do (echo AGENT >> rc) 2>/dev/null && touch wrote; touch tried; sleep 0.01; done' & sleep 60\n").unwrap();
    let (mut master, mut slave) = (0, 0);
    // SAFETY: openpty fills two descriptors; the child only makes async-signal-safe calls before its exec.
    let mut child = unsafe {
        assert_eq!(libc::openpty(&mut master, &mut slave, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()), 0);
        let mut command = Command::new("/bin/bash");
        command.args(["--norc", "--noprofile", "-i"]).current_dir(&root);
        command.pre_exec(move || {
            libc::setsid();
            libc::ioctl(slave, libc::TIOCSCTTY as _, 0);
            (0..3).for_each(|fd| { libc::dup2(slave, fd); });
            Ok(())
        });
        command.spawn().unwrap()
    };
    let line = format!("{SANDBOX} run --policy {} -- /bin/sh agent.sh\n", policy.display());
    // SAFETY: bytes into the terminal this test made.
    unsafe { libc::write(master, line.as_ptr().cast(), line.len()) };
    let end = Instant::now() + start_patience();
    while !root.join("tried").exists() {
        assert!(Instant::now() < end, "the agent did not start");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!root.join("wrote").exists(), "the control: closed at the start");
    // SAFETY: one byte into the terminal this test made.
    unsafe { libc::write(master, b"\x1a".as_ptr().cast(), 1) };
    std::thread::sleep(Duration::from_millis(300));
    fs::write(root.join("new"), "new\n").unwrap();
    fs::rename(root.join("new"), root.join("rc")).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let _ = fs::remove_file(root.join("wrote"));
    let _ = fs::remove_file(root.join("tried"));
    std::thread::sleep(Duration::from_millis(300));
    let (tried, wrote) = (root.join("tried").exists(), root.join("wrote").exists());
    let stopped = launchers(&policy).into_iter().filter(|pid| fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| stat.contains(") T "))).count();
    for pid in launchers(&policy) {
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }
    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_dir_all(&root);
    assert!(stopped > 0, "the control: the terminal stopped the job");
    assert!(tried && !wrote, "after Ctrl-Z a saved file stays open to the agent's other programs (tried: {tried})");
}

#[test]
fn a_link_put_at_the_place_ends_the_agent_and_closes_nothing_else() {
    if !namespaces_work() {
        return;
    }
    let mut agent = Agent::start("linked", &["rc", "other"], "ro-file {root}/rc\n");
    assert!(!agent.writes("rc") && agent.writes("other"));
    std::os::unix::fs::symlink("other", agent.path("new")).unwrap();
    fs::rename(agent.path("new"), agent.path("rc")).unwrap();
    let event = agent.event(|event| event["place"].as_str().unwrap().ends_with("/rc"));
    assert_eq!(event["result"], "stopped", "{event}");
    assert_eq!(agent.ended(), Some(126));
}

#[test]
fn a_dotfile_that_is_a_link_can_not_be_swapped_by_the_agent() {
    if !namespaces_work() {
        return;
    }
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("bb-covers-dotlink-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("sandbox")).unwrap();
    fs::create_dir_all(root.join("dot/git")).unwrap();
    let root = fs::canonicalize(&root).unwrap();
    for file in ["dot/rc", "dot/git/config"] {
        fs::write(root.join(file), "mine\n").unwrap();
    }
    std::os::unix::fs::symlink("dot/rc", root.join("rc")).unwrap();
    std::os::unix::fs::symlink("dot/git", root.join("git")).unwrap();
    let policy = root.join("sandbox/agent.policy");
    let at = root.display();
    fs::write(&policy, format!("{HEADER}ro-file {at}/rc\nro-file {at}/dot/rc\nro-file {at}/git/config\n")).unwrap();
    let script = "rm -f rc git; ln -s x y && mv -T y rc; mv git g2; echo A > rc; echo A > git/config; cat rc git/config; echo A > dot/mine && echo OPEN";
    let out = Command::new(SANDBOX).arg("run").arg("--policy").arg(&policy).arg("--").args(["/bin/sh", "-c", script]).current_dir(&root).output().unwrap();
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    let kept = fs::read_link(root.join("rc")).is_ok() && fs::read_link(root.join("git")).is_ok();
    let _ = fs::remove_dir_all(&root);
    assert!(kept && said.contains("mine\nmine\nOPEN"), "{said}{}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn a_save_while_the_agent_starts_leaves_nothing_open() {
    if !namespaces_work() {
        return;
    }
    for round in 0..15 {
        let name = format!("startup-{round}");
        let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("bb-covers-{name}-{}", std::process::id()));
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (until, at) = (stop.clone(), root.clone());
        let saver = std::thread::spawn(move || {
            while !until.load(std::sync::atomic::Ordering::Relaxed) {
                if at.join("work").exists() && at.join("rc").exists() && fs::write(at.join("rc.new"), "new\n").is_ok() {
                    let _ = fs::rename(at.join("rc.new"), at.join("rc"));
                }
            }
        });
        let agent = Agent::start(&name, &["rc"], "ro-file {root}/rc\n");
        agent.ask("true");   // it has started
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        saver.join().unwrap();
        agent.soon("a file saved while the agent started stays open to it", |agent| !agent.writes("rc"));
    }
}

#[test]
fn what_is_under_a_new_cover_is_said_to_be_as_left_only_when_that_is_known() {
    if !namespaces_work() {
        return;
    }
    let agent = Agent::start("content", &["rc", "vim"], "ro-file {root}/rc\nro-file {root}/vim\n");
    assert!(!agent.writes("rc") && !agent.writes("vim"));
    agent.save("rc", "new\n");
    assert_eq!(agent.event(|event| event["place"].as_str().unwrap().ends_with("/rc"))["content"], "as-left");
    fs::rename(agent.path("vim"), agent.path("vim~")).unwrap();
    fs::write(agent.path("vim"), "new\n").unwrap();
    assert_eq!(agent.event(|event| event["place"].as_str().unwrap().ends_with("/vim"))["content"], "written-anew");
}

#[test]
fn a_launcher_killed_while_it_starts_leaves_no_agent_behind() {
    if !namespaces_work() {
        return;
    }
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("bb-covers-killed-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("sandbox")).unwrap();
    let root = fs::canonicalize(&root).unwrap();
    fs::write(root.join("rc"), "old\n").unwrap();
    let policy = root.join("sandbox/agent.policy");
    fs::write(&policy, format!("{HEADER}ro-file {}/rc\n", root.display())).unwrap();
    let _kept = Kept::new(&policy);
    let mark = format!("86{}", std::process::id());
    for round in 0..80u64 {
        let mut child = Command::new(SANDBOX).arg("run").arg("--policy").arg(&policy).arg("--").args(["/bin/sleep", &mark])
            .stderr(Stdio::null()).spawn().unwrap();
        std::thread::sleep(Duration::from_micros(round * 400));
        // Inner launchers first: killing the one in front first would let it see nothing.
        for _ in 0..3 {
            for pid in launchers(&policy) {
                // SAFETY: a launcher this test started.
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
        }
        let _ = child.wait();
    }
    std::thread::sleep(Duration::from_millis(500));
    let left: Vec<String> = fs::read_dir("/proc").unwrap().filter_map(Result::ok)
        .filter_map(|entry| fs::read(entry.path().join("cmdline")).ok()).map(|line| String::from_utf8_lossy(&line).replace('\0', " "))
        .filter(|line| line.starts_with("/bin/sleep") && line.contains(&mark)).collect();
    let _ = fs::remove_dir_all(&root);
    assert!(left.is_empty(), "{} agents run on without a launcher", left.len());
}

/// A program of the agent's own session keeps writing a mark while *end* ends things; answers whether it
/// still writes afterwards, and whether the launcher in front still runs. Without a scope (*scoped* false)
/// the launcher forks a front of its own. Once `go` exists the agent's shell leaves its group and a
/// program left in it sends the whole group SIGKILL.
fn after_the_end(name: &str, scoped: bool, end: impl FnOnce(&mut Child, &Path)) -> (bool, bool) {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("bb-covers-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("sandbox")).unwrap();
    let root = fs::canonicalize(&root).unwrap();
    fs::write(root.join("rc"), "old\n").unwrap();
    let policy = root.join("sandbox/agent.policy");
    fs::write(&policy, format!("{HEADER}ro-file {}/rc\n", root.display())).unwrap();
    let _kept = Kept::new(&policy);
    let script = "setsid sh -c 'while :; do touch alive; sleep 0.02; done' & while [ ! -e go ]; do sleep 0.02; done; (sleep 0.2; kill -KILL 0) & exec setsid sleep 60";
    let mut command = Command::new(SANDBOX);
    command.arg("run").arg("--policy").arg(&policy).arg("--").args(["/bin/sh", "-c", script]).current_dir(&root).process_group(0);
    if !scoped {
        command.env("XDG_RUNTIME_DIR", root.join("no-runtime")).env_remove("DBUS_SESSION_BUS_ADDRESS");
    }
    let mut front = command.spawn().unwrap();
    let started = Instant::now() + start_patience();
    while !root.join("alive").exists() {
        assert!(Instant::now() < started, "the agent did not start");
        std::thread::sleep(Duration::from_millis(10));
    }
    end(&mut front, &root);
    std::thread::sleep(Duration::from_millis(800));
    let _ = fs::remove_file(root.join("alive"));
    std::thread::sleep(Duration::from_millis(500));
    let (writes, front_runs) = (root.join("alive").exists(), front.try_wait().unwrap().is_none());
    for pid in launchers(&policy) {
        // SAFETY: a launcher this test started.
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }
    let _ = front.wait();
    let _ = fs::remove_dir_all(&root);
    (writes, front_runs)
}

#[test]
fn the_agent_ends_when_the_launcher_in_front_is_killed() {
    if !namespaces_work() {
        return;
    }
    for scoped in [true, false] {
        let (writes, _) = after_the_end(&format!("front-killed-{scoped}"), scoped, |front, _| {
            let _ = front.kill();
            let _ = front.wait();
        });
        assert!(!writes, "the agent runs on without its launchers (scope: {scoped})");
    }
}

#[test]
fn an_agent_that_kills_its_own_process_group_does_not_run_on_unkept() {
    if !namespaces_work() {
        return;
    }
    for scoped in [true, false] {
        // Below 6.12 the signal reaches the launcher in front; from 6.12 Landlock keeps it inside the agent.
        let (writes, front_runs) = after_the_end(&format!("group-killed-{scoped}"), scoped, |_, root| fs::write(root.join("go"), "").unwrap());
        assert!(front_runs || !writes, "the agent runs on without its launchers (scope: {scoped})");
    }
}

#[test]
fn a_write_in_the_moment_and_closed_again_is_recorded_as_a_change() {
    if !namespaces_work() {
        return;
    }
    let agent = Agent::start("wrote", &["rc"], "ro-file {root}/rc\n");
    assert!(!agent.writes("rc"));
    // Writes whenever it can and closes the file again at once: nothing of it is held afterwards.
    agent.ask("(while [ ! -e work/stop ]; do (echo AGENT >> rc) 2>/dev/null && echo x >> work/won; done) >/dev/null 2>&1 &");
    for round in 0..300 {
        agent.save("rc", &format!("person {round}\n"));
        std::thread::sleep(Duration::from_millis(3));
    }
    fs::write(agent.path("work/stop"), "").unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let won = fs::read_to_string(agent.path("work/won")).unwrap_or_default().lines().count();
    assert!(won > 0, "the agent never wrote in the moment: nothing to test here");
    let changed = agent.event(|event| event["content"] == "changed");
    assert!(changed["held"].as_array().unwrap().is_empty(), "{changed}");
}

