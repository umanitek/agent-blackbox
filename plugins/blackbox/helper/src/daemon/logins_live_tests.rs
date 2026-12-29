//! Quick SSH logins against a REAL sshd and the REAL journal (BB-230): a login with a key that is not approved is
//! told however short it was, once, also when the helper restarts in the middle; an approved key's never is.
//!
//! Needs root, sshd and a kept journal: without them it returns, unless `BLACKBOX_REQUIRE_SSHD=1` is set (LES-257).
//! Its sshd listens on 127.0.0.1 only, with keys made for the run; the system's own SSH files are not touched
//! (level flag).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use super::access::{cycle, Access};
use crate::platform::SystemEnforcer;
use crate::ssh_access::plan::{AccessPlan, Approved, FreezePlan};
use crate::State;

const PORT: &str = "2299";

struct Bench {
    dir: PathBuf,
    sshd: Child,
}

impl Drop for Bench {
    fn drop(&mut self) {
        let _ = self.sshd.kill();
        let _ = self.sshd.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn run(program: &str, args: &[&str]) -> String {
    let out = Command::new(program).args(args).stdin(Stdio::null()).output().unwrap();
    assert!(out.status.success(), "{program} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

impl Bench {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("bb-logins-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::create_dir_all("/run/sshd").unwrap();
        for key in ["host", "approved", "other"] {
            run("ssh-keygen", &["-q", "-t", "ed25519", "-N", "", "-C", key, "-f", dir.join(key).to_str().unwrap()]);
        }
        let keys = ["approved", "other"].map(|key| fs::read_to_string(dir.join(format!("{key}.pub"))).unwrap()).concat();
        fs::write(dir.join("keys"), keys).unwrap();
        let at = |name: &str| dir.join(name).display().to_string();
        fs::write(dir.join("config"), format!(
            "Port {PORT}\nListenAddress 127.0.0.1\nHostKey {}\nAuthorizedKeysFile {}\nPidFile none\nStrictModes no\nUsePAM no\n\
             PermitRootLogin yes\nPasswordAuthentication no\n", at("host"), at("keys"))).unwrap();
        let sshd = Command::new("/usr/sbin/sshd").args(["-D", "-f", &at("config")]).stdin(Stdio::null()).spawn().unwrap();
        let bench = Bench { dir, sshd };
        for _ in 0..50 {
            if std::net::TcpStream::connect(format!("127.0.0.1:{PORT}")).is_ok() { return bench; }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("the test's sshd does not answer");
    }

    fn fingerprint(&self, key: &str) -> String {
        run("ssh-keygen", &["-lf", self.dir.join(format!("{key}.pub")).to_str().unwrap()]).split_whitespace().nth(1).unwrap().into()
    }

    /// Logs in with *key*, runs one short command and leaves.
    fn login(&self, key: &str) {
        run("ssh", &["-F", "none", "-p", PORT, "-i", self.dir.join(key).to_str().unwrap(), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
                     "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "root@127.0.0.1", "true"]);
    }
}

fn started(approved: &str) -> Access {
    let mut access = Access::default();
    let entry = Approved { fingerprint: approved.into(), kind: "key".into(), ..Default::default() };
    access.take_plan(AccessPlan { level: "flag".into(), approved: vec![entry], ..Default::default() }, FreezePlan::default());
    access
}

/// The helper's own pace (one cycle a second) for *seconds*.
fn looks(access: &mut Access, state: &mut State, seconds: u64) {
    for _ in 0..seconds {
        cycle(&SystemEnforcer, access, state, crate::state::now());
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn told(access: &Access, fingerprint: &str) -> usize {
    access.events.iter().filter(|event| event["kind"] == "ssh_unapproved_session" && event["fingerprint"] == fingerprint).count()
}

#[test]
fn every_quick_login_with_an_unapproved_key_is_told_once_also_over_a_restart() {
    // SAFETY: geteuid has no preconditions.
    let able = unsafe { libc::geteuid() } == 0 && Path::new("/usr/sbin/sshd").exists() && Path::new("/run/systemd/journal/socket").exists();
    if !able {
        assert!(std::env::var_os("BLACKBOX_REQUIRE_SSHD").is_none(), "needs root, sshd and the journal");
        return;
    }
    let bench = Bench::new();
    let (approved, other) = (bench.fingerprint("approved"), bench.fingerprint("other"));
    let (mut access, mut state) = (started(&approved), State::default());
    looks(&mut access, &mut state, 2);
    std::thread::scope(|scope| {
        scope.spawn(|| for turn in 0..6 {
            bench.login("other");
            if turn % 3 == 0 { bench.login("approved"); }
            std::thread::sleep(Duration::from_millis(400));
        });
        looks(&mut access, &mut state, 5);
    });
    // The helper dies before any report was taken; three more log in while it is away.
    let mut state: State = serde_json::from_str(&serde_json::to_string(&state).unwrap()).unwrap();
    for _ in 0..3 { bench.login("other"); }
    let mut access = started(&approved);
    std::thread::scope(|scope| {
        scope.spawn(|| for _ in 0..3 { bench.login("other"); });
        looks(&mut access, &mut state, 8);
    });
    assert_eq!(told(&access, &approved), 0, "an approved key's quick login is no finding");
    assert_eq!(told(&access, &other), 12, "{:?}", access.events);
}
