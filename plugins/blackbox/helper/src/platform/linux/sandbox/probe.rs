//! `blackbox-sandbox probe`: what this machine lets the sandbox do, as one JSON object the plugin
//! reads (`shields/files/sandbox/platform/linux` — `unavailable()` and the status page say each
//! layer is enforced or why not):
//!
//! ```json
//! {"format": 1, "kernel": "6.8.0-49-generic", "userns": true, "why": "",
//!  "apparmor_userns_restricted": false, "landlock_abi": 4, "signals": "pid-namespace",
//!  "fresh_proc": true, "abstract_sockets": "reachable", "seccomp": true, "scope": true,
//!  "helper_rules": false, "minimal_dev": true}
//! ```
//!
//! `fresh_proc` is proven too (below kernel 6.12 only; `null` where Landlock's scope does the job):
//! a child enters a user, mount AND PID namespace and its first child mounts a fresh `/proc` there,
//! as the launcher's process 1 does. The kernel refuses one wherever the existing `/proc` has
//! overmounts (LXD and LXC's lxcfs, hardened setups) — and there the launcher refuses to start an
//! agent, which would otherwise still reach every program outside through `/proc/<pid>/root`.
//!
//! `userns` is proven, not guessed: a child process really enters a user and mount namespace and
//! changes a mount there (Ubuntu 24.04's AppArmor restriction lets `unshare` succeed and refuses
//! the mount — the only reliable test).

use std::path::Path;

use serde::Serialize;
use serde_json::json;

use super::scope;
use super::system::{self, Ids};

/// Ubuntu's switch for AppArmor's restriction of unprivileged user namespaces.
pub const APPARMOR_USERNS: &str = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns";
/// The first Landlock ABI with scopes (kernel 6.12).
pub const SCOPE_ABI: i64 = 6;

/// What the probe found.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Probe {
    pub format: u32,
    pub kernel: String,
    pub userns: bool,
    /// Why the sandbox can not start here ("" when it can).
    pub why: String,
    /// Whether the machine ran short of something while this was tried: the answer then says nothing
    /// about what it can do, and the plugin keeps the one before.
    pub short: bool,
    pub apparmor_userns_restricted: Option<bool>,
    pub landlock_abi: i64,
    /// What keeps an agent from the programs outside, only where it holds: `landlock-scope`,
    /// `pid-namespace` (a fresh `/proc` proven) or `none` ([`signals`]).
    pub signals: String,
    /// Whether a fresh `/proc` mounts in a new PID namespace here, tried on every kernel (None only
    /// where the namespaces themselves fail). False below 6.12: the launcher refuses to start an
    /// agent; false on 6.12+: the agent runs with the host's /proc and the status claims no /proc.
    pub fresh_proc: Option<bool>,
    /// `landlock-scope` or `reachable`.
    pub abstract_sockets: String,
    pub seccomp: bool,
    /// Whether agents get their own cgroup scope (`systemd-run --user`).
    pub scope: bool,
    /// Whether the root helper's per-agent network rules are there.
    pub helper_rules: bool,
    /// This launcher gives each agent its own minimal `/dev` ([`super::dev`]): an older one ran it on
    /// the host's, hiding a list (the plugin keeps the list for it and says which on the status page).
    pub minimal_dev: bool,
    /// This launcher reads the policy's `nested allow|refuse` line (DEC-165): the plugin writes it
    /// only then (an older launcher refuses a policy with a line it does not know).
    pub nested_switch: bool,
    /// This launcher makes missing placeholders at every start (`placeholder` lines): the plugin
    /// writes them only when this is true, so an older launcher is never handed a line it refuses.
    pub placeholders: bool,
    /// This launcher reads `pin-writable` lines (BB-LINUX-077): the plugin writes them, and the
    /// read-only `profiles/` they go with, only when this is true.
    pub pin_writable: bool,
    /// Whether this kernel can do what keeping the covers on needs (Linux 5.8: [`super::exact::supported`]).
    /// Without it no agent is started, and the plugin says the sandbox is not available.
    pub keeps_covers: bool,
    /// This launcher reads `must-close` and `accept-open` lines: the plugin writes them only then.
    pub must_close: bool,
}

fn apparmor_restricted() -> Option<bool> {
    std::fs::read_to_string(APPARMOR_USERNS).ok().map(|text| text.trim() == "1")
}

/// How the namespace test ended (the child's exit code).
const USERNS_OK: i32 = 0;
const USERNS_REFUSED: i32 = 1;
const USERNS_MOUNT_REFUSED: i32 = 3;
const FRESH_PROC_REFUSED: i32 = 4;
const RAN_SHORT: i32 = 5;

/// *code*, or [`RAN_SHORT`] when this process ran short of something on the way to it.
fn or_short(code: i32) -> i32 {
    if code != USERNS_OK && system::ran_short() { RAN_SHORT } else { code }
}

/// Waits for *child*; its exit code, or *otherwise* when it did not exit normally.
fn exit_code(child: libc::pid_t, otherwise: i32) -> i32 {
    let mut status = 0;
    // SAFETY: waitpid on a child of this process, into a local.
    unsafe { libc::waitpid(child, &mut status, 0) };
    if libc::WIFEXITED(status) { libc::WEXITSTATUS(status) } else { otherwise }
}

/// Mounts a fresh `/proc` the way the launcher's process 1 does (user + mount + PID namespace,
/// then in the namespace's first process); the exit code of that process (0: it mounted).
fn try_fresh_proc() -> i32 {
    let ids = Ids::current();
    // SAFETY: each child only makes the calls below and exits; the probe is single-threaded.
    match unsafe { libc::fork() } {
        0 => {
            if system::enter_namespaces(ids, libc::CLONE_NEWNS | libc::CLONE_NEWPID).is_err() || system::make_root_slave().is_err() {
                unsafe { libc::_exit(or_short(USERNS_REFUSED)) }
            }
            let code = match unsafe { libc::fork() } {
                0 => unsafe { libc::_exit(if system::mount_fresh_proc().is_ok() { USERNS_OK } else { or_short(FRESH_PROC_REFUSED) }) },
                first if first > 0 => exit_code(first, FRESH_PROC_REFUSED),
                _ => RAN_SHORT,
            };
            unsafe { libc::_exit(code) }
        }
        child if child > 0 => exit_code(child, FRESH_PROC_REFUSED),
        _ => RAN_SHORT,
    }
}

/// The probe's `signals`: what keeps an agent from the programs outside, only where it holds —
/// `none` where no fresh `/proc` mounts (DEC-160: the launcher then starts no agent at all).
pub fn signals(scoped: bool, fresh_proc: Option<bool>) -> &'static str {
    match (scoped, fresh_proc) {
        (true, _) => "landlock-scope",
        (false, Some(true)) => "pid-namespace",
        _ => "none",
    }
}

/// The probe's `fresh_proc`: None where the namespaces themselves fail (nothing was tried: `userns`
/// and its `why` say so — review: false there made the status page give LXD's /proc reason on a
/// machine whose AppArmor refuses user namespaces), else what *mounts* proved — on every kernel.
/// WHY on 6.12+ too (security finding, Linux /proc cmdline): Landlock's scope refuses signals and
/// ptrace to programs outside but not a read of their /proc/<pid>/cmdline (world-readable, not
/// ptrace-gated), which can hold tokens; only a fresh /proc hides them, so the launcher mounts one
/// on every kernel and the status page claims /proc only where it was proven. *scoped* no longer
/// changes the answer; it is kept so callers read the same.
pub fn fresh_proc(_scoped: bool, userns: bool, mounts: impl FnOnce() -> bool) -> Option<bool> {
    if !userns {
        return None;
    }
    Some(mounts())
}

/// Enters a user + mount namespace in a child and changes a mount there; the child's exit code.
fn try_namespaces() -> i32 {
    let ids = Ids::current();
    // SAFETY: the child only makes the calls below and exits; the probe is single-threaded.
    match unsafe { libc::fork() } {
        0 => {
            let code = match system::enter_namespaces(ids, libc::CLONE_NEWNS) {
                Err(_) => USERNS_REFUSED,
                Ok(()) => if system::make_root_slave().is_ok() { USERNS_OK } else { USERNS_MOUNT_REFUSED },
            };
            unsafe { libc::_exit(or_short(code)) }
        }
        child if child > 0 => exit_code(child, USERNS_REFUSED),
        _ => RAN_SHORT,
    }
}

/// Why the namespace test failed, for a person.
pub fn reason(code: i32, apparmor: Option<bool>) -> String {
    match (code, apparmor) {
        (USERNS_OK, _) => String::new(),
        (RAN_SHORT, _) => "this computer is short of processes, memory or another limit right now".into(),
        (USERNS_MOUNT_REFUSED, Some(true)) | (USERNS_REFUSED, Some(true)) =>
            "Ubuntu's AppArmor restricts user namespaces here and Blackbox's AppArmor rule for its sandbox is not installed \
             (it comes with the system protection helper)".into(),
        (USERNS_MOUNT_REFUSED, _) => "this machine refuses mounts inside an unprivileged user namespace".into(),
        _ => "this machine does not allow unprivileged user namespaces (a hardened kernel or a container)".into(),
    }
}

/// Runs every check (see the module doc).
pub fn probe() -> Probe {
    let apparmor = apparmor_restricted();
    let code = try_namespaces();
    let abi = system::landlock_abi();
    let scoped = abi >= SCOPE_ABI;
    let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(std::path::PathBuf::from);
    let user_manager = runtime.is_some_and(|dir| dir.join("systemd/private").exists() || dir.join("bus").exists());
    let mut proc_code = USERNS_OK;
    let fresh_proc = fresh_proc(scoped, code == USERNS_OK, || {
        proc_code = try_fresh_proc();
        proc_code == USERNS_OK
    });
    Probe {
        format: 1,
        kernel: system::kernel_release(),
        userns: code == USERNS_OK,
        why: reason(code, apparmor),
        short: code == RAN_SHORT || proc_code == RAN_SHORT,
        apparmor_userns_restricted: apparmor,
        landlock_abi: abi,
        signals: signals(scoped, fresh_proc).into(),
        fresh_proc,
        abstract_sockets: if scoped { "landlock-scope" } else { "reachable" }.into(),
        seccomp: system::seccomp_available(),
        scope: user_manager && scope::SYSTEMD_RUN.iter().any(|path| Path::new(path).exists()),
        helper_rules: Path::new(scope::READY_FOLDER).is_dir(),
        minimal_dev: true,
        nested_switch: true,
        placeholders: true,
        pin_writable: true,
        keeps_covers: super::exact::supported(),
        must_close: true,
    }
}

/// Prints the probe as JSON; exit code 0.
pub fn print() -> i32 {
    println!("{}", serde_json::to_string(&probe()).unwrap_or_else(|_| json!({"format": 1, "userns": false}).to_string()));
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_failure_has_a_reason_a_person_can_act_on() {
        assert_eq!(reason(USERNS_OK, Some(true)), "");
        assert!(reason(USERNS_MOUNT_REFUSED, Some(true)).contains("AppArmor"));
        assert!(reason(USERNS_REFUSED, Some(false)).contains("does not allow"));
        assert!(reason(USERNS_MOUNT_REFUSED, None).contains("refuses mounts"));
    }

    /// Security finding (fresh /proc below 6.12): the probe reported "pid-namespace" from the
    /// kernel version alone. It now says whether a fresh /proc really mounted, and asks only where
    /// it is needed.
    #[test]
    fn a_fresh_proc_is_proven_on_every_kernel_where_the_namespaces_work() {
        assert_eq!(fresh_proc(true, true, || true), Some(true), "tried on 6.12+ too: Landlock does not hide /proc/<pid>/cmdline");
        assert_eq!(fresh_proc(true, true, || false), Some(false));
        assert_eq!(fresh_proc(false, false, || panic!("not tried without namespaces")), None, "not tried: userns says why");
        assert_eq!(fresh_proc(false, true, || false), Some(false));
        assert_eq!(fresh_proc(false, true, || true), Some(true));
        assert_eq!(signals(true, None), "landlock-scope");
        assert_eq!(signals(false, Some(true)), "pid-namespace");
        assert_eq!(signals(false, Some(false)), "none", "never a mechanism that does not hold here");
    }
}
