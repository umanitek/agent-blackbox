//! The operating-system seam: every part of the helper that changes or reads the system lives
//! under this folder, one folder per operating system (per-OS structure, product decision 2026-11-21).
//!
//! This file is the contract. The shared helper (the plan, the signed link, the saved state,
//! undo, the DNS resolver and the loop in `daemon`) calls the system ONLY through the two traits
//! below, on the two types this build's OS folder provides:
//!
//! * [`Enforcer`] (type [`SystemEnforcer`]): what the helper changes — the system's DNS settings,
//!   the firewall, ending one remote session, the posture fixes. Every change is reversible.
//! * [`Observer`] (type [`SystemObserver`]): what it watches — inbound remote sessions and the
//!   login files, and the system watch (exposure, startup items, tampering, posture). Observing
//!   never changes the system.
//!
//! `macos/` implements them; `linux/` is being ported (its `SUPPORTED` stays false until its
//! firewall, DNS and install are in, so the helper refuses to start there meanwhile);
//! `unsupported.rs` is the fallback for an OS with no port yet (it refuses to run, so nothing
//! half-works). Each build compiles only its own OS's folder (`#[cfg(target_os)]` below): a macOS
//! build contains no other OS's code. Porting = add `windows/` with the same two types and point
//! `os` at it; nothing outside `platform/` changes. The guard test `tests/platform_guard.rs` fails if a system tool is named
//! outside this folder.
//!
//! Pattern: **Strategy** (the two traits, one implementation per OS) behind a **Facade** (this
//! module's re-exports).

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;

pub mod access;
pub mod sockets;
pub mod ssh_keys;
pub mod sshd_files;
pub mod system_watch;

#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(target_os = "macos")]
use macos as os;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "linux")]
use linux as os;
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod unsupported;
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
use unsupported as os;

/// This OS's implementations of the two traits, the helper's root-owned folder, whether the
/// helper can run here at all, and its `install` / `uninstall` subcommands.
pub use os::{subcommand, SystemEnforcer, SystemObserver, HOME, SUPPORTED};
pub use access::{AccessControl, InEffect};

/// The agent sandbox launcher's entry (`blackbox-sandbox`, Linux only: `linux/sandbox/`).
#[cfg(target_os = "linux")]
pub use linux::sandbox::main as sandbox_main;

/// Through the password dialog (Linux's pkexec), the one allowed call — Set up — or a refusal: `Some(exit code)`;
/// None when this start did not come through it. Asked FIRST, before any other dispatch (review A2).
#[cfg(target_os = "linux")]
pub fn elevated(called: &str, args: &[String]) -> Option<i32> {
    linux::setup_step::main(called, args)
}

/// Elsewhere there is no pkexec: nothing came through it.
#[cfg(not(target_os = "linux"))]
pub fn elevated(_called: &str, _args: &[String]) -> Option<i32> {
    None
}

/// `blackbox-inspect`, the read-only collector investigators reach over SSH (`crate::inspect`):
/// answers the one inspection asked (sshd's `SSH_ORIGINAL_COMMAND`, or the words given by hand)
/// as JSON on stdout; 0 answered, 2 refused. Linux reads the system; elsewhere it says it can not.
pub fn inspect_main(args: Vec<String>) -> i32 {
    let original = std::env::var("SSH_ORIGINAL_COMMAND").ok();
    let answer = match crate::inspect::asked(&args, original.as_deref()) {
        None => crate::inspect::refusal("ask one inspection (see `report`, `processes`, `ssh` …); there is no shell"),
        Some(words) => match crate::inspect::parse(words.as_bytes()) {
            Err(why) => crate::inspect::refusal(&why.0),
            Ok(inspection) => collect_inspection(&inspection, crate::state::now()),
        },
    };
    println!("{answer}");
    crate::inspect::status(&answer)
}

/// The answer to one inspection on this OS.
#[cfg(target_os = "linux")]
pub fn collect_inspection(inspection: &crate::inspect::Inspection, now: u64) -> Value {
    linux::inspect::collect(inspection, now)
}

#[cfg(not(target_os = "linux"))]
pub fn collect_inspection(_inspection: &crate::inspect::Inspection, _now: u64) -> Value {
    crate::inspect::refusal(crate::inspect::NOT_SUPPORTED)
}

/// Where this OS's install places the collector (the sshd `ForceCommand`); "" where inspections
/// are not supported (then no inspection rule is ever given to sshd).
#[cfg(target_os = "linux")]
pub const INSPECT_PROGRAM: &str = linux::inspect::account::PROGRAM;
#[cfg(not(target_os = "linux"))]
pub const INSPECT_PROGRAM: &str = "";

/// Elsewhere the launcher has nothing to do (macOS sandboxes agents with Seatbelt).
#[cfg(not(target_os = "linux"))]
pub fn sandbox_main(_args: Vec<std::ffi::OsString>) -> i32 {
    eprintln!("blackbox-sandbox runs only on Linux");
    2
}

/// Each network service's DNS servers as they were before DNS Shield pointed the system at its
/// resolver (restored exactly; an empty list means "automatic").
pub type SavedDns = BTreeMap<String, Vec<String>>;

/// What [`Enforcer::point_dns_at_shield`] did: the originals it saved — ALSO when a later step
/// failed (the caller merges them into its saved state at once) — and what failed, if anything.
/// WHY not a `Result` (review finding, 2026-11-26): an error used to throw away the servers
/// already saved for the services switched before the failure; the retry then saw those services
/// at 127.0.0.1, treated them as "already ours" and never saved them, so turning DNS Shield off
/// restored nothing and the machine stayed on a resolver that was gone.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Pointed {
    pub saved: SavedDns,
    pub error: Option<String>,
}

/// What the firewall must enforce; `None` = that protection is off.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Filter {
    pub threats: Option<Vec<IpAddr>>,
    pub cut: Option<Vec<IpAddr>>,
    /// Allowed SSH sources: addresses or networks, already checked by [`source`].
    pub ssh_allow: Option<Vec<String>>,
    /// Lock remote access: the remote-access ports closed to everyone but this machine.
    pub remote_lock: bool,
    /// Addresses refused entirely (blocked by the user or for repeated failed logins): nothing gets in; on macOS nothing is sent either.
    pub remote_block: Option<Vec<IpAddr>>,
    /// Exact address-and-port pairs refused outbound (the verified graph's endpoints); an OS whose
    /// firewall can not hold them says so in its status, never silently drops them (LES-160).
    pub endpoints: Option<Vec<SocketAddr>>,
}

impl Filter {
    pub fn is_off(&self) -> bool {
        self.threats.is_none() && self.cut.is_none() && self.ssh_allow.is_none() && !self.remote_lock && self.remote_block.is_none()
            && self.endpoints.is_none()
    }
}

/// An SSH source in canonical form (`192.168.1.0/24`, `10.0.0.5`, `fd00::/8`); None when invalid.
/// Everything that goes into a firewall table passes through this or `IpAddr`.
pub fn source(text: &str) -> Option<String> {
    let (address, prefix) = match text.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (text, None),
    };
    let ip: IpAddr = address.trim().parse().ok()?;
    match prefix {
        None => Some(ip.to_string()),
        Some(prefix) => {
            let bits: u8 = prefix.trim().parse().ok()?;
            let most = if ip.is_ipv4() { 32 } else { 128 };
            (bits <= most).then(|| format!("{ip}/{bits}"))
        }
    }
}

/// The most characters of a user name a report carries.
pub const REPORT_USER_MAX: usize = 64;

/// A user name as a remote-access report may carry it, on every OS: the characters the plugin's
/// report check takes (`shields/network/monitor/remote_access/records.py` `_USER`: letters, digits
/// and `._@+-`), anything else as `_`, at most [`REPORT_USER_MAX`]. WHY one rule here: the name of a
/// FAILED login is whatever the person trying typed, and the plugin refuses a whole report over one
/// field it can not take, and what that report carried is lost: a scanner trying names like `a$b`
/// hid its own failed logins (what auto-block counts) and every other event in those reports
/// (BB-LINUX-049 review).
pub fn report_user(text: &str) -> String {
    text.chars().take(REPORT_USER_MAX)
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '@' | '+' | '-') { c } else { '_' })
        .collect()
}

/// One end request from the plan: a remote session the user confirmed ending.
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct EndRequest {
    pub session_id: String,
    pub pid: u32,
    /// When the watch first saw the session (unix seconds), as it reported it.
    pub started: u64,
}

/// The processes a remote session started — (pid, start in unix seconds) — read when its end was
/// verified: ended with the session, each only while it is still that process (same start).
pub type SessionProcesses = Vec<(u32, u64)>;

/// What the helper changes on the system. Every method is reversible by another one here, and
/// none decides policy: the plan says what, this says how on this OS.
pub trait Enforcer: Send + Sync {
    /// Points every network service's DNS at the local resolver; answers what each had before
    /// (see [`Pointed`]). *already*: the originals saved earlier — a setting found already pointing
    /// at the resolver is skipped only when its original is in there.
    fn point_dns_at_shield(&self, already: &SavedDns) -> Pointed;
    /// Puts each service's DNS back exactly as saved; answers what failed (nothing → empty).
    fn restore_dns(&self, saved: &SavedDns) -> Vec<String>;
    /// Makes the system forget the answers it cached, so a name just listed is asked of the resolver again. No default:
    /// an OS that does not do it says so (LES-160).
    fn forget_dns_answers(&self) -> Result<(), String>;
    /// The DNS servers the system resolves with now (the resolver's upstreams).
    fn current_upstreams(&self) -> Vec<SocketAddr>;
    /// The DNS servers this network handed out (DHCP).
    fn dhcp_upstreams(&self) -> Vec<SocketAddr>;
    /// The saved servers as upstreams (after a restart while DNS Shield was on).
    fn upstreams_from_saved(&self, saved: &SavedDns) -> Vec<SocketAddr>;
    /// When this machine booted (unix seconds): a firewall token from another boot is stale.
    fn boot_time(&self) -> u64;
    /// Makes the firewall enforce *filter* (an all-off filter removes Blackbox's rules and
    /// releases the firewall); answers the token to release it with later.
    fn apply_filter(&self, filter: &Filter, token: Option<String>) -> Result<Option<String>, String>;
    /// Ends the firewall's open states to *ip*; answers how many.
    fn kill_states(&self, ip: &IpAddr) -> Result<u64, String>;
    /// Packets Blackbox's rules dropped so far.
    fn dropped(&self) -> u64;
    /// Whether the firewall is really enforcing (None when it cannot be read).
    fn filter_enabled(&self) -> Option<bool>;
    /// Whether this OS's firewall refuses [`Filter::endpoints`] (exact address-and-port pairs).
    /// No default: each OS states it, and one that can not is reported as not supported, never
    /// as applied (LES-160).
    fn endpoints_supported(&self) -> bool;
    /// Whether the firewall still holds the rules *filter* loaded (None when it cannot be read):
    /// asked every plan cycle, so it must be cheap. By default not known (nothing is re-applied):
    /// Linux answers it (KI-688, KI-690) and macOS too (KI-695).
    fn filter_intact(&self, _filter: &Filter) -> Option<bool> {
        None
    }
    /// Why DNS Shield can not work beside the system's own DNS settings as they are now, None when it can: asked
    /// every plan cycle while it is on, so it must be cheap. Linux answers it (encrypted DNS only, for one).
    fn dns_refusal(&self) -> Option<String> {
        None
    }
    /// Whether the system's DNS really points at Blackbox's resolver now (None when it cannot be
    /// read): what is IN EFFECT, never the saved state — asked every plan cycle, so it must be cheap.
    fn dns_in_effect(&self) -> Option<bool> {
        None
    }
    /// Ends the process serving one remote session and the processes it started (*with*, as
    /// [`Observer::verify_end`] read them): a program left behind outlives "End session".
    fn end_session(&self, pid: u32, with: &[(u32, u64)]) -> Result<(), String>;
    /// Reverses every posture fix the person asked for (only on their explicit choice).
    fn undo_hardening(&self);
}

/// What the helper watches. Holds its own state between looks; never changes the system.
pub trait Observer: Send + Sync {
    /// How often [`Observer::look`] runs.
    const WATCH_EVERY: Duration;
    /// How often [`Observer::look_remote`] runs.
    const REMOTE_EVERY: Duration;
    /// The stack the system watch thread needs.
    const SYSTEM_WATCH_STACK: usize;

    /// One look at SSH and the login files while *watching* (else it forgets what it saw);
    /// true when something new happened.
    fn look(&self, watching: bool) -> bool;
    /// One look at who is in this machine and how, while *watching* (else it stops its log
    /// reader and forgets); true when something new happened.
    fn look_remote(&self, watching: bool) -> bool;
    /// Why *request* must not be carried out, or Ok with the processes the session started when
    /// its process may be ended: the session is still live, still served by that very process, and
    /// of a kind that has its own process.
    fn verify_end(&self, request: &EndRequest) -> Result<SessionProcesses, String>;
    /// Records what came of an end request (the session ended, or why it was refused).
    fn record_end(&self, request: &EndRequest, result: Result<(), String>);
    /// Records one event for the next report (e.g. a connection the firewall cut).
    fn record(&self, event: Value);
    /// The SSH and login-file snapshot (None while not watching).
    fn watch_snapshot(&self) -> Option<Value>;
    /// The remote-sessions snapshot (None while not watching).
    fn remote_snapshot(&self) -> Option<Value>;
    /// The SSH / login-file events and the remote-session events not yet reported.
    fn drain(&self) -> (Vec<Value>, Vec<Value>);
    /// Puts back events a report could not deliver.
    fn requeue(&self, watch: Vec<Value>, remote: Vec<Value>);
    /// Stops whatever the remote watch keeps running (the helper stops).
    fn stop(&self);
    /// The system watch loop — exposure, startup items, tampering, posture and the posture fixes
    /// — with its own small plan and report. Runs until the process ends.
    fn run_system_watch(&self);
    /// File Shield's real-time watch — changes inside protected items and watched folders, as the
    /// operating system reports them — with its own small plan and report. Runs until the process ends.
    fn run_file_watch(&self);
    /// The agents' internet-limit proxies (DEC-142, DEC-157), each refusing what *known_bad* names,
    /// with their own small plan. Runs until the process ends. By default nothing runs: Linux limits
    /// each agent's network with its own agent guard, and other systems have no internet limit.
    fn run_egress(&self, known_bad: crate::egress::serve::KnownBad) {
        let _ = known_bad;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reported_user_is_only_what_the_plugin_takes() {
        assert_eq!(report_user("deploy.bot@corp-1+x"), "deploy.bot@corp-1+x");
        assert_eq!(report_user("a$b"), "a_b");
        assert_eq!(report_user("test user\n\"x\\"), "test_user__x_");
        assert_eq!(report_user("ü"), "_");
        assert_eq!(report_user(&"z".repeat(300)).len(), REPORT_USER_MAX);
        for typed in ["", "{admin}", "root;rm -rf /", "\u{202e}evil", &"é".repeat(100)] {
            let user = report_user(typed);
            assert!(user.chars().count() <= REPORT_USER_MAX, "{typed:?}");
            assert!(user.chars().all(|c| c.is_ascii_alphanumeric() || "._@+-".contains(c)), "{typed:?} -> {user:?}");
        }
    }

    #[test]
    fn ssh_sources_are_addresses_or_networks_only() {
        assert_eq!(source("192.168.1.0/24").as_deref(), Some("192.168.1.0/24"));
        assert_eq!(source("10.0.0.5").as_deref(), Some("10.0.0.5"));
        assert_eq!(source("fd00::/8").as_deref(), Some("fd00::/8"));
        for bad in ["10.0.0.0/33", "example.com", "1.2.3.4/x", "1.2.3.4\nblock all", ""] {
            assert_eq!(source(bad), None, "{bad:?}");
        }
    }
}

/// Runs *body* in a child copy of this test binary whose umask is 077 (the helper's systemd unit's
/// UMask=0077), so the process-wide umask never reaches the tests running beside it. *test* is the
/// test's full name; the child runs only that test, and *body* there.
#[cfg(test)]
pub(crate) fn under_private_umask(test: &str, body: impl FnOnce()) {
    const CHILD: &str = "BLACKBOX_TEST_PRIVATE_UMASK";
    if std::env::var_os(CHILD).is_some() {
        // SAFETY: umask has no failure mode; this child process runs this one test only.
        unsafe { libc::umask(0o077) };
        return body();
    }
    let done = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--test-threads=1", "--nocapture"]).env(CHILD, "1").output().unwrap();
    let said = String::from_utf8_lossy(&done.stdout).into_owned() + &String::from_utf8_lossy(&done.stderr);
    assert!(done.status.success() && said.contains("1 passed"), "{test} under umask 077:\n{said}");
}
