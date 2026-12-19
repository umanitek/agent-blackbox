//! The agents' internet-limit proxies on Linux (LOOP-003 N3; the macOS design, DEC-142/DEC-157).
//!
//! A sandboxed agent whose `internet` permission is blocked reaches nothing off this computer (the
//! agent guard's chain for its scope) but its own port here, served by the OS-neutral proxy
//! ([`crate::egress`]: the allow-list, known-bad hosts, metadata and this machine refused). This loop
//! holds the WHOLE port range from the helper's start, before any agent runs, so no other program can
//! take a port first and relay an agent everywhere; each port refuses everything until the plan names
//! its agent ([`AgentRules::unassigned`]).
//!
//! * at start: hold every port of the range on every address ([`hold`]: one dual-stack `[::]:P`
//!   socket without SO_REUSEADDR — Linux then refuses any other bind of P on any address, and
//!   SO_REUSEPORT only to root's own sockets); a port that can not be held is FAILED;
//! * [`STATUS`]: `held P` / `failed P` lines, root's, readable by everyone: the launcher sets an
//!   agent's proxy variables only for a held port ([`held`]), and the agent guard refuses a failed
//!   port to every agent ([`failed`]) — a squatter holding it is never a way out;
//! * every [`PLAN_EVERY`]: the watch plan's `egress` list sets each port's rules; a failed port is
//!   tried again.
//!
//! WHY a module of its own and not the macOS one: the bind and the status file's place are per OS;
//! the plan-following loop is the same and is a candidate to move into `crate::egress` (shared).
//! Pattern: **Observer** of the plan (the rules follow it; the listeners never move).

use std::collections::BTreeMap;
use std::io;
use std::net::TcpListener;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;

use crate::egress::serve::{serve_on, KnownBad, Proxy};
use crate::egress::AgentRules;

/// The range the plugin assigns (shields/files/sandbox/permissions/egress_ports.py FIRST_PORT /
/// PORT_COUNT, and the macOS helper's): change all together.
pub const FIRST_PORT: u16 = 47_800;
pub const PORT_COUNT: u16 = 64;
/// The ports held and failed: in the helper's runtime folder, root's, readable by everyone.
pub const STATUS: &str = "/run/blackbox-netd/egress-ports";
const PLAN_PATH: &str = "/api/shields/file-shield/api/watch-plan";
pub const PLAN_EVERY: Duration = Duration::from_secs(2);
const TIMEOUT: Duration = Duration::from_secs(10);
/// The most bytes of [`STATUS`] read (64 lines of at most 13 bytes).
const STATUS_CAP: u64 = 4096;

/// The part of the watch plan this loop reads.
#[derive(Debug, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct EgressPlan {
    pub egress: Vec<AgentRules>,
}

/// Every port of the range.
pub fn range() -> impl Iterator<Item = u16> {
    FIRST_PORT..FIRST_PORT + PORT_COUNT
}

/// *port*'s rules in *plan*: the first entry naming it, else none (everything refused).
pub fn rules_for(plan: &EgressPlan, port: u16) -> AgentRules {
    plan.egress.iter().find(|rules| rules.port == port).cloned().unwrap_or_else(|| AgentRules::unassigned(port))
}

/// Binds each of *ports* with *bind*: the listeners bound, and the ports that failed.
pub fn bind_all(ports: impl Iterator<Item = u16>, bind: impl Fn(u16) -> io::Result<TcpListener>) -> (Vec<(u16, TcpListener)>, Vec<u16>) {
    let (mut held, mut failed) = (vec![], vec![]);
    for port in ports {
        match bind(port) {
            Ok(listener) => held.push((port, listener)),
            Err(_) => failed.push(port),
        }
    }
    (held, failed)
}

/// The [`STATUS`] text for *held* and *failed* ports.
pub fn status_text(held: impl Iterator<Item = u16>, failed: &[u16]) -> String {
    let mut text: String = held.map(|port| format!("held {port}\n")).collect();
    text.extend(failed.iter().map(|port| format!("failed {port}\n")));
    text
}

/// The ports a [`STATUS`] text names with *word* (`held` / `failed`), in the range only.
pub fn ports_marked(text: &str, word: &str) -> Vec<u16> {
    text.lines().filter_map(|line| line.strip_prefix(word)?.strip_prefix(' ')?.parse::<u16>().ok())
        .filter(|port| range().any(|own| own == *port)).collect()
}

/// [`STATUS`] as root wrote it: None when it is missing, not a plain file, not root's, writable by
/// another, or too big (then nothing it says is believed).
pub fn status(path: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path).ok()?;
    let trusted = meta.file_type().is_file() && meta.uid() == 0 && meta.mode() & 0o022 == 0 && meta.len() <= STATUS_CAP;
    trusted.then(|| std::fs::read_to_string(path).ok()).flatten()
}

/// Whether the helper holds *port* (the launcher's question before it points an agent at it).
pub fn held(port: u16) -> bool {
    status(Path::new(STATUS)).is_some_and(|text| ports_marked(&text, "held").contains(&port))
}

/// The ports of the range a [`STATUS`] text (None: missing or not believed) does NOT say are held:
/// the agent guard refuses them to every agent. WHY every port when there is no believed status
/// (review): after a helper restart the runtime folder is new, and until the holder writes it a
/// squatter could take a port the guard still opened.
pub fn unheld_in(text: Option<&str>) -> Vec<u16> {
    let held = text.map(|text| ports_marked(text, "held")).unwrap_or_default();
    range().filter(|port| !held.contains(port)).collect()
}

/// [`unheld_in`] for the status the helper wrote.
pub fn unheld() -> Vec<u16> {
    unheld_in(status(Path::new(STATUS)).as_deref())
}

/// Holds *port* on every address, IPv4 and IPv6, with one dual-stack socket bound WITHOUT
/// SO_REUSEADDR (std's bind sets it). Linux then refuses any other bind of the port on any address
/// while this socket listens.
pub fn hold(port: u16) -> io::Result<TcpListener> {
    use std::os::fd::FromRawFd;
    let check = |result: libc::c_int| if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result) };
    // SAFETY: plain socket calls on a descriptor this function owns; the listener it is handed to
    // closes it on every error path.
    unsafe {
        let fd = match libc::socket(libc::AF_INET6, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) {
            // A kernel without IPv6 (ipv6.disable=1): IPv4's every address instead (review).
            -1 if io::Error::last_os_error().raw_os_error() == Some(libc::EAFNOSUPPORT) => return hold_v4(port),
            fd => check(fd)?,
        };
        let listener = TcpListener::from_raw_fd(fd);
        let off: libc::c_int = 0;
        let size = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        check(libc::setsockopt(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, (&off as *const libc::c_int).cast(), size))?;
        let mut address: libc::sockaddr_in6 = std::mem::zeroed();
        address.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        address.sin6_port = port.to_be();
        let length = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        check(libc::bind(fd, (&address as *const libc::sockaddr_in6).cast(), length))?;
        check(libc::listen(fd, 128))?;
        Ok(listener)
    }
}

/// [`hold`] where the kernel has no IPv6: one 0.0.0.0:P socket, still without SO_REUSEADDR.
fn hold_v4(port: u16) -> io::Result<TcpListener> {
    use std::os::fd::FromRawFd;
    let check = |result: libc::c_int| if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result) };
    // SAFETY: as in `hold`.
    unsafe {
        let fd = check(libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0))?;
        let listener = TcpListener::from_raw_fd(fd);
        let mut address: libc::sockaddr_in = std::mem::zeroed();
        address.sin_family = libc::AF_INET as libc::sa_family_t;
        address.sin_port = port.to_be();
        let length = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        check(libc::bind(fd, (&address as *const libc::sockaddr_in).cast(), length))?;
        check(libc::listen(fd, 128))?;
        Ok(listener)
    }
}

/// Whether this kernel has no IPv6 (`/proc/net/if_inet6` missing): the holder then falls back to
/// IPv4 alone, and a launcher whose port is not held says so (review).
pub fn ipv6_missing() -> bool {
    !Path::new("/proc/net/if_inet6").exists()
}

/// Writes [`STATUS`] whole (aside, then renamed) as root's, readable by everyone.
fn write_status(text: &str) {
    use std::os::unix::fs::PermissionsExt;
    let path = Path::new(STATUS);
    let temporary = path.with_extension("new");
    let written = path.parent().map_or(Ok(()), std::fs::create_dir_all)
        .and_then(|()| std::fs::write(&temporary, text))
        .and_then(|()| std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o644)))
        .and_then(|()| std::fs::rename(&temporary, path));
    if let Err(error) = written {
        eprintln!("blackbox-netd: {STATUS}: {error}");
    }
}

/// Serves *listener* with a proxy refusing everything until the plan names its agent; None when no
/// thread could be made for it (the listener is then dropped and the port is counted FAILED, never
/// held while nothing serves it — review).
fn serve(port: u16, listener: TcpListener, known_bad: &KnownBad) -> Option<Arc<Proxy>> {
    let proxy = Proxy::new(AgentRules::unassigned(port), known_bad.clone());
    let served = proxy.clone();
    std::thread::Builder::new().name(format!("blackbox-egress-{port}")).spawn(move || {
        if let Err(error) = serve_on(served, listener) {
            eprintln!("blackbox-netd: the internet-limit proxy on port {port} stopped: {error}");
        }
    }).ok().map(|_| proxy)
}

/// Serves each of *bound*: the ports served added to *proxies*, the ones not served to *failed*.
fn serve_all(bound: Vec<(u16, TcpListener)>, known_bad: &KnownBad, proxies: &mut BTreeMap<u16, Arc<Proxy>>, failed: &mut Vec<u16>) {
    for (port, listener) in bound {
        match serve(port, listener, known_bad) {
            Some(proxy) => { proxies.insert(port, proxy); }
            None => failed.push(port),
        }
    }
}

/// The loop (see the module doc). Runs until the process ends.
pub fn run(known_bad: KnownBad) {
    let (held, mut failed) = bind_all(range(), hold);
    let mut proxies: BTreeMap<u16, Arc<Proxy>> = BTreeMap::new();
    serve_all(held, &known_bad, &mut proxies, &mut failed);
    let mut written = String::new();
    let Ok(mut link) = crate::link::Link::new(Path::new(super::HOME)) else { return };
    let mut plan = EgressPlan::default();
    loop {
        let (again, still) = bind_all(failed.into_iter(), hold);
        failed = still;
        serve_all(again, &known_bad, &mut proxies, &mut failed);
        let text = status_text(proxies.keys().copied(), &failed);
        if text != written {
            if !failed.is_empty() {
                eprintln!("blackbox-netd: the internet limit could not hold ports {failed:?}: those agents get no internet");
            }
            write_status(&text);
            written = text;
        }
        if let crate::link::Fetched::Plan(fresh) = link.plan::<EgressPlan>(PLAN_PATH, "", TIMEOUT) {
            plan = fresh;   // an unreachable plugin keeps the last plan
        }
        for (port, proxy) in &proxies {
            proxy.set_rules(rules_for(&plan, *port));
        }
        std::thread::sleep(PLAN_EVERY);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_range_is_the_one_the_plugin_assigns() {
        assert_eq!((FIRST_PORT, PORT_COUNT), (47_800, 64));
        assert_eq!(range().count(), 64);
    }

    #[test]
    fn a_port_gets_its_agents_rules_and_any_other_refuses_everything() {
        let plan: EgressPlan = serde_json::from_str(r#"{"egress": [{"digest": "codex", "port": 47800, "allow": ["github.com"]}]}"#).unwrap();
        assert_eq!(rules_for(&plan, 47_800).allow, vec!["github.com".to_string()]);
        assert!(rules_for(&plan, 47_801).unassigned, "no agent: everything refused");
    }

    #[test]
    fn the_status_names_held_and_failed_ports_of_the_range_only() {
        let text = status_text([47_800, 47_802].into_iter(), &[47_801]) + "held 22\nfailed 9700\nheld 47803x\n";
        assert_eq!(ports_marked(&text, "held"), vec![47_800, 47_802]);
        assert_eq!(ports_marked(&text, "failed"), vec![47_801], "a port outside the range is never believed");
    }

    /// Review: with no believed status (a helper just restarted, the file missing or not root's),
    /// every port of the range is unheld; with one, every port it does not say is held.
    #[test]
    fn without_a_believed_status_every_port_is_unheld() {
        assert_eq!(unheld_in(None).len(), PORT_COUNT as usize);
        let some = unheld_in(Some("held 47800\nheld 47801\nfailed 47802\n"));
        assert!(!some.contains(&47_800) && !some.contains(&47_801) && some.contains(&47_802) && some.contains(&47_863));
        assert_eq!(some.len(), PORT_COUNT as usize - 2);
    }

    #[test]
    fn a_status_file_not_roots_or_writable_by_others_is_not_believed() {
        use std::os::unix::fs::PermissionsExt;
        let folder = std::env::temp_dir().join(format!("bb-egress-status-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("egress-ports");
        std::fs::write(&file, "held 47800\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let mine = unsafe { libc::geteuid() } == 0;
        assert_eq!(status(&file).is_some(), mine, "only root's file is believed");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(status(&file).is_none(), "writable by others: never");
        let link = folder.join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(status(&link).is_none(), "a link: never");
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_squatter_on_any_one_address_fails_the_hold_and_a_held_port_is_held_everywhere() {
        for address in ["127.0.0.1", "::1"] {
            let squatter = TcpListener::bind((address, 0)).unwrap();
            let port = squatter.local_addr().unwrap().port();
            assert!(hold(port).is_err(), "a program on {address}:{port} must fail the hold");
        }
        let held = hold(0).unwrap();
        let port = held.local_addr().unwrap().port();
        for address in ["0.0.0.0", "::", "127.0.0.1"] {
            assert!(TcpListener::bind((address, port)).is_err(), "{address}:{port} must stay taken");
        }
        assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() && std::net::TcpStream::connect(("::1", port)).is_ok());
    }
}
