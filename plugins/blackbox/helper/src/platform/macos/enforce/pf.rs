//! Network Shield's packet filter: one pf anchor of Blackbox's own for everything it enforces.
//!
//! The anchor is `com.apple/250.BlackboxFirewall` (the stock `/etc/pf.conf` evaluates every
//! `com.apple/*` anchor, so no system file is edited). It holds three tables and only the rules
//! of the protections that are on:
//!
//! - **Threat Firewall** — `<bb_threats>`: refuse traffic to (at once, [`refused_at_once`]) and drop
//!   traffic from the verified graph's addresses;
//! - **Cut malicious connections** — `<bb_cut>`: the addresses the plugin told the helper to cut,
//!   refused and dropped the same way, and their open states killed (`pfctl -k`), so a connection already open
//!   ends instead of living on in pf's state table;
//! - **SSH lockdown** — `<bb_ssh_allow>`: SSH in (TCP port 22) passes from this machine and the
//!   allowed sources only; everything else gets a reset, a session open from elsewhere too.
//! - **Lock remote access** — no one NEW gets in on the remote-access ports ([`REMOTE_PORTS`]: SSH,
//!   Screen Sharing, Remote Management, file sharing, Remote Apple Events) except from this Mac
//!   itself and, for SSH, the sources SSH lockdown allows. Sessions already open stay open (LES-208:
//!   the person who locks may be on one); ending one is an action of its own.
//! - **Blocked addresses** — `<bb_remote_block>`: addresses the user blocked, or that kept failing
//!   to log in (brute-force auto-block): dropped inbound, and refused what this Mac sends them, so a
//!   session already open ends at the next thing it sends (BB-376).
//!
//! pf is enabled with a reference token and released with that same token when nothing is on,
//! so another program's use of pf is never switched off. Nothing here decides what is malicious:
//! the lists come from the plan.

use std::net::IpAddr;
use std::process::Command;

use super::pf_limits;
use crate::platform::Filter;

const PFCTL: &str = "/sbin/pfctl";
pub const ANCHOR: &str = "com.apple/250.BlackboxFirewall";
const THREATS: &str = "bb_threats";
const CUT: &str = "bb_cut";
const SSH_ALLOW: &str = "bb_ssh_allow";
const REMOTE_BLOCK: &str = "bb_remote_block";
/// The ports Lock remote access closes: SSH, Screen Sharing, Remote Management, SMB, Remote Apple Events.
pub const REMOTE_PORTS: &str = "{ 22 5900 3283 445 3031 }";

/// The anchor's rules for *filter*: the tables always, the rules of each protection that is on.
pub fn rules(filter: &Filter) -> String {
    let mut text = format!("table <{THREATS}> persist\ntable <{CUT}> persist\ntable <{SSH_ALLOW}> persist\ntable <{REMOTE_BLOCK}> persist\n");
    // First: a turned packet comes in on loopback, where the lock and SSH lockdown below pass their ports.
    if filter.threats.is_some() {
        text.push_str(&refused_at_once(THREATS, "any"));
    }
    if filter.cut.is_some() {
        text.push_str(&refused_at_once(CUT, "any"));
    }
    if filter.remote_block.is_some() {
        // Outbound too (BB-376): dropped inbound only, a session already open went on sending until it timed out, about 20 s.
        // Not from the table itself: this Mac's own network address can be on it (its own failed logins), and what the Mac
        // sends itself goes over loopback from that address to that address.
        text.push_str(&refused_at_once(REMOTE_BLOCK, &format!("! <{REMOTE_BLOCK}>")));
    }
    // SSH's own rules before the lock: the addresses the person allowed keep SSH under it. `no state`: a pass that keeps
    // state matches a connection's first packet only, so an open session would meet the refusal below (LES-208).
    if filter.ssh_allow.is_some() {
        text.push_str(&format!(
            "pass in quick on lo0 proto tcp to any port 22 no state\npass in quick proto tcp from <{SSH_ALLOW}> to any port 22 no state\n\
             block return in quick proto tcp to any port 22\n"
        ));
    }
    if filter.remote_lock {
        // `flags S/SA`: new connections only. Matching every packet reset the sessions already open, the person's own SSH
        // session too. SSH's port is left to its rules above when they are on: pfctl drops a rule another one covers, and
        // `intact` counts them.
        let ports = if filter.ssh_allow.is_some() { REMOTE_PORTS.replace(" 22 ", " ") } else { REMOTE_PORTS.to_string() };
        text.push_str(&format!(
            "pass in quick on lo0 proto tcp to any port {ports}\nblock return in quick proto tcp to any port {ports} flags S/SA\n"
        ));
    }
    text
}

/// The rules that refuse this Mac's traffic to *table* at once and drop what comes from it. *sender* is whose packets
/// are refused on loopback, in pf's words (`any`, `! <table>`).
///
/// WHY the turn (BB-349, LES-156): on macOS `block return out` answers UDP at once, but a TCP connect gets no answer and
/// hangs until it times out (measured on macOS 26.6.2; so do `return-rst` and `return-icmp`). Turned to this Mac's own
/// loopback and refused there on its way IN, the connect fails in 0.00 s and nothing reaches the address. Should the
/// refusal be missing, the packet still only reaches loopback: it fails closed. `no state`: a rule that keeps state
/// matches a connection's first packet only, so one already open would not be turned. The drop is off loopback
/// only, where the refusal comes back with the listed address as its source.
///
/// Known limit (BB-359, accepted): over IPv6 the connect fails after 1 s. The reset answers the first SYN within 0.1 ms,
/// but macOS ignores one that answers its ECN-setup SYN there, and takes the second. Only the system-wide ECN setting ends it.
fn refused_at_once(table: &str, sender: &str) -> String {
    format!(
        "pass out quick on ! lo0 route-to (lo0 127.0.0.1) inet proto tcp from any to <{table}> no state\n\
         pass out quick on ! lo0 route-to (lo0 ::1) inet6 proto tcp from any to <{table}> no state\n\
         block return in quick on lo0 from {sender} to <{table}>\n\
         block return out quick on ! lo0 to <{table}>\n\
         block drop in quick on ! lo0 from <{table}>\n"
    )
}

/// pfctl loading a large table can take a moment; still bounded.
const PFCTL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

fn run(args: &[&str], input: Option<&str>) -> Result<String, String> {
    let output = crate::command::output_with_input(Command::new(PFCTL).args(args), input.map(str::as_bytes), PFCTL_TIMEOUT)
        .map_err(|error| format!("{PFCTL}: {error}"))?;
    let text = format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
    if output.status.success() { Ok(text) } else { Err(format!("pfctl {}: {}", args.join(" "), text.trim())) }
}

fn replace_table(table: &str, entries: &[String]) -> Result<(), String> {
    let list: String = entries.iter().map(|entry| format!("{entry}\n")).collect();
    run(&["-a", ANCHOR, "-t", table, "-T", "replace", "-f", "-"], Some(&list)).map(|_| ())
}

/// Makes the anchor enforce *filter*. Answers pf's reference token to keep: None once nothing
/// is on (the anchor emptied and the token released), else the token held or newly taken.
pub fn apply(filter: &Filter, token: Option<String>) -> Result<Option<String>, String> {
    if filter.is_off() {
        let mut errors = vec![];
        if let Err(error) = run(&["-a", ANCHOR, "-F", "all"], None) {
            errors.push(error);
        }
        if let Some(token) = token.as_deref() {
            if let Err(error) = run(&["-X", token], None) {
                errors.push(error);
            }
        }
        return if errors.is_empty() { Ok(None) } else { Err(errors.join("; ")) };
    }
    // The address-and-port pairs are not loaded yet (DEC-184): None until they are.
    pf_limits::within_ceiling(pf_limits::Load::of(filter, None))?;   // before anything is loaded: never a part of an outsized list
    run(&["-a", ANCHOR, "-f", "-"], Some(&rules(filter)))?;
    make_room(filter)?;
    let ips = |list: &Option<Vec<IpAddr>>| list.iter().flatten().map(IpAddr::to_string).collect::<Vec<_>>();
    replace_table(THREATS, &ips(&filter.threats))?;
    replace_table(CUT, &ips(&filter.cut))?;
    replace_table(SSH_ALLOW, filter.ssh_allow.as_deref().unwrap_or(&[]))?;
    replace_table(REMOTE_BLOCK, &ips(&filter.remote_block))?;
    // WHY verify and not trust the token: after a reboot (or `pfctl -d` by another root process) a
    // saved token no longer means pf is on — the anchor loads but nothing is enforced while the app
    // says "active" (security finding). pf must be seen Enabled after every apply.
    let mut token = token;
    if needs_enable(token.as_deref(), enabled()) {
        let output = run(&["-E"], None)?;
        token = Some(parse_token(&output).ok_or_else(|| format!("pfctl -E gave no token: {}", output.trim()))?);
    }
    match enabled() {
        Some(true) => Ok(token),
        Some(false) => Err("pf did not stay enabled: the firewall rules are loaded but not enforced".into()),
        None => Err("pf's status could not be read".into()),
    }
}

/// Raises pf's table limits when *filter*'s tables would not fit ([`pf_limits`]): merged as options
/// only, so the main ruleset and other anchors stay. Limits pf does not show are left alone.
fn make_room(filter: &Filter) -> Result<(), String> {
    let shown = run(&["-s", "memory"], None).unwrap_or_default();
    let load = pf_limits::Load::of(filter, None);
    match pf_limits::raise_text(pf_limits::parse(&shown), load) {
        Some(options) => run(&["-m", "-O", "-f", "-"], Some(&options))
            .map(|_| ())
            .map_err(|error| format!("pf's table limits could not be raised for {} addresses: {error}", load.entries)),
        None => Ok(()),
    }
}

/// Whether pf still enforces what *filter* loaded (None when pf can not be asked): pf enabled, the
/// anchor holding as many rules as [`rules`] gives, and each table that should hold addresses still
/// holding one of them (its first, asked with `pfctl -T test`: one lookup, the table never listed).
/// Asked every plan cycle (LES-141: three or four pfctl calls, never a 28k-address listing).
/// WHY (KI-695, macOS round R8): after a root `pfctl -a … -F all`, a table flush or `pfctl -d` the
/// firewall never came back (17 min) and the overview still said "active" — nothing looked.
pub fn intact(filter: &Filter) -> Option<bool> {
    if filter.is_off() {
        return Some(true);
    }
    if !enabled()? {
        return Some(false);
    }
    let listed = run(&["-a", ANCHOR, "-s", "rules"], None).ok()?;
    if rule_count(&listed) != rule_count(&rules(filter)) {
        return Some(false);
    }
    Some(canaries(filter).iter().all(|(table, entry)| run(&["-a", ANCHOR, "-t", table, "-T", "test", entry], None).is_ok()))
}

/// The rules (not the table lines) in a ruleset text: `pfctl -s rules` output or [`rules`]. A rule
/// written with a list (`port { 22 5900 … }`) counts once per item: pf loads, and lists, one rule each.
pub fn rule_count(text: &str) -> usize {
    text.lines().map(str::trim_start).filter(|line| line.starts_with("block") || line.starts_with("pass"))
        .map(|line| line.split('{').skip(1).map(|list| list.split('}').next().unwrap_or("").split([' ', ',']).filter(|item| !item.is_empty()).count().max(1)).product::<usize>())
        .sum()
}

/// One entry each table of *filter* should hold, `(table, entry)`: its first, for a table not empty.
pub fn canaries(filter: &Filter) -> Vec<(&'static str, String)> {
    let first = |list: &Option<Vec<IpAddr>>| list.as_ref().and_then(|ips| ips.first()).map(IpAddr::to_string);
    [(THREATS, first(&filter.threats)), (CUT, first(&filter.cut)),
     (SSH_ALLOW, filter.ssh_allow.as_ref().and_then(|list| list.first().cloned())), (REMOTE_BLOCK, first(&filter.remote_block))]
        .into_iter().filter_map(|(table, entry)| entry.map(|entry| (table, entry))).collect()
}

/// Whether pf must be (re-)enabled: no token of ours, or pf seen disabled despite one.
pub fn needs_enable(token: Option<&str>, status: Option<bool>) -> bool {
    token.is_none() || status == Some(false)
}

/// pf's status now (`pfctl -s info`): Some(true) Enabled, Some(false) Disabled, None unreadable.
pub fn enabled() -> Option<bool> {
    crate::platform::macos::pf_status::read()
}

/// When this Mac last started (kern.boottime, unix seconds; 0 if unreadable). A pf token saved
/// under another boot is stale.
pub fn boot_time() -> u64 {
    let mut boot = libc::timeval { tv_sec: 0, tv_usec: 0 };
    let mut size = std::mem::size_of::<libc::timeval>();
    let name = std::ffi::CString::new("kern.boottime").expect("a static name");
    // SAFETY: sysctlbyname writes at most `size` bytes into `boot`, a valid timeval.
    let rc = unsafe { libc::sysctlbyname(name.as_ptr(), (&mut boot as *mut libc::timeval).cast(), &mut size, std::ptr::null_mut(), 0) };
    if rc == 0 { boot.tv_sec.max(0) as u64 } else { 0 }
}

/// Ends every pf state to or from *ip* (both directions); answers how many were killed.
pub fn kill_states(ip: &IpAddr) -> Result<u64, String> {
    let any = if ip.is_ipv4() { "0.0.0.0/0" } else { "::/0" };
    let address = ip.to_string();
    let from = run(&["-k", &address], None)?;
    let to = run(&["-k", any, "-k", &address], None)?;
    Ok(parse_killed(&from) + parse_killed(&to))
}

/// Packets the anchor's rules have dropped so far.
pub fn dropped() -> u64 {
    run(&["-a", ANCHOR, "-v", "-s", "rules"], None).map(|text| parse_dropped(&text)).unwrap_or(0)
}

/// `Token : 1234` from `pfctl -E`.
pub fn parse_token(text: &str) -> Option<String> {
    text.lines().find_map(|line| line.trim().strip_prefix("Token :").map(|token| token.trim().to_string())).filter(|t| !t.is_empty())
}

/// Sums `Packets: N` over the block rules in `pfctl -v -s rules` output (pass rules are not drops).
pub fn parse_dropped(text: &str) -> u64 {
    let mut total = 0;
    let mut blocking = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("block") || line.starts_with("pass") {
            blocking = line.starts_with("block");
        } else if blocking {
            if let Some(count) = line.split("Packets:").nth(1).and_then(|rest| rest.split_whitespace().next()?.parse::<u64>().ok()) {
                total += count;
            }
        }
    }
    total
}

/// `killed 2 states from 1 sources and 0 destinations` → 2.
pub fn parse_killed(text: &str) -> u64 {
    text.split_whitespace().skip_while(|word| *word != "killed").nth(1).and_then(|n| n.parse().ok()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_saved_token_does_not_count_when_pf_is_seen_disabled() {
        assert!(needs_enable(None, Some(true)), "no token of ours: enable");
        assert!(needs_enable(Some("123"), Some(false)), "a stale token (reboot, pfctl -d): enable again");
        assert!(!needs_enable(Some("123"), Some(true)));
                assert!(boot_time() > 1_600_000_000, "this Mac's boot time reads");
    }

    #[test]
    fn only_the_protections_that_are_on_have_rules() {
        let none = rules(&Filter { threats: Some(vec![]), ..Default::default() });
        assert!(none.contains("block drop in quick on ! lo0 from <bb_threats>") && !none.contains("bb_cut>\n") && !none.contains("port 22"));
        let all = rules(&Filter { threats: None, cut: Some(vec![]), ssh_allow: Some(vec![]), ..Default::default() });
        assert!(all.contains("block return out quick on ! lo0 to <bb_cut>") && !all.contains("to <bb_threats>"));
        let lo = all.find("on lo0").unwrap();
        let allow = all.find("from <bb_ssh_allow>").unwrap();
        let refuse = all.find("block return in quick proto tcp to any port 22").unwrap();
        assert!(lo < allow && allow < refuse, "the passes come before the refusal");
        assert!(Filter::default().is_off());
    }

    /// BB-349 (LES-156 on macOS): `block return out` alone answers UDP at once, but a TCP connect hung until it timed out
    /// (measured on macOS 26.6.2). A TCP packet to a listed address is turned to this Mac's own loopback and refused there.
    #[test]
    fn a_tcp_connect_to_a_listed_address_is_turned_to_loopback_and_refused_there() {
        let text = rules(&Filter { threats: Some(vec![]), cut: Some(vec![]), ..Default::default() });
        for table in ["bb_threats", "bb_cut"] {
            let at = |rule: String| text.find(&rule).unwrap_or_else(|| panic!("{rule}\n{text}"));
            // `no state`: with state pf turns only a connection's first packet, never one already open.
            let v4 = at(format!("pass out quick on ! lo0 route-to (lo0 127.0.0.1) inet proto tcp from any to <{table}> no state\n"));
            let v6 = at(format!("pass out quick on ! lo0 route-to (lo0 ::1) inet6 proto tcp from any to <{table}> no state\n"));
            let refused = at(format!("block return in quick on lo0 from any to <{table}>\n"));
            let rest = at(format!("block return out quick on ! lo0 to <{table}>\n"));
            assert!(v4 < rest && v6 < rest && refused < rest, "{text}");
            // Off loopback only: the refusal comes back on it with the listed address as its source.
            at(format!("block drop in quick on ! lo0 from <{table}>\n"));
        }
        assert!(!text.contains("block drop out"), "{text}");
        assert!(!rules(&Filter { remote_lock: true, ..Default::default() }).contains("route-to"), "only for a list that is on");
    }

    /// BB-349: a turned packet comes in on loopback, so its refusal stands before every rule that passes loopback (the
    /// remote lock's and SSH lockdown's: a connect on port 22 would hang), and no drop may take the refusal on its way back.
    #[test]
    fn the_refusal_on_loopback_comes_before_every_rule_that_passes_loopback() {
        let text = rules(&Filter { threats: Some(vec![]), cut: Some(vec![]), ssh_allow: Some(vec![]), remote_lock: true,
                                   remote_block: Some(vec![]), ..Default::default() });
        let first_pass = text.find("pass in quick on lo0").unwrap();
        for table in ["bb_threats", "bb_cut"] {
            assert!(text.find(&format!("block return in quick on lo0 from any to <{table}>\n")).unwrap() < first_pass, "{text}");
        }
        for line in text.lines().filter(|line| line.starts_with("block drop in")) {
            assert!(line.contains(" on ! lo0 "), "{line}");
        }
    }

    /// pfctl itself reads every rule (`-n`: parsed, nothing loaded, no root) and lists as many as [`rule_count`] expects, for
    /// every combination of the switches: its optimizer drops a rule another one covers, and a count that never matches
    /// would have the filter loaded again at every check.
    #[test]
    fn pfctl_reads_the_rules_and_lists_as_many_as_the_intact_check_expects() {
        use std::io::Write;
        for on in 1u8..32 {
            let list = |bit: u8| (on & bit != 0).then(Vec::new);
            let filter = Filter { threats: list(1), cut: list(2), remote_block: list(4), remote_lock: on & 8 != 0,
                                  ssh_allow: (on & 16 != 0).then(Vec::new), ..Default::default() };
            let text = rules(&filter);
            let mut child = Command::new(PFCTL).args(["-n", "-v", "-f", "-"]).stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().unwrap();
            child.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
            let done = child.wait_with_output().unwrap();
            assert!(done.status.success(), "{}", String::from_utf8_lossy(&done.stderr));
            let listed = String::from_utf8_lossy(&done.stdout);
            assert_eq!(rule_count(&listed), rule_count(&text), "{text}\n{listed}");
        }
    }

    #[test]
    fn the_remote_lock_refuses_new_connections_and_leaves_open_sessions() {
        let text = rules(&Filter { remote_lock: true, remote_block: Some(vec![]), ..Default::default() });
        let refusals: Vec<&str> = text.lines().filter(|line| line.starts_with("block return in quick proto tcp to any port")).collect();
        assert_eq!(refusals, ["block return in quick proto tcp to any port { 22 5900 3283 445 3031 } flags S/SA"], "{text}");
        let blocked = text.find("block drop in quick on ! lo0 from <bb_remote_block>").unwrap();
        assert!(blocked < text.find(refusals[0]).unwrap(), "a blocked address stays refused whole");
        assert!(text.contains("pass in quick on lo0 proto tcp to any port { 22 5900 3283 445 3031 }"), "this Mac itself still reaches them");
        assert!(!Filter { remote_lock: true, ..Default::default() }.is_off());
        assert!(!rules(&Filter::default()).contains("port { 22"), "off: no lock rules");
    }

    /// BB-376: a blocked address was refused inbound only, so an SSH session already open kept sending to it for about 20 s
    /// (measured on a macOS VM). What this Mac sends it is turned to loopback and refused there, which resets the session.
    #[test]
    fn a_blocked_address_is_sent_nothing_more_and_its_open_sessions_are_reset() {
        let text = rules(&Filter { remote_block: Some(vec![]), ssh_allow: Some(vec![]), remote_lock: true, ..Default::default() });
        let at = |rule: &str| text.find(rule).unwrap_or_else(|| panic!("{rule}\n{text}"));
        // `no state`: a rule that keeps state matches a connection's first packet only, never one already open.
        let v4 = at("pass out quick on ! lo0 route-to (lo0 127.0.0.1) inet proto tcp from any to <bb_remote_block> no state\n");
        let v6 = at("pass out quick on ! lo0 route-to (lo0 ::1) inet6 proto tcp from any to <bb_remote_block> no state\n");
        let rest = at("block return out quick on ! lo0 to <bb_remote_block>\n");
        // Not from the table itself: this Mac's own network address can be on it (its own failed logins), and what the Mac
        // sends itself goes over loopback from that address to that address.
        let refused = at("block return in quick on lo0 from ! <bb_remote_block> to <bb_remote_block>\n");
        assert!(v4 < rest && v6 < rest, "{text}");
        assert!(refused < at("pass in quick on lo0"), "before every rule that passes loopback: {text}");
        at("block drop in quick on ! lo0 from <bb_remote_block>\n");
    }

    /// The addresses the person allowed for SSH stay allowed under the lock, on port 22 only, and their open sessions too: a
    /// pass that keeps state matches a connection's first packet only, so an open session would meet the refusal.
    #[test]
    fn allowed_ssh_addresses_keep_ssh_under_the_lock_and_their_open_sessions() {
        for remote_lock in [false, true] {
            let text = rules(&Filter { ssh_allow: Some(vec![]), remote_lock, ..Default::default() });
            let allow = text.find("pass in quick proto tcp from <bb_ssh_allow> to any port 22 no state\n").expect(&text);
            let here = text.find("pass in quick on lo0 proto tcp to any port 22 no state\n").expect(&text);
            let refuse = text.find("block return in quick proto tcp to any port 22\n").expect(&text);
            assert!(allow < refuse && here < refuse, "{text}");
            let lock = text.find("block return in quick proto tcp to any port { 5900 3283 445 3031 } flags S/SA\n");
            assert_eq!(lock.is_some(), remote_lock, "{text}");
            assert!(lock.is_none_or(|lock| allow < lock), "{text}");
        }
    }

    #[test]
    fn the_intact_check_counts_rules_and_asks_one_entry_per_table() {
        let filter = Filter { threats: Some(vec!["203.0.113.7".parse().unwrap(), "203.0.113.8".parse().unwrap()]),
                              cut: Some(vec![]), ssh_allow: Some(vec!["192.168.1.0/24".into()]), ..Default::default() };
        // What `pfctl -a … -s rules` prints for that filter (pf's own spelling of each rule).
        let list = |table: &str| format!(
            "pass out quick on ! lo0 route-to (lo0 127.0.0.1) inet proto tcp from any to <{table}> no state\n\
             pass out quick on ! lo0 route-to (lo0 ::1) inet6 proto tcp from any to <{table}> no state\n\
             block return in quick on lo0 from any to <{table}>\nblock return out quick on ! lo0 from any to <{table}>\n\
             block drop in quick on ! lo0 from <{table}> to any\n");
        let listed = list("bb_threats") + &list("bb_cut") + "\
                      pass in quick on lo0 proto tcp from any to any port = 22 no state\n\
                      pass in quick proto tcp from <bb_ssh_allow> to any port = 22 no state\n\
                      block return in quick proto tcp from any to any port = 22\n";
        assert_eq!(rule_count(&listed), rule_count(&rules(&filter)), "an intact anchor");
        assert_eq!(rule_count(""), 0, "a flushed anchor (`pfctl -a … -F all`) holds none");
        let locked = rules(&Filter { remote_lock: true, ..Default::default() });
        assert_eq!(rule_count(&locked), 10, "each port of the lock's list is a rule of its own, as pf lists them");
        assert_eq!(canaries(&filter), vec![("bb_threats", "203.0.113.7".to_string()), ("bb_ssh_allow", "192.168.1.0/24".to_string())],
                   "an empty table has nothing to ask; each other one its first entry");
        assert_eq!(intact(&Filter::default()), Some(true), "nothing on: nothing to keep");
    }

    #[test]
    fn pf_token_counters_and_kills() {
        assert_eq!(parse_token("pf enabled\nToken : 13861413712377352527\n").as_deref(), Some("13861413712377352527"));
        assert_eq!(parse_token("pf already enabled\n"), None);
        let rules = "block drop out quick to <bb_threats>\n  [ Evaluations: 10  Packets: 4  Bytes: 240  States: 0 ]\n\
                     pass in quick on lo0 proto tcp from any to any port = 22 flags S/SA keep state\n  [ Evaluations: 3  Packets: 9  Bytes: 1  States: 1 ]\n\
                     block drop in quick from <bb_threats>\n  [ Evaluations: 10  Packets: 3  Bytes: 180  States: 0 ]\n";
        assert_eq!(parse_dropped(rules), 7);
        assert_eq!(parse_killed("killed 2 states from 1 sources and 0 destinations\n"), 2);
        assert_eq!(parse_killed("no states\n"), 0);
    }

    /// DEC-184 / G32.2 (the review's must-do for wiring the address-and-port pairs): their gate
    /// (`anchor "endpoints" out to <bb_ep_hosts>`) is reached only if no earlier rule passes the
    /// traffic with `quick`. With every protection on, the only outbound passes are the turns to
    /// loopback of addresses refused on every port, so the gate, appended last, sees all the rest.
    #[test]
    fn the_anchor_passes_no_outbound_traffic_before_the_pairs_gate_but_what_it_refuses() {
        let all = rules(&Filter { threats: Some(vec![]), cut: Some(vec![]), ssh_allow: Some(vec![]), remote_lock: true,
                                  remote_block: Some(vec![]), ..Default::default() });
        for line in all.lines().filter(|line| line.starts_with("pass") && !line.starts_with("pass in ")) {
            let table = ["<bb_threats>", "<bb_cut>", "<bb_remote_block>"].into_iter().find(|table| line.ends_with(&format!(" to {table} no state")));
            assert!(line.contains(" route-to (lo0 "), "{line}");
            let table = table.unwrap_or_else(|| panic!("an outbound pass to more than a refused list: {line}"));
            let sender = if table == "<bb_remote_block>" { "! <bb_remote_block>" } else { "any" };
            assert!(all.contains(&format!("block return in quick on lo0 from {sender} to {table}\n")), "{line}");
        }
    }
}
