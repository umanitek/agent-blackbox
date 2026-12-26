//! The verified graph's address-and-port pairs as pf text (N2, LOOP-001 cycle 32; DEC on wiring).
//!
//! pf has no table of pairs (nftables' `ipv4_addr . inet_service`), so each port gets a table of the
//! addresses listed with it, and one rule refuses that table on that port. About 225,000 pairs over
//! about 24,000 ports become 24,000 tables and 48,000 rules (TCP and UDP). Two choices keep that
//! cheap:
//!
//! - **A gate.** The rules live in a sub-anchor ([`SUB_ANCHOR`]) that the main anchor enters only for
//!   traffic to a listed address (`anchor "endpoints" out to <bb_ep_hosts>`). Every other connection
//!   costs one table lookup, never 48,000 rules.
//! - **No optimizer.** pfctl's default ruleset optimizer grows with the square of the rules. Measured
//!   on macOS 27.2.1 (`pfctl -n`, no kernel load): 24,000 rules took 164 s with it and 4.7 s with
//!   `-o none`. The sub-anchor is always loaded with [`LOAD_FLAGS`].
//!
//! Refused with `return`. On macOS that answers UDP at once but leaves a TCP connect hanging (BB-349): before the pairs
//! are wired, their TCP needs the turn to loopback `pf.rs` gives its own lists (`refused_at_once`).
//!
//! What the gate can not see: pf evaluates `/etc/pf.conf` and every anchor before Blackbox's
//! (`com.apple/250.BlackboxFirewall`) first. A `pass out quick` there (the person's own rules, a VPN's
//! or another tool's anchor) ends evaluation before the gate, and that traffic is never checked
//! against the pairs. Blackbox's own anchor passes outbound only what it refuses on loopback (pinned by a test in `pf.rs`).
//!
//! NOT wired into [`super::pf::apply`] yet. The kernel load time at full size is not measured (it
//! needs root pf, a bench VM). A failed pairs load must also not fail the threat firewall or read
//! as applied, which is a report part of its own in the shared daemon.
//!
//! Usage:
//!
//! ```text
//! let rendered = render(&plan.firewall_endpoints()).unwrap();   // None: no pairs
//! main_text.push_str(&rendered.gate);                             // in the anchor's own rules
//! pfctl -o none -a "<anchor>/endpoints" -f - < rendered.text      // the per-port tables and rules
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};

/// The sub-anchor (under the main anchor) holding the per-port tables and rules.
pub const SUB_ANCHOR: &str = "endpoints";
/// The table of every listed address, the gate into [`SUB_ANCHOR`].
pub const HOSTS: &str = "bb_ep_hosts";
/// pfctl's flags for loading [`Rendered::text`]: the optimizer off (see the module doc).
pub const LOAD_FLAGS: [&str; 2] = ["-o", "none"];

/// The pairs rendered: the main anchor's gate, the sub-anchor's text, and what pf must hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rendered {
    /// `table <bb_ep_hosts> persist { … }` and the anchor rule: appended to the main anchor's rules.
    pub gate: String,
    /// One `table <bb_ep_PORT> persist { … }` per port, then one refusal per port.
    pub text: String,
    /// Tables this adds to pf's count (one per port, and the gate's).
    pub tables: u64,
    /// Addresses this adds to pf's entry count (every pair's, and the gate's).
    pub entries: u64,
}

/// *endpoints* as pf text; None when there are none. Duplicates are folded; IPv4 and IPv6 share a
/// port's table (pf tables hold both families).
pub fn render(endpoints: &[SocketAddr]) -> Option<Rendered> {
    let mut by_port: BTreeMap<u16, BTreeSet<IpAddr>> = BTreeMap::new();
    for endpoint in endpoints {
        by_port.entry(endpoint.port()).or_default().insert(endpoint.ip());
    }
    by_port.remove(&0);   // port 0 is no port (plan.rs refuses it; never a rule for it)
    if by_port.is_empty() {
        return None;
    }
    let hosts: BTreeSet<IpAddr> = by_port.values().flatten().copied().collect();
    let list = |ips: &mut dyn Iterator<Item = &IpAddr>| ips.map(IpAddr::to_string).collect::<Vec<_>>().join(" ");
    let gate = format!("table <{HOSTS}> persist {{ {} }}\nanchor \"{SUB_ANCHOR}\" out to <{HOSTS}>\n", list(&mut hosts.iter()));
    let mut text = String::new();
    for (port, ips) in &by_port {
        text.push_str(&format!("table <{}> persist {{ {} }}\n", table(*port), list(&mut ips.iter())));
    }
    for port in by_port.keys() {
        text.push_str(&format!("block return out quick proto {{ tcp udp }} to <{}> port {port}\n", table(*port)));
    }
    let entries = by_port.values().map(|ips| ips.len() as u64).sum::<u64>() + hosts.len() as u64;
    Some(Rendered { gate, text, tables: by_port.len() as u64 + 1, entries })
}

/// The table of the addresses listed with *port*.
pub fn table(port: u16) -> String {
    format!("bb_ep_{port}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn pairs(text: &[&str]) -> Vec<SocketAddr> {
        text.iter().map(|pair| pair.parse().unwrap()).collect()
    }

    #[test]
    fn pairs_become_one_table_and_one_refusal_per_port_behind_a_gate() {
        let rendered = render(&pairs(&["203.0.113.7:443", "198.51.100.9:443", "203.0.113.7:22", "[2001:db8::7]:443", "203.0.113.7:443"])).unwrap();
        assert_eq!(rendered.gate, "table <bb_ep_hosts> persist { 198.51.100.9 203.0.113.7 2001:db8::7 }\nanchor \"endpoints\" out to <bb_ep_hosts>\n");
        assert!(rendered.text.contains("table <bb_ep_443> persist { 198.51.100.9 203.0.113.7 2001:db8::7 }\n"), "{}", rendered.text);
        assert!(rendered.text.contains("table <bb_ep_22> persist { 203.0.113.7 }\n"));
        assert!(rendered.text.contains("block return out quick proto { tcp udp } to <bb_ep_443> port 443\n"), "refused at once (LES-156)");
        assert!(rendered.text.contains("block return out quick proto { tcp udp } to <bb_ep_22> port 22\n"));
        assert_eq!((rendered.tables, rendered.entries), (3, 4 + 3), "2 ports + the gate; 4 distinct pairs + 3 hosts");
        assert_eq!(render(&[]), None);
        assert_eq!(render(&pairs(&["203.0.113.7:0"])), None, "port 0 is no port");
    }

    /// The full verified-graph size parses with pfctl itself (`-n`: parsed, nothing loaded, no root)
    /// well inside pfctl's own timeout. With the default optimizer the same rules took 164 s.
    #[test]
    fn the_full_graph_size_parses_with_the_optimizer_off() {
        if !std::path::Path::new("/sbin/pfctl").exists() {
            return;
        }
        let mut endpoints = Vec::with_capacity(225_000);
        for n in 0u32..225_000 {
            let port = 1 + (n % 24_000) as u16;
            let address = IpAddr::from([10 + (n >> 24) as u8 % 100, (n >> 16) as u8, (n >> 8) as u8, n as u8]);
            endpoints.push(SocketAddr::new(address, port));
        }
        let rendered = render(&endpoints).unwrap();
        assert_eq!(rendered.tables, 24_001);
        for (text, flags) in [(&rendered.gate, &[][..]), (&rendered.text, &LOAD_FLAGS[..])] {
            let started = Instant::now();
            let mut pfctl = std::process::Command::new("/sbin/pfctl");
            pfctl.args(flags).args(["-n", "-f", "-"]).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::null())
                 .stderr(std::process::Stdio::piped());
            let mut child = pfctl.spawn().unwrap();
            use std::io::Write;
            child.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
            let done = child.wait_with_output().unwrap();
            assert!(done.status.success(), "{}", String::from_utf8_lossy(&done.stderr));
            assert!(started.elapsed() < Duration::from_secs(30), "parsed in {:?}", started.elapsed());
        }
    }
}
