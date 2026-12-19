//! The freeze firewall on Linux: its own nftables table, `inet blackbox_freeze`, apart from
//! Network Shield's (`nft.rs`), so lifting a freeze never touches the shield's rules and the
//! shield's apply never lifts a freeze.
//!
//! While loaded, BOTH directions default to drop; what stays open:
//! * loopback (the machine's own services, Blackbox's dashboard and resolver);
//! * connections already set up (`ct state established,related`) — the SSH session of whoever
//!   unfreezes it, the link to the organisation; unapproved SSH sessions are ended by the helper;
//! * the addresses the freeze keeps reachable (the organisation's server), both ways;
//! * inbound SSH (TCP 22): sshd itself then lets in only approved keys — and its answers
//!   (`tcp sport 22` out, but never a SYN: a server never opens a connection from port 22, so a
//!   program that does is refused and counted — review round 3 E8, a two-way channel for anything
//!   able to bind port 22). WHY both: the kernel tracks connections in a network namespace only
//!   once some rule asks for it, so an SSH session opened before the freeze loaded is not
//!   "established" to it; its first packet out read as new and was refused with a reset, which
//!   ended the person's own session (live round 1). Only root can send from port 22;
//! * what keeps the machine ON the network: IPv6 neighbour discovery and DHCP — out only to the
//!   broadcast address (v4) and the DHCP servers' multicast group (v6), never to any address
//!   (E8: "DHCP" to an outside server was a channel). WHY that is enough: a unicast renewal is
//!   refused, and the client then renews by broadcast (rebinding) before its lease ends.
//!
//! **Forwarded traffic is cut entirely** (the `forward` chain: policy drop, nothing accepted, not
//! even connections already set up). WHY: a container's bridge, a VM's NAT, or a network namespace
//! root makes routes its traffic THROUGH this machine and never passes input or output; without
//! this chain all of it kept the network while the machine read frozen (review round 3, E1). It
//! also covers ports published into containers (DNAT'd before routing, then forwarded).
//!
//! A packet this machine sends that is not allowed is REFUSED, not dropped (LES-154/LES-156): TCP
//! with a reset, the rest with an ICMP "administratively prohibited" — so a program fails at once
//! instead of hanging. One `nft -f -` transaction replaces the table (never half-loaded).
//!
//! **Tamper check** ([`intact`]): the WHOLE table is listed (`nft -j list table`: rules with their
//! expressions, the reachable sets with their elements, the counter) and compared, with what
//! changes by itself taken out ([`canonical`]: handles, counter values), against the listing taken
//! right after Blackbox loaded it. A rule replaced in place or an address added to a reachable set
//! leaves the rule count and the policy as they were; the old check (count and policy only) never
//! saw either (review round 3, E7). The table is small (≤ 32 set elements, ~25 rules), so the
//! LES-183 cost of listing big sets does not arise. Anything else reads as not intact and the
//! helper loads it again and reports `freeze_tampered`. A helper restarted holds no listing yet:
//! it loads the table again once, without an event.
//!
//! **Covert attempts** ([`covert_attempts`]): the named counter `covert` counts connections refused
//! from port 22; the helper raises `freeze_tampered` when it grows.

use std::collections::BTreeSet;
use std::sync::Mutex;

use serde_json::Value;

use super::nft;
use crate::ssh_access::FreezeRecord;

pub const TABLE: &str = "inet blackbox_freeze";
const FAMILY: &str = "inet";
const NAME: &str = "blackbox_freeze";
const PRIORITY: &str = "filter - 20";
/// Keeps the machine on its network while frozen: IPv6 neighbour discovery.
/// The named counter of refused connections opened from port 22 (see the module doc).
pub const COVERT: &str = "covert";
/// The canonical listing taken right after Blackbox loaded the table (None: not loaded by this process).
static LOADED: Mutex<Option<String>> = Mutex::new(None);
const NEIGHBOUR: &str = "icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert } accept";

fn elements(list: &[String]) -> (Vec<String>, Vec<String>) {
    let unique: BTreeSet<&String> = list.iter().collect();
    unique.into_iter().cloned().partition(|item| !item.contains(':'))
}

fn set_line(name: &str, kind: &str, items: &[String]) -> String {
    let items = if items.is_empty() { String::new() } else { format!(" elements = {{ {} }}", items.join(", ")) };
    format!("\tset {name} {{ type {kind}; flags interval; auto-merge;{items} }}\n")
}

/// The rules of `(input, output)`.
pub fn rules() -> (Vec<String>, Vec<String>) {
    let input = vec![
        "iif \"lo\" accept".to_string(), "ct state established,related accept".into(), "ip saddr @keep4 accept".into(),
        "ip6 saddr @keep6 accept".into(), NEIGHBOUR.into(), "udp sport 67 udp dport 68 accept".into(),
        "udp sport 547 udp dport 546 accept".into(), "tcp dport 22 accept".into(), "counter drop".into(),
    ];
    let output = vec![
        "oif \"lo\" accept".to_string(), "ct state established,related accept".into(), "ip daddr @keep4 accept".into(),
        "ip6 daddr @keep6 accept".into(), NEIGHBOUR.into(), "ip daddr 255.255.255.255 udp sport 68 udp dport 67 accept".into(),
        "ip6 daddr ff02::1:2 udp sport 546 udp dport 547 accept".into(),
        format!("tcp sport 22 tcp flags & (syn | ack) == syn counter name {COVERT} {}", nft::REFUSE_TCP_WITH),
        "tcp sport 22 accept".into(),
        format!("{} counter {}", nft::REFUSE_TCP, nft::REFUSE_TCP_WITH),
        format!("counter {}", nft::REFUSE_OTHER),
    ];
    (input, output)
}

fn chain(name: &str, hook: &str, rules: &[String]) -> String {
    let body: String = rules.iter().map(|rule| format!("\t\t{rule}\n")).collect();
    format!("\tchain {name} {{\n\t\ttype filter hook {hook} priority {PRIORITY}; policy drop;\n{body}\t}}\n")
}

/// The rules of the `forward` chain: nothing routed through this machine passes (see the module doc).
pub fn forward_rules() -> Vec<String> {
    vec!["counter drop".to_string()]
}

/// The `nft -f` script that loads the freeze for *freeze* (replacing any loaded one).
pub fn ruleset(freeze: &FreezeRecord) -> String {
    let (keep4, keep6) = elements(&freeze.keep_reachable);
    let (input, output) = rules();
    format!("table {TABLE}\ndelete table {TABLE}\ntable {TABLE} {{\n\tcounter {COVERT} {{ }}\n{}{}{}{}{}}}\n", set_line("keep4", "ipv4_addr", &keep4),
            set_line("keep6", "ipv6_addr", &keep6), chain("input", "input", &input), chain("output", "output", &output),
            chain("forward", "forward", &forward_rules()))
}

/// The script that removes it.
pub fn delete_script() -> String {
    format!("table {TABLE}\ndelete table {TABLE}\n")
}

/// Whether nftables is here to freeze with.
pub fn supported() -> bool {
    nft::first(nft::NFT_COMMANDS).is_some()
}

/// *value* with what changes by itself taken out: rule and object handles, counter values and
/// nft's own `metainfo` entry.
fn steady(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.remove("handle");
            for counted in ["packets", "bytes"] {
                if map.contains_key(counted) {
                    map.insert(counted.into(), Value::from(0));
                }
            }
            map.values_mut().for_each(steady);
        }
        Value::Array(items) => {
            items.retain(|item| item.get("metainfo").is_none());
            items.iter_mut().for_each(steady);
        }
        _ => {}
    }
}

/// A `nft -j list table` answer in the form two listings of the same table compare equal in
/// (see the module doc); None when it is not JSON.
pub fn canonical(json: &str) -> Option<String> {
    let mut parsed: Value = serde_json::from_str(json).ok()?;
    steady(&mut parsed);
    serde_json::to_string(&parsed).ok()
}

/// Whether a `nft -j list table` answer has the three chains as [`ruleset`] makes them: each with
/// its policy drop and its number of rules (a quick check of what was just loaded).
pub fn shape_intact(json: &str) -> bool {
    let parsed: Value = serde_json::from_str(json).unwrap_or(Value::Null);
    let items: Vec<&Value> = parsed["nftables"].as_array().into_iter().flatten().collect();
    let (input, output) = rules();
    [("input", input.len()), ("output", output.len()), ("forward", forward_rules().len())].iter().all(|(chain, count)| {
        items.iter().any(|item| item["chain"]["name"].as_str() == Some(chain) && item["chain"]["policy"].as_str() == Some("drop"))
            && items.iter().filter(|item| item["rule"]["chain"].as_str() == Some(chain)).count() == *count
    })
}

/// The count of the [`COVERT`] counter in a `nft -j list table` answer.
pub fn covert_in(json: &str) -> Option<u64> {
    let parsed: Value = serde_json::from_str(json).ok()?;
    parsed["nftables"].as_array()?.iter().find(|item| item["counter"]["name"].as_str() == Some(COVERT))?["counter"]["packets"].as_u64()
}

fn listing() -> Option<String> {
    nft::nft(&["-j", "list", "table", FAMILY, NAME], None).ok()
}

/// Loads (Some) or removes (None) the freeze firewall.
pub fn apply(freeze: Option<&FreezeRecord>) -> Result<(), String> {
    let mut loaded = LOADED.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    *loaded = None;
    match freeze {
        Some(freeze) => {
            nft::load(&ruleset(freeze))?;
            let now = listing().filter(|json| shape_intact(json)).ok_or("the freeze firewall was loaded but is not in place")?;
            *loaded = canonical(&now);
            Ok(())
        }
        None if nft::first(nft::NFT_COMMANDS).is_none() => Ok(()),
        None => nft::load(&delete_script()),
    }
}

/// Whether the table is exactly as this process loaded it (None when nftables cannot be asked;
/// Some(false) when this process has not loaded it).
pub fn intact() -> Option<bool> {
    nft::first(nft::NFT_COMMANDS)?;
    let loaded = LOADED.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).clone();
    Some(loaded.is_some() && listing().and_then(|json| canonical(&json)) == loaded)
}

/// Connections refused from port 22 since the table was loaded (None when it can not be read).
pub fn covert_attempts() -> Option<u64> {
    nft::first(nft::NFT_COMMANDS)?;
    covert_in(&listing()?)
}

#[cfg(test)]
#[path = "freeze_tests.rs"]
mod tests;
