//! The egress proxy: the ONE way a sandboxed agent reaches the internet when its internet limit
//! is on (design DEC-142, LOOP-001). OS-neutral: only `std::net`.
//!
//! Each sandboxed agent's sandbox refuses every network connection but one: its own port on
//! 127.0.0.1, where [`serve::serve_on`] listens for that agent alone (the port IS the agent's
//! identity — no other sandbox may reach it). The agent's launcher points its tools here
//! (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`). For each request the proxy:
//!
//! 1. reads the head ([`request`]): `CONNECT host:port`, or plain HTTP in absolute form;
//! 2. decides ([`decide`]): a known-bad destination (the same lists DNS Shield and the Threat
//!    Firewall use) is refused; with an allow-list, only its hosts; port 22 (git over ssh) only
//!    to hosts the agent's rules allow ([`AgentRules::ssh_hosts`]);
//! 3. resolves the name and judges every address ([`address_verdict`]): never this machine or
//!    no-one's ([`address_refused`] before connecting, the local-equals-peer check after) — a
//!    tunnel to localhost would walk around the sandbox's own refusals (ssh into this Mac, the
//!    local services); never a cloud metadata service ([`METADATA_ADDRESSES`]: the machine's own
//!    cloud credentials); the person's own networks (LAN, a tailnet's 100.64/10, private IPv6)
//!    only for a host on the agent's allow-list ([`address_private`]: moving sideways to other
//!    machines is what the limit is for);
//! 4. relays bytes both ways; a refusal answers `403` with the reason in words, so the tool's
//!    error says what Blackbox refused and why.
//!
//! Working defaults until the founder answers DEC-142: everything but known-bad, an optional
//! allow-list per agent, ssh only to allowed hosts.
//!
//! Pattern: **Strategy** — the known-bad check is a function the daemon hands in
//! ([`serve::Proxy::new`]), so the core never owns the lists.

pub mod check;
pub mod request;
pub mod serve;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

/// The ssh port: a tunnel to it is git over ssh (or a login) and is allowed only to the hosts the
/// agent's rules allow.
pub const SSH_PORT: u16 = 22;
/// The ssh hosts an agent with no allow-list may reach: the common git hosts (ssh.github.com is
/// GitHub's ssh-over-443 name).
pub const DEFAULT_SSH_HOSTS: &[&str] = &["github.com", "ssh.github.com", "gitlab.com", "bitbucket.org", "codeberg.org"];

/// Cloud metadata services: the machine's own cloud credentials answer here. Refused always, even
/// allow-listed (AWS and most clouds 169.254.169.254, AWS's IPv6 fd00:ec2::254, Alibaba's
/// 100.100.100.200). 169.254/16 is also refused as link-local; the others sit inside private
/// ranges an allow-list may open, which is why they are named.
pub const METADATA_ADDRESSES: &[IpAddr] = &[IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
                                         IpAddr::V6(Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)),
                                         IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200))];

/// One agent's internet rules, as the plan states them.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AgentRules {
    /// The agent's sandbox policy digest (what its events are reported under).
    pub digest: String,
    /// The agent's own port on 127.0.0.1.
    pub port: u16,
    /// Hosts (and their sub-domains) the agent may reach; empty: every host but known-bad.
    pub allow: Vec<String>,
    /// No agent has this port (the helper holds its whole range from start, DEC-157): every request
    /// is refused. Never read from a plan: only [`AgentRules::unassigned`] sets it.
    #[serde(skip)]
    pub unassigned: bool,
}

impl AgentRules {
    /// The rules of a port no agent has: everything refused.
    pub fn unassigned(port: u16) -> AgentRules {
        AgentRules { port, unassigned: true, ..AgentRules::default() }
    }

    /// The hosts a tunnel to port 22 may reach: the allow-list when there is one, else
    /// [`DEFAULT_SSH_HOSTS`].
    pub fn ssh_hosts(&self) -> Vec<&str> {
        if self.allow.is_empty() {
            DEFAULT_SSH_HOSTS.to_vec()
        } else {
            self.allow.iter().map(String::as_str).collect()
        }
    }
}

/// Why the proxy refused a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    /// The head was not a request the proxy serves.
    BadRequest,
    /// The host or one of its addresses is on a threat list.
    KnownBad,
    /// The agent has an allow-list and the host is not on it.
    NotAllowed,
    /// A tunnel to port 22 for a host the agent's rules do not allow.
    SshHost,
    /// This machine, or an address that is no-one's (loopback, link-local, multicast …).
    ThisMachine,
    /// A cloud metadata service ([`METADATA_ADDRESSES`]).
    Metadata,
    /// An address on the person's own networks (LAN, tailnet, private IPv6) for a host the agent's
    /// allow-list does not name.
    Private,
    /// The name did not resolve or no address answered.
    Unreachable,
    /// Too many open connections for this agent.
    Busy,
    /// No agent has this port.
    Unassigned,
}

impl Refusal {
    /// The reason in words, as the tool shows it.
    pub fn words(self) -> &'static str {
        match self {
            Refusal::BadRequest => "only CONNECT and plain http:// requests go through Blackbox's internet limit",
            Refusal::KnownBad => "the destination is on Blackbox's threat lists",
            Refusal::NotAllowed => "the destination is not on this agent's allow-list",
            Refusal::SshHost => "ssh goes only to hosts this agent's rules allow",
            Refusal::ThisMachine => "the agent's internet limit never reaches this computer itself",
            Refusal::Metadata => "the agent's internet limit never reaches a cloud metadata service",
            Refusal::Private => "the destination is on a private network and not on this agent's allow-list",
            Refusal::Unreachable => "the destination did not resolve or answer",
            Refusal::Busy => "this agent has too many connections open",
            Refusal::Unassigned => "this port of Blackbox's internet limit belongs to no agent",
        }
    }

    /// The HTTP status a refusal answers with.
    pub fn status(self) -> &'static str {
        match self {
            Refusal::BadRequest => "400 Bad Request",
            Refusal::Unreachable => "502 Bad Gateway",
            Refusal::Busy => "503 Service Unavailable",
            _ => "403 Forbidden",
        }
    }
}

/// Whether *host* is *entry* or one of its sub-domains.
fn under(host: &str, entry: &str) -> bool {
    let entry = entry.trim_end_matches('.').to_ascii_lowercase();
    host == entry || host.strip_suffix(entry.as_str()).is_some_and(|head| head.ends_with('.'))
}

/// Whether *host* is named by the agent's allow-list.
fn allow_listed(rules: &AgentRules, host: &str) -> bool {
    rules.allow.iter().any(|entry| under(host, entry))
}

/// The decision on *host*:*port* before anything is resolved. *known_bad* answers for a name or an
/// address written as text.
pub fn decide(rules: &AgentRules, known_bad: &dyn Fn(&str) -> bool, host: &str, port: u16) -> Result<(), Refusal> {
    if rules.unassigned {
        return Err(Refusal::Unassigned);
    }
    let host = host.trim_end_matches('.');
    if let Ok(address) = host.parse::<IpAddr>() {
        address_verdict(rules, host, address)?;
    }
    if host == "localhost" || host.ends_with(".localhost") {
        return Err(Refusal::ThisMachine);
    }
    if known_bad(host) {
        return Err(Refusal::KnownBad);
    }
    if !rules.allow.is_empty() && !allow_listed(rules, host) {
        return Err(Refusal::NotAllowed);
    }
    if port == SSH_PORT && !rules.ssh_hosts().iter().any(|entry| under(host, entry)) {
        return Err(Refusal::SshHost);
    }
    Ok(())
}

/// The decision on one address *host* names (or is): this machine and metadata services never,
/// the person's own networks only for an allow-listed host. WHY the host and not the address on the
/// allow-list: allow-listing a name trusts what it resolves to, as the person meant ("my-nas.lan").
pub fn address_verdict(rules: &AgentRules, host: &str, address: IpAddr) -> Result<(), Refusal> {
    let address = match address {
        IpAddr::V6(v6) => embedded_v4(v6).map_or(address, IpAddr::V4),
        v4 => v4,
    };
    if METADATA_ADDRESSES.contains(&address) {
        return Err(Refusal::Metadata);
    }
    if address_refused(address) {
        return Err(Refusal::ThisMachine);
    }
    if address_private(address) && !allow_listed(rules, host.trim_end_matches('.')) {
        return Err(Refusal::Private);
    }
    Ok(())
}

/// The IPv4 address an IPv6 one carries: IPv4-mapped (::ffff:a.b.c.d) or NAT64's well-known prefix
/// 64:ff9b::/96 (a NAT64 gateway turns it into a.b.c.d, so it is judged as a.b.c.d).
pub fn embedded_v4(address: Ipv6Addr) -> Option<Ipv4Addr> {
    let segments = address.segments();
    if segments[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        let [.., high, low] = segments;
        return Some(Ipv4Addr::from((u32::from(high) << 16) | u32::from(low)));
    }
    address.to_ipv4_mapped()
}

/// Whether an address is on a private network: RFC 1918 (10/8, 172.16/12, 192.168/16), shared
/// address space 100.64/10 (carrier NAT and tailnets), IPv6 unique local fc00::/7.
pub fn address_private(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => v4.is_private() || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64),
        IpAddr::V6(v6) => match embedded_v4(v6) {
            Some(v4) => address_private(IpAddr::V4(v4)),
            None => (v6.segments()[0] & 0xfe00) == 0xfc00,
        },
    }
}

/// Whether an address is never a destination: this machine (loopback), no-one (unspecified),
/// the link (link-local: also the cloud metadata service), multicast or broadcast. An IPv4
/// address written as IPv6 is judged as the IPv4 address it is.
pub fn address_refused(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified() || v4.is_link_local() || v4.is_multicast() || v4.is_broadcast(),
        IpAddr::V6(v6) => match embedded_v4(v6) {
            Some(v4) => address_refused(IpAddr::V4(v4)),
            None => v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || (v6.segments()[0] & 0xffc0) == 0xfe80,
        },
    }
}

#[cfg(test)]
mod tests;
