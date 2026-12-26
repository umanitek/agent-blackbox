//! The agent guard: per-agent network rules for sandboxed agents (design "Linux deep layers" §1.3
//! and §2.4, build step 17). Linux's agent sandbox runs each agent in its own cgroup scope,
//! `<user manager>/blackbox.slice/blackbox-agents.slice/blackbox-agent-<digest12>-<id>.scope`
//! (`sandbox/scope.rs`, the one definition of its naming); this guard keeps one nftables table of its own, `inet blackbox_agents`,
//! with a chain per running scope that refuses, for that agent only:
//!
//! * ssh back into this computer (TCP 22 to any local address) — always: the never-list;
//! * the node's writable-store ports on this computer — always, once the plan names them (DEC-140,
//!   BB-039): the store takes SPARQL updates with no authentication and its SERVICE feature can not
//!   be switched off (DEC-161), so reaching it is the boundary. The plan names them only while the
//!   read front is in service (no Blackbox reader asks the store then); they are refused before any
//!   other rule, so no allowed local port reopens them, and a scope the plan does not name yet gets
//!   them too (they are the machine's, not a policy's: [`store_ports`]);
//! * Docker's TCP ports (2375, 2376) to this computer — while its policy refuses Docker;
//! * every other local TCP and UDP port but the ones its policy lists, DNS (53), the dashboard's (the
//!   agent's own hook runner reports there) AND ANY PORT A PROGRAM OF THE SAME AGENT LISTENS ON, in
//!   any of its launches' scopes (the
//!   "smart" local ports, DEC-PENDING-89ac18: the agent's own dev server, test database or
//!   language server answers; every other program's — the node, the person's databases, other
//!   apps — does not) — while its policy blocks `local-ports`;
//! * any NEW connection from ANOTHER computer to a program in its scope (L-S-72): a server the agent
//!   starts on 0.0.0.0 is reachable from this computer only; replies to its own outbound connections
//!   still arrive — while its policy blocks `local-ports`.
//!
//! Residual (stated, audit #2): a socket keeps the cgroup of the process that MADE it, so one made
//! outside the sandbox and handed in over SCM_RIGHTS is not matched by these rules. The sandbox keeps
//! every channel that could hand one in closed — the session and system buses, the portals, the
//! user manager, the person's runtime folder — and abstract sockets are refused only from kernel 6.12
//! (Landlock's scope); below it an outside program the agent can reach on one could pass a socket in.
//!
//! WHY the input hook for those two: the output hook knows only the SENDING socket, never which
//! program a connection reaches. The agent's chain in the output hook tags its connections in
//! conntrack (its own bits of the ct mark: [`MARK_MASK`]); the input hook, where `socket cgroupv2`
//! looks up the RECEIVING socket, lets a tagged connection reach a socket in the agent's own scope
//! and refuses the rest (TCP with a reset, so the connect fails at once: LES-156).
//!
//! The rules come from File Shield's watch plan (`agents`, keyed by the policy digest a scope's
//! name carries) and are KEPT for each running scope until it ends ([`kept`]): a later plan never
//! loosens a running agent. A scope with no rules kept and none in the plan is UNKNOWN, and closed:
//! nothing off this computer, no local DNS, no proxy port, no Docker ([`AgentRule::unknown`]).
//! Refusals are rejects in the output hook (`reject with icmpx admin-prohibited`): the agent's
//! `connect` fails AT ONCE — "No route to host" over IPv4, "Permission denied" over IPv6 (the
//! sandbox's refusal wording reads both). WHY not a drop: a TCP connect whose SYN the output hook
//! drops does not fail, it retries until its own timeout (proven on kernel 7.0: 7777 hung, fix wave
//! L-W1). Like the firewall table, the chains only ever refuse — never accept — and the table is
//! replaced in ONE `nft -f` transaction.
//!
//! Finding the scopes: every folder below each user manager's cgroup is walked (bounded:
//! [`MAX_DEPTH`], [`MAX_FOLDERS`]) for a name [`scope::digest_of_unit`] reads, so a scope is found
//! wherever systemd nests its slice (Linux round L2: it was looked for one level too high, and no
//! agent's rules ever loaded — private security finding (2026-11-24, Critical)).
//! A folder named like a scope anywhere else only ever gets refusals, never fewer.
//!
//! After a table holding a scope WITH its own policy's rules is loaded ([`ready_scopes`]),
//! `/run/blackbox-netd/agents/<scope>.ready` is written:
//! the launcher waits for it (at most `scope::READY_WAIT`) before it starts the agent. WHY a 100 ms look at the
//! cgroup tree: that wait is the bound an agent's first connections are unguarded within, so the
//! look keeps its pace (LES-141); reading a few cgroup folders costs microseconds.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::sandbox::scope;

pub mod kept;
#[cfg(test)]
mod kept_tests;

/// The cgroup v2 tree.
pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";
/// The table's family and name.
pub const TABLE: &str = "inet blackbox_agents";
/// How often the cgroup tree is looked at (see the module doc: a security bound).
pub const LOOK_EVERY: Duration = Duration::from_millis(100);
/// How often the plan is fetched.
pub const PLAN_EVERY: Duration = Duration::from_secs(2);
const TIMEOUT: Duration = Duration::from_secs(10);
const PLAN_PATH: &str = "/api/shields/file-shield/api/watch-plan";
/// The most scopes and rules one table holds (bounded work for any plan).
pub const MAX_SCOPES: usize = 512;
pub const MAX_ALLOWED_PORTS: usize = 64;
/// How deep below a user manager's cgroup a scope is looked for, and the most folders one look reads
/// (a person's whole systemd tree is a few dozen; the bound keeps a look microseconds-cheap).
pub const MAX_DEPTH: usize = 8;
pub const MAX_FOLDERS: usize = 4096;
/// What a refused connect gets (see the module doc).
pub const REFUSE: &str = "counter reject with icmpx admin-prohibited";
/// The ct-mark bits that name an agent's scope for its own connections (scope index + 1, shifted):
/// bits 20-29, room for every one of [`MAX_SCOPES`]; other bits of the ct mark are never touched.
pub const MARK_MASK: u32 = 0x3ff0_0000;
const MARK_SHIFT: u32 = 20;
/// A refusal in the input hook: a TCP reset (an ICMP reject waits out a SYN retransmit, LES-156),
/// an ICMP refusal for everything else.
const REFUSE_IN: [&str; 2] = ["meta l4proto tcp counter reject with tcp reset", "counter reject with icmpx admin-prohibited"];

fn scope_mark(index: usize) -> u32 {
    ((index as u32 + 1) << MARK_SHIFT) & MARK_MASK
}
/// Docker's TCP ports (plain and TLS).
pub const DOCKER_PORTS: [u16; 2] = [2375, 2376];
/// The most store ports one plan names (a node has one or two; the bound keeps any plan's rule small).
pub const MAX_STORE_PORTS: usize = 16;
const SSH_PORT: u16 = 22;
const DNS_PORT: u16 = 53;

/// One policy's network rules, as the plan carries them.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AgentRule {
    pub digest: String,
    pub local_ports: bool,
    pub allow: Vec<u16>,
    pub docker_tcp: bool,
    /// The node's writable-store ports (the plugin's `network.store_ports_closed`): refused always.
    pub store_ports: Vec<u16>,
    /// N3: the agent's own egress proxy port (0: none). With it, nothing off this computer is reached
    /// but through the proxy, whose allow-list and refusals decide (`crate::egress`).
    pub egress_port: u16,
    /// N3: no internet at all (no proxy port was free for it).
    pub internet_closed: bool,
}

impl AgentRule {
    /// Whether this policy confines the agent's internet (to its proxy, or to nothing).
    pub fn confined(&self) -> bool {
        self.egress_port > 0 || self.internet_closed
    }

    /// The rules of a scope whose own are not known: no internet by any way (Docker is one). WHY not
    /// the local ports too: its hooks report to the dashboard on one, and which one is not known here.
    fn unknown() -> Self {
        AgentRule { internet_closed: true, docker_tcp: true, ..Default::default() }
    }
}

/// The part of the watch plan this guard reads.
#[derive(Debug, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct Plan {
    pub agents: Vec<AgentRule>,
}

impl Plan {
    /// The rules by digest (12 hex characters), the first one per digest kept.
    pub fn by_digest(&self) -> BTreeMap<String, AgentRule> {
        let mut found = BTreeMap::new();
        for rule in self.agents.iter().take(MAX_SCOPES) {
            let digest: String = rule.digest.chars().take(scope::DIGEST_CHARS).collect();
            if digest.len() == scope::DIGEST_CHARS && digest.bytes().all(|b| b.is_ascii_hexdigit()) {
                found.entry(digest.to_ascii_lowercase()).or_insert_with(|| rule.clone());
            }
        }
        found
    }
}

/// The rules by policy digest, as one plan names them.
pub type Rules = BTreeMap<String, AgentRule>;

/// The store ports every scope is refused: those any of *rules* names, at most [`MAX_STORE_PORTS`]
/// (port 0 is no port). WHY the union, not each policy's own: they are the machine's node, the same
/// for every policy, and a scope whose policy the plan does not name yet must not reach the store
/// meanwhile.
pub fn store_ports<'a>(rules: impl Iterator<Item = &'a AgentRule>) -> Vec<u16> {
    let all: BTreeSet<u16> = rules.flat_map(|rule| rule.store_ports.iter().copied()).filter(|port| *port > 0).collect();
    all.into_iter().take(MAX_STORE_PORTS).collect()
}

/// One running agent's scope: its unit name and its path below the cgroup root.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Scope {
    pub unit: String,
    pub path: String,
}

/// True when a cgroup folder's *name* can stand inside the quoted path of an nft rule: printable
/// ASCII without the quote. WHY (pentest 2026-12-03): the user manager's subtree is delegated to
/// the person, so an agent can make a cgroup named with a `"` or a newline; its name went into the
/// script root loads with `nft -f` as written — at the least the whole load failed and NO agent
/// got its rules, at the worst it added rules of its own. A unit name systemd writes passes
/// (letters, digits, `:-_.\@`); a folder that does not is not ours and is never walked into.
pub fn safe_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 255 && name.bytes().all(|byte| byte.is_ascii_graphic() && byte != b'"')
}

fn folders(path: &Path) -> Vec<(String, PathBuf)> {
    let mut found: Vec<(String, PathBuf)> = fs::read_dir(path).map(|entries| {
        entries.filter_map(Result::ok).filter(|e| e.file_type().is_ok_and(|kind| kind.is_dir()))
            .filter_map(|e| e.file_name().to_str().filter(|name| safe_name(name)).map(|name| (name.to_string(), e.path()))).collect()
    }).unwrap_or_default();
    found.sort();
    found
}

/// The scopes below one user manager, the sandbox's own slice read FIRST, within *budget* folders.
fn manager_scopes(manager_path: PathBuf, relative: String, budget: usize) -> Vec<Scope> {
    let (mut found, mut left) = (Vec::new(), budget);
    let mut pending = vec![(manager_path, relative, 0)];
    while let Some((path, relative, depth)) = pending.pop() {
        if left == 0 || found.len() >= MAX_SCOPES {
            break;
        }
        left -= 1;
        let mut children = folders(&path);
        // The stack reads its LAST entry next: the sandbox's own slice goes there.
        children.sort_by_key(|(name, _)| name.starts_with("blackbox"));
        for (name, child) in children {
            let below = format!("{relative}/{name}");
            if scope::digest_of_unit(&name).is_some() {
                found.push(Scope { unit: name, path: below });
            } else if depth + 1 < MAX_DEPTH {
                pending.push((child, below, depth + 1));
            }
        }
    }
    found
}

/// Every sandboxed agent's scope under *root* (`/sys/fs/cgroup`), at most [`MAX_SCOPES`] (see
/// the module doc: anywhere below each user manager, within [`MAX_DEPTH`] and [`MAX_FOLDERS`]).
/// WHY the order (security review 2026-12-03): the folder budget was one for the whole machine and
/// the scopes were cut by name, so a pile of folders — or of folders named like scopes — made
/// elsewhere in a person's cgroup tree pushed the real scopes out, and their agents got no chain.
/// Now each user manager has its own budget, the sandbox's own slice is read before anything
/// else, and the scopes found IN that slice are kept before any found elsewhere.
pub fn scopes(root: &Path) -> Vec<Scope> {
    let own_slice = format!("/{}/", scope::slice_cgroup_path(scope::SLICE));
    let mut found = Vec::new();
    for (user_slice, user_path) in folders(&root.join("user.slice")).into_iter().filter(|(name, _)| name.starts_with("user-")) {
        for (manager, manager_path) in folders(&user_path).into_iter().filter(|(name, _)| name.starts_with("user@")) {
            found.extend(manager_scopes(manager_path, format!("user.slice/{user_slice}/{manager}"), MAX_FOLDERS));
        }
    }
    found.sort_by(|a, b| (!a.path.contains(&own_slice), a).cmp(&(!b.path.contains(&own_slice), b)));
    found.truncate(MAX_SCOPES);
    found
}

fn ports(list: &[u16]) -> String {
    let set: BTreeSet<u16> = list.iter().copied().collect();
    format!("{{ {} }}", set.iter().map(u16::to_string).collect::<Vec<_>>().join(", "))
}

/// Everything one table says (see the module doc): what the loop compares to know a reload is due.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Table {
    /// Each running scope with the rules in force for it; None: unknown, closed.
    pub agents: Vec<(Scope, Option<AgentRule>)>,
    /// The store's ports, refused to every scope.
    pub store: Vec<u16>,
    /// Every agent's proxy port, planned or kept: an agent may use only its own.
    pub proxies: BTreeSet<u16>,
    /// The proxy ports the helper does not hold (`egress_ports::unheld`), refused to EVERY agent, its
    /// own included: whatever holds such a port is not Blackbox's proxy and would relay the agent
    /// everywhere.
    pub unheld: Vec<u16>,
}

impl Table {
    /// The scopes whose own rules are in this table: only these are marked ready. WHY (review
    /// finding 2026-11-26): a scope whose digest the plan did not name yet was marked ready without
    /// its rules. It waits for them (the launcher says they are not applied when they never come).
    pub fn ready(&self) -> Vec<Scope> {
        self.agents.iter().filter(|(_, rule)| rule.is_some()).map(|(scope, _)| scope.clone()).collect()
    }
}

/// What the loop knows between two looks: the last plan (None before the first) and the rules each
/// running agent started with.
pub struct Guard {
    kept: kept::Kept,
    plan: Option<Rules>,
}

impl Guard {
    pub fn new(kept: kept::Kept) -> Self {
        Guard { kept, plan: None }
    }

    pub fn planned(&mut self, plan: Rules) {
        self.plan = Some(plan);
    }

    /// The table for the scopes running *now*.
    pub fn table(&mut self, now: &[Scope], unheld: Vec<u16>) -> Table {
        let agents = self.kept.settle(now, self.plan.as_ref());
        let running = || agents.iter().filter_map(|(_, rule)| rule.as_ref());
        // The plan's store ports once it names any policy (it also says when they reopen); with none
        // (no plan yet, or no agent sandboxed any more) the ones the running agents were refused.
        let store = match self.plan.as_ref().filter(|plan| !plan.is_empty()) {
            Some(plan) => store_ports(plan.values()),
            None => store_ports(running()),
        };
        let proxies = self.plan.iter().flat_map(|plan| plan.values()).chain(running())
            .map(|rule| rule.egress_port).filter(|port| *port > 0).collect();
        Table { store, proxies, unheld, agents }
    }
}

/// The whole table *table* as one `nft -f` script (see the module doc); *dashboard*: the dashboard's
/// port, always reachable (0: none beyond each policy's own list).
pub fn ruleset(table: &Table, dashboard: u16) -> String {
    let mut text = format!("table {TABLE}\ndelete table {TABLE}\n");
    // Belt and braces: a path that could close the quote never reaches the script, wherever it came from.
    let agents: Vec<(&Scope, Option<&AgentRule>)> = table.agents.iter().filter(|(scope, _)| scope.path.split('/').all(safe_name))
        .map(|(scope, rule)| (scope, rule.as_ref())).collect();
    let scopes: Vec<&Scope> = agents.iter().map(|(scope, _)| *scope).collect();
    if scopes.is_empty() {
        return text;
    }
    text.push_str(&format!("table {TABLE} {{\n\tchain output {{\n\t\ttype filter hook output priority filter - 5; policy accept;\n"));
    for (index, scope) in scopes.iter().enumerate() {
        let level = scope.path.matches('/').count() + 1;
        // Every folder name on the path passed `safe_name`: no quote can be in it.
        text.push_str(&format!("\t\tsocket cgroupv2 level {level} \"{}\" jump agent_{index}\n", scope.path));
    }
    text.push_str("\t}\n");
    let (store, unheld) = (&table.store, &table.unheld);
    let ruled: Vec<(&Scope, AgentRule)> = agents.iter().map(|(scope, rule)| (*scope, rule.cloned().unwrap_or_else(AgentRule::unknown))).collect();
    text.push_str(&input_chains(&scopes, &ruled, store, dashboard, unheld));
    for (index, (_, rule)) in ruled.iter().enumerate() {
        text.push_str(&format!("\tchain agent_{index} {{\n"));
        text.push_str(&format!("\t\tfib daddr type local tcp dport {SSH_PORT} {REFUSE}\n"));
        if !store.is_empty() {
            text.push_str(&format!("\t\tfib daddr type local tcp dport {} {REFUSE}\n", ports(store)));
        }
        if rule.docker_tcp {
            text.push_str(&format!("\t\tfib daddr type local tcp dport {} {REFUSE}\n", ports(&DOCKER_PORTS)));
        }
        // Another agent's allow-list is not this one's policy. An unknown scope: the whole range, since
        // without a plan nothing says which of its ports are assigned.
        let range = agents[index].1.is_none().then(super::egress_ports::range).into_iter().flatten();
        let others: Vec<u16> = table.proxies.iter().copied().filter(|port| *port != rule.egress_port).take(MAX_SCOPES)
            .chain(unheld.iter().copied().filter(|port| *port > 0)).chain(range).collect();
        if !others.is_empty() {
            text.push_str(&format!("\t\tfib daddr type local tcp dport {} {REFUSE}\n", ports(&others)));
        }
        if rule.confined() {
            // N3: nothing off this computer (TCP, UDP, ICMP alike), and not the local resolver: a
            // confined agent's names are looked up by its proxy (as on macOS, where it is refused too).
            text.push_str(&format!("\t\tfib daddr type != local {REFUSE}\n"));
            text.push_str(&format!("\t\tfib daddr type local meta l4proto {{ tcp, udp }} th dport {DNS_PORT} {REFUSE}\n"));
        }
        if rule.local_ports {
            // Tagged here, judged in the input hook (see the module doc): its own scope's servers answer.
            let mark = scope_mark(index);
            text.push_str(&format!("\t\tct mark set ct mark and 0x{:08x} or 0x{mark:08x}\n", !MARK_MASK));
        }
        text.push_str("\t}\n");
    }
    text.push_str("}\n");
    text
}

/// The local ports always open to an agent whose local ports are blocked: its listed ones (never
/// ssh, a store port or, while Docker is refused, Docker's), DNS and the dashboard's.
fn open_ports(rule: &AgentRule, store: &[u16], dashboard: u16, unheld: &[u16]) -> Vec<u16> {
    let mut open: Vec<u16> = rule.allow.iter().copied().filter(|port| *port != SSH_PORT && !store.contains(port))
        .take(MAX_ALLOWED_PORTS).collect();
    // Agent egress (N3): a confined agent's names are looked up by its proxy, never the local
    // resolver (the output chain refuses it before this), and its OWN proxy port is open while the
    // helper holds it — the proxy is the helper's socket, never the agent's own scope.
    if !rule.confined() {
        open.push(DNS_PORT);
    }
    if rule.egress_port > 0 && !unheld.contains(&rule.egress_port) {
        open.push(rule.egress_port);
    }
    if dashboard > 0 {
        open.push(dashboard);
    }
    if rule.docker_tcp {
        open.retain(|port| !DOCKER_PORTS.contains(port));
    }
    open
}

/// The input hook's part (see the module doc): for each scope whose local ports are blocked, its
/// tagged connections reach only its own scope's sockets and the open ports, over TCP and UDP;
/// and nothing from another computer reaches a socket in its scope (L-S-72). Empty when no scope
/// blocks local ports.
fn input_chains(scopes: &[&Scope], ruled: &[(&Scope, AgentRule)], store: &[u16], dashboard: u16, unheld: &[u16]) -> String {
    let blocked: Vec<(usize, &Scope, &AgentRule)> = ruled.iter().enumerate()
        .map(|(index, (scope, rule))| (index, *scope, rule)).filter(|(_, _, rule)| rule.local_ports).collect();
    if blocked.is_empty() {
        return String::new();
    }
    let mut text = String::from("\tchain input {\n\t\ttype filter hook input priority filter - 5; policy accept;\n");
    for (index, scope, _) in &blocked {
        let level = scope.path.matches('/').count() + 1;
        for refuse in REFUSE_IN {
            // NEW connections only (review): a reply to the agent's own outbound connection arrives
            // from another interface too, and refusing it cut the agent off the internet.
            text.push_str(&format!("\t\tiifname != \"lo\" ct state new socket cgroupv2 level {level} \"{}\" {refuse}\n", scope.path));
        }
        text.push_str(&format!("\t\tct mark and 0x{MARK_MASK:08x} == 0x{:08x} jump agent_in_{index}\n", scope_mark(*index)));
    }
    text.push_str("\t}\n");
    for (index, scope, rule) in &blocked {
        let open = ports(&open_ports(rule, store, dashboard, unheld));
        text.push_str(&format!("\tchain agent_in_{index} {{\n"));
        // Only a connection's FIRST packet is judged (round 8, functional regression): the
        // handshake's last ACK finds the half-open request socket, which `socket cgroupv2` never
        // matches (not a full socket), so judging it reset the agent's connection to its own server.
        // Nothing is established here unless its first packet passed this chain.
        text.push_str("\t\tct state { established, related } return\n");
        // A socket of the SAME agent (a server it started, or its own end of a reply) is not ours to
        // refuse — in ANY of its scopes (review: Hermes starts a fresh shell, so a new launch and
        // scope, for every tool call; a dev server started in one call is in another scope at the next).
        for same in same_agent(scopes, scope) {
            let level = same.path.matches('/').count() + 1;
            text.push_str(&format!("\t\tsocket cgroupv2 level {level} \"{}\" return\n", same.path));
        }
        text.push_str(&format!("\t\tfib daddr type local tcp dport != {open} {}\n", REFUSE_IN[0]));
        text.push_str(&format!("\t\tfib daddr type local udp dport != {open} {}\n", REFUSE_IN[1]));
        text.push_str("\t}\n");
    }
    text
}

/// Every scope of the agent *scope* belongs to: the ones whose unit carries the same policy digest
/// (one per launch), itself first; only itself when its name carries none. The digest names ONE
/// agent: the plugin folds the agent's id into each agent's profile digest (`profiles.render_signed`),
/// so two agents on identical settings never share it (review: Claude Code's server answered Codex).
fn same_agent<'a>(scopes: &[&'a Scope], scope: &'a Scope) -> Vec<&'a Scope> {
    let digest = scope::digest_of_unit(&scope.unit);
    let mut found = vec![scope];
    if digest.is_some() {
        found.extend(scopes.iter().copied().filter(|other| other.path != scope.path && scope::digest_of_unit(&other.unit) == digest));
    }
    found
}

/// Writes a readiness mark in *folder* for each of *scopes* and removes every other one.
pub fn mark_ready(folder: &Path, scopes: &[Scope]) -> std::io::Result<()> {
    fs::create_dir_all(folder)?;
    // WHY an explicit mode: the helper's unit runs with UMask=0077 (G19.3), and the launcher, run
    // as the person, must enter this folder to see its mark: a 0700 one left every agent waiting.
    fs::set_permissions(folder, fs::Permissions::from_mode(0o755))?;
    let wanted: BTreeSet<String> = scopes.iter().map(|scope| format!("{}.ready", scope.unit)).collect();
    for (name, path) in fs::read_dir(folder)?.filter_map(Result::ok).filter_map(|e| e.file_name().to_str().map(|n| (n.to_string(), e.path()))) {
        if name.ends_with(".ready") && !wanted.contains(&name) {
            let _ = fs::remove_file(path);
        }
    }
    for name in &wanted {
        let path = folder.join(name);
        if !path.exists() {
            fs::write(path, b"1\n")?;
        }
    }
    Ok(())
}

/// The loop (started beside the helper's watches; runs until the process ends). An unreadable plan
/// keeps the last one, and before the first the rules kept from before a restart hold ([`kept`]); a table that
/// does not load leaves no readiness mark, so the launcher says the rules are not applied. The dashboard's port comes in each policy's
/// `allow` list (the plugin adds it), so the table needs no port of its own here.
///
/// The plan is fetched on its OWN thread ([`spawn_plan_fetch`]). WHY (Linux round L7,
/// BB-LINUX-PENDING-530001): fetched inside this loop, a busy dashboard held the 100 ms cgroup look
/// for up to [`TIMEOUT`] (10 s), so a new agent's scope was not bound before the launcher stopped
/// waiting and it started with its network rules NOT applied ("did not apply this agent's network
/// rules in time"). A new scope is now bound with the rules held, at the look's own pace.
pub fn run() {
    let Ok(link) = crate::link::Link::new(Path::new(super::HOME)) else { return };
    let latest: Arc<Mutex<Option<Rules>>> = Arc::new(Mutex::new(None));
    let mut inline = spawn_plan_fetch(link, Arc::clone(&latest)).err();
    let mut guard = Guard::new(kept::Kept::load(Path::new(kept::FILE), Path::new(CGROUP_ROOT), &kept::boot_id()));
    let mut last_plan: Option<Instant> = None;
    let mut loaded: Option<Table> = None;
    loop {
        if let Some(link) = inline.as_mut() {   // no thread could be made: fetched here, as before
            if last_plan.is_none_or(|at| at.elapsed() >= PLAN_EVERY) {
                last_plan = Some(Instant::now());
                if let crate::link::Fetched::Plan(plan) = link.plan::<Plan>(PLAN_PATH, "", TIMEOUT) {
                    guard.planned(plan.by_digest());
                }
            }
        } else if let Some(fresh) = latest.lock().ok().and_then(|mut slot| slot.take()) {
            guard.planned(fresh);
        }
        let table = guard.table(&scopes(Path::new(CGROUP_ROOT)), super::egress_ports::unheld());
        if loaded.as_ref() != Some(&table) {
            match super::enforce::nft::load(&ruleset(&table, 0)) {
                Ok(()) => {
                    let _ = mark_ready(Path::new(scope::READY_FOLDER), &table.ready());
                    loaded = Some(table);
                }
                Err(_) => {
                    let _ = mark_ready(Path::new(scope::READY_FOLDER), &[]);
                    loaded = None;
                }
            }
        }
        std::thread::sleep(LOOK_EVERY);
    }
}

/// Fetches the plan every [`PLAN_EVERY`] on its own thread and leaves each one in *latest* for the
/// loop; the link back when no thread could be made (the loop then fetches it itself).
fn spawn_plan_fetch(
    link: crate::link::Link, latest: Arc<Mutex<Option<Rules>>>,
) -> Result<(), crate::link::Link> {
    let (handoff, take) = std::sync::mpsc::channel::<crate::link::Link>();
    let spawned = std::thread::Builder::new().name("agent-guard-plan".into()).spawn(move || {
        let Ok(mut link) = take.recv() else { return };
        loop {
            if let crate::link::Fetched::Plan(plan) = link.plan::<Plan>(PLAN_PATH, "", TIMEOUT) {
                if let Ok(mut slot) = latest.lock() {
                    *slot = Some(plan.by_digest());
                }
            }
            std::thread::sleep(PLAN_EVERY);
        }
    });
    match spawned {
        Ok(_) => handoff.send(link).map_err(|returned| returned.0),
        Err(_) => Err(link),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UNIT: &str = "blackbox-agent-0123456789ab-5f3c.scope";

    /// The table of *scopes* under a plan's *rules* alone (nothing kept).
    fn table(scopes: &[Scope], rules: &Rules, unheld: &[u16]) -> Table {
        let agents = scopes.iter().map(|scope| (scope.clone(), scope::digest_of_unit(&scope.unit).and_then(|digest| rules.get(digest)).cloned())).collect();
        Table { agents, store: store_ports(rules.values()), unheld: unheld.to_vec(),
                proxies: rules.values().map(|rule| rule.egress_port).filter(|port| *port > 0).collect() }
    }

    fn ruleset(scopes: &[Scope], rules: &Rules, dashboard: u16) -> String {
        ruleset_held(scopes, rules, dashboard, &[])
    }

    fn ruleset_held(scopes: &[Scope], rules: &Rules, dashboard: u16, unheld: &[u16]) -> String {
        super::ruleset(&table(scopes, rules, unheld), dashboard)
    }

    /// The cgroup tree systemd really made (Linux round L2's VM, recorded: LES-153), plus *units*
    /// beside the recorded scope.
    const RECORDED: &str = include_str!("fixtures/cgroup_tree_ubuntu24.txt");

    fn recorded_scope() -> String {
        RECORDED.lines().find_map(|line| line.strip_prefix("0::/")).unwrap().to_string()
    }

    fn tree(root: &Path, units: &[&str]) {
        for folder in RECORDED.lines().filter_map(|line| line.strip_prefix("/sys/fs/cgroup/")) {
            fs::create_dir_all(root.join(folder)).unwrap();
        }
        let slice = Path::new(&recorded_scope()).parent().unwrap().to_path_buf();
        for unit in units {
            fs::create_dir_all(root.join(&slice).join(unit)).unwrap();
        }
    }

    fn scratch(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("bb-agent-guard-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        path
    }

    /// Private security finding (2026-11-24, Critical): the scope is found
    /// where systemd REALLY put it (`blackbox.slice/blackbox-agents.slice/…`, recorded), and only
    /// the sandbox's own names count.
    #[test]
    fn the_scope_is_found_where_systemd_really_puts_it_and_only_the_sandboxs_own_names_count() {
        let root = scratch("scopes");
        tree(&root, &["blackbox-agent-nodigest-1.scope", "something-else.scope"]);
        let recorded = recorded_scope();
        assert_eq!(scopes(&root), vec![Scope { unit: recorded.rsplit('/').next().unwrap().into(), path: recorded }]);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn a_scope_systemd_nests_elsewhere_is_still_found_within_the_bounds() {
        let root = scratch("elsewhere");
        let manager = root.join("user.slice/user-1000.slice/user@1000.service");
        fs::create_dir_all(manager.join(format!("app.slice/{UNIT}"))).unwrap();
        fs::create_dir_all(manager.join("a/b/c/d/e/f/g/h/blackbox-agent-ffffffffffff-1.scope")).unwrap();
        let found = scopes(&root);
        assert_eq!(found, vec![Scope { unit: UNIT.into(), path: format!("user.slice/user-1000.slice/user@1000.service/app.slice/{UNIT}") }],
                   "found below the manager, and nothing beyond MAX_DEPTH");
        let _ = fs::remove_dir_all(root);
    }

    /// Whether *runtime* (`$XDG_RUNTIME_DIR`) holds a systemd user manager THIS user can reach: its
    /// private socket is there and the folder is *uid*'s own. WHY the owner (KI-681, Linux round L3):
    /// `sudo -E` keeps the person's XDG_RUNTIME_DIR, so root saw their manager's socket, ran
    /// `systemd-run --user` at a manager it can not reach, and failed the test, not the product.
    fn own_user_manager(runtime: Option<&Path>, uid: u32) -> bool {
        use std::os::unix::fs::MetadataExt;
        runtime.is_some_and(|dir| dir.join("systemd/private").exists() && fs::metadata(dir).is_ok_and(|meta| meta.uid() == uid))
    }

    #[test]
    fn only_a_user_manager_of_ones_own_is_used() {
        use std::os::unix::fs::MetadataExt;
        let runtime = scratch("runtime");
        fs::create_dir_all(runtime.join("systemd")).unwrap();
        fs::write(runtime.join("systemd/private"), "").unwrap();
        let mine = fs::metadata(&runtime).unwrap().uid();
        assert!(own_user_manager(Some(&runtime), mine));
        assert!(!own_user_manager(Some(&runtime), mine.wrapping_add(1)), "root under sudo -E with the person's folder");
        assert!(!own_user_manager(Some(&runtime.join("nowhere")), mine) && !own_user_manager(None, mine));
        let _ = fs::remove_dir_all(runtime);
    }

    /// LES-153: a REAL scope, started the launcher's way ([`scope::systemd_run_argv`]), is found at the
    /// path its own `/proc/<pid>/cgroup` names. Needs a systemd user manager of this user's own (a
    /// login session); without one it says so.
    #[test]
    fn a_real_scope_started_the_launchers_way_is_found() {
        let systemd_run = scope::SYSTEMD_RUN.iter().find(|path| Path::new(path).exists());
        // SAFETY: geteuid has no preconditions and can not fail.
        let manager = own_user_manager(std::env::var_os("XDG_RUNTIME_DIR").as_deref().map(Path::new), unsafe { libc::geteuid() });
        let (Some(systemd_run), true) = (systemd_run, manager) else {
            eprintln!("skipped: no systemd user manager here");
            return;
        };
        let unit = scope::unit_name("0123456789abcdef", &format!("{:x}", std::process::id()));
        let argv = scope::systemd_run_argv(systemd_run, &unit, &["/bin/sleep".into(), "30".into()]);
        let mut child = std::process::Command::new(&argv[0]).args(&argv[1..]).spawn().unwrap();
        let started = Instant::now();
        let mut own = String::new();
        while started.elapsed() < Duration::from_secs(10) && !own.ends_with(&unit) {
            // The scope's sleep is systemd-run's own process once the scope is made (it execs).
            own = fs::read_to_string(format!("/proc/{}/cgroup", child.id())).unwrap_or_default().trim()
                .strip_prefix("0::/").unwrap_or_default().to_string();
            std::thread::sleep(Duration::from_millis(20));
        }
        let found = scopes(Path::new(CGROUP_ROOT));
        let _ = child.kill();
        let _ = child.wait();
        assert!(own.ends_with(&unit), "the scope never started: {own}");
        assert!(found.contains(&Scope { unit: unit.clone(), path: own.clone() }), "{own} not in {found:?}");
    }

    /// Security review 2026-12-03: folders piled up elsewhere in the person's cgroup tree (more than
    /// the folder budget, and more scope-named ones than the table holds) do not push the real scope out.
    #[test]
    fn a_pile_of_other_folders_does_not_push_the_sandboxs_own_scopes_out() {
        let root = scratch("pile");
        let manager = root.join("user.slice/user-1000.slice/user@1000.service");
        let own = manager.join(scope::slice_cgroup_path(scope::SLICE));
        fs::create_dir_all(own.join(UNIT)).unwrap();
        for n in 0..MAX_SCOPES + 8 {
            fs::create_dir_all(manager.join(format!("app.slice/blackbox-agent-000000000000-{n}.scope"))).unwrap();
        }
        for n in 0..40 {
            fs::create_dir_all(manager.join(format!("zz.slice/d{n}"))).unwrap();
        }
        let found = scopes(&root);
        assert_eq!((found.len(), found[0].unit.as_str()), (MAX_SCOPES, UNIT), "the real scope is first and kept");
        let reached = manager_scopes(manager, "m".into(), 3);   // the manager, blackbox.slice, blackbox-agents.slice
        assert_eq!(reached.iter().filter(|s| s.unit == UNIT).count(), 1, "the own slice is read before a budget runs out");
        let _ = fs::remove_dir_all(root);
    }

    /// Pentest 2026-12-03: a cgroup folder an agent names with a quote or a newline is never walked
    /// into and never reaches the script root loads; the scopes beside it keep their rules.
    #[test]
    fn a_folder_named_to_break_the_script_is_left_out_and_the_others_keep_their_rules() {
        let root = scratch("unsafe-names");
        let manager = root.join("user.slice/user-1000.slice/user@1000.service");
        fs::create_dir_all(manager.join(format!("app.slice/{UNIT}"))).unwrap();
        for evil in ["x\" accept; #", "a\nb", "tab\there", "sp ace"] {
            fs::create_dir_all(manager.join(evil).join("blackbox-agent-aaaaaaaaaaaa-1.scope")).unwrap();
        }
        let found = scopes(&root);
        assert_eq!(found, vec![Scope { unit: UNIT.into(), path: format!("user.slice/user-1000.slice/user@1000.service/app.slice/{UNIT}") }]);
        let forged = Scope { unit: "blackbox-agent-aaaaaaaaaaaa-1.scope".into(), path: "user.slice/u/x\" accept; #/blackbox-agent-aaaaaaaaaaaa-1.scope".into() };
        let text = ruleset(&[forged, found[0].clone()], &BTreeMap::new(), 9700);
        assert!(!text.contains("accept; #") && text.contains(&format!("{UNIT}\" jump agent_0")), "{text}");
        assert!(safe_name("app-gnome\\x2dsession\\x2dmanager.slice") && safe_name("user@1000.service") && !safe_name(""));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn each_scope_gets_the_never_list_and_its_own_policys_rules() {
        let plan: Plan = serde_json::from_str(r#"{"watch": true, "paths": [], "agents": [
            {"digest": "0123456789abcdef", "local_ports": true, "allow": [5432, 22, 2375], "docker_tcp": true}]}"#).unwrap();
        let other = Scope { unit: "blackbox-agent-ffffffffffff-1.scope".into(), path: "user.slice/u/user@1/blackbox-agents.slice/blackbox-agent-ffffffffffff-1.scope".into() };
        let mine = Scope { unit: UNIT.into(), path: format!("user.slice/u/user@1/blackbox-agents.slice/{UNIT}") };
        let text = ruleset(&[mine, other], &plan.by_digest(), 9700);
        assert!(text.starts_with("table inet blackbox_agents\ndelete table inet blackbox_agents\n"));
        assert!(text.contains(&format!("socket cgroupv2 level 5 \"user.slice/u/user@1/blackbox-agents.slice/{UNIT}\" jump agent_0")));
        assert!(!text.contains("drop"), "a refusal is a reject (a dropped SYN leaves the connect hanging): {text}");
        // A chain ends at the first line that is only `}` — never at the `}` of a port set (KI-668).
        let chain = |index: usize| text.split(&format!("chain agent_{index} {{")).nth(1).unwrap().split("\n\t}").next().unwrap().to_string();
        let mine = chain(0);
        assert!(mine.contains(&format!("tcp dport 22 {REFUSE}")));
        assert!(mine.contains(&format!("tcp dport {{ 2375, 2376 }} {REFUSE}")));
        assert!(mine.contains(&format!("ct mark set ct mark and 0x{:08x} or 0x{:08x}", !MARK_MASK, scope_mark(0))), "{mine}");
        let judged = text.split("chain agent_in_0 {").nth(1).unwrap().split("\n\t}").next().unwrap().to_string();
        assert!(judged.contains(&format!("tcp dport != {{ 53, 5432, 9700 }} {}", REFUSE_IN[0])), "listed ports, DNS and the dashboard stay open — never 22 or Docker's: {judged}");
        assert!(judged.contains(&format!("udp dport != {{ 53, 5432, 9700 }} {}", REFUSE_IN[1])), "UDP too: {judged}");
        let other = chain(1);
        assert!(other.contains(&format!("tcp dport 22 {REFUSE}")) && !other.contains("ct mark") && other.contains(&format!("fib daddr type != local {REFUSE}")),
                "an unknown policy: the never-list, and no internet: {other}");
        assert!(!text.contains("agent_in_1"), "a scope with local ports open is never judged in the input hook");
        assert_eq!(text.matches("accept").count(), 2, "only the two hook chains' policies say accept: no rule ever accepts");
    }

    /// N3: an agent confined to its egress proxy reaches nothing off this computer, not the local DNS
    /// resolver (macOS refuses it too: names would leak through it), and no other agent's proxy; its
    /// own proxy port stays open even with local ports blocked. Closed internet without a proxy:
    /// the same, with no port open for it. An unconfined agent gets none of it.
    #[test]
    fn a_confined_agent_reaches_only_its_own_egress_proxy() {
        let plan: Plan = serde_json::from_str(r#"{"agents": [
            {"digest": "0123456789ab", "local_ports": true, "allow": [5432], "egress_port": 47800},
            {"digest": "aaaaaaaaaaaa", "egress_port": 47801},
            {"digest": "bbbbbbbbbbbb", "internet_closed": true},
            {"digest": "cccccccccccc"}]}"#).unwrap();
        let scope = |digest: &str| Scope { unit: format!("blackbox-agent-{digest}-1.scope"),
                                           path: format!("user.slice/u/user@1/blackbox-agents.slice/blackbox-agent-{digest}-1.scope") };
        let text = ruleset(&[scope("0123456789ab"), scope("aaaaaaaaaaaa"), scope("bbbbbbbbbbbb"), scope("cccccccccccc")], &plan.by_digest(), 9700);
        let chain = |index: usize| text.split(&format!("chain agent_{index} {{")).nth(1).unwrap().split("\n\t}").next().unwrap().to_string();
        let off_machine = format!("fib daddr type != local {REFUSE}");
        let dns = format!("fib daddr type local meta l4proto {{ tcp, udp }} th dport 53 {REFUSE}");
        let (first, second, closed, open) = (chain(0), chain(1), chain(2), chain(3));
        for confined in [&first, &second, &closed] {
            assert!(confined.contains(&off_machine) && confined.contains(&dns), "{confined}");
        }
        assert!(first.contains(&format!("fib daddr type local tcp dport {{ 47801 }} {REFUSE}")), "another agent's proxy: {first}");
        // The open ports are judged in the input hook now (smart local ports): its own proxy open, DNS not.
        let judged = text.split("chain agent_in_0 {").nth(1).unwrap().split("\n\t}").next().unwrap().to_string();
        assert!(judged.contains(&format!("tcp dport != {{ 5432, 9700, 47800 }} {}", REFUSE_IN[0])), "its own proxy open, DNS not: {judged}");
        assert!(second.contains(&format!("fib daddr type local tcp dport {{ 47800 }} {REFUSE}")) && !second.contains("47801"));
        assert!(closed.contains(&format!("tcp dport {{ 47800, 47801 }} {REFUSE}")), "closed internet: no proxy at all: {closed}");
        assert!(!open.contains("!= local") && !open.contains("th dport 53"), "an unconfined agent keeps its internet: {open}");
        assert_eq!(text.matches("accept").count(), 2, "still only refusals (the two hook chains' policies)");
    }

    /// N3: a proxy port the helper could not hold is refused to every agent, its own included (a
    /// squatter holding it would relay the agent everywhere); its own port is then not opened either.
    #[test]
    fn a_proxy_port_the_helper_could_not_hold_is_refused_to_every_agent() {
        let plan: Plan = serde_json::from_str(r#"{"agents": [
            {"digest": "0123456789ab", "local_ports": true, "egress_port": 47800},
            {"digest": "cccccccccccc"}]}"#).unwrap();
        let scope = |digest: &str| Scope { unit: format!("blackbox-agent-{digest}-1.scope"),
                                           path: format!("user.slice/u/user@1/blackbox-agents.slice/blackbox-agent-{digest}-1.scope") };
        let text = ruleset_held(&[scope("0123456789ab"), scope("cccccccccccc")], &plan.by_digest(), 9700, &[47800]);
        let chain = |index: usize| text.split(&format!("chain agent_{index} {{")).nth(1).unwrap().split("\n\t}").next().unwrap().to_string();
        assert!(chain(0).contains(&format!("fib daddr type local tcp dport {{ 47800 }} {REFUSE}")), "its own unheld port: {}", chain(0));
        let judged = text.split("chain agent_in_0 {").nth(1).unwrap().split("\n\t}").next().unwrap().to_string();
        assert!(judged.contains(&format!("tcp dport != {{ 9700 }} {}", REFUSE_IN[0])), "not opened under local ports: {judged}");
        assert!(chain(1).contains(&format!("fib daddr type local tcp dport {{ 47800 }} {REFUSE}")), "an unconfined agent too");
        assert_eq!(ruleset(&[scope("cccccccccccc")], &plan.by_digest(), 9700), ruleset_held(&[scope("cccccccccccc")], &plan.by_digest(), 9700, &[]));
    }

    /// BB-039 / DEC-140: the store ports the plan names are refused for EVERY scope — before any
    /// other rule, so a policy's own allowed port never reopens one, and a scope whose policy the
    /// plan does not name yet gets them too. A plan naming none (front not in service) adds nothing.
    #[test]
    fn every_scope_is_refused_the_stores_ports_and_no_allowed_port_reopens_them() {
        let plan: Plan = serde_json::from_str(r#"{"agents": [
            {"digest": "0123456789ab", "local_ports": true, "allow": [5432, 7879], "store_ports": [7879, 0, 7879]}]}"#).unwrap();
        let other = Scope { unit: "blackbox-agent-ffffffffffff-1.scope".into(), path: "user.slice/u/user@1/blackbox-agents.slice/blackbox-agent-ffffffffffff-1.scope".into() };
        let mine = Scope { unit: UNIT.into(), path: format!("user.slice/u/user@1/blackbox-agents.slice/{UNIT}") };
        let text = ruleset(&[mine.clone(), other.clone()], &plan.by_digest(), 9700);
        let chain = |index: usize| text.split(&format!("chain agent_{index} {{")).nth(1).unwrap().split("\n\t}").next().unwrap().to_string();
        for index in [0, 1] {
            let lines: Vec<String> = chain(index).lines().map(str::trim).filter(|line| !line.is_empty()).map(String::from).collect();
            assert_eq!(lines[1], format!("fib daddr type local tcp dport {{ 7879 }} {REFUSE}"), "chain {index}: {lines:?}");
        }
        assert!(text.contains(&format!("tcp dport != {{ 53, 5432, 9700 }} {}", REFUSE_IN[0])), "7879 is never an open port: {text}");
        let none: Plan = serde_json::from_str(r#"{"agents": [{"digest": "0123456789ab", "store_ports": []}]}"#).unwrap();
        assert!(!ruleset(&[mine, other], &none.by_digest(), 9700).contains("7879"));
        let many: Plan = serde_json::from_str(&format!(r#"{{"agents": [{{"digest": "0123456789ab", "store_ports": [{}]}}]}}"#,
                                                       (1..=40).map(|port: u16| port.to_string()).collect::<Vec<_>>().join(", "))).unwrap();
        assert_eq!(store_ports(many.by_digest().values()).len(), MAX_STORE_PORTS);
    }

    /// LES-137 drift guard (BB-040 Linux): the plan the PLUGIN writes (its test checks the fixture is
    /// exactly its output for a policy that lists the store ports as allowed) gets every one of its
    /// store ports refused, before the local-ports rule, and none of them in the open list.
    #[test]
    fn every_store_port_in_the_plugins_plan_is_refused() {
        let plan: Plan = serde_json::from_str(include_str!("fixtures/store_ports_plan.json")).unwrap();
        let wanted: Vec<u16> = plan.agents.iter().flat_map(|rule| rule.store_ports.clone()).collect();
        assert!(!wanted.is_empty());
        let mine = Scope { unit: UNIT.into(), path: format!("user.slice/u/user@1/blackbox-agents.slice/{UNIT}") };
        let text = ruleset(&[mine], &plan.by_digest(), 9700);
        let refused = text.lines().find(|line| line.contains("tcp dport {") && line.ends_with(REFUSE) && !line.contains("!=")
                                        && !line.contains("2375")).unwrap_or_default().to_string();
        let open = text.lines().find(|line| line.contains("tcp dport != {") && line.contains("tcp reset")).unwrap_or_default().to_string();
        for port in wanted {
            assert!(refused.contains(&format!(" {port}")), "{port} not refused: {text}");
            assert!(!open.contains(&format!(" {port},")) && !open.contains(&format!(" {port} ")), "{port} left open: {open}");
        }
        // The store rule is in the OUTPUT hook's chain: a loopback packet passes it before the input
        // hook judges the open ports, so no open port ever reopens a store port.
        let output_chain = text.split("chain agent_0 {").nth(1).unwrap().split("\n\t}").next().unwrap();
        assert!(output_chain.contains(refused.trim()) && !output_chain.contains(open.trim()), "the store rule comes first: {text}");
    }

    #[test]
    fn no_scope_removes_the_table() {
        assert_eq!(ruleset(&[], &BTreeMap::new(), 9700), "table inet blackbox_agents\ndelete table inet blackbox_agents\n");
    }

    #[test]
    fn a_plan_digest_that_is_not_hex_is_ignored() {
        let plan: Plan = serde_json::from_str(r#"{"agents": [{"digest": "../../etc"}, {"digest": "0123456789AB"}]}"#).unwrap();
        assert_eq!(plan.by_digest().keys().cloned().collect::<Vec<_>>(), vec!["0123456789ab"]);
    }

    #[test]
    fn only_a_scope_whose_own_rules_are_loaded_is_ready() {
        let rules = Plan { agents: vec![AgentRule { digest: "0123456789ab".into(), local_ports: true, ..Default::default() }] }.by_digest();
        let scope = |unit: &str| Scope { unit: unit.into(), path: String::new() };
        let (known, unknown) = (scope(UNIT), scope("blackbox-agent-ffffffffffff-1.scope"));
        assert_eq!(table(&[known.clone(), unknown.clone()], &rules, &[]).ready(), vec![known]);
        assert!(table(&[unknown], &BTreeMap::new(), &[]).ready().is_empty(), "no plan yet: nobody is ready");
    }

    #[test]
    fn readiness_marks_follow_the_loaded_scopes() {
        let folder = scratch("ready");
        let scope = |unit: &str| Scope { unit: unit.into(), path: String::new() };
        mark_ready(&folder, &[scope(UNIT), scope("blackbox-agent-ffffffffffff-1.scope")]).unwrap();
        assert!(folder.join(format!("{UNIT}.ready")).exists());
        mark_ready(&folder, &[scope(UNIT)]).unwrap();
        assert!(!folder.join("blackbox-agent-ffffffffffff-1.scope.ready").exists());
        let _ = fs::remove_dir_all(folder);
    }

    /// BB-039 on a real kernel (CI's helper lane, Linux only): this process's cgroup stands in for an
    /// agent's scope with NO local-ports block; the store port is refused, another local port is not.
    #[test]
    fn the_stores_port_is_refused_on_a_real_kernel_while_another_port_answers() {
        let Ok(cgroup) = fs::read_to_string("/proc/self/cgroup") else { return };
        let Some(path) = cgroup.lines().find_map(|line| line.strip_prefix("0::/")).filter(|path| !path.is_empty()) else { return };
        let me = Scope { unit: UNIT.into(), path: path.to_string() };
        let rules = Plan { agents: vec![AgentRule { digest: "0123456789ab".into(), store_ports: vec![7879], ..Default::default() }] };
        let script = ruleset(&[me], &rules.by_digest(), 0);
        let nft = super::super::enforce::nft::NFT_COMMANDS.iter().find(|path| Path::new(path).exists());
        let usable = std::process::Command::new("unshare").args(["-rn", "true"]).output().is_ok_and(|out| out.status.success());
        let (Some(nft), true) = (nft, usable) else {
            assert!(std::env::var("BLACKBOX_REQUIRE_NETNS").as_deref() != Ok("1"), "no unprivileged network namespace or nft here");
            return;
        };
        // Nothing listens on either port: without the rule both answer "refused" (a reset from the
        // kernel); with it the store's answers "no route to host" — the rule, not an empty port.
        let check = format!("ip link set lo up; {nft} -f - || exit 3; \
                             (timeout 5 bash -c 'echo > /dev/tcp/127.0.0.1/7879') 2>&1 | grep -qi 'no route to host' || exit 4; \
                             (echo > /dev/tcp/127.0.0.1/7878) 2>&1 | grep -qi 'refused' || exit 5");
        let done = crate::command::output_with_input(std::process::Command::new("unshare").args(["-rn", "bash", "-c", &check]),
                                                     Some(script.as_bytes()), Duration::from_secs(30)).unwrap();
        assert!(done.status.success(), "exit {:?}: {}", done.status.code(), String::from_utf8_lossy(&done.stderr));
    }

    /// The rules on a real kernel, inside a private user + network namespace (CI's helper lane):
    /// this test process's own cgroup stands in for an agent's scope.
    #[test]
    fn a_blocked_local_port_is_refused_and_a_listed_one_is_not_in_a_private_network_namespace() {
        let Ok(cgroup) = fs::read_to_string("/proc/self/cgroup") else { return };
        let Some(path) = cgroup.lines().find_map(|line| line.strip_prefix("0::/")).filter(|path| !path.is_empty()) else { return };
        let me = Scope { unit: UNIT.into(), path: path.to_string() };
        let rules = Plan { agents: vec![AgentRule { digest: "0123456789ab".into(), local_ports: true, allow: vec![5432], docker_tcp: false, store_ports: vec![], ..Default::default() }] };
        let script = ruleset(&[me], &rules.by_digest(), 0);
        let nft = super::super::enforce::nft::NFT_COMMANDS.iter().find(|path| Path::new(path).exists());
        let usable = std::process::Command::new("unshare").args(["-rn", "true"]).output().is_ok_and(|out| out.status.success());
        let (Some(nft), true) = (nft, usable) else {
            assert!(std::env::var("BLACKBOX_REQUIRE_NETNS").as_deref() != Ok("1"), "no unprivileged network namespace or nft here");
            return;
        };
        let check = format!("ip link set lo up; {nft} -f - || exit 3; \
                             (timeout 5 bash -c 'echo > /dev/tcp/127.0.0.1/7777') 2>&1 | grep -qi 'refused' || exit 4; \
                             {nft} list chain inet blackbox_agents agent_in_0 | grep 'tcp reset' | grep -q 'packets [1-9]' || exit 6; \
                             (echo > /dev/tcp/127.0.0.1/5432) 2>&1 | grep -qi 'refused' || exit 5");
        let done = crate::command::output_with_input(std::process::Command::new("unshare").args(["-rn", "bash", "-c", &check]),
                                                     Some(script.as_bytes()), Duration::from_secs(30)).unwrap();
        assert!(done.status.success(), "exit {:?}: {}", done.status.code(), String::from_utf8_lossy(&done.stderr));
    }

    /// G19.3: under the unit's UMask=0077 the marks' folder is still 0755, so the launcher (run as
    /// the person) can see a mark; a 0700 folder left every agent "network rules NOT applied".
    #[test]
    fn the_ready_folder_stays_reachable_under_a_private_umask() {
        crate::platform::under_private_umask("platform::linux::agent_guard::tests::the_ready_folder_stays_reachable_under_a_private_umask", || {
            let folder = std::env::temp_dir().join(format!("bb-agents-umask-{}", std::process::id())).join("agents");
            let _ = fs::remove_dir_all(folder.parent().unwrap());
            mark_ready(&folder, &[]).unwrap();
            assert_eq!(fs::metadata(&folder).unwrap().permissions().mode() & 0o777, 0o755);
            let _ = fs::remove_dir_all(folder.parent().unwrap());
        });
    }

    /// DEC-PENDING-89ac18 "smart local ports" and L-S-72: with local ports blocked, the agent's tagged
    /// connections are judged where the RECEIVING socket is known: its own scope's sockets return
    /// first (its own servers answer), then every other local port but the open ones is refused, TCP
    /// with a reset; and nothing from another computer reaches a socket in its scope.
    #[test]
    fn an_agents_own_servers_answer_it_and_other_local_services_and_other_computers_do_not() {
        let plan: Plan = serde_json::from_str(r#"{"agents": [{"digest": "0123456789ab", "local_ports": true, "allow": [5432]}]}"#).unwrap();
        let path = format!("user.slice/u/user@1/blackbox-agents.slice/{UNIT}");
        let text = ruleset(&[Scope { unit: UNIT.into(), path: path.clone() }], &plan.by_digest(), 9700);
        let input = text.split("chain input {").nth(1).unwrap().split("\n\t}").next().unwrap().to_string();
        assert!(input.contains("type filter hook input priority filter - 5; policy accept;"));
        assert!(input.contains(&format!("iifname != \"lo\" ct state new socket cgroupv2 level 5 \"{path}\" {}", REFUSE_IN[0])),
                "only a NEW connection from another computer, never a reply to the agent's own: {input}");
        assert!(input.contains(&format!("ct mark and 0x{MARK_MASK:08x} == 0x{:08x} jump agent_in_0", scope_mark(0))), "{input}");
        let judged: Vec<&str> = text.split("chain agent_in_0 {").nth(1).unwrap().split("\n\t}").next().unwrap().lines()
            .map(str::trim).filter(|line| !line.is_empty()).collect();
        assert_eq!(judged[1], format!("socket cgroupv2 level 5 \"{path}\" return"), "its own scope's socket comes first after an established connection's: {judged:?}");
        assert!(scope_mark(MAX_SCOPES - 1) != 0 && scope_mark(MAX_SCOPES - 1) & !MARK_MASK == 0, "every scope has its own mark in the mask");
    }

    /// The smart local ports on a real kernel (CI's helper lane), inside a private user + network
    /// namespace: this test's own cgroup stands in for the agent's scope, so a server it starts is
    /// the agent's own: it answers on a port no policy lists (red before: every unlisted local port
    /// was refused), and an unlisted port with nothing of its own behind it is refused at once.
    /// Round 8 (functional regression, 4/4 "Connection reset"): only a connection's FIRST packet
    /// is judged in the input hook. The handshake's last ACK is looked up as the half-open request
    /// socket, which `socket cgroupv2` never matches (not a full socket), so judging every packet
    /// reset the agent's connection to its OWN server.
    #[test]
    fn only_a_connections_first_packet_is_judged_in_the_input_hook() {
        let me = Scope { unit: UNIT.into(), path: format!("user.slice/u/user@1/blackbox-agents.slice/{UNIT}") };
        let rules = Plan { agents: vec![AgentRule { digest: "0123456789ab".into(), local_ports: true, ..Default::default() }] };
        let text = ruleset(&[me], &rules.by_digest(), 0);
        let judged: Vec<&str> = text.split("chain agent_in_0 {").nth(1).unwrap().split("\n\t}").next().unwrap().lines()
            .map(str::trim).filter(|line| !line.is_empty()).collect();
        assert_eq!(judged[0], "ct state { established, related } return", "{judged:?}");
    }

    #[test]
    fn the_agents_own_server_answers_on_an_unlisted_port_on_a_real_kernel() {
        let Ok(cgroup) = fs::read_to_string("/proc/self/cgroup") else { return };
        let Some(path) = cgroup.lines().find_map(|line| line.strip_prefix("0::/")).filter(|path| !path.is_empty()) else { return };
        let me = Scope { unit: UNIT.into(), path: path.to_string() };
        let rules = Plan { agents: vec![AgentRule { digest: "0123456789ab".into(), local_ports: true, ..Default::default() }] };
        let script = ruleset(&[me], &rules.by_digest(), 0);
        let nft = super::super::enforce::nft::NFT_COMMANDS.iter().find(|path| Path::new(path).exists());
        let usable = std::process::Command::new("unshare").args(["-rn", "true"]).output().is_ok_and(|out| out.status.success());
        let python = ["/usr/bin/python3", "/bin/python3"].into_iter().find(|path| Path::new(path).exists());
        let (Some(nft), true, Some(python)) = (nft, usable, python) else {
            assert!(std::env::var("BLACKBOX_REQUIRE_NETNS").as_deref() != Ok("1"), "no unprivileged network namespace, nft or python3 here");
            return;
        };
        // Review (LES-PENDING-3a2d3e): the allowed connection must COMPLETE — data sent and its echo
        // read back — never only a connect (the handshake's last ACK was what the old rule reset).
        let check = format!("ip link set lo up; {nft} -f - || exit 3; \
                             {python} -c 'import socket; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((\"127.0.0.1\", 7778)); s.listen(); c,_=s.accept(); c.sendall(c.recv(64)); c.close()' & sleep 1; \
                             {python} -c 'import socket; c=socket.create_connection((\"127.0.0.1\", 7778), 5); c.settimeout(5); c.sendall(b\"ping\"); assert c.recv(64) == b\"ping\"' || exit 4; \
                             (timeout 5 bash -c 'echo > /dev/tcp/127.0.0.1/7777') 2>&1 | grep -qi 'refused' || exit 5; \
                             {nft} list chain inet blackbox_agents agent_in_0 | grep 'tcp reset' | grep -q 'packets [1-9]' || exit 6; kill %1 2>/dev/null; true");
        let done = crate::command::output_with_input(std::process::Command::new("unshare").args(["-rn", "bash", "-c", &check]),
                                                     Some(script.as_bytes()), Duration::from_secs(30)).unwrap();
        assert!(done.status.success(), "exit {:?}: {}", done.status.code(), String::from_utf8_lossy(&done.stderr));
    }

    /// Review of the smart local ports (FIX FIRST): with local ports blocked, the agent's OWN outbound
    /// connection to another computer still works (its replies arrive from another interface), and a
    /// NEW connection from that computer to the agent's server is refused. Real kernel (CI's helper
    /// lane): a private user + network namespace with a veth peer in a namespace of its own; this
    /// test's cgroup stands in for the agent's scope.
    #[test]
    fn the_agents_outbound_works_and_a_peers_inbound_is_refused_over_a_veth_on_a_real_kernel() {
        let Ok(cgroup) = fs::read_to_string("/proc/self/cgroup") else { return };
        let Some(path) = cgroup.lines().find_map(|line| line.strip_prefix("0::/")).filter(|path| !path.is_empty()) else { return };
        let me = Scope { unit: UNIT.into(), path: path.to_string() };
        let rules = Plan { agents: vec![AgentRule { digest: "0123456789ab".into(), local_ports: true, ..Default::default() }] };
        let script = ruleset(&[me], &rules.by_digest(), 0);
        let nft = super::super::enforce::nft::NFT_COMMANDS.iter().find(|path| Path::new(path).exists());
        let usable = std::process::Command::new("unshare").args(["-rn", "true"]).output().is_ok_and(|out| out.status.success());
        let python = ["/usr/bin/python3", "/bin/python3"].into_iter().find(|path| Path::new(path).exists());
        let tools = ["/usr/bin/nsenter", "/usr/sbin/ip", "/usr/bin/ip", "/sbin/ip"].iter().filter(|path| Path::new(path).exists()).count() >= 2;
        let (Some(nft), true, Some(python), true) = (nft, usable, python, tools) else {
            assert!(std::env::var("BLACKBOX_REQUIRE_NETNS").as_deref() != Ok("1"), "no unprivileged network namespace, nft, ip, nsenter or python3 here");
            return;
        };
        let serve = |address: &str, port: u16| format!("{python} -c 'import socket,time; s=socket.socket(); \
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((\"{address}\", {port})); s.listen(); time.sleep(20)'");
        let check = format!("set -u; ip link set lo up; unshare -n sleep 30 & peer=$!; sleep 0.5; \
             ip link add v0 type veth peer name v1 netns $peer || exit 7; ip addr add 10.77.0.1/24 dev v0; ip link set v0 up; \
             nsenter -t $peer -n sh -c 'ip link set lo up; ip addr add 10.77.0.2/24 dev v1; ip link set v1 up' || exit 8; \
             {nft} -f - || exit 3; \
             nsenter -t $peer -n {peer_server} & {own_server} & sleep 1; \
             (timeout 5 bash -c 'echo > /dev/tcp/10.77.0.2/8080') || exit 4; \
             nsenter -t $peer -n timeout 5 bash -c 'echo > /dev/tcp/10.77.0.1/8081' 2>/dev/null && exit 5; \
             {nft} list chain inet blackbox_agents input | grep 'iifname' | grep 'tcp reset' | grep -q 'packets [1-9]' || exit 6; \
             kill %1 %2 %3 2>/dev/null; exit 0",
             peer_server = serve("10.77.0.2", 8080), own_server = serve("10.77.0.1", 8081));
        let done = crate::command::output_with_input(std::process::Command::new("unshare").args(["-rn", "bash", "-c", &check]),
                                                     Some(script.as_bytes()), Duration::from_secs(40)).unwrap();
        assert!(done.status.success(), "exit {:?} (4: the agent's own outbound cut; 5: the peer reached the agent's server): {}",
                done.status.code(), String::from_utf8_lossy(&done.stderr));
    }

    /// Review (the cross-launch trap): Hermes starts a fresh shell per tool call, so each call is a
    /// new launch in a new scope. A server the agent started in call 1 must answer call 2: every
    /// scope of the SAME agent (the same policy digest in its unit name) counts as its own, and an
    /// other agent's scope never does.
    #[test]
    fn a_server_from_one_launch_answers_the_same_agents_next_launch_and_no_other_agent() {
        let plan: Plan = serde_json::from_str(r#"{"agents": [{"digest": "0123456789ab", "local_ports": true},
                                                    {"digest": "ffffffffffff", "local_ports": true}]}"#).unwrap();
        let base = "user.slice/u/user@1/blackbox-agents.slice";
        let launch = |digest: &str, id: &str| Scope { unit: format!("blackbox-agent-{digest}-{id}.scope"), path: format!("{base}/blackbox-agent-{digest}-{id}.scope") };
        let (first, second, other) = (launch("0123456789ab", "1"), launch("0123456789ab", "2"), launch("ffffffffffff", "3"));
        let text = ruleset(&[first.clone(), second.clone(), other.clone()], &plan.by_digest(), 9700);
        let judged = |index: usize| text.split(&format!("chain agent_in_{index} {{")).nth(1).unwrap().split("\n\t}").next().unwrap().to_string();
        for index in [0, 1] {
            for same in [&first, &second] {
                assert!(judged(index).contains(&format!("socket cgroupv2 level 5 \"{}\" return", same.path)), "{}", judged(index));
            }
            assert!(!judged(index).contains(&other.path), "another agent's server is never its own: {}", judged(index));
        }
        assert!(!judged(2).contains(&first.path) && judged(2).contains(&other.path));
    }

    /// The same on a real kernel (CI's helper lane), where this test may make cgroups under its own
    /// (a delegated user subtree): two launches of one agent and one of another, each its own
    /// cgroup; the first launch serves, the second launch reaches it, the other agent's server is
    /// refused. Skipped (said) where the test's cgroup is not writable.
    #[test]
    fn a_server_from_launch_one_answers_launch_two_on_a_real_kernel() {
        let Ok(cgroup) = fs::read_to_string("/proc/self/cgroup") else { return };
        let Some(path) = cgroup.lines().find_map(|line| line.strip_prefix("0::/")).filter(|path| !path.is_empty()) else { return };
        let root = Path::new(CGROUP_ROOT).join(path);
        let units = ["blackbox-agent-0123456789ab-1.scope", "blackbox-agent-0123456789ab-2.scope", "blackbox-agent-ffffffffffff-3.scope"];
        if units.iter().any(|unit| fs::create_dir(root.join(unit)).is_err() && !root.join(unit).is_dir()) {
            assert!(std::env::var("BLACKBOX_REQUIRE_CGROUP").as_deref() != Ok("1"), "this test's cgroup must be writable here");
            eprintln!("this test's cgroup is not writable here: nothing to prove");
            return;
        }
        let scopes: Vec<Scope> = units.iter().map(|unit| Scope { unit: (*unit).into(), path: format!("{path}/{unit}") }).collect();
        let rules = Plan { agents: ["0123456789ab", "ffffffffffff"].iter().map(|digest| AgentRule { digest: (*digest).into(), local_ports: true, ..Default::default() }).collect() };
        let script = ruleset(&scopes, &rules.by_digest(), 0);
        let nft = super::super::enforce::nft::NFT_COMMANDS.iter().find(|path| Path::new(path).exists());
        let usable = std::process::Command::new("unshare").args(["-rn", "true"]).output().is_ok_and(|out| out.status.success());
        let python = ["/usr/bin/python3", "/bin/python3"].into_iter().find(|path| Path::new(path).exists());
        let (Some(nft), true, Some(python)) = (nft, usable, python) else {
            for unit in units { let _ = fs::remove_dir(root.join(unit)); }
            assert!(std::env::var("BLACKBOX_REQUIRE_NETNS").as_deref() != Ok("1"), "no unprivileged network namespace, nft or python3 here");
            return;
        };
        let into = |unit: &str| format!("echo $$ > {}/cgroup.procs", root.join(unit).display());
        let serve = |port: u16| format!("{python} -c \"import socket,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); \
            s.bind((\\\"127.0.0.1\\\", {port})); s.listen(); time.sleep(20)\"");
        let check = format!("ip link set lo up; {nft} -f - || exit 3; \
             (sh -c '{a}; exec {sa}') & (sh -c '{c}; exec {sc}') & sleep 1; \
             sh -c '{b}; timeout 5 bash -c \"echo > /dev/tcp/127.0.0.1/7781\"' || exit 4; \
             sh -c '{b}; timeout 5 bash -c \"echo > /dev/tcp/127.0.0.1/7783\"' 2>/dev/null && exit 5; \
             kill %1 %2 2>/dev/null; exit 0",
             a = into(units[0]), b = into(units[1]), c = into(units[2]), sa = serve(7781), sc = serve(7783));
        let done = crate::command::output_with_input(std::process::Command::new("unshare").args(["-rn", "bash", "-c", &check]),
                                                     Some(script.as_bytes()), Duration::from_secs(40)).unwrap();
        for unit in units { let _ = fs::remove_dir(root.join(unit)); }
        assert!(done.status.success(), "exit {:?} (4: launch 2 refused its own launch 1's server; 5: another agent's server answered): {}",
                done.status.code(), String::from_utf8_lossy(&done.stderr));
    }

    /// Smart local ports WITH agent egress (round 7c): a CONFINED agent whose local ports are blocked
    /// (a) is refused the local DNS resolver, (b) reaches its OWN proxy port — the helper's socket, in
    /// another cgroup than the agent's scope — and (c) is refused a proxy port the helper does not
    /// hold. Real kernel (CI's helper lane): two cgroups under the test's own, the agent's scope and
    /// the "helper"; skipped (said) where the test's cgroup is not writable.
    #[test]
    fn a_confined_agent_with_smart_ports_reaches_only_its_own_proxy_on_a_real_kernel() {
        let Ok(cgroup) = fs::read_to_string("/proc/self/cgroup") else { return };
        let Some(path) = cgroup.lines().find_map(|line| line.strip_prefix("0::/")).filter(|path| !path.is_empty()) else { return };
        let root = Path::new(CGROUP_ROOT).join(path);
        let (agent, helper) = ("blackbox-agent-0123456789ab-7.scope", "bb-test-helper");
        if [agent, helper].iter().any(|name| fs::create_dir(root.join(name)).is_err() && !root.join(name).is_dir()) {
            assert!(std::env::var("BLACKBOX_REQUIRE_CGROUP").as_deref() != Ok("1"), "this test's cgroup must be writable here");
            eprintln!("this test's cgroup is not writable here: nothing to prove");
            return;
        }
        let scopes = vec![Scope { unit: agent.into(), path: format!("{path}/{agent}") }];
        let rules = Plan { agents: vec![AgentRule { digest: "0123456789ab".into(), local_ports: true, egress_port: 47800, ..Default::default() }] };
        let script = ruleset_held(&scopes, &rules.by_digest(), 0, &[47801]);
        let nft = super::super::enforce::nft::NFT_COMMANDS.iter().find(|path| Path::new(path).exists());
        let usable = std::process::Command::new("unshare").args(["-rn", "true"]).output().is_ok_and(|out| out.status.success());
        let python = ["/usr/bin/python3", "/bin/python3"].into_iter().find(|path| Path::new(path).exists());
        let (Some(nft), true, Some(python)) = (nft, usable, python) else {
            for name in [agent, helper] { let _ = fs::remove_dir(root.join(name)); }
            assert!(std::env::var("BLACKBOX_REQUIRE_NETNS").as_deref() != Ok("1"), "no unprivileged network namespace, nft or python3 here");
            return;
        };
        let into = |name: &str| format!("echo $$ > {}/cgroup.procs", root.join(name).display());
        let serve = |port: u16| format!("{python} -c \"import socket,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); \
            s.bind((\\\"127.0.0.1\\\", {port})); s.listen(); time.sleep(20)\"");
        let reach = |port: u16| format!("sh -c '{}; timeout 5 bash -c \"echo > /dev/tcp/127.0.0.1/{port}\"' 2>/dev/null", into(agent));
        let check = format!("ip link set lo up; {nft} -f - || exit 3; \
             (sh -c '{h}; exec {p}') & (sh -c '{h}; exec {u}') & (sh -c '{h}; exec {d}') & sleep 1; \
             {own} || exit 4; {unheld} && exit 5; {dns} && exit 6; kill %1 %2 %3 2>/dev/null; exit 0",
             h = into(helper), p = serve(47800), u = serve(47801), d = serve(53), own = reach(47800), unheld = reach(47801), dns = reach(53));
        let done = crate::command::output_with_input(std::process::Command::new("unshare").args(["-rn", "bash", "-c", &check]),
                                                     Some(script.as_bytes()), Duration::from_secs(40)).unwrap();
        for name in [agent, helper] { let _ = fs::remove_dir(root.join(name)); }
        assert!(done.status.success(), "exit {:?} (4: its own proxy refused; 5: an unheld proxy port reached; 6: the local DNS reached): {}",
                done.status.code(), String::from_utf8_lossy(&done.stderr));
    }

    /// The same, as rule text: the confined agent's input chain opens its own proxy port, never DNS.
    #[test]
    fn a_confined_agents_input_chain_opens_its_own_proxy_and_never_dns() {
        let plan: Plan = serde_json::from_str(r#"{"agents": [{"digest": "0123456789ab", "local_ports": true, "egress_port": 47800}]}"#).unwrap();
        let mine = Scope { unit: UNIT.into(), path: format!("user.slice/u/user@1/blackbox-agents.slice/{UNIT}") };
        let text = ruleset_held(&[mine.clone()], &plan.by_digest(), 9700, &[]);
        let judged = text.split("chain agent_in_0 {").nth(1).unwrap().split("\n\t}").next().unwrap().to_string();
        assert!(judged.contains(&format!("tcp dport != {{ 9700, 47800 }} {}", REFUSE_IN[0])), "{judged}");
        let unheld = ruleset_held(&[mine], &plan.by_digest(), 9700, &[47800]);
        let judged = unheld.split("chain agent_in_0 {").nth(1).unwrap().split("\n\t}").next().unwrap().to_string();
        assert!(judged.contains(&format!("tcp dport != {{ 9700 }} {}", REFUSE_IN[0])), "an unheld own port is not opened: {judged}");
    }
}
