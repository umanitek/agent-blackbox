//! The agent guard: per-agent network rules for sandboxed agents (design "Linux deep layers" §1.3
//! and §2.4, build step 17). Linux's agent sandbox runs each agent in its own cgroup scope,
//! `<user manager>/blackbox.slice/blackbox-agents.slice/blackbox-agent-<digest12>-<id>.scope`
//! (`sandbox/scope.rs`, the one definition of its naming); this guard keeps one nftables table of its own, `inet blackbox_agents`,
//! with a chain per running scope that refuses, for that agent only:
//!
//! * ssh back into this computer (TCP 22 to any local address) — always: the never-list;
//! * Docker's TCP ports (2375, 2376) to this computer — while its policy refuses Docker;
//! * every other local TCP port but the ones its policy lists, DNS (53) and the dashboard's — while
//!   its policy blocks `local-ports`.
//!
//! The rules come from File Shield's watch plan (`agents`, keyed by the policy digest a scope's
//! name carries); a scope whose digest the plan does not name gets the never-list rule only.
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
//! agent's rules ever loaded — security Critical 2026-11-24-linux-sandbox-the-helper-never-finds-an-).
//! A folder named like a scope anywhere else only ever gets refusals, never fewer.
//!
//! After a table holding a scope WITH its own policy's rules is loaded ([`ready_scopes`]),
//! `/run/blackbox-netd/agents/<scope>.ready` is written:
//! the launcher waits for it (at most `scope::READY_WAIT`) before it starts the agent. WHY a 100 ms look at the
//! cgroup tree: that wait is the bound an agent's first connections are unguarded within, so the
//! look keeps its pace (LES-141); reading a few cgroup folders costs microseconds.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Deserialize;

use super::sandbox::scope;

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
/// Docker's TCP ports (plain and TLS).
pub const DOCKER_PORTS: [u16; 2] = [2375, 2376];
const SSH_PORT: u16 = 22;
const DNS_PORT: u16 = 53;

/// One policy's network rules, as the plan carries them.
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct AgentRule {
    pub digest: String,
    pub local_ports: bool,
    pub allow: Vec<u16>,
    pub docker_tcp: bool,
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

/// The whole table for *scopes* under *rules*, as one `nft -f` script (see the module doc);
/// *dashboard*: the dashboard's port, always reachable.
pub fn ruleset(scopes: &[Scope], rules: &BTreeMap<String, AgentRule>, dashboard: u16) -> String {
    let mut text = format!("table {TABLE}\ndelete table {TABLE}\n");
    // Belt and braces: a path that could close the quote never reaches the script, wherever it came from.
    let scopes: Vec<&Scope> = scopes.iter().filter(|scope| scope.path.split('/').all(safe_name)).collect();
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
    for (index, scope) in scopes.iter().enumerate() {
        let rule = scope::digest_of_unit(&scope.unit).and_then(|digest| rules.get(digest)).cloned().unwrap_or_default();
        text.push_str(&format!("\tchain agent_{index} {{\n"));
        text.push_str(&format!("\t\tfib daddr type local tcp dport {SSH_PORT} {REFUSE}\n"));
        if rule.docker_tcp {
            text.push_str(&format!("\t\tfib daddr type local tcp dport {} {REFUSE}\n", ports(&DOCKER_PORTS)));
        }
        if rule.local_ports {
            let mut open: Vec<u16> = rule.allow.iter().copied().filter(|port| *port != SSH_PORT).take(MAX_ALLOWED_PORTS).collect();
            open.push(DNS_PORT);
            if dashboard > 0 {
                open.push(dashboard);
            }
            if rule.docker_tcp {
                open.retain(|port| !DOCKER_PORTS.contains(port));
            }
            text.push_str(&format!("\t\tfib daddr type local tcp dport != {} {REFUSE}\n", ports(&open)));
            // UDP too: "local ports blocked" left every local UDP service reachable (pentest 2026-12-03).
            text.push_str(&format!("\t\tfib daddr type local udp dport != {} {REFUSE}\n", ports(&open)));
        }
        text.push_str("\t}\n");
    }
    text.push_str("}\n");
    text
}

/// The scopes whose OWN policy's rules are in *rules*: only these are marked ready. WHY (review
/// finding 2026-11-26): a scope whose digest the plan did not name yet (the dashboard slow, the
/// plan not fetched) was marked ready holding the never-list rule only, so a `local-ports: block`
/// agent started and reached every local port but 22. It now waits for its rules (the launcher
/// says they are not applied when they never come).
pub fn ready_scopes(scopes: &[Scope], rules: &BTreeMap<String, AgentRule>) -> Vec<Scope> {
    scopes.iter().filter(|scope| scope::digest_of_unit(&scope.unit).is_some_and(|digest| rules.contains_key(digest))).cloned().collect()
}

/// Writes a readiness mark in *folder* for each of *scopes* and removes every other one.
pub fn mark_ready(folder: &Path, scopes: &[Scope]) -> std::io::Result<()> {
    fs::create_dir_all(folder)?;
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

/// The loop (started beside the helper's watches; runs until the process ends). Fail-open: an
/// unreadable plan keeps the last one; a table that does not load leaves no readiness mark, so
/// the launcher says the rules are not applied. The dashboard's port comes in each policy's
/// `allow` list (the plugin adds it), so the table needs no port of its own here.
///
/// The plan is fetched on its OWN thread ([`spawn_plan_fetch`]). WHY (Linux round L7,
/// BB-LINUX-PENDING-530001): fetched inside this loop, a busy dashboard held the 100 ms cgroup look
/// for up to [`TIMEOUT`] (10 s), so a new agent's scope was not bound before the launcher stopped
/// waiting and it started with its network rules NOT applied ("did not apply this agent's network
/// rules in time"). A new scope is now bound with the rules held, at the look's own pace.
pub fn run() {
    let Ok(link) = crate::link::Link::new(Path::new(super::HOME)) else { return };
    let latest: Arc<Mutex<Option<BTreeMap<String, AgentRule>>>> = Arc::new(Mutex::new(None));
    let mut inline = spawn_plan_fetch(link, Arc::clone(&latest)).err();
    let mut rules: BTreeMap<String, AgentRule> = BTreeMap::new();
    let mut last_plan: Option<Instant> = None;
    let mut loaded: Option<(Vec<Scope>, BTreeMap<String, AgentRule>)> = None;
    loop {
        if let Some(link) = inline.as_mut() {   // no thread could be made: fetched here, as before
            if last_plan.is_none_or(|at| at.elapsed() >= PLAN_EVERY) {
                last_plan = Some(Instant::now());
                if let crate::link::Fetched::Plan(plan) = link.plan::<Plan>(PLAN_PATH, "", TIMEOUT) {
                    rules = plan.by_digest();
                }
            }
        } else if let Some(fresh) = latest.lock().ok().and_then(|mut slot| slot.take()) {
            rules = fresh;
        }
        let now = scopes(Path::new(CGROUP_ROOT));
        if loaded.as_ref() != Some(&(now.clone(), rules.clone())) {
            match super::enforce::nft::load(&ruleset(&now, &rules, 0)) {
                Ok(()) => {
                    let _ = mark_ready(Path::new(scope::READY_FOLDER), &ready_scopes(&now, &rules));
                    loaded = Some((now, rules.clone()));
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
    link: crate::link::Link, latest: Arc<Mutex<Option<BTreeMap<String, AgentRule>>>>,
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

    /// Security Critical 2026-11-24-linux-sandbox-the-helper-never-finds-an-: the scope is found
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
        assert!(mine.contains(&format!("tcp dport != {{ 53, 5432, 9700 }} {REFUSE}")), "listed ports, DNS and the dashboard stay open — never 22 or Docker's: {mine}");
        let other = chain(1);
        assert!(other.contains(&format!("tcp dport 22 {REFUSE}")) && !other.contains("!="), "an unknown policy: the never-list only");
        assert_eq!(text.matches("accept").count(), 1, "only the hook chain's policy says accept: no rule ever accepts");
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
        assert_eq!(ready_scopes(&[known.clone(), unknown.clone()], &rules), vec![known]);
        assert!(ready_scopes(&[unknown], &BTreeMap::new()).is_empty(), "no plan yet: nobody is ready");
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

    /// The rules on a real kernel, inside a private user + network namespace (CI's helper lane):
    /// this test process's own cgroup stands in for an agent's scope.
    #[test]
    fn a_blocked_local_port_is_refused_and_a_listed_one_is_not_in_a_private_network_namespace() {
        let Ok(cgroup) = fs::read_to_string("/proc/self/cgroup") else { return };
        let Some(path) = cgroup.lines().find_map(|line| line.strip_prefix("0::/")).filter(|path| !path.is_empty()) else { return };
        let me = Scope { unit: UNIT.into(), path: path.to_string() };
        let rules = Plan { agents: vec![AgentRule { digest: "0123456789ab".into(), local_ports: true, allow: vec![5432], docker_tcp: false }] };
        let script = ruleset(&[me], &rules.by_digest(), 0);
        let nft = super::super::enforce::nft::NFT_COMMANDS.iter().find(|path| Path::new(path).exists());
        let usable = std::process::Command::new("unshare").args(["-rn", "true"]).output().is_ok_and(|out| out.status.success());
        let (Some(nft), true) = (nft, usable) else {
            assert!(std::env::var("BLACKBOX_REQUIRE_NETNS").as_deref() != Ok("1"), "no unprivileged network namespace or nft here");
            return;
        };
        let check = format!("ip link set lo up; {nft} -f - || exit 3; \
                             (timeout 5 bash -c 'echo > /dev/tcp/127.0.0.1/7777') 2>&1 | grep -qi 'no route to host' || exit 4; \
                             (echo > /dev/tcp/127.0.0.1/5432) 2>&1 | grep -qi 'refused' || exit 5");
        let done = crate::command::output_with_input(std::process::Command::new("unshare").args(["-rn", "bash", "-c", &check]),
                                                     Some(script.as_bytes()), Duration::from_secs(30)).unwrap();
        assert!(done.status.success(), "exit {:?}: {}", done.status.code(), String::from_utf8_lossy(&done.stderr));
    }
}
