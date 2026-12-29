//! A running agent keeps the network rules it started with until it ends, whatever changes meanwhile
//! (DEC-425). The plans below differ the way a changed policy makes
//! them differ: the agent's old digest is gone and a new one is there.

use super::*;

const OLD: &str = "0123456789ab";
const NEW: &str = "fedcba987654";
const BOOT: &str = "boot-1";

/// A temporary cgroup tree and rules file.
struct Bench {
    root: PathBuf,
}

impl Bench {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("bb-kept-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("cgroup")).unwrap();
        Bench { root }
    }

    /// Starts an agent under *digest*: its scope's folder, as systemd makes it.
    fn start(&self, digest: &str, id: &str) -> Scope {
        let unit = format!("blackbox-agent-{digest}-{id}.scope");
        let path = format!("user.slice/user-1.slice/user@1.service/{unit}");
        fs::create_dir_all(self.root.join("cgroup").join(&path)).unwrap();
        Scope { unit, path }
    }

    fn end(&self, scope: &Scope) {
        fs::remove_dir(self.root.join("cgroup").join(&scope.path)).unwrap();
    }

    fn file(&self) -> PathBuf {
        self.root.join("netd/agent-rules.json")
    }

    /// A helper just started in *boot*: only the file is left of the one before.
    fn helper(&self, boot: &str) -> Guard {
        Guard::new(kept::Kept::load(&self.file(), &self.root.join("cgroup"), boot))
    }
}

impl Drop for Bench {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn proxied(digest: &str, port: u16) -> AgentRule {
    AgentRule { digest: digest.into(), egress_port: port, store_ports: vec![7879], ..Default::default() }
}

fn plan(rules: &[AgentRule]) -> Rules {
    Plan { agents: rules.to_vec() }.by_digest()
}

/// The output chain of *scope* in the table *guard* makes for *running*.
fn chain(guard: &mut Guard, running: &[Scope], scope: &Scope) -> String {
    let text = ruleset(&guard.table(running, vec![]), 0);
    let index = running.iter().position(|each| each == scope).unwrap();
    text.split(&format!("chain agent_{index} {{")).nth(1).unwrap().split("\n\t}").next().unwrap().to_string()
}

fn confined(chain: &str) -> bool {
    chain.contains(&format!("fib daddr type != local {REFUSE}")) && chain.contains(&format!("th dport 53 {REFUSE}"))
}

/// A folder rule, a permission set to Block and a File Shield item each re-render the agent's policy:
/// its digest changes, and what the new one says differs with the trigger.
#[test]
fn a_change_to_a_running_agents_policy_leaves_its_rules_as_they_were() {
    let changes = [("a folder rule or a File Shield item", proxied(NEW, 47800)),
                   ("a permission set to Block", AgentRule { local_ports: true, docker_tcp: true, ..proxied(NEW, 47800) }),
                   ("the internet let through", AgentRule { egress_port: 0, ..proxied(NEW, 0) })];
    for (what, changed) in changes {
        let bench = Bench::new("change");
        let (agent, mut guard) = (bench.start(OLD, "1"), bench.helper(BOOT));
        guard.planned(plan(&[proxied(OLD, 47800)]));
        let before = chain(&mut guard, &[agent.clone()], &agent);
        assert!(confined(&before) && !before.contains("47800"), "{before}");
        guard.planned(plan(&[changed]));
        assert_eq!(chain(&mut guard, &[agent.clone()], &agent), before, "{what}");
        assert_eq!(guard.table(&[agent.clone()], vec![]).ready(), vec![agent], "{what}: still marked as having its rules");
    }
}

#[test]
fn a_restarted_helper_finds_the_rules_with_no_plan_to_ask() {
    let bench = Bench::new("restart");
    let agent = bench.start(OLD, "1");
    let mut guard = bench.helper(BOOT);
    guard.planned(plan(&[proxied(OLD, 47800)]));
    let before = chain(&mut guard, &[agent.clone()], &agent);
    assert_eq!(chain(&mut bench.helper(BOOT), &[agent.clone()], &agent), before, "the dashboard down: only the file is there");
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(fs::metadata(bench.file()).unwrap().permissions().mode() & 0o777, 0o600, "no one else may read or write it");
}

/// No plan and nothing kept (or a plan that does not name it): closed, never the open default.
#[test]
fn an_agent_nothing_is_known_about_gets_no_internet() {
    let bench = Bench::new("unknown");
    let agent = bench.start(OLD, "1");
    let mut guard = bench.helper(BOOT);
    for named in [None, Some(plan(&[proxied(NEW, 47801)]))] {
        if let Some(rules) = named {
            guard.planned(rules);
        }
        let closed = chain(&mut guard, &[agent.clone()], &agent);
        assert!(confined(&closed), "{closed}");
        assert!(closed.contains("47800, 47801,") && closed.contains(", 47863 }"), "every proxy port: {closed}");
        assert!(closed.contains("2375, 2376"), "Docker is a way out: {closed}");
        assert!(guard.table(&[agent.clone()], vec![]).ready().is_empty(), "never marked as having its rules");
    }
    guard.planned(plan(&[proxied(OLD, 47800)]));
    assert_eq!(guard.table(&[agent.clone()], vec![]).ready(), vec![agent], "named by a later plan: its own rules");
}

#[test]
fn one_agents_change_leaves_another_alone_and_neither_reaches_the_others_proxy() {
    let bench = Bench::new("two");
    let (first, second) = (bench.start(OLD, "1"), bench.start("aaaaaaaaaaaa", "2"));
    let mut guard = bench.helper(BOOT);
    guard.planned(plan(&[proxied(OLD, 47800), proxied("aaaaaaaaaaaa", 47801)]));
    let running = [first.clone(), second.clone()];
    let before = (chain(&mut guard, &running, &first), chain(&mut guard, &running, &second));
    guard.planned(plan(&[proxied(NEW, 47800), proxied("aaaaaaaaaaaa", 47801)]));
    assert_eq!((chain(&mut guard, &running, &first), chain(&mut guard, &running, &second)), before);
    // The first agent's port leaves the plan altogether: still its own, still refused to the second.
    guard.planned(plan(&[proxied("aaaaaaaaaaaa", 47801)]));
    assert_eq!((chain(&mut guard, &running, &first), chain(&mut guard, &running, &second)), before);
    assert!(before.0.contains("{ 47801 }") && before.1.contains("{ 47800 }"), "{before:?}");
}

#[test]
fn an_agent_allowed_direct_internet_keeps_it_after_an_unrelated_change_and_a_restart() {
    let bench = Bench::new("allowed");
    let agent = bench.start(OLD, "1");
    let mut guard = bench.helper(BOOT);
    guard.planned(plan(&[proxied(OLD, 0)]));
    let before = chain(&mut guard, &[agent.clone()], &agent);
    assert!(!confined(&before), "{before}");
    guard.planned(plan(&[proxied(NEW, 0)]));
    assert_eq!(chain(&mut guard, &[agent.clone()], &agent), before);
    assert_eq!(chain(&mut bench.helper(BOOT), &[agent.clone()], &agent), before);
}

/// The kept rules end with their scope, and name that one scope only: not a new one at the same
/// path, and not one of another boot.
#[test]
fn kept_rules_go_when_their_scope_ends_and_never_pass_to_another() {
    let bench = Bench::new("ends");
    let agent = bench.start(OLD, "1");
    let mut guard = bench.helper(BOOT);
    guard.planned(plan(&[proxied(OLD, 47800)]));
    guard.table(&[agent.clone()], vec![]);
    let saved = || fs::read_to_string(bench.file()).unwrap();
    assert!(saved().contains(&agent.unit));
    guard.table(&[], vec![]);
    assert!(saved().contains(&agent.unit), "a look that missed a running scope forgets nothing");
    assert!(bench.helper("boot-2").table(&[agent.clone()], vec![]).ready().is_empty(), "another boot");
    guard.planned(plan(&[proxied(NEW, 47800)]));
    guard.table(&[agent.clone()], vec![]);
    let earlier = saved();
    // Made while the old scope stands, so its inode is another one: an ordinary disk gives a removed folder's number
    // to the next folder, the cgroup tree never does (ext4 on a CI runner did, 2026-12-29).
    let next = bench.root.join("cgroup/next");
    fs::create_dir(&next).unwrap();
    bench.end(&agent);
    guard.table(&[], vec![]);
    assert!(!saved().contains(&agent.unit), "gone from the file with its scope: {}", saved());
    fs::write(bench.file(), earlier).unwrap();
    fs::rename(&next, bench.root.join("cgroup").join(&agent.path)).unwrap();
    assert!(bench.helper(BOOT).table(&[agent], vec![]).ready().is_empty(), "a new scope at the same path is not the old one");
}

/// Read entry by entry: a bad entry drops only itself; a file others may write is not believed.
#[test]
fn a_bad_entry_drops_only_itself_and_an_untrusted_file_is_not_read() {
    let bench = Bench::new("bad");
    let (agent, other) = (bench.start(OLD, "1"), bench.start(NEW, "2"));
    let mut guard = bench.helper(BOOT);
    guard.planned(plan(&[proxied(OLD, 47800), proxied(NEW, 47801)]));
    let running = [agent.clone(), other.clone()];
    guard.table(&running, vec![]);
    let mut saved: serde_json::Value = serde_json::from_slice(&fs::read(bench.file()).unwrap()).unwrap();
    let entries = saved["agents"].as_array_mut().unwrap();
    entries.iter_mut().find(|entry| entry["path"] == other.path.as_str()).unwrap()["rule"]["digest"] = OLD.into();   // another policy's rules
    entries.insert(0, "not an entry".into());
    fs::write(bench.file(), saved.to_string()).unwrap();
    assert_eq!(bench.helper(BOOT).table(&running, vec![]).ready(), vec![agent]);
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(bench.file(), fs::Permissions::from_mode(0o666)).unwrap();
    assert!(bench.helper(BOOT).table(&running, vec![]).ready().is_empty());
}

/// The store's ports are the machine's: a running agent's follow the plan, and hold without one.
#[test]
fn the_stores_ports_follow_the_plan_and_hold_without_one() {
    let bench = Bench::new("store");
    let agent = bench.start(OLD, "1");
    let mut guard = bench.helper(BOOT);
    guard.planned(plan(&[proxied(OLD, 47800)]));
    guard.table(&[agent.clone()], vec![]);
    guard.planned(plan(&[AgentRule { store_ports: vec![7999], ..proxied(NEW, 47800) }]));
    assert_eq!(guard.table(&[agent.clone()], vec![]).store, vec![7999]);
    guard.planned(Rules::new());
    assert_eq!(guard.table(&[agent.clone()], vec![]).store, vec![7999], "no agent sandboxed any more: the running one still is");
    assert_eq!(bench.helper(BOOT).table(&[agent], vec![]).store, vec![7999]);
}

/// The whole thing on a real kernel: ONE agent process, never restarted, asks after each table the
/// loop would load: under its own plan, after its policy changed, after a helper restart with no plan,
/// and with nothing known. "through" is a whole exchange with the computer outside over its proxy.
#[test]
fn a_running_agent_still_works_through_its_proxy_and_only_there_on_a_real_kernel() {
    let require = |flag: &str, why: &str| assert!(std::env::var(flag).as_deref() != Ok("1"), "{why}");
    let own = fs::read_to_string("/proc/self/cgroup").unwrap_or_default().lines()
        .find_map(|line| line.strip_prefix("0::")).unwrap_or_default().trim_matches('/').to_string();
    let unit = format!("blackbox-agent-{OLD}-9.scope");
    let agent = Scope { path: format!("{own}/{unit}").trim_matches('/').into(), unit };
    let folder = Path::new(CGROUP_ROOT).join(&agent.path);
    if fs::create_dir(&folder).is_err() && !folder.is_dir() {
        return require("BLACKBOX_REQUIRE_CGROUP", "this test's cgroup must be writable here");
    }
    let usable = std::process::Command::new("unshare").args(["-rn", "sh", "-c", "command -v nft ip nsenter python3 bash"]).output()
        .is_ok_and(|out| out.status.success());
    if !usable {
        let _ = fs::remove_dir(&folder);
        return require("BLACKBOX_REQUIRE_NETNS", "no unprivileged network namespace, nft, ip, nsenter, python3 or bash here");
    }
    let bench = Bench::new("kernel");
    let helper = || Guard::new(kept::Kept::load(&bench.file(), Path::new(CGROUP_ROOT), BOOT));
    let running = [agent.clone()];
    let mut guard = helper();
    guard.planned(plan(&[proxied(OLD, 47800)]));
    let mut tables = vec![ruleset(&guard.table(&running, vec![]), 0)];
    guard.planned(plan(&[proxied(NEW, 47800)]));
    tables.push(ruleset(&guard.table(&running, vec![]), 0));
    tables.push(ruleset(&helper().table(&running, vec![]), 0));
    fs::remove_file(bench.file()).unwrap();
    tables.push(ruleset(&helper().table(&running, vec![]), 0));
    for (n, table) in tables.iter().enumerate() {
        fs::write(bench.root.join(format!("{n}.nft")), table).unwrap();
    }
    let write = |name: &str, text: &str| fs::write(bench.root.join(name), text).unwrap();
    write("far.py", "import socket\ns=socket.create_server(('10.77.0.2',8080))\nwhile True:\n c,_=s.accept(); c.sendall(b'from outside'); c.close()\n");
    write("proxy.py", "import socket\ns=socket.create_server(('127.0.0.1',47800))\nwhile True:\n c,_=s.accept()\n o=socket.create_connection(('10.77.0.2',8080),5); c.sendall(o.recv(64)); c.close(); o.close()\n");
    write("agent.py", "import os,socket,time\n\
        def ask(where):\n try:\n  c=socket.create_connection(where,3); c.settimeout(3); return c.recv(64).decode()\n except OSError: return 'refused'\n\
        for n in range(4):\n while not os.path.exists(f'go{n}'): time.sleep(0.02)\n \
        open('part','w').write(f\"direct: {ask(('10.77.0.2',8080))}, through: {ask(('127.0.0.1',47800))}\"); os.rename('part',f'out{n}')\n");
    let script = format!("trap 'kill $(jobs -p)' EXIT; cd {}; ip link set lo up; unshare -n sleep 60 & peer=$!; \
         for i in $(seq 100); do [ $(readlink /proc/$peer/ns/net) != $(readlink /proc/$$/ns/net) ] && break; sleep 0.05; done; \
         ip link add v0 type veth peer name v1 netns $peer || exit 7; \
         ip addr add 10.77.0.1/24 dev v0; ip link set v0 up; \
         nsenter -t $peer -n sh -c 'ip link set lo up; ip addr add 10.77.0.2/24 dev v1; ip link set v1 up' || exit 8; \
         nsenter -t $peer -n python3 far.py & python3 proxy.py & sh -c 'echo $$ > {}/cgroup.procs && exec python3 agent.py' & sleep 1; \
         for n in 0 1 2 3; do nft -f $n.nft || exit 3; touch go$n; for i in $(seq 100); do [ -e out$n ] && break; sleep 0.1; done; done; exit 0", bench.root.display(), folder.display());
    let done = crate::command::output_with_input(std::process::Command::new("unshare").args(["-rn", "bash", "-c", &script]), None, Duration::from_secs(60)).unwrap();
    let _ = fs::remove_dir(&folder);
    let seen: Vec<String> = (0..4).map(|n| fs::read_to_string(bench.root.join(format!("out{n}"))).unwrap_or_else(|_| "no answer".into())).collect();
    let limited = "direct: refused, through: from outside";
    assert_eq!(seen, [limited, limited, limited, "direct: refused, through: refused"],
               "own plan, policy changed, helper restarted, unknown; exit {:?}: {}", done.status.code(), String::from_utf8_lossy(&done.stderr));
}
