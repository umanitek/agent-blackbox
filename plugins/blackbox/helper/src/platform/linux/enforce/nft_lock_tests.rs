//! Lock remote access against real nftables and a second machine (a network namespace of its own): BB-370, the same rule
//! as macOS (DEC-453). LES-208: the sessions are opened BEFORE the rules load.

use super::tests::in_private_netns;
use super::*;

/// The machine's side: an echo on SSH's and RDP's ports.
const SERVER: &str = "import socket,threading
def echo(c):
 try:
  while True:
   d=c.recv(9)
   if not d: return
   c.sendall(d)
 except OSError: pass
def serve(p):
 s=socket.socket(); s.bind(('10.6.0.1', p)); s.listen()
 while True: threading.Thread(target=echo, args=(s.accept()[0],), daemon=True).start()
threading.Thread(target=serve, args=(3389,), daemon=True).start(); serve(22)
";
/// The other machine: 10.6.0.2 and .3 each open a session on both ports, wait for the rules, use them again, open new ones.
const CLIENT: &str = "import os,socket,sys,time
def say(*a): print(*a, file=sys.stderr)
def use(s):
 try: s.sendall(b'hi'); return 'works' if s.recv(9) == b'hi' else 'cut'
 except OSError: return 'cut'
def new(a, p):
 return socket.create_connection(('10.6.0.1', p), 3, (a, 0))
places=[(a, p) for a in ('10.6.0.2', '10.6.0.3') for p in (22, 3389)]
held={k: new(*k) for k in places}
for k in places: say('before', *k, use(held[k]))
open(sys.argv[1], 'w').close()
while not os.path.exists(sys.argv[2]): time.sleep(0.05)
for k in places:
 say('open', *k, use(held[k]))
 try: say('new', *k, use(new(*k)))
 except ConnectionRefusedError: say('new', *k, 'refused')
 except OSError as e: say('new', *k, type(e).__name__)
";

/// What the other machine saw once *filter* loaded, one `open|new <address> <port> <answer>` a line. None: skipped.
fn seen_from_outside(name: &str, filter: &Filter) -> Option<String> {
    if Command::new("python3").arg("-c").arg("1").output().map(|o| !o.status.success()).unwrap_or(true) {
        assert!(std::env::var("BLACKBOX_REQUIRE_NETNS").as_deref() != Ok("1"), "python3 is needed for the two ends");
        return None;
    }
    let nft = first(NFT_COMMANDS).unwrap_or("nft");
    let dir = std::env::temp_dir().join(format!("bb-lock-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("server.py"), SERVER).unwrap();
    std::fs::write(dir.join("client.py"), CLIENT).unwrap();
    let script = format!("cd {dir}; ip link set lo up; unshare -n sleep 30 & P=$!; sleep 0.3; \
        ip link add v0 type veth peer name v1 netns $P && ip addr add 10.6.0.1/24 dev v0 && ip link set v0 up && \
        nsenter -t $P -n sh -c 'ip link set lo up; ip addr add 10.6.0.2/24 dev v1; ip addr add 10.6.0.3/24 dev v1; ip link set v1 up'; \
        timeout 20 python3 server.py & S=$!; sleep 0.5; nsenter -t $P -n timeout 20 python3 client.py ready loaded & C=$!; \
        for i in $(seq 100); do [ -e ready ] && break; sleep 0.1; done; {nft} -f - && touch loaded; wait $C; kill $P $S 2>/dev/null",
        dir = dir.display());
    let done = in_private_netns(&script, &ruleset(filter));
    let _ = std::fs::remove_dir_all(&dir);
    let err = String::from_utf8_lossy(&done?.stderr).into_owned();
    assert_eq!(err.lines().filter(|line| line.starts_with("before ") && line.ends_with(" works")).count(), 4, "all work without the lock: {err}");
    Some(err)
}

#[test]
fn the_lock_leaves_open_sessions_and_refuses_new_ones_in_a_private_network_namespace() {
    let Some(seen) = seen_from_outside("alone", &Filter { remote_lock: true, ..Default::default() }) else { return };
    for address in ["10.6.0.2", "10.6.0.3"] {
        for port in [22, 3389] {
            assert!(seen.contains(&format!("open {address} {port} works")), "whoever locks may be on that session: {seen}");
            assert!(seen.contains(&format!("new {address} {port} refused")), "at once, not by a timeout: {seen}");
        }
    }
}

#[test]
fn allowed_ssh_addresses_keep_ssh_under_the_lock_in_a_private_network_namespace() {
    let filter = Filter { remote_lock: true, ssh_allow: Some(vec!["10.6.0.2".into()]), ..Default::default() };
    let Some(seen) = seen_from_outside("allowed", &filter) else { return };
    assert!(seen.contains("open 10.6.0.2 22 works") && seen.contains("new 10.6.0.2 22 works"), "allowed: {seen}");
    assert!(seen.contains("new 10.6.0.2 3389 refused"), "for SSH only: {seen}");
    assert!(seen.contains("new 10.6.0.3 22 refused") && seen.contains("new 10.6.0.3 3389 refused"), "nobody else: {seen}");
    assert!(seen.contains("open 10.6.0.3 22 cut"), "SSH lockdown still ends a session from elsewhere: {seen}");
}
