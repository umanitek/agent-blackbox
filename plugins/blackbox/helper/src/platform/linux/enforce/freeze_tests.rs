//! The freeze firewall's tests: the script, the tamper check, and real-kernel proofs in a private
//! network namespace (CI's helper job runs them; they skip where namespaces or nft are missing).

use super::*;
use std::process::Command;

#[test]
fn the_freeze_keeps_ssh_in_the_reachable_list_and_the_network_and_refuses_the_rest() {
    let freeze = FreezeRecord { keep_reachable: vec!["203.0.113.5".into(), "2001:db8::/32".into()], ..Default::default() };
    let script = ruleset(&freeze);
    assert!(script.starts_with("table inet blackbox_freeze\ndelete table inet blackbox_freeze\n"), "one replacing transaction");
    assert!(script.contains("set keep4 { type ipv4_addr; flags interval; auto-merge; elements = { 203.0.113.5 } }"));
    assert!(script.contains("elements = { 2001:db8::/32 }"));
    assert_eq!(script.matches("policy drop;").count(), 3, "both directions and forwarding closed by default");
    for rule in ["tcp dport 22 accept", "ct state established,related accept", "iif \"lo\" accept", "ip daddr @keep4 accept",
                 "meta l4proto tcp counter reject with tcp reset", "counter reject with icmpx admin-prohibited"] {
        assert!(script.contains(rule), "{rule}");
    }
    let out = script.split("chain output").nth(1).unwrap();
    assert!(!out.contains("dport 22 accept"), "only inbound SSH stays open, nothing outbound to port 22");
    assert!(out.contains("tcp sport 22 accept"), "sshd's answers go out, tracked or not");
}

fn listing_json(drop_rule_of: Option<&str>, policy: &str) -> String {
    let (input, output) = rules();
    let mut items = vec![serde_json::json!({"metainfo": {"version": "1.0.9"}})];
    for (chain, count) in [("input", input.len()), ("output", output.len()), ("forward", forward_rules().len())] {
        items.push(serde_json::json!({"chain": {"name": chain, "policy": policy, "handle": 1}}));
        let count = if drop_rule_of == Some(chain) { count - 1 } else { count };
        items.extend((0..count).map(|n| serde_json::json!({"rule": {"chain": chain, "handle": n, "expr": [{"counter": {"packets": n, "bytes": 9}}]}})));
    }
    serde_json::json!({"nftables": items}).to_string()
}

#[test]
fn a_flushed_or_loosened_chain_has_not_the_loaded_shape() {
    assert!(shape_intact(&listing_json(None, "drop")));
    assert!(!shape_intact(&listing_json(Some("forward"), "drop")), "a rule gone");
    assert!(!shape_intact(&listing_json(None, "accept")), "policy changed to accept");
    assert!(!shape_intact("{}"), "table deleted");
}

/// E7: handles, counter values and nft's metainfo never make two listings of the same table differ.
#[test]
fn the_canonical_listing_ignores_what_changes_by_itself() {
    let once = listing_json(None, "drop");
    let later = once.replace("\"bytes\":9", "\"bytes\":7000").replace("\"version\":\"1.0.9\"", "\"version\":\"1.1.0\"");
    assert_eq!(canonical(&once), canonical(&later));
    assert_ne!(canonical(&once), canonical(&listing_json(Some("input"), "drop")));
}

/// The real nft accepts the freeze, lists both chains as [`intact`] reads them, and the delete
/// script removes it (CI's helper job runs this in a private network namespace).
#[test]
fn the_freeze_loads_reads_intact_and_is_removed_in_a_private_network_namespace() {
    let nft = nft::first(nft::NFT_COMMANDS).unwrap_or("nft");
    let freeze = FreezeRecord { keep_reachable: vec!["203.0.113.5".into(), "2001:db8::1".into()], ..Default::default() };
    let script = format!("{nft} -f - && {nft} -j list table inet blackbox_freeze");
    let Some(loaded) = nft::tests::in_private_netns(&script, &ruleset(&freeze)) else { return };
    assert!(loaded.status.success(), "nft refused the freeze: {}", String::from_utf8_lossy(&loaded.stderr));
    let out = String::from_utf8_lossy(&loaded.stdout);
    assert!(shape_intact(out.trim()) && covert_in(out.trim()) == Some(0), "{out}");
    let twice = format!("{}{}", ruleset(&freeze), delete_script());
    let removed = nft::tests::in_private_netns(&format!("{nft} -f - && ! {nft} list table {TABLE} 2>/dev/null"), &twice).unwrap();
    assert!(removed.status.success(), "{}", String::from_utf8_lossy(&removed.stderr));
}

/// Review round 3 (E1): routed traffic (a container's bridge, a VM's NAT, a namespace root
/// made) never passes input or output, so a freeze without a forward hook left it all open.
#[test]
fn a_freeze_closes_forwarded_traffic_too() {
    let script = ruleset(&FreezeRecord { keep_reachable: vec!["203.0.113.5".into()], ..Default::default() });
    let forward = script.split("chain forward").nth(1).expect("a forward chain");
    assert!(forward.contains("type filter hook forward priority filter - 20; policy drop;"), "{forward}");
    assert!(!forward.contains("established"), "a container's connection open before the freeze is cut too");
    assert_eq!(script.matches("policy drop;").count(), 3, "input, output and forward all closed by default");
}

/// E1 on a real kernel: a second namespace routed THROUGH the frozen one (as a container's
/// bridge is) reaches a third before the freeze and not after it. Proven with an input that
/// succeeds without the freeze (LES-165).
#[test]
fn forwarded_traffic_through_the_frozen_namespace_is_cut_in_a_private_network_namespace() {
    if Command::new("python3").arg("-c").arg("1").output().map(|o| !o.status.success()).unwrap_or(true) {
        assert!(std::env::var("BLACKBOX_REQUIRE_NETNS").as_deref() != Ok("1"), "python3 is needed for the two ends");
        return;
    }
    let nft = nft::first(nft::NFT_COMMANDS).unwrap_or("nft");
    // inner (10.8.1.2) -> this namespace (router) -> outer (10.8.2.2): a UDP echo both times.
    let probe = "import socket,sys\ns=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)\n\
        s.sendto(b'x', ('10.8.2.2', 7))\ntry:\n s.recv(4); print('ECHO', file=sys.stderr)\nexcept OSError:\n print('CUT', file=sys.stderr)\n";
    let echo = "import socket\ns=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('10.8.2.2', 7))\n\
        while True:\n d,a=s.recvfrom(4); s.sendto(d,a)\n";
    let script = format!("ip link set lo up; echo 1 > /proc/sys/net/ipv4/ip_forward; \
        unshare -n sleep 30 & IN=$!; unshare -n sleep 30 & OUT=$!; sleep 0.3; \
        ip link add a0 type veth peer name a1 netns $IN && ip link add b0 type veth peer name b1 netns $OUT && \
        ip addr add 10.8.1.1/24 dev a0 && ip addr add 10.8.2.1/24 dev b0 && ip link set a0 up && ip link set b0 up && \
        nsenter -t $IN -n sh -c 'ip link set lo up; ip addr add 10.8.1.2/24 dev a1; ip link set a1 up; ip route add default via 10.8.1.1' && \
        nsenter -t $OUT -n sh -c 'ip link set lo up; ip addr add 10.8.2.2/24 dev b1; ip link set b1 up; ip route add default via 10.8.2.1' && \
        (nsenter -t $OUT -n timeout 8 python3 -c \"{echo}\" & sleep 0.5; \
         nsenter -t $IN -n python3 -c \"{probe}\"; {nft} -f - && nsenter -t $IN -n python3 -c \"{probe}\"); kill $IN $OUT 2>/dev/null");
    let Some(done) = nft::tests::in_private_netns(&script, &ruleset(&FreezeRecord::default())) else { return };
    let err = String::from_utf8_lossy(&done.stderr);
    assert!(err.contains("ECHO\nCUT") || err.contains("ECHO\r\nCUT"), "routed before the freeze, cut after it: {err}");
}

/// Review round 3 (E7), on a real kernel: an address added to a reachable set and a rule
/// replaced in place both leave every chain's policy and rule count as loaded (so the old check
/// passed them), and both change the canonical listing; traffic counted in between does not.
#[test]
fn a_reachable_address_added_or_a_rule_replaced_is_seen_in_a_private_network_namespace() {
    let nft = nft::first(nft::NFT_COMMANDS).unwrap_or("nft");
    let list = format!("{nft} -j list table inet blackbox_freeze; echo SPLIT");
    let script = format!("ip link set lo up; {nft} -f - && {list} && (ping -c1 -W1 203.0.113.9 >/dev/null 2>&1; true) && {list} && \
        {nft} add element inet blackbox_freeze keep4 {{ 0.0.0.0/1 }} && {list} && {nft} delete element inet blackbox_freeze keep4 {{ 0.0.0.0/1 }} && \
        H=$({nft} -a list chain inet blackbox_freeze output | grep 'ip daddr @keep4 accept' | sed 's/.*handle //') && \
        {nft} replace rule inet blackbox_freeze output handle $H ip daddr 0.0.0.0/0 accept && {list}");
    let Some(done) = nft::tests::in_private_netns(&script, &ruleset(&FreezeRecord::default())) else { return };
    assert!(done.status.success(), "{}", String::from_utf8_lossy(&done.stderr));
    let out = String::from_utf8_lossy(&done.stdout);
    let parts: Vec<&str> = out.split("SPLIT").map(str::trim).collect();
    let (loaded, counted, added, replaced) = (parts[0], parts[1], parts[2], parts[3]);
    assert_eq!(canonical(loaded), canonical(counted), "traffic counted is not tampering");
    for tampered in [added, replaced] {
        assert!(shape_intact(tampered), "the count-and-policy check could not see it");
        assert_ne!(canonical(loaded), canonical(tampered), "the whole-table check does");
    }
}

/// Review round 3 (E8), on a real kernel (LES-165: each probe succeeds before the freeze): a
/// connection opened FROM port 22 and "DHCP" to an outside address are refused while frozen,
/// and the port-22 attempt is counted.
#[test]
fn a_connection_from_port_22_and_dhcp_to_an_outside_address_are_refused_in_a_private_network_namespace() {
    if Command::new("python3").arg("-c").arg("1").output().map(|o| !o.status.success()).unwrap_or(true) {
        assert!(std::env::var("BLACKBOX_REQUIRE_NETNS").as_deref() != Ok("1"), "python3 is needed for the two ends");
        return;
    }
    let nft = nft::first(nft::NFT_COMMANDS).unwrap_or("nft");
    let dir = std::env::temp_dir().join(format!("bb-freeze-covert-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (peer, probe) = (dir.join("peer.py"), dir.join("probe.py"));
    std::fs::write(&peer, "import socket,threading\nt=socket.socket(); t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); t.bind(('10.7.0.2', 443)); t.listen()\n\
        u=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(('10.7.0.2', 67))\n\
        def echo():\n while True:\n  d,a=u.recvfrom(9); u.sendto(d,a)\nthreading.Thread(target=echo, daemon=True).start()\n\
        while True:\n c,_=t.accept(); c.close()\n").unwrap();
    std::fs::write(&probe, "import socket,sys\ntry:\n s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('10.7.0.1', 22)); s.settimeout(3); s.connect(('10.7.0.2', 443)); print('TCP=OPEN', file=sys.stderr)\n\
        except OSError as e:\n print('TCP=' + type(e).__name__, file=sys.stderr)\n\
        u=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); u.bind(('10.7.0.1', 68)); u.settimeout(2)\n\
        try:\n u.sendto(b'x', ('10.7.0.2', 67)); u.recv(9); print('UDP=OPEN', file=sys.stderr)\nexcept OSError as e:\n print('UDP=' + type(e).__name__, file=sys.stderr)\n").unwrap();
    let script = format!("ip link set lo up; unshare -n sleep 30 & P=$!; sleep 0.3; \
        ip link add v0 type veth peer name v1 netns $P && ip addr add 10.7.0.1/24 dev v0 && ip link set v0 up && \
        nsenter -t $P -n sh -c 'ip link set lo up; ip addr add 10.7.0.2/24 dev v1; ip link set v1 up' && \
        (nsenter -t $P -n timeout 12 python3 {peer} & sleep 0.5; echo BEFORE >&2; python3 {probe}; {nft} -f - && echo AFTER >&2 && python3 {probe}; \
         {nft} -j list table inet blackbox_freeze); kill $P 2>/dev/null", peer = peer.display(), probe = probe.display());
    let done = nft::tests::in_private_netns(&script, &ruleset(&FreezeRecord::default()));
    let _ = std::fs::remove_dir_all(&dir);
    let Some(done) = done else { return };
    let err = String::from_utf8_lossy(&done.stderr);
    let (before, after) = err.split_once("AFTER").expect("the freeze loaded");
    assert!(before.contains("TCP=OPEN") && before.contains("UDP=OPEN"), "both work without the freeze: {err}");
    assert!(after.contains("TCP=ConnectionRefusedError"), "refused at once, not left to time out: {err}");
    assert!(!after.contains("UDP=OPEN"), "DHCP to an outside address is cut: {err}");
    let out = String::from_utf8_lossy(&done.stdout);
    assert!(covert_in(out.trim()).is_some_and(|count| count >= 1), "the attempt was counted: {out}");
}

/// Live round 1: a freeze ended the person's own SSH session. The kernel had not been
/// tracking connections (no rule asked for it before the freeze), so the session's first
/// packet out after the freeze loaded read as new and was refused with a reset. Proven with a
/// real connection to port 22 from a second namespace, opened BEFORE the freeze loads; the
/// server's write after the freeze must still arrive.
#[test]
fn an_ssh_connection_opened_before_the_freeze_still_gets_its_answers_in_a_private_network_namespace() {
    if Command::new("python3").arg("-c").arg("1").output().map(|o| !o.status.success()).unwrap_or(true) {
        assert!(std::env::var("BLACKBOX_REQUIRE_NETNS").as_deref() != Ok("1"), "python3 is needed for the two ends");
        return;
    }
    let nft = nft::first(nft::NFT_COMMANDS).unwrap_or("nft");
    let dir = std::env::temp_dir().join(format!("bb-freeze-ssh-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (server, client, loaded) = (dir.join("server.py"), dir.join("client.py"), dir.join("loaded"));
    std::fs::write(&server, format!("import socket,os,time\ns=socket.socket(); s.bind(('10.9.0.1', 22)); s.listen()\nc,_=s.accept(); c.recv(10)\n\
        while not os.path.exists('{}'): time.sleep(0.05)\nc.sendall(b'AFTER'); time.sleep(2)\n", loaded.display())).unwrap();
    std::fs::write(&client, "import socket,sys\ns=socket.create_connection(('10.9.0.1', 22), 5); s.sendall(b'hi'); s.settimeout(6)\n\
        try:\n print('GOT=' + s.recv(10).decode(), file=sys.stderr)\nexcept OSError as e:\n print('LOST=' + type(e).__name__, file=sys.stderr)\n").unwrap();
    let script = format!("ip link set lo up; unshare -n sleep 30 & P=$!; sleep 0.3; \
        ip link add v0 type veth peer name v1 netns $P && ip addr add 10.9.0.1/24 dev v0 && ip link set v0 up && \
        nsenter -t $P -n sh -c 'ip link set lo up; ip addr add 10.9.0.2/24 dev v1; ip link set v1 up' && \
        (python3 {server} & sleep 0.5; nsenter -t $P -n python3 {client} & sleep 1; \
         {nft} -f - && touch {loaded}; wait $!); kill $P 2>/dev/null",
        server = server.display(), client = client.display(), loaded = loaded.display());
    let freeze = FreezeRecord::default();   // 10.9.0.2 is kept by nothing: only the SSH rules let it through
    let done = nft::tests::in_private_netns(&script, &ruleset(&freeze));
    let _ = std::fs::remove_dir_all(&dir);
    let Some(done) = done else { return };
    let err = String::from_utf8_lossy(&done.stderr);
    assert!(err.contains("GOT=AFTER"), "the session's answer after the freeze arrived: {err}");
}
