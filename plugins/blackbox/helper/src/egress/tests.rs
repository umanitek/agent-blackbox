//! The egress proxy's contracts (DEC-142, LOOP-001): what is refused before anything resolves,
//! what a tool is told, and — with real sockets — that a tunnel to this machine is refused
//! whatever address names it, and that an allowed tunnel relays both ways.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use super::serve::{serve_on, Limits, Proxy};
use super::*;

fn rules(allow: &[&str]) -> AgentRules {
    AgentRules { digest: "0123456789ab".into(), port: 0, allow: allow.iter().map(|host| host.to_string()).collect(), ..AgentRules::default() }
}

fn bad(host: &str) -> bool {
    host == "evil.test" || host.ends_with(".evil.test") || host == "203.0.113.66"
}

#[test]
fn a_port_no_agent_has_refuses_everything() {
    let none = AgentRules::unassigned(47_801);
    for host in ["registry.npmjs.org", "github.com", "8.8.8.8"] {
        assert_eq!(decide(&none, &bad, host, 443), Err(Refusal::Unassigned), "{host}");
    }
    let planned: AgentRules = serde_json::from_str(r#"{"digest": "codex", "port": 47801, "allow": [], "unassigned": true}"#).unwrap();
    assert!(!planned.unassigned, "a plan can never mark rules unassigned (or lift it)");
}

#[test]
fn everything_but_known_bad_without_an_allow_list() {
    let open = rules(&[]);
    assert_eq!(decide(&open, &bad, "registry.npmjs.org", 443), Ok(()));
    assert_eq!(decide(&open, &bad, "cdn.evil.test", 443), Err(Refusal::KnownBad));
    assert_eq!(decide(&open, &bad, "203.0.113.66", 443), Err(Refusal::KnownBad));
}

#[test]
fn an_allow_list_lets_only_its_hosts_and_their_sub_domains_through() {
    let listed = rules(&["github.com", "pypi.org."]);
    assert_eq!(decide(&listed, &bad, "api.github.com", 443), Ok(()));
    assert_eq!(decide(&listed, &bad, "pypi.org", 443), Ok(()));
    assert_eq!(decide(&listed, &bad, "notgithub.com", 443), Err(Refusal::NotAllowed));
    assert_eq!(decide(&listed, &bad, "github.com.evil.example", 443), Err(Refusal::NotAllowed));
}

#[test]
fn ssh_goes_only_to_hosts_the_rules_allow() {
    assert_eq!(decide(&rules(&[]), &bad, "github.com", SSH_PORT), Ok(()));
    assert_eq!(decide(&rules(&[]), &bad, "my-server.example", SSH_PORT), Err(Refusal::SshHost));
    assert_eq!(decide(&rules(&["my-server.example"]), &bad, "my-server.example", SSH_PORT), Ok(()));
    assert_eq!(decide(&rules(&["my-server.example"]), &bad, "github.com", SSH_PORT), Err(Refusal::NotAllowed));
}

#[test]
fn this_machine_and_no_ones_addresses_are_never_destinations() {
    for host in ["127.0.0.1", "127.8.8.8", "::1", "0.0.0.0", "169.254.1.1", "fe80::1", "::ffff:127.0.0.1", "224.0.0.1",
                 "255.255.255.255", "localhost", "api.localhost"] {
        assert_eq!(decide(&rules(&[]), &bad, host, 443), Err(Refusal::ThisMachine), "{host}");
    }
}

#[test]
fn cloud_metadata_services_are_refused_even_when_allow_listed() {
    let listed = rules(&["169.254.169.254", "fd00:ec2::254", "100.100.100.200"]);
    for host in ["169.254.169.254", "fd00:ec2::254", "100.100.100.200", "::ffff:100.100.100.200"] {
        assert_eq!(decide(&listed, &bad, host, 80), Err(Refusal::Metadata), "{host}");
        assert_eq!(decide(&rules(&[]), &bad, host, 80), Err(Refusal::Metadata), "{host}");
    }
}

#[test]
fn the_persons_own_networks_are_refused_unless_allow_listed() {
    for host in ["64:ff9b::c0a8:10a", "64:ff9b::a9fe:a9fe", "192.168.1.10", "10.0.0.7", "172.16.4.4", "172.31.255.1", "100.64.0.1", "100.101.102.103", "100.127.255.254",
                 "fd7a:115c:a1e0::1", "fc00::1", "::ffff:10.1.2.3"] {
        let expected = if host == "64:ff9b::a9fe:a9fe" { Err(Refusal::Metadata) } else { Err(Refusal::Private) };   // NAT64 of 169.254.169.254
        assert_eq!(decide(&rules(&[]), &bad, host, 443), expected, "{host}");
        if expected == Err(Refusal::Private) {
            assert_eq!(decide(&rules(&[host]), &bad, host, 443), Ok(()), "{host}");
        }
    }
    for host in ["100.63.255.255", "100.128.0.1", "172.32.0.1", "8.8.8.8", "2606:4700::1"] {   // just outside the ranges
        assert_eq!(decide(&rules(&[]), &bad, host, 443), Ok(()), "{host}");
    }
    let named = AgentRules { allow: vec!["nas.home.arpa".into()], ..rules(&[]) };
    assert_eq!(address_verdict(&named, "nas.home.arpa", "192.168.1.20".parse().unwrap()), Ok(()));
    assert_eq!(address_verdict(&rules(&[]), "public.example", "192.168.1.20".parse().unwrap()), Err(Refusal::Private));
}

#[test]
fn every_refusal_says_why_in_words() {
    for refusal in [Refusal::BadRequest, Refusal::KnownBad, Refusal::NotAllowed, Refusal::SshHost, Refusal::ThisMachine,
                    Refusal::Unreachable, Refusal::Busy] {
        assert!(refusal.words().len() > 20 && refusal.status().len() > 5, "{refusal:?}");
    }
}

/// A proxy for *rules* on a free port, served in the background.
fn running(rules: AgentRules) -> (Arc<Proxy>, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let proxy = Proxy::new(AgentRules { port, ..rules }, Arc::new(bad));
    let serving = Arc::clone(&proxy);
    thread::spawn(move || serve_on(serving, listener));
    (proxy, port)
}

/// A proxy whose names resolve from *names* (name → loopback port), with *limits*, that may relay
/// to loopback only when *reach_loopback*.
fn running_with(names: Vec<(&'static str, SocketAddr)>, limits: Limits, reach_loopback: bool) -> (Arc<Proxy>, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let resolve = Arc::new(move |host: &str, _port: u16| -> io::Result<Vec<SocketAddr>> {
        names.iter().filter(|(name, _)| *name == host).map(|(_, address)| Ok(*address)).collect::<io::Result<Vec<_>>>()
            .and_then(|found| if found.is_empty() { Err(io::ErrorKind::NotFound.into()) } else { Ok(found) })
    });
    let proxy = Proxy::for_tests(AgentRules { port, ..rules(&[]) }, Arc::new(bad), resolve, limits, reach_loopback);
    let serving = Arc::clone(&proxy);
    thread::spawn(move || serve_on(serving, listener));
    (proxy, port)
}

/// Waits (5 s at most) until *done* holds — on the proxy's own state, never a fixed pause.
fn wait_until(done: impl Fn() -> bool) {
    let until = Instant::now() + Duration::from_secs(5);
    while !done() {
        assert!(Instant::now() < until, "the condition never held");
        thread::yield_now();
    }
}

fn short() -> Limits {
    Limits { max_open: 2, head: Duration::from_millis(400), lookup: Duration::from_millis(400), connect: Duration::from_secs(2),
             write: Duration::from_secs(2), idle: Duration::from_millis(600) }
}

#[test]
fn a_name_that_resolves_to_this_machine_is_refused() {
    let service = TcpListener::bind("127.0.0.1:0").unwrap();
    let (proxy, port) = running_with(vec![("loop.example", service.local_addr().unwrap())], short(), false);
    let answer = ask(port, "CONNECT loop.example:443 HTTP/1.1\r\n\r\n");
    assert!(answer.starts_with("HTTP/1.1 403") && answer.contains("never reaches this computer"), "{answer}");
    assert_eq!(proxy.drain()[0].refusal, Refusal::ThisMachine);
}

#[test]
fn the_whole_head_has_one_deadline_a_trickle_does_not_extend_it() {
    let (_proxy, port) = running_with(vec![], short(), false);
    let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let started = Instant::now();
    let mut answer = Vec::new();
    for byte in b"CONNECT example.org:443 HTTP/1.1\r\n" {   // a byte every 100 ms: each read is quick, the head never ends
        if client.write_all(&[*byte]).is_err() {
            break;
        }
        thread::sleep(Duration::from_millis(100));
        if started.elapsed() > Duration::from_secs(2) {
            break;
        }
    }
    let _ = client.read_to_end(&mut answer);
    assert!(String::from_utf8_lossy(&answer).starts_with("HTTP/1.1 400"), "{}", String::from_utf8_lossy(&answer));
    assert!(started.elapsed() < Duration::from_secs(2), "the deadline was not kept: {:?}", started.elapsed());
}

#[test]
fn a_name_lookup_that_hangs_is_given_up() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hang = Arc::new(|_: &str, _: u16| -> io::Result<Vec<SocketAddr>> {
        thread::sleep(Duration::from_secs(30));
        Ok(vec![])
    });
    let proxy = Proxy::for_tests(AgentRules { port, ..rules(&[]) }, Arc::new(bad), hang, short(), false);
    thread::spawn(move || serve_on(proxy, listener));
    let started = Instant::now();
    assert!(ask(port, "CONNECT slow.example:443 HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 502"));
    assert!(started.elapsed() < Duration::from_secs(3), "{:?}", started.elapsed());
}

#[test]
fn connections_over_the_limit_are_refused_busy_before_any_thread_waits() {
    let (proxy, port) = running_with(vec![], short(), false);
    let holders: Vec<TcpStream> = (0..2).map(|_| TcpStream::connect(("127.0.0.1", port)).unwrap()).collect();   // each holds a place
    wait_until(|| proxy.open_now() == 2);
    let answer = ask(port, "CONNECT example.org:443 HTTP/1.1\r\n\r\n");
    assert!(answer.starts_with("HTTP/1.1 503"), "{answer}");
    drop(holders);
    wait_until(|| proxy.open_now() == 0);   // the holders hung up: their places come back
    assert!(!ask(port, "CONNECT evil.test:443 HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 503"));
}

#[test]
fn plain_http_is_forwarded_end_to_end() {
    let site = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = site.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = site.accept().unwrap();
        let mut got = [0u8; 512];
        let read = stream.read(&mut got).unwrap();
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi").unwrap();
        String::from_utf8_lossy(&got[..read]).to_string()
    });
    let (_proxy, port) = running_with(vec![("site.example", address)], short(), true);
    let answer = ask(port, &format!("GET http://site.example:{}/page HTTP/1.1\r\nHost: site.example\r\n\r\n", address.port()));
    assert!(answer.starts_with("HTTP/1.1 200 OK") && answer.ends_with("hi"), "{answer}");
    assert!(server.join().unwrap().starts_with(&format!("GET http://site.example:{}/page HTTP/1.1", address.port())));
}

fn ask(port: u16, head: &str) -> String {
    let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
    client.write_all(head.as_bytes()).unwrap();
    let mut answer = String::new();
    let _ = client.read_to_string(&mut answer);
    answer
}

#[test]
fn a_refused_tunnel_answers_403_with_the_reason_and_is_reported() {
    let (proxy, port) = running(rules(&[]));
    let answer = ask(port, "CONNECT evil.test:443 HTTP/1.1\r\n\r\n");
    assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
    assert!(answer.contains("Blackbox refused evil.test:443: the destination is on Blackbox's threat lists."), "{answer}");
    let events = proxy.drain();
    assert_eq!((events.len(), events[0].refusal, events[0].digest.as_str()), (1, Refusal::KnownBad, "0123456789ab"));
    assert!(proxy.drain().is_empty());
}

/// This machine's own address on a network interface (not loopback), if it has one: a UDP
/// "connect" only picks the route, it sends nothing.
fn own_lan_address() -> Option<IpAddr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    socket.local_addr().ok().map(|address| address.ip()).filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
}

#[test]
#[ignore = "listens on this Mac's network address (the macOS firewall asks the person, LES-120): run in the test VM with --include-ignored"]
fn a_tunnel_to_this_machines_own_network_address_is_refused_once_connected() {
    let Some(own) = own_lan_address() else { return };   // a machine with no network interface: nothing to name
    let service = TcpListener::bind((own, 0)).unwrap();   // a service on this machine, reachable at its LAN address
    let target = service.local_addr().unwrap().port();
    thread::spawn(move || { for _ in service.incoming() {} });
    // allow-listed, so the private-network refusal passes it and the after-connect check must refuse it
    let (_proxy, port) = running(rules(&[own.to_string().as_str()]));
    let answer = ask(port, &format!("CONNECT {own}:{target} HTTP/1.1\r\n\r\n"));
    assert!(answer.starts_with("HTTP/1.1 403") && answer.contains("never reaches this computer"), "{answer}");
}

#[test]
fn a_head_the_proxy_does_not_serve_is_refused_as_a_bad_request() {
    let (_proxy, port) = running(rules(&[]));
    assert!(ask(port, "GET https://example.org/ HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 400"));
}

#[test]
fn an_allowed_tunnel_relays_both_ways() {
    // relay() itself, over real sockets (the proxy refuses loopback destinations, so this calls it directly)
    let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_address = upstream_listener.local_addr().unwrap();
    let echo = thread::spawn(move || {
        let (mut stream, _) = upstream_listener.accept().unwrap();
        let mut got = [0u8; 5];
        stream.read_exact(&mut got).unwrap();
        stream.write_all(&[got.as_slice(), b"-back"].concat()).unwrap();
    });
    let client_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut tool = TcpStream::connect(client_listener.local_addr().unwrap()).unwrap();
    let (proxy_side, _) = client_listener.accept().unwrap();
    let upstream = TcpStream::connect(upstream_address).unwrap();
    let relaying = thread::spawn(move || super::serve::relay_for_tests(proxy_side, upstream, b"he", short()));
    tool.write_all(b"llo").unwrap();
    let mut answer = [0u8; 10];
    tool.read_exact(&mut answer).unwrap();
    assert_eq!(&answer, b"hello-back");
    echo.join().unwrap();
    drop(tool);
    relaying.join().unwrap();
}

#[test]
fn a_tunnel_busy_in_one_direction_is_not_idle_and_a_quiet_one_closes() {
    // the destination sends a byte every 200 ms for 1.4 s while the tool sends nothing: with a
    // 600 ms idle bound counted per direction the tool's side would have closed the tunnel
    let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_address = upstream_listener.local_addr().unwrap();
    thread::spawn(move || {
        let (mut stream, _) = upstream_listener.accept().unwrap();
        for _ in 0..7 {
            if stream.write_all(b".").is_err() {
                return;
            }
            thread::sleep(Duration::from_millis(200));
        }
        thread::sleep(Duration::from_secs(10));   // then silence: the tunnel must close on its own
    });
    let client_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut tool = TcpStream::connect(client_listener.local_addr().unwrap()).unwrap();
    let (proxy_side, _) = client_listener.accept().unwrap();
    let upstream = TcpStream::connect(upstream_address).unwrap();
    thread::spawn(move || super::serve::relay_for_tests(proxy_side, upstream, b"", short()));
    tool.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let started = Instant::now();
    let mut got = Vec::new();
    let _ = tool.read_to_end(&mut got);
    assert_eq!(got, b".......");
    assert!(started.elapsed() < Duration::from_secs(4), "a quiet tunnel stayed open: {:?}", started.elapsed());
}

#[test]
fn a_tool_that_stops_reading_does_not_hold_its_tunnel_open() {
    // The destination sends without end; the tool never reads. Once the socket buffers are full,
    // the relay's write blocks — and must give up after the write bound, not wait for the idle one.
    let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_address = upstream_listener.local_addr().unwrap();
    thread::spawn(move || {
        let (mut stream, _) = upstream_listener.accept().unwrap();
        let block = [b'x'; 64 * 1024];
        while stream.write_all(&block).is_ok() {}
    });
    let client_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let _tool = TcpStream::connect(client_listener.local_addr().unwrap()).unwrap();   // held, never read
    let (proxy_side, _) = client_listener.accept().unwrap();
    let upstream = TcpStream::connect(upstream_address).unwrap();
    let limits = Limits { write: Duration::from_millis(300), idle: Duration::from_secs(60), ..short() };
    let (done, finished) = std::sync::mpsc::channel();
    thread::spawn(move || {
        super::serve::relay_for_tests(proxy_side, upstream, b"", limits);
        let _ = done.send(());
    });
    assert!(finished.recv_timeout(Duration::from_secs(10)).is_ok(), "the relay kept writing to a tool that stopped reading");
}

#[test]
fn a_hung_lookup_keeps_its_connection_place() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let in_flight = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&in_flight);
    let hang = Arc::new(move |_: &str, _: u16| -> io::Result<Vec<SocketAddr>> {
        counted.fetch_add(1, Ordering::SeqCst);
        thread::sleep(Duration::from_secs(5));
        Ok(vec![])
    });
    let limits = Limits { max_open: 1, lookup: Duration::from_millis(50), ..short() };
    let proxy = Proxy::for_tests(AgentRules { port, ..rules(&[]) }, Arc::new(bad), hang, limits, false);
    thread::spawn(move || serve_on(proxy, listener));
    for _ in 0..8 {
        let answer = ask(port, "CONNECT slow.example:443 HTTP/1.1\r\n\r\n");
        assert!(answer.starts_with("HTTP/1.1 502") || answer.starts_with("HTTP/1.1 503"), "{answer}");
    }
    let n = in_flight.load(Ordering::SeqCst);
    assert!(n <= 1, "max_open is 1 but {n} lookup threads are still running");
}
