//! Tests only: the helper's servers on sockets macOS has really marked as draining (BB-389, see [`crate::waiting`]).

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering::SeqCst};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::egress::{serve::{serve_on, Limits, Proxy}, AgentRules};

const PROC_PIDFDSOCKETINFO: libc::c_int = 3;
/// `struct socket_fdinfo` (sys/proc_info.h): its size, and where `psi.soi_state` is in it.
const SOCKET_FDINFO: usize = 792;
const STATE_AT: usize = 192;
/// The kernel's SS_DRAINING.
const DRAINING: u16 = 0x4000;

/// Lists descriptor *fd* of this process as lsof does, and answers the socket's state.
fn listed(fd: RawFd) -> u16 {
    let mut info = [0u8; SOCKET_FDINFO];
    // SAFETY: the kernel writes at most the size it is given.
    let read = unsafe { libc::proc_pidfdinfo(std::process::id() as i32, fd, PROC_PIDFDSOCKETINFO, info.as_mut_ptr().cast(), SOCKET_FDINFO as i32) };
    if read == SOCKET_FDINFO as i32 { u16::from_ne_bytes([info[STATE_AT], info[STATE_AT + 1]]) } else { 0 }
}

/// Closes copies of *fd* while they are listed until macOS has marked the socket.
fn mark(fd: RawFd) {
    let (copy, stop) = (Arc::new(AtomicI32::new(-1)), Arc::new(AtomicBool::new(false)));
    let listers: Vec<_> = (0..2).map(|_| {
        let (copy, stop) = (copy.clone(), stop.clone());
        std::thread::spawn(move || while !stop.load(SeqCst) { listed(copy.load(SeqCst)); })
    }).collect();
    let until = Instant::now() + Duration::from_secs(20);
    while listed(fd) & DRAINING == 0 && Instant::now() < until {
        // SAFETY: a duplicate made and closed here; a lister only names its number.
        unsafe {
            let duplicate = libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0);
            assert!(duplicate >= 0);
            copy.store(duplicate, SeqCst);
            std::thread::sleep(Duration::from_micros(20));
            libc::close(duplicate);
        }
    }
    stop.store(true, SeqCst);
    listers.into_iter().for_each(|lister| lister.join().unwrap());
    assert!(listed(fd) & DRAINING != 0, "macOS did not mark the socket: this test proves nothing");
}

/// Reads *count* bytes and says whether they are what [`pattern`] gives.
fn receives(stream: &mut TcpStream, count: usize) -> bool {
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut got = vec![0u8; count];
    stream.read_exact(&mut got).is_ok() && got == pattern(count)
}

fn pattern(count: usize) -> Vec<u8> {
    (0..count).map(|at| (at / 251 + at % 251) as u8).collect()
}

/// BB-389: the port of a real agent answered "200 Connection established" and then carried nothing.
#[test]
fn a_marked_agent_port_still_carries_every_byte_both_ways() {
    let destination = TcpListener::bind("127.0.0.1:0").unwrap();
    let there = destination.local_addr().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let (port, fd) = (listener.local_addr().unwrap().port(), listener.as_raw_fd());
    let rules = AgentRules { unassigned: false, ..AgentRules::unassigned(port) };
    let proxy = Proxy::for_tests(rules, Arc::new(|_: &str| false), Arc::new(move |_: &str, _| Ok(vec![there])), Limits::default(), true);
    std::thread::spawn(move || serve_on(proxy, listener));
    mark(fd);
    let mut tool = TcpStream::connect(("127.0.0.1", port)).unwrap();
    std::thread::sleep(Duration::from_millis(100));   // so that the proxy waits for the head, as for any real tool
    tool.write_all(format!("CONNECT site.example:{} HTTP/1.1\r\n\r\n", there.port()).as_bytes()).unwrap();
    let mut answer = [0u8; 39];
    tool.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    tool.read_exact(&mut answer).unwrap();
    assert!(answer.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&answer));
    let (mut far, _) = destination.accept().unwrap();
    std::thread::sleep(Duration::from_millis(100));   // and for the tunnel's first bytes
    let many = 6 * 1024 * 1024;   // more than the sockets hold: the proxy's sends wait too
    let mut sending = far.try_clone().unwrap();
    let sent = std::thread::spawn(move || sending.write_all(&pattern(many)));
    std::thread::sleep(Duration::from_millis(100));
    assert!(receives(&mut tool, many), "from the destination");
    sent.join().unwrap().unwrap();
    tool.write_all(&pattern(1000)).unwrap();
    assert!(receives(&mut far, 1000), "to the destination");
}

/// BB-389: the resolver's log had 1,838 failed reads on a real Mac; each made the next lookup wait up to a second.
#[test]
fn the_resolver_on_marked_sockets_answers_at_once() {
    let resolver = crate::dns::Resolver::new(vec![]);
    let port = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let before = descriptors(port);
    assert!(before.is_empty());
    let serving = resolver.clone();
    std::thread::spawn(move || crate::dns::serve_on(serving, &format!("127.0.0.1:{port}")));
    let until = Instant::now() + Duration::from_secs(5);
    while !resolver.alive.load(SeqCst) && Instant::now() < until {
        std::thread::yield_now();
    }
    let sockets = descriptors(port);
    assert_eq!(sockets.len(), 2, "UDP and TCP");
    sockets.into_iter().for_each(mark);
    std::thread::sleep(Duration::from_secs(2));   // failing reads would have slowed to one a second by now
    let mut slowest = Duration::ZERO;
    for _ in 0..5 {
        let started = Instant::now();
        assert!(crate::dns::self_test(&format!("127.0.0.1:{port}"), Duration::from_secs(3)));
        slowest = slowest.max(started.elapsed());
        std::thread::sleep(Duration::from_millis(300));
    }
    assert!(slowest < Duration::from_millis(250), "{slowest:?}");
}

/// This process's sockets bound to local port *port*.
fn descriptors(port: u16) -> Vec<RawFd> {
    (0..1024).filter(|fd| {
        // SAFETY: the address and its size are this frame's; its port is where IPv6's is too.
        unsafe {
            let mut address: libc::sockaddr_in6 = std::mem::zeroed();
            let mut size = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
            libc::getsockname(*fd, (&mut address as *mut libc::sockaddr_in6).cast(), &mut size) == 0 && u16::from_be(address.sin6_port) == port
        }
    }).collect()
}
