//! One agent's proxy listener: accepts on the agent's own port, decides each request
//! ([`super::decide`]), connects and relays. Threads, like the rest of the helper (the resolver in
//! `dns.rs`): one per connection and direction, bounded by [`Limits::max_open`] per agent — the
//! bound is taken BEFORE a thread starts, so a flood of connections can not start a flood of
//! threads.
//!
//! Every wait is bounded: the whole request head by one deadline, the name lookup, the connect,
//! each write, and the tunnel's quiet time (counted for the connection, not per direction: a
//! download that only receives keeps its tunnel open).
//!
//! Usage::
//!
//! ```text
//! let proxy = Proxy::new(rules, Arc::new(|host: &str| lists.verdict(host).is_some()));
//! let listener = TcpListener::bind(("127.0.0.1", proxy.port()))?;
//! thread::spawn(move || serve_on(proxy, listener));
//! ```

use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{mpsc, Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;

use super::request::{read_head, Kind};
use super::{address_verdict, decide, AgentRules, Refusal};
use crate::waiting::{self, Stream};

/// Refusals kept for the next report (older ones are dropped, and counted).
pub const MAX_EVENTS: usize = 500;
/// How long the listener waits after a failed accept (no descriptor left), so it never spins.
const ACCEPT_PAUSE: Duration = Duration::from_millis(50);
/// How often a quiet tunnel looks at the connection's last activity.
const IDLE_TICK: Duration = Duration::from_secs(5);

/// Every bound one agent's proxy keeps. [`Limits::default`] is what the helper runs with.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Open connections the agent may hold at once.
    pub max_open: usize,
    /// How long a tool has to send its WHOLE request head.
    pub head: Duration,
    /// How long a name lookup may take.
    pub lookup: Duration,
    /// How long a connection to the destination may take.
    pub connect: Duration,
    /// How long one write may block (a peer that stops reading).
    pub write: Duration,
    /// A tunnel with no byte in either direction for this long is closed.
    pub idle: Duration,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits { max_open: 256, head: Duration::from_secs(10), lookup: Duration::from_secs(10), connect: Duration::from_secs(10),
                 write: Duration::from_secs(60), idle: Duration::from_secs(15 * 60) }
    }
}

/// The known-bad check the daemon hands in: a name or an address, as text.
pub type KnownBad = Arc<dyn Fn(&str) -> bool + Send + Sync>;
/// The name lookup (the system resolver; a test hands in its own names).
pub type Resolve = Arc<dyn Fn(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + Sync>;

/// One refused request, reported to the plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EgressEvent {
    pub digest: String,
    pub host: String,
    pub port: u16,
    pub refusal: Refusal,
    pub at: u64,
}

/// One agent's proxy: its rules (replaced when the plan changes), the known-bad check, counts and
/// the refusals not yet reported.
pub struct Proxy {
    rules: RwLock<AgentRules>,
    known_bad: KnownBad,
    resolve: Resolve,
    limits: Limits,
    /// Only the module's tests relay to this machine (their destinations listen on loopback).
    reach_this_machine: bool,
    open: AtomicUsize,
    pub allowed: AtomicU64,
    pub refused: AtomicU64,
    /// Refusals dropped because [`MAX_EVENTS`] were already waiting.
    pub dropped: AtomicU64,
    pending: Mutex<Vec<EgressEvent>>,
}

/// The system resolver.
fn system_resolve(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    Ok((host, port).to_socket_addrs()?.collect())
}

impl Proxy {
    pub fn new(rules: AgentRules, known_bad: KnownBad) -> Arc<Proxy> {
        Proxy::build(rules, known_bad, Arc::new(system_resolve), Limits::default(), false)
    }

    fn build(rules: AgentRules, known_bad: KnownBad, resolve: Resolve, limits: Limits, reach_this_machine: bool) -> Arc<Proxy> {
        Arc::new(Proxy { rules: RwLock::new(rules), known_bad, resolve, limits, reach_this_machine, open: AtomicUsize::new(0),
                         allowed: AtomicU64::new(0), refused: AtomicU64::new(0), dropped: AtomicU64::new(0),
                         pending: Mutex::new(Vec::new()) })
    }

    /// A proxy for the module's tests: their own names, bounds, and destinations on loopback.
    #[cfg(test)]
    pub(crate) fn for_tests(rules: AgentRules, known_bad: KnownBad, resolve: Resolve, limits: Limits, reach_this_machine: bool) -> Arc<Proxy> {
        Proxy::build(rules, known_bad, resolve, limits, reach_this_machine)
    }

    /// The places in use (the module's tests wait on it).
    #[cfg(test)]
    pub(super) fn open_now(&self) -> usize {
        self.open.load(Relaxed)
    }

    /// The agent's port.
    pub fn port(&self) -> u16 {
        self.rules.read().map(|rules| rules.port).unwrap_or(0)
    }

    /// New rules for the same agent (a changed allow-list), taking effect for the next request.
    pub fn set_rules(&self, rules: AgentRules) {
        if let Ok(mut current) = self.rules.write() {
            *current = rules;
        }
    }

    /// The refusals since the last call.
    pub fn drain(&self) -> Vec<EgressEvent> {
        self.pending.lock().map(|mut pending| std::mem::take(&mut *pending)).unwrap_or_default()
    }

    fn refuse(&self, client: &mut Stream, host: &str, port: u16, refusal: Refusal) {
        self.refused.fetch_add(1, Relaxed);
        let digest = self.rules.read().map(|rules| rules.digest.clone()).unwrap_or_default();
        let at = SystemTime::now().duration_since(UNIX_EPOCH).map(|since| since.as_secs()).unwrap_or(0);
        if let Ok(mut pending) = self.pending.lock() {
            if pending.len() < MAX_EVENTS {
                pending.push(EgressEvent { digest, host: host.into(), port, refusal, at });
            } else {
                self.dropped.fetch_add(1, Relaxed);
            }
        }
        let body = format!("Blackbox refused {host}:{port}: {}.\n", refusal.words());
        let answer = format!("HTTP/1.1 {}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\
                              X-Blackbox-Refusal: {}\r\n\r\n{body}", refusal.status(), body.len(), refusal.words());
        let _ = client.write_all(answer.as_bytes());   // the tool may already be gone: nothing to tell it then
    }
}

/// Holds one of the agent's open-connection places; gives it back when the connection ends,
/// whichever way it ends — and, shared (``Arc<Slot>``) with a name lookup still running, only once
/// that lookup's thread has ended too (BB-042: a lookup that outlives its bound keeps its place, so
/// a resolver that hangs can not grow threads past the limit).
struct Slot(Arc<Proxy>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Relaxed);
    }
}

/// Accepts on *listener* until it fails. A connection over the agent's limit, or one no thread can
/// be started for, is refused right here — the listener never waits on a client and never panics.
pub fn serve_on(proxy: Arc<Proxy>, listener: TcpListener) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    loop {
        let Ok((client, _)) = waiting::accept(&listener) else {
            // a client that hung up while queued, or no descriptor left: pause, never spin
            thread::sleep(ACCEPT_PAUSE);
            continue;
        };
        if !is_this_machine(&client) {
            continue;   // a listener held on every address (BB-047) answers no other machine: dropped unanswered
        }
        let Ok(mut client) = Stream::new(client) else { continue };
        client.write_wait(Some(Duration::ZERO));   // a busy answer fits the socket buffer: never block the listener
        if proxy.open.fetch_add(1, Relaxed) >= proxy.limits.max_open {
            proxy.open.fetch_sub(1, Relaxed);
            proxy.refuse(&mut client, "-", 0, Refusal::Busy);
            continue;
        }
        let slot = Slot(Arc::clone(&proxy));
        let mut spare = client.clone();
        if thread::Builder::new().name("egress".into()).spawn(move || handle(slot, client)).is_err() {
            proxy.refuse(&mut spare, "-", 0, Refusal::Busy);   // the slot went back with the closure
        }
    }
}

fn handle(slot: Slot, mut client: Stream) {
    let place = Arc::new(slot);
    let proxy = &*place.0;
    client.write_wait(Some(proxy.limits.write));
    let head = match read_head(&mut client, Instant::now() + proxy.limits.head) {
        Ok(Some(head)) => head,
        _ => return proxy.refuse(&mut client, "-", 0, Refusal::BadRequest),
    };
    if head.kind == Kind::Check {
        let _ = client.write_all(super::check::ANSWER);
        return;
    }
    let rules = match proxy.rules.read() { Ok(rules) => rules.clone(), Err(_) => return };
    if let Err(refusal) = decide(&rules, proxy.known_bad.as_ref(), &head.host, head.port) {
        return proxy.refuse(&mut client, &head.host, head.port, refusal);
    }
    let upstream = match connect(&place, &rules, &head.host, head.port).and_then(|upstream| Stream::new(upstream).map_err(|_| Refusal::Unreachable)) {
        Ok(upstream) => upstream,
        Err(refusal) => return proxy.refuse(&mut client, &head.host, head.port, refusal),
    };
    proxy.allowed.fetch_add(1, Relaxed);
    let opening: &[u8] = if head.kind == Kind::Connect { b"HTTP/1.1 200 Connection established\r\n\r\n" } else { &[] };
    let first = if head.kind == Kind::Connect { head.rest } else { [head.raw, head.rest].concat() };
    if client.write_all(opening).is_err() {
        return;
    }
    relay(client, upstream, first, proxy.limits);
}

/// The addresses *host* resolves to, within the lookup bound. WHY a thread: the system resolver
/// has no timeout of its own; a lookup that outlives the bound finishes alone and is dropped —
/// holding the connection's *place* until it does.
fn lookup(place: &Arc<Slot>, host: &str, port: u16) -> Result<Vec<SocketAddr>, Refusal> {
    let proxy = &*place.0;
    let (answer, answered) = mpsc::channel();
    let (resolve, name, held) = (Arc::clone(&proxy.resolve), host.to_string(), Arc::clone(place));
    thread::Builder::new().name("egress-lookup".into()).spawn(move || {
        let _ = answer.send(resolve(&name, port));
        drop(held);
    }).map_err(|_| Refusal::Busy)?;
    match answered.recv_timeout(proxy.limits.lookup) {
        Ok(Ok(addresses)) => Ok(addresses),
        _ => Err(Refusal::Unreachable),
    }
}

/// A connection to *host*:*port* at an address the rules allow ([`address_verdict`]) that is not
/// known-bad, and not this machine once connected.
fn connect(place: &Arc<Slot>, rules: &AgentRules, host: &str, port: u16) -> Result<TcpStream, Refusal> {
    let proxy = &*place.0;
    let mut refusal = Refusal::Unreachable;
    for address in lookup(place, host, port)? {
        let ip = address.ip();
        let verdict = if proxy.reach_this_machine && ip.is_loopback() { Ok(()) } else { address_verdict(rules, host, ip) };
        if let Err(why) = verdict {
            refusal = why;
            continue;
        }
        if (proxy.known_bad)(&ip.to_string()) {
            refusal = Refusal::KnownBad;
            continue;
        }
        let Ok(stream) = TcpStream::connect_timeout(&address, proxy.limits.connect) else { continue };
        if !proxy.reach_this_machine && is_this_machine(&stream) {
            refusal = Refusal::ThisMachine;
            continue;
        }
        return Ok(stream);
    }
    Err(refusal)
}

/// A connection to or from one of this machine's own addresses (any interface): the kernel gives it
/// the same address at both ends. WHY this test and not a list of the machine's addresses: it needs no
/// system call, and it holds for an address added after the list was read.
pub fn is_this_machine(stream: &TcpStream) -> bool {
    let local = stream.local_addr().ok().map(|address| address.ip());
    local.is_some() && local == stream.peer_addr().ok().map(|address| address.ip())
}

/// Milliseconds since *start*: the connection's last activity, shared by both directions.
fn since(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Copies both ways until either side closes, a write stalls past [`Limits::write`], or the
/// connection carries no byte either way for [`Limits::idle`]; *first* (bytes the tool already
/// sent) goes to the destination first.
fn relay(mut client: Stream, mut upstream: Stream, first: Vec<u8>, limits: Limits) {
    let tick = IDLE_TICK.min(limits.idle);
    for stream in [&mut client, &mut upstream] {
        stream.read_wait(Some(tick));
        stream.write_wait(Some(limits.write));
    }
    let (client_back, upstream_back) = (client.clone(), upstream.clone());
    let start = Instant::now();
    let last = Arc::new(AtomicU64::new(0));
    let last_up = Arc::clone(&last);
    let up = thread::Builder::new().name("egress-up".into()).spawn(move || {
        if upstream.write_all(&first).is_ok() {
            copy(client_back, &mut upstream, start, &last_up, limits.idle);
        }
        let _ = upstream.shutdown(Shutdown::Write);
    });
    copy(upstream_back, &mut client, start, &last, limits.idle);
    let _ = client.shutdown(Shutdown::Both);
    if let Ok(up) = up {
        let _ = up.join();
    }
}

/// [`relay`] for the module's tests.
#[cfg(test)]
pub(super) fn relay_for_tests(client: TcpStream, upstream: TcpStream, first: &[u8], limits: Limits) {
    relay(Stream::new(client).unwrap(), Stream::new(upstream).unwrap(), first.to_vec(), limits);
}

/// One direction. A read that times out is a tick: the copy ends only when the CONNECTION (both
/// directions, *last*) has been quiet for *idle*.
fn copy(mut from: Stream, to: &mut Stream, start: Instant, last: &AtomicU64, idle: Duration) {
    let mut buffer = [0u8; 16 * 1024];
    loop {
        match from.read(&mut buffer) {
            Ok(0) => return,
            Ok(read) => {
                last.store(since(start), Relaxed);
                if to.write_all(&buffer[..read]).is_err() {
                    let _ = from.shutdown(Shutdown::Both);   // the other direction ends too
                    return;
                }
            }
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => {
                if Duration::from_millis(since(start).saturating_sub(last.load(Relaxed))) >= idle {
                    let _ = from.shutdown(Shutdown::Both);
                    let _ = to.shutdown(Shutdown::Both);
                    return;
                }
            }
            Err(_) => return,
        }
    }
}
