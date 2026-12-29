//! Whether an agent's port really carries data. A port can be held, accept every connection and still pass
//! nothing on (BB-389), so the helper asks each agent's port in turn and logs one that is silent.
//!
//! Usage: `if let Some(news) = checks.pass(&ports, carries_data) { eprintln!("blackbox-netd: {news}") }` on every pass of
//! the loop that holds the ports: one port a pass, one line when a port goes silent and one when it is back.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::Duration;

use crate::waiting::Stream;

/// The head only this check sends, and the proxy's answer. It says nothing about the agent, whoever asks.
pub const REQUEST: &str = "GET /blackbox-port-check HTTP/1.1";
pub const ANSWER: &[u8] = b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";
/// How long the check stays quiet after connecting. WHY: a broken port still passes on what is already there when the
/// proxy reads; only a read that has to wait shows the fault, as a real tool's do.
const QUIET: Duration = Duration::from_millis(60);
const ANSWER_WITHIN: Duration = Duration::from_secs(2);

/// Whether the proxy on *port* reads a request that comes late and answers it. Any answer counts: a proxy whose agent
/// uses every connection it may have says so, and carries data.
pub fn carries_data(port: u16) -> bool {
    let ask = || -> std::io::Result<[u8; 12]> {
        let mut stream = Stream::new(TcpStream::connect_timeout(&SocketAddr::from((Ipv4Addr::LOCALHOST, port)), ANSWER_WITHIN)?)?;
        stream.read_wait(Some(ANSWER_WITHIN));
        stream.write_wait(Some(ANSWER_WITHIN));
        std::thread::sleep(QUIET);
        let _ = stream.write_all(format!("{REQUEST}\r\n\r\n").as_bytes());   // a busy proxy has answered and closed
        let mut answer = [0u8; 12];
        stream.read_exact(&mut answer)?;
        Ok(answer)
    };
    // "HTTP/1.1 400" is what a proxy says whose read failed: not an answer to this request.
    ask().is_ok_and(|answer| answer.starts_with(b"HTTP/") && &answer != b"HTTP/1.1 400")
}

/// Which port is next, and which were silent when last asked.
#[derive(Debug, Default)]
pub struct Checks {
    next: usize,
    silent: BTreeSet<u16>,
}

impl Checks {
    /// Asks the next of *ports* with *carries* and answers what changed, for the log. A port is silent only after
    /// two tries, so one slow answer on a loaded machine says nothing.
    pub fn pass(&mut self, ports: &[u16], carries: impl Fn(u16) -> bool) -> Option<String> {
        self.silent.retain(|port| ports.contains(port));
        let port = *ports.get(self.next % ports.len().max(1))?;
        self.next = self.next.wrapping_add(1);
        if carries(port) || carries(port) {
            return self.silent.remove(&port).then(|| format!("the agent port {port} carries data again"));
        }
        self.silent.insert(port).then(|| format!("the agent port {port} is held but carries no data: its agent has no internet"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::Arc;

    #[test]
    fn a_working_port_carries_and_one_that_only_accepts_does_not() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let proxy = super::super::serve::Proxy::new(super::super::AgentRules::unassigned(port), Arc::new(|_: &str| false));
        let serving = proxy.clone();
        std::thread::spawn(move || super::super::serve::serve_on(serving, listener));
        assert!(carries_data(port));
        assert!(proxy.drain().is_empty(), "the check is no refusal of the agent's");
        let mute = TcpListener::bind("127.0.0.1:0").unwrap();   // accepts in the kernel, answers nothing
        assert!(!carries_data(mute.local_addr().unwrap().port()));
        // What a marked port said before the fix: the proxy's read failed, so it called the request a bad one.
        let failing = TcpListener::bind("127.0.0.1:0").unwrap();
        let broken = failing.local_addr().unwrap().port();
        std::thread::spawn(move || failing.accept().unwrap().0.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n"));
        assert!(!carries_data(broken));
    }

    #[test]
    fn each_port_has_its_turn_and_is_named_once_when_it_changes() {
        let mut checks = Checks::default();
        let ports = [47_800, 47_801];
        let broken = |port| port != 47_801;
        assert_eq!(checks.pass(&ports, broken), None);
        assert!(checks.pass(&ports, broken).unwrap().contains("47801 is held but carries no data"));
        assert_eq!((checks.pass(&ports, broken), checks.pass(&ports, broken)), (None, None), "said once");
        assert_eq!(checks.pass(&ports, |_| true), None);
        assert!(checks.pass(&ports, |_| true).unwrap().contains("47801 carries data again"));
        assert_eq!(checks.pass(&[], |_| false), None);
    }
}
