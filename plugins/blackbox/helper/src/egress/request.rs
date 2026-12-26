//! The first thing an agent's tool sends its proxy: the request head, read just far enough to
//! know where the tool wants to go — `CONNECT host:port` (HTTPS, git over ssh, any TCP) or an
//! absolute-form plain HTTP request (`GET http://host/path`). Anything else is refused.
//!
//! The head is read byte-bounded ([`MAX_HEAD`]) and time-bounded by ONE deadline for the whole
//! head (not per read: a tool sending a byte a second would otherwise hold its connection
//! forever), so a tool that never finishes a head can not hold a connection or memory.

use std::io::{self, Read};
use std::time::{Duration, Instant};

use crate::waiting::Stream;

use super::check;

/// The longest request head read (request line and headers together).
pub const MAX_HEAD: usize = 16 * 1024;
/// The longest host name (DNS's limit).
const MAX_HOST: usize = 253;

/// What the tool asked the proxy for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `CONNECT host:port`: a tunnel; the proxy answers `200` and relays bytes both ways.
    Connect,
    /// `GET http://host[:port]/…`: plain HTTP, forwarded as sent (servers accept the absolute form).
    Forward,
    /// The helper's own question whether this port carries data ([`super::check`]): answered, never sent on.
    Check,
}

/// One request head, read and parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    pub kind: Kind,
    /// Lower case, without brackets for an IPv6 literal.
    pub host: String,
    pub port: u16,
    /// The head's bytes as sent (forwarded unchanged for [`Kind::Forward`]).
    pub raw: Vec<u8>,
    /// Bytes the tool sent after the head, already read (relayed first).
    pub rest: Vec<u8>,
}

/// A stream a head is read from, whose next read can be bounded by the time left.
pub trait HeadSource: Read {
    /// Bounds the next read to *left*.
    fn time_left(&mut self, left: Duration) -> io::Result<()>;
}

impl HeadSource for Stream {
    fn time_left(&mut self, left: Duration) -> io::Result<()> {
        self.read_wait(Some(left));
        Ok(())
    }
}

/// Bytes already in memory (the tests) never wait.
impl HeadSource for &[u8] {
    fn time_left(&mut self, _left: Duration) -> io::Result<()> {
        Ok(())
    }
}

/// Reads one head from *stream* by *deadline*: `Ok(None)` when it is too long, does not end by the
/// deadline or is not a request the proxy serves (the caller refuses it).
pub fn read_head(stream: &mut impl HeadSource, deadline: Instant) -> io::Result<Option<Head>> {
    let mut buffer = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    loop {
        if let Some(end) = find_end(&buffer) {
            let rest = buffer.split_off(end);
            return Ok(parse(&buffer).map(|(kind, host, port)| Head { kind, host, port, raw: buffer, rest }));
        }
        if buffer.len() >= MAX_HEAD {
            return Ok(None);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(None);
        }
        stream.time_left(left)?;
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Ok(None);
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

/// Where the head ends (just past its blank line), if it has.
fn find_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n").map(|at| at + 4)
}

/// The kind, host and port a head's request line names.
pub fn parse(head: &[u8]) -> Option<(Kind, String, u16)> {
    let line = std::str::from_utf8(head.split(|byte| *byte == b'\r').next()?).ok()?;
    if line == check::REQUEST {
        return Some((Kind::Check, String::new(), 0));
    }
    let mut words = line.split(' ');
    let (method, target, version) = (words.next()?, words.next()?, words.next()?);
    if words.next().is_some() || !version.starts_with("HTTP/1.") {
        return None;
    }
    if method == "CONNECT" {
        let (host, port) = host_port(target)?;
        return Some((Kind::Connect, host, port?));
    }
    if !method.bytes().all(|byte| byte.is_ascii_uppercase()) {
        return None;
    }
    let authority = target.strip_prefix("http://")?.split(['/', '?', '#']).next()?;
    let (host, port) = host_port(authority)?;
    Some((Kind::Forward, host, port.unwrap_or(80)))
}

/// `host`, `host:port`, `[v6]` or `[v6]:port`: the host checked and lower-cased, and the port if
/// one was written (`Some(None)` when none was).
fn host_port(text: &str) -> Option<(String, Option<u16>)> {
    let (host, port) = if let Some(inner) = text.strip_prefix('[') {
        let (address, after) = inner.split_once(']')?;
        address.parse::<std::net::Ipv6Addr>().ok()?;
        (address, after.strip_prefix(':'))
    } else {
        match text.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (text, None),
        }
    };
    let port = match port {
        Some(digits) => Some(digits.parse::<u16>().ok().filter(|port| *port != 0)?),
        None => None,
    };
    let host = host.to_ascii_lowercase();
    let name_like = host.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-');
    let fine = !host.is_empty() && host.len() <= MAX_HOST && (name_like || host.parse::<std::net::Ipv6Addr>().is_ok());
    fine.then_some((host, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    fn head(text: &str) -> Option<(Kind, String, u16)> {
        parse(text.as_bytes())
    }

    #[test]
    fn connect_and_forward_heads_name_their_host_and_port() {
        assert_eq!(head("CONNECT GitHub.com:443 HTTP/1.1\r\nHost: github.com\r\n\r\n"), Some((Kind::Connect, "github.com".into(), 443)));
        assert_eq!(head("CONNECT [2606:4700::1]:22 HTTP/1.1\r\n\r\n"), Some((Kind::Connect, "2606:4700::1".into(), 22)));
        assert_eq!(head("GET http://example.org/a?b HTTP/1.1\r\n\r\n"), Some((Kind::Forward, "example.org".into(), 80)));
        assert_eq!(head("POST http://example.org:8080 HTTP/1.0\r\n\r\n"), Some((Kind::Forward, "example.org".into(), 8080)));
    }

    #[test]
    fn anything_else_is_not_served() {
        for text in ["CONNECT github.com HTTP/1.1\r\n\r\n", "CONNECT github.com:0 HTTP/1.1\r\n\r\n", "CONNECT git hub.com:443 HTTP/1.1\r\n\r\n",
                     "GET https://example.org/ HTTP/1.1\r\n\r\n", "GET /relative HTTP/1.1\r\n\r\n", "CONNECT a_b.com:443 HTTP/1.1\r\n\r\n",
                     "CONNECT github.com:443 SPDY/3\r\n\r\n", "get http://example.org/ HTTP/1.1\r\n\r\n", "CONNECT [nothex]:443 HTTP/1.1\r\n\r\n"] {
            assert_eq!(head(text), None, "{text:?}");
        }
    }

    #[test]
    fn a_head_is_read_to_its_blank_line_and_the_bytes_after_it_are_kept() {
        let mut sent: &[u8] = b"CONNECT example.org:443 HTTP/1.1\r\n\r\n\x16\x03\x01";
        let head = read_head(&mut sent, soon()).unwrap().unwrap();
        assert_eq!((head.kind, head.port, head.rest.as_slice()), (Kind::Connect, 443, &b"\x16\x03\x01"[..]));
    }

    #[test]
    fn a_head_too_long_or_never_ended_is_refused() {
        let long = format!("CONNECT example.org:443 HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(MAX_HEAD));
        assert_eq!(read_head(&mut long.as_bytes(), soon()).unwrap(), None);
        assert_eq!(read_head(&mut &b"CONNECT example.org:443 HTTP/1.1\r\n"[..], soon()).unwrap(), None);
    }
}
