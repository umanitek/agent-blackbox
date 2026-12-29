//! A local stand-in for the plugin's HTTP server, for the link's tests: it records every request it
//! is sent and answers each from a rule the test gives.
//!
//! Usage:
//! ```text
//! let server = StandIn::start(|seen| if seen.path == "/a" { Answer::status(404) } else { Answer::signed_plan(&KEY, seen, b"{}") });
//! link.plan_from(&server.base, "/a", "", TIMEOUT);
//! assert_eq!(server.paths(), ["/a", "/b"]);
//! ```

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

/// One request the stand-in was sent.
#[derive(Debug, Clone)]
pub struct Seen {
    pub method: String,
    /// The path without its query.
    pub path: String,
    /// The query (without `?`), "" when none.
    pub query: String,
    /// Header names in lower case.
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

impl Seen {
    /// The value of query parameter *name*.
    pub fn param(&self, name: &str) -> Option<String> {
        self.query.split('&').find_map(|pair| pair.strip_prefix(name)?.strip_prefix('=')).map(str::to_string)
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(&name.to_ascii_lowercase()).map(String::as_str)
    }
}

/// What the stand-in answers one request with.
pub struct Answer {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Answer {
    /// An empty answer with *status*.
    pub fn status(status: u16) -> Answer {
        Answer { status, headers: Vec::new(), body: Vec::new() }
    }

    /// A 200 with *body*, signed under *key* for the nonce *seen* carried, as the plugin signs a plan.
    pub fn signed_plan(key: &[u8], seen: &Seen, body: &[u8]) -> Answer {
        let nonce = seen.param("nonce").unwrap_or_default();
        let signature = super::sign(key, &[nonce.as_bytes(), b"\n", body]);
        Answer { status: 200, headers: vec![(super::SIGNATURE_HEADER.into(), signature)], body: body.to_vec() }
    }

    /// A 200 with a JSON *body* and no signature.
    pub fn json(body: &str) -> Answer {
        Answer { status: 200, headers: Vec::new(), body: body.as_bytes().to_vec() }
    }
}

/// A running stand-in: its base URL and what it was sent.
pub struct StandIn {
    pub base: String,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl StandIn {
    /// Starts a stand-in on a free loopback port answering each request with *answer*. Its thread
    /// lives until the test process ends (it only ever waits on its own listener).
    pub fn start(answer: impl Fn(&Seen) -> Answer + Send + 'static) -> StandIn {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&seen);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let Some(request) = read_request(&mut stream) else { continue };
                let reply = answer(&request);
                record.lock().unwrap().push(request);
                let mut head = format!("HTTP/1.1 {} X\r\nconnection: close\r\ncontent-length: {}\r\n", reply.status, reply.body.len());
                for (name, value) in &reply.headers {
                    head.push_str(&format!("{name}: {value}\r\n"));
                }
                let _ = stream.write_all(head.as_bytes()).and_then(|_| stream.write_all(b"\r\n")).and_then(|_| stream.write_all(&reply.body));
            }
        });
        StandIn { base, seen }
    }

    /// Every request so far, in order.
    pub fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    /// The path of every request so far, in order.
    pub fn paths(&self) -> Vec<String> {
        self.seen().into_iter().map(|seen| seen.path).collect()
    }
}

fn read_request(stream: &mut std::net::TcpStream) -> Option<Seen> {
    let mut reader = BufReader::new(stream.try_clone().ok()?);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let mut words = line.split_whitespace();
    let (method, target) = (words.next()?.to_string(), words.next()?.to_string());
    let (path, query) = target.split_once('?').map(|(p, q)| (p.to_string(), q.to_string())).unwrap_or((target, String::new()));
    let mut headers = HashMap::new();
    loop {
        let mut header = String::new();
        reader.read_line(&mut header).ok()?;
        let header = header.trim_end();
        if header.is_empty() {
            break;
        }
        if let Some((name, value)) = header.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    let length = headers.get("content-length").and_then(|v| v.parse::<usize>().ok()).unwrap_or(0);
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body).ok()?;
    Some(Seen { method, path, query, headers, body })
}
