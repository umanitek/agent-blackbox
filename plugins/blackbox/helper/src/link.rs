//! The helper's ONE link to the Blackbox plugin — authenticated (security finding: the helper must
//! not obey whatever program answers on 127.0.0.1:9700).
//!
//! A per-install key ([`KEY_FILE`], 32 random bytes, root-owned 0600) is created by `blackbox-netd
//! install` and a copy handed to the plugin's own state folder (owner: the person, 0600). Then:
//!
//! * **plans**: every request carries a fresh random `nonce`; the plugin answers with
//!   `X-Blackbox-Signature: hex(HMAC-SHA256(key, nonce + "\n" + body))`. A plan that is unsigned,
//!   signed with another key or for another nonce is REFUSED (and reported as an error) — another
//!   local account that grabbed the port first cannot steer the helper or replay an old plan;
//! * **reports** go out only to a server that proved the key within [`VERIFIED_FOR`], each signed
//!   over its time and a fresh nonce with the body ([`sign_report`], headers
//!   [`HELPER_TIMESTAMP_HEADER`] and [`HELPER_NONCE_HEADER`]) — so a squatter never receives what
//!   the helper sees (sessions, startup items, posture), and a report it did catch can not be
//!   replayed to the plugin later (the plugin refuses an old time or a nonce it saw);
//! * **routes**: callers name the old shield routes; the link asks each one's v1 route first
//!   ([`V1_ROUTES`], a v1 plan request signed with [`sign_plan_request`]) and the old route only
//!   after a v1 404, or an older engine's 403 (an engine from before v1, `link/routes.rs`);
//! * losing the plugin NEVER undoes anything: the caller keeps the last verified plan.
//!
//! No usable key — the file missing ("unkeyed") or there but wrong in any way ("broken",
//! [`load_key`]) — refuses every plan and sends no report: the helper keeps the last plan it
//! verified and the plugin's card asks the person to reinstall it. WHY (external review,
//! 2026-11-28): a missing key used to mean "legacy", accepting unsigned plans from whatever answered
//! on the plugin's port; every published helper writes its key at install (since 2026-11-21).
//! Contract: helper/PLAN.md.

use std::path::Path;
use std::time::{Duration, Instant};

use hmac::{Hmac, Mac};
use serde::de::DeserializeOwned;
use serde_json::Value;
use sha2::Sha256;

/// The key file in the helper's root-owned folder.
pub const KEY_FILE: &str = "plan.key";
/// The plugin (loopback only).
pub const PLUGIN: &str = "http://127.0.0.1:9700";
/// What became of a report ([`Link::send_to`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Posted {
    /// The plugin took it (a 2xx answer).
    Taken,
    /// The plugin answered with this status instead.
    Answered(u16),
    /// Nobody proven answered, or the helper's proof was refused (401, 403).
    NotDelivered,
}

impl Posted {
    fn of(status: u16) -> Posted {
        if (200..300).contains(&status) { Posted::Taken } else { Posted::Answered(status) }
    }
}

/// How long a verified plan exchange lets reports go to that server.
pub const VERIFIED_FOR: Duration = Duration::from_secs(120);
pub const SIGNATURE_HEADER: &str = "X-Blackbox-Signature";
pub const HELPER_SIGNATURE_HEADER: &str = "X-Blackbox-Helper-Signature";
/// The report's time (unix seconds, decimal ASCII) and nonce (32 lower-case hex), both signed.
pub const HELPER_TIMESTAMP_HEADER: &str = "X-Blackbox-Helper-Timestamp";
pub const HELPER_NONCE_HEADER: &str = "X-Blackbox-Helper-Nonce";
/// The first line of a report's signed material: names the form, so a plan signature
/// (`nonce + "\n" + body`) can never pass for a report's.
pub const REPORT_SIGNING_CONTEXT: &[u8] = b"blackbox-helper-report-v2\n";
pub const KEY_BYTES: usize = 32;
/// The first line of a v1 plan request's signed material (engine-sdk §14.2.5): names the form, so
/// neither a plan answer's nor a report's signature can pass for a request's.
pub const PLAN_REQUEST_SIGNING_CONTEXT: &[u8] = b"blackbox-helper-plan-request-v1\n";

/// Each old shield route the helper calls, with the v1 route that answers it (engine-sdk §14.2); the engine's
/// contract test reads this table, so the two never drift.
pub const V1_ROUTES: &[(&str, &str)] = &[
    ("/api/shields/network-shield/api/enforcement", "/api/v1/helper/plans/network"),
    ("/api/shields/file-shield/api/watch-plan", "/api/v1/helper/plans/files"),
    ("/api/shields/network-shield/api/system-plan", "/api/v1/helper/plans/system"),
    ("/api/shields/network-shield/api/enforcer-report", "/api/v1/helper/reports/network"),
    ("/api/shields/file-shield/api/file-report", "/api/v1/helper/reports/files"),
    ("/api/shields/network-shield/api/system-report", "/api/v1/helper/reports/system"),
    ("/api/shields/network-shield/api/incident-collection", "/api/v1/helper/reports/incident"),
];

mod routes;
pub use routes::V1_RETRY_AFTER;
use routes::Routes;

type HmacSha256 = Hmac<Sha256>;

/// HMAC-SHA256 of *parts* (concatenated) under *key*, as lower-case hex.
pub fn sign(key: &[u8], parts: &[&[u8]]) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC takes any key length");
    for part in parts {
        mac.update(part);
    }
    hex::encode(mac.finalize().into_bytes())
}

/// A report's signature: hex(HMAC-SHA256(key, "blackbox-helper-report-v2\n" + ts + "\n" + nonce +
/// "\n" + body)), *ts* in decimal ASCII and *nonce* as sent in [`HELPER_NONCE_HEADER`].
pub fn sign_report(key: &[u8], ts: u64, nonce: &str, body: &[u8]) -> String {
    sign(key, &[REPORT_SIGNING_CONTEXT, ts.to_string().as_bytes(), b"\n", nonce.as_bytes(), b"\n", body])
}

/// A v1 plan request's signature: hex(HMAC-SHA256(key, "blackbox-helper-plan-request-v1\n" + method +
/// "\n" + path + "\n" + ts + "\n" + nonce)), *path* without its query, *ts* in decimal ASCII and
/// *nonce* the one the request's `nonce=` carries (the plan answer is signed for it too).
pub fn sign_plan_request(key: &[u8], method: &str, path: &str, ts: u64, nonce: &str) -> String {
    let ts = ts.to_string();
    sign(key, &[PLAN_REQUEST_SIGNING_CONTEXT, method.as_bytes(), b"\n", path.as_bytes(), b"\n", ts.as_bytes(), b"\n", nonce.as_bytes()])
}

/// Whether *signature* is the HMAC of nonce + "\n" + body under *key* (constant time).
pub fn verify_plan(key: &[u8], nonce: &str, body: &[u8], signature: &str) -> bool {
    let Ok(given) = hex::decode(signature.trim()) else { return false };
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(nonce.as_bytes());
    mac.update(b"\n");
    mac.update(body);
    mac.verify_slice(&given).is_ok()
}

/// A fresh random nonce (hex).
pub fn nonce() -> String {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).expect("the OS random source");
    hex::encode(bytes)
}

/// A new random key (for `install`).
pub fn new_key() -> Vec<u8> {
    let mut bytes = vec![0u8; KEY_BYTES];
    getrandom::getrandom(&mut bytes).expect("the OS random source");
    bytes
}

/// What the key file in the helper's folder is.
#[derive(Debug, PartialEq, Eq)]
pub enum KeyFile {
    /// No file: an install from before keys (2026-11-21), or a key removed — fail closed.
    Missing,
    Key(Vec<u8>),
    /// A file is there but can not be trusted or used (the text says why): fail closed.
    Broken(String),
}

impl KeyFile {
    /// The key, when there is a usable one.
    pub fn usable(self) -> Option<Vec<u8>> {
        match self { KeyFile::Key(key) => Some(key), _ => None }
    }
}

/// Reads the key from *home*. WHY anything but "not found" is [`KeyFile::Broken`] (review finding
/// 2026-11-26): a link, the wrong size, a file other accounts can read or write, or one this
/// account does not own used to read as "no key" — legacy, accepting unsigned plans from whoever
/// answers on the plugin's port.
pub fn load_key(home: &Path) -> KeyFile {
    use std::os::unix::fs::MetadataExt;
    let path = home.join(KEY_FILE);
    let meta = match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return KeyFile::Missing,
        Err(error) => return KeyFile::Broken(format!("the key file can not be read: {error}")),
        Ok(meta) => meta,
    };
    // SAFETY: geteuid has no preconditions and can not fail.
    let me = unsafe { libc::geteuid() };
    let why = if !meta.file_type().is_file() {
        "it is not a plain file"
    } else if meta.len() != KEY_BYTES as u64 {
        "it is not 32 bytes"
    } else if meta.mode() & 0o077 != 0 {
        "other accounts can read or change it"
    } else if meta.uid() != me {
        "it is not owned by the helper's account"
    } else {
        return match crate::safe_read::read_regular(&path, KEY_BYTES as u64) {
            Some(key) if key.len() == KEY_BYTES => KeyFile::Key(key),
            _ => KeyFile::Broken("the key file can not be read".into()),
        };
    };
    KeyFile::Broken(format!("the key file is damaged: {why}"))
}

/// What a plan request came back as.
#[derive(Debug)]
pub enum Fetched<T> {
    /// A plan from the verified plugin (or, legacy, from whoever answered).
    Plan(T),
    /// Nothing usable: keep the last plan. The text says why (shown in reports).
    Refused(String),
}

/// The link: the HTTP client, the key, the plugin's session token and when it last proved the key.
pub struct Link {
    http: reqwest::blocking::Client,
    key: Option<Vec<u8>>,
    broken_key: bool,
    /// No key file at all (refused like a broken one; told apart in [`Link::mode`] and the refusal).
    missing_key: bool,
    token: Option<String>,
    verified_at: Option<Instant>,
    /// The exact bytes of the last plan this link accepted (verified when a key is installed):
    /// what the helper saves to re-apply at its next start ([`Link::take_body`]).
    last_body: Option<Vec<u8>>,
    /// Whether the engine has the v1 routes (asked first; the old ones only after a 404 or an older engine's 403).
    routes: Routes,
}

impl Link {
    /// The link for the helper in *home*. Without a usable key — none ([`KeyFile::Missing`]) or one
    /// that is not usable ([`KeyFile::Broken`]) — every plan is refused (fail closed).
    pub fn new(home: &Path) -> Result<Link, String> {
        let (key, broken_key, missing_key) = match load_key(home) {
            KeyFile::Key(key) => (Some(key), false, false),
            KeyFile::Missing => (None, false, true),
            KeyFile::Broken(_) => (None, true, false),
        };
        let http = reqwest::blocking::Client::builder()
            .redirect(reqwest::redirect::Policy::none())   // a loopback plugin never redirects
            .build().map_err(|error| error.to_string())?;
        Ok(Link { http, key, broken_key, missing_key, token: None, verified_at: None, last_body: None, routes: Routes::default() })
    }

    /// "signed" (a key is installed), "unkeyed" (no key file) or "broken" — for reports and logs.
    pub fn mode(&self) -> &'static str {
        if self.broken_key { "broken" } else if self.missing_key { "unkeyed" } else { "signed" }
    }

    /// GET *path* with *query* (already encoded) plus a fresh nonce; the answer counts only when
    /// its signature verifies. *timeout* bounds the request.
    pub fn plan<T: DeserializeOwned>(&mut self, path: &str, query: &str, timeout: Duration) -> Fetched<T> {
        self.plan_from(PLUGIN, path, query, timeout)
    }

    /// [`Link::plan`] against *base* (tests point it at a local stand-in server). The v1 route for
    /// *path* ([`V1_ROUTES`]) is asked first, its request signed ([`sign_plan_request`]); only an
    /// answer saying the engine has no v1 ([`routes::means_no_v1`]: a 404, or an older gate's 403) sends
    /// the request to *path* itself, as before v1. WHY nothing else falls back: a 401 or 5xx comes
    /// from a server that has v1, or from a squatter.
    pub fn plan_from<T: DeserializeOwned>(&mut self, base: &str, path: &str, query: &str, timeout: Duration) -> Fetched<T> {
        if self.broken_key {
            return Fetched::Refused("the helper's key file is damaged: reinstall the helper".into());
        }
        if self.missing_key {
            return Fetched::Refused("the helper has no key file: reinstall the helper".into());
        }
        if let Some(v1) = self.routes.v1_for(path) {
            match self.fetch_plan(base, v1, query, true, timeout) {
                Some(fetched) => {
                    self.routes.v1_answered();
                    return fetched;
                }
                None => self.routes.v1_missing(),
            }
        }
        self.fetch_plan(base, path, query, false, timeout)
            .unwrap_or_else(|| Fetched::Refused("the plan was refused: HTTP 404".into()))
    }

    /// One plan GET of *path* with a fresh nonce, the request signed when *signed_request*. None when a signed (v1)
    /// request is answered as by an engine without v1 (a 404, or an older engine's 403: `routes::means_no_v1`; the
    /// caller falls back), else what it came back as.
    fn fetch_plan<T: DeserializeOwned>(&mut self, base: &str, path: &str, query: &str, signed_request: bool, timeout: Duration) -> Option<Fetched<T>> {
        let nonce = nonce();
        let separator = if query.is_empty() { "" } else { "&" };
        let mut request = self.http.get(format!("{base}{path}?{query}{separator}nonce={nonce}")).timeout(timeout);
        if let (true, Some(key)) = (signed_request, &self.key) {
            let ts = crate::state::now();
            request = request.header(HELPER_SIGNATURE_HEADER, sign_plan_request(key, "GET", path, ts, &nonce))
                .header(HELPER_TIMESTAMP_HEADER, ts.to_string()).header(HELPER_NONCE_HEADER, nonce.as_str());
        }
        let response = match request.send() {
            Ok(response) if response.status().is_success() => response,
            Ok(response) if signed_request && routes::means_no_v1(response.status().as_u16()) => return None,
            Ok(response) => return Some(Fetched::Refused(format!("the plan was refused: HTTP {}", response.status().as_u16()))),
            Err(error) => return Some(Fetched::Refused(format!("the plan could not be read: {error}"))),
        };
        Some(self.accept(response, &nonce))
    }

    /// The plan in *response* to a request that carried *nonce*: taken only when its signature verifies.
    fn accept<T: DeserializeOwned>(&mut self, response: reqwest::blocking::Response, nonce: &str) -> Fetched<T> {
        let signature = response.headers().get(SIGNATURE_HEADER).and_then(|v| v.to_str().ok()).map(str::to_string);
        let Ok(body) = response.bytes() else { return Fetched::Refused("the plan could not be read".into()) };
        if let Some(key) = &self.key {
            match signature {
                Some(signature) if verify_plan(key, nonce, &body, &signature) => self.verified_at = Some(Instant::now()),
                Some(_) => return Fetched::Refused("a plan with a wrong signature was refused (not Blackbox's plugin)".into()),
                None => return Fetched::Refused("an unsigned plan was refused (not Blackbox's plugin, or a plugin too old for this helper)".into()),
            }
        }
        match serde_json::from_slice(&body) {
            Ok(plan) => {
                self.last_body = Some(body.to_vec());
                Fetched::Plan(plan)
            }
            Err(error) => Fetched::Refused(format!("the plan could not be read: {error}")),
        }
    }

    /// The bytes of the last plan accepted, once (None after it was taken).
    pub fn take_body(&mut self) -> Option<Vec<u8>> {
        self.last_body.take()
    }

    /// Whether reports may go out now: only to a server that proved the key recently.
    pub fn may_report(&self) -> bool {
        match (&self.key, self.verified_at) {
            (Some(_), Some(at)) => at.elapsed() <= VERIFIED_FOR,
            _ => false,
        }
    }

    /// POSTs *body* to *path*, signed. True when delivered (or refused on purpose with a status
    /// other than 401/403 — resending would block later reports). The v1 route for *path* is tried
    /// first and carries no session token (the engine proves the helper by its signature, §14.2.1);
    /// only an answer saying the engine has no v1 ([`routes::means_no_v1`]) sends the report to *path*
    /// itself with the token from `/api/session`, as before v1. A 401 is tried once more on the same
    /// route, never on another.
    pub fn post(&mut self, path: &str, body: &Value, timeout: Duration) -> bool {
        self.post_to(PLUGIN, path, body, timeout)
    }

    /// [`Link::post`] against *base* (tests point it at a local stand-in server).
    pub fn post_to(&mut self, base: &str, path: &str, body: &Value, timeout: Duration) -> bool {
        self.send_to(base, path, body, timeout) != Posted::NotDelivered
    }

    /// [`Link::post_to`] for a report whose events are kept until they are taken: what became of it, so an
    /// answer that is an error is never read as "taken".
    pub fn send_to(&mut self, base: &str, path: &str, body: &Value, timeout: Duration) -> Posted {
        if !self.may_report() {
            return Posted::NotDelivered;
        }
        let Ok(raw) = serde_json::to_vec(body) else { return Posted::Answered(400) };
        let mut route = self.routes.v1_for(path);
        let mut attempt = 0;
        while attempt < 2 {
            let mut request = self.http.post(format!("{base}{}", route.unwrap_or(path))).timeout(timeout)
                .header("content-type", "application/json");
            if route.is_none() {
                // WHY the old route still asks /api/session: an engine from before the change token
                // left /api/session (2026-12-13) wants the token on a report; a newer one answers ""
                // and takes the report on its signature.
                if self.token.is_none() || attempt > 0 {
                    self.token = self.http.get(format!("{base}/api/session")).timeout(timeout).send().ok()
                        .and_then(|r| r.json::<Value>().ok()).and_then(|v| v["token"].as_str().map(str::to_string));
                }
                let Some(token) = self.token.clone() else { return Posted::NotDelivered };
                request = request.header("X-Blackbox-Token", token);
            }
            if let Some(key) = &self.key {
                let (ts, nonce) = (crate::state::now(), nonce());
                request = request.header(HELPER_SIGNATURE_HEADER, sign_report(key, ts, &nonce, &raw))
                    .header(HELPER_TIMESTAMP_HEADER, ts.to_string()).header(HELPER_NONCE_HEADER, nonce);
            }
            let status = match request.body(raw.clone()).send() {
                Ok(response) => response.status().as_u16(),
                Err(_) => return Posted::NotDelivered,
            };
            match (status, route) {
                (status, Some(_)) if routes::means_no_v1(status) => {
                    self.routes.v1_missing();
                    (route, attempt) = (None, 0);
                }
                (401 | 403, _) => attempt += 1,
                (_, Some(_)) => {
                    self.routes.v1_answered();
                    return Posted::of(status);
                }
                _ => return Posted::of(status),
            }
        }
        Posted::NotDelivered
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) mod stand_in;
#[cfg(test)]
mod v1_tests;
