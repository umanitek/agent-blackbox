//! Who is approved, and what trips an automatic freeze — pure decisions over what was seen.
//!
//! A session is judged by its certificate's authority when it has one, else by its key; a login by
//! any method other than a key (password, keyboard-interactive, GSSAPI, host-based…) is never
//! approved — sshd logged how it came in, and it was not through Blackbox's files (review round 3,
//! E2: a Kerberos login was "could not tell" and so never ended at strict nor a freeze trigger). A
//! session sshd logged no method for is "could not tell" (None): ended only while frozen, never a
//! freeze trigger (no logs must not cut off everyone). Failed logins are not judged here
//! at all — they never freeze (scanners would freeze every machine); the plugin counts and blocks.
//!
//! Automatic-freeze triggers (maximum level only, [`trigger`]): an unapproved live session, a NEW
//! unapproved `authorized_keys` line, sshd's files changed by someone else, sshd listening on a
//! port the plan does not know.

use std::collections::BTreeSet;
use std::net::IpAddr;

use serde_json::Value;

use super::keys::{AuthorizedKey, Inventory};
use super::plan::{AccessPlan, Approved};

pub const UNAPPROVED_SESSION: &str = "unapproved_session";
pub const PASSWORD_LOGIN: &str = "password_login";
pub const UNAPPROVED_KEY: &str = "unapproved_key";
pub const CONFIG_CHANGED: &str = "sshd_config_changed";
pub const UNKNOWN_PORT: &str = "sshd_unknown_port";
/// The one method a session is judged by its key for; any other method named is unapproved.
pub const PUBLICKEY: &str = "publickey";
/// The port sshd is expected on (the plan names no other yet).
pub const SSH_PORT: u16 = 22;

/// One live SSH session, as the remote watch reported it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SessionSeen {
    pub id: String,
    pub pid: u32,
    pub started: u64,
    pub user: String,
    pub remote_ip: String,
    /// The connection's ports (0 when not known).
    pub remote_port: u16,
    pub local_port: u16,
    pub method: String,
    pub fingerprint: String,
    pub ca_fingerprint: String,
}

impl SessionSeen {
    /// Its fields in an event (`daemon::access::event`).
    pub fn fields(&self) -> [(&str, &str); 4] {
        [("user", &self.user), ("remote_ip", &self.remote_ip), ("method", &self.method), ("fingerprint", &self.fingerprint)]
    }
}

/// The SSH sessions of a remote-watch snapshot (`{"sessions": [...]}`).
pub fn sessions_of(snapshot: &Value) -> Vec<SessionSeen> {
    let text = |item: &Value, key: &str| item[key].as_str().unwrap_or("").to_string();
    snapshot["sessions"].as_array().into_iter().flatten()
        .filter(|item| matches!(item["how"].as_str(), Some("ssh") | Some("tailscale-ssh")))
        .map(|item| SessionSeen { id: text(item, "id"), pid: item["pid"].as_u64().unwrap_or(0) as u32, started: item["started"].as_u64().unwrap_or(0),
                                  user: text(item, "user"), remote_ip: text(item, "remote_ip"), method: text(item, "method"),
                                  remote_port: item["remote_port"].as_u64().unwrap_or(0) as u16, local_port: item["local_port"].as_u64().unwrap_or(0) as u16,
                                  fingerprint: text(item, "fingerprint"), ca_fingerprint: text(item, "ca_fingerprint") })
        .collect()
}

fn from(entry: &Approved, address: &str) -> bool {
    if entry.sources.is_empty() {
        return true;
    }
    let Ok(ip) = address.parse::<IpAddr>() else { return false };
    entry.sources.iter().any(|source| contains(source, ip))
}

/// Whether the network or address *source* holds *ip*.
pub fn contains(source: &str, ip: IpAddr) -> bool {
    let (address, bits) = source.split_once('/').map_or((source, None), |(a, b)| (a, b.parse::<u32>().ok()));
    match (address.parse::<IpAddr>(), ip) {
        (Ok(IpAddr::V4(net)), IpAddr::V4(ip)) => {
            let bits = bits.unwrap_or(32).min(32);
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
            u32::from(net) & mask == u32::from(ip) & mask
        }
        (Ok(IpAddr::V6(net)), IpAddr::V6(ip)) => {
            let bits = bits.unwrap_or(128).min(128);
            let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
            u128::from(net) & mask == u128::from(ip) & mask
        }
        _ => false,
    }
}

fn approves(plan: &AccessPlan, now: u64, fingerprint: &str, authority: bool, user: &str, address: &str) -> bool {
    !plan.revoked.iter().any(|fp| fp == fingerprint)
        && plan.approved.iter().any(|e| e.alive(now) && e.scoped() && e.is_authority() == authority && e.fingerprint == fingerprint
                                       && e.lets_in(user) && from(e, address))
}

/// Some(true/false) when the session can be judged, None when sshd logged no key for it.
pub fn session_approved(plan: &AccessPlan, session: &SessionSeen, now: u64) -> Option<bool> {
    if !session.method.is_empty() && session.method != PUBLICKEY {
        return Some(false);
    }
    if !session.ca_fingerprint.is_empty() {
        return Some(approves(plan, now, &session.ca_fingerprint, true, &session.user, &session.remote_ip)
                    && !plan.revoked.iter().any(|fp| fp == &session.fingerprint));
    }
    (!session.fingerprint.is_empty()).then(|| approves(plan, now, &session.fingerprint, false, &session.user, &session.remote_ip))
}

/// The keys in the accounts' files that are not approved for their account.
pub fn unapproved_keys<'a>(plan: &AccessPlan, inventory: &'a Inventory, now: u64) -> Vec<&'a AuthorizedKey> {
    inventory.keys.iter().filter(|key| !approves(plan, now, &key.fingerprint, key.cert_authority, &key.user, "")).collect()
}

/// `user fingerprint` of each key (what "a NEW line" is compared by).
pub fn key_ids(keys: &[&AuthorizedKey]) -> BTreeSet<String> {
    keys.iter().map(|key| format!("{} {}", key.user, key.fingerprint)).collect()
}

/// What was seen this cycle, for [`trigger`].
#[derive(Debug, Clone, Default)]
pub struct Seen {
    pub maximum: bool,
    /// The methods of the live sessions judged unapproved.
    pub unapproved_methods: Vec<String>,
    pub new_unapproved_keys: usize,
    pub control_changed: bool,
    pub ports: Option<Vec<u16>>,
}

/// What trips an automatic freeze now (None: nothing, or the level is not maximum).
pub fn trigger(seen: &Seen) -> Option<&'static str> {
    if !seen.maximum {
        return None;
    }
    if seen.unapproved_methods.iter().any(|m| m == "password" || m == "keyboard-interactive") {
        return Some(PASSWORD_LOGIN);
    }
    if !seen.unapproved_methods.is_empty() {
        return Some(UNAPPROVED_SESSION);
    }
    if seen.new_unapproved_keys > 0 {
        return Some(UNAPPROVED_KEY);
    }
    if seen.control_changed {
        return Some(CONFIG_CHANGED);
    }
    seen.ports.as_ref().filter(|ports| ports.iter().any(|port| *port != SSH_PORT)).map(|_| UNKNOWN_PORT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const KEY: &str = "SHA256:K+saOvCuCHNdu2ozdsc/Uf3iorV0y8+y5TXImCSp4YQ";
    const CA: &str = "SHA256:NQHDJuCxt9icvkF7hlMInR0fq9kTgwqVINS9BPmo1LE";

    fn plan() -> AccessPlan {
        AccessPlan { level: "maximum".into(), approved: vec![
            Approved { fingerprint: KEY.into(), kind: "key".into(), users: vec!["ops".into()], sources: vec!["10.0.0.0/8".into()], ..Default::default() },
            Approved { fingerprint: CA.into(), kind: "authority".into(), ..Default::default() }], ..Default::default() }
    }

    fn session(method: &str, fingerprint: &str, ca: &str, user: &str, ip: &str) -> SessionSeen {
        SessionSeen { method: method.into(), fingerprint: fingerprint.into(), ca_fingerprint: ca.into(), user: user.into(), remote_ip: ip.into(), ..Default::default() }
    }

    #[test]
    fn sessions_are_judged_by_key_authority_user_and_source_and_never_by_password() {
        let plan = plan();
        assert_eq!(session_approved(&plan, &session("publickey", KEY, "", "ops", "10.1.2.3"), 1), Some(true));
        assert_eq!(session_approved(&plan, &session("publickey", KEY, "", "ops", "192.0.2.1"), 1), Some(false), "outside its sources");
        assert_eq!(session_approved(&plan, &session("publickey", KEY, "", "root", "10.1.2.3"), 1), Some(false), "not its account");
        assert_eq!(session_approved(&plan, &session("publickey", "SHA256:x", CA, "anyone", "192.0.2.1"), 1), Some(true));
        assert_eq!(session_approved(&plan, &session("password", "", "", "ops", "10.1.2.3"), 1), Some(false));
        assert_eq!(session_approved(&plan, &session("", "", "", "ops", "10.1.2.3"), 1), None, "could not tell");
    }

    /// Review round 3 (E2): a Kerberos or host-based login never read Blackbox's files; it is
    /// unapproved (ended at strict, a trigger at maximum), not "could not tell".
    #[test]
    fn a_login_by_gssapi_or_host_based_is_unapproved_not_could_not_tell() {
        for method in ["gssapi-with-mic", "gssapi-keyex", "hostbased", "none"] {
            assert_eq!(session_approved(&plan(), &session(method, "", "", "ops", "10.1.2.3"), 1), Some(false), "{method}");
        }
        assert_eq!(trigger(&Seen { maximum: true, unapproved_methods: vec!["gssapi-with-mic".into()], ..Default::default() }), Some(UNAPPROVED_SESSION));
    }

    #[test]
    fn only_maximum_freezes_and_failed_logins_are_never_a_trigger() {
        let mut seen = Seen { unapproved_methods: vec!["publickey".into()], ..Default::default() };
        assert_eq!(trigger(&seen), None, "strict never freezes");
        seen.maximum = true;
        assert_eq!(trigger(&seen), Some(UNAPPROVED_SESSION));
        assert_eq!(trigger(&Seen { maximum: true, unapproved_methods: vec!["password".into()], ..Default::default() }), Some(PASSWORD_LOGIN));
        assert_eq!(trigger(&Seen { maximum: true, new_unapproved_keys: 1, ..Default::default() }), Some(UNAPPROVED_KEY));
        assert_eq!(trigger(&Seen { maximum: true, control_changed: true, ..Default::default() }), Some(CONFIG_CHANGED));
        assert_eq!(trigger(&Seen { maximum: true, ports: Some(vec![22, 2222]), ..Default::default() }), Some(UNKNOWN_PORT));
        assert_eq!(trigger(&Seen { maximum: true, ports: Some(vec![22]), ..Default::default() }), None);
    }

    #[test]
    fn the_snapshot_s_ssh_sessions_are_read() {
        let snapshot = json!({"sessions": [{"id": "ssh-9-1.2.3.4-5", "how": "ssh", "pid": 9, "started": 5, "user": "ops",
                                            "remote_ip": "1.2.3.4", "method": "publickey", "fingerprint": KEY},
                                           {"id": "vnc", "how": "screen-sharing", "pid": 3}]});
        let found = sessions_of(&snapshot);
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].pid, found[0].fingerprint.as_str()), (9, KEY));
        assert!(contains("fd00::/8", "fd00::1".parse().unwrap()) && !contains("10.0.0.0/8", "11.0.0.1".parse().unwrap()));
    }
}
