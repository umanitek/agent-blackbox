//! The freeze the helper alone holds (in its root state file, never the person's), and what lifts
//! it. The plugin only ASKS; a request is checked here.
//!
//! * a freeze is started by a valid request, or by an automatic trigger at maximum level; one
//!   already held is never replaced;
//! * a `trusted` freeze lifts for any release request (the person's own);
//! * a `full` one lifts only for its release key's v2 release (an ed25519 signature bound to the
//!   machine, the freeze, the command and an expiry: [`super::organisation::release_message`]), or
//!   the release code whose hash ([`release_code_hash`]: the organisation's rule) it holds — never
//!   for `local`. The v1 release (a signature over the freeze id alone, valid forever and for any
//!   machine) is retired (review round 3, E3/D3);
//! * where an organisation is pinned, a freeze `by: organisation` needs its signed order, and a
//!   held `trusted` freeze is raised to `full` by one ([`FreezeRecord::upgrade`], K1);
//! * an automatic release time lifts it when due.

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::organisation::{order_valid, release_valid, Anchor};
use super::plan::{AutoFreeze, FreezeRequest, UnfreezeRequest};

pub const RELEASE_CODE_PREFIX: &[u8] = b"blackbox-release:";
pub const LEVELS: &[&str] = &["trusted", "full"];
pub const BY: &[&str] = &["local", "organisation", "auto"];
const MAX_TEXT: usize = 200;
const MAX_REACHABLE: usize = 32;

/// The freeze held now (stored in the helper's state; the release material never leaves it).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FreezeRecord {
    pub freeze_id: String,
    pub level: String,
    pub by: String,
    pub reason: String,
    pub trigger: String,
    pub since: u64,
    pub auto_release_at: u64,
    pub organisation: String,
    pub release_code_hash: String,
    pub release_public_key: String,
    /// Addresses and networks that stay reachable (already checked by `platform::source`).
    pub keep_reachable: Vec<String>,
}

fn text(value: &str) -> String {
    value.chars().filter(|c| (' '..='~').contains(c)).take(MAX_TEXT).collect()
}

fn hex64(value: &str) -> bool {
    value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

fn reachable(list: &[String]) -> Vec<String> {
    list.iter().filter_map(|item| crate::platform::source(item)).take(MAX_REACHABLE).collect()
}

/// The hash a release code is checked by: SHA-256 hex of `blackbox-release:` and the code with
/// only ASCII letters and digits kept, upper-cased (the organisation's server hashes the same way).
pub fn release_code_hash(code: &str) -> String {
    let kept: String = code.chars().filter(char::is_ascii_alphanumeric).map(|c| c.to_ascii_uppercase()).collect();
    let mut hash = Sha256::new();
    hash.update(RELEASE_CODE_PREFIX);
    hash.update(kept.as_bytes());
    hex::encode(hash.finalize())
}

/// Whether *signature_hex* is *public_key_hex*'s ed25519 signature (strict) over *message*.
pub fn signed_by(public_key_hex: &str, message: &[u8], signature_hex: &str) -> bool {
    let (Ok(key), Ok(signature)) = (hex::decode(public_key_hex), hex::decode(signature_hex)) else { return false };
    let (Ok(key), Ok(signature)) = (<[u8; 32]>::try_from(key.as_slice()), <[u8; 64]>::try_from(signature.as_slice())) else { return false };
    let Ok(key) = VerifyingKey::from_bytes(&key) else { return false };
    key.verify_strict(message, &Signature::from_bytes(&signature)).is_ok()
}

impl FreezeRecord {
    /// A freeze from the plugin's *request* at *now* on a machine pinned to *anchor* (None: none);
    /// None when it is malformed, a full freeze that nothing could lift, or — pinned — a request
    /// `by: organisation` without the organisation's valid order (then the order's level, code,
    /// release time and the anchor key are what it holds, the statement's *keep* what stays reachable).
    pub fn from_request(request: &FreezeRequest, now: u64, anchor: Option<&Anchor>, keep: &[String]) -> Option<FreezeRecord> {
        if let (Some(anchor), "organisation") = (anchor, request.by.as_str()) {
            if !order_valid(anchor, request, now) {
                return None;
            }
            let ordered = FreezeRequest { release_public_key: anchor.public_key.clone(), keep_reachable: keep.to_vec(),
                                          auto_release_at: if request.auto_release_seconds > 0 { (now + request.auto_release_seconds) as f64 } else { 0.0 },
                                          ..request.clone() };
            return FreezeRecord::from_request(&ordered, now, None, keep);
        }
        let id_ok = request.freeze_id.len() == 32 && request.freeze_id.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase());
        let code = if hex64(&request.release_code_hash) { request.release_code_hash.clone() } else { String::new() };
        let key = if hex64(&request.release_public_key) { request.release_public_key.clone() } else { String::new() };
        if !id_ok || !LEVELS.contains(&request.level.as_str()) || !BY.contains(&request.by.as_str())
            || (request.level == "full" && code.is_empty() && key.is_empty()) {
            return None;
        }
        let release_at = if request.auto_release_at > now as f64 { request.auto_release_at as u64 } else { 0 };
        Some(FreezeRecord { freeze_id: request.freeze_id.clone(), level: request.level.clone(), by: request.by.clone(),
                            reason: text(&request.reason), trigger: String::new(), since: now, auto_release_at: release_at,
                            organisation: text(&request.organisation), release_code_hash: code, release_public_key: key,
                            keep_reachable: reachable(&request.keep_reachable) })
    }

    /// An automatic freeze for *trigger* under *auto*'s rules; *who* names what tripped it (the sessions,
    /// "" when nothing names it), kept in the reason because the freeze ends those sessions; *id* is a
    /// fresh 128-bit hex id.
    pub fn automatic(auto: &AutoFreeze, trigger: &str, who: &str, id: String, now: u64) -> FreezeRecord {
        let key = if hex64(&auto.release_public_key) { auto.release_public_key.clone() } else { String::new() };
        let code = if hex64(&auto.release_code_hash) { auto.release_code_hash.clone() } else { String::new() };
        // A full freeze nothing could lift is never made: with no release key it is trusted.
        let level = if auto.level == "full" && !key.is_empty() { "full" } else { "trusted" };
        let what = trigger.replace('_', " ");
        let reason = if who.is_empty() { format!("automatic: {what}") } else { format!("automatic: {what}: {who}") };
        FreezeRecord { freeze_id: id, level: level.into(), by: "auto".into(), reason: text(&reason),
                       trigger: trigger.into(), since: now, organisation: text(&auto.organisation), release_public_key: key, release_code_hash: code,
                       keep_reachable: reachable(&auto.keep_reachable), ..Default::default() }
    }

    /// Raises a held trusted freeze to the full freeze *record* asks (an organisation's valid order,
    /// K1): the freeze id and start are kept; true when it changed.
    pub fn upgrade(&mut self, record: &FreezeRecord) -> bool {
        if self.level != "trusted" || record.level != "full" {
            return false;
        }
        *self = FreezeRecord { freeze_id: self.freeze_id.clone(), since: self.since, trigger: self.trigger.clone(), ..record.clone() };
        true
    }

    /// Whether *request* lifts this freeze at *now*, on a machine pinned to *machine* (its id; None:
    /// not pinned, then the release names its machine itself): Ok(by) when it does, Err(why) when not.
    pub fn release(&self, request: &UnfreezeRequest, now: u64, machine: Option<&str>) -> Result<String, String> {
        if request.freeze_id != self.freeze_id {
            return Err("the request names another freeze".into());
        }
        if self.level == "trusted" {
            return Ok(request.by.clone());
        }
        let lifted = match request.by.as_str() {
            "organisation" => !self.release_public_key.is_empty()
                && release_valid(&self.release_public_key, machine.unwrap_or(&request.machine_id), &self.freeze_id, request, now),
            "code" => !self.release_code_hash.is_empty() && !request.release_code.is_empty()
                && constant_eq(&release_code_hash(&request.release_code), &self.release_code_hash),
            _ => false,
        };
        if lifted { Ok(request.by.clone()) } else { Err(format!("a {} release does not lift this full freeze", text(&request.by))) }
    }

    /// Whether its automatic release time has come.
    pub fn due(&self, now: u64) -> bool {
        self.auto_release_at != 0 && now >= self.auto_release_at
    }

    /// The report's shape (never the release material).
    pub fn report(&self, in_effect: bool, supported: bool, error: Option<String>) -> Value {
        json!({"frozen": true, "freeze_id": self.freeze_id, "level": self.level, "by": self.by, "reason": self.reason,
               "trigger": self.trigger, "since": self.since, "auto_release_at": self.auto_release_at,
               "organisation": self.organisation, "in_effect": in_effect, "applied": in_effect, "supported": supported, "error": error})
    }
}

fn constant_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh_access::organisation::release_message;
    use ed25519_dalek::{Signer, SigningKey};

    /// The organisation's vector: sha256(b"blackbox-release:K7QX2M9PWD4R8TZH").
    const CODE_HASH: &str = "d9f8aa9eaaebb07433ccdaa9eb4ebda7896de24ca291c82826f1668c1088cd35";
    /// The ed25519 key from the seed bytes 0..32.
    const KEY: &str = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8";
    const ID: &str = "00112233445566778899aabbccddeeff";

    fn sign(message: &[u8]) -> String {
        let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
        hex::encode(SigningKey::from_bytes(&seed).sign(message).to_bytes())
    }

    fn request(level: &str, code: &str, key: &str) -> FreezeRequest {
        FreezeRequest { freeze_id: ID.into(), level: level.into(), by: "organisation".into(), release_code_hash: code.into(),
                        release_public_key: key.into(), keep_reachable: vec!["203.0.113.5".into(), "nonsense".into()], ..Default::default() }
    }

    fn unfreeze(by: &str, signature: &str, code: &str) -> UnfreezeRequest {
        UnfreezeRequest { request_id: "r".into(), freeze_id: ID.into(), by: by.into(), signature_hex: signature.into(), release_code: code.into(),
                          command_id: "cmd-1".into(), expires_at: 500, machine_id: "m-1".into() }
    }

    fn v2(machine: &str, freeze_id: &str, expires_at: u64) -> String {
        sign(&release_message(machine, freeze_id, "cmd-1", expires_at))
    }

    #[test]
    fn the_release_code_is_hashed_the_organisation_s_way() {
        assert_eq!(release_code_hash("K7QX-2M9P-WD4R-8TZH"), CODE_HASH);
        assert_eq!(release_code_hash("k7qx 2m9p wd4r 8tzh"), CODE_HASH);
    }

    #[test]
    fn a_full_freeze_lifts_only_for_its_signature_or_its_code() {
        let full = FreezeRecord::from_request(&request("full", CODE_HASH, KEY), 10, None, &[]).unwrap();
        assert_eq!(full.keep_reachable, ["203.0.113.5"], "anything else never reaches the firewall");
        assert!(full.release(&unfreeze("local", "", ""), 20, None).is_err());
        assert!(full.release(&unfreeze("code", "", "WRONG"), 20, None).is_err());
        assert!(full.release(&unfreeze("organisation", &v2("m-1", ID, 500).replace('7', "8"), ""), 20, None).is_err());
        assert_eq!(full.release(&unfreeze("code", "", "k7qx-2m9p-wd4r-8tzh"), 20, None), Ok("code".into()));
        assert_eq!(full.release(&unfreeze("organisation", &v2("m-1", ID, 500), ""), 20, None), Ok("organisation".into()));
        let other = UnfreezeRequest { freeze_id: "ff".repeat(16), ..unfreeze("organisation", &v2("m-1", ID, 500), "") };
        assert!(full.release(&other, 20, None).is_err(), "a signature is for one freeze only");
    }

    /// Review round 3 (E3/D3): a release is bound to the machine, the command and an expiry; the
    /// retired v1 release (the freeze id alone) lifts nothing.
    #[test]
    fn a_release_for_another_machine_an_expired_one_or_the_old_format_lifts_nothing() {
        let full = FreezeRecord::from_request(&request("full", "", KEY), 10, None, &[]).unwrap();
        let v1 = sign(&[b"blackbox-release-v1:".as_slice(), ID.as_bytes()].concat());
        assert!(full.release(&unfreeze("organisation", &v1, ""), 20, None).is_err(), "v1 is retired");
        assert!(full.release(&unfreeze("organisation", &v2("m-2", ID, 500), ""), 20, None).is_err(), "made for another machine");
        assert!(full.release(&unfreeze("organisation", &v2("m-1", ID, 500), ""), 500, None).is_err(), "expired");
        assert!(full.release(&unfreeze("organisation", &v2("m-1", ID, 500), ""), 20, Some("m-2")).is_err(),
                "on a pinned machine the release must name the pinned id, whatever the request says");
        assert!(full.release(&unfreeze("organisation", &v2("m-1", ID, 500), ""), 20, Some("m-1")).is_ok());
    }

    #[test]
    fn a_trusted_freeze_lifts_for_the_person_and_a_timer_when_due() {
        let trusted = FreezeRecord::from_request(&FreezeRequest { auto_release_at: 100.0, ..request("trusted", "", "") }, 10, None, &[]).unwrap();
        assert_eq!(trusted.release(&unfreeze("local", "", ""), 20, None), Ok("local".into()));
        assert!(!trusted.due(99) && trusted.due(100));
    }

    #[test]
    fn a_malformed_request_or_a_full_freeze_nothing_could_lift_is_refused() {
        assert!(FreezeRecord::from_request(&request("full", "", ""), 10, None, &[]).is_none());
        assert!(FreezeRecord::from_request(&FreezeRequest { freeze_id: "x".into(), ..request("trusted", "", "") }, 10, None, &[]).is_none());
        assert!(FreezeRecord::from_request(&request("melted", "", ""), 10, None, &[]).is_none());
        let auto = FreezeRecord::automatic(&AutoFreeze { level: "full".into(), ..Default::default() }, "unapproved_key", "", ID.into(), 10);
        assert_eq!(auto.level, "trusted", "an automatic full freeze with no release key would never lift");
    }

    /// Review round 3 (E11): an automatic full freeze cuts the machine off from the organisation's
    /// server, so its standing offline code must lift it.
    #[test]
    fn an_automatic_full_freeze_lifts_for_the_standing_offline_code() {
        let auto = AutoFreeze { level: "full".into(), release_public_key: KEY.into(), release_code_hash: CODE_HASH.into(), ..Default::default() };
        let record = FreezeRecord::automatic(&auto, "unapproved_key", "", ID.into(), 10);
        assert_eq!(record.level, "full");
        assert_eq!(record.release(&unfreeze("code", "", "K7QX-2M9P-WD4R-8TZH"), 20, None), Ok("code".into()));
    }
}
