//! The organisation pinned by root (review round 3, E3/D1/D3/K1): only its key's signed statement
//! sets its rules, the person's plan can not drop, lower or forge them, and its freeze orders are
//! bound to this machine, a command and an expiry.

use ed25519_dalek::{Signer, SigningKey};

use super::*;
use crate::ssh_access::FreezeRecord;

/// The key from the seed bytes 0..32 (its public half), and another one.
const KEY: &str = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8";
const CA: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHwp/mxeZyfcH//aRReihS1OV2FGaeE6ivPOxvP4nLqr";
const CA_FP: &str = "SHA256:NQHDJuCxt9icvkF7hlMInR0fq9kTgwqVINS9BPmo1LE";
const ID: &str = "00112233445566778899aabbccddeeff";

fn signer(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&std::array::from_fn(|i| i as u8 + seed))
}

fn sign(message: &[u8]) -> String {
    hex::encode(signer(0).sign(message).to_bytes())
}

fn anchor() -> Anchor {
    Anchor { public_key: KEY.into(), machine_id: "m-1".into() }
}

fn statement(machine: &str, issued_at: u64, level: &str, local: bool) -> String {
    serde_json::json!({"machine_id": machine, "issued_at": issued_at, "name": "Org", "level": level,
                       "approved": [{"fingerprint": CA_FP, "kind": "authority", "public_key": CA, "users": ["deploy"]}],
                       "revoked": ["SHA256:revokedbytheorg"], "local_entries_allowed": local,
                       "auto": {"level": "full", "keep_reachable": ["203.0.113.5", "evil.example"]}}).to_string()
}

fn part(text: &str) -> OrganisationPart {
    OrganisationPart { statement: text.into(), signature_hex: sign(&[STATEMENT_PREFIX, text.as_bytes()].concat()) }
}

fn person() -> AccessPlan {
    AccessPlan { level: "flag".into(), revoked: vec!["SHA256:mine".into()],
                 approved: vec![Approved { fingerprint: "SHA256:local".into(), kind: "key".into(), origin: "local".into(), ..Default::default() },
                                Approved { fingerprint: "SHA256:forged".into(), kind: "key".into(), origin: "organisation".into(), ..Default::default() }],
                 ..Default::default() }
}

#[test]
fn the_organisation_s_statement_sets_its_rules_and_the_person_s_plan_can_not_lower_or_forge_them() {
    let mut held = None;
    let (statement, error) = settle(&anchor(), &part(&statement("m-1", 10, "strict", false)), &mut held);
    assert_eq!(error, None);
    let plan = merged(&person(), statement.as_ref());
    assert_eq!(plan.level, "strict", "the higher level wins");
    let fingerprints: Vec<&str> = plan.approved.iter().map(|entry| entry.fingerprint.as_str()).collect();
    assert_eq!(fingerprints, [CA_FP], "an entry claiming to be the organisation's comes only from the statement; local ones only when allowed");
    assert!(plan.revoked.contains(&"SHA256:mine".to_string()) && plan.revoked.contains(&"SHA256:revokedbytheorg".to_string()));
    let auto = merged_auto(&AutoFreeze::default(), &anchor(), statement.as_ref());
    assert_eq!((auto.level.as_str(), auto.release_public_key.as_str()), ("full", KEY));
    assert_eq!(auto.keep_reachable, ["203.0.113.5"], "a name is never resolved by root");
    let (kept, _) = settle(&anchor(), &OrganisationPart::default(), &mut held);
    assert_eq!(kept, statement, "a plan that carries none keeps the one held");
    let unverified = merged(&person(), None);
    assert!(unverified.approved.iter().all(|entry| entry.origin != "organisation"), "nothing unverified counts as the organisation's");
}

#[test]
fn a_statement_not_signed_for_this_machine_or_older_than_the_one_held_is_not_taken() {
    let mut held = None;
    settle(&anchor(), &part(&statement("m-1", 10, "maximum", false)), &mut held);
    let other_key = OrganisationPart { signature_hex: hex::encode(signer(1).sign(&[STATEMENT_PREFIX, statement("m-1", 20, "flag", true).as_bytes()].concat()).to_bytes()),
                                       statement: statement("m-1", 20, "flag", true) };
    for (asked, why) in [(other_key, "not signed by the pinned key"), (part(&statement("m-2", 20, "flag", true)), "for another machine"),
                         (part(&statement("m-1", 5, "flag", true)), "older than the one held")] {
        let (statement, error) = settle(&anchor(), &asked, &mut held);
        assert!(error.is_some(), "{why}");
        assert_eq!(statement.map(|s| s.level), Some(Some("maximum".into())), "the held one stays: {why}");
    }
}

fn order(level: &str, expires_at: u64) -> FreezeRequest {
    let mut request = FreezeRequest { freeze_id: ID.into(), level: level.into(), by: "organisation".into(), command_id: "cmd-7".into(),
                                      order_expires_at: expires_at, auto_release_seconds: 3600, release_public_key: "ff".repeat(32), ..Default::default() };
    request.order_signature = sign(&order_message("m-1", &request));
    request
}

#[test]
fn an_organisation_freeze_needs_its_order_for_this_machine_and_holds_the_pinned_key() {
    let keep = vec!["203.0.113.5".to_string()];
    let record = FreezeRecord::from_request(&order("full", 500), 100, Some(&anchor()), &keep).expect("a valid order");
    assert_eq!((record.release_public_key.as_str(), record.auto_release_at), (KEY, 3700), "the anchor key, never the plan's");
    assert_eq!(record.keep_reachable, keep);
    assert!(FreezeRecord::from_request(&order("full", 500), 500, Some(&anchor()), &keep).is_none(), "an expired order");
    let unsigned = FreezeRequest { order_signature: String::new(), ..order("full", 500) };
    assert!(FreezeRecord::from_request(&unsigned, 100, Some(&anchor()), &keep).is_none(), "no order: refused on a pinned machine");
    let elsewhere = Anchor { machine_id: "m-2".into(), ..anchor() };
    assert!(FreezeRecord::from_request(&order("full", 500), 100, Some(&elsewhere), &keep).is_none(), "an order for another machine");
    let lowered = FreezeRequest { level: "trusted".into(), ..order("full", 500) };
    assert!(FreezeRecord::from_request(&lowered, 100, Some(&anchor()), &keep).is_none(), "the level is part of the order");
}

#[test]
fn a_held_trusted_freeze_is_raised_to_the_organisation_s_full_one() {
    let mut held = FreezeRecord { freeze_id: "11".repeat(16), level: "trusted".into(), by: "local".into(), since: 5, ..Default::default() };
    let ordered = FreezeRecord::from_request(&order("full", 500), 100, Some(&anchor()), &[]).unwrap();
    assert!(held.upgrade(&ordered));
    assert_eq!((held.level.as_str(), held.by.as_str(), held.freeze_id.as_str(), held.since), ("full", "organisation", "11".repeat(16).as_str(), 5));
    assert!(!held.upgrade(&ordered), "a full freeze is never replaced");
}

#[test]
fn root_pins_unpins_and_shows_the_organisation() {
    let dir = std::env::temp_dir().join(format!("bb-org-anchor-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let path = dir.join(ANCHOR_FILE);
    let args = |list: &[&str]| list.iter().map(|text| text.to_string()).collect::<Vec<_>>();
    assert!(subcommand_at(&args(&["install"]), &path).is_none());
    assert!(subcommand_at(&args(&["organisation", "pin", "NOTHEX", "m-1"]), &path).unwrap().is_err());
    assert!(subcommand_at(&args(&["organisation", "pin", KEY, "bad id!"]), &path).unwrap().is_err());
    subcommand_at(&args(&["organisation", "pin", KEY, "m-1"]), &path).unwrap().unwrap();
    assert_eq!(Anchor::load(&path), Some(anchor()));
    assert!(subcommand_at(&args(&["organisation", "show"]), &path).unwrap().unwrap().contains("m-1"));
    subcommand_at(&args(&["organisation", "unpin"]), &path).unwrap().unwrap();
    assert_eq!(Anchor::load(&path), None);
    let _ = std::fs::remove_dir_all(&dir);
}
