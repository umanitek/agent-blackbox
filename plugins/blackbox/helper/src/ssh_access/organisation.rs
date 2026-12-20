//! The organisation a machine belongs to, as root pinned it — and what only that organisation's
//! key can say (review round 3, E3/D1/D3/K1).
//!
//! The person's side (the plugin, and anything running as the person) writes the plan, so a plan
//! can never be the authority for an organisation's rules: it could drop them, lower the level, or
//! name its own release key. Here the authority is the **anchor** root pinned at install
//! (`blackbox-netd organisation pin <public key hex> <machine id>`, [`subcommand`]), kept in the
//! helper's own folder ([`anchor_path`]). With an anchor:
//!
//! * the plan's `organisation` part is the organisation's **statement** of its SSH rules for this
//!   machine, signed by the anchor key over [`STATEMENT_PREFIX`] + the statement's exact JSON text;
//!   it must name this machine and be no older than the one held (no rollback). The last verified
//!   one is kept in root's state ([`Held`]) and used while a plan carries none;
//! * the plan the helper enforces is [`merged`]: the higher level, the union of revocations, the
//!   organisation's entries only from the statement, the person's own entries only when the
//!   statement allows them, the automatic freeze's level and reachable addresses from the statement
//!   and its release key the anchor key;
//! * a freeze `by: organisation` needs the anchor key's **order** ([`order_message`]), bound to this
//!   machine, its command and an expiry, each order acted on once; its release key is the anchor's;
//! * a release `by: organisation` is the v2 release ([`release_message`]), bound to this machine,
//!   the freeze, its command and an expiry. The v1 release (the freeze id alone) is retired.
//!
//! With no anchor nothing changes from before except the release format: the person's plan is the
//! only authority, as it always was on an unmanaged machine.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::freeze::signed_by;
use super::plan::{AccessPlan, Approved, AutoFreeze, FreezeRequest, OrganisationPart, UnfreezeRequest, FLAG, MAXIMUM, STRICT};

pub const STATEMENT_PREFIX: &[u8] = b"blackbox-organisation-v1:";
pub const ORDER_PREFIX: &str = "blackbox-freeze-v1:";
pub const RELEASE_PREFIX: &str = "blackbox-release-v2:";
/// The anchor file's name in the helper's home (root-only, like its state).
pub const ANCHOR_FILE: &str = "organisation.json";
const MAX_STATEMENT: usize = 256 * 1024;
const MAX_ENTRIES: usize = 500;
const MAX_REACHABLE: usize = 32;
const MAX_ANCHOR: u64 = 4096;

/// What root pinned: the organisation's ed25519 key (64 lower hex) and this machine's id there.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Anchor {
    pub public_key: String,
    pub machine_id: String,
}

/// A machine id: `[A-Za-z0-9._-]{1,64}`.
pub fn valid_machine_id(text: &str) -> bool {
    (1..=64).contains(&text.len()) && text.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

fn hex64(text: &str) -> bool {
    text.len() == 64 && text.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

impl Anchor {
    pub fn valid(&self) -> bool {
        hex64(&self.public_key) && valid_machine_id(&self.machine_id)
            && ed25519_dalek::VerifyingKey::from_bytes(&hex::decode(&self.public_key).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()).unwrap_or([0; 32])).is_ok()
    }

    /// The anchor in *path*; None when there is none or it is not valid (then nothing is pinned).
    pub fn load(path: &Path) -> Option<Anchor> {
        let small = std::fs::symlink_metadata(path).ok().is_some_and(|meta| meta.is_file() && meta.len() <= MAX_ANCHOR);
        let text = if small { std::fs::read_to_string(path).ok()? } else { return None };
        serde_json::from_str::<Anchor>(&text).ok().filter(Anchor::valid)
    }
}

/// Where the running helper reads the anchor.
pub fn anchor_path() -> PathBuf {
    Path::new(crate::platform::HOME).join(ANCHOR_FILE)
}

/// The statement as signed (`approved` holds only the organisation's entries).
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct Statement {
    pub machine_id: String,
    pub issued_at: u64,
    pub name: String,
    pub level: Option<String>,
    pub approved: Vec<Approved>,
    pub revoked: Vec<String>,
    pub local_entries_allowed: bool,
    pub auto: StatementAuto,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct StatementAuto {
    pub level: String,
    /// Addresses or networks only (root never resolves a name the person's DNS answers).
    pub keep_reachable: Vec<String>,
    /// The hash of this machine's standing offline release code (E11), "" for none.
    pub release_code_hash: String,
}

/// The statement root holds (its exact text and signature, verified again on each use).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Held {
    pub statement: String,
    pub signature_hex: String,
    pub issued_at: u64,
}

/// The statement *text* signed by *anchor*'s key and naming its machine; Err with why otherwise.
pub fn verified(anchor: &Anchor, text: &str, signature_hex: &str) -> Result<Statement, String> {
    if text.len() > MAX_STATEMENT {
        return Err("the organisation's statement is too large".into());
    }
    if !signed_by(&anchor.public_key, &[STATEMENT_PREFIX, text.as_bytes()].concat(), signature_hex) {
        return Err("the organisation's statement is not signed by the pinned organisation key".into());
    }
    let statement: Statement = serde_json::from_str(text).map_err(|_| "the organisation's statement is not in the expected form".to_string())?;
    if statement.machine_id != anchor.machine_id {
        return Err("the organisation's statement is for another machine".into());
    }
    Ok(statement)
}

/// The statement in force: the plan's *part* when it verifies and is no older than the one held
/// (then it is held), else the one held. The error says why the plan's part was not taken.
pub fn settle(anchor: &Anchor, part: &OrganisationPart, held: &mut Option<Held>) -> (Option<Statement>, Option<String>) {
    let mut error = None;
    if !part.statement.is_empty() && held.as_ref().is_none_or(|kept| kept.statement != part.statement) {
        match verified(anchor, &part.statement, &part.signature_hex) {
            Ok(statement) if held.as_ref().is_some_and(|kept| statement.issued_at < kept.issued_at) =>
                error = Some("the organisation's statement is older than the one held and was not taken".into()),
            Ok(statement) => *held = Some(Held { statement: part.statement.clone(), signature_hex: part.signature_hex.clone(), issued_at: statement.issued_at }),
            Err(why) => error = Some(why),
        }
    }
    let statement = held.as_ref().and_then(|kept| verified(anchor, &kept.statement, &kept.signature_hex).ok());
    (statement, error)
}

fn rank(level: &str) -> u8 {
    match level {
        MAXIMUM => 2,
        STRICT => 1,
        _ => 0,
    }
}

/// The plan enforced on an anchored machine: the person's *plan* under the organisation's
/// *statement* (None: none verified yet — then no entry claiming to be the organisation's counts).
pub fn merged(plan: &AccessPlan, statement: Option<&Statement>) -> AccessPlan {
    let local: Vec<Approved> = plan.approved.iter().filter(|entry| entry.origin != "organisation").cloned().collect();
    let Some(statement) = statement else { return AccessPlan { approved: local, ..plan.clone() } };
    let mut approved: Vec<Approved> = statement.approved.iter().take(MAX_ENTRIES)
        .map(|entry| Approved { origin: "organisation".into(), ..entry.clone() }).collect();
    if statement.local_entries_allowed {
        approved.extend(local);
    }
    let theirs = statement.level.as_deref().filter(|level| [FLAG, STRICT, MAXIMUM].contains(level)).unwrap_or(FLAG);
    let level = if rank(theirs) > rank(&plan.level) { theirs.to_string() } else { plan.level.clone() };
    let mut revoked = plan.revoked.clone();
    revoked.extend(statement.revoked.iter().filter(|fp| !revoked.contains(fp)).cloned().collect::<Vec<_>>());
    AccessPlan { level, approved, revoked, ..plan.clone() }
}

fn addresses(list: &[String]) -> Vec<String> {
    list.iter().filter_map(|item| crate::platform::source(item)).take(MAX_REACHABLE).collect()
}

/// The automatic freeze on an anchored machine: the statement's level and addresses, the anchor key.
pub fn merged_auto(auto: &AutoFreeze, anchor: &Anchor, statement: Option<&Statement>) -> AutoFreeze {
    match statement {
        Some(statement) => AutoFreeze { level: statement.auto.level.clone(), release_public_key: anchor.public_key.clone(),
                                        organisation: statement.name.chars().take(80).collect(), keep_reachable: addresses(&statement.auto.keep_reachable),
                                        release_code_hash: statement.auto.release_code_hash.clone() },
        None => AutoFreeze { release_public_key: anchor.public_key.clone(), ..auto.clone() },
    }
}

/// The bytes an organisation's freeze order is signed over.
pub fn order_message(machine_id: &str, request: &FreezeRequest) -> Vec<u8> {
    let code = if request.release_code_hash.is_empty() { "-" } else { request.release_code_hash.as_str() };
    format!("{ORDER_PREFIX}{machine_id}:{}:{}:{code}:{}:{}", request.command_id, request.level, request.auto_release_seconds, request.order_expires_at).into_bytes()
}

/// Whether *request* carries the anchor key's order for this machine, not yet expired at *now*.
pub fn order_valid(anchor: &Anchor, request: &FreezeRequest, now: u64) -> bool {
    valid_machine_id(&request.command_id) && request.order_expires_at > now
        && signed_by(&anchor.public_key, &order_message(&anchor.machine_id, request), &request.order_signature)
}

/// The bytes a v2 release is signed over.
pub fn release_message(machine_id: &str, freeze_id: &str, command_id: &str, expires_at: u64) -> Vec<u8> {
    format!("{RELEASE_PREFIX}{machine_id}:{freeze_id}:{command_id}:{expires_at}").into_bytes()
}

/// Whether *request* is a v2 release of *freeze_id* by *public_key_hex* for *machine_id*, unexpired at *now*.
pub fn release_valid(public_key_hex: &str, machine_id: &str, freeze_id: &str, request: &UnfreezeRequest, now: u64) -> bool {
    valid_machine_id(machine_id) && valid_machine_id(&request.command_id) && request.expires_at > now
        && signed_by(public_key_hex, &release_message(machine_id, freeze_id, &request.command_id, request.expires_at), &request.signature_hex)
}

/// `organisation pin <key> <machine id>` / `unpin` / `show` against the anchor at *path* (root only:
/// the bin checks the user first). None when *args* is not this subcommand.
pub fn subcommand_at(args: &[String], path: &Path) -> Option<Result<String, String>> {
    if args.first().map(String::as_str) != Some("organisation") {
        return None;
    }
    Some(match &args[1..] {
        [verb, key, machine] if verb == "pin" => {
            let anchor = Anchor { public_key: key.clone(), machine_id: machine.clone() };
            if !anchor.valid() {
                return Some(Err("pin takes the organisation's ed25519 public key (64 lower-case hex) and this machine's id ([A-Za-z0-9._-], at most 64)".into()));
            }
            let text = serde_json::to_string(&anchor).unwrap_or_default();
            path.parent().map_or(Ok(()), crate::private_files::ensure_dir).and_then(|()| crate::private_files::write(path, text.as_bytes())).map(|_| text).map_err(|error| format!("the anchor could not be written: {error}"))
        }
        [verb] if verb == "unpin" => match std::fs::remove_file(path) {
            Ok(()) => Ok("{}".into()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok("{}".into()),
            Err(error) => Err(format!("the anchor could not be removed: {error}")),
        },
        [verb] if verb == "show" => Ok(Anchor::load(path).map_or_else(|| "{}".into(), |anchor| serde_json::to_string(&anchor).unwrap_or_default())),
        _ => Err("organisation takes: pin <public key hex> <machine id> | unpin | show".into()),
    })
}

/// [`subcommand_at`] on the running helper's anchor.
pub fn subcommand(args: &[String]) -> Option<Result<String, String>> {
    subcommand_at(args, &anchor_path())
}

#[cfg(test)]
#[path = "organisation_tests.rs"]
mod tests;
