//! The plan's `ssh_access` and `freeze` parts (helper/PLAN.md). Every field defaults, so a plan
//! from an older plugin is "flag, nothing approved, no freeze asked".

use serde::Deserialize;

/// The level sshd is controlled at.
pub const FLAG: &str = "flag";
pub const STRICT: &str = "strict";
pub const MAXIMUM: &str = "maximum";

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct AccessPlan {
    pub level: String,
    pub approved: Vec<Approved>,
    /// Fingerprints the organisation revoked (keys and certificates).
    pub revoked: Vec<String>,
    /// The plugin's lockout sentence when the level would let nobody in (then nothing is applied).
    pub refused: Option<String>,
    /// Keys the person asked to take out of an account's `authorized_keys` (one-shot).
    pub remove: Vec<RemoveRequest>,
    /// Watch who is in by SSH and who keeps failing (the remote watch) whatever Network Shield says:
    /// SSH access always monitors SSH, at flag too (contract A). Followed only where this system
    /// controls sshd (`AccessControl::ssh_supported`).
    pub watch: bool,
    /// The event kinds the plugin's report reads (its `ssh_access/events.py` KINDS). None: a plugin
    /// from before it announced them, which reads only `daemon::access::FIRST_EVENT_KINDS`. An
    /// older plugin refuses the whole `ssh_access` report part on a kind it does not know, so the
    /// helper sends no other (LES-226).
    pub event_kinds: Option<Vec<String>>,
}

impl AccessPlan {
    /// True at strict or maximum (sshd then takes only approved keys).
    pub fn controlled(&self) -> bool {
        self.level == STRICT || self.level == MAXIMUM
    }
}

/// One approved key or certificate authority.
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct Approved {
    pub fingerprint: String,
    /// `key` or `authority`.
    pub kind: String,
    /// `<type> <base64>` (may be "" for a key already in an account's file).
    pub public_key: String,
    pub users: Vec<String>,
    pub sources: Vec<String>,
    pub label: String,
    pub origin: String,
    /// Unix seconds, 0 = never.
    pub expires_at: u64,
}

impl Approved {
    pub fn is_authority(&self) -> bool {
        self.kind == "authority"
    }

    /// Whether it still counts at *now* (not expired).
    pub fn alive(&self, now: u64) -> bool {
        self.expires_at == 0 || self.expires_at > now
    }

    /// Whether it lets *user* in (no users named: any account).
    pub fn lets_in(&self, user: &str) -> bool {
        self.users.is_empty() || self.users.iter().any(|name| name == user)
    }

    /// Whether its reach is defined: an organisation's certificate authority must name the
    /// accounts it is for (one naming none would reach every account; review round 3, D4/E4).
    pub fn scoped(&self) -> bool {
        !(self.is_authority() && self.origin == "organisation" && self.users.is_empty())
    }
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct RemoveRequest {
    pub request_id: String,
    pub user: String,
    pub fingerprint: String,
}

/// The `freeze` part: a freeze asked, a release asked, and what an automatic freeze would use.
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct FreezePlan {
    pub request: Option<FreezeRequest>,
    pub unfreeze: Option<UnfreezeRequest>,
    pub auto: AutoFreeze,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct FreezeRequest {
    pub freeze_id: String,
    pub level: String,
    pub by: String,
    pub reason: String,
    pub auto_release_at: f64,
    pub organisation: String,
    pub release_code_hash: String,
    pub release_public_key: String,
    pub keep_reachable: Vec<String>,
    /// An organisation's order (`by: organisation` on a machine with a pinned organisation,
    /// [`super::organisation`]): the command it was approved as, when the order expires, how long
    /// until it lifts by itself (0 never), and the organisation key's signature over the order.
    pub command_id: String,
    pub order_expires_at: u64,
    pub auto_release_seconds: u64,
    pub order_signature: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct UnfreezeRequest {
    pub request_id: String,
    pub freeze_id: String,
    pub by: String,
    /// `by: organisation`: the release key's signature over the v2 release message
    /// ([`super::organisation::release_message`]), bound to the machine, the command and its expiry.
    pub signature_hex: String,
    pub release_code: String,
    pub command_id: String,
    pub expires_at: u64,
    /// The machine the release names (only read when no organisation is pinned here).
    pub machine_id: String,
}

/// The plan's `organisation` part: the organisation's signed statement of its SSH rules for this
/// machine, passed through untouched (the helper verifies it against the pinned key).
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct OrganisationPart {
    pub statement: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct AutoFreeze {
    pub level: String,
    pub release_public_key: String,
    /// The organisation's standing offline release code for automatic freezes (its hash, 64 hex):
    /// a full automatic freeze must be liftable while the machine is cut off from the
    /// organisation's server (review round 3, E11).
    pub release_code_hash: String,
    pub organisation: String,
    pub keep_reachable: Vec<String>,
}
