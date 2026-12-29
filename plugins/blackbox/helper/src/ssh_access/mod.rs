//! SSH access and the freeze, the helper's OS-neutral half (the plugin's
//! `shields/network/ssh_access` decides; this applies and holds).
//!
//! * [`plan`] — the plan's `ssh_access` and `freeze` parts as the plugin sends them;
//! * [`keys`] — `authorized_keys` lines read (options, type, fingerprint, comment), never trusted;
//! * [`control`] — what sshd must be given at strict / maximum or while frozen: the drop-in, a
//!   root-owned keys file per account built from the approved keys, the certificate authorities,
//!   the revoked list; and the lockout guard (nothing approved: nothing is applied);
//! * [`freeze`] — the freeze record the helper alone holds, and the release check (an ed25519
//!   signature, the release code, a timer; a trusted freeze for the person);
//! * [`organisation`] — the organisation pinned by root (its key and this machine's id), its
//!   signed statement merged into the person's plan, its signed freeze orders and releases;
//! * [`judge`] — whether a session or a key is approved, and what trips an automatic freeze.
//!
//! The system side (writing sshd's files, reloading it, the freeze firewall, reading every
//! account's keys) is the platform's (`platform::Enforcer` / `Observer`); the loop that ties
//! them is `daemon::ssh_access`.

pub mod control;
pub mod freeze;
pub mod judge;
pub mod keys;
pub mod logins;
pub mod organisation;
pub mod plan;

pub use control::{Closing, Control, KeysFile};
pub use freeze::FreezeRecord;
pub use keys::{AuthorizedKey, Inventory};
pub use plan::{AccessPlan, FreezePlan};
