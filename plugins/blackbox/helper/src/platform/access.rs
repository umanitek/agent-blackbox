//! The SSH access and freeze contract every OS's enforcer answers ([`AccessControl`]), apart from
//! [`super::Enforcer`] so an OS gains it in one place. Every method has a default that says
//! "not supported on this system" in a way the caller SEES (LES-160): an empty inventory marked
//! incomplete with why, an error, None — never a silent no-op that reads as applied.
//!
//! Linux implements it all (`linux/enforce/ssh.rs`, `linux/enforce/freeze.rs`,
//! `linux/observe/ssh_sessions.rs`). macOS and other systems take the defaults for now.

use crate::ssh_access::judge::SessionSeen;
use crate::ssh_access::logins::LoginLog;
use crate::ssh_access::{Control, FreezeRecord, Inventory};

use super::sshd_files::Written;

pub const SSH_NOT_SUPPORTED: &str = "SSH access control is not supported on this system yet";
pub const FREEZE_NOT_SUPPORTED: &str = "freezing this machine is not supported on this system yet";

/// What sshd says of a control ([`AccessControl::ssh_in_effect`]). WHY a reason and not a bool (BB-019): a
/// `Match` block another program planted read as "no reload in its logs", which sent the person looking
/// at the wrong thing; each way of not being in force names itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InEffect {
    /// In force for every account it names, and every running sshd read it.
    Yes,
    /// Not in force, and why, in words for the report's `control.error`.
    Not(String),
    /// Can not tell (sshd's configuration or its logs could not be read).
    Unknown,
}

/// sshd control, the keys inventory, live SSH sessions and the freeze firewall.
pub trait AccessControl {
    /// Whether this system can control sshd (the report's `control.supported`).
    fn ssh_supported(&self) -> bool {
        false
    }
    /// Every key in every account's keys files at *now* (incomplete, with why, when not readable).
    fn ssh_keys(&self, now: u64) -> Inventory {
        Inventory { complete: false, reason: SSH_NOT_SUPPORTED.into(), read_at: now, ..Default::default() }
    }
    /// Gives sshd *control* (None: takes Blackbox's files out again, as *written* says), checks it
    /// with sshd's own test before anything is reloaded (never a restart), and answers what was written.
    fn ssh_apply(&self, _control: Option<&Control>, _written: &Written) -> Result<Written, String> {
        Err(SSH_NOT_SUPPORTED.into())
    }
    /// Whether sshd's files still hold *control*, and its other files are as *written* left them
    /// (None when it cannot be read).
    fn ssh_intact(&self, _control: &Control, _written: &Written) -> Option<bool> {
        None
    }
    /// Whether sshd's effective configuration shows *control* in force for every account it
    /// names, and the running sshd read it; when not, why ([`InEffect`]).
    fn ssh_in_effect(&self, _control: &Control) -> InEffect {
        InEffect::Unknown
    }
    /// The ports sshd listens on per its effective configuration (None: cannot tell).
    fn ssh_ports(&self) -> Option<Vec<u16>> {
        None
    }
    /// Takes the key *fingerprint* out of *user*'s own keys files; answers how many lines went.
    fn ssh_remove_key(&self, _user: &str, _fingerprint: &str) -> Result<usize, String> {
        Err(SSH_NOT_SUPPORTED.into())
    }
    /// The SSH sessions live now, with how each logged in (None: this system cannot tell).
    fn ssh_sessions(&self) -> Option<Vec<SessionSeen>> {
        None
    }
    /// The logins sshd accepted since the place *after* in its log ("" the first time: from now on), each once and
    /// however short, and why when they can not be read. None: not read on this system.
    fn ssh_logins(&self, _after: &str) -> Option<LoginLog> {
        None
    }
    /// A cheap mark of what SSH access judges (the live sessions, the keys files and their folders,
    /// sshd's files; *files* = the keys files the last full look read). When it changes, the access
    /// cycle looks at once instead of at its own pace. None: no mark here (the pace alone).
    fn ssh_mark(&self, _files: &[String]) -> Option<u64> {
        None
    }
    /// Ends one SSH session (its sshd process, only while it is still that process).
    fn ssh_end(&self, _session: &SessionSeen) -> Result<(), String> {
        Err(SSH_NOT_SUPPORTED.into())
    }
    /// Whether this system can freeze (the report's `freeze.supported`).
    fn freeze_supported(&self) -> bool {
        false
    }
    /// Loads the freeze firewall for *freeze* (None: removes it). Not supported here: nothing is loaded, so
    /// removing it is done. WHY never an error: a freeze that could not end kept every AI agent paused for good.
    fn freeze_apply(&self, freeze: Option<&FreezeRecord>) -> Result<(), String> {
        match freeze {
            Some(_) => Err(FREEZE_NOT_SUPPORTED.into()),
            None => Ok(()),
        }
    }
    /// Whether the freeze firewall still holds what *freeze* loaded (None when it cannot be read).
    fn freeze_intact(&self, _freeze: &FreezeRecord) -> Option<bool> {
        None
    }
    /// Connections the freeze refused that only something trying to get round it makes (one opened
    /// from the SSH port), counted since the firewall was last loaded (None: not counted here).
    fn freeze_covert(&self) -> Option<u64> {
        None
    }
}
