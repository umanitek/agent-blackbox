//! What the helper changes on Linux: the firewall (`enforce::nft`, one nftables table of
//! Blackbox's own) and DNS Shield's system settings (`enforce::dns`). Ending a session answers
//! [`super::NOT_YET`] until its build step lands; the daemon never calls any of this while
//! [`super::SUPPORTED`] is false.

use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use super::enforce::{dns, freeze, nft, ssh};
use super::observe::{ssh_logins, ssh_mark, ssh_sessions};
use super::{procfs, NOT_YET};
use crate::platform::sshd_files::Written;
use crate::platform::{AccessControl, Enforcer, Filter, InEffect, Pointed, SavedDns};
use crate::ssh_access::judge::SessionSeen;
use crate::ssh_access::logins::LoginLog;
use crate::ssh_access::{Control, FreezeRecord, Inventory};

/// The Linux enforcer (no state of its own; the saved state is the helper's).
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxEnforcer;

impl Enforcer for LinuxEnforcer {
    fn point_dns_at_shield(&self, already: &SavedDns) -> Pointed {
        // What to save is read from the system BEFORE any change, so it is the original also when
        // a later action fails: it goes back with the error ([`Pointed`]).
        let view = dns::read_view();
        if let Some(why) = dns::refusal(&view) {
            return Pointed { saved: SavedDns::new(), error: Some(why) };
        }
        let (actions, saved) = dns::point(&view, already);
        let errors = dns::run(&actions);
        Pointed { saved, error: (!errors.is_empty()).then(|| errors.join("; ")) }
    }

    fn restore_dns(&self, saved: &SavedDns) -> Vec<String> {
        dns::run(&dns::restore(saved))
    }

    fn forget_dns_answers(&self) -> Result<(), String> {
        Err("clearing the system's DNS cache is not done on Linux yet".into())
    }

    fn current_upstreams(&self) -> Vec<SocketAddr> {
        dns::current_upstreams()
    }

    fn dhcp_upstreams(&self) -> Vec<SocketAddr> {
        dns::with_own_servers(dns::dhcp_upstreams())
    }

    fn upstreams_from_saved(&self, saved: &SavedDns) -> Vec<SocketAddr> {
        dns::with_own_servers(dns::upstreams_from_saved(saved))
    }

    fn boot_time(&self) -> u64 {
        procfs::boot_time(Path::new(procfs::PROC))
    }

    fn apply_filter(&self, filter: &Filter, _token: Option<String>) -> Result<Option<String>, String> {
        // WHY the token is not needed: the table is replaced whole on every apply, and removing
        // it releases nothing another program holds (macOS's pf token has no Linux counterpart).
        nft::apply(filter)
    }

    fn kill_states(&self, ip: &IpAddr) -> Result<u64, String> {
        nft::kill_states(ip)
    }

    fn dropped(&self) -> u64 {
        nft::dropped()
    }

    fn filter_enabled(&self) -> Option<bool> {
        nft::enabled()
    }

    /// nftables holds every endpoint in one concatenated set (`endpoints4/6`).
    fn endpoints_supported(&self) -> bool {
        true
    }

    fn filter_intact(&self, filter: &Filter) -> Option<bool> {
        nft::intact(filter)
    }

    fn dns_refusal(&self) -> Option<String> {
        dns::refusal(&dns::read_view())
    }

    fn dns_in_effect(&self) -> Option<bool> {
        dns::in_effect(&dns::read_view())
    }

    fn end_session(&self, _pid: u32, _with: &[(u32, u64)]) -> Result<(), String> { Err(NOT_YET.into()) }
    fn undo_hardening(&self) {}
}

/// SSH access and the freeze on Linux: sshd ([`ssh`]), the sessions it serves
/// (`observe::ssh_sessions`) and the freeze firewall ([`freeze`]).
impl AccessControl for LinuxEnforcer {
    fn ssh_supported(&self) -> bool {
        ssh::present()
    }
    fn ssh_keys(&self, now: u64) -> Inventory {
        ssh::keys(now)
    }
    fn ssh_apply(&self, control: Option<&Control>, written: &Written) -> Result<Written, String> {
        ssh::apply(control, written)
    }
    fn ssh_intact(&self, control: &Control, written: &Written) -> Option<bool> {
        ssh::intact(control, written)
    }
    fn ssh_in_effect(&self, control: &Control) -> InEffect {
        ssh::in_effect(control)
    }
    fn ssh_ports(&self) -> Option<Vec<u16>> {
        ssh::ports()
    }
    fn ssh_remove_key(&self, user: &str, fingerprint: &str) -> Result<usize, String> {
        ssh::remove_key(user, fingerprint)
    }
    fn ssh_sessions(&self) -> Option<Vec<SessionSeen>> {
        Some(ssh_sessions::live())
    }
    fn ssh_end(&self, session: &SessionSeen) -> Result<(), String> {
        ssh_sessions::end(session)
    }
    fn ssh_logins(&self, after: &str) -> Option<LoginLog> {
        Some(ssh_logins::read(after, ssh::effective))
    }
    fn ssh_mark(&self, files: &[String]) -> Option<u64> {
        Some(ssh_mark::mark(files))
    }
    fn freeze_supported(&self) -> bool {
        freeze::supported()
    }
    fn freeze_apply(&self, record: Option<&FreezeRecord>) -> Result<(), String> {
        freeze::apply(record)
    }
    fn freeze_intact(&self, _record: &FreezeRecord) -> Option<bool> {
        freeze::intact()
    }
    fn freeze_covert(&self) -> Option<u64> {
        freeze::covert_attempts()
    }
}
