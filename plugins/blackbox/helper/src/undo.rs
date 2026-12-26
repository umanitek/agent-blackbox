//! What stopping the helper puts back, and putting the Mac back from the saved state.

#[allow(unused_imports)]
use crate::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stopping {
    /// launchd stopped the service (a repair, a removal through launchctl).
    Service,
    /// An upgrade stopped it and the next helper takes over from the saved plan at once
    /// ([`crate::handover`]): nothing is put back, so there is no gap (KI-537).
    Handover,
    /// `blackbox-netd uninstall`; *undo_hardening* only when the person explicitly chose it.
    Uninstall { undo_hardening: bool },
}

/// What stopping puts back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Undo {
    /// The Mac's own DNS servers (pointing at a resolver that is gone would take it offline).
    pub dns: bool,
    /// Blackbox's pf rules and its pf reference.
    pub filter: bool,
    /// The posture fixes (firewall on, guest off, …).
    pub hardening: bool,
    /// SSH access's sshd files and the freeze firewall. Only an uninstall takes them out: a service
    /// stop (a repair, a crash) must never lift a freeze or reopen sshd to passwords.
    pub access: bool,
}

/// The one rule (security finding: removing or repairing the helper silently re-opened the Mac by
/// reversing every posture fix): hardening is undone only when the person explicitly asks.
pub fn undo_for(how: Stopping) -> Undo {
    if how == Stopping::Handover {
        return Undo { dns: false, filter: false, hardening: false, access: false };
    }
    Undo { dns: true, filter: true, hardening: matches!(how, Stopping::Uninstall { undo_hardening: true }),
           access: matches!(how, Stopping::Uninstall { .. }) }
}

/// Puts the system back from the saved state alone — for `uninstall`, which runs while the
/// service is stopped (or dead), through this OS's *enforcer*. Answers what failed (nothing → empty).
pub fn put_back(enforcer: &(impl Enforcer + platform::AccessControl), undo: Undo) -> Vec<String> {
    let mut errors = vec![];
    let mut state = State::load();
    if undo.dns && !state.saved_dns.is_empty() {
        let failed = enforcer.restore_dns(&state.saved_dns);
        if failed.is_empty() { state.saved_dns.clear(); state.dns_active = false; }
        errors.extend(failed);
    }
    if undo.filter {
        match enforcer.apply_filter(&platform::Filter::default(), state.pf_token.take()) {
            Ok(_) => {
                state.firewall_active = false;
                state.cut_active = false;
                state.ssh_lockdown_active = false;
                state.remote_lock_active = false;
            }
            Err(error) => errors.push(error),
        }
    }
    if undo.hardening {
        enforcer.undo_hardening();
    }
    if undo.access {
        errors.extend(put_back_access(enforcer, &mut state));
    }
    state.save();
    errors
}

/// Takes out SSH access's sshd files and the freeze firewall (an uninstall).
fn put_back_access(enforcer: &impl platform::AccessControl, state: &mut State) -> Vec<String> {
    let mut errors = vec![];
    if let Some(written) = state.sshd_written.clone() {
        match enforcer.ssh_apply(None, &written) {
            Ok(_) => { state.sshd_written = None; state.sshd_given = None; }
            Err(error) => errors.push(error),
        }
    }
    if state.freeze.is_some() {
        match enforcer.freeze_apply(None) {
            Ok(()) => state.freeze = None,
            Err(error) => errors.push(error),
        }
    }
    errors
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A system with no freeze firewall of its own (macOS): the contract's defaults.
    struct NoFirewall;
    impl platform::AccessControl for NoFirewall {}

    #[test]
    fn an_uninstall_clears_a_freeze_where_the_network_part_is_not_supported() {
        let mut state = State { freeze: Some(Default::default()), ..State::default() };
        assert_eq!(put_back_access(&NoFirewall, &mut state), Vec::<String>::new());
        assert!(state.freeze.is_none());
    }

    #[test]
    fn stopping_or_repairing_the_helper_never_reopens_the_mac() {
        let service = undo_for(Stopping::Service);
        assert!(service.dns && service.filter, "what needs the running helper is put back");
        assert!(!service.hardening, "posture hardening stays when the service stops");
        assert!(!undo_for(Stopping::Uninstall { undo_hardening: false }).hardening);
        assert!(undo_for(Stopping::Uninstall { undo_hardening: true }).hardening, "only the person's explicit choice");
        assert!(!service.access && !undo_for(Stopping::Handover).access, "a stop never lifts a freeze or reopens sshd");
        assert!(undo_for(Stopping::Uninstall { undo_hardening: false }).access, "an uninstall takes SSH access out");
    }
}
