//! The environment an agent confined to its internet-limit proxy starts with (N3): the variables
//! curl, git, pip, npm and most HTTP libraries read, and an ssh that goes through the proxy's
//! CONNECT (as macOS's launcher sets them). Local addresses are never proxied.

/// How an agent's internet is limited at its start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confinement {
    /// Not limited.
    Free,
    /// Through its proxy on this port; the helper's agent guard refuses everything else.
    Proxy(u16),
    /// No internet, and nothing outside enforces it: the agent starts in an empty network namespace.
    Alone,
    /// No internet, enforced by the bound agent guard (the proxy port is not held, or closed).
    Closed,
}

/// The confinement for a policy naming *egress* (`egress-port`) or *closed* (`internet closed`),
/// when the agent guard's rules for its scope are *guarded* (bound before the start) and its proxy
/// port *held*. WHY an empty network namespace when not guarded (review, FIX FIRST): without the
/// helper, past its wait, or with no scope, nothing refuses the agent's traffic — "internet
/// closed" must still be true, and an agent that works offline still starts (not refused).
///
/// *helper*: the root helper is installed, so the agent HAS network rules (ssh back into this
/// computer, the store's ports, Docker's, blocked local ports). When they are not in force (not
/// bound in time, or no scope) every agent starts alone, not only a confined one (review of G18.4:
/// an unconfined agent started without its rules otherwise). With no helper there are no rules
/// to wait for, and only a confined agent starts alone.
pub fn confinement(egress: Option<u16>, closed: bool, guarded: bool, held: bool, helper: bool) -> Confinement {
    match (egress, closed || egress.is_some()) {
        _ if helper && !guarded => Confinement::Alone,
        (_, false) => Confinement::Free,
        _ if !guarded => Confinement::Alone,
        (Some(port), _) if held => Confinement::Proxy(port),
        _ => Confinement::Closed,
    }
}

/// What a proxy on 127.0.0.1:*port* needs set; *git_ssh_set*: the person set `GIT_SSH_COMMAND`
/// themselves (theirs is kept).
pub fn variables(port: u16, git_ssh_set: bool) -> Vec<(&'static str, String)> {
    let url = format!("http://127.0.0.1:{port}");
    let local = "localhost,127.0.0.1,::1".to_string();
    let mut found: Vec<(&'static str, String)> = ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]
        .into_iter().map(|name| (name, url.clone())).collect();
    found.push(("NO_PROXY", local.clone()));
    found.push(("no_proxy", local));
    if !git_ssh_set {
        // OpenBSD netcat speaks CONNECT (-X connect); the proxy then applies its rules to port 22.
        found.push(("GIT_SSH_COMMAND", format!("ssh -o \"ProxyCommand=nc -X connect -x 127.0.0.1:{port} %h %p\"")));
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_confined_agent_with_no_bound_guard_starts_alone_never_free() {
        assert_eq!(confinement(None, false, false, false, false), Confinement::Free, "no helper, no limit: nothing to wait for");
        assert_eq!(confinement(Some(47800), false, true, true, true), Confinement::Proxy(47800));
        assert_eq!(confinement(Some(47800), false, true, false, true), Confinement::Closed, "a port not held: the guard refuses it");
        assert_eq!(confinement(None, true, true, false, true), Confinement::Closed);
        assert_eq!(confinement(None, false, true, false, true), Confinement::Free, "rules in force, internet allowed");
        for (egress, closed) in [(Some(47800), false), (None, true)] {
            for held in [true, false] {
                for helper in [true, false] {
                    assert_eq!(confinement(egress, closed, false, held, helper), Confinement::Alone, "no guard: nothing else refuses its traffic");
                }
            }
        }
    }

    /// Review of G18.4: with the helper installed, an agent whose rules are not in force (not bound
    /// in time, or no scope) starts alone even when its internet is allowed: its ssh, store-port,
    /// Docker and local-port refusals would otherwise not hold.
    #[test]
    fn with_the_helper_any_agent_whose_rules_are_not_in_force_starts_alone() {
        assert_eq!(confinement(None, false, false, false, true), Confinement::Alone);
    }

    #[test]
    fn a_confined_agent_is_pointed_at_its_own_proxy_and_never_for_local_addresses() {
        let set = variables(47800, false);
        for name in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "ALL_PROXY"] {
            assert!(set.contains(&(name, "http://127.0.0.1:47800".to_string())), "{name}");
        }
        assert!(set.contains(&("NO_PROXY", "localhost,127.0.0.1,::1".to_string())));
        assert!(set.iter().any(|(name, value)| *name == "GIT_SSH_COMMAND" && value.contains("-x 127.0.0.1:47800")));
        assert!(!variables(47800, true).iter().any(|(name, _)| *name == "GIT_SSH_COMMAND"), "the person's own is kept");
    }
}
