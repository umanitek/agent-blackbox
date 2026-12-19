//! The helper's ENFORCE side — what it changes on this Mac, every part reversible.
//!
//! The local resolver that refuses listed names is OS-neutral ([`crate::dns`]); [`system`]: pointing the Mac's DNS at
//! it and restoring the saved servers exactly; [`pf`]: the packet-filter anchor, its table limits kept large enough by [`pf_limits`] (Threat
//! Firewall, cutting malicious connections, SSH lockdown, Lock remote access, blocked
//! addresses), removed when nothing is on; [`pf_endpoints`]: the verified graph's address-and-port
//! pairs as pf text (rendered and proven to parse, not loaded yet); [`sessions`]: ending the one remote session the user
//! chose, after checking it is still that session; [`posture`]: the safe posture fixes the person
//! asked for, each remembered so it can be put back; [`restore`]: the opt-in DNS tamper guard. Undo: the
//! helper restores DNS and releases pf whenever a protection is switched off or the helper stops.

pub mod pf;
pub mod pf_endpoints;
pub mod pf_limits;
pub mod posture;
pub mod restore;
pub mod sessions;
pub mod system;
