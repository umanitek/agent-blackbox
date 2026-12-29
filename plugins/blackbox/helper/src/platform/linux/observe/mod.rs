//! The Linux helper's OBSERVE side — what it watches, never what it changes.
//!
//! [`exposure`] (a listener's program), [`persistence`] (what starts by itself: systemd units,
//! autostart entries, cron, D-Bus services, root configuration), [`run_later`] (what runs at a
//! login, a shell or a typed command), [`tamper`] (DNS, proxies, VPNs, the system firewall,
//! Blackbox's helper), [`posture`] (the facts behind the posture check), [`ssh_sessions`] (the live
//! SSH sessions, how each logged in, what sshd listens on), [`ssh_logins`] (every login sshd accepted, from its log), [`ssh_mark`] (the cheap mark that
//! makes SSH access look at once when a login, a keys file or sshd's files changed), [`journal_drops`] (messages journald
//! dropped from a person's programs: a refusal mark may be among them) and [`remote`] (the remote watch: who is
//! in, who keeps failing to get in). The state each look
//! fills (what was seen, the events a change queues) is every OS's: `platform/system_watch/`.
//! Rule (tested below): nothing here reaches into the enforce side — observing never changes
//! nftables, DNS or a process.

pub mod exposure;
pub mod home_looks;
pub mod journal_drops;
pub mod persistence;
pub mod posture;
pub mod remote;
pub mod run_later;
pub mod ssh_logins;
pub mod ssh_mark;
pub mod ssh_sessions;
pub mod tamper;
pub mod unit_files;

#[cfg(test)]
mod tests {
    /// Every observe source, read at build time: none may name the enforce side.
    const SOURCES: &[(&str, &str)] = &[
        ("observe/exposure.rs", include_str!("exposure.rs")),
        ("observe/home_looks.rs", include_str!("home_looks.rs")),
        ("observe/journal_drops.rs", include_str!("journal_drops.rs")),
        ("observe/persistence.rs", include_str!("persistence.rs")),
        ("observe/posture.rs", include_str!("posture.rs")),
        ("observe/run_later.rs", include_str!("run_later.rs")),
        ("observe/ssh_mark.rs", include_str!("ssh_mark.rs")),
        ("observe/tamper.rs", include_str!("tamper.rs")),
        ("observe/unit_files.rs", include_str!("unit_files.rs")),
    ];
    const ENFORCE_NAMES: &[&str] = &["enforce", "nft::", "dns::", "-f -", "resolvectl", "nmcli", "systemctl"];

    #[test]
    fn observe_never_reaches_into_enforce() {
        for (file, source) in SOURCES {
            for name in ENFORCE_NAMES {
                assert!(!source.contains(name), "{file} names {name}: observing must never change the system");
            }
        }
    }
}
