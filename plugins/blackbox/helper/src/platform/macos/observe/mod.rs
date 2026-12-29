//! The helper's OBSERVE side — what it watches, never what it changes.
//!
//! [`watch`]: inbound SSH sessions, whether Remote Login is on, and fingerprints of the login
//! files. [`logstream`] + [`remote`] (+ [`remote_procs`]): who is in this Mac right now and how —
//! remote logins as macOS logs them, joined with the inbound sessions on the remote-access ports.
//! Both judge a service on or off with [`listener`]. [`exposure`] (listeners the network can reach), [`persistence`] (what starts by itself), [`run_later`] (what runs at a login, a shell or a typed command),
//! [`keychains`] (a person's keychain replaced by another), [`backup_exclusions`] (an item newly excluded from Time Machine), [`tamper`] (DNS / proxy / VPN / firewall / Blackbox's helper changed) and [`posture`] (the
//! facts behind the posture check) — read by [`super::system_guard`]. [`file_watch`]: File
//! Shield's real-time file events (FSEvents) — read by [`super::file_shield`].
//! Rule (tested below): nothing here reaches into `enforce` — observing never changes pf,
//! DNS or a process.

pub mod backup_exclusions;
pub mod exposure;
pub mod file_watch;
pub mod keychains;
pub mod listener;
pub mod logstream;
pub mod persistence;
pub mod posture;
pub mod remote;
pub mod remote_procs;
pub mod run_later;
pub mod refusal_budget;
pub mod sandbox_denials;
pub mod tamper;
pub mod watch;

#[cfg(test)]
mod tests {
    /// Every observe source, read at build time: none may name the enforce side.
    const SOURCES: &[(&str, &str)] = &[
        ("observe/watch.rs", include_str!("watch.rs")),
        ("observe/listener.rs", include_str!("listener.rs")),
        ("observe/logstream.rs", include_str!("logstream.rs")),
        ("observe/remote.rs", include_str!("remote.rs")),
        ("observe/remote_procs.rs", include_str!("remote_procs.rs")),
        ("observe/exposure.rs", include_str!("exposure.rs")),
        ("observe/file_watch.rs", include_str!("file_watch.rs")),
        ("observe/persistence.rs", include_str!("persistence.rs")),
        ("observe/run_later.rs", include_str!("run_later.rs")),
        ("observe/tamper.rs", include_str!("tamper.rs")),
        ("observe/posture.rs", include_str!("posture.rs")),
        ("observe/keychains.rs", include_str!("keychains.rs")),
        ("observe/backup_exclusions.rs", include_str!("backup_exclusions.rs")),
    ];
    const ENFORCE_NAMES: &[&str] = &["enforce", "pf::", "dns::", "system::", "pfctl", "networksetup"];

    #[test]
    fn observe_never_reaches_into_enforce() {
        for (file, source) in SOURCES {
            for name in ENFORCE_NAMES {
                assert!(!source.contains(name), "{file} names {name}: observing must never change the system");
            }
        }
    }
}
