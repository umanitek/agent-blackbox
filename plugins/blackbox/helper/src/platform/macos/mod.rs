//! macOS: the [`super::Enforcer`] and [`super::Observer`] for a Mac, and the parts they use —
//! the enforce side (pf, the Mac's DNS settings, posture fixes, ending a session), the observe
//! side (SSH and login files, remote sessions, exposure, persistence, tampering, posture), the
//! LaunchDaemon install, pf's status, the libproc socket reader, the system watch loop and File
//! Shield's real-time watch loop.
//! Compiled only for macOS (`super`'s `#[cfg(target_os)]`).

#[cfg(test)]
mod drained_sockets;
pub mod egress_ports;
pub mod enforce;
mod enforcer;
pub(crate) mod file_shield;
pub mod install;
mod launchd;
pub mod observe;
mod observer;
pub mod pf_status;
pub mod sockets;
mod refusal_reading;
mod refusals_kept;
pub(crate) mod system_guard;

pub use enforcer::MacEnforcer as SystemEnforcer;
pub use install::subcommand;
pub use observer::MacObserver as SystemObserver;

/// The helper runs on macOS.
pub const SUPPORTED: bool = true;
/// The LaunchDaemon label.
pub const LABEL: &str = "ai.umanitek.blackbox.netd";
/// The helper's root-owned folder.
pub const HOME: &str = "/Library/Application Support/Blackbox/netd";
