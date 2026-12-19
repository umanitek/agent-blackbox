//! The agent's own minimal `/dev`: default-deny for devices (DOM-006 DN-2103, N1.9.2).
//!
//! The launcher used to run the agent on the host's `/dev`, hiding a LIST of device classes (input,
//! raw USB, serial, the display, …). A list misses what it does not name, and a device plugged in
//! after the start was never hidden. Instead, process 1 of the agent's PID namespace mounts a fresh
//! tmpfs on `/dev` and binds into it only the host nodes [`kept`] names — as bubblewrap's `--dev`
//! does — then makes `pts` (the fresh devpts the launcher mounts next) and its own `shm`. Every other
//! device, present or plugged in later, simply is not there. The lock step's nested namespace then
//! locks the tmpfs like every other mount, so the agent can not unmount it to reach the host's.
//!
//! What every agent keeps: the basic character devices, `/dev/tty` (its controlling terminal),
//! `/dev/fuse` (AppImages, fuse-overlayfs) and NVIDIA's compute nodes (CUDA; DEC on the device
//! list). With the camera and microphone allowed: `/dev/snd`, `/dev/video*`, `/dev/media*`. With
//! Docker allowed: `/dev/net/tun` and the vhost back ends (rootless containers). Never: KVM, input,
//! raw USB and HID, serial adapters, the display GPU and framebuffer, rfkill, disks.
//!
//! What it costs inside the sandbox: hardware graphics (apps render in software), devices named
//! nowhere above, and a device made only after the start: NVIDIA's `/dev/nvidia-uvm` is often made
//! on first use by nvidia-modprobe, so CUDA inside needs it made once outside first (any CUDA
//! program, or `nvidia-modprobe -u -c=0`). The host's hide lines stay in the policy for an older launcher.
//!
//! Pure here (which nodes, which links); `system::minimal_dev` makes the mounts.

use super::policy::Switch;

/// The nodes every agent keeps, by name below `/dev`.
pub const KEPT: &[&str] = &["null", "zero", "full", "random", "urandom", "tty", "fuse"];
/// Kept for every agent by name prefix: NVIDIA's compute nodes (`nvidia0`, `nvidiactl`,
/// `nvidia-uvm`, `nvidia-uvm-tools`, `nvidia-modeset`, the `nvidia-caps` folder).
pub const KEPT_PREFIXES: &[&str] = &["nvidia"];
/// Kept with the camera and microphone allowed (`devices allow`): name prefixes below `/dev`.
pub const WITH_DEVICES: &[&str] = &["snd", "video", "media"];
/// Kept with Docker allowed (`docker allow`): paths below `/dev`.
pub const WITH_DOCKER: &[&str] = &["net/tun", "vhost-net", "vhost-vsock"];
/// The links every minimal `/dev` holds: (name, target).
pub const LINKS: &[(&str, &str)] = &[("fd", "/proc/self/fd"), ("stdin", "/proc/self/fd/0"), ("stdout", "/proc/self/fd/1"),
                                     ("stderr", "/proc/self/fd/2"), ("core", "/proc/kcore")];
/// journald's syslog socket, linked as `/dev/log` where the host has it (`logger`, syslog()).
pub const LOG_SOCKET: &str = "/run/systemd/journal/dev-log";
/// The folders the launcher mounts into next: the agent's devpts and its own `/dev/shm`.
pub const FOLDERS: &[&str] = &["pts", "shm"];
/// `/dev/ptmx` is a plain file the launcher binds the fresh devpts's ptmx onto.
pub const PTMX: &str = "ptmx";

/// The host nodes to bind into the agent's `/dev`, as paths below `/dev`, from *names* (the
/// entries of the host's `/dev`) and the policy's *devices* and *docker* switches. Sorted, once each.
pub fn kept(names: &[String], devices: Switch, docker: Switch) -> Vec<String> {
    let mut out: Vec<String> = KEPT.iter().map(|name| name.to_string()).collect();
    let mut prefixes: Vec<&str> = KEPT_PREFIXES.to_vec();
    if devices == Switch::Allow {
        prefixes.extend_from_slice(WITH_DEVICES);
    }
    out.extend(names.iter().filter(|name| prefixes.iter().any(|prefix| name.starts_with(prefix))).cloned());
    if docker == Switch::Allow {
        out.extend(WITH_DOCKER.iter().map(|path| path.to_string()));
    }
    out.retain(|path| !path.is_empty() && !path.split('/').any(|part| part.is_empty() || part == "." || part == ".."));
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|name| name.to_string()).collect()
    }

    const HOST: &[&str] = &["null", "zero", "kvm", "input", "uinput", "hidraw0", "ttyUSB0", "ttyACM0", "dri", "fb0", "rfkill",
                            "nvidia0", "nvidiactl", "nvidia-caps", "snd", "video0", "media0", "sda", "mem", "bus", "usb", "net"];

    /// DOM-006 DN-2103: only the named nodes are bound; every other host device — present or not —
    /// is simply absent (default-deny), whatever the agent is allowed.
    #[test]
    fn only_the_basic_nodes_and_nvidia_compute_are_kept_by_default() {
        let kept = kept(&names(HOST), Switch::Refuse, Switch::Refuse);
        assert_eq!(kept, names(&["full", "fuse", "null", "nvidia-caps", "nvidia0", "nvidiactl", "random", "tty", "urandom", "zero"]));
        for never in ["kvm", "input", "uinput", "hidraw0", "ttyUSB0", "ttyACM0", "dri", "fb0", "rfkill", "sda", "mem", "bus", "usb"] {
            assert!(!kept.iter().any(|path| path == never), "{never} must never be bound");
        }
    }

    #[test]
    fn the_camera_and_microphone_and_docker_permissions_add_only_their_own_nodes() {
        let kept = kept(&names(HOST), Switch::Allow, Switch::Allow);
        for added in ["snd", "video0", "media0", "net/tun", "vhost-net", "vhost-vsock"] {
            assert!(kept.iter().any(|path| path == added), "{added} with its permission: {kept:?}");
        }
        assert!(!kept.iter().any(|path| path == "kvm" || path == "input" || path == "dri"), "never with any permission");
    }
}
