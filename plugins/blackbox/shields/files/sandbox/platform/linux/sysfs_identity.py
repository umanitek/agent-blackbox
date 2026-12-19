"""The machine's hardware serial numbers and lasting ids, hidden from every Linux agent (DOM-006 DN-2102, G2.4).

An agent running as the person reads, from /sys, the serial numbers of the devices in and plugged
into the machine: USB devices and NVMe controllers (their ``serial`` attribute), SD and eMMC cards
(``serial``, ``cid``) and disks' world-wide ids (``wwid``) — world-readable, and together they name
the machine. No coding agent needs them. Each one present when the policy is written is hidden by
its real path below /sys/devices (one line per file, whichever /sys/bus or /sys/class link led to it).

Deliberately NOT hidden (review): ``/sys/firmware`` and the DMI folder. On x86 their identifying
parts (DMI and ACPI tables, product and board serials, product_uuid) are already root-only, the
readable make and model are what ``systemd-detect-virt`` and hwloc read (a 0000 mask answers EACCES,
which they treat as an error, not "absent"), and on ARM ``/proc/device-tree`` lives in
/sys/firmware (Raspberry Pi and Jetson tools read it).

Also hidden (G2.4): network cards' and Wi-Fi radios' MAC addresses in /sys, and the installation's
machine ids (``/etc/machine-id``, ``/run/machine-id``, D-Bus's ``/var/lib/dbus/machine-id``). WHY hidden, not replaced by a
per-agent value: a replacement needs a launcher directive of its own, and what reads them inside (D-Bus,
systemd's libraries) is already cut off from the session bus there; an app that keys telemetry on them
gets EACCES.

Still readable, stated: a device plugged in after an agent started (its masks are made at the start);
MAC addresses through netlink (RTM_GETLINK) while the agent shares the host's network (G2.1, the
agent's own network namespace); the rest of /sys tools need.

Usage::

    sysfs_identity.hidden()   # [("hide-file", "/sys/devices/…/serial"), …]
"""

from __future__ import annotations

import glob
import os

#: Where devices whose attributes name them are listed (each entry a link into /sys/devices).
SERIAL_GLOBS = ("bus/usb/devices/*/serial", "class/nvme/*/serial", "bus/mmc/devices/*/serial", "bus/mmc/devices/*/cid",
                "class/block/*/wwid", "class/block/*/device/wwid",
                # Review of 9ed430e8f4: SCSI and SATA disks' VPD pages (unit serial, device ids) and NVMe
                # namespaces' globally unique ids.
                "class/block/*/device/vpd_pg80", "class/block/*/device/vpd_pg83",
                "class/block/*/eui", "class/block/*/nguid", "class/block/*/uuid",
                # G2.4: network cards' and Wi-Fi radios' MAC addresses (lo's too: one list, no exception).
                "class/net/*/address", "class/ieee80211/*/macaddress")
#: The installation's lasting ids: systemd's, its runtime copy when /etc is read-only (an image-based
#: system), and D-Bus's (often a link to the first).
MACHINE_ID_FILES = ("/etc/machine-id", "/run/machine-id", "/var/lib/dbus/machine-id")
#: udev's database (``udevadm info``, ``lsblk -o SERIAL``, ``/dev/disk/by-id``'s source): one entry per
#: device holding its serial, model and ids, made at hot-plug — hidden whole, so a device plugged in
#: later is hidden too. What it costs inside the sandbox: lsblk and udevadm print no serials, models
#: or ids (they still run).
UDEV_DATA = "/run/udev/data"
#: udev's folders hidden whole, the database first. ``tags`` lists every device by its ids, ``links``
#: names the ``/dev/disk/by-id`` links, whose names hold disks' serials (G4.3, cycle 9). A folder
#: missing when the agent starts can not be covered (the launcher skips it): systemd-udevd starts at
#: boot, long before any agent, and where it does not run (a container) there is no database to read;
#: only root can start it later.
UDEV_FOLDERS = (UDEV_DATA, "/run/udev/tags", "/run/udev/links")
#: The most serial files named (a machine has a handful; a bound keeps the policy small).
MAX_SERIAL_FILES = 128


def serial_files(sys_root: str = "/sys") -> list[str]:
    """The real paths of the identifying attributes under *sys_root*/devices, sorted, at most
    :data:`MAX_SERIAL_FILES`. A name whose real path leaves *sys_root*/devices is never named."""
    devices = os.path.join(os.path.realpath(sys_root), "devices") + os.sep
    found = set()
    for pattern in SERIAL_GLOBS:
        for name in glob.glob(os.path.join(sys_root, pattern)):
            real = os.path.realpath(name)
            if real.startswith(devices) and os.path.isfile(real):
                found.add(real)
    return sorted(found)[:MAX_SERIAL_FILES]


def machine_id_files(names: tuple[str, ...] = MACHINE_ID_FILES) -> list[str]:
    """The real paths of the machine ids among *names* that exist, each once (a link is named by
    what it leads to)."""
    return list(dict.fromkeys(os.path.realpath(name) for name in names if os.path.isfile(name)))


def hidden(sys_root: str = "/sys", ids: list[str] | None = None) -> list[tuple[str, str]]:
    """The never-list's (directive, path) pairs: udev's folders (:data:`UDEV_FOLDERS`), then one per
    identifying file: the serials and MACs in *sys_root*, and the machine ids (*ids*, default
    :func:`machine_id_files`). The profile escapes each path."""
    found = serial_files(sys_root) + (machine_id_files() if ids is None else ids)
    return [("hide-dir", folder) for folder in UDEV_FOLDERS] + [("hide-file", path) for path in dict.fromkeys(found)]


__all__ = ["MACHINE_ID_FILES", "MAX_SERIAL_FILES", "SERIAL_GLOBS", "UDEV_DATA", "UDEV_FOLDERS", "hidden", "machine_id_files", "serial_files"]
