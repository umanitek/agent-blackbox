"""The machine's hardware serial numbers in sysfs are hidden from every Linux agent (DOM-006 DN-2102).

An agent running as the person reads, from /sys, the serial numbers of USB devices, NVMe controllers,
SD and eMMC cards and disks' world-wide ids: world-readable, and together they name the machine. The
policy hides each one present by its real path below /sys/devices. /sys/firmware and the DMI folder
stay (review): their identifying parts are root-only already, and tools read the make and model.
"""

from __future__ import annotations

import os

from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.linux import profile


def _never(tmp_path) -> list[str]:
    home = tmp_path / "home"
    (home / ".hermes" / "blackbox").mkdir(parents=True)
    places = build([], [], [str(home / ".hermes" / "blackbox")], str(home / ".hermes/blackbox/canary"))
    lines = profile.render(places, home=str(home), runtime="/run/user/1000").splitlines()
    return lines[lines.index(profile.NEVER_MARK):]


def test_every_serial_file_found_is_in_the_never_list_and_the_firmware_folders_are_left(tmp_path, monkeypatch):
    """Review: /sys/firmware and the DMI folder stay (their identifying parts are root-only already,
    and tools read the rest); every serial file found is hidden after the never-list's mark."""
    from plugins.blackbox.shields.files.sandbox.platform.linux import sysfs_identity

    found = ["/sys/devices/pci0000:00/0000:00:14.0/usb1/1-2/serial", "/sys/devices/virtual/block/x/wwid"]
    monkeypatch.setattr(sysfs_identity, "serial_files", lambda sys_root="/sys": found)
    never = _never(tmp_path)
    assert all(f"hide-file {path}" in never for path in found), never
    assert not any(line.startswith("hide-dir /sys/firmware") or "dmi/id" in line for line in never)


def test_serial_numbers_are_hidden_by_their_real_paths_and_nothing_else(tmp_path):
    from plugins.blackbox.shields.files.sandbox.platform.linux import sysfs_identity

    sys_root = tmp_path / "sys"
    usb = sys_root / "devices" / "pci0000:00" / "0000:00:14.0" / "usb1" / "1-2"
    nvme = sys_root / "devices" / "pci0000:00" / "0000:01:00.0" / "nvme" / "nvme0"
    mmc = sys_root / "devices" / "platform" / "mmc0" / "mmc0:0001"
    for device in (usb, nvme, mmc):
        device.mkdir(parents=True)
        (device / "serial").write_text("S3RIAL\n", encoding="utf-8")
        (device / "product").write_text("a product\n", encoding="utf-8")
    (mmc / "cid").write_text("0123\n", encoding="utf-8")
    (sys_root / "bus" / "mmc" / "devices").mkdir(parents=True)
    os.symlink(mmc, sys_root / "bus" / "mmc" / "devices" / "mmc0:0001")
    (sys_root / "bus" / "usb" / "devices").mkdir(parents=True)
    (sys_root / "class" / "nvme").mkdir(parents=True)
    os.symlink(usb, sys_root / "bus" / "usb" / "devices" / "1-2")
    os.symlink(nvme, sys_root / "class" / "nvme" / "nvme0")
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (outside / "serial").write_text("x\n", encoding="utf-8")
    os.symlink(outside, sys_root / "bus" / "usb" / "devices" / "planted")   # a link out of /sys/devices: never named

    files = sysfs_identity.serial_files(str(sys_root))
    assert files == sorted([str(usb / "serial"), str(nvme / "serial"), str(mmc / "serial"), str(mmc / "cid")]), files


def test_the_udev_database_and_disk_and_nvme_identifiers_are_hidden_too(tmp_path, monkeypatch):
    """Review of 9ed430e8f4 (FIX FIRST): serials stayed readable through udev's database
    (/run/udev/data: ``udevadm info``, ``lsblk -o SERIAL``), SCSI and SATA disks' VPD pages
    (vpd_pg80 / vpd_pg83) and NVMe namespaces' eui, nguid and uuid. The database folder is hidden
    whole (an entry per device, made at hot-plug), the attributes by their real paths."""
    from plugins.blackbox.shields.files.sandbox.platform.linux import sysfs_identity

    sys_root = tmp_path / "sys"
    disk = sys_root / "devices" / "pci0000:00" / "0000:00:17.0" / "ata1" / "host0" / "target0:0:0" / "0:0:0:0"
    namespace = sys_root / "devices" / "pci0000:00" / "0000:01:00.0" / "nvme" / "nvme0" / "nvme0n1"
    (disk / "block" / "sda").mkdir(parents=True)
    namespace.mkdir(parents=True)
    for name in ("vpd_pg80", "vpd_pg83"):
        (disk / name).write_text("x\n", encoding="utf-8")
    for name in ("eui", "nguid", "uuid", "wwid"):
        (namespace / name).write_text("x\n", encoding="utf-8")
    (sys_root / "class" / "block").mkdir(parents=True)
    os.symlink(disk / "block" / "sda", sys_root / "class" / "block" / "sda")
    os.symlink(disk, disk / "block" / "sda" / "device")
    os.symlink(namespace, sys_root / "class" / "block" / "nvme0n1")
    files = sysfs_identity.serial_files(str(sys_root))
    for path in (disk / "vpd_pg80", disk / "vpd_pg83", namespace / "eui", namespace / "nguid", namespace / "uuid", namespace / "wwid"):
        assert str(path) in files, (path, files)
    assert ("hide-dir", sysfs_identity.UDEV_DATA) in sysfs_identity.hidden(str(sys_root))


def test_network_and_wifi_mac_addresses_are_hidden_by_their_real_paths(tmp_path):
    """G2.4 (LOOP-012): a network card's MAC address names the machine, and /sys/class/net/*/address
    and a Wi-Fi radio's /sys/class/ieee80211/*/macaddress are world-readable. Hidden like the serials,
    by real path. (netlink's RTM_GETLINK still gives MACs to a process sharing the host's network: that
    route closes with the agent's own network namespace, G2.1.)"""
    from plugins.blackbox.shields.files.sandbox.platform.linux import sysfs_identity
    sys_root = tmp_path / "sys"
    eth = sys_root / "devices" / "pci0000:00" / "0000:00:1f.6" / "net" / "eth0"
    lo = sys_root / "devices" / "virtual" / "net" / "lo"
    phy = sys_root / "devices" / "pci0000:00" / "0000:02:00.0" / "ieee80211" / "phy0"
    for folder, name in ((eth, "address"), (lo, "address"), (phy, "macaddress")):
        folder.mkdir(parents=True)
        (folder / name).write_text("aa:bb:cc:dd:ee:ff\n", encoding="utf-8")
    (sys_root / "class" / "net").mkdir(parents=True)
    (sys_root / "class" / "ieee80211").mkdir(parents=True)
    os.symlink(eth, sys_root / "class" / "net" / "eth0")
    os.symlink(lo, sys_root / "class" / "net" / "lo")
    os.symlink(phy, sys_root / "class" / "ieee80211" / "phy0")
    found = sysfs_identity.serial_files(str(sys_root))
    real = os.path.realpath
    assert real(eth / "address") in found and real(lo / "address") in found and real(phy / "macaddress") in found, found


def test_the_machine_ids_are_hidden_when_they_exist(tmp_path):
    """G2.4: /etc/machine-id and D-Bus's /var/lib/dbus/machine-id name this installation for good
    (systemd, D-Bus and every app that keys telemetry on them). Hidden inside the agent sandbox (the
    session bus that uses them is hidden there already); a link to the first is named once."""
    from plugins.blackbox.shields.files.sandbox.platform.linux import sysfs_identity
    etc = tmp_path / "etc"
    etc.mkdir()
    (etc / "machine-id").write_text("0123456789abcdef0123456789abcdef\n", encoding="utf-8")
    dbus = tmp_path / "var" / "lib" / "dbus"
    dbus.mkdir(parents=True)
    os.symlink(etc / "machine-id", dbus / "machine-id")
    ids = sysfs_identity.machine_id_files((str(etc / "machine-id"), str(dbus / "machine-id"), str(tmp_path / "missing")))
    assert ids == [os.path.realpath(etc / "machine-id")], ids
    assert ("hide-file", os.path.realpath(etc / "machine-id")) in sysfs_identity.hidden(str(tmp_path / "nosys"), ids)


def test_systemds_runtime_copy_of_the_machine_id_is_one_of_the_ids_hidden():
    """Review on 175190d3fb: with /etc read-only (an image-based system), systemd keeps the machine id
    in /run/machine-id instead: it names the installation too."""
    from plugins.blackbox.shields.files.sandbox.platform.linux import sysfs_identity
    assert "/run/machine-id" in sysfs_identity.MACHINE_ID_FILES


def test_udevs_tag_and_link_folders_are_hidden_whole_beside_its_database(tmp_path):
    """G4.3 (the manager, cycle 9): /run/udev/tags lists every device by its ids, and /run/udev/links
    names the /dev/disk/by-id links, whose names hold disks' serials. Each is hidden whole, as the
    database is, so a device plugged in later is hidden too."""
    from plugins.blackbox.shields.files.sandbox.platform.linux import sysfs_identity

    hidden = sysfs_identity.hidden(str(tmp_path))
    for folder in ("/run/udev/data", "/run/udev/tags", "/run/udev/links"):
        assert ("hide-dir", folder) in hidden, folder
