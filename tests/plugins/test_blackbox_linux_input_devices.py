"""Display access without the display (LOOP-003 N13): keystrokes read or typed through the kernel's
input devices, never through X11 or Wayland.

* /dev/uinput makes a virtual keyboard: typing into the person's session, outside the sandbox (many
  udev rules — Steam's, input remappers' — give the logged-in user access);
* /dev/input/event* reads every key pressed where the person is in the ``input`` group (a keylogger);
* /dev/hidraw* talks to a keyboard, a security key or a reader directly (verifier of N14, G23.1).

None is something an agent needs, so every agent is refused all three, whatever its permissions.
"""

from __future__ import annotations

import os

from plugins.blackbox.shields.files.sandbox.permissions.model import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.linux import profile

RUNTIME = "/run/user/1000"


def _lines(tmp_path, allowances: Allowances | None = None) -> list[str]:
    places = build([], [], [], str(tmp_path / "canary"), is_folder=lambda _path: True)
    text = profile.render(places, home=str(tmp_path / "home"), runtime=RUNTIME)
    lines = text.splitlines()
    if allowances is not None:
        lines += profile.permission_lines(allowances, home=str(tmp_path / "home"), runtime=RUNTIME)
    return lines


def test_every_agent_is_refused_the_input_devices_whatever_its_permissions(tmp_path):
    for lines in (_lines(tmp_path), _lines(tmp_path, Allowances(lifted=frozenset({"camera-mic", "clipboard"})))):
        assert "hide-socket /dev/uinput" in lines, "a virtual keyboard types into the person's session"
        assert "hide-socket /dev/input" in lines, "every key pressed"
        assert "hide-socket-glob /dev/hidraw*" in lines, "keyboards and security keys, directly"


def test_raw_usb_and_the_gpus_render_nodes_are_hidden_from_every_agent(tmp_path):
    """The inventory L-S-85 (raw USB through libusb: a FIDO key, a phone, a hardware wallet; G24.3)
    and L-S-86 (GPU render nodes: GPU work and memory other programs left on the GPU). /dev/bus/usb
    is hidden as a FOLDER, so a device plugged in after the start is hidden too; every line is a
    directive the launcher reads (an unknown one refuses the whole policy)."""
    known = {"hide-dir", "hide-file", "hide-socket", "hide-glob", "hide-socket-glob"}
    for lines in (_lines(tmp_path), _lines(tmp_path, Allowances(lifted=frozenset({"camera-mic", "clipboard"})))):
        assert "hide-dir /dev/bus/usb" in lines and "hide-socket-glob /dev/dri/renderD*" in lines, lines
        assert all(line.split(" ", 1)[0] in known for line in lines if "/dev/" in line and line.startswith("hide"))


def test_serial_adapters_the_display_and_rfkill_are_hidden_from_every_agent(tmp_path):
    """DOM-006 DN-2103: USB serial adapters (a modem's AT commands, flashing a board), USB HID through
    hiddev, the display GPU and framebuffer (the screen) and rfkill (switching the network off) are
    hidden from every agent, whatever it is allowed; /dev/usb as a FOLDER, so a later device is too."""
    for lines in (_lines(tmp_path), _lines(tmp_path, Allowances(lifted=frozenset({"camera-mic", "clipboard", "docker"})))):
        assert "hide-dir /dev/usb" in lines, lines
        for glob in ("/dev/ttyACM*", "/dev/ttyUSB*", "/dev/dri/card*", "/dev/fb*"):
            assert f"hide-socket-glob {glob}" in lines, (glob, lines)
        assert "hide-socket /dev/rfkill" in lines, lines


def test_a_virtual_hid_device_is_hidden_and_vm_devices_go_with_docker(tmp_path):
    """Audit #10 (devices.txt): /dev/uhid makes a virtual HID keyboard like /dev/uinput, hidden from
    every agent; vhost and tun are refused with Docker and open where the person allowed Docker;
    /dev/kvm is hidden whatever is allowed (DOM-006 N1.9.2)."""
    refused = _lines(tmp_path, Allowances(refused=frozenset({"docker"})))
    assert "hide-socket /dev/uhid" in refused
    assert all(f"hide-socket {device}" in refused for device in ("/dev/kvm", "/dev/vhost-net", "/dev/vhost-vsock", "/dev/net/tun"))
    allowed = _lines(tmp_path, Allowances(lifted=frozenset({"docker"})))
    assert "hide-socket /dev/kvm" in allowed, "KVM stays hidden when Docker is allowed"
    assert "hide-socket /dev/net/tun" not in allowed, "rootless containers keep tun when Docker is allowed"


def test_the_status_page_says_whether_the_agents_have_their_own_minimal_dev(tmp_path):
    """DOM-006 DN-2103: a launcher that gives each agent its own minimal /dev says so ("devices" yes);
    an older one that hides a list says a device plugged in later stays reachable."""
    from plugins.blackbox.shields.files.sandbox.platform.linux import probe

    fake = tmp_path / "blackbox-sandbox"
    for version, (said, enforced) in enumerate(((',"minimal_dev":true', "yes"), ("", "no")), start=1):
        fake.write_text('#!/bin/sh\necho \'{"format":1,"userns":true,"seccomp":true,"signals":"none","helper_rules":false'
                        + said + '}\'\n', encoding="utf-8")
        fake.chmod(0o755)
        os.utime(fake, ns=(version, version))   # another file version: probed again
        row = {row["layer"]: row for row in probe.layers(str(fake))}["devices"]
        assert row["enforced"] == enforced, row
        assert ("plugged in after" in row["note"]), row
