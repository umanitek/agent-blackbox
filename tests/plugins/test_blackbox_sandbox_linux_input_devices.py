"""On Linux the agent sandbox hides the input, raw-HID and virtual-machine devices, whatever is allowed.

Security finding (OS attack-surface map DOM-006 N1.9.2: ioctls on reachable devices). The Linux
launcher runs the agent on the host's own /dev (only /dev/pts is fresh), and its seccomp filter refuses
just TIOCSTI and TIOCLINUX. The policy hides camera and sound devices only when that permission is
refused, and its never-list names no device at all. So, wherever the person's groups (input, kvm) or
logind's seat ACLs open them, a sandboxed agent can:

* create a virtual keyboard through ``/dev/uinput`` (UI_DEV_CREATE) and type into the person's desktop
  or terminal, outside the sandbox — the Linux form of DOM-007 N1.16;
* read every keystroke from ``/dev/input/event*`` (a keylogger; a plain read, no ioctl to filter);
* talk to security keys and other devices through ``/dev/hidraw*``;
* run code in a virtual machine through ``/dev/kvm``.

Contract: every rendered policy hides those four places after the never-list's mark, where no permission
can lift them. Red on the land tip. Unit level on any OS; opening the devices needs a live Linux run.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.linux import profile

DEVICES = ("/dev/uinput", "/dev/input", "/dev/kvm")


@pytest.fixture
def places(tmp_path):
    home = tmp_path / "home"
    (home / ".hermes" / "blackbox").mkdir(parents=True)
    return build([], [], [str(home / ".hermes" / "blackbox")], str(home / ".hermes/blackbox/canary"))


def _never(places, tmp_path) -> list[str]:
    lines = profile.render(places, home=str(tmp_path / "home"), runtime="/run/user/1000").splitlines()
    return lines[lines.index(profile.NEVER_MARK):]


def _hidden(path: str, never: list[str]) -> bool:
    places = [line.split(" ", 1)[1] for line in never if line.startswith(("hide-socket ", "hide-dir ", "hide-file "))]
    return any(path == place or path.startswith(place.rstrip("/") + "/") for place in places)


@pytest.mark.parametrize("device", DEVICES)
def test_the_never_list_hides_each_input_and_virtual_machine_device(places, tmp_path, device):
    assert _hidden(device, _never(places, tmp_path)), f"{device} is reachable from inside the sandbox"


def test_the_never_list_hides_raw_hid_devices(places, tmp_path):
    assert any("/dev/hidraw" in line for line in _never(places, tmp_path)), "/dev/hidraw* is reachable from inside the sandbox"
