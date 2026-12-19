"""Other vendors' root helpers refused to every macOS agent sandbox (DOM-007 N26, M-S-56;
``platform/macos/vendor_daemons/launch_daemons.py``).

Proven with the REAL sandbox and launchd without starting anything (LES-120): a fixture LaunchDaemons folder
registers a made-up service, which launchd answers "no such service" (1102) outside and the sandbox refuses
(1100) inside; the real vendor helpers on this Mac are looked up INSIDE only, refused before launchd starts
them. 3 runs (LES-138).
"""

from __future__ import annotations

import os
import plistlib
import subprocess
import sys

import pytest

from plugins.blackbox.shields.files.sandbox.permissions import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile
from plugins.blackbox.shields.files.sandbox.platform.macos.vendor_daemons import launch_daemons

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
LOOK_UP = """import ctypes, sys
system = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
port = ctypes.c_uint(0)
print(" ".join(str(system.bootstrap_look_up(ctypes.c_uint.in_dll(system, "bootstrap_port"), name.encode(), ctypes.byref(port)))
               for name in sys.argv[1:]))
"""
REFUSED, UNKNOWN = "1100", "1102"
PROBE = "com.example.blackbox-probe.helper"


def _daemons(folder) -> None:
    """A vendor helper (PROBE), Apple's own, Blackbox's own and an unreadable plist."""
    folder.mkdir()
    for name, job in (("com.example.helper", {"Label": "com.example.helper", "MachServices": {PROBE: True}}),
                      ("com.apple.x", {"Label": "com.apple.x", "MachServices": {"com.apple.x.service": True}}),
                      ("ai.umanitek.blackbox.netd", {"Label": "ai.umanitek.blackbox.netd", "MachServices": {"ai.umanitek.blackbox.x": True}})):
        with open(folder / f"{name}.plist", "wb") as handle:
            plistlib.dump(job, handle)
    (folder / "broken.plist").write_bytes(b"not a plist")


def test_only_other_vendors_services_are_listed(tmp_path):
    _daemons(tmp_path / "daemons")
    assert launch_daemons.vendor_services(str(tmp_path / "daemons")) == (PROBE,)


def _inside(tmp_path, *names: str) -> list[str]:
    profile = tmp_path / "agent.sb"
    profile.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary")), "", Allowances()), encoding="utf-8")
    return subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(profile), sys.executable, "-I", "-c", LOOK_UP, *names],
                          capture_output=True, text=True, timeout=60, check=True).stdout.split()


@REAL
@pytest.mark.parametrize("run", range(3))
def test_a_vendor_helper_is_refused_inside_and_unknown_outside(tmp_path, monkeypatch, run):
    _daemons(tmp_path / "daemons")
    monkeypatch.setattr(launch_daemons, "LAUNCH_DAEMONS", str(tmp_path / "daemons"))
    outside = subprocess.run([sys.executable, "-I", "-c", LOOK_UP, PROBE], capture_output=True, text=True, timeout=60, check=True)
    assert outside.stdout.split() == [UNKNOWN], "the control: launchd only says there is no such service"
    assert _inside(tmp_path, PROBE) == [REFUSED]


@REAL
@pytest.mark.skipif(not launch_daemons.vendor_services(), reason="no other vendor's root helper on this Mac")
def test_every_vendor_helper_on_this_mac_is_refused_inside(tmp_path):
    names = launch_daemons.vendor_services()
    for _ in range(3):
        assert _inside(tmp_path, *names) == [REFUSED] * len(names), names


def test_an_app_bundles_own_daemon_is_listed_too(tmp_path, monkeypatch):
    """The review of d30e2fd0cf: an SMAppService daemon lives in <app>/Contents/Library/LaunchDaemons, not in
    /Library/LaunchDaemons (Tailscale's tssentineld on the founder's Mac)."""
    embedded = tmp_path / "Applications/Vendor.app/Contents/Library/LaunchDaemons"
    embedded.mkdir(parents=True)
    with open(embedded / "com.vendor.sentinel.plist", "wb") as handle:
        plistlib.dump({"Label": "com.vendor.sentinel", "MachServices": {"com.vendor.sentinel": True},
                       "BundleProgram": "Contents/Library/LaunchDaemons/sentinel"}, handle)
    monkeypatch.setattr(launch_daemons, "LAUNCH_DAEMONS", str(tmp_path / "none"))
    monkeypatch.setattr(launch_daemons, "EMBEDDED", (str(tmp_path / "Applications/*.app/Contents/Library/LaunchDaemons"),))
    assert launch_daemons.vendor_services() == ("com.vendor.sentinel",)
