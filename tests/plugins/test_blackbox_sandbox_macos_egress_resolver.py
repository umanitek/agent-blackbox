"""The internet limit closes mDNSResponder's Mach service as well as its socket (LOOP-001 cycle 31,
under N1 "agent internet confinement").

With the socket refused (LES-235), a Network.framework connect inside the limit still resolved a random
``<r>.127.0.0.2.nip.io`` through ``com.apple.dnssd.service`` (probed on macOS 27.2.1, 3 runs). Only the
connect was refused, so a name, and data smuggled in it, still left the Mac. This test makes no
network call: it asks launchd for the service, which answers outside the sandbox (the control,
LES-165) and must be refused inside the limit, run after run (LES-138). Red on the base afde78e219.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from plugins.blackbox.shields.files.sandbox.permissions import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
#: bootstrap_look_up(name): prints launchd's answer, 0 when the service was handed over.
LOOK_UP = """import ctypes, sys
system = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
port = ctypes.c_uint(0)
print(system.bootstrap_look_up(ctypes.c_uint.in_dll(system, "bootstrap_port"), sys.argv[1].encode(), ctypes.byref(port)))
"""


def _look_up(name: str, profile: str | None = None) -> int:
    argv = [sys.executable, "-c", LOOK_UP, name]
    if profile:
        argv = [macos_profile.SANDBOX_EXEC, "-f", profile, *argv]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=True)
    return int(done.stdout.split()[-1])


def _profile(tmp_path, allowances: Allowances) -> str:
    path = tmp_path / "agent.sb"
    path.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary")), "sha256:" + "0" * 64, allowances), encoding="utf-8")
    return str(path)


@REAL
@pytest.mark.parametrize("closed", [False, True], ids=["limit-with-proxy", "internet-closed"])
def test_the_limit_refuses_mdnsresponder_s_lookup_service(tmp_path, closed):
    service = "com.apple.dnssd.service"
    assert _look_up(service) == 0, "launchd hands the service out without the limit (the control)"
    limited = _profile(tmp_path, Allowances(internet_closed=True) if closed else Allowances(egress_port=1))
    for _ in range(3):
        assert _look_up(service, limited) != 0, "a sandboxed agent under the limit still reached the lookup service"


@REAL
def test_without_a_limit_the_lookup_service_stays_open(tmp_path):
    """The service is closed only by the limit: an agent with the internet allowed still resolves."""
    assert _look_up("com.apple.dnssd.service", _profile(tmp_path, Allowances())) == 0
