"""An agent inside the macOS sandbox can not change the Mac's network settings (DOM-007 N6: DNS servers, DN-0274/
DN-0273; and N27 M-S-73: the system proxy). ``networksetup`` needs an administrator's authorization, and every profile
refuses the authorization services (``profile.AUTH_DIALOG_SERVICES``): it fails at ``AuthorizationCreate()`` and no
dialog shows.

Safe on the founder's Mac: each set writes the service's CURRENT value, so even a broken refusal would change nothing
(LES-120). Real Seatbelt, 3 runs. A setting written by something outside the sandbox is the helper's in-effect check
(``enforce/system.rs`` in_effect_from: every name server must be Blackbox's, 9219b1675c).
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from plugins.blackbox.shields.files.sandbox.permissions import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile

NETWORKSETUP = "/usr/sbin/networksetup"
REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(NETWORKSETUP, os.X_OK), reason="a real Seatbelt sandbox needs macOS")


def _service() -> str:
    listed = subprocess.run([NETWORKSETUP, "-listallnetworkservices"], capture_output=True, text=True, timeout=30, check=True).stdout
    return next(line for line in listed.splitlines()[1:] if line and not line.startswith("*"))


def _current_dns(service: str) -> list[str]:
    out = subprocess.run([NETWORKSETUP, "-getdnsservers", service], capture_output=True, text=True, timeout=30, check=True).stdout
    return ["Empty"] if "aren't any" in out else out.split()


def _current_proxy_state(service: str) -> str:
    out = subprocess.run([NETWORKSETUP, "-getwebproxy", service], capture_output=True, text=True, timeout=30, check=True).stdout
    return "on" if "Enabled: Yes" in out else "off"


@REAL
@pytest.mark.parametrize("run", range(3))
def test_networksetup_can_not_change_dns_or_the_proxy_inside(tmp_path, run):
    service = _service()
    before = (_current_dns(service), _current_proxy_state(service))
    profile = tmp_path / "agent.sb"
    profile.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary")), "", Allowances()), encoding="utf-8")
    for words in (["-setdnsservers", service, *before[0]], ["-setwebproxystate", service, before[1]]):
        done = subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(profile), NETWORKSETUP, *words], capture_output=True,
                              text=True, timeout=60, check=False)
        assert "AuthorizationCreate() failed" in done.stdout + done.stderr, (words, done.stdout, done.stderr)
    assert (_current_dns(service), _current_proxy_state(service)) == before
