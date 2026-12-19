"""The macOS agent sandbox refuses the services behind the system's administrator-password dialog
(LOOP-001 cycle 25; G46.1, hardening).

``com.apple.authd`` and ``com.apple.security.authhost`` answer a bootstrap lookup from anywhere on
macOS 27.2.1, the sandbox included: a program an agent builds could raise a GENUINE macOS password
dialog (Authorization Services), and a person who approves it gives that program administrator rights
(the password goes to authd, never to the program). Every profile refuses both, labelled
"auth-dialog" in the log. The Security server itself stays reachable (the keychain and TLS need it).
Proof without a dialog: the lookup succeeds outside (the control, LES-165) and is refused inside.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile
from plugins.blackbox.shields.files.sandbox.platform.macos.sbpl import tagged

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
LOOKUP = """import ctypes, sys
libc = ctypes.CDLL(None); port = ctypes.c_uint(0); bootstrap = ctypes.c_uint.in_dll(libc, "bootstrap_port")
print(" ".join(str(libc.bootstrap_look_up(bootstrap, name.encode(), ctypes.byref(port))) for name in sys.argv[1:]))
"""
STILL_OPEN = ("com.apple.SecurityServer",)


def _profile(tmp_path) -> str:
    path = tmp_path / "agent.sb"
    path.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary"))), encoding="utf-8")
    return str(path)


def _lookups(argv: list[str], *services: str) -> list[str]:
    return subprocess.run([*argv, sys.executable, "-c", LOOKUP, *services], capture_output=True, text=True,
                          timeout=60, check=False).stdout.split()


def test_every_profile_refuses_the_password_dialog_services_in_its_never_list(tmp_path):
    rule = tagged(["(deny mach-lookup " + " ".join(f'(global-name "{name}")' for name in macos_profile.AUTH_DIALOG_SERVICES) + ")"],
                  "auth-dialog")[0]
    assert rule in macos_profile._never(build([], [], [], str(tmp_path / "canary")))
    assert not set(STILL_OPEN) & set(macos_profile.AUTH_DIALOG_SERVICES), "the keychain and TLS need the Security server"


@REAL
def test_the_dialog_services_are_found_outside_and_refused_inside_while_the_security_server_answers(tmp_path):
    services = (*macos_profile.AUTH_DIALOG_SERVICES, *STILL_OPEN)
    assert _lookups([], *services) == ["0"] * len(services), "control: every service answers outside (LES-165)"
    for _ in range(3):   # LES-138
        inside = _lookups([macos_profile.SANDBOX_EXEC, "-f", _profile(tmp_path)], *services)
        refused, still = inside[:len(macos_profile.AUTH_DIALOG_SERVICES)], inside[len(macos_profile.AUTH_DIALOG_SERVICES):]
        assert all(code != "0" for code in refused) and still == ["0"], inside
