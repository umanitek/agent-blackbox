"""The macOS agent sandbox refuses the screen-capture service (LOOP-001 cycle 24; the scorecard
row M-A6, "never" but not refused).

``screencapture`` and every ScreenCaptureKit / ReplayKit capture reach ``com.apple.replayd`` (measured
on macOS 27.2.1). Every profile refuses looking it up, labelled "screen" in the log. Refused, the
capture waits forever for the service, so the sandbox's own ``screencapture`` (first on the
sandboxed PATH) answers at once instead. The proof needs no picture of the screen: the service
lookup succeeds outside the sandbox (the control, LES-165) and is refused inside. Capture also needs
the terminal's Screen Recording grant; the VM proves the capture itself.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile, tools as macos_tools
from plugins.blackbox.shields.files.sandbox.platform.macos.sbpl import tagged

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
LOOKUP = """import ctypes, sys
libc = ctypes.CDLL(None)
port = ctypes.c_uint(0)
bootstrap = ctypes.c_uint.in_dll(libc, "bootstrap_port")
print(libc.bootstrap_look_up(bootstrap, sys.argv[1].encode(), ctypes.byref(port)))
"""


def _profile(tmp_path) -> str:
    path = tmp_path / "agent.sb"
    path.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary"))), encoding="utf-8")
    return str(path)


def _lookup(argv: list[str], service: str) -> str:
    return subprocess.run([*argv, sys.executable, "-c", LOOKUP, service], capture_output=True, text=True,
                          timeout=60, check=False).stdout.strip()


def test_every_profile_refuses_the_screen_capture_service_in_its_never_list(tmp_path):
    rules = tagged(["(deny mach-lookup " + " ".join(f'(global-name "{name}")' for name in macos_profile.SCREEN_CAPTURE_SERVICES) + ")",
                    f'(deny process-exec (literal "{macos_profile.SCREENCAPTURE}"))'], "screen")
    never = macos_profile._never(build([], [], [], str(tmp_path / "canary")))
    assert all(rule in never for rule in rules)


@REAL
def test_the_screen_capture_service_is_found_outside_and_refused_inside(tmp_path):
    for service in macos_profile.SCREEN_CAPTURE_SERVICES:
        assert _lookup([], service) == "0", "control: the service answers outside the sandbox"
        for _ in range(3):   # LES-138
            assert _lookup([macos_profile.SANDBOX_EXEC, "-f", _profile(tmp_path)], service) not in ("0", ""), service


@REAL
def test_the_sandbox_screencapture_answers_at_once_instead_of_waiting(tmp_path):
    macos_tools.refresh_tools(str(tmp_path))
    standin = tmp_path / macos_tools.TOOLS_FOLDER / "screencapture"
    if not os.path.exists(macos_tools.SCREEN_TOOLS[0]):
        pytest.skip("no screencapture on this Mac")
    done = subprocess.run([str(standin), "-x", str(tmp_path / "shot.png")], capture_output=True, text=True, timeout=10, check=False)
    assert done.returncode != 0 and macos_tools.SCREEN_NOTE in done.stderr + done.stdout
    assert not (tmp_path / "shot.png").exists()


@REAL
def test_screencapture_by_its_full_path_fails_at_once_inside(tmp_path):
    """The nit: a direct /usr/sbin/screencapture hung the tool call; now it is refused to run."""
    if not os.path.exists(macos_profile.SCREENCAPTURE):
        pytest.skip("no screencapture on this Mac")
    done = subprocess.run([macos_profile.SANDBOX_EXEC, "-f", _profile(tmp_path), macos_profile.SCREENCAPTURE, "-x", str(tmp_path / "s.png")],
                          capture_output=True, text=True, timeout=10, check=False)
    assert done.returncode != 0 and not (tmp_path / "s.png").exists()
