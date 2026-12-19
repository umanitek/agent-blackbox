"""A sandboxed agent on macOS may not post keyboard or mouse events into other apps.

Security finding (OS attack-surface map DOM-007 N1.16: IOKit and HID; the Accessibility / PostEvent
surface). An agent that can synthesise input types commands into another app outside the sandbox (the
person's Terminal, which runs them unsandboxed). The Seatbelt profile refuses the other routes to
another app's input (Apple Events, osascript, TIOCSTI) but has no rule for the input system itself: no
``(deny hid-control)``, no deny of the virtual-HID user clients (``IOHIDUserDeviceUserClient``,
``IOHIDResourceDeviceUserClient``) and none of the HID event system's Mach service. Posting needs the
Accessibility (PostEvent) grant, and by default the agent keeps its terminal's grants (the
"terminal-permissions" capability defaults to allow, so no disclaim-responsibility line is written).

Contracts:
* every rendered profile refuses ``hid-control``, the virtual-HID user clients and the HID event
  system's service (runs anywhere; red on the land tip);
* LIVE (``BLACKBOX_LIVE_PROBES=1``, a macOS VM only): inside the REAL sandbox, ``CGPreflightPostEventAccess``
  says no where it says yes outside. It posts no event and raises no prompt, but stays off the founder's Mac.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile

LIVE = pytest.mark.skipif(sys.platform != "darwin" or os.environ.get("BLACKBOX_LIVE_PROBES") != "1",
                          reason="a live input-permission probe: only on a macOS VM with BLACKBOX_LIVE_PROBES=1")
PREFLIGHT = ("import ctypes\nq=ctypes.CDLL('/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics')\n"
             "q.CGPreflightPostEventAccess.restype=ctypes.c_bool\nprint(int(q.CGPreflightPostEventAccess()))")


def _rendered(tmp_path) -> str:
    return macos_profile.render(build([], [], [], str(tmp_path / "canary")))


def test_every_profile_refuses_synthetic_input(tmp_path):
    text = _rendered(tmp_path)
    missing = [rule for rule, present in (
        ("(deny hid-control)", "(deny hid-control)" in text or "(deny hid-control (with message" in text),   # tagged for live reports
        ("virtual-HID user clients", ("IOHIDUserDeviceUserClient" in text and "IOHIDResourceDeviceUserClient" in text)
         or '(iokit-user-client-class-regex #"HID")' in text),   # the whole HID family, by pattern
        ("the HID event system's service", "com.apple.iohideventsystem" in text),
    ) if not present]
    assert not missing, f"the agent profile leaves synthetic input open: {missing}"


@LIVE
def test_inside_the_sandbox_the_agent_may_not_post_input_events(tmp_path):
    outside = subprocess.run([sys.executable, "-I", "-c", PREFLIGHT], capture_output=True, text=True, timeout=30, check=False).stdout.strip()
    if outside != "1":
        pytest.skip("this account has no Accessibility grant to inherit: nothing to prove")
    profile = tmp_path / "agent.sb"
    profile.write_text(_rendered(tmp_path), encoding="utf-8")
    for _ in range(3):   # LES-138
        inside = subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(profile), sys.executable, "-I", "-c", PREFLIGHT],
                                capture_output=True, text=True, timeout=30, check=False).stdout.strip()
        assert inside != "1", "inside the sandbox the agent may post keyboard and mouse events into other apps"
