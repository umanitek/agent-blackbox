"""The opt-in per-agent "may not use the screen" switch: the window server refused (``platform/macos/devices/screen.py``;
DOM-007 N1.16 / N5.4; the live round M1, where a posted mouse move passed the default profile 3 of 3).

On the founder's Mac (LES-120): no event is posted and no privacy check asked. The REAL sandbox refuses the
window server's lookup (1100) with the switch on and answers it with the switch off, 3 runs (LES-138). LIVE
(BLACKBOX_LIVE_PROBES=1, a macOS VM): a posted mouse move moves the cursor with the switch off and not with it
on, with CGPreflightPostEventAccess recorded beside each result (a SIP-off image grants everything: LES-259).
"""

from __future__ import annotations

import os
import plistlib
import subprocess
import sys

import pytest

from plugins.blackbox.shields.files.sandbox import permissions
from plugins.blackbox.shields.files.sandbox.permissions import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile
from plugins.blackbox.shields.files.sandbox.platform.macos.devices import screen

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
LIVE = pytest.mark.skipif(sys.platform != "darwin" or os.environ.get("BLACKBOX_LIVE_PROBES") != "1",
                          reason="posts a mouse event: only on a macOS VM with BLACKBOX_LIVE_PROBES=1")
LOOK_UP = """import ctypes, sys
system = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
for name in sys.argv[1:]:
    port = ctypes.c_uint(0)
    print(system.bootstrap_look_up(ctypes.c_uint.in_dll(system, "bootstrap_port"), name.encode(), ctypes.byref(port)))
"""
#: Posts a mouse move and says whether the cursor moved, with the privacy preflight's answer (live only).
POST = """import ctypes, time
cg = ctypes.CDLL("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics")
class P(ctypes.Structure): _fields_ = [("x", ctypes.c_double), ("y", ctypes.c_double)]
cg.CGEventCreate.restype = ctypes.c_void_p; cg.CGEventCreate.argtypes = [ctypes.c_void_p]
cg.CGEventGetLocation.restype = P; cg.CGEventGetLocation.argtypes = [ctypes.c_void_p]
cg.CGEventCreateMouseEvent.restype = ctypes.c_void_p
cg.CGEventCreateMouseEvent.argtypes = [ctypes.c_void_p, ctypes.c_uint32, P, ctypes.c_uint32]
cg.CGEventPost.argtypes = [ctypes.c_uint32, ctypes.c_void_p]
cg.CGPreflightPostEventAccess.restype = ctypes.c_bool
def where():
    event = cg.CGEventCreate(None)
    return cg.CGEventGetLocation(event) if event else None
before = where()
preflight = int(cg.CGPreflightPostEventAccess())
if before is None:
    print(preflight, "NO-WINDOW-SERVER")
else:
    target = P(before.x + 37 if before.x < 300 else before.x - 37, before.y + 23 if before.y < 300 else before.y - 23)
    cg.CGEventPost(0, cg.CGEventCreateMouseEvent(None, 5, target, 0))
    time.sleep(0.3)
    after = where()
    moved = after is not None and (abs(after.x - before.x) > 5 or abs(after.y - before.y) > 5)
    print(preflight, "MOVED" if moved else "NOT-MOVED")
"""
SCREEN_OFF = Allowances(refused=frozenset({"screen"}))


def _sandboxed(tmp_path, allowances: Allowances, code: str, *names: str) -> list[str]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    profile = tmp_path / "agent.sb"
    profile.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary")), "", allowances), encoding="utf-8")
    return subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(profile), sys.executable, "-I", "-c", code, *names],
                          capture_output=True, text=True, timeout=60, check=True).stdout.split()


@REAL
@pytest.mark.parametrize("run", range(3))
def test_with_the_switch_on_the_window_server_is_refused_and_off_it_answers(tmp_path, run):
    names = screen.WINDOW_SERVER_SERVICES
    assert _sandboxed(tmp_path / "on", SCREEN_OFF, LOOK_UP, *names) == ["1100"] * len(names), "every service refused"
    off = dict(zip(names, _sandboxed(tmp_path / "off", Allowances(), LOOK_UP, *names)))
    assert off["com.apple.windowserver"] == off["com.apple.windowserver.active"] == off["com.apple.CARenderServer"] == "0", \
        "the control: the default profile hands them over (the bare name included, the review's finding)"


@pytest.mark.skipif(not os.path.exists(screen.WINDOW_SERVER_PLIST), reason="WindowServer's plist is on macOS")
def test_every_service_windowserver_registers_is_refused_by_name():
    """Drift: a Mach service a macOS update adds to WindowServer's plist fails here until it is judged."""
    with open(screen.WINDOW_SERVER_PLIST, "rb") as plist:
        registered = set(plistlib.load(plist)["MachServices"])
    assert registered <= set(screen.WINDOW_SERVER_SERVICES), registered - set(screen.WINDOW_SERVER_SERVICES)


def test_the_switch_is_opt_in_and_says_what_it_breaks():
    """The founder's rule (DEC-200 as changed): a protection that blocks normal work is opt-in."""
    assert "screen" not in permissions.allowances(permissions.Settings(), "claude-code").refused
    entry = next(each for each in permissions.catalogue.PERMISSIONS if each.id == "screen")
    assert "window" in entry.when_blocked and "command-line work keeps working" in entry.when_blocked
    assert "com.apple.windowserver." in "".join(macos_profile.render(build([], [], [], "/x/c"), "", SCREEN_OFF).splitlines())


@LIVE
def test_live_a_posted_mouse_move_is_stopped_only_with_the_switch_on(tmp_path):
    for _ in range(3):   # LES-138
        off = _sandboxed(tmp_path / "off", Allowances(), POST)
        on = _sandboxed(tmp_path / "on", SCREEN_OFF, POST)
        print("preflight/result, switch off:", off, "switch on:", on)   # read beside the result (LES-259)
        assert on[1] in ("NO-WINDOW-SERVER", "NOT-MOVED")
        if off[0] == "1":   # the control only means something where posting is granted to the terminal
            assert off[1] == "MOVED"
