"""The STRICT agent sandbox on macOS (DEC-198; LOOP-001 cycle 46; ``platform/macos/strict.py``): deny by
default with a measured allow-list, so every Mach service and device driver Blackbox did not list is
refused to the agent. The allow-default profile names 15 of ~2,030 services and no IOKit rule.

Every test runs the REAL launcher and Seatbelt, local work only (no internet, no listener beyond
127.0.0.1, no protected folder: LES-120), 3 runs where it decides (LES-138).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys

import pytest

from plugins.blackbox.shields.files.sandbox.permissions import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import launchers, profile as macos_profile, strict

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
STRICT = Allowances(refused=frozenset({strict.PERMISSION}))
#: Inside the sandbox: launchd's answer per service (0 handed over, 1100 refused by the sandbox).
LOOK_UP = """import ctypes, sys
system = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
port = ctypes.c_uint(0)
print(" ".join(str(system.bootstrap_look_up(ctypes.c_uint.in_dll(system, "bootstrap_port"), name.encode(), ctypes.byref(port)))
               for name in sys.argv[1:]))
"""
#: An agent's everyday work, all local: git, python (ssl, subprocess, multiprocessing), ssh, a dev server.
WORK = """set -e
cd "$1"
git init -q repo && cd repo && git config user.email a@b.c && git config user.name agent
echo hi > f && git add f && git commit -qm one && git log --oneline | wc -l | tr -d ' '
python3 -c 'import ssl, json, subprocess; print(subprocess.run(["/bin/echo", "sub"], capture_output=True, text=True).stdout.strip())'
"$2" -c 'import multiprocessing as m
if __name__ == "__main__":
    with m.Pool(2) as pool: print(sum(pool.map(abs, [-1, -2])))'
/usr/bin/ssh -V 2>&1 | cut -c1-7
"$2" -c 'import socket, threading
s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(1)
threading.Thread(target=lambda: s.accept()[0].sendall(b"served"), daemon=True).start()
print(socket.create_connection(s.getsockname(), timeout=5).recv(16).decode())'
"""


def _launch(tmp_path, allowances: Allowances, *argv: str) -> subprocess.CompletedProcess:
    profiles = tmp_path / "sandbox" / "profiles"
    profiles.mkdir(parents=True, exist_ok=True)
    profile = profiles / "codex.sb"
    profile.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary")), "sha256:" + "0" * 64, allowances), encoding="utf-8")
    snapshot = tmp_path / "listening-ports"
    snapshot.write_text("", encoding="utf-8")
    runner = launchers.runner(owner=os.getuid(), listening=str(snapshot))
    return subprocess.run(["/bin/sh", "-c", f'profile="$1"; shift; exec {runner} "$@"', "launcher", str(profile), *argv],
                          capture_output=True, text=True, timeout=120, check=False)


@REAL
@pytest.mark.skipif(not shutil.which("git"), reason="git is not installed")
@pytest.mark.parametrize("run", range(3))
def test_everyday_agent_work_runs_in_the_strict_sandbox(tmp_path, run):
    work = tmp_path / "work"
    work.mkdir()
    done = _launch(tmp_path, STRICT, "/bin/sh", "-c", WORK, "work", str(work), sys.executable)
    assert done.stdout.split() == ["1", "sub", "3", "OpenSSH", "served"], done.stderr


@REAL
@pytest.mark.parametrize("run", range(3))
def test_unlisted_services_are_refused_and_the_listed_ones_answer(tmp_path, run):
    """The control: the allow-default profile hands every one of them over."""
    unlisted = ("com.apple.pasteboard.1", "com.apple.coreservices.launchservicesd", "com.apple.windowserver.active",
                "com.apple.tccd", "com.apple.securityd.xpc")
    names = (*strict.STRICT_MACH, *unlisted)
    inside = _launch(tmp_path / "strict", STRICT, sys.executable, "-c", LOOK_UP, *names).stdout.split()
    outside = _launch(tmp_path / "default", Allowances(), sys.executable, "-c", LOOK_UP, *unlisted).stdout.split()
    assert inside == ["0"] * len(strict.STRICT_MACH) + ["1100"] * len(unlisted)
    assert outside.count("1100") == 0, outside


#: Inside the sandbox: open a user client of IOSurfaceRoot (any user may; harmless), print the IOKit return.
IOKIT_OPEN = """import ctypes
iokit = ctypes.CDLL("/System/Library/Frameworks/IOKit.framework/IOKit")
iokit.IOServiceMatching.restype = ctypes.c_void_p
iokit.IOServiceGetMatchingService.argtypes = [ctypes.c_uint, ctypes.c_void_p]
iokit.IOServiceOpen.argtypes = [ctypes.c_uint, ctypes.c_uint, ctypes.c_uint, ctypes.POINTER(ctypes.c_uint)]
service = iokit.IOServiceGetMatchingService(0, iokit.IOServiceMatching(b"IOSurfaceRoot"))
task = ctypes.c_uint.in_dll(ctypes.CDLL(None), "mach_task_self_")
print(hex(iokit.IOServiceOpen(service, task, 0, ctypes.byref(ctypes.c_uint(0))) & 0xffffffff))
"""
NOT_PERMITTED = "0xe00002e2"   # kIOReturnNotPermitted


@REAL
@pytest.mark.parametrize("run", range(3))
def test_device_drivers_are_refused(tmp_path, run):
    """IOKit: the allow-default profile has no rule (the control opens it); strict refuses every user client.
    (Reading the registry's properties is not mediated by Seatbelt: ioreg still lists devices.)"""
    assert _launch(tmp_path / "default", Allowances(), sys.executable, "-c", IOKIT_OPEN).stdout.split() == ["0x0"]
    assert _launch(tmp_path / "strict", STRICT, sys.executable, "-c", IOKIT_OPEN).stdout.split() == [NOT_PERMITTED]


@REAL
def test_blackboxs_own_refusals_still_hold_in_the_strict_sandbox(tmp_path):
    """The permission and never-list lines follow the strict base: the canary stays unreadable."""
    canary = tmp_path / "canary"
    canary.write_text("secret", encoding="utf-8")
    done = _launch(tmp_path, STRICT, "/bin/cat", str(canary))
    assert done.returncode != 0 and "secret" not in done.stdout


def test_the_mach_allow_list_is_the_reviewed_three_and_the_profile_allows_no_other():
    """Drift (LES-137): a new name is a reviewed change here, and no other line opens Mach."""
    assert strict.STRICT_MACH == ("com.apple.system.opendirectoryd.libinfo", "com.apple.TrustEvaluationAgent",
                                  "com.apple.bsd.dirhelper")
    text = macos_profile.render(build([], [], [], "/x/canary"), "", STRICT)
    allows = [line for line in text.splitlines() if line.startswith("(allow") and "mach" in line]
    assert allows == ['(allow mach-lookup (global-name ' + " ".join(f'"{name}"' for name in strict.STRICT_MACH) + "))"]
    assert "(allow default)" not in text and text.splitlines()[2].startswith("(deny default")


def test_strict_is_opt_in_and_macos_only():
    from plugins.blackbox.shields.files.sandbox import permissions
    allowances = permissions.allowances(permissions.Settings(), "claude-code")
    assert strict.PERMISSION not in allowances.refused, "opt-in until the VM round (DEC-198)"
    assert "(allow default)" in macos_profile.render(build([], [], [], "/x/canary"), "", allowances)
