"""A sandboxed agent on macOS may not reach Xcode's previews daemon, which starts work outside the sandbox.

Security finding (OS attack-surface map DOM-007 N2.12: launchd services a sandboxed caller can reach).
``com.apple.dt.previewsd`` is a per-user launch agent (/System/Library/LaunchAgents/
com.apple.dt.previewsd.plist, Aqua sessions, started on demand) that runs in the person's own session,
outside any Seatbelt profile. Its Mach services include ``installservice`` (install and launch a preview
build), ``shellpipeservice`` and ``agentpipeservice`` (pipes to the processes it runs) and
``previewservice``. Blackbox's agent profile is ``(allow default)`` with named ``mach-lookup`` denies
(camera and microphone, keychain, preferences, clipboard, screen capture, authentication dialogs), and
none of them names previewsd: a sandboxed agent can look its services up and ask a process outside the
sandbox to install and run code for it, the same class as the AppleEvents and launchd rows.

Two contracts:
* the generated profile denies mach-lookup of every previewsd service that starts or pipes to a process
  (runs anywhere; red on fcc7e81d31);
* LIVE (``BLACKBOX_LIVE_PROBES=1`` only, a macOS VM: a lookup can start the launch agent, so it never runs
  on the founder's Mac): from inside the REAL sandbox, ``bootstrap_look_up`` of each such service fails.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from plugins.blackbox.shields.files import changes, mode as files_mode, sandbox
from plugins.blackbox.shields.files.sandbox import platform

SERVICES = ("com.apple.dt.previewsd.installservice", "com.apple.dt.previewsd.installservice.mac",
            "com.apple.dt.previewsd.shellpipeservice", "com.apple.dt.previewsd.shellpipeservice.mac",
            "com.apple.dt.previewsd.agentpipeservice", "com.apple.dt.previewsd.agentpipeservice.mac",
            "com.apple.dt.previewsd.previewservice", "com.apple.dt.previewsd.previewservice.mac")
LIVE = pytest.mark.skipif(sys.platform != "darwin" or os.environ.get("BLACKBOX_LIVE_PROBES") != "1",
                          reason="a live launchd lookup: only on a macOS VM with BLACKBOX_LIVE_PROBES=1")
LOOKUP = ("import ctypes,sys\nlib=ctypes.CDLL('/usr/lib/libSystem.dylib')\n"
          "boot=ctypes.c_uint.in_dll(lib,'bootstrap_port')\nport=ctypes.c_uint(0)\n"
          "print(lib.bootstrap_look_up(boot,sys.argv[1].encode(),ctypes.byref(port)))")


@pytest.fixture
def profile_text(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    (real / ".hermes" / "blackbox").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("HERMES_HOME", str(real / ".hermes"))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    monkeypatch.setattr(platform, "startup_places", lambda folder: ([], [], []))
    changes.reset()
    sandbox.sync(files_mode.build(enabled=True, protected=(), sandboxed=("claude-code",)))
    yield sandbox.profile_path().read_text(encoding="utf-8")
    changes.reset()


def _denied(text: str, service: str) -> bool:
    return any("deny mach-lookup" in line and (f'"{service}"' in line or '"com.apple.dt.previewsd' in line
                                                and "global-name-prefix" in line)
               for line in text.splitlines())


@pytest.mark.skipif(sys.platform != "darwin", reason="the Seatbelt profile is written on macOS")
def test_the_profile_denies_previewsd_services_that_start_work_outside_the_sandbox(profile_text):
    open_services = [service for service in SERVICES if not _denied(profile_text, service)]
    assert not open_services, f"the sandbox profile lets an agent reach previewsd: {open_services}"


@LIVE
def test_a_sandboxed_caller_can_not_look_up_previewsd(profile_text):
    for service in SERVICES:
        done = subprocess.run(["/usr/bin/sandbox-exec", "-f", str(sandbox.profile_path()), sys.executable, "-I", "-c",
                               LOOKUP, service], capture_output=True, text=True, timeout=30, check=False)
        assert done.stdout.strip() not in ("0", ""), f"{service} answered a sandboxed lookup"
