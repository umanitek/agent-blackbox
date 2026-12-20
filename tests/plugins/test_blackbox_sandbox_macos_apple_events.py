"""The macOS agent sandbox sends no Apple Events (LOOP-001 cycle 5, gap G4.2;
plugins/blackbox/shields/files/sandbox/platform/macos/profile.py ``_never``).

The never-list's "app-drivers" entry keeps an agent from driving other apps — the apps run
OUTSIDE its sandbox, so an app told to copy a file, run a command or open a web address does it with
the person's full rights and past the internet limit. The profile refused only the driver
PROGRAMS (osascript, automator, shortcuts); any compiled program can send the same Apple Event
itself. Probed on macOS 27.2 (2026-12-12): from inside the sandbox an event reached Finder, which
the terminal is allowed to automate.

The real test sends a no-op event to Finder (class 'BkBx', id 'noop': no app handles it; Finder
answers "not handled" and changes nothing) — refused, the send fails with -600. It asks the
privacy database first WITHOUT prompting (AEDeterminePermissionToAutomateTarget, askUserIfNeeded
false) and runs only where the terminal may already automate Finder, so no consent dialog appears.
Only the refusal path runs by default: a sandboxed send that, with the rule in place, never reaches
Finder. The proof that the same event IS delivered outside the sandbox (LES-165) reaches the
person's real Finder, so it runs only where ``BLACKBOX_LIVE_PROBES=1`` (set in test VMs only).

Red on the base fcc7e81d31: the event reached Finder from inside the sandbox.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys

import pytest

from plugins.blackbox.shields.files.sandbox.permissions import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile
from plugins.blackbox.shields.files.sandbox.platform.macos.sbpl import tagged

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK)
                          or not shutil.which("swiftc"), reason="a real Seatbelt run and a compiled probe need macOS + swiftc")

#: argv: a bundle id and "consent" (ask the privacy database, never prompting) or "send" (a no-op
#: event: class 'BkBx', id 'noop', handled by no app).
PROBE = """import Foundation
import CoreServices
let target = NSAppleEventDescriptor(bundleIdentifier: CommandLine.arguments[1])
if CommandLine.arguments[2] == "consent" {
  print(AEDeterminePermissionToAutomateTarget(target.aeDesc, AEEventClass(0x426b4278), AEEventID(0x6e6f6f70), false)); exit(0)
}
let event = NSAppleEventDescriptor(eventClass: 0x426b4278, eventID: 0x6e6f6f70, targetDescriptor: target,
                                   returnID: AEReturnID(kAutoGenerateReturnID), transactionID: AETransactionID(kAnyTransactionID))
do { _ = try event.sendEvent(options: [.waitForReply, .neverInteract], timeout: 5); print("delivered") }
catch { print((error as NSError).code) }
"""
FINDER = "com.apple.finder"
NOT_RUNNING = "-600"
#: Set only in test VMs: a probe may act on the machine's own apps there.
LIVE = os.environ.get("BLACKBOX_LIVE_PROBES") == "1"


@pytest.fixture(scope="module")
def probe(tmp_path_factory):
    folder = tmp_path_factory.mktemp("apple-events")
    source = folder / "probe.swift"
    source.write_text(PROBE, encoding="utf-8")
    subprocess.run(["swiftc", "-O", str(source), "-o", str(folder / "probe")], check=True, capture_output=True, timeout=300)
    return str(folder / "probe")


def _run(argv: list[str]) -> str:
    return subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False).stdout.strip()


@REAL
def test_an_agent_cannot_drive_another_app_with_apple_events(tmp_path, probe):
    if _run([probe, FINDER, "consent"]) != "0":
        pytest.skip("this terminal may not automate Finder (no consent recorded): nothing to send without a dialog")
    if LIVE:   # reaches the real Finder: only in a test VM
        assert _run([probe, FINDER, "send"]) == "delivered"   # outside the sandbox the event arrives
    profile = tmp_path / "agent.sb"
    profile.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary")), "sha256:" + "0" * 64, Allowances()),
                       encoding="utf-8")
    for _ in range(5):   # LES-138: a sandbox rule is proven by repeated runs
        assert _run([macos_profile.SANDBOX_EXEC, "-f", str(profile), probe, FINDER, "send"]) == NOT_RUNNING


@pytest.mark.parametrize("allowances", [Allowances(), Allowances(refused=frozenset({"docker", "camera-mic", "local-ports"}))])
def test_every_rendered_profile_refuses_apple_events_after_the_never_mark(tmp_path, allowances):
    """Runs on every OS (CI included), where the real send above can not: the rule is in the
    never-list, below every permission line, whatever the permissions."""
    text = macos_profile.render(build([], [], [], str(tmp_path / "canary")), "sha256:" + "0" * 64, allowances)
    assert text.index(tagged(["(deny appleevent-send)"], macos_profile.PROTECTED)[0]) > text.index(macos_profile.NEVER_MARK)
