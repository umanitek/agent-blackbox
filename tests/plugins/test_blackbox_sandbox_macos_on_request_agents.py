"""Per-user launch agents that start work on request are refused to sandboxed agents (DOM-007 N2.12;
``platform/macos/on_request_agents.py``; the red test test_blackbox_sandbox_macos_previewsd.py).

Proven with the REAL sandbox and launchd, without starting anything: each prefix is probed with a
made-up service name under it. launchd answers 1102 (no such service) to an unsandboxed lookup and
the sandbox answers 1100 (refused) first, so the probe never starts a launch agent on the founder's
Mac (LES-120). 3 runs (LES-138).
"""

from __future__ import annotations

import json
import os
import plistlib
import re
import xml.parsers.expat
import subprocess
import sys
from pathlib import Path

import pytest

from plugins.blackbox.shields.files.sandbox.permissions import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import on_request_agents, profile as macos_profile

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
REFUSED, UNKNOWN = "1100", "1102"
LOOK_UP = """import ctypes, sys
system = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
port = ctypes.c_uint(0)
print(" ".join(str(system.bootstrap_look_up(ctypes.c_uint.in_dll(system, "bootstrap_port"), name.encode(), ctypes.byref(port)))
               for name in sys.argv[1:]))
"""
#: A made-up service under each family prefix: launchd answers "no such service" outside, so the control starts nothing.
PROBES = [entry + "blackbox-probe" for agent in on_request_agents.ON_REQUEST_AGENTS for entry in agent.prefixes if entry.endswith(".")]
#: Each exact name, looked up INSIDE the sandbox only: refused there before launchd is asked, so nothing starts
#: (never outside: that would start the launch agent on the founder's Mac, LES-120).
EXACT = [entry for agent in on_request_agents.ON_REQUEST_AGENTS for entry in agent.prefixes if not entry.endswith(".")]


@REAL
@pytest.mark.parametrize("run", range(3))
def test_every_on_request_agent_is_refused_inside_the_sandbox(tmp_path, run):
    profile = tmp_path / "agent.sb"
    profile.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary")), "", Allowances()), encoding="utf-8")
    inside = subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(profile), sys.executable, "-I", "-c", LOOK_UP, *PROBES, *EXACT],
                            capture_output=True, text=True, timeout=60, check=True).stdout.split()
    outside = subprocess.run([sys.executable, "-I", "-c", LOOK_UP, *PROBES], capture_output=True, text=True, timeout=60,
                             check=True).stdout.split()
    assert outside == [UNKNOWN] * len(PROBES), "the control: launchd itself only says there is no such service"
    assert inside == [REFUSED] * (len(PROBES) + len(EXACT))


#: The services the review named (LOOP-007 cycle 4), fixed here so that dropping one from
#: the list fails: a made-up name under each must be refused, as the real one would be.
MUST_REFUSE = ("com.apple.private.siriappintentsd.orchestrator", "com.apple.shortcuts.systemshortcutservice.runner", "com.apple.siri.VoiceShortcuts.xpc", "com.apple.siri.execution_service",
               "com.apple.linkd.autoShortcut", "com.apple.installd.user", "com.apple.dt.CommandLineTools.installondemand",
               "com.apple.installerauthagent", "com.apple.ondemandd.appinstall", "com.apple.SafariLaunchAgent")


@REAL
def test_the_shortcuts_runner_siri_app_intents_and_installers_are_refused(tmp_path):
    probes = [name if name in EXACT else name + ".blackbox-probe" for name in MUST_REFUSE]   # inside only
    profile = tmp_path / "agent.sb"
    profile.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary")), "", Allowances()), encoding="utf-8")
    inside = subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(profile), sys.executable, "-I", "-c", LOOK_UP, *probes],
                            capture_output=True, text=True, timeout=60, check=True).stdout.split()
    assert inside == [REFUSED] * len(probes), dict(zip(MUST_REFUSE, inside))


def _stock_agents() -> dict[str, list[str]]:
    """Every per-user launch agent on this Mac that declares Mach services: label -> its service names."""
    found = {}
    for plist in sorted(Path(on_request_agents.LAUNCH_AGENTS).glob("*.plist")):
        try:
            data = plistlib.loads(plist.read_bytes())
        except (OSError, ValueError, plistlib.InvalidFileException, xml.parsers.expat.ExpatError):   # a malformed stock plist: launchd skips it too
            continue
        if data.get("MachServices"):
            found[data.get("Label", plist.stem)] = list(data["MachServices"])
    return found


MAC = pytest.mark.skipif(sys.platform != "darwin", reason="the launch agents' plists are on macOS")
#: Service-name words that say an agent may start work for a caller: such an agent needs its own reason.
FLAG_WORDS = re.compile(r"runner|pipe|install|exec|shell|script|launch|run|spawn|automat|workflow|shortcut", re.IGNORECASE)


@MAC
def test_each_prefix_set_covers_every_mach_service_its_launch_agent_declares():
    """Drift: on this Mac's own plists. A service outside its prefixes would stay reachable."""
    agents = _stock_agents()
    uncovered = [name for agent in on_request_agents.ON_REQUEST_AGENTS for name in agents.get(agent.label, []) if not _refused(name)]
    assert any(agent.label in agents for agent in on_request_agents.ON_REQUEST_AGENTS) and not uncovered, uncovered


@MAC
def test_every_stock_launch_agent_with_mach_services_is_classified():
    """G2.3 (LES-207: the scope is /System/Library/LaunchAgents, named): refused or reviewed, none
    left out, so a new macOS agent fails here until someone classifies it."""
    refused = {agent.label for agent in on_request_agents.ON_REQUEST_AGENTS}
    reviewed = on_request_agents.reviewed()
    assert not refused & set(reviewed), "an agent is both refused and reviewed"
    unclassified = sorted(set(_stock_agents()) - refused - set(reviewed))
    assert not unclassified, f"classify these launch agents (on_request_agents.py or {on_request_agents.REVIEWED_FILE}): {unclassified}"


def _refused(name: str) -> bool:
    """Whether the profile's refusal (on_request_lines) covers the Mach service *name*."""
    return any(name.startswith(entry) if entry.endswith(".") else name == entry
               for agent in on_request_agents.ON_REQUEST_AGENTS for entry in agent.prefixes)


@MAC
def test_no_refusal_reaches_a_reviewed_agents_services():
    """The verifier on 32a95efdf5: a broad prefix (com.apple.siri.) refused 26 services of five reviewed agents,
    speech recognition among them. A refusal reaches only the services of the agent it names."""
    reviewed = on_request_agents.reviewed()
    caught = {label: [name for name in names if _refused(name)] for label, names in _stock_agents().items() if label in reviewed}
    assert not {label: names for label, names in caught.items() if names}


@MAC
def test_an_agent_whose_services_say_runner_pipe_or_install_has_its_own_reason():
    """Review: the generic review line is not enough for a name that says it runs or installs something."""
    reviewed = on_request_agents.reviewed()
    generic = [label for label, names in _stock_agents().items()
               if label in reviewed and any(FLAG_WORDS.search(name) for name in names) and reviewed[label].startswith("reviewed one by one in a pass of the stock Mach services")]
    assert not generic, generic


def test_the_profile_refuses_every_listed_prefix():
    text = macos_profile.render(build([], [], [], "/x/canary"), "", Allowances())
    rule = next(line for line in text.splitlines() if "global-name-prefix" in line and on_request_agents.KIND in line)
    assert all((f'(global-name-prefix "{name}")' if name.endswith(".") else f'(global-name "{name}")') in rule
               for agent in on_request_agents.ON_REQUEST_AGENTS for name in agent.prefixes)
    assert rule.startswith("(deny mach-lookup")


def _bundled_xpc_ids() -> set[str]:
    """The bundle ids of the XPC services inside Apple's frameworks on this Mac."""
    found = set()
    for root in ("/System/Library/PrivateFrameworks", "/System/Library/Frameworks"):
        infos = [*Path(root).glob("*.framework/XPCServices/*.xpc/Contents/Info.plist"),
                 *Path(root).glob("*.framework/Versions/A/XPCServices/*.xpc/Contents/Info.plist")]
        for info in infos:
            try:
                found.add(plistlib.loads(info.read_bytes()).get("CFBundleIdentifier", ""))
            except (OSError, ValueError, plistlib.InvalidFileException, xml.parsers.expat.ExpatError):
                continue
    return found - {""}


@MAC
def test_every_bundled_shortcut_or_workflow_runner_is_refused_by_xpc_service_name():
    """Review of 32a95efdf5 (LES-207, scope named: the XPC services in Apple's frameworks on this Mac): launchd
    starts these for whoever looks them up by XPC service name, which a global-name refusal does not reach."""
    prefixes = tuple(prefix for prefix, _ in on_request_agents.ON_REQUEST_XPC_SERVICES)
    runners = {each for each in _bundled_xpc_ids() if re.search(r"shortcut|workflow", each, re.IGNORECASE)}
    open_runners = [each for each in runners if not each.startswith(prefixes) and each not in on_request_agents.REVIEWED_XPC_SERVICES]
    assert runners and not open_runners, f"refuse or review these bundled XPC services: {open_runners}"


def test_the_profile_refuses_every_xpc_service_prefix_and_real_seatbelt_loads_it(tmp_path):
    text = macos_profile.render(build([], [], [], "/x/canary"), "", Allowances())
    rule = next(line for line in text.splitlines() if "xpc-service-name-prefix" in line and on_request_agents.KIND in line)
    assert rule.startswith("(deny mach-lookup") and all(f'(xpc-service-name-prefix "{prefix}")' in rule
                                                        for prefix, _ in on_request_agents.ON_REQUEST_XPC_SERVICES)
    if sys.platform == "darwin" and os.access(macos_profile.SANDBOX_EXEC, os.X_OK):
        profile = tmp_path / "agent.sb"
        profile.write_text(text, encoding="utf-8")
        assert subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(profile), "/usr/bin/true"], check=False).returncode == 0


#: BB-073 (the live round M3, G4.1): launch agents a sandboxed caller STARTS, re-reviewed as acting for it.
BB073_REFUSED = ("com.apple.nsurlsessiond", "com.apple.neagent", "com.apple.usernotificationsd",
                 "com.apple.AuthenticationServicesCore.AuthenticationServicesAgent", "com.apple.accessibility.LiveTranscriptionAgent",
                 "com.apple.intelligenceflowd", "com.apple.itunescloudd", "com.apple.speech.speechdatainstallerd",
                 "com.apple.videosubscriptionsd", "com.apple.synapse.contentlinkingd", "com.apple.stickersd",
                 # The review of acd95d9541: a dialog in the caller's name, with a password field.
                 "com.apple.UserNotificationCenterAgent", "com.apple.UserNotificationCenterAgent-LoginWindow")


@REAL
def test_the_agents_a_sandboxed_caller_starts_and_that_act_for_it_are_refused(tmp_path):
    """BB-073: each is refused by its exact service names, inside the real sandbox (1100 before launchd starts it);
    mlruntimed alone is kept, with its measured reason."""
    listed = {agent.label: agent.prefixes for agent in on_request_agents.ON_REQUEST_AGENTS}
    assert set(BB073_REFUSED) <= set(listed)
    names = [name for label in BB073_REFUSED for name in listed[label]]
    profile = tmp_path / "agent.sb"
    profile.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary")), "", Allowances()), encoding="utf-8")
    for _ in range(3):
        inside = subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(profile), sys.executable, "-I", "-c", LOOK_UP, *names],
                                capture_output=True, text=True, timeout=60, check=True).stdout.split()
        assert inside == [REFUSED] * len(names)
    reason = on_request_agents.reviewed()["com.apple.mlruntimed"]
    assert "computation only" in reason and "NOT yet proven" not in reason


#: A commit sha, a person's review ("<Name>'s review", "<Name>'s G4.1"), an internal loop or gap id
#: (LOOP-007, G4.1) or a domain map id or node (DOM-007, N2.12): none says why to someone who installs Blackbox.
WHO_NOT_WHY = re.compile(r"\b[0-9a-f]{10,40}\b|\b[A-Z][a-z]+'s (?:re-review|review|verifier|G\d)"
                         r"|\bLOOP-\d+|\bG\d+\.\d+\b|\bDOM-\d+|\bN\d+\.\d+\b")


def test_every_shipped_reason_says_why_without_naming_who_reviewed_it():
    """A reason is shown to the person and ships in the public core: it says why the agent is refused or
    kept, never which colleague or commit reviewed it."""
    reasons = {agent.label: agent.why for agent in on_request_agents.ON_REQUEST_AGENTS}
    reasons |= on_request_agents.reviewed() | on_request_agents.REVIEWED_XPC_SERVICES | dict(on_request_agents.ON_REQUEST_XPC_SERVICES)
    reasons["(the reviewed list's about)"] = json.loads(
        (Path(on_request_agents.__file__).with_name(on_request_agents.REVIEWED_FILE)).read_text(encoding="utf-8-sig"))["about"]
    assert not {label: why for label, why in reasons.items() if WHO_NOT_WHY.search(why)}
