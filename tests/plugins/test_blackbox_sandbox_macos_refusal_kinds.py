"""Every refusal of the macOS agent sandbox names its kind in the system log (LOOP-001 cycle 21,
map N8: seeing refusals live, not only read back from a tool's output).

The kernel writes ``Sandbox: <program>(<pid>) deny(1) <operation> <target>`` for this sandbox and for
every one of Apple's own sandboxed services alike, and for a refused connection it names the RULE
(``remote:*:*``), never the address dialled. Each Blackbox rule now carries ``(with message
"blackbox:<kind>")``, which Seatbelt writes on the line below the deny (probed on macOS 27.2.1): the
helper can tell its agents' refusals from the system's and say what was refused (internet,
clipboard, a protected place …), live. The canary's no-report rule stays silent (KI-600), and so does the
keychain's change segment while the keychain is open (``ipc.QUIET_SEGMENTS``: asked for by every keychain client,
harmless refused); with the keychain blocked it is named ``keychain`` (BB-049).

The kind is a LABEL, never evidence: any program may sandbox itself with a profile carrying the same
text, and the kernel then writes the same line (the review of 8e01139343). What ties a line to a
Blackbox launch is the launch's nonce: the launcher adds ``:<nonce>`` to every tag of the profile it
starts (``sandbox-exec -p``) and records ``<sandbox>/started/<nonce>``; the helper reports a refusal
only when its tag names a recorded launch (DEC-171).
"""

from __future__ import annotations

import datetime
import os
import re
import subprocess
import sys

import pytest

from plugins.blackbox.shields.files import sandbox
from plugins.blackbox.shields.files.sandbox.permissions import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import launchers, profile as macos_profile
from plugins.blackbox.shields.files.sandbox.platform.macos.egress_profile import INTERNET
from plugins.blackbox.shields.files.sandbox.platform.macos.ipc import QUIET_SEGMENTS
from plugins.blackbox.shields.files.sandbox.platform.macos.sbpl import REFUSAL_TAG, tagged
from tests.waiting import wait_until

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK)
                          or not os.access("/usr/bin/log", os.X_OK), reason="a real Seatbelt sandbox and the system log need macOS")
#: Every permission refused, a folder kept out, the internet closed: every rule a profile can hold.
EVERYTHING = Allowances(refused=frozenset({"local-ports", "docker", "clipboard", "camera-mic", "keychain", "internet"}),
                        internet_closed=True, hidden=("/Users/me/clients",), read_only=("/Users/me/Documents",),
                        tool_folders=("/Users/me/.local/bin",))
#: The deny lines the helper reads (sandbox_denials.rs predicate): the sandbox kext, in the kernel
#: (pid 0) — a program named ``Sandbox`` writing the same text never matches.
DENIALS = ('senderImagePath == "/System/Library/Extensions/Sandbox.kext/Contents/MacOS/Sandbox" AND processID == 0 '
           'AND eventMessage CONTAINS " deny(" AND eventMessage CONTAINS "{tag}"')


def _rules(text: str) -> list[str]:
    """The profile's top-level rules (a rule may span lines)."""
    return [rule.strip() for rule in re.split(r"\n(?=\()", text) if rule.strip().startswith("(")]


def test_every_deny_of_a_full_profile_names_its_kind(tmp_path):
    places = build([str(tmp_path / "Vault")], [], [], str(tmp_path / "canary"))
    denies = [rule for rule in _rules(macos_profile.render(places, "", EVERYTHING)) if rule.startswith("(deny")]
    untagged = [rule for rule in denies if f'(with message "{REFUSAL_TAG}' not in rule and "(with no-report)" not in rule]
    assert denies and not untagged, untagged
    silent = [rule for rule in denies if "(with no-report)" in rule]
    assert len(silent) == 1 and str(tmp_path / "canary") in silent[0], f"with everything refused only the canary is silent: {silent}"


def test_with_the_keychain_open_only_the_canary_and_the_reviewed_quiet_segments_are_silent(tmp_path):
    places = build([], [], [], str(tmp_path / "canary"))
    denies = [rule for rule in _rules(macos_profile.render(places, "", Allowances())) if rule.startswith("(deny")]
    silent = [rule for rule in denies if "(with no-report)" in rule]
    quiet = [rule for rule in silent if all(f'"{name}"' in rule for name in QUIET_SEGMENTS)]
    canary = [rule for rule in silent if str(tmp_path / "canary") in rule]
    assert len(silent) == 2 and len(quiet) == len(canary) == 1, silent


def test_a_rule_that_says_how_it_is_reported_is_left_as_is():
    assert tagged(["(deny file-read* (literal \"/c\") (with no-report))", "(allow signal)"], "x") == \
        ["(deny file-read* (literal \"/c\") (with no-report))", "(allow signal)"]
    assert tagged(["(deny lsopen)"], "protected") == ['(deny lsopen (with message "blackbox:protected"))']


def _logged(since: str, tag: str) -> list[str]:
    shown = subprocess.run(["/usr/bin/log", "show", "--start", since, "--style", "compact", "--predicate", DENIALS.format(tag=tag)],
                           capture_output=True, text=True, timeout=60, check=False).stdout
    return [line for line in shown.splitlines() if " deny(" in line]


@REAL
def test_each_kind_of_refusal_reaches_the_log_with_its_kind(tmp_path):
    """A refused read of a protected place, a refused connection and a refused clipboard each show
    up as the helper reads them, naming their kind; the same reads outside the sandbox work (LES-165)."""
    vault = tmp_path / "Vault"
    vault.mkdir()
    (vault / "secret.txt").write_text("x", encoding="utf-8")
    profile = tmp_path / "agent.sb"
    profile.write_text(macos_profile.render(build([str(vault)], [], [], str(tmp_path / "canary")), "",
                                            Allowances(refused=frozenset({"clipboard", "internet"}), internet_closed=True)),
                       encoding="utf-8")
    probe = ["/bin/sh", "-c", f'/bin/cat "{vault}/secret.txt"; /usr/bin/pbpaste; /usr/bin/nc -z -G 2 1.1.1.1 443; echo done']
    assert subprocess.run(["/bin/cat", str(vault / "secret.txt")], capture_output=True, timeout=30, check=False).returncode == 0
    since = (datetime.datetime.now() - datetime.timedelta(seconds=2)).strftime("%Y-%m-%d %H:%M:%S")
    done = subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(profile), *probe], capture_output=True, text=True, timeout=60, check=False)
    assert "done" in done.stdout and "x" not in done.stdout.split("done")[0], done.stdout
    for kind in (macos_profile.PROTECTED, "clipboard", INTERNET):
        lines = wait_until(lambda kind=kind: _logged(since, REFUSAL_TAG + kind), timeout=30, what=f"a {kind} refusal in the log")
        assert lines, kind


def test_the_launcher_records_launches_where_the_plan_tells_the_helper_to_look(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    assert sandbox.started_dir() == sandbox.home() / launchers.STARTED_FOLDER


@REAL
def test_a_launch_is_recorded_and_its_refusals_name_it(tmp_path):
    """The launcher draws a nonce, records ``<sandbox>/started/<nonce>`` and starts the profile with
    every tag naming it: a refused read logs ``blackbox:protected:<nonce>``, a recorded launch."""
    vault = tmp_path / "Vault"
    vault.mkdir()
    (vault / "secret.txt").write_text("x", encoding="utf-8")
    profiles = tmp_path / "sandbox" / "profiles"
    profiles.mkdir(parents=True)
    profile = profiles / "codex.sb"
    profile.write_text(macos_profile.render(build([str(vault)], [], [], str(tmp_path / "canary"))), encoding="utf-8")
    since = (datetime.datetime.now() - datetime.timedelta(seconds=2)).strftime("%Y-%m-%d %H:%M:%S")
    launch = ["/bin/sh", "-c", f'profile="$1"; shift; exec {launchers.RUNNER} "$@"', "launcher", str(profile),
              "/bin/cat", str(vault / "secret.txt")]
    done = subprocess.run(launch, capture_output=True, text=True, timeout=60, check=False)
    assert done.returncode != 0 and "x" not in done.stdout
    started = sorted((tmp_path / "sandbox" / launchers.STARTED_FOLDER).iterdir())
    assert len(started) == 1 and re.fullmatch(r"[0-9a-f]{16}", started[0].name), started
    nonce = started[0].name
    assert oct(started[0].parent.stat().st_mode & 0o777) == "0o700"
    lines = wait_until(lambda: _logged(since, f"{REFUSAL_TAG}{macos_profile.PROTECTED}:{nonce}"), timeout=30,
                       what="the launch's nonce on its refusal")
    assert lines
    assert nonce not in profile.read_text(encoding="utf-8"), "the nonce never touches the profile file"


@REAL
def test_a_gui_editor_started_inside_the_sandbox_is_a_recorded_launch_too(tmp_path):
    """Cycle 21 review: editors were started with ``sandbox-exec -f`` and no nonce, so every refusal
    of a sandboxed editor would have been dropped by the helper."""
    from plugins.blackbox.shields.files.sandbox.platform.macos import apps as macos_apps
    bundle = tmp_path / "Fake.app"
    (bundle / "Contents" / "MacOS").mkdir(parents=True)
    import plistlib
    with open(bundle / "Contents" / "Info.plist", "wb") as handle:
        plistlib.dump({"CFBundleExecutable": "fake"}, handle)
    program = bundle / "Contents" / "MacOS" / "fake"
    program.write_text("#!/bin/sh\nexec /bin/sleep 3\n", encoding="utf-8")
    program.chmod(0o755)
    profiles = tmp_path / "sandbox" / "profiles"
    profiles.mkdir(parents=True)
    profile = profiles / "fake.sb"
    profile.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary"))), encoding="utf-8")
    macos_apps.open_app("fake", str(profile), apps={"fake": ("Fake", str(bundle))}, started_seconds=1.0)
    started = list((tmp_path / "sandbox" / launchers.STARTED_FOLDER).iterdir())
    assert len(started) == 1 and re.fullmatch(r"[0-9a-f]{16}", started[0].name), started
