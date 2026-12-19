"""The macOS agent sandbox refuses the keychain while the ``keychain`` permission is blocked
(LOOP-001 cycle 10, row N3 "keychain: Seatbelt mach-lookup refusal of securityd and related
services"; plugins/blackbox/shields/files/sandbox/platform/macos/profile.py ``keychain_lines``).

Until this cycle the macOS keychain permission was "not controllable yet": blocking it rendered no
rule, so a sandboxed agent could ask the keychain daemon for any item that trusts the tool it runs
(``security``, git's keychain helper). Blocked now: the keychain daemon's lookup is refused and the
person's keychain folder can not be read (no copy of the keychain files to crack offline).

The probes read NO secret: the keychain is asked for an item that does not exist (outside the
sandbox the answer is "could not be found", so the keychain was searched; inside, the search can
not even start), and the keychain folder is only listed (names, never contents). Nothing is added
to or changed in the person's keychain, so the test runs on any Mac (no live-probe gate).

Red on the base d3479619cc: with the permission blocked, the lookup still searched the keychain and
the folder was listed.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from plugins.blackbox.shields.files.sandbox.permissions import BY_ID, Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile

MAC = sys.platform == "darwin"
REAL = pytest.mark.skipif(not MAC or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
SECURITY = "/usr/bin/security"
#: An item no one has: the lookup proves only whether the keychain could be searched.
NO_SUCH_ITEM = ["find-generic-password", "-s", "com.blackbox.test.no-such-item-7f3"]
NOT_FOUND = "could not be found"
#: The search could not even be made (the keychain daemon refused): ``security`` still goes on to
#: print "could not be found" after it, so a refusal is told by this line, never by that one.
NOT_SEARCHED = "SecKeychainSearchCreateFromAttributes"
LIST_FOLDER = "import os\ntry:\n    os.listdir(os.path.expanduser('~/Library/Keychains'))\n    print('listed')\nexcept OSError as e:\n    print(f'errno-{e.errno}')"


@pytest.fixture(autouse=True)
def keychain_folder():
    """The keychain folder of the home the profile is rendered for: the test runner's own temporary
    home (it exists already in a real home; nothing is put in it)."""
    (Path.home() / "Library" / "Keychains").mkdir(parents=True, exist_ok=True)


def _profile(tmp_path, allowances: Allowances):
    path = tmp_path / "agent.sb"
    path.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary")), "sha256:" + "0" * 64, allowances),
                    encoding="utf-8")
    return [macos_profile.SANDBOX_EXEC, "-f", str(path)]


def _lookup(prefix: list[str]) -> str:
    return subprocess.run([*prefix, SECURITY, *NO_SUCH_ITEM], capture_output=True, text=True, timeout=60, check=False).stderr


def _listing(prefix: list[str]) -> str:
    return subprocess.run([*prefix, sys.executable, "-I", "-c", LIST_FOLDER], capture_output=True, text=True, timeout=60,
                          check=False).stdout.strip()


@REAL
def test_with_the_keychain_blocked_a_sandboxed_program_can_not_search_it_or_list_its_files(tmp_path):
    outside = _lookup([])
    assert NOT_FOUND in outside and NOT_SEARCHED not in outside and _listing([]) == "listed"   # LES-165: outside, both work
    blocked = _profile(tmp_path, Allowances(refused=frozenset({"keychain"})))
    for _ in range(3):   # LES-138: a sandbox rule is proven by repeated runs
        answer = _lookup(blocked)
        assert NOT_SEARCHED in answer, answer
        assert _listing(blocked) == "errno-1"


@REAL
def test_with_the_keychain_allowed_the_agent_still_reaches_it(tmp_path):
    allowed = _profile(tmp_path, Allowances())
    answer = _lookup(allowed)
    assert NOT_FOUND in answer and NOT_SEARCHED not in answer and _listing(allowed) == "listed"


@pytest.mark.skipif(not MAC, reason="the macOS catalogue")
def test_the_keychain_permission_is_controllable_on_macos():
    assert BY_ID["keychain"].controllable and not BY_ID["keychain"].note


def test_only_a_blocked_keychain_renders_its_rules(tmp_path):
    """Runs on every OS (CI included)."""
    def text(allowances: Allowances) -> str:
        return macos_profile.render(build([], [], [], str(tmp_path / "canary")), "", allowances)
    blocked, allowed = text(Allowances(refused=frozenset({"keychain"}))), text(Allowances())
    assert '(global-name "com.apple.SecurityServer")' in blocked and "Library/Keychains" in blocked
    assert "com.apple.SecurityServer" not in allowed
    # Allowed, the folder is named only by the rule that refuses a NEW keychain (keychain_creation.py), never a read or a save.
    # (and the comment line that tells the launcher which folder to read again at start, BB-079).
    assert all("blackbox:keychain-creation" in line or line.startswith("; keychain-creation-folder ")
               for line in allowed.splitlines() if "Library/Keychains" in line)


@REAL
def test_the_folders_above_the_keychain_can_not_be_renamed_to_walk_it_out_of_its_rule(tmp_path):
    """LOOP-001 cycle 34 (N3 depth): the rule names ``<home>/Library/Keychains``. Renaming a folder
    above it (``mv ~/Library ~/L2``) moved the files out from under that name, and the keychain was
    read at its new path. The rule now refuses renaming every folder from its parent up to the home
    folder. A fake home and a fake keychain file: nothing of the person's is touched."""
    home = Path(os.path.realpath(tmp_path)) / "home"
    (home / "Library" / "Keychains").mkdir(parents=True)
    (home / "Library" / "Keychains" / "login.keychain-db").write_text("fake-secret", encoding="utf-8")
    profile = tmp_path / "keychain.sb"
    profile.write_text("(version 1)\n(allow default)\n" + "\n".join(macos_profile.keychain_lines(str(home))) + "\n", encoding="utf-8")
    walks = {   # each walk renames one folder above the keychain, then reads it at its new path
        "Library": f'mv "{home}/Library" "{home}/L2" && cat "{home}/L2/Keychains/login.keychain-db"',
        "home": f'mv "{home}" "{tmp_path}/h2" && cat "{tmp_path}/h2/Library/Keychains/login.keychain-db"',
    }
    for name, walk in walks.items():
        for _ in range(3):
            done = subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(profile), "/bin/sh", "-c", walk],
                                  capture_output=True, text=True, timeout=30, check=False)
            assert "fake-secret" not in done.stdout, f"renaming {name} walked the keychain out of its rule"
            assert (home / "Library" / "Keychains" / "login.keychain-db").exists(), f"renaming {name} moved it"
