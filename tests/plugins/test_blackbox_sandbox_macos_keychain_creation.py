"""No new keychain made in the person's keychains folder from inside the macOS sandbox, while saving into an
existing one still works (``platform/macos/credentials/keychain_creation.py``; DOM-007 N8.2; the live round
M4: ``security create-keychain`` made a keychain file inside 3/3).

Real Seatbelt on a temporary home, 3 runs (LES-138). The file-level test reproduces what saving does (a
temporary file renamed ONTO the keychain, measured 2026-12-14) without the Security framework. The
``security`` run is LIVE only (BLACKBOX_LIVE_PROBES=1, a macOS VM): no keychain work on the founder's Mac.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from plugins.blackbox.shields.files.sandbox.permissions import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
LIVE = pytest.mark.skipif(sys.platform != "darwin" or os.environ.get("BLACKBOX_LIVE_PROBES") != "1",
                          reason="real keychain work: only on a macOS VM with BLACKBOX_LIVE_PROBES=1")


def _setup(tmp_path, monkeypatch):
    home = (tmp_path / "home")
    (home / "Library/Keychains").mkdir(parents=True)
    home = home.resolve()
    monkeypatch.setenv("HOME", str(home))
    (home / "Library/Keychains/work.keychain-db").write_text("kc", encoding="utf-8")   # the person's own, before the render
    profile = tmp_path / "agent.sb"
    profile.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary")), "", Allowances()), encoding="utf-8")
    return home, profile


def _inside(profile, script: str) -> str:
    return subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(profile), "/bin/sh", "-c", script],
                          capture_output=True, text=True, timeout=60, check=False).stdout


@REAL
@pytest.mark.parametrize("run", range(3))
def test_a_new_keychain_name_is_refused_and_an_existing_keychain_is_still_saved_into(tmp_path, monkeypatch, run):
    home, profile = _setup(tmp_path, monkeypatch)
    keychains = home / "Library/Keychains"
    script = (f"cd '{keychains}'\n"
              "echo new > work.keychain-db.sb-96cf3f06-cuFGgk && mv work.keychain-db.sb-96cf3f06-cuFGgk work.keychain-db && echo SAVED\n"   # measured
              "echo new > login.keychain-db.sb-96cf3f06-nNtNXm && mv login.keychain-db.sb-96cf3f06-nNtNXm login.keychain-db && echo LOGIN-SAVED\n"
              "(echo x > agent.keychain-db) 2>/dev/null && echo MADE-DB\n"
              "(echo x > agent.keychain) 2>/dev/null && echo MADE\n"
              "(echo x > agent) 2>/dev/null && echo MADE-NO-EXTENSION\n"                  # Review: a keychain without its extension
              "(echo x > notes.txt) 2>/dev/null && echo MADE-OTHER\n"
              "mkdir sub 2>/dev/null && echo MADE-FOLDER\n"
              "(echo x > .fl1A2B3C4D) 2>/dev/null && echo MADE-FL\n"
              "(echo x > agent.keychain-db.sb-x) 2>/dev/null && echo MADE-COMPANION-OF-NEW\n"
              # The review (b): only the saver's exact shape beside an existing keychain, never .sb-<anything>
              "(echo x > work.keychain-db.sb-anything) 2>/dev/null && echo MADE-STAGING\n"
              # The review (a): the legacy login name only when it exists
              "(echo x > login.keychain) 2>/dev/null && echo MADE-LEGACY-LOGIN\n")
    assert _inside(profile, script).split() == ["SAVED", "LOGIN-SAVED"]
    assert not any((keychains / name).exists() for name in ("agent.keychain-db", "agent.keychain", "agent", "notes.txt", "sub"))


def test_the_rule_never_re_opens_a_keychain_the_keychain_permission_closes():
    """One deny with require-not, no allow (LES-262: a narrower allow would beat the permission's broad deny)."""
    text = macos_profile.render(build([], [], [], "/x/canary"), "", Allowances(refused=frozenset({"keychain"})))
    assert "(allow file-write-create" not in text and "blackbox:keychain-creation" in text


@LIVE
def test_live_security_saves_into_an_existing_keychain_and_can_not_make_one(tmp_path, monkeypatch):
    home = (tmp_path / "home")
    (home / "Library/Keychains").mkdir(parents=True)
    (home / "Library/Preferences").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home.resolve()))
    env = {**os.environ, "HOME": str(home.resolve())}
    subprocess.run(["security", "create-keychain", "-p", "pw", "k.keychain"], env=env, check=True, timeout=60)
    subprocess.run(["security", "unlock-keychain", "-p", "pw", "k.keychain-db"], env=env, check=True, timeout=60)
    profile = tmp_path / "agent.sb"
    profile.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary")), "", Allowances()), encoding="utf-8")
    for run in range(3):
        subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(profile), "security", "add-generic-password", "-a", "bb",
                        "-s", f"s{run}", "-w", "x", "k.keychain-db"], env=env, check=True, timeout=60)
        made = subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(profile), "security", "create-keychain", "-p", "pw",
                               f"n{run}.keychain"], env=env, capture_output=True, text=True, timeout=60, check=False)
        assert made.returncode != 0 and not (home / f"Library/Keychains/n{run}.keychain-db").exists()


@REAL
@pytest.mark.parametrize("run", range(3))
def test_a_keychain_made_after_the_render_is_saved_into_through_the_launcher(tmp_path, monkeypatch, run):
    """BB-079 (the live round M8): the kept keychains were read only at render, so a keychain the person made
    afterwards could not be saved into. The launcher reads them again at each start (``launch/keychains.py``)."""
    from plugins.blackbox.shields.files.sandbox.platform.macos.launch import keychains_script
    home, profile = _setup(tmp_path, monkeypatch)
    keychains = home / "Library/Keychains"
    (keychains / "later.keychain-db").write_text("kc", encoding="utf-8")   # made by the person after the render
    script = (f"cd '{keychains}'\n"
              "echo new > later.keychain-db.sb-96cf3f06-PGUBcU && mv later.keychain-db.sb-96cf3f06-PGUBcU later.keychain-db && echo SAVED-LATER\n"
              "echo new > work.keychain-db.sb-96cf3f06-REfBSZ && mv work.keychain-db.sb-96cf3f06-REfBSZ work.keychain-db && echo SAVED\n"
              "(echo x > agent.keychain-db) 2>/dev/null && echo MADE\n"
              "(echo x > agent) 2>/dev/null && echo MADE-NO-EXTENSION\n")
    launcher = f't=$(cat "$1"); n=abc123\n{keychains_script()}exec {macos_profile.SANDBOX_EXEC} -p "$t" /bin/sh -c "$2"\n'
    done = subprocess.run(["/bin/sh", "-c", launcher, "sh", str(profile), script], capture_output=True, text=True,
                          timeout=60, check=False)
    assert done.stdout.split() == ["SAVED-LATER", "SAVED"], done.stderr
    assert _inside(profile, script).split() == ["SAVED"], "the control: the rendered rule alone refuses the later keychain"
