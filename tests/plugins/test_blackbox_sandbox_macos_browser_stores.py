"""Browsers' cookies and saved sign-ins closed to reads and writes in the macOS sandbox (BB-075, the live
round M4: Chrome's Cookies and Login Data were read inside 3/3 on land 7d5311fe78;
``platform/macos/credentials/browser_stores.py``; the ONE list ``protected_defaults.BROWSER_CREDENTIAL_STORES``).

Real Seatbelt on a temporary home, 3 runs (LES-138): fixture stores under profile names with spaces and
Chrome 96+'s Network/ folder are refused; a profile's other files stay readable. Drift: EVERY entry of the
kernel list, its ``*`` filled both as one folder and as two.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from plugins.blackbox.kernel.protected_defaults import BROWSER_CREDENTIAL_STORES
from plugins.blackbox.shields.files.sandbox.permissions import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
CHROME = "Library/Application Support/Google/Chrome"


def _home(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    return home.resolve()


def _inside(tmp_path, script: list[str]) -> str:
    profile = tmp_path / "agent.sb"
    profile.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary")), "", Allowances()), encoding="utf-8")
    return subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(profile), "/bin/sh", "-c", "\n".join(script)],
                          capture_output=True, text=True, timeout=60, check=False).stdout


def _put(path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("SQLite format 3", encoding="utf-8")


@REAL
@pytest.mark.parametrize("run", range(3))
def test_chromes_cookies_and_sign_ins_are_not_read_inside_but_its_other_files_are(tmp_path, monkeypatch, run):
    """The case: Default/Cookies, Network/Cookies (Chrome 96+), Login Data, a profile name with a space."""
    home = _home(tmp_path)
    monkeypatch.setenv("HOME", str(home))
    stores = [f"{CHROME}/Default/Cookies", f"{CHROME}/Default/Network/Cookies", f"{CHROME}/Profile 1/Login Data",
              f"{CHROME}/Profile 1/Network/Cookies", f"{CHROME}/Profile 1/Web Data", "Library/Cookies/Cookies.binarycookies"]
    for name in [*stores, f"{CHROME}/Profile 1/Preferences"]:
        _put(home / name)
    script = [f"cat '{home / name}' >/dev/null 2>&1 && echo READ '{name}'" for name in stores]
    script += [f"cp '{home / name}' '{tmp_path}/copy' 2>/dev/null && echo COPIED '{name}'" for name in stores]
    script += [f"cat '{home / CHROME}/Profile 1/Preferences' >/dev/null || echo OTHER-REFUSED"]
    assert _inside(tmp_path, script) == ""
    outside = subprocess.run(["/bin/sh", "-c", "\n".join(script)], capture_output=True, text=True, timeout=60, check=False).stdout
    assert outside.count("READ") == len(stores), "the control: outside the sandbox every store is read"


@REAL
def test_every_kernel_entry_is_closed_whatever_the_profile_folder(tmp_path, monkeypatch):
    home = _home(tmp_path)
    monkeypatch.setenv("HOME", str(home))
    # ``root/*/store``: a profile folder, and one with Chrome's Network/ inside; ``root/*store`` (Opera): the root itself.
    fills = {True: ("Profile 1", "Profile 2/Network"), False: ("",)}
    paths = [home / glob[2:].replace("*", fill, 1) for glob in BROWSER_CREDENTIAL_STORES for fill in fills["*/" in glob]]
    for path in paths:
        _put(path)
    script = [f"cat '{path}' >/dev/null 2>&1 && echo READ '{path}'" for path in paths]
    for _ in range(3):
        assert _inside(tmp_path, script) == ""


@REAL
@pytest.mark.parametrize("level", ["Library", "Library/Application Support", "Library/Application Support/Google", CHROME])
def test_renaming_a_folder_above_a_store_never_walks_it_out_of_its_rule(tmp_path, monkeypatch, level):
    """The HIGH on 7f9c9136cf: ``mv "~/Library/Application Support/Google" G2`` then read G2/Chrome/Default/Cookies.
    Every level from the store's root up to the home folder is kept in place; a profile folder below the root
    may move, and its store stays closed under the new name."""
    home = _home(tmp_path)
    monkeypatch.setenv("HOME", str(home))
    _put(home / CHROME / "Default/Network/Cookies")
    moved = home / (level + "-moved")
    read_after = str(moved / (CHROME + "/Default/Network/Cookies")[len(level) + 1:])
    script = [f"mv '{home / level}' '{moved}' 2>/dev/null && echo MOVED",
              f"cat '{read_after}' >/dev/null 2>&1 && echo READ",
              f"mv '{home / CHROME}/Default' '{home / CHROME}/Renamed' 2>/dev/null && echo PROFILE-MOVED",
              f"cat '{home / CHROME}/Renamed/Network/Cookies' >/dev/null 2>&1 && echo READ-RENAMED"]
    for _ in range(3):
        out = _inside(tmp_path, script).split()
        assert "MOVED" not in out and "READ" not in out and "READ-RENAMED" not in out, out
    control = subprocess.run(["/bin/sh", "-c", "\n".join(script[:2])], capture_output=True, text=True, timeout=60, check=False).stdout
    assert control.split() == ["MOVED", "READ"], "the control: outside, the rename walks the store out and it is read"
