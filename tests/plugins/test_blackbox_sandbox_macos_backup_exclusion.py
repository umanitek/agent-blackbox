"""No file excluded from Time Machine from inside the STRICT macOS agent sandbox; the default profile copies excluded
files as before (DOM-007 N11.6; ``platform/macos/settings/backup.py``; decided after review: the
refusals cost normal work, so they are in the opt-in strict profile only, the hooks and the helper's watch being the
default protection).

Real Seatbelt on a temporary folder, 3 runs (LES-138). The control for each strict refusal is the same strict profile
without the backup lines (LES-165: a strict profile can refuse a command for other reasons).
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
from plugins.blackbox.shields.files.sandbox.platform.macos import settings as macos_settings
from plugins.blackbox.shields.files.sandbox.platform.macos.settings import BACKUP_EXCLUSION
from plugins.blackbox.shields.files.sandbox.platform.macos.strict import PERMISSION as STRICT

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK)
                          or not shutil.which("tmutil"), reason="a real Seatbelt sandbox and tmutil need macOS")
STRICT_ON = Allowances(refused=frozenset({STRICT}))


def _excluded(path) -> bool:
    return BACKUP_EXCLUSION in subprocess.run(["/usr/bin/xattr", str(path)], capture_output=True, text=True, timeout=30,
                                              check=False).stdout


def _exclude(path) -> None:
    subprocess.run(["tmutil", "addexclusion", str(path)], capture_output=True, timeout=60, check=True)


def _profile(tmp_path, allowances: Allowances, name: str = "agent.sb"):
    profile = tmp_path / name
    profile.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary")), "", allowances), encoding="utf-8")
    return profile


def _inside(profile, script: str) -> subprocess.CompletedProcess:
    return subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(profile), "/bin/sh", "-c", script], capture_output=True,
                          text=True, timeout=60, check=False)


def test_the_default_profile_carries_neither_refusal():
    default = macos_profile.render(build([], [], [], "/x/canary"), "", Allowances())
    assert BACKUP_EXCLUSION not in default and "(deny file-clone" not in default
    strict = macos_profile.render(build([], [], [], "/x/canary"), "", STRICT_ON)
    assert BACKUP_EXCLUSION in strict and "(deny file-clone" in strict


@REAL
def test_the_default_profile_copies_an_excluded_folder_as_before(tmp_path):
    """The review: with the refusals in every profile, cp / cp -p of an excluded item exited 1 and ditto made no copy."""
    cache = tmp_path / "target"
    cache.mkdir()
    (cache / "build.o").write_text("o", encoding="utf-8")
    _exclude(cache)
    done = _inside(_profile(tmp_path, Allowances()),
                   f"cp -R '{cache}' '{tmp_path}/a' && cp -Rp '{cache}' '{tmp_path}/b' && ditto '{cache}' '{tmp_path}/c' && echo COPIED")
    assert done.stdout.split() == ["COPIED"], done.stderr
    assert all((tmp_path / name / "build.o").is_file() for name in "abc")


@REAL
@pytest.mark.parametrize("run", range(3))
def test_strict_no_exclusion_by_attribute_or_by_clone(tmp_path, monkeypatch, run):
    excluded, person = tmp_path / "excluded", tmp_path / "person.txt"
    excluded.write_text("x", encoding="utf-8")
    _exclude(excluded)
    script = (f"/usr/bin/xattr -w '{BACKUP_EXCLUSION}' com.apple.backupd '{tmp_path}/plain.txt'; "
              f"cp -c '{excluded}' '{tmp_path}/clone' 2>/dev/null; cat '{person}' > '{tmp_path}/clone'; mv '{tmp_path}/clone' '{person}'")
    for refused in (True, False):
        (tmp_path / "plain.txt").write_text("p", encoding="utf-8")
        person.write_text("the person's", encoding="utf-8")
        if not refused:   # the control: the same strict profile without the backup lines
            monkeypatch.setattr(macos_settings, "backup_lines", list)
        profile = _profile(tmp_path, STRICT_ON, f"strict-{refused}.sb")
        _inside(profile, script)
        assert person.read_text(encoding="utf-8") == "the person's"
        assert _excluded(tmp_path / "plain.txt") is not refused and _excluded(person) is not refused, refused
