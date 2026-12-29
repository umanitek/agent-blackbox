"""The sudo Blackbox runs is the system's own, by its fixed place: never one found by name on PATH.

``kernel.admin_prompt.system_sudo`` names the first of the OS's fixed places that is a regular file, setuid and held
by root (as ``system_pkexec`` does for pkexec), and "" when there is none, never the bare name "sudo". Both places
that run sudo read it: ``blackbox approve`` (``approvals.approve_command``) and the uninstall's removal of the system
helper (``setup.uninstall_outside``). Each test puts a stand-in "sudo" first on PATH that only leaves a mark, and
takes the fixed places away, so no test can reach the machine's real sudo.
"""

from __future__ import annotations

import os
import subprocess
import sys
import types

import pytest

from plugins.blackbox.approvals import approve_command
from plugins.blackbox.kernel import admin_prompt
from plugins.blackbox.setup import uninstall_outside

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="sudo is a macOS and Linux program")


@pytest.fixture
def stand_in_first(tmp_path, monkeypatch):
    """The mark a stand-in "sudo" first on PATH leaves when it is run; no fixed place holds a sudo."""
    folder, mark = tmp_path / "bin", tmp_path / "stand-in-ran"
    folder.mkdir()
    stand_in = folder / "sudo"
    stand_in.write_text(f"#!/bin/sh\necho ran > '{mark}'\n", encoding="utf-8")
    stand_in.chmod(0o755)
    monkeypatch.setenv("PATH", f"{folder}{os.pathsep}{os.environ.get('PATH', '')}")
    nowhere = (str(tmp_path / "no-such-folder" / "sudo"),)
    monkeypatch.setattr(admin_prompt, "SUDO_PLACES", nowhere, raising=False)
    monkeypatch.setattr(uninstall_outside, "SUDO_PLACES", nowhere, raising=False)   # its own list, before
    return mark


def test_with_no_system_sudo_none_is_named(stand_in_first):
    assert admin_prompt.system_sudo() == ""


def test_a_sudo_at_a_fixed_place_that_is_not_the_systems_is_not_named(tmp_path, monkeypatch):
    planted = tmp_path / "sudo"
    planted.write_text("#!/bin/sh\n", encoding="utf-8")
    planted.chmod(0o755)   # executable, but not setuid and not held by root
    monkeypatch.setattr(admin_prompt, "SUDO_PLACES", (str(planted),))
    assert admin_prompt.system_sudo() == ""


@pytest.mark.skipif(not os.path.exists("/usr/bin/sudo"), reason="this machine has no /usr/bin/sudo")
def test_the_systems_own_sudo_is_named_by_its_place():
    assert admin_prompt.system_sudo() == "/usr/bin/sudo"


def test_approve_never_runs_a_sudo_found_on_path(stand_in_first):
    with open(os.devnull, encoding="utf-8") as tty:
        assert approve_command._sudo(["true"], tty) != 0   # nothing proved
    assert not stand_in_first.exists()


def test_the_uninstall_never_runs_a_sudo_found_on_path(stand_in_first, tmp_path):
    plan = types.SimpleNamespace(system_helper=tmp_path / "helper")
    report: list[str] = []
    uninstall_outside._remove_system_helper(plan, lambda argv: subprocess.run(argv, check=False).returncode, report)
    assert not stand_in_first.exists()
    assert any("needs root" in line for line in report), report   # the person is told what to run themselves
