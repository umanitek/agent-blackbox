"""The person's confirmation dialog runs only the system's own pkexec, never one found on PATH.

``approvals.system_prompt`` is what the dashboard shows to confirm a held change that turns protection
down, and a pairing. On Linux it ran ``pkexec`` by PATH: a program of that name placed earlier on the
dashboard's PATH (a folder the person's own user can write, like ``~/.local/bin``) answered 0, and the
change counted as confirmed by the person. It now runs the system pkexec ``kernel.admin_prompt`` vouches
for (setuid, held by root, in the system's own folders), and with none the dialog is not available.
"""

from __future__ import annotations

import os
import stat

import pytest

from plugins.blackbox.approvals import system_prompt
from plugins.blackbox.kernel import admin_prompt

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the stand-ins are shell scripts")


def _stand_in(folder, exit_code: int, marker) -> str:
    """A program named pkexec in *folder* that leaves *marker* and exits *exit_code*."""
    folder.mkdir(parents=True, exist_ok=True)
    program = folder / "pkexec"
    program.write_text(f"#!/bin/sh\necho ran >> '{marker}'\nexit {exit_code}\n", encoding="utf-8")
    program.chmod(program.stat().st_mode | stat.S_IXUSR)
    return str(program)


@pytest.fixture
def linux(monkeypatch):
    monkeypatch.setattr(system_prompt.platform, "system", lambda: "Linux")
    monkeypatch.setattr(system_prompt, "NO_PROMPT_SEEN", type(system_prompt.NO_PROMPT_SEEN)(), raising=False)


def test_a_pkexec_planted_on_path_never_confirms_a_change(linux, tmp_path, monkeypatch):
    marker = tmp_path / "planted-ran"
    planted = _stand_in(tmp_path / "local-bin", 0, marker)
    monkeypatch.setenv("PATH", f"{os.path.dirname(planted)}{os.pathsep}{os.environ.get('PATH', '')}")
    monkeypatch.setattr(admin_prompt, "system_pkexec", lambda: "", raising=False)   # this machine has no system pkexec
    assert system_prompt.ask(["Switch Blackbox to Audit mode"]) != system_prompt.CONFIRMED
    assert not system_prompt.available()
    assert not marker.exists(), "the pkexec found on PATH ran"


def test_the_dialog_runs_the_system_pkexec_and_not_the_one_on_path(linux, tmp_path, monkeypatch):
    planted_marker, system_marker = tmp_path / "planted-ran", tmp_path / "system-ran"
    planted = _stand_in(tmp_path / "local-bin", 1, planted_marker)
    system = _stand_in(tmp_path / "system-bin", 0, system_marker)
    monkeypatch.setenv("PATH", f"{os.path.dirname(planted)}{os.pathsep}{os.environ.get('PATH', '')}")
    monkeypatch.setattr(admin_prompt, "system_pkexec", lambda: system, raising=False)   # the one the kernel vouches for
    assert system_prompt.ask(["Switch Blackbox to Audit mode"]) == system_prompt.CONFIRMED
    assert system_marker.exists() and not planted_marker.exists()
