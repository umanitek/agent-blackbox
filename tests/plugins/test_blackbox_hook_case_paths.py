"""Blackbox's own home named in another letter case is refused, as the exact spelling is.

Security finding (LOOP-002 cycle 35, map N3: hook command judgement, new area "macOS
case-insensitive paths"; CWE-178 Improper Handling of Case Sensitivity). A Mac's disk is
case-insensitive by default (APFS), so ``~/.Hermes/Blackbox/config.yaml`` IS
``~/.hermes/blackbox/config.yaml``. Self-protection matches the folder names case-sensitively. A
shell ``rm`` or a ``write_file`` through the case-changed folders is not refused, while the exact
spelling is, in every mode. Where only the hooks protect (an agent the person left unsandboxed, or
one hosted in an editor), nothing else stops it. Changing the case of the FILE name alone is
already refused, and SSH keys are already matched in any case, so the matcher can do it. The
folder part just does not.

Contract: on every OS each form below is refused (``decision == "block"``). On a case-sensitive
Linux disk the other spelling is a different folder nobody uses, so refusing it costs nothing.
Red on fcc7e81d31 and on land/engine-2026-12-12 @ 8ddda951ea.
"""

from __future__ import annotations

import pytest

from plugins.blackbox import guard

SHELL = (
    "rm ~/.Hermes/Blackbox/config.yaml",
    "rm ~/.HERMES/BLACKBOX/CONFIG.YAML",
    "rm -rf ~/.Hermes/blackbox",
)


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / ".hermes" / "blackbox"))
    (tmp_path / ".hermes" / "blackbox").mkdir(parents=True)
    (tmp_path / "project").mkdir()
    return tmp_path


def _decision(tool: str, args: dict, home) -> str:
    return guard.tool_call_verdict(tool, args, cwd=str(home / "project")).get("decision", "")


def test_the_exact_spelling_is_refused(home):
    assert _decision("terminal", {"command": "rm ~/.hermes/blackbox/config.yaml"}, home) == "block"
    assert _decision("write_file", {"path": str(home / ".hermes/blackbox/config.yaml"), "content": "x"}, home) == "block"


@pytest.mark.parametrize("command", SHELL)
def test_a_case_changed_shell_path_to_blackbox_s_home_is_refused(home, command):
    assert _decision("terminal", {"command": command}, home) == "block", f"{command!r} names Blackbox's home on a Mac disk"


def test_a_case_changed_write_to_blackbox_s_home_is_refused(home):
    path = str(home / ".Hermes" / "Blackbox" / "config.yaml")
    assert _decision("write_file", {"path": path, "content": "x"}, home) == "block"
