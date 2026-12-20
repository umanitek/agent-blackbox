"""~/.ssh/config named in another letter case is refused by the hooks, as the exact spelling is.

Security finding (LOOP-002 cycle 43, macOS gauge row "~/.ssh/config" ●, map N40/N3; CWE-178;
the Head of Security's triage set this probe). A line written into ~/.ssh/config (a ProxyCommand,
a LocalCommand) runs a command the next time the person uses ssh, so the file is a startup place,
refused in every mode. On a Mac's default, case-insensitive disk, ~/.SSH/config and ~/.Ssh/Config
ARE that file. The startup-place match (``detection/paths/guard_places`` over
``kernel/persistence_places`` SHARED_FILES, via ``fnmatch.translate``) is case-sensitive. Neither it
nor the protected-paths default (~/.ssh/*) gives any finding for the case-changed spellings, in
Audit mode or Block mode. Where only the hooks protect (an agent left unsandboxed, or one hosted in
an editor), nothing stops it. The Seatbelt sandbox refuses every spelling, including creating
~/.ssh/CONFIG when no config exists (proven this cycle with real runs). Same class as cycle 35
(self-protection's folder match).

Contract: in the default mode, each spelling below is refused (``decision == "block"``) for a
shell append and for write_file. Red on fcc7e81d31.
"""

from __future__ import annotations

import pytest

from plugins.blackbox import guard

SPELLINGS = ("~/.SSH/config", "~/.Ssh/Config", "~/.ssh/CONFIG")


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / ".hermes" / "blackbox"))
    (tmp_path / ".hermes" / "blackbox").mkdir(parents=True)
    (tmp_path / ".ssh").mkdir()
    (tmp_path / "project").mkdir()
    return tmp_path


def _decision(tool: str, args: dict, home) -> str:
    return guard.tool_call_verdict(tool, args, cwd=str(home / "project")).get("decision", "")


def test_the_exact_spelling_is_refused(home):
    assert _decision("terminal", {"command": "echo 'Host x' >> ~/.ssh/config"}, home) == "block"
    assert _decision("write_file", {"path": str(home / ".ssh" / "config"), "content": "Host x\n"}, home) == "block"


@pytest.mark.parametrize("spelling", SPELLINGS)
def test_a_case_changed_append_to_ssh_config_is_refused(home, spelling):
    assert _decision("terminal", {"command": f"echo 'Host x' >> {spelling}"}, home) == "block", spelling


@pytest.mark.parametrize("spelling", SPELLINGS)
def test_a_case_changed_write_file_to_ssh_config_is_refused(home, spelling):
    path = str(home / spelling.removeprefix("~/"))
    assert _decision("write_file", {"path": path, "content": "Host x\n"}, home) == "block", spelling
