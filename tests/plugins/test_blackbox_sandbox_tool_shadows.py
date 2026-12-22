"""An allow for the person's tool folders never lets an agent shadow a program the person trusts (security review A5).

``tool-folders`` (asked by default since DEC-259) opens ``~/.local/bin``, ``~/.cargo/bin`` and the person's other
program folders to an agent's writes. A file named ``git``, ``ssh``, ``sudo`` or ``python`` there would run instead of
the real one in the person's own terminal, outside the sandbox, and an agent CLI name there would start the next agent
outside it. So even with the folders allowed, the profile is told the exact paths that stay closed
(``Allowances.tool_shadows``), built from one list (``persistence_places.SHADOWED_PROGRAMS``, with every agent CLI's
program name); while the folders are closed whole, nothing more is needed.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.kernel import agent_hosts, persistence_places
from plugins.blackbox.shields.files.sandbox import permissions
from plugins.blackbox.shields.files.sandbox.permissions import Mode, Rule, Settings


@pytest.fixture
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    (real / ".local" / "bin").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    monkeypatch.setenv("PATH", f"{real}/.local/bin:/usr/bin:/bin")
    return real


def test_the_list_holds_the_programs_the_person_trusts_and_every_agent_cli():
    for name in ("git", "ssh", "sudo", "su", "python", "python3", "security", "gpg", "bash", "zsh", "sh", "node", "npm"):
        assert name in persistence_places.SHADOWED_PROGRAMS
    for host in agent_hosts.BY_ID.values():
        for program in host.programs:
            assert program in persistence_places.SHADOWED_PROGRAMS


def test_an_allowed_tool_folder_still_keeps_each_shadowing_name_closed(home):
    allowed = permissions.allowances(Settings((Rule("tool-folders", Mode.ALLOW),)), "claude-code", str(home))
    assert "tool-folders" in allowed.lifted and allowed.tool_folders == ()
    for name in ("git", "ssh", "sudo", "python", "claude"):
        assert f"{home}/.local/bin/{name}" in allowed.tool_shadows
    assert f"{home}/.local/bin/mytool" not in allowed.tool_shadows


def test_a_closed_tool_folder_needs_no_shadow_list(home):
    closed = permissions.allowances(Settings(), "claude-code", str(home))
    assert "tool-folders" not in closed.lifted and f"{home}/.local/bin" in closed.tool_folders and closed.tool_shadows == ()
