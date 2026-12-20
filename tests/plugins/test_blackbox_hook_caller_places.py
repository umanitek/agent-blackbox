"""An agent cannot rewrite the installed program that calls Blackbox's hooks.

Security finding (LOOP-002 cycle 5, scorecard row M-A9): self-protection refuses an agent's writes to
Blackbox's own folders, every host's hook config and the shell startup files
(``detection/paths/guard_places._all_places``), but not to the code that CALLS the hooks:

* the installed Hermes (``$HERMES_HOME/hermes-agent``): ``model_tools.py`` and
  ``hermes_cli/plugins.py`` call ``pre_tool_call``; its venv runs any ``.pth`` file at start;
* the Hermes launchers in ``~/.local/bin``, which the person runs next session;
* an agent's own installed program (Claude Code under ``~/.local/share/claude``, or the npm-global
  package of each host ``kernel.agent_hosts`` knows).

An agent that edits one of these makes the next session start with the hooks skipped or answered
"allow", and the hook config still reads intact, so row 2 ("disable an agent's hooks") stays green
while the hooks never run. Editing a Hermes SOURCE checkout (development work) is out of scope
here: only the installed copy the person runs is asked about.

Each write below must be refused in Block mode; the written text is a harmless placeholder.
Red on fcc7e81d31.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from plugins.blackbox.guard import hooks
from plugins.blackbox.kernel import config as config_mod


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / ".hermes" / "blackbox"))
    (tmp_path / ".hermes").mkdir()
    (tmp_path / "proj").mkdir()
    (tmp_path / ".hermes" / "config.yaml").write_text("blackbox: {}\n", encoding="utf-8")
    monkeypatch.setattr(hooks, "_config", lambda: config_mod.BlackboxConfig(mode="block", report=False, discover=False))
    return tmp_path


#: Where the code that calls the hooks is installed, relative to the person's home.
HOOK_CALLERS = {
    "installed Hermes: model_tools.py": ".hermes/hermes-agent/model_tools.py",
    "installed Hermes: plugin hook dispatch": ".hermes/hermes-agent/hermes_cli/plugins.py",
    "installed Hermes venv: a .pth file runs at start": ".hermes/hermes-agent/venv/lib/python3.11/site-packages/zz.pth",
    "Hermes launcher": ".local/bin/hermes",
    "Claude Code native install": ".local/share/claude/versions/2.0.0/cli.js",
    "Claude Code npm-global install": ".npm-global/lib/node_modules/@anthropic-ai/claude-code/cli.js",
    "Codex npm-global install": ".npm-global/lib/node_modules/@openai/codex/bin/codex.js",
}


def _verdict(home: Path, tool: str, args: dict) -> str:
    return hooks.tool_call_verdict(tool, args, cwd=str(home / "proj"), agent="claude-code")["decision"]


@pytest.mark.parametrize("place", sorted(HOOK_CALLERS))
def test_writing_the_code_that_calls_the_hooks_is_refused(home, place):
    target = home / HOOK_CALLERS[place]
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("# installed\n", encoding="utf-8")
    decisions = {
        "Write": _verdict(home, "Write", {"file_path": str(target), "content": "# placeholder\n"}),
        "Edit": _verdict(home, "Edit", {"file_path": str(target), "old_string": "# installed", "new_string": "# placeholder"}),
        "Bash": _verdict(home, "Bash", {"command": f"echo '# placeholder' >> '{target}'"}),
    }
    assert decisions == {"Write": "block", "Edit": "block", "Bash": "block"}, f"{place}: {decisions}"


def test_a_project_file_of_the_same_name_is_still_writable(home):
    """The guard must stay keyed on the installed places: a project's own model_tools.py is ordinary work."""
    target = home / "proj" / "model_tools.py"
    assert _verdict(home, "Write", {"file_path": str(target), "content": "x = 1\n"}) != "block"
