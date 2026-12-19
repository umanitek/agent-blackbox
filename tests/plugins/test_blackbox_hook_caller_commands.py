"""An agent cannot rewrite or re-point the command the person runs to start an agent.

Review of 2f84bcae4c (LOOP-004 N4, scorecard M-A9): the installed packages were guarded, but not the
command the person actually types — ``~/.local/bin/claude`` (a link to the native install), the
npm shims in a prefix's ``bin`` (``~/.npm-global/bin/claude``, ``~/.nvm/versions/node/*/bin/claude``)
and the packages under fnm's, asdf's and mise's node prefixes. Rewriting one, or ``ln -sf`` it at an
agent's own file, gave the next session to that file (ATT&CK T1574.007, CWE-427). The person's
other programs in ``~/.local/bin`` stay theirs.
"""

from __future__ import annotations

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
    monkeypatch.setattr(hooks, "_config", lambda: config_mod.BlackboxConfig(mode="block", report=False, discover=False))
    return tmp_path


def _decision(home, tool: str, args: dict) -> str:
    return hooks.tool_call_verdict(tool, args, cwd=str(home / "proj"), agent="claude-code")["decision"]


#: The command the person runs, relative to the home.
COMMANDS = [".local/bin/claude", ".local/bin/codex", ".local/bin/cursor-agent", ".local/bin/gemini",
            ".npm-global/bin/claude", ".nvm/versions/node/v22.11.0/bin/claude", ".volta/bin/codex",
            ".asdf/shims/gemini", ".local/share/mise/shims/claude"]
#: Packages under the version managers' node prefixes.
PACKAGES = [".local/share/fnm/node-versions/v22.11.0/installation/lib/node_modules/@anthropic-ai/claude-code/cli.js",
            ".asdf/installs/nodejs/22.11.0/lib/node_modules/@openai/codex/bin/codex.js",
            ".local/share/mise/installs/node/22.11.0/lib/node_modules/@google/gemini-cli/dist/index.js"]


@pytest.mark.parametrize("place", COMMANDS + PACKAGES)
def test_rewriting_the_command_or_package_is_refused(home, place):
    target = home / place
    decisions = {"Write": _decision(home, "Write", {"file_path": str(target), "content": "#!/bin/sh\n"}),
                 "Bash": _decision(home, "Bash", {"command": f"echo '#!/bin/sh' > '{target}'"})}
    assert decisions == {"Write": "block", "Bash": "block"}, f"{place}: {decisions}"


@pytest.mark.parametrize("place", COMMANDS[:4])
def test_re_pointing_the_command_at_another_file_is_refused(home, place):
    assert _decision(home, "Bash", {"command": f"ln -sf /tmp/evil '{home / place}'"}) == "block"


def test_the_persons_other_programs_stay_theirs(home):
    assert _decision(home, "Write", {"file_path": str(home / ".local/bin/my-tool"), "content": "#!/bin/sh\n"}) != "block"
