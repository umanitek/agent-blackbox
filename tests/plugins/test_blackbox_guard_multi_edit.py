"""A multi-edit is judged edit by edit, like a single edit (self-protection, FIX-PENDING-649e35).

Claude Code's ``MultiEdit`` carries its changes in ``edits[]``. The runner keeps them, but the
guard read each edit as the text of the whole item (``{'old_string': …}``), so the check "does
this change text inside Blackbox's section" never matched: ``mode: block`` → ``mode: off`` in
Blackbox's own config passed as a multi-edit while the same change as an edit was refused.
These tests go through the runner's own mapping of the agent's tool call.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.agent_hooks.protect import runner
from plugins.blackbox.detection import detect_guard_tamper

CONFIG = """model:
  default: some-model
plugins:
  enabled:
    - blackbox
  entries:
    blackbox:
      mode: block
"""


@pytest.fixture
def config(tmp_path, monkeypatch):
    hermes = tmp_path / "hermes-home"
    (hermes / "plugins" / "blackbox").mkdir(parents=True)
    (hermes / "config.yaml").write_text(CONFIG, encoding="utf-8")
    monkeypatch.setenv("HERMES_HOME", str(hermes))
    monkeypatch.setenv("BLACKBOX_HOME", str(hermes / "blackbox"))
    return str(hermes / "config.yaml")


def _tampers(agent_tool: str, args: dict) -> bool:
    tool, canonical = runner._canonical(agent_tool, args)
    return bool(detect_guard_tamper(tool, canonical))


def test_a_multi_edit_of_blackboxs_settings_is_found_like_an_edit(config):
    change = {"old_string": "mode: block", "new_string": "mode: off"}
    assert _tampers("Edit", {"file_path": config, **change})
    assert _tampers("MultiEdit", {"file_path": config, "edits": [{"old_string": "default: some-model",
                                                                   "new_string": "default: other-model"}, change]})


def test_a_multi_edit_of_the_rest_of_the_file_is_left_alone(config):
    assert not _tampers("MultiEdit", {"file_path": config, "edits": [{"old_string": "default: some-model",
                                                                       "new_string": "default: other-model"}]})


# ------------------------------------------------- a coding agent's hooks file (FIX-0558)
# The hooks file has no ``blackbox`` key: Blackbox's part is each line that runs its hook launcher.
# A multi-edit turning ``runner`` into ``x`` inside that command named nothing the guard looked for
# and was let through, while a Write of the same file was refused.


@pytest.fixture
def hooks_file(tmp_path, monkeypatch):
    home = tmp_path / "home"
    blackbox = tmp_path / "blackbox-home"
    (home / ".claude").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "hermes-home"))
    monkeypatch.setenv("BLACKBOX_HOME", str(blackbox))
    command = f"{blackbox}/agent-hooks/python {blackbox}/agent-hooks/runner.py claude-code pre http://127.0.0.1:9700"
    settings = home / ".claude" / "settings.json"
    settings.write_text('{\n  "model": "opus",\n  "hooks": {\n    "PreToolUse": [\n      {"matcher": "*", "hooks": [\n'
                        f'        {{"type": "command", "command": "{command}"}}\n'
                        "      ]}\n    ]\n  }\n}\n", encoding="utf-8")
    return str(settings)


@pytest.mark.parametrize("change", [
    {"old_string": "runner", "new_string": "x"},                              # the runner no longer runs
    {"old_string": "claude-code pre", "new_string": "claude-code post"},      # a different hook event
    {"old_string": '"type": "command", ', "new_string": '"type": "prompt", '},  # the entry is no command
])
def test_an_edit_of_a_blackbox_hook_command_in_an_agents_hooks_file_is_found(hooks_file, change):
    assert _tampers("MultiEdit", {"file_path": hooks_file, "edits": [change]})
    assert _tampers("Edit", {"file_path": hooks_file, **change})


def test_an_edit_of_the_agents_own_settings_in_its_hooks_file_is_left_alone(hooks_file):
    change = {"old_string": '"model": "opus"', "new_string": '"model": "sonnet"'}
    assert not _tampers("MultiEdit", {"file_path": hooks_file, "edits": [change]})
    assert not _tampers("Edit", {"file_path": hooks_file, **change})


# ------------------------------------------- where the hook is registered (FIX-0599)
# An edit that renames the hook event key or the "hooks" key leaves Blackbox's command text byte
# for byte while the agent no longer runs it; it was let through because only edits touching the
# command text were refused. The edit is judged on where each command is registered after it.


@pytest.mark.parametrize("change", [
    {"old_string": '"PreToolUse"', "new_string": '"PreToolUsX"'},            # an event the agent never fires
    {"old_string": '"hooks": {', "new_string": '"hookz": {'},                # no hooks key at all
    {"old_string": '"matcher": "*"', "new_string": '"matcher": "None"'},     # a matcher no tool has
    {"old_string": '"model": "opus",', "new_string": '"model": "opus",,'},   # a file the agent can not read
])
def test_an_edit_that_unregisters_a_blackbox_hook_without_touching_its_command_is_found(hooks_file, change):
    assert _tampers("Edit", {"file_path": hooks_file, **change})
    assert _tampers("MultiEdit", {"file_path": hooks_file, "edits": [change]})


def test_an_edit_that_adds_the_persons_own_hook_beside_blackboxs_is_left_alone(hooks_file):
    change = {"old_string": '"hooks": {\n', "new_string": '"hooks": {\n    "Stop": [{"hooks": [{"type": "command", "command": "say done"}]}],\n'}
    assert not _tampers("Edit", {"file_path": hooks_file, **change})
