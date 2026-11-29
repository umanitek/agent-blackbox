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
