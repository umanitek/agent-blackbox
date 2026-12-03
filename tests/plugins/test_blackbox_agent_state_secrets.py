"""An agent saving the person's secrets in its own state files is flagged (FIX-0625, KI-666, D-15).

Codex writes its exported environment, API keys included, to ``~/.codex/shell_snapshots/``. The
observer's look reads each new or changed state file once and records ONE flag-only finding per agent
and look, naming the file and the variable names, never a value.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.agent_hooks import state_secrets

KEY = "sk-proj-" + "a1B2c3D4e5F6g7H8i9J0" * 2


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    (tmp_path / "bb").mkdir()
    (tmp_path / ".codex" / "shell_snapshots").mkdir(parents=True)
    (tmp_path / ".claude" / "shell-snapshots").mkdir(parents=True)
    return tmp_path


def test_a_saved_key_is_flagged_once_by_name_and_never_by_value(home):
    snapshot = home / ".codex" / "shell_snapshots" / "s1.sh"
    snapshot.write_text(f"export PATH=/usr/bin\nexport OPENAI_API_KEY={KEY}\nexport DEBUG=1\nexport GH_TOKEN=$OTHER\n",
                        encoding="utf-8")
    (home / ".claude" / "shell-snapshots" / "snap.sh").write_text("alias ll='ls -l'\nexport EDITOR=vim\n", encoding="utf-8")
    recorded: list = []
    assert state_secrets.catch_up(record=lambda agent, **kw: recorded.append((agent, kw))) == 1
    [(agent, kwargs)] = recorded
    finding = kwargs["findings"][0]
    assert agent == "codex" and finding["kind"] == "flag-only" and finding["source"] == "custom"
    assert "OPENAI_API_KEY" in finding["evidence"] and "GH_TOKEN" not in finding["evidence"]
    assert KEY not in repr(kwargs)
    assert state_secrets.catch_up(record=lambda agent, **kw: recorded.append((agent, kw))) == 0   # unchanged: not again


def test_a_first_look_at_many_snapshots_is_one_finding_per_agent(home):
    for number in range(5):
        (home / ".claude" / "shell-snapshots" / f"snap-{number}.sh").write_text(f"export ANTHROPIC_API_KEY=sk-ant-{'x' * 30}{number}\n",
                                                                                 encoding="utf-8")
    recorded: list = []
    assert state_secrets.catch_up(record=lambda agent, **kw: recorded.append((agent, kw))) == 1
    assert "and 4 more" in recorded[0][1]["findings"][0]["evidence"]
