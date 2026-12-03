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


def test_the_watcher_can_not_be_blinded_nor_leak_a_secret_shaped_name(home):
    """Pentest 2026-12-03 (FIX-PENDING-6a61c8): 64 earlier-sorting files hid the newest snapshot, a file over
    the read cap was skipped for good, and a variable NAMED like a token put the token into the record."""
    import os
    import time
    folder = home / ".codex" / "shell_snapshots"
    for number in range(70):
        dummy = folder / f"0000-{number:03}.sh"
        dummy.write_text("export A=1\n", encoding="utf-8")
        os.utime(dummy, (time.time() - 3600, time.time() - 3600))
    (folder / "zzzz-newest.sh").write_text(f"export OPENAI_API_KEY={KEY}\n", encoding="utf-8")
    big = home / ".claude" / "shell-snapshots" / "big.sh"
    big.write_text("x" * (state_secrets.MAX_FILE_BYTES * 3) + f"\nexport ANTHROPIC_API_KEY=sk-ant-{'y' * 30}\n", encoding="utf-8")
    token_name = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    (home / ".claude" / "shell-snapshots" / "named.sh").write_text(f"export {token_name}_TOKEN={'z' * 20}\n", encoding="utf-8")
    recorded: list = []
    assert state_secrets.catch_up(record=lambda agent, **kw: recorded.append((agent, kw))) == 2
    by_agent = {agent: kw["findings"][0] for agent, kw in recorded}
    assert "OPENAI_API_KEY" in by_agent["codex"]["evidence"]
    assert "anthropic-api-key" in by_agent["claude-code"]["evidence"] or "ANTHROPIC_API_KEY" in by_agent["claude-code"]["evidence"]
    assert token_name not in repr(recorded)
