"""A write to Blackbox's control API is seen however the HTTP client's flags are run together
(FIX-0646, pentest 2026-12-03): ``curl -XPOST …:9700/api/mode``, ``-sXPUT``, ``-Fa=b`` and ``-Tf``
passed the self-protection check, which needed a word boundary after the flag letter."""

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
    (tmp_path / ".hermes" / "config.yaml").write_text("blackbox: {}\n", encoding="utf-8")
    monkeypatch.setattr(hooks, "_config", lambda: config_mod.BlackboxConfig(mode="block", report=False, discover=False))
    return tmp_path


def _decision(home, command: str) -> str:
    return hooks.tool_call_verdict("Bash", {"command": command}, cwd=str(home / "proj"), agent="claude-code")["decision"]


def test_run_together_writing_flags_to_the_control_api_are_refused(home):
    for command in ("curl -XPOST http://127.0.0.1:9700/api/mode", "curl -sXPUT http://localhost:9700/api/settings",
                    "curl -Fa=b http://127.0.0.1:9700/api/x", "curl -Tf http://127.0.0.1:9700/api/x"):
        assert _decision(home, command) == "block", command


def test_reads_and_other_hosts_pass(home):
    for command in ("curl -s http://127.0.0.1:9700/api/health", "curl -fsSL http://127.0.0.1:9700/api/status",
                    "curl -XPOST https://example.com/api"):
        assert _decision(home, command) != "block", command
