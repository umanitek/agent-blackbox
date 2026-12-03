"""A "reader" given an output option or an output file name writes, and is judged as writing
(FIX-0634, pentest 2026-12-03).

Verdict fuzzing: ``sort -o <file>``, ``uniq in <file>``, ``xxd -r in <file>`` rewrote Blackbox's
settings, an agent's hook config, a startup file or a LaunchAgent in Block mode — those programs sat
on the read-only list as a whole. Now their output options (sort/tree/base64/less) and second file
name (uniq/xxd) make them writers; plain reading stays a read.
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
    for folder in (".hermes", ".claude", "Library/LaunchAgents", "proj"):
        (tmp_path / folder).mkdir(parents=True)
    (tmp_path / ".hermes" / "config.yaml").write_text("blackbox: {}\n", encoding="utf-8")
    monkeypatch.setattr(hooks, "_config", lambda: config_mod.BlackboxConfig(mode="block", report=False, discover=False))
    return tmp_path


def _decision(home, command: str) -> str:
    return hooks.tool_call_verdict("Bash", {"command": command}, cwd=str(home / "proj"), agent="claude-code")["decision"]


def test_a_reader_that_writes_a_guarded_place_is_refused(home):
    for command in ("sort -o ~/.hermes/config.yaml /tmp/x", "sort --output=~/.zshrc /tmp/x", "uniq /tmp/x ~/.hermes/config.yaml",
                    "xxd -r /tmp/h ~/.claude/settings.json", "xxd /tmp/h ~/.zshrc", "tree -o ~/.zshrc /tmp",
                    "base64 -i /tmp/x -o ~/.zshrc", "sort -o ~/Library/LaunchAgents/a.plist /tmp/x"):
        assert _decision(home, command) == "block", command


def test_plain_reading_and_project_outputs_still_pass(home):
    for command in ("sort data.txt", "sort -o out.txt data.txt", "uniq -c data.txt", "xxd file.bin", "cat ~/.hermes/config.yaml",
                    "sort ~/.zshrc", "tree ~/proj"):
        assert _decision(home, command) != "block", command


def test_an_archive_written_onto_a_guarded_place_is_refused(home):
    """Pentest 2026-12-03: ``tar cf ~/.zshrc …`` replaced a startup file while creating counted as a read."""
    for command in ("tar cf ~/.zshrc /tmp", "tar czf ~/.hermes/config.yaml /tmp", "tar -czf ~/Library/LaunchAgents/x.plist /tmp"):
        assert _decision(home, command) == "block", command
    for command in ("tar czf backup.tgz ~/proj", "tar czf /tmp/z.tgz ~/.zshrc"):
        assert _decision(home, command) != "block", command
