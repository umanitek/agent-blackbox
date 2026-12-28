"""An agent's settings, or a shell start file, found empty where Blackbox was: could-not-tell at first, never "the person has none"
(``kernel.bounded_files.person_files``, ``agent_hooks``, ``kernel.shell_path``).

Review of 2026-12-28: a program emptied Claude Code's ``settings.json`` and went on writing a second later. The sweep took the
empty file for the person's, renamed Blackbox's own into its place, and the rest of that write went to the replaced file: every
key of the person's was gone. ``~/.zshrc`` the same. Contract:

* emptied a moment ago, and Blackbox was in it: left alone, nothing said, still watched;
* empty for :data:`EMPTY_COUNTS_SECONDS`, or at every look for :data:`EMPTY_AT_MOST_SECONDS` however often it is written again:
  Blackbox goes back in, and says so. Emptying a file is no way to be rid of it;
* a first install into an empty file goes ahead.
"""

from __future__ import annotations

import json

import pytest
from _blackbox_loader import load_blackbox

agent_hooks = load_blackbox("agent_hooks")
audit = load_blackbox("audit")
config_mod = load_blackbox("kernel.config")
hosts = load_blackbox("kernel.agent_hosts")
person_files = load_blackbox("kernel.bounded_files.person_files")
shell_path = load_blackbox("kernel.shell_path")

CLAUDE = hosts.BY_ID["claude-code"]


@pytest.fixture
def clock(monkeypatch):
    """The time :mod:`person_files` reads, moved on by the test."""
    class Clock:
        ahead = 0.0
    real = person_files.time.time
    monkeypatch.setattr(person_files, "_now", lambda: real() + Clock.ahead)
    person_files._empty_since.clear()
    yield Clock
    person_files._empty_since.clear()


@pytest.fixture
def settings(tmp_path, monkeypatch, clock):
    for name, value in (("HOME", tmp_path), ("HERMES_HOME", tmp_path / ".hermes"), ("BLACKBOX_HOME", tmp_path / "bb")):
        monkeypatch.setenv(name, str(value))
    monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
    monkeypatch.setattr(agent_hooks, "load_blackbox_config", lambda: config_mod.BlackboxConfig(auto_attach=True))
    path = CLAUDE.config_path(tmp_path)
    path.parent.mkdir(parents=True)
    path.write_text('{"theirs": 1}', encoding="utf-8")
    assert agent_hooks.install(CLAUDE).ok and _hooked(tmp_path)
    return path


def _hooked(home) -> bool:
    return bool(agent_hooks.config_edit.installed_commands(CLAUDE, home))


def _round() -> None:
    """What the dashboard runs every few seconds: the watch, then the sweep."""
    agent_hooks.keep_hooks()
    agent_hooks.sweep()


def _said() -> int:
    return sum(row["framework"] == "claude-code" for row in audit.read_findings(limit=50))


def test_settings_emptied_by_a_writer_that_goes_on_a_second_later_keep_everything(settings, tmp_path):
    whole = settings.read_text(encoding="utf-8").replace('"theirs": 1', '"theirs": 2')
    with open(settings, "w", encoding="utf-8") as writer:
        _round()
        _round()
        writer.write(whole)
    assert json.loads(settings.read_text(encoding="utf-8"))["theirs"] == 2 and _hooked(tmp_path)
    _round()
    assert not _said()


@pytest.mark.parametrize("written_again", [False, True], ids=["left alone", "emptied again and again"])
def test_settings_that_stay_empty_get_the_hooks_back_and_it_is_said(settings, tmp_path, clock, written_again):
    settings.write_text("", encoding="utf-8")
    _round()
    assert not _hooked(tmp_path) and not _said()
    if written_again:
        real = person_files._changed_at   # as if emptied anew right before each look
        person_files_now = person_files._now
        person_files._changed_at = lambda facts: person_files_now()
        try:
            clock.ahead = person_files.EMPTY_COUNTS_SECONDS + 1
            _round()
            assert not _hooked(tmp_path)
            clock.ahead = person_files.EMPTY_AT_MOST_SECONDS + 1
            _round()
        finally:
            person_files._changed_at = real
    else:
        clock.ahead = person_files.EMPTY_COUNTS_SECONDS + 1
        _round()
    assert _hooked(tmp_path) and _said() == 1


def test_a_first_install_into_an_empty_file_goes_ahead(settings, tmp_path):
    agent_hooks.set_protection("claude-code", False)
    settings.write_text("", encoding="utf-8")
    assert agent_hooks.set_protection("claude-code", True)["ok"] and _hooked(tmp_path)


def test_a_person_who_asks_while_the_file_is_empty_is_told_to_try_again(settings, tmp_path):
    settings.write_text("", encoding="utf-8")
    answer = agent_hooks.set_protection("claude-code", True)
    assert not answer["ok"] and "empty" in answer["note"] and settings.read_text(encoding="utf-8") == ""


def test_a_shell_start_file_emptied_by_a_writer_that_goes_on_later_keeps_the_persons_lines(tmp_path, clock):
    rc, folder = tmp_path / ".zshrc", tmp_path / "agent-bin"
    rc.write_text("", encoding="utf-8")
    assert rc in shell_path.add(folder, tmp_path)   # the first time, into an empty file: at once
    with open(rc, "w", encoding="utf-8") as writer:
        assert shell_path.add(folder, tmp_path) == []
        writer.write("export MINE=1\n")
    assert rc.read_text(encoding="utf-8") == "export MINE=1\n"
    assert shell_path.add(folder, tmp_path) == [rc] and rc.read_text(encoding="utf-8").startswith("export MINE=1\n")
    rc.write_text("", encoding="utf-8")
    assert shell_path.add(folder, tmp_path) == []
    clock.ahead = person_files.EMPTY_COUNTS_SECONDS + 1
    assert shell_path.add(folder, tmp_path) == [rc] and shell_path.intact(folder, tmp_path)
