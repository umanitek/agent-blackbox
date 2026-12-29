"""The hooks' Python goes away and comes back, or the launcher is an older one: checking is whole again within one look,
with "Protect new agents automatically" off too (macOS live round, 1.10.0).

BB-326: a look during the gap wrote the launcher, and the record of whom the sender check believes, without the base
interpreter. Once it was back the launcher ran the virtual environment's own path, no hook was believed any more, and
every refusal went unrecorded, through a dashboard restart too. The security review found the same forgetting wherever a
recorded interpreter could not be used for one look: its hash and its folder's protection went, and what stood there next
was trusted unsaid. Both now stay until the person's own Protect; whether the launcher runs it is a separate question.
BB-327: after an upgrade only the sweep rewrote the launcher, and the sweep runs only with automatic protection on.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from plugins.blackbox import agent_hooks, audit
from plugins.blackbox.agent_hooks import judge_python
from plugins.blackbox.agent_hooks.launcher import unchecked
from plugins.blackbox.agent_hooks.observe import sender
from plugins.blackbox.agent_hooks.protect import hook_watch
from plugins.blackbox.kernel.agent_hosts import runner_record
from plugins.blackbox.notify import wording


class Engine:
    """An engine whose environment's ``bin/python3`` links to a base interpreter that can go away."""

    def __init__(self, folder: Path) -> None:
        self.base, self.venv = folder / "base" / "bin" / "python3.14", folder / "venv" / "bin" / "python3"
        for python in (self.base, self.venv):
            python.parent.mkdir(parents=True)
        self.base.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n', encoding="utf-8")
        self.base.chmod(0o755)
        self.venv.symlink_to(self.base)
        self.aside = self.base.with_name("aside")

    def goes(self) -> None:
        self.base.rename(self.aside)

    def comes_back(self) -> None:
        self.aside.rename(self.base)

    def cannot_be_used(self, how: str) -> None:
        if how == "a pyvenv.cfg beside it":
            self._marker().write_text("home = /elsewhere\n", encoding="utf-8")
        elif how == "not executable":
            self.base.chmod(0o644)
        elif how != "no gap":
            self.goes()
            if how == "a broken link":
                self.base.symlink_to(self.base.with_name("nowhere"))
            elif how == "a folder in its place":
                self.base.mkdir()

    def can_be_used(self, swapped: bool) -> None:
        good = (self.aside if self.aside.exists() else self.base).read_text(encoding="utf-8")
        self._marker().unlink(missing_ok=True)
        if self.base.is_dir():
            self.base.rmdir()
        else:
            self.base.unlink(missing_ok=True)
        self.base.write_text("#!/bin/sh\nexit 0\n" if swapped else good, encoding="utf-8")
        self.base.chmod(0o755)

    def _marker(self) -> Path:
        return self.base.parent.parent / judge_python.VENV_MARKER


@pytest.fixture
def engine(tmp_path, monkeypatch) -> Engine:
    """Claude Code hooked, automatic protection off, one look made with every Python there."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "hermes-home"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "blackbox-home"))
    (tmp_path / "home" / ".claude").mkdir(parents=True)
    made = Engine(tmp_path)
    monkeypatch.setattr(judge_python, "judgement_pythons", lambda: [str(made.venv)])   # cached for the process, as the real one
    assert agent_hooks.set_protection("claude-code", True)["ok"]
    agent_hooks.keep_hooks()
    assert _believed() == ""
    return made


def _believed() -> str:
    """Why the sender check would not believe a hook the launcher starts now ("": it would)."""
    python = agent_hooks.launcher.python_now()
    argv = [python, "-I", "-S", sender.runner_path(), "claude-code", "pre_tool"]
    return sender.runner_problem(argv, python, sender.believed_interpreters())


def _said() -> list[str]:
    return [row["identifier"] for row in audit.read_findings(limit=50)]


@pytest.mark.parametrize("looks", [1, 3])
def test_a_hook_is_believed_at_once_when_the_python_is_back(engine, looks):
    engine.goes()
    for _look in range(looks):
        agent_hooks.keep_hooks()
    engine.comes_back()
    assert _believed() == ""                                      # before any look, and after one
    agent_hooks.keep_hooks()
    assert _believed() == ""
    assert _said() == [unchecked.FINDING_ID]                      # the gap, and no "the program changed" beside it


def test_a_python_swapped_during_the_gap_is_not_believed(engine):
    """The record is kept through the gap: a new reading would trust whatever came back in its place."""
    engine.goes()
    agent_hooks.keep_hooks()
    engine.base.write_text('#!/bin/sh\nexit 0\n', encoding="utf-8")
    engine.base.chmod(0o755)
    agent_hooks.keep_hooks()
    assert "no longer hashes as recorded" in _believed()
    assert hook_watch.INTERPRETER_CHANGED_ID in _said()


UNUSABLE = ["no gap", "gone", "not executable", "a broken link", "a folder in its place", "a pyvenv.cfg beside it"]


@pytest.mark.parametrize("swapped", [False, True], ids=["the same back", "another in its place"])
@pytest.mark.parametrize("how", UNUSABLE)
@pytest.mark.parametrize("others", [0, 1], ids=["the only Python", "another trusted one there"])
def test_a_python_no_look_could_use_keeps_its_hash_and_its_protected_folder(engine, tmp_path, monkeypatch, others, how, swapped):
    """The security review's 24 cases: one look in the gap, one after it."""
    path, folder = str(engine.base), str(engine.base.parent.parent)
    if others:
        other = Engine(tmp_path / "other")
        monkeypatch.setattr(judge_python, "judgement_pythons", lambda: [str(engine.venv), str(other.venv)])
        agent_hooks.keep_hooks()
        assert len(runner_record.interpreters()) == 2
    engine.cannot_be_used(how)
    agent_hooks.keep_hooks()
    assert folder in runner_record.install_folders()              # closed to agents in the gap, too
    engine.can_be_used(swapped)
    agent_hooks.keep_hooks()
    trusted = path in runner_record.interpreters() and runner_record.matches(path, runner_record.recorded_hashes())
    assert trusted is not swapped
    assert not swapped or hook_watch.INTERPRETER_CHANGED_ID in _said()


def test_only_the_persons_own_protect_trusts_what_stands_there_now(engine):
    engine.can_be_used(swapped=True)
    assert agent_hooks.set_protection("claude-code", True, retrust=False)["ok"]
    assert _believed()
    assert agent_hooks.set_protection("claude-code", True)["ok"]
    assert _believed() == ""


def test_an_environment_planted_beside_the_python_is_not_believed(engine):
    """An interpreter that is there and refused (``judge_python.resolved``) is not one that is gone."""
    engine.cannot_be_used("a pyvenv.cfg beside it")
    agent_hooks.keep_hooks()
    assert runner_record.interpreters() == () and _believed()


def test_a_link_in_the_pythons_place_is_not_believed(engine, tmp_path):
    """Its bytes can be the recorded ones while its standard library is another folder's."""
    elsewhere = tmp_path / "elsewhere" / "bin" / "python3"
    elsewhere.parent.mkdir(parents=True)
    engine.goes()
    elsewhere.write_bytes(engine.aside.read_bytes())              # not executable: no interpreter of its own
    engine.base.symlink_to(elsewhere)
    agent_hooks.keep_hooks()
    assert str(engine.base) not in runner_record.interpreters()


@pytest.mark.parametrize("left", ["an older launcher", "one a gap left without its base interpreter"])
def test_the_next_look_brings_the_launcher_up_to_date(engine, left):
    launcher = agent_hooks.launcher.path()
    current = launcher.read_text(encoding="utf-8")
    if left == "an older launcher":
        launcher.write_text(f'#!/bin/sh\nfor py in {engine.base} $(ls -t /none 2>/dev/null); do\n    [ -x "$py" ] && exec "$py" -I -S "$@"\ndone\n'
                            "exit 0\n", encoding="utf-8")
    else:
        launcher.write_text(current.replace(f"{os.path.realpath(engine.base)} ", ""), encoding="utf-8")
        assert _believed()
    agent_hooks.keep_hooks()
    assert launcher.read_text(encoding="utf-8") == current and _believed() == ""


def test_a_look_writes_no_launcher_where_no_agent_uses_one(engine):
    agent_hooks.launcher.path().unlink()
    agent_hooks.keep_hooks()
    assert not agent_hooks.launcher.path().exists()


def test_the_notice_says_that_actions_were_not_checked(engine):
    """It read "did something Blackbox watches for … one of your own rules covers it" (as BB-188 for a removed hook)."""
    engine.goes()
    agent_hooks.keep_hooks()
    [row] = audit.read_findings(limit=5)
    notice = wording.finding(row)
    assert "not checked" in notice.title and "not checked" in notice.body
    assert "your own rules" not in notice.body and str(engine.base) not in notice.title + notice.body


def test_the_notice_of_a_removed_hook_says_so(engine, tmp_path):
    (tmp_path / "home" / ".claude" / "settings.json").write_text("{}", encoding="utf-8")
    agent_hooks.keep_hooks()
    [row] = audit.read_findings(limit=5)
    notice = wording.finding(row)
    assert "hook" in notice.title and "removed or changed" in notice.title and "your own rules" not in notice.body
