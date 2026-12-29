"""A hook-watch look goes on when Blackbox's own hook files can not be written (BB-336).

An older launcher in a folder that could not be written ended the look, and the sweep before it, in an error: a hook of
Blackbox's removed meanwhile was neither said nor put back.
"""

from __future__ import annotations

import errno
import json
import sys

import pytest

from plugins.blackbox import agent_hooks
from plugins.blackbox.agent_hooks import judge_python, launcher
from plugins.blackbox.agent_hooks.launcher import unchecked
from plugins.blackbox.agent_hooks.protect import hook_watch
from plugins.blackbox.kernel import bounded_files
from plugins.blackbox.kernel.agent_hosts import runner_record


@pytest.fixture
def hooked(tmp_path, monkeypatch):
    """Claude Code with Blackbox's hooks, and the audit rows written from now on."""
    for name in ("HOME", "HERMES_HOME", "BLACKBOX_HOME"):
        monkeypatch.setenv(name, str(tmp_path / name.lower()))
    monkeypatch.setattr(judge_python, "judgement_pythons", lambda: [sys.executable])
    (tmp_path / "home" / ".claude").mkdir(parents=True)
    recorded = []
    monkeypatch.setattr(agent_hooks.audit, "record_for", lambda framework, **kw: recorded.append((framework, kw["event"], kw["detail"])))
    assert agent_hooks.set_protection("claude-code", True)["ok"]
    assert agent_hooks.keep_hooks() == [] and recorded == []
    return recorded


@pytest.fixture
def folder_opens():
    """Add anything to it and the folder can be written again."""
    return []


@pytest.fixture
def shut(hooked, monkeypatch, folder_opens):
    """An older launcher, in a folder nothing can be written to any more (a full disk does the same)."""
    path = launcher.path()
    path.write_text(path.read_text(encoding="utf-8") + "# as an older Blackbox wrote it\n", encoding="utf-8")
    folder, real, allowed = path.parent, bounded_files.atomic_write, folder_opens

    def refused(target, *args, **kwargs):
        if folder in target.parents and not allowed:
            raise PermissionError(errno.EACCES, "Permission denied", str(target))
        return real(target, *args, **kwargs)

    for module in list(sys.modules.values()):
        if getattr(module, "__name__", "").startswith("plugins.blackbox") and getattr(module, "atomic_write", None) is real:
            monkeypatch.setattr(module, "atomic_write", refused)
    return folder


def _settings(tmp_path):
    return tmp_path / "home" / ".claude" / "settings.json"


def _remove_the_hook(tmp_path) -> None:
    _settings(tmp_path).write_text("{}", encoding="utf-8")


def _said(recorded) -> list[tuple]:
    return [(event, detail.get("restored")) for _who, event, detail in recorded]


def test_a_removed_hook_is_said_and_put_back_though_the_launcher_can_not_be_replaced(hooked, shut, tmp_path):
    _remove_the_hook(tmp_path)
    [done] = agent_hooks.keep_hooks()
    assert (done["kind"], done["restored"]) == ("claude-code", True)
    assert str(launcher.path()) in _settings(tmp_path).read_text(encoding="utf-8")      # the launcher there still runs
    agent_hooks.keep_hooks()
    assert _said(hooked) == [("agent_hook_changed", True)]


def test_the_sweep_before_the_look_puts_it_back_too(hooked, shut, tmp_path, monkeypatch):
    monkeypatch.setattr(agent_hooks, "load_blackbox_config", lambda: type("C", (), {"auto_attach": True, "dashboard_port": 9700})())
    _remove_the_hook(tmp_path)
    assert [row["ok"] for row in agent_hooks.sweep() if row["kind"] == "claude-code"] == [True]


def test_a_hook_that_can_not_be_put_back_is_said_once_and_the_next_agent_is_looked_at(hooked, shut, tmp_path, monkeypatch):
    launcher.path().unlink()                                                            # nothing left a hook could name
    _remove_the_hook(tmp_path)
    looked = []
    monkeypatch.setattr(agent_hooks.foreign_hooks, "look", lambda host, home: looked.append(host.id) or [])
    monkeypatch.setattr(agent_hooks.foreign_hooks, "still_loaded", lambda host, home: [])
    (tmp_path / "home" / ".config" / "opencode").mkdir(parents=True)
    for _look in range(3):
        agent_hooks.keep_hooks()
    assert _said(hooked) == [("agent_hook_changed", False)]
    assert looked.count("opencode") == 3


def test_a_trust_record_that_can_not_be_written_does_not_end_the_look(hooked, shut, tmp_path):
    record = shut / "judge-here.json"
    record.write_text(json.dumps({**json.loads(record.read_text(encoding="utf-8")), "older": 1}), encoding="utf-8")
    _remove_the_hook(tmp_path)
    agent_hooks.keep_hooks()
    assert _said(hooked) == [("agent_hook_changed", True)]


def test_a_changed_python_is_said_once_though_that_can_not_be_noted(hooked, shut, tmp_path, monkeypatch):
    monkeypatch.setattr(runner_record, "changed", lambda: [sys.executable])
    _remove_the_hook(tmp_path)
    for _look in range(3):
        agent_hooks.keep_hooks()
    assert _said(hooked) == [("agent_hook_interpreter_changed", None), ("agent_hook_changed", True)]


def test_no_python_is_said_once_though_that_can_not_be_noted(hooked, shut, tmp_path, monkeypatch):
    monkeypatch.setattr(launcher, "python_now", lambda: "")
    monkeypatch.setattr(launcher, "python_that_runs", lambda: "")
    _remove_the_hook(tmp_path)
    for _look in range(3):
        agent_hooks.keep_hooks()
    # The hook first: with it gone, no agent ran Blackbox's hooks, so there was nothing to go unchecked.
    assert _said(hooked) == [("agent_hook_changed", True), ("agent_hook_no_python", None)]
    assert unchecked.status(0, 900)


def test_the_persons_own_protect_still_says_it_failed(hooked, shut, tmp_path):
    record = shut / "judge-here.json"
    record.write_text("{}", encoding="utf-8")
    with pytest.raises(PermissionError):
        agent_hooks.set_protection("claude-code", True)


def test_the_launcher_is_replaced_once_the_folder_can_be_written_again(shut, folder_opens):
    agent_hooks.keep_hooks()
    assert "older Blackbox" in launcher.path().read_text(encoding="utf-8")
    folder_opens.append(True)
    agent_hooks.keep_hooks()
    assert "older Blackbox" not in launcher.path().read_text(encoding="utf-8")
    assert hook_watch.known(agent_hooks._watch_key(agent_hooks.BY_ID["claude-code"]))
