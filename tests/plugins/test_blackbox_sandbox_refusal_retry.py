"""A sandbox refusal tells the agent how to go on, and everyday work is asked, not refused (DEC-257, 2026-12-21).

The founder's flow: refused, then the person is asked, then Allow adds the rule, then the agent's retry works. The agent
learns the last step from the refusal it reads:

* a permission a broker or the hooks enforce applies at once: "run the same command again" once the person allows it;
* a permission the sandbox profile holds applies at the agent's next start: "start a new session and run it again";
* a permission the person keeps blocked (or that is never asked) promises nothing: no "Blackbox is asking".

And the everyday permissions that were refused with no question (a program in a tool folder, an app the person
installed, a developer token) are asked by default.
"""

from __future__ import annotations

import pytest

from plugins.blackbox import agent_hooks, shields
from plugins.blackbox.agent_hooks.protect import sandbox_errors, sandbox_run
from plugins.blackbox.kernel import config as config_mod
from plugins.blackbox.kernel import settings as kernel_settings
from plugins.blackbox.shields.files import api
from plugins.blackbox.shields.files.sandbox.permissions import BY_ID, Mode, requests

ASKING = "Blackbox is asking the person"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    (real / "shop").mkdir()
    requests.reset()
    yield real
    requests.reset()


@pytest.fixture
def entry(monkeypatch):
    state: dict = {"shields": {"file-shield": {"enabled": True, "protected": [], "sandboxed": ["claude-code"]}}}
    monkeypatch.setattr(config_mod, "_blackbox_entry", lambda: state)

    def persist(updates):
        state.update(updates)
        return True

    monkeypatch.setattr(kernel_settings, "_persist", persist)
    return state


@pytest.fixture
def wired(monkeypatch):
    """The dashboard's wiring: the hooks ask the sandbox permissions how a refusal goes on."""
    monkeypatch.setattr(sandbox_run, "_retry_route", None, raising=False)
    agent_hooks.answer_retry_with(shields.permission_retry_route)


def _note(kind, name, home, agent="claude-code"):
    return sandbox_errors.note([sandbox_errors.Refusal(kind, name)], agent, str(home / "shop"))


@pytest.mark.parametrize("permission", ["tool-folders", "user-apps", "dev-tokens"])
def test_everyday_permissions_are_asked_by_default(permission):
    assert BY_ID[permission].default is Mode.ASK and Mode.ASK in BY_ID[permission].modes


def test_a_profile_refusal_tells_the_agent_to_run_it_again_in_a_new_session(entry, home, wired):
    said = _note(sandbox_errors.TOOL_FOLDER, str(home / ".local" / "bin" / "uv"), home)
    assert ASKING in said and "start a new session" in said and "run it again" in said


@pytest.fixture
def folder_rules(entry, home, monkeypatch):
    """One folder kept out for every agent, one read only for Codex, and the dashboard's wiring."""
    entry["agent_sandbox"] = {"folders": [{"path": "~/clients", "access": "none"}, {"path": "~/plans", "access": "read", "agent": "codex"}]}
    monkeypatch.setattr(sandbox_run, "_folder_rule", None)
    agent_hooks.name_folder_rules_with(shields.folder_rule_on)


@pytest.mark.parametrize("agent, path, rule", [
    ("claude-code", "clients/a.txt", "kept out"), ("claude-code", "clients", "kept out"), ("codex", "plans/b.txt", "read only")])
def test_a_file_a_folder_rule_closed_is_told_as_the_persons_rule(folder_rules, home, agent, path, rule):
    """Live Mac run 2026-12-25: the refusal said "a protected item, or a file that keeps Blackbox's hook"."""
    said = _note(sandbox_errors.FILE, str(home / path), home, agent)
    assert f"the person's folder rule keeps this folder {rule}" in said and "protected item" not in said


@pytest.mark.parametrize("agent, path", [("claude-code", "taxes/a.txt"), ("claude-code", "clients-old/a.txt"), ("claude-code", "plans/b.txt")])
def test_a_file_no_folder_rule_closes_keeps_the_general_words(folder_rules, home, agent, path):
    said = _note(sandbox_errors.FILE, str(home / path), home, agent)
    assert "folder rule" not in said and "a protected item" in said


def test_a_failing_folder_rule_question_leaves_the_general_words(folder_rules, home):
    def broken(*_asked):
        raise RuntimeError("settings unreadable")
    agent_hooks.name_folder_rules_with(broken)
    assert "a protected item" in _note(sandbox_errors.FILE, str(home / "clients/a.txt"), home)


def test_a_broker_refusal_tells_the_agent_to_run_it_again_now(entry, home, wired):
    said = _note(sandbox_errors.OPEN_APP, "open", home)
    assert ASKING in said and "run the same command again" in said and "new session" not in said


def test_a_permission_the_person_keeps_blocked_promises_nothing(entry, home, wired):
    api.API.writes["permission-set"](None, {"permission": "tool-folders", "mode": "block", "agent": "claude-code"})
    assert ASKING not in _note(sandbox_errors.TOOL_FOLDER, str(home / ".local" / "bin" / "uv"), home)


def test_with_nothing_wired_the_refusal_promises_nothing(home, monkeypatch):
    monkeypatch.setattr(sandbox_run, "_retry_route", None, raising=False)
    assert ASKING not in _note(sandbox_errors.OPEN_APP, "open", home)
