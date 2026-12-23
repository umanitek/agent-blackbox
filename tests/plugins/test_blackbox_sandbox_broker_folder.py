"""A go-between judges a request in the folder its agent was STARTED in, never one the request names (security review
B2; DEC-257's per-project rules).

* the folder is the agent process's own working folder (the agent found by climbing from the process holding the
  request's connection); the request's ``cwd`` may only narrow it to a folder inside it;
* when it can not be told (no agent process found), no folder is believed: the broker judges by the strictest mode the
  agent gets in ANY project its rules name, so naming another project never borrows that project's allow;
* the one narrowing rule (``kernel.path_spelling.narrowed_folder``) is the one the verdict routes use too.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.kernel import path_spelling
from plugins.blackbox.shields.files.sandbox import permissions, platform
from plugins.blackbox.shields.files.sandbox.brokered.asking import Asking
from plugins.blackbox.shields.files.sandbox.permissions import Mode, Rule, Scope, Settings
from plugins.blackbox.shields.shield_api import InstanceRef, Peer, ShieldContext

PID = 4242


def _context(launch: str):
    return ShieldContext(network_indicators=lambda: None, ask_assistant=lambda message: None,
                         owner_of_pid=lambda pid: InstanceRef("claude-code", "claude-code:s1"),
                         launch_folder_of_pid=lambda pid, agent: launch, peer=Peer("127.0.0.1", 50001, 9700))


@pytest.fixture
def work(tmp_path, monkeypatch):
    monkeypatch.setattr(platform, "connection_pid", lambda peer: PID)
    a, b = tmp_path / "a", tmp_path / "b"
    (a / "sub").mkdir(parents=True)
    b.mkdir()
    return a.resolve(), b.resolve()


def test_the_folder_is_where_the_agent_was_started_and_the_request_may_only_narrow_it(work):
    a, b = work
    assert Asking.of(_context(str(a)), {"cwd": str(b)}).folder == str(a)            # another project: not believed
    assert Asking.of(_context(str(a)), {"cwd": str(a / "sub")}).folder == str(a / "sub")
    assert Asking.of(_context(str(a)), {}).folder == str(a)
    assert Asking.of(_context(""), {"cwd": str(b)}).folder == ""                   # not known: nothing believed


def test_the_narrowing_rule_is_one_kernel_function():
    assert path_spelling.narrowed_folder("/w/a", "/w/a/sub") == "/w/a/sub"
    assert path_spelling.narrowed_folder("/w/a", "/w/b") == "/w/a"
    assert path_spelling.narrowed_folder("", "/w/a") == ""


def test_an_unknown_folder_takes_the_strictest_mode_of_any_project_the_rules_name(monkeypatch, tmp_path):
    shop = tmp_path / "shop"
    shop.mkdir()
    settings = Settings((Rule("open-apps", Mode.ALLOW, Scope(agent="claude-code")),
                         Rule("open-apps", Mode.BLOCK, Scope(agent="claude-code", project=str(shop)))))
    monkeypatch.setattr(permissions, "current", lambda: settings)
    assert permissions.broker_decision("open-apps", "claude-code", "s1", str(tmp_path), "open -a X f") == permissions.ALLOWED
    assert permissions.broker_decision("open-apps", "claude-code", "s1", "", "open -a X f") == permissions.REFUSED
