"""The person's Stop really stops: the hooks pass and record nothing, the Hermes guard checks
nothing, the sandbox launchers start programs as they are — and only a confirmed Stop does it
(``kernel.protection_stop``; FIX-0617, BB-006 part 1).

Before, a Stop only stopped the dashboard: the hooks judged locally (by design) and the sandbox
stayed on, while the Stop said it stopped checking the agents. The mark that switches everything
off is written only by the approval-gated ``POST /api/protection/stop``; a link in its place
does not count.
"""

from __future__ import annotations

import json
import os
import subprocess

import pytest

from plugins.blackbox import approvals
from plugins.blackbox.agent_hooks.protect import runner
from plugins.blackbox.agent_hooks.protect.judge_here import Verdict
from plugins.blackbox.guard import startup
from plugins.blackbox.kernel import protection_stop
from plugins.blackbox.kernel.health import operator_health
from plugins.blackbox.kernel.health.inputs import HealthInputs
from plugins.blackbox.shields.files.sandbox.platform import posix_scripts

INSTALL = {"session_id": "s1", "cwd": "/tmp", "hook_event_name": "PreToolUse", "tool_name": "Bash",
           "tool_input": {"command": "npm install easy-day-js@1.11.21"}, "tool_use_id": "c1"}
REFUSED = Verdict({"decision": "block", "message": "Blocked by Blackbox: listed package"})


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    (tmp_path / "bb").mkdir()
    return tmp_path / "bb"


def _hook(monkeypatch, capsys, home, judged: list) -> tuple[int, str]:
    monkeypatch.setattr(runner, "STOPPED_MARK", protection_stop.mark_path(home))
    monkeypatch.setattr(runner.sys, "stdin", type("In", (), {"buffer": type("B", (), {"read": lambda self, n: json.dumps(INSTALL).encode()})()})())
    monkeypatch.setattr(runner, "answer_in_time", lambda *a, **k: judged.append(a) or REFUSED)
    monkeypatch.setattr(runner, "keep", lambda *a, **k: judged.append(("recorded",)))
    code = runner.main(["runner.py", "claude-code", "pre_tool", "http://127.0.0.1:9"])
    return code, capsys.readouterr().out


def test_while_stopped_a_hook_call_passes_unjudged_and_unrecorded(home, monkeypatch, capsys):
    judged: list = []
    protection_stop.stop(home)
    code, out = _hook(monkeypatch, capsys, home, judged)
    assert code == 0 and "deny" not in out and judged == []
    protection_stop.start(home)
    code, out = _hook(monkeypatch, capsys, home, judged)
    assert "deny" in out and judged   # on again: judged and refused


def test_a_link_in_the_marks_place_does_not_stop_anything(home, monkeypatch, capsys):
    target = home.parent / "elsewhere.json"
    target.write_text("{}", encoding="utf-8")
    os.symlink(target, protection_stop.mark_path(home))
    judged: list = []
    _code, out = _hook(monkeypatch, capsys, home, judged)
    assert not protection_stop.stopped(home) and "deny" in out and judged


def test_the_sandbox_launcher_starts_the_program_as_it_is_while_stopped(home, tmp_path):
    real_bin = tmp_path / "real-bin"
    real_bin.mkdir()
    (real_bin / "agent").write_text("#!/bin/sh\necho REAL \"$@\"\n", encoding="utf-8")
    (real_bin / "agent").chmod(0o755)
    here, profile = tmp_path / "agent-bin", home / "agents.sb"
    here.mkdir()
    profile.write_text("(version 1)\n", encoding="utf-8")
    script = posix_scripts.launcher_script("agent", str(here), str(profile), "/bin/echo SANDBOXED", str(tmp_path / "tools"),
                                           posix_scripts.Suffixes(".sb", ".once.sb"), str(home / "sandbox" / "canary"))
    (here / "agent").write_text(script, encoding="utf-8")
    (here / "agent").chmod(0o755)

    def run() -> str:
        return subprocess.run([str(here / "agent"), "go"], capture_output=True, text=True, timeout=30, check=False,
                              env={"PATH": f"{here}:{real_bin}:/usr/bin:/bin", "HOME": str(tmp_path)}).stdout.strip()

    assert run().startswith("SANDBOXED")
    protection_stop.stop(home)
    assert run() == "REAL go"


def test_a_stop_waits_for_the_person_and_a_start_applies_at_once():
    route = "/api/protection/stop"
    assert approvals.gated(route)
    assert approvals.reasons(route, {"stopped": True}, approvals.Current()) != []
    assert approvals.reasons(route, {"stopped": False}, approvals.Current()) == []


def test_the_hermes_guard_checks_nothing_and_health_says_stopped(home, monkeypatch):
    protection_stop.stop(home)
    monkeypatch.setattr(startup, "START", None)   # the guard is never asked
    assert startup.pre_tool_call(tool_name="terminal", args={"command": "npm install easy-day-js@1.11.21"}) is None
    items = operator_health(HealthInputs(node_reachable=True, ruleset_age_s=0, sync_interval_s=3600, rule_count=10, protection_stopped=True))
    assert any(item.message == protection_stop.STOPPED_MESSAGE and item.klass.value == "security" for item in items)
