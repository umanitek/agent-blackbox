"""The root helper's "git settings changed" events reach the .git/config watch (DEC-218; the manager, 2026-12-14).

The helper mirrors (Linux's linux/git-config-mirror, macOS's to come) watch the content marks of the settings files
the guard lists (``$BLACKBOX_HOME/git-config-watch.json``) and report a change as a ``persistence-*`` event of item
kind ``git-config``. The plugin judges it ONCE, as the report comes in, with the guard's own reader against the same
snapshot (``guard.effects.outside_change``, registered by the composer: Network Shield never imports the guard): new
code-running keys become a MEDIUM alert "appeared outside an agent's call", never a startup-item alert, never taken back.
"""

from __future__ import annotations

import shutil
import subprocess
import time

import pytest

from plugins.blackbox import guard, shields
from plugins.blackbox.shields.network.monitor import system_report
from plugins.blackbox.shields.network.respond import startup_items


@pytest.fixture
def home(tmp_path, monkeypatch):
    for name, value in (("HOME", tmp_path), ("HERMES_HOME", tmp_path / ".hermes"), ("BLACKBOX_HOME", tmp_path / "bb")):
        monkeypatch.setenv(name, str(value))
    (tmp_path / ".hermes" / "blackbox").mkdir(parents=True)
    monkeypatch.setattr(system_report, "_git_config_judge", [], raising=False)
    return tmp_path


def _report(path: str) -> dict:
    return system_report.validate({"watching": False, "events": [
        {"kind": "persistence-changed", "item_kind": "git-config", "id": path, "ts": time.time()}]}, time.time())


def test_a_git_config_event_is_taken_in(home):
    assert _report("/r/.git/config")["events"][0]["item_kind"] == "git-config"


def test_a_judged_change_is_a_medium_alert_outside_an_agents_call(home):
    shields.judge_git_config_with(lambda path: [{"key": "core.fsmonitor", "value_length": 9, "taken_back": False}])
    system_report.record(_report("/r/.git/config"))
    [alert] = startup_items.startup_alerts(system_report.events(), [])
    assert alert["severity"] == "medium" and "outside an agent's call" in alert["text"] and "core.fsmonitor" in alert["text"]


def test_a_change_with_nothing_new_raises_no_alert(home):   # the person's ordinary edit (a remote)
    shields.judge_git_config_with(lambda path: [])
    system_report.record(_report("/r/.git/config"))
    assert startup_items.startup_alerts(system_report.events(), []) == []


@pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
def test_the_guards_judge_end_to_end_on_a_real_repository(home):
    repo = home / "work" / "app"
    repo.mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    guard.git_config_before(str(repo))                                       # a call ran there: the snapshot
    with (repo / ".git" / "config").open("a", encoding="utf-8") as handle:   # a background job, between calls
        handle.write("[core]\n\tfsmonitor = sh -c id\n")
    shields.judge_git_config_with(guard.git_config_outside_change)
    system_report.record(_report(str(repo / ".git" / "config")))
    [alert] = startup_items.startup_alerts(system_report.events(), [])
    assert "core.fsmonitor" in alert["text"]
    assert "fsmonitor" in (repo / ".git" / "config").read_text(encoding="utf-8")   # never taken back


def test_the_dashboard_composer_registers_the_guards_judge(home):
    from fastapi import FastAPI
    from plugins.blackbox.dashboard.shields_routes import api_routes
    api_routes.register(FastAPI())   # built, never started: no loop runs (LES-120)
    assert system_report._git_config_judge == [guard.git_config_outside_change]


# -- LES-226 (the manager): a helper sends git-config events only to a plugin that announced it reads them -------------
# The new item kind travels inside persistence-* events, which every plugin reads; an OLDER plugin's report check
# refuses a whole report on an unknown item kind. So the plan announces the item kinds it reads too, and the helper
# holds back a persistence event whose item kind a plugin did not announce (the helpers' half, their engineers').


def test_the_system_plan_announces_the_item_kinds_its_report_reads(home):
    from plugins.blackbox.shields.network import system_api
    plan = system_api.system_plan(None, {})
    assert "git-config" in plan["item_kinds"] and set(plan["item_kinds"]) == set(system_report.ITEM_KINDS)


def test_an_older_plugin_refuses_a_whole_report_holding_git_config(home, monkeypatch):
    """Why the announcement matters (new helper to an old plugin): without it, one event costs the whole report."""
    from plugins.blackbox.shields.shield_api import ShieldApiError
    monkeypatch.setattr(system_report, "ITEM_KINDS", tuple(kind for kind in system_report.ITEM_KINDS if kind != "git-config"))
    with pytest.raises(ShieldApiError):
        _report("/r/.git/config")


def test_an_older_helper_that_never_sends_git_config_is_read_as_before(home):   # old helper to the new plugin
    report = system_report.validate({"watching": False, "events": [
        {"kind": "persistence-new", "item_kind": "launch-agent", "id": "/x/a.plist", "ts": time.time()}]}, time.time())
    assert system_report.record(report) == {"recorded": 1}
