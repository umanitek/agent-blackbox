"""An OpenCode that has done nothing yet is not "running without Blackbox" (BB-358).

Linux live round, OpenCode 1.19.6 with working hooks: an idle ``opencode serve`` was a HIGH finding and two notices after
20 s. Blackbox's OpenCode plugin is asked at each tool call and has no session-start event, so silence proves nothing.
Contracts: quiet only while Blackbox's plugin is in place, was there before the process started, and nothing keeps this
run from loading it; every other silent run is still one HIGH finding, and so is another agent's.
"""

from __future__ import annotations

import os
import time

import pytest

from plugins.blackbox import agent_hooks, audit
from plugins.blackbox.agent_hooks import observe, tracking, unguarded
from plugins.blackbox.agent_hooks.instances import store
from plugins.blackbox.agent_hooks.protect import own_files
from plugins.blackbox.kernel.agent_hosts import BY_ID

OPENCODE = BY_ID["opencode"]
CALLS = {event: (["/bin/true", event], f"/bin/true {event}") for event in OPENCODE.events}


@pytest.fixture
def machine(monkeypatch, tmp_path):
    home = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(home))
    env: dict[str, str] = {}
    store.reset()
    unguarded._reported.clear()
    monkeypatch.setattr(observe.platform, "process_environment", lambda pid: "")
    monkeypatch.setattr(observe.platform, "process_variable", lambda pid, name: env.get(name, ""))
    monkeypatch.setattr(observe.platform, "process_ancestry", lambda pid, limit: None)
    monkeypatch.setattr(observe.platform, "process_cwd", lambda pid: str(home))
    monkeypatch.setattr(agent_hooks, "_home", lambda: home)

    def run(command: str = "opencode serve", **variables: str) -> list[str]:
        """The agents called unseen for *command*, started 60 s ago."""
        env.clear()
        env.update({"HOME": str(home), **variables})
        started = time.strftime("%a %b %d %H:%M:%S %Y", time.localtime(time.time() - 60))
        monkeypatch.setattr(observe.platform, "process_table", lambda: f"  601     1 {started}     {command}\n")
        tracking._seen.update(at=0.0, table={}, running=[], pids=frozenset(), new_profiles=False)
        return [row["agent"] for row in tracking.live()["unprotected"]]

    yield run, home
    store.reset()


def _install(home, minutes_ago: int = 10) -> None:
    own_files.install(OPENCODE, home, CALLS)
    then = time.time() - minutes_ago * 60
    for path in own_files.installed_commands(OPENCODE, home):
        os.utime(path, (then, then))


def _findings() -> list[dict]:
    return [row for row in audit.read_findings(limit=50) if row["identifier"] == unguarded.UNGUARDED_ID]


@pytest.mark.parametrize("command", ["opencode serve", "opencode", "opencode models"])
def test_an_opencode_that_did_nothing_yet_is_quiet(machine, command):
    run, home = machine
    _install(home)
    assert run(command) == [] and _findings() == []


def test_the_sweep_that_writes_the_same_plugin_again_changes_nothing(machine):
    """The sweep installs OpenCode's plugin on every pass: rewritten, it looked newer than every running OpenCode."""
    run, home = machine
    _install(home)
    own_files.install(OPENCODE, home, CALLS)
    assert run() == []


def test_a_run_that_can_not_have_loaded_the_plugin_is_still_reported(machine):
    run, home = machine
    assert run() == ["opencode"] and [row["severity"] for row in _findings()] == ["high"]   # no plugin at all
    _install(home, minutes_ago=0)
    assert run() == ["opencode"]                                       # put there after this OpenCode started
    _install(home)
    assert run("opencode --pure") == ["opencode"]                      # runs without plugins
    assert run(XDG_CONFIG_HOME=str(home / "elsewhere")) == ["opencode"]   # reads another config folder
    assert run(XDG_CONFIG_HOME=str(home / ".config")) == []
    (home / OPENCODE.config).unlink()
    assert run() == ["opencode"]                                       # one of its two files gone


@pytest.mark.parametrize("name, value", [("OPENCODE_PURE", "1"), ("OPENCODE_PURE", "TRUE"), ("OPENCODE_PURE", "yes"),
                                         ("OPENCODE_CONFIG_DIR", "/elsewhere"), ("HOME", "/elsewhere"), ("HOME", "")])
def test_a_variable_that_keeps_the_plugin_away_is_still_reported(machine, name, value):
    """``OPENCODE_PURE=1 opencode`` loads no plugin and shows nothing on the command line (what ``--pure`` itself sets).
    A ``HOME`` that reads as "" is an environment that could not be read: nothing is proven."""
    run, home = machine
    _install(home)
    assert run(**{name: value}) == ["opencode"]
    assert run(OPENCODE_PURE="0") == []


def test_an_agent_that_reports_its_start_is_still_reported_when_silent(machine):
    run, home = machine
    _install(home)
    assert run("claude -p 'read the notes'") == ["claude-code"]
