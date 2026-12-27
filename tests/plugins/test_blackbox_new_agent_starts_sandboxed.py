"""An agent installed after Blackbox is put in the sandbox by the running dashboard, not only hooked (BB-363).

Contracts:
* the dashboard's agent sweep applies the sandbox default when it hooks what is new, while "Protect new agents automatically"
  is on, and never while it is off;
* what the person decides while the default is being applied stands: an agent they take out is not put back;
* the sandbox's files are written by one sync at a time, from the settings as they are once it is its turn.
"""

from __future__ import annotations

import threading
from types import SimpleNamespace

import pytest

from plugins.blackbox import agent_hooks
from plugins.blackbox.dashboard import agent_hooks_routes as routes, sync_meter
from plugins.blackbox.kernel import config as kernel_config, settings
from plugins.blackbox.shields.files import mode as files_mode, sandbox
from plugins.blackbox.shields.files.sandbox import defaults

#: How long a thread that must wait is given to show that it does not.
GRACE = 0.5


@pytest.fixture
def sweeper(monkeypatch):
    """The dashboard's look with every agent part standing in: ``(step, applied, state)``."""
    state = {"present": frozenset({"claude-code"}), "auto_attach": True}
    applied: list[frozenset[str]] = []
    monkeypatch.setattr(agent_hooks, "install_runner", lambda: None)
    monkeypatch.setattr(agent_hooks, "present", lambda: state["present"])
    monkeypatch.setattr(agent_hooks, "sweep", list)
    monkeypatch.setattr(agent_hooks, "keep_hooks", lambda: None)
    monkeypatch.setattr(agent_hooks.tracking, "observe_now", lambda: None)
    monkeypatch.setattr(agent_hooks.tracking, "new_profiles", lambda: False)
    monkeypatch.setattr(sync_meter.lookup_alarm, "check", lambda: None)
    monkeypatch.setattr(kernel_config, "load_blackbox_config", lambda *_: SimpleNamespace(auto_attach=state["auto_attach"]))
    monkeypatch.setattr(defaults, "apply", lambda: applied.append(state["present"]) or [])   # shields.sandbox_new_agents is the real one
    return routes._Sweeper().step, applied, state


def test_an_agent_installed_later_is_put_in_the_sandbox_at_the_next_look(sweeper):
    step, applied, state = sweeper
    step()
    step()
    assert applied == [frozenset({"claude-code"})]          # nothing new: not again
    state["present"] = frozenset({"claude-code", "cline"})
    step()
    assert applied[1:] == [state["present"]]


def test_with_automatic_protection_off_the_dashboard_puts_no_agent_in_the_sandbox(sweeper):
    step, applied, state = sweeper
    state["auto_attach"] = False
    step()
    assert applied == []


@pytest.fixture
def stored(monkeypatch, tmp_path):
    """File Shield on with two agents, in a real settings file."""
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    (tmp_path / "hermes").mkdir()
    monkeypatch.setattr(defaults.platform, "unavailable", lambda: None)
    monkeypatch.setattr(sandbox, "sync", lambda mode=None: {})
    assert _save(["claude-code", "gemini-cli"])["ok"]


def _save(agents: list[str]) -> dict:
    return settings.write_settings({"shields": {"file-shield": {"enabled": True, "sandboxed": agents}}}, validators=(files_mode.validate,))


def test_an_agent_taken_out_while_the_default_is_applied_stays_out(stored, monkeypatch):
    saves: list[threading.Thread] = []

    def detected(_home=None):   # between the default's read and its write, the person takes Gemini out
        saves.append(threading.Thread(target=_save, args=(["claude-code"],)))
        saves[0].start()
        saves[0].join(GRACE)    # done by now, or waiting for its turn
        return ("claude-code", "gemini-cli", "cline")
    monkeypatch.setattr(defaults, "detected", detected)
    defaults.apply("on")
    saves[0].join(10)
    now = files_mode.current().options
    assert "gemini-cli" not in now["sandboxed"] and "gemini-cli" in now["sandbox_declined"]


def test_the_sandboxs_files_are_written_by_one_sync_at_a_time(monkeypatch, tmp_path):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    monkeypatch.setattr(sandbox.platform, "unavailable", lambda: "a test: only the launchers' step")
    monkeypatch.setattr(sandbox, "status", lambda mode: {})
    for name in ("sync_shells", "profiles"):
        monkeypatch.setattr(sandbox, name, SimpleNamespace(clear=lambda: None) if name == "profiles" else lambda on: None)
    monkeypatch.setattr(sandbox.platform, "refresh_tools", lambda *_: None)
    inside, most, second = [], [], threading.Thread(target=sandbox.sync)

    def write(_commands):
        inside.append(1)
        most.append(len(inside))
        if len(most) == 1:
            second.start()
            second.join(GRACE)
        inside.pop()
    monkeypatch.setattr(sandbox, "_sync_launchers", write)
    sandbox.sync()
    second.join(10)
    assert most == [1, 1]
