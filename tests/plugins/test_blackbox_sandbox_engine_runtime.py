"""Blackbox's own runtime is never listed as one of the person's agents (FIX-0580).

On a machine whose only Hermes was the engine's runtime (a caller ships the engine and runs it
through its stable link), the sandbox's agent list showed "Hermes agent — sandboxed" next to
Claude Code. Only agents the person installed are theirs.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.kernel import agent_hosts, engine_link
from plugins.blackbox.shields.contract import ShieldMode
from plugins.blackbox.shields.files.sandbox import defaults, platform as sandbox_platform
from plugins.blackbox.shields.files.sandbox.status import offer, status as sandbox_status


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    monkeypatch.delenv(engine_link.ENV, raising=False)
    return tmp_path


def _listed(mode: ShieldMode) -> list[str]:
    return [agent["id"] for agent in sandbox_status(mode)["agents"]]


def test_hermes_run_only_as_the_engines_runtime_is_not_the_persons_agent(home, monkeypatch):
    (home / "engine").mkdir()
    monkeypatch.setenv(engine_link.ENV, str(home / "engine"))
    assert engine_link.is_engine_runtime()
    assert agent_hosts.HERMES_ID not in defaults.detected(home)
    assert agent_hosts.HERMES_ID not in _listed(ShieldMode(enabled=True))


def test_a_hermes_the_person_runs_is_still_listed(home):
    assert not engine_link.is_engine_runtime()
    assert agent_hosts.HERMES_ID in defaults.detected(home)
    assert agent_hosts.HERMES_ID in _listed(ShieldMode(enabled=True))


def test_the_picker_does_not_offer_the_engines_runtime_as_installed(home, monkeypatch):
    """FIX-0596: the settings picker still read "Hermes agent — supported" with no Hermes of the person's."""
    monkeypatch.setattr(sandbox_platform, "unavailable", lambda: None)   # an OS that can sandbox agents
    assert offer(agent_hosts.HERMES_ID)[0] == "supported"            # a Hermes the person runs
    (home / "engine").mkdir()
    monkeypatch.setenv(engine_link.ENV, str(home / "engine"))
    assert offer(agent_hosts.HERMES_ID)[0] == "not installed"
