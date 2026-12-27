"""``blackbox setup`` tells the installer what the agent home held of the person's (FIX-PENDING-8460a7).

A rolled-back install still reported nothing left behind while the agent home it created stayed
on disk with SOUL.md, two log files, the engine-link record and empty folders: the installer took
its before-list after the caller's Hermes had laid out its start-up skeleton and setup had
recorded its engine link. Setup now answers from before it writes anything.
"""

from __future__ import annotations

from argparse import Namespace
from types import SimpleNamespace

import pytest

from plugins.blackbox import setup
from plugins.blackbox.setup import agent_home


def _skeleton(home):
    for folder in agent_home.START_FOLDERS:
        (home / folder).mkdir(parents=True, exist_ok=True)
    (home / "logs" / "curator").mkdir()
    (home / "logs" / "agent.log").write_text("started\n", encoding="utf-8")
    from hermes_cli.default_soul import DEFAULT_SOUL_MD
    (home / "SOUL.md").write_text(DEFAULT_SOUL_MD, encoding="utf-8")


@pytest.fixture
def run_setup(tmp_path, monkeypatch):
    """`blackbox setup` with the installer replaced by a recorder of the environment it is handed."""
    home = tmp_path / "agent-home"
    home.mkdir()
    link = tmp_path / "engine"
    link.mkdir()
    monkeypatch.setenv("HERMES_HOME", str(home))
    monkeypatch.setenv("BLACKBOX_HOME", str(home / "blackbox"))
    monkeypatch.setenv("BLACKBOX_ENGINE_LINK", str(link))
    monkeypatch.setattr(setup, "_hermes_bin", lambda: "/x/hermes")
    monkeypatch.setattr(setup, "_environment_folder", lambda: "/x/venv")   # it starts Pythons; the installer is a stand-in here
    monkeypatch.setattr("plugins.blackbox.setup.sync_profile.configure", lambda args: None)
    handed = {}
    monkeypatch.setattr(setup.subprocess, "run",
                        lambda command, env, **kw: handed.update(env) or SimpleNamespace(returncode=1))

    def run():
        setup.cmd_setup(Namespace(store=None, setup_protect_new_agents=None))
        return handed[agent_home.BEFORE_ENV]
    return home, run


def test_a_home_holding_only_the_start_up_skeleton_is_handed_over_as_holding_nothing_of_the_persons(run_setup):
    home, run = run_setup
    _skeleton(home)
    assert run() == ""
    assert (home / "blackbox" / "engine-link").exists()          # written by setup, after the answer


@pytest.mark.parametrize("persons", ["config.yaml", "SOUL.md", "sessions/one.json"])
def test_a_home_with_anything_of_the_persons_keeps_every_entry(run_setup, persons):
    home, run = run_setup
    _skeleton(home)
    (home / persons).write_text("mine: true\n", encoding="utf-8")
    assert run().split("\n") == sorted(p.name for p in home.iterdir() if p.name != "blackbox")


def test_the_start_folders_are_the_ones_hermes_lays_out():
    from hermes_cli.config import _HERMES_HOME_SUBDIRS
    assert {folder.split("/")[0] for folder in _HERMES_HOME_SUBDIRS} == agent_home.START_FOLDERS
