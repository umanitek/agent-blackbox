"""``blackbox sync`` as the person runs it (``sync.background.person``, engine SDK I4, DEC-295).

Contracts:
- with an engine answering as the owner's, the sync is the engine's ``threats.sync`` job, followed until it ends:
  done → 0; failed → 2 with ``--require-rules`` (as installers read it), else 1; nothing is synced here;
- no engine (or not the owner's): the package entry syncs here, as before;
- the WORKER always syncs here and never asks the engine: ``--worker`` (the engine's own child), ``--rebuild-store``,
  ``--node-profile-only``, and any process whose ancestors include the engine's (an engine still running older
  code during an upgrade passes no flag; asking it back would wait on itself). Could not tell → here.
"""

from __future__ import annotations

import argparse

import pytest
from _blackbox_loader import load_blackbox

person = load_blackbox("sync.background.person")
sync = load_blackbox("sync")
sdk = load_blackbox("kernel.bundled_sdk").client()


def _args(**given):
    return argparse.Namespace(**{"worker": False, "rebuild_store": False, "node_profile_only": False, "wait": True,
                                 "timeout": 5, "require_rules": False, **given})


class _Owner(sdk.Client):
    scope = "owner"
    def __init__(self, states):
        self.states, self.asked = list(states), []
        self.threats, self.jobs = self, self

    running = True

    def sync(self):
        self.asked.append("sync")
        return sdk.models.Job(id="job_1", kind="threats.sync", state="running")

    def get(self, ident):
        self.asked.append(ident)
        return sdk.models.Job(id=ident, kind="threats.sync", state=self.states.pop(0))


@pytest.fixture()
def here(monkeypatch):
    ran = []
    monkeypatch.setattr(sync, "cmd_sync", lambda args: ran.append(args) or 7)
    monkeypatch.setattr(person, "_engine_is_an_ancestor", lambda: False)
    monkeypatch.setattr(person, "POLL_SECONDS", 0.0)
    return ran


@pytest.mark.parametrize(("states", "require", "code"), [(["running", "done"], False, 0), (["failed"], True, 2),
                                                          (["failed"], False, 1)])
def test_with_an_engine_the_sync_is_its_job(here, monkeypatch, states, require, code):
    owner = _Owner(states)
    monkeypatch.setattr(sdk, "connect", lambda **_: owner)
    assert person.person_sync(_args(require_rules=require)) == code and here == [] and owner.asked[0] == "sync"


def test_without_an_engine_it_syncs_here(here, monkeypatch):
    monkeypatch.setattr(sdk, "connect", lambda **_: type("Down", (), {"running": False, "why_not_running": "not running"})())
    assert person.person_sync(_args()) == 7 and len(here) == 1


@pytest.mark.parametrize("flag", ["worker", "rebuild_store", "node_profile_only"])
def test_the_worker_always_syncs_here(here, monkeypatch, flag):
    monkeypatch.setattr(sdk, "connect", lambda **_: pytest.fail("the worker asked the engine"))
    assert person.person_sync(_args(**{flag: True})) == 7


def test_a_child_of_the_engine_syncs_here_even_without_the_flag(here, monkeypatch):
    monkeypatch.setattr(person, "_engine_is_an_ancestor", lambda: True)
    monkeypatch.setattr(sdk, "connect", lambda **_: pytest.fail("the engine's child asked the engine"))
    assert person.person_sync(_args()) == 7


def test_the_ancestry_check_names_the_engines_pid(monkeypatch, tmp_path):
    import importlib
    import os
    discovery = importlib.import_module(sdk.__name__ + ".discovery")
    record = type("Record", (), {"pid": os.getppid()})()
    monkeypatch.setattr(discovery, "read_record", lambda home: record)
    assert person._engine_is_an_ancestor() is True
    record.pid = 1 if os.getppid() != 1 else 2
    assert person._engine_is_an_ancestor() is (record.pid == 1)   # launchd/init is every process's ancestor
    monkeypatch.setattr(discovery, "read_record", lambda home: (_ for _ in ()).throw(OSError("no record")))
    assert person._engine_is_an_ancestor() is True   # could not tell: sync here
