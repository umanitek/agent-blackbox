"""An agent instance's last fields on v1: what the agents screen reads of one session (a companion app's Agents screen
on the engine SDK, DEC-298).

The old answer is ``agent_hooks.instances.views._row`` (``GET /api/agent-instances/live``, ``/history``, ``/detail``):
the instance's agent process ``pid``, ``root`` (a program it started runs as root NOW — false once it ended), its hook
``events`` and ``waiting`` (idle, permission or attention while it waits for its person — "" once it ended). Contracts:

* the owner's instances carry ``pid``, ``root``, ``events`` and ``waiting`` as the old row does, live and ended;
* an agent reading its own instance gets ``pid`` 0: a process id is the owner's, as the working folder is;
* the owner's fields (``pid``, ``cwd``, ``profile``) are served only to a caller named the owner, never to one that is
  merely not an agent (review BB2: a read-only viewer has no agent either): the engine's reads fail closed.
"""

from __future__ import annotations

import os
import time

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1

A, B = "claude-code:aaaaaaaaaaaaaaaa", "claude-code:bbbbbbbbbbbbbbbb"


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _instances(v1):
    """Session A runs as THIS test process's parent (an ancestor: the agent's own instance), waits for a permission
    answer and has a program running as root; session B ended while it was waiting and running one."""
    instances = load_blackbox("agent_hooks.instances")
    model = load_blackbox("agent_hooks.instances.model")
    now = time.time()
    for key, pid, ended in ((A, os.getppid(), None), (B, 999_999_999, now)):
        instances.store.put(model.Instance(key=key, agent="claude-code", kind="session", started=now, last=now, pid=pid,
                                           folder="shop", events=7, waiting="permission", root=True, ended=ended,
                                           end_reason="quiet" if ended else ""), flush=True)


def _owner(v1, path):
    as_plain_program(v1)
    return v1.client.get(path, headers={"X-Blackbox-Token": v1.bearer}).json()


def test_the_owner_reads_the_pid_root_events_and_waiting_of_a_live_instance(v1):
    _instances(v1)
    # The one-instance read first: it serves the tracker's row as kept, as the old detail does. The live list re-measures
    # root from the processes running at the read (root_watch), so its root depends on this machine and is not asserted.
    one = _owner(v1, f"/api/v1/agents/instances/{A}")
    assert (one["pid"], one["root"], one["events"], one["waiting"]) == (os.getppid(), True, 7, "permission")
    [live] = [item for item in _owner(v1, "/api/v1/agents/instances")["items"] if item["id"] == A]
    assert (live["pid"], live["events"], live["waiting"], live["status"]) == (os.getppid(), 7, "permission", "waiting")
    assert isinstance(live["root"], bool)


def test_an_ended_instance_is_never_root_or_waiting_as_the_old_row_says(v1):
    _instances(v1)
    [ended] = _owner(v1, "/api/v1/agents/instances?state=ended")["items"]
    assert (ended["id"], ended["pid"], ended["root"], ended["events"], ended["waiting"]) == (B, 999_999_999, False, 7, "")


def test_an_agent_reading_its_own_instance_gets_no_pid(v1):
    _instances(v1)
    v1.caller["asker"] = v1.asker(pid=os.getpid(), program="/usr/bin/claude", signer="", agent="claude-code", read=True)
    [own] = v1.client.get("/api/v1/agents/instances").json()["items"]
    assert (own["id"], own["pid"], own["events"], own["waiting"]) == (A, 0, 7, "permission")


def test_an_instance_read_not_told_its_caller_is_the_owner_serves_no_owner_field(v1):
    """Review BB2: the owner's fields were keyed on "no agent asks", so any caller without an agent (a read-only
    viewer) got the pid. The engine's reads are told the owner explicitly, and default to not."""
    _instances(v1)
    instances = load_blackbox("engine.instances")
    live = [item for item in instances.live()[0] if item.id == A]
    ended, _cursor = instances.ended()
    one = instances.one(A)
    for record in (*live, *ended, one):
        assert (record.pid, record.cwd, record.profile) == (0, "", ""), record
    assert instances.one(A, owner=True).pid == os.getppid()
