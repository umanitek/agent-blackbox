"""A parent walk that stops before the system's first process has NOT read the parents (the security review of the
owner-key downgrade, gap 1). The walk is bounded (``observe.MAX_ANCESTORS``: 12), so 13 nested ``bash -c`` put the
agent above where it looks; a stopped walk then counted as fully read and the process as placed with no agent.
Contracts: a chain whose topmost process is not a child of pid 1 (launchd, init) or 0 reads as UNREAD, for the
asker's own chain and for its responsible process's; one that reaches the top still reads. Real-machine proof of the
signals goes to the testers' VM rounds.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.agent_hooks import observe
from plugins.blackbox.agent_hooks.observe import asker as asker_mod


def _chain(start: int, depth: int, top_parent: int) -> dict[int, observe.Proc]:
    """*depth* processes, *start* first, each the child of the next; the last one's parent is *top_parent*."""
    pids = [start + n for n in range(depth)]
    parents = [*pids[1:], top_parent]
    return {pid: observe.Proc(pid, parent, 1.0, "bash -c next") for pid, parent in zip(pids, parents)}


@pytest.fixture()
def fake(monkeypatch):
    chains: dict[int, dict] = {}
    responsible: dict[int, int] = {}
    monkeypatch.setattr(observe, "ancestry", lambda pid: chains.get(pid, {}))
    monkeypatch.setattr(asker_mod.platform, "responsible_pid", lambda pid: responsible.get(pid, pid))
    monkeypatch.setattr(asker_mod.platform, "process_argv", lambda pid: ["bash"])
    monkeypatch.setattr(asker_mod.platform, "process_path", lambda pid: "/bin/bash")
    monkeypatch.setattr(asker_mod.platform, "process_cwd", lambda pid: "/")
    monkeypatch.setattr(asker_mod, "agent_scope_of", lambda pids: ("", True))
    monkeypatch.setattr(asker_mod, "signer_of", lambda pid: "")
    monkeypatch.setattr(asker_mod, "_create_time", lambda pid: 1.0)
    return chains, responsible


def test_a_walk_stopped_by_its_limit_has_not_read_the_parents(fake):
    chains, _ = fake
    chains[1000] = _chain(1000, observe.MAX_ANCESTORS, top_parent=4242)   # 13 deep: the 13th, an agent, unseen
    asker = asker_mod.process_asker(1000)
    assert not asker.read and not asker.placed


def test_a_walk_that_reaches_the_top_has_read_them(fake):
    chains, _ = fake
    chains[1000] = _chain(1000, 5, top_parent=1)
    asker = asker_mod.process_asker(1000)
    assert asker.read and asker.placed and asker.acting_agent == ""


def test_the_responsible_processs_walk_must_reach_the_top_too(fake):
    chains, responsible = fake
    chains[1000] = _chain(1000, 3, top_parent=1)
    chains[2000] = _chain(2000, observe.MAX_ANCESTORS, top_parent=4242)
    responsible[1000] = 2000
    assert not asker_mod.process_asker(1000).placed
