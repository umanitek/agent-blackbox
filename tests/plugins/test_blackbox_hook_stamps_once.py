"""One hook judgement checks each recorded place stamp at most once (BB-151).

The guard's place readings are kept with the stamps of what they read (BB-147, no time window). Each
``guard_places.judging`` block opened a snapshot of its own, so one hook call re-stamped the ~185 entries of the
hooks' places once per block — about 10 blocks, ~2,000 ``lstat`` calls a judgement. With 40 hook calls in flight that
held the answers past the agents' wait (``test_blackbox_agent_hook_latency``), and an agent that stops waiting runs the
call. Now one judgement is one snapshot: ``guard.hooks._judge`` and ``agent_hooks``' ``events.judge`` open it.
"""

from __future__ import annotations

import sys

import pytest

from plugins.blackbox import agent_hooks
from plugins.blackbox.agent_hooks.protect import events, runner
from plugins.blackbox.kernel.persistence_places import real_places

#: The most stamps one judgement may take: the hooks' places once (~185 here) and the few the other readings hold.
MAX_STAMPS_PER_JUDGEMENT = 400


def _event(number: int) -> dict:
    return runner.summary("claude-code", "pre_tool", {"session_id": f"s{number}", "cwd": "/w/app", "tool_name": "Bash",
                                                      "tool_input": {"command": f"echo {number}"}, "tool_use_id": f"t{number}"})


def test_one_hook_judgement_takes_each_stamp_at_most_once(monkeypatch, tmp_path):
    monkeypatch.setattr(agent_hooks, "_home", lambda: tmp_path)
    events.judge(_event(0))   # warm: the readings are worked out once, as on a running dashboard
    taken = []
    real_stamp = real_places._stamp
    monkeypatch.setattr(real_places, "_stamp", lambda kind, path: taken.append((kind, path)) or real_stamp(kind, path))
    events.judge(_event(1))
    assert len(taken) <= MAX_STAMPS_PER_JUDGEMENT, f"{len(taken)} stamps for one judgement"
    assert len(taken) == len(set(taken)), "a stamp was taken twice in one judgement"


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS's automounted home map is macOS's")
def test_no_stamp_looks_a_name_up_in_the_automounted_home_map(monkeypatch, tmp_path):
    """The hook-switch places hold patterns like ``/*/.codex/config.toml``: walking them looked up ``/home/.codex`` and
    the like in macOS's automounted home map, about 25 ms each on automountd, again in every judgement."""
    monkeypatch.setattr(agent_hooks, "_home", lambda: tmp_path)
    events.judge(_event(10))
    taken = []
    real_stamp = real_places._stamp
    monkeypatch.setattr(real_places, "_stamp", lambda kind, path: taken.append(path) or real_stamp(kind, path))
    events.judge(_event(11))
    assert taken and not [path for path in taken if real_places.automounted(path)]
