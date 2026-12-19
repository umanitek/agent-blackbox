"""One hook answer reads the config once and never searches for the C library again.

BB-PENDING-24d0ec (the hook latency release blocker; LOOP-004 cycle 16): at 40 hook calls in flight
every answer queues on the interpreter lock behind the others, so what ONE answer costs is what the
agent waits for. Profiled on macOS: the answer read Hermes' config twice (the guard's own read sat
outside its one-read block) and ``ctypes.util.find_library("c")``, a disk search, ran about five
times while the hook's ancestry was read. Contracts: one config read per answer; the C library is
looked up once however many answers are given.
"""

from __future__ import annotations

import ctypes.util
import sys

import pytest

from plugins.blackbox import agent_hooks
from plugins.blackbox.agent_hooks import observe, tracking
from plugins.blackbox.agent_hooks.protect import runner
from plugins.blackbox.kernel.config_values import saved_entry


@pytest.fixture(autouse=True)
def _quiet(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    (tmp_path / ".hermes" / "blackbox").mkdir(parents=True)
    monkeypatch.setattr(observe.platform, "process_table", lambda: "")
    monkeypatch.setattr(tracking, "track", lambda *args, **more: None)


def _event(number: int) -> dict:
    return runner.summary("claude-code", "pre_tool", {"session_id": "s1", "cwd": "/w/app", "tool_name": "Bash",
                                                      "tool_input": {"command": f"echo {number}"}, "tool_use_id": f"c{number}"})


def test_one_answer_reads_the_config_once(monkeypatch):
    agent_hooks.answer_event(_event(0))   # warm: the first answer's imports are not what is counted
    reads: list[int] = []
    real = saved_entry._hermes_config
    monkeypatch.setattr(saved_entry, "_hermes_config", lambda *a, **k: reads.append(1) or real(*a, **k))
    agent_hooks.answer_event(_event(1))
    assert len(reads) == 1, f"one hook answer read the config {len(reads)} times"


@pytest.mark.skipif(sys.platform != "darwin", reason="the macOS process reader loads the C library")
def test_the_c_library_is_looked_up_once_however_many_answers(monkeypatch):
    agent_hooks.answer_event(_event(0))
    searched: list[str] = []
    real = ctypes.util.find_library
    monkeypatch.setattr(ctypes.util, "find_library", lambda name: searched.append(name) or real(name))
    for number in range(1, 6):
        agent_hooks.answer_event(_event(number))
    assert searched == [], f"five answers searched for the C library {len(searched)} times"
