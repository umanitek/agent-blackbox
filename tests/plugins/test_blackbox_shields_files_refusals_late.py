"""Sandbox refusals the helper kept while the dashboard was away, and what it could not keep
(``shields/files/refusals.py``, ``changes.py``, ``refusal_gaps.py``).

The helper stamps a refusal when it reads it and delivers it once the dashboard is back. Each such row is
recorded at the time it happened, refusals a minute or more apart are never taken for repeats because they
arrive together, and the agent is never named from a process number another process holds by now. Refusals
the helper dropped at its cap, and a time in which nothing was read, are recorded as that. Rows go through
the real audit log and its real reader. Red on 35074cc86e.
"""

from __future__ import annotations

import os
import time
from types import SimpleNamespace

import pytest

from plugins.blackbox import audit
from plugins.blackbox.shields.files import changes, mode as files_mode, refusal_gaps, refusals

HOUR = 3600
OWNER = SimpleNamespace(instance="codex:inst-1", agent="codex")


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    changes.reset()
    for state in (refusals._seen, refusals._held_said, refusals.held_back):
        state.clear()
    refusals._held_state["loaded"] = False
    return tmp_path


def _refusal(ts, **fields):
    return {"kind": "sandbox_refusal", "ts": int(ts), "program": "curl", "pid": 4242, "refused": "internet",
            "host": "93.184.216.34:443", **fields}


def _record(events, **options):
    return changes.record(events, files_mode.build(True, protected=("~/Vault",)), **options)


def test_refusals_kept_while_the_dashboard_was_away_are_each_recorded_when_they_happened():
    now = time.time()
    times = [int(now) - HOUR + minute * 120 for minute in range(4)]
    _record([_refusal(ts) for ts in times], now=now)
    rows = audit.read_findings()
    assert [row["ts"] for row in rows] == [float(ts) for ts in reversed(times)], "each one, at its own time, newest first"
    assert rows[-1]["time"] == time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(times[0]))


def test_a_retry_within_a_minute_is_still_a_repeat_when_it_arrives_late():
    now = time.time()
    start = int(now) - HOUR
    _record([_refusal(start), _refusal(start + 5), _refusal(start + 70)], now=now)
    assert [row["ts"] for row in audit.read_findings()] == [start + 70.0, float(start)]


def test_the_same_batch_delivered_twice_is_recorded_once():
    now = time.time()
    batch = [_refusal(int(now) - HOUR), _refusal(int(now) - HOUR + 300)]
    _record(batch, now=now)
    _record(batch, now=now + 2)
    assert len(audit.read_findings()) == 2


def test_a_protected_items_refusal_delivered_twice_is_recorded_once(home):
    now = time.time()
    (home / "Vault").mkdir()
    batch = [{"kind": "denied", "path": str(home / "Vault/a.txt"), "ts": int(now) - HOUR, "program": "cat", "pid": 7}]
    _record(batch, now=now)
    _record(batch, now=now + 2)
    assert len(audit.read_findings()) == 1


def test_a_clock_set_back_does_not_silence_a_live_refusal():
    now = time.time()
    _record([_refusal(now)], now=now)
    _record([_refusal(now - HOUR)], now=now - HOUR)
    assert len(audit.read_findings()) == 2


def test_a_protected_items_and_a_self_protection_refusal_keep_their_time_too(home):
    now = time.time()
    then = int(now) - HOUR
    hook = str(home / ".claude/settings.json")
    (home / "Vault").mkdir()
    _record([{"kind": "denied", "path": str(home / "Vault/a.txt"), "ts": then, "program": "cat", "pid": 7},
             {"kind": "denied", "path": hook, "ts": then + 1, "program": "cat", "pid": 7}], now=now, self_protected=(hook,))
    assert [row["ts"] for row in audit.read_findings()] == [then + 1.0, float(then)]


@pytest.mark.parametrize("kind", ["sandbox_refusal", "denied"])
def test_an_old_refusal_never_names_the_agent_that_holds_its_process_number_now(home, kind):
    """This test's own process started after the refusal, so it is not the process that was refused."""
    now = time.time()
    (home / "Vault").mkdir()
    event = _refusal(now - 30 * 24 * HOUR, kind=kind, pid=os.getpid(), path=str(home / "Vault/a.txt"), host="")
    _record([event], now=now, owner_of_pid=lambda _pid: OWNER)
    assert [row["session_id"] for row in audit.read_findings()] == [None]


def test_an_old_refusal_of_a_process_that_still_runs_names_its_agent():
    later = time.time() + HOUR   # this test's process ran at the refusal and still does
    _record([_refusal(later - 600, pid=os.getpid())], now=later, owner_of_pid=lambda _pid: OWNER)
    assert [row["session_id"] for row in audit.read_findings()] == [OWNER.instance]


def test_an_old_self_protection_refusal_is_not_given_to_the_only_agent_running_now(home):
    now, hook = time.time(), str(home / ".claude/settings.json")
    _record([{"kind": "denied", "path": hook, "ts": int(now) - HOUR, "program": "cat"}], now=now, self_protected=(hook,),
            sandboxed_agents=lambda: ["codex"])
    assert [row["agent"] for row in audit.read_findings()] == [""]


def test_dropped_refusals_are_recorded_with_their_kind_and_count():
    now = time.time()
    _record([{"kind": "sandbox_refusals_dropped", "ts": int(now) - 60, "refused": "internet", "count": 312}], now=now)
    (row,) = audit.read_findings()
    assert "312" in row["title"] and "internet" in row["title"] and row["event"] == refusal_gaps.EVENT


@pytest.mark.parametrize("agents", ["running", "unknown"])
def test_a_gap_with_an_agent_running_or_not_known_is_one_high_finding(agents):
    now = time.time()
    _record([{"kind": "sandbox_refusals_gap", "ts": int(now) - 10, "since": int(now) - 600, "agents": agents}], now=now)
    (row,) = audit.read_findings()
    assert (row["severity"], row["event"], row["decision"]) == ("high", refusal_gaps.EVENT, "flag")
    for at in (int(now) - 600, int(now) - 10):
        assert time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(at)) in row["evidence"]


def test_a_gap_with_no_agent_running_is_a_plain_history_line():
    now = time.time()
    _record([{"kind": "sandbox_refusals_gap", "ts": int(now) - 10, "since": int(now) - 600, "agents": "none"}], now=now)
    assert audit.read_findings() == []
    (line,) = [row for row in audit.read_audit() if row["event"] == refusal_gaps.EVENT]
    assert line["severity"] == "info" and line["detail"]["agents"] == "none"


@pytest.mark.parametrize("bad", [
    {"kind": "sandbox_refusals_gap", "ts": 100, "since": 200, "agents": "running"},
    {"kind": "sandbox_refusals_gap", "ts": 100, "since": "1", "agents": "running"},
    {"kind": "sandbox_refusals_gap", "ts": 100, "since": 50, "agents": ["running"]},
    {"kind": "sandbox_refusals_dropped", "ts": 100, "refused": "NOT A LABEL", "count": 1},
    {"kind": "sandbox_refusals_dropped", "ts": 100, "refused": "internet", "count": True}])
def test_a_malformed_one_is_dropped_counted_and_never_fails_the_batch(bad):
    before = refusals.dropped
    now = time.time()
    _record([bad, _refusal(now)], now=now)
    assert refusals.dropped == before + 1 and len(audit.read_findings()) == 1


def test_an_agent_word_this_plugin_does_not_know_reads_as_not_known():
    now = time.time()
    _record([{"kind": "sandbox_refusals_gap", "ts": int(now), "since": int(now) - 60, "agents": "paused"}], now=now)
    assert [row["severity"] for row in audit.read_findings()] == ["high"]


def test_neither_counts_as_a_refusal():
    now = time.time()
    before = audit.tamper_counts()
    _record([{"kind": "sandbox_refusals_gap", "ts": int(now), "since": int(now) - 60, "agents": "running"},
             {"kind": "sandbox_refusals_dropped", "ts": int(now), "refused": "self-protection", "count": 3}], now=now)
    assert audit.tamper_counts() == before and len(audit.read_findings()) == 2
