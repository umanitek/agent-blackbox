"""A ruleset that says it was compiled in the future is due for a refresh now, not never.

Security finding (LOOP-002 cycle 58, map N8 depth 2: graph sync and ruleset integrity; the compiled
ruleset cache on disk). The engine loads its compiled ruleset from ``$BLACKBOX_HOME/ruleset.json``
(``ruleset/disk_cache``) with no integrity check, and schedules the next refresh with
``Ruleset.refresh_due``: ``synced_at + interval`` (or an earlier ``refresh_due_at``). A cache whose
``synced_at`` is far in the future, with no ``refresh_due_at``, is never due: the hooks and the
dashboard worker never start a refresh. So one write to that file (a program outside the sandbox,
or a hooks-only agent past self-protection) freezes whatever rules the cache holds, emptied or with
extra suppressions, until the person runs a sync by hand. The memory cache even reloads the file on
its next mtime change, without a restart. A clock that cannot be in the future is the cheap guard
(LES-159: an unknown or impossible value takes the protective branch).

Contract: a generation compiled "in the future" is due for refresh no later than now plus one
interval; a normal generation keeps its schedule (control). Red on fcc7e81d31.
"""

from __future__ import annotations

import time

import pytest

from plugins.blackbox.ruleset import Ruleset

INTERVAL = 3600.0


def test_a_generation_from_now_keeps_its_schedule():
    now = time.time()
    rules = Ruleset(synced_at=now)
    assert abs(rules.refresh_due(INTERVAL) - (now + INTERVAL)) < 5


def test_a_generation_that_claims_a_future_compile_time_is_due_soon():
    rules = Ruleset(synced_at=time.time() + 10 * 365 * 86400)   # ten years ahead: an impossible compile time
    assert rules.refresh_due(INTERVAL) <= time.time() + INTERVAL, \
        "a ruleset dated in the future is never refreshed: whatever it holds is frozen"


# ------------------------------------------------ the fix: an impossible compile time is due now, said once

def test_a_small_clock_skew_keeps_the_schedule():
    from plugins.blackbox.ruleset import compiler
    ahead = time.time() + compiler.CLOCK_SKEW_SECONDS / 2
    assert Ruleset(synced_at=ahead).refresh_due(INTERVAL) >= ahead + INTERVAL - 1


def test_a_future_compile_time_is_due_now_even_with_its_own_later_schedule(caplog):
    future = time.time() + 86400
    rules = Ruleset(synced_at=future, refresh_due_at=future + 60)
    with caplog.at_level("WARNING"):
        assert rules.refresh_due(INTERVAL) <= time.time()
        rules.refresh_due(INTERVAL)
    assert sum("impossible compile time" in record.getMessage() for record in caplog.records) == 1


def test_the_hooks_scheduler_starts_a_refresh_for_a_future_dated_cache(monkeypatch, tmp_path):
    """refresh_cycle.get, the hooks' and dashboard's scheduler, spawns a refresh for it at once."""
    from plugins.blackbox.kernel.config import BlackboxConfig
    from plugins.blackbox.ruleset import refresh_cycle
    started = []
    monkeypatch.setattr(refresh_cycle, "_current_or_empty", lambda _config: Ruleset(synced_at=time.time() + 10 ** 8))
    monkeypatch.setattr(refresh_cycle, "_background_refresh", lambda config: started.append(config))
    monkeypatch.setattr(refresh_cycle, "_refreshing", False)
    refresh_cycle.get(BlackboxConfig(sync_interval=INTERVAL))
    from tests.waiting import wait_until
    wait_until(lambda: started, what="a refresh started")
    monkeypatch.setattr(refresh_cycle, "_refreshing", False)


# ------------------------------------------------ review of cfa9fb5277: a compile time that is not a number

@pytest.mark.parametrize("written", ["NaN", "Infinity", "-Infinity"])
def test_a_cache_whose_compile_time_is_not_a_number_is_due_now(written, monkeypatch, tmp_path, caplog):
    """Read back from the cache as written (JSON allows NaN and Infinity): ``now > NaN`` is never true."""
    import json
    from plugins.blackbox.ruleset import disk_cache
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path))
    path = disk_cache._cache_path()
    disk_cache._write_cache(Ruleset(synced_at=time.time()))
    text = path.read_text(encoding="utf-8")
    data = json.loads(text)
    data["synced_at"] = "@@"
    path.write_text(json.dumps(data).replace('"@@"', written), encoding="utf-8")
    rules = disk_cache._read_cache()
    assert rules is not None
    with caplog.at_level("WARNING"):
        assert rules.refresh_due(INTERVAL) <= time.time()
        rules.refresh_due(INTERVAL)
    assert sum("impossible compile time" in record.getMessage() for record in caplog.records) <= 1
