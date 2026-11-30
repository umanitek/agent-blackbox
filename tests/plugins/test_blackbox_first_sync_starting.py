"""A fresh install's first seconds read as setting up, never "UNPROTECTED … run a command" (FIX-0584).

For about 30 s after "Blackbox is ready" the health line said "UNPROTECTED: the threat ruleset is
empty — run `blackbox sync --wait`", then "Setting up: … loading for the first time". Before the
first sync shows numbers the meter can only say "counting" or "unavailable", and the watch read
that as "no sync". It now reads as starting, for a bounded time; a sync that never shows up is
still the alarm.
"""

from __future__ import annotations

from types import SimpleNamespace

from plugins.blackbox.dashboard.sync_meter.progress import STALL_SECONDS, SyncProgressWatch
from plugins.blackbox.kernel import health


def _meter(state: str) -> SimpleNamespace:
    return SimpleNamespace(state=state, graph_assets=None, downloaded_assets=None, compiled_assets=None)


def _empty_ruleset_line(first_sync: str) -> health.HealthItem:
    inputs = health.HealthInputs(node_reachable=True, ruleset_age_s=10.0, sync_interval_s=3600.0, rule_count=0,
                                 node_installed=True, first_sync=first_sync)
    return next(item for item in health.operator_health(inputs)
                if item.message.startswith("Setting up") or "threat ruleset is empty" in item.message)


def test_the_first_seconds_before_the_sync_shows_numbers_read_as_setting_up():
    now = [1000.0]
    watch = SyncProgressWatch(clock=lambda: now[0])
    for state in ("unavailable", "counting"):
        watch.observe(_meter(state))
        item = _empty_ruleset_line(watch.first_sync())
        assert item.message.startswith("Setting up") and "`" not in item.what_to_do


def test_a_sync_that_never_shows_up_is_still_the_alarm():
    now = [1000.0]
    watch = SyncProgressWatch(clock=lambda: now[0])
    watch.observe(_meter("counting"))
    now[0] += STALL_SECONDS
    watch.observe(_meter("counting"))
    assert _empty_ruleset_line(watch.first_sync()).message == "UNPROTECTED: the threat ruleset is empty"
