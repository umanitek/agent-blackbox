"""When the threat graph cannot answer, Blackbox SAYS so: one high finding per episode, never a
flood (``dashboard/sync_meter/lookup_alarm``, called by the dashboard's background look).

Linux round L8 (BB-LINUX-PENDING-7227a5): with the graph store stopped or stalled a graph-listed
package installed and nothing said so — no finding, no notice ("DKG node unreachable" in status
only). What Blackbox does in that case (lets the action through) is an open owner decision and
is NOT tested here; only that it is never silent.
"""

from __future__ import annotations

import pytest

from plugins.blackbox import audit
from plugins.blackbox.dashboard import sync_meter
from plugins.blackbox.dashboard.agent_hooks_routes import _Sweeper
from plugins.blackbox.notify import wording
from plugins.blackbox.ruleset.live.health import DEGRADED, OK, LookupState

alarm = sync_meter.lookup_alarm


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    (tmp_path / "bb").mkdir()
    return tmp_path


def _said() -> list[dict]:
    return [row for row in audit.read_findings(limit=50) if row.get("identifier") == alarm.UNAVAILABLE_ID]


def test_a_store_that_cannot_answer_is_one_high_finding_per_episode(home):
    down = LookupState(DEGRADED, "connection refused", 1000.0, 3, 1010.0)
    assert alarm.check(down, now=2000.0) is True
    [found] = _said()
    assert found["severity"] == "high" and "not being checked" in found["title"]
    assert alarm.check(LookupState(DEGRADED, "connection refused", 1000.0, 9, 1500.0), now=2100.0) is False   # same episode
    assert alarm.check(LookupState(DEGRADED, "timed out", 2050.0, 1, 2050.0), now=2300.0) is False            # flapping: rate-limited
    assert alarm.check(LookupState(DEGRADED, "timed out", 9000.0, 1, 9000.0), now=2000.0 + alarm.MIN_INTERVAL_SECONDS + 1) is True
    assert len(_said()) == 2
    assert alarm.check(LookupState(OK, "", 9100.0, 0, 9100.0), now=99999.0) is False


def test_an_outage_that_ended_before_the_dashboard_looked_is_still_said_once(home, tmp_path):
    """On bb-l7-u24 (L-W5 proof run) the store was OOM-killed and back while the dashboard was stopped:
    the recorded state read "ok" again by the time the dashboard looked, and nothing was said."""
    from plugins.blackbox.ruleset.live.health import LookupHealth
    health = LookupHealth(tmp_path / "lookups.json")
    health.record(False, "store did not answer", now=5000.0)
    health.record(False, "store did not answer", now=5030.0)
    health.record(True, now=5200.0)                                     # back before anyone looked
    state = LookupHealth(tmp_path / "lookups.json").read()               # another process reads the file
    assert not state.degraded and (state.ended_since, state.ended_until) == (5000.0, 5200.0)
    assert alarm.check(state, now=6000.0) is True
    assert "From " in _said()[0]["evidence"] and alarm.check(state, now=99999.0) is False


def _told() -> list[str]:
    """What the notifier says of the rows the audit really kept."""
    return [notice.detail for row in audit.read_findings(limit=50) if (notice := wording.finding(row))]


def test_a_gap_that_ends_by_itself_is_on_record_and_not_told_and_never_holds_back_a_real_outage(home):
    """The store reopens to clear its log and answers nothing for up to a minute, at most hourly: a HIGH notification each
    time would teach the person to ignore the one that matters."""
    assert alarm.check(LookupState(DEGRADED, "timed out", 5000.0, 1, 5000.0), now=5060.0) is False            # still on, still young
    over = LookupState(OK, "", 5060.0, 0, 5060.0, ended_since=5000.0, ended_until=5060.0, ended_reason="timed out")
    assert alarm.check(over, now=5065.0) is True and alarm.check(over, now=99999.0) is False
    [row] = audit.read_findings(limit=50)
    assert row["identifier"] == alarm.SHORT_GAP_ID and "timed out" in row["evidence"] and _told() == []
    down = LookupState(DEGRADED, "timed out", 5300.0, 1, 5300.0)
    assert alarm.check(down, now=5300.0 + alarm.SHORT_GAP_SECONDS - 1) is False
    assert alarm.check(down, now=5300.0 + alarm.SHORT_GAP_SECONDS) is True and alarm.check(down, now=9e4) is False
    assert len(_said()) == 1 and len(_told()) == 1


MINUTE = 60.0


def _gap(at: float, seconds: float = 30.0) -> bool:
    """A gap that began at *at* and ended by itself; whether the look right after it recorded a finding."""
    end = at + seconds
    return alarm.check(LookupState(OK, "", end, 0, end, ended_since=at, ended_until=end, ended_reason="timed out"), now=end + 5)


def test_a_second_short_gap_within_45_minutes_is_told_as_a_graph_that_keeps_stopping(home):
    """A store that crashes again and again, back within a minute each time, must not go silent."""
    start = 1_000_000.0
    assert _gap(start) is True and _told() == []
    assert _gap(start + 40 * MINUTE) is True
    [body] = [wording.finding(row).body for row in audit.read_findings(limit=50) if row["identifier"] == alarm.KEEPS_STOPPING_ID]
    assert "threat graph keeps stopping" in body and len(_told()) == 1


def test_gaps_that_go_on_are_told_every_30_minutes_and_one_held_back_still_counts(home):
    start = 1_000_000.0
    said = [_gap(start + minutes * MINUTE) for minutes in (0, 10, 35, 65)]   # 65 is 55 after the last one TOLD, 30 after the last gap
    assert said == [True, True, False, True] and len(_told()) == 2


def test_an_outage_the_limit_held_back_is_told_later_though_a_short_gap_came_after_it(home):
    """10 minutes down at minute 5 (told at 8), 5 minutes down at 18 (held back), 60 s at 26: told again at 38."""
    start, looks = 1_000_000.0, []
    downs = [(5, 15), (18, 23), (26, 27)]
    for tenth in range(600):
        minute = tenth / 10
        begun = [down for down in downs if down[0] <= minute]
        if not begun:
            continue
        since, until = (start + at * MINUTE for at in begun[-1])
        now = start + minute * MINUTE
        state = LookupState(DEGRADED, "timed out", since, 1, now) if now < until else \
            LookupState(OK, "", until, 0, now, ended_since=since, ended_until=until, ended_reason="timed out")
        if alarm.check(state, now=now):
            looks.append(minute)
    assert looks == [8.0, 38.0] and len(_told()) == 2


def test_short_gaps_an_hour_apart_stay_silent(home):
    start = 1_000_000.0
    assert [_gap(start + hour * 60 * MINUTE, seconds=60.0) for hour in range(4)] == [True] * 4
    assert _told() == [] and len(audit.read_findings(limit=50)) == 4


def test_verified_assets_not_believed_are_said_at_once(home):
    assert alarm.check(LookupState(DEGRADED, "1 changed", 6000.0, 1, 6000.0, store_answers=True), now=6001.0) is True


def test_the_dashboards_background_look_raises_it(home, monkeypatch):
    seen = []
    monkeypatch.setattr(alarm, "check", lambda *a, **k: seen.append(1) or False)
    from plugins.blackbox import agent_hooks
    for name in ("present", "keep_hooks", "sweep"):
        monkeypatch.setattr(agent_hooks, name, lambda *a, **k: frozenset())
    monkeypatch.setattr(agent_hooks.tracking, "observe_now", lambda: None)
    _Sweeper().step()
    assert seen
