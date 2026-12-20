"""A verified graph that stops receiving updates is shown as something to act on, never as INFO.

LOOP-004 N10 (mission point 7; LOOP-002 cycle 29, G29.1, freeze: updates withheld). A node whose
graph is held back from updates (by the network, a peer, or a curator outage) keeps enforcing the
rules it has but stops learning new threats. Its only sign, the newest curator statement getting
old, was an INFO item reading "nothing to do", which no surface shows in red (``health.red``).
The same silence is either quiet curators or a freeze, and this node cannot tell which: the person
is told both and asked to act (the TUF "freeze attack" model; CWE-353 / CWE-494 family).
"""

from __future__ import annotations

from datetime import timedelta

from _clock import utc_today
from plugins.blackbox.kernel import health


def _inputs(**over):
    base = dict(node_reachable=True, ruleset_age_s=60.0, sync_interval_s=300.0, rule_count=10,
                community_configured=True, curator_trusted=True, today=utc_today().isoformat(), my_version="1.1.0")
    base.update(over)
    return health.HealthInputs(**base)


def _day(days_ago: int) -> str:
    return (utc_today() - timedelta(days=days_ago)).isoformat()


def _silence(items, day: str):
    """The items about the graph's newest statement day (whatever their wording)."""
    return [item for item in items if day in item.message]


def test_a_graph_with_no_new_statement_past_the_limit_is_shown_as_a_warning():
    day = _day(health.CURATOR_SILENCE_DAYS + 6)
    items = _silence(health.operator_health(_inputs(curators_last_day=day)), day)
    assert len(items) == 1 and health.red(items[0]) and items[0].klass is health.HealthClass.ACTION
    assert day in items[0].message and "withheld" in items[0].message


def test_a_recent_statement_says_nothing():
    day = _day(health.CURATOR_SILENCE_DAYS - 1)
    assert _silence(health.operator_health(_inputs(curators_last_day=day)), day) == []
