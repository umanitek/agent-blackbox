"""A v1 route reads only finite numbers from its query (the review of the v1 routes, finding A).

``float("nan")`` and ``float("inf")`` parse. ``wait=nan`` on ``GET /api/v1/agents/instances`` — a route open to agents —
reached the tracker's long-poll as NaN: its deadline never passes, so a dashboard thread spun until the live view
moved, and with a cursor past the current one it never did. ``limit=nan`` / ``inf`` raised from ``int()``, a 500. The
old route guards the same case (``test_blackbox_agent_instances_numbers.py``, review 2026-11-26).

Contracts:

* ``agents.instances`` and ``agents.instance_actions`` refuse a non-finite ``limit`` / ``wait`` / ``since`` /
  ``until`` with 400 ``invalid_request`` in the v1 envelope, naming the field, and never wait;
* ``engine.instances.live`` never waits on a non-finite time, whoever calls it.
"""

from __future__ import annotations

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1

NON_FINITE = ("nan", "NaN", "inf", "-inf", "1e999")


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


@pytest.fixture()
def waits(monkeypatch):
    """Every wait the tracker is asked for (never a real one)."""
    tracking = load_blackbox("agent_hooks.tracking")
    seen: list[tuple[int, float]] = []
    monkeypatch.setattr(tracking, "wait", lambda cursor, seconds: seen.append((cursor, seconds)) or cursor)
    monkeypatch.setattr(tracking, "live", lambda: {"products": [], "cursor": "1"})
    return seen


def _owner_get(v1, path):
    as_plain_program(v1)
    return v1.client.get(path, headers={"X-Blackbox-Token": v1.bearer})


@pytest.mark.parametrize("text", NON_FINITE)
@pytest.mark.parametrize("name", ("wait", "limit", "since", "until"))
def test_the_instances_route_refuses_a_number_that_is_not_finite(v1, waits, name, text):
    answer = _owner_get(v1, f"/api/v1/agents/instances?cursor=999999&{name}={text}")
    assert answer.status_code == 400
    error = answer.json()["error"]
    assert (error["code"], error["param"]) == ("invalid_request", name)
    assert waits == []


@pytest.mark.parametrize("text", NON_FINITE)
def test_the_timeline_route_refuses_a_limit_that_is_not_finite(v1, text):
    answer = _owner_get(v1, f"/api/v1/agents/instances/claude-code:aaaaaaaaaaaaaaaa/actions?limit={text}")
    assert answer.status_code == 400
    assert (answer.json()["error"]["code"], answer.json()["error"]["param"]) == ("invalid_request", "limit")


def test_a_finite_wait_still_waits_at_most_the_long_poll_bound(v1, waits):
    assert _owner_get(v1, "/api/v1/agents/instances?cursor=7&wait=90").status_code == 200
    assert waits == [(7, 25.0)]


@pytest.mark.parametrize("wait", (float("nan"), float("inf"), float("-inf")))
def test_the_engine_never_waits_on_a_time_that_is_not_finite(waits, wait):
    instances = load_blackbox("engine.instances")
    assert instances.live(cursor="5", wait=wait) == ((), "1")
    assert waits == []
