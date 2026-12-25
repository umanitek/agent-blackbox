"""The owner key's HIGH findings are merged per process per minute (the security review of the downgrade, a Low): a
host where every lookup fails, or an agent that sends its stolen key in a loop, must not flood the audit trail with
one row per request. Contracts: within a minute one row per (finding, process); the repeats in between are counted
on the next row written for it; another process, or the other finding, gets its own row.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.dashboard.v1_routes import scope


@pytest.fixture()
def rows(monkeypatch):
    written: list[dict] = []
    clock = {"now": 1000.0}
    monkeypatch.setattr(scope.audit, "record_for", lambda framework, **row: written.append({**row, "framework": framework}))
    monkeypatch.setattr(scope, "_clock", lambda: clock["now"], raising=False)
    monkeypatch.setattr(scope, "_last_written", {}, raising=False)
    return written, clock


def test_one_row_per_process_per_minute_with_its_repeats_counted(rows):
    written, clock = rows
    for _ in range(50):
        scope.record_unplaced(pid=4242)
    assert len(written) == 1
    clock["now"] += 61
    scope.record_unplaced(pid=4242)
    assert len(written) == 2 and written[1]["detail"].get("repeats") == 49


def test_another_process_and_the_other_finding_get_their_own_rows(rows):
    written, _ = rows
    scope.record_unplaced(pid=4242)
    scope.record_unplaced(pid=4243)
    scope.record_high(agent="claude-code", pid=4242)
    assert [row["event"] for row in written] == ["sdk.owner_key_unplaced", "sdk.owner_key_unplaced",
                                                  "sdk.owner_key_from_agent"]
