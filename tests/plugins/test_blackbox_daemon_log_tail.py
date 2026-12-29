"""The node's daemon.log is read line by line, never its tail as one text.

An open dashboard page asks how the sync is going every few seconds. The last 4 MB of the log were made one text each
time (8 MB with one character beyond Latin-1), and macOS keeps such blocks after they are freed: the dashboard grew
past 1 GB while a first download ran.
"""

from __future__ import annotations

import tracemalloc

import pytest

from plugins.blackbox.sync import progress

GRAPH = "0x37b1/graph"
#: More than one read may hold at once, far less than the tail it reads.
MOST_BYTES = 1_000_000
OTHER = "2026-12-28 21:13:57 [sync] another graph's window 1200 → 2400, nothing to do with this one\n"


def _durable(current: int) -> str:
    return (f'2026-12-28 21:14:00 Rootless durable progress for "{GRAPH}" → safe offset {current - 100}->{current} '
            f"of 1000 (raw {current + 50})\n")


def _passed(pending: int, head: int) -> str:
    return (f"2026-12-28 21:15:00 reconcile {GRAPH}: watermark 5 -> 9 (head={head}, pending={pending})\n"
            f'2026-12-28 21:15:01 VM reconcile pass timing for "{GRAPH}": total=12ms pending={pending}\n')


@pytest.fixture
def full_log(tmp_path):
    """A daemon.log longer than the tail that is read, its newest progress and reconcile pass at the end."""
    many = OTHER * (progress._DURABLE_TAIL_BYTES // len(OTHER.encode()) + 1000)
    (tmp_path / "daemon.log").write_text(_durable(900) + many + _durable(100) + _durable(400) + _passed(8, 700) + _passed(3, 812),
                                         encoding="utf-8")
    return str(tmp_path)


@pytest.mark.parametrize("read", [progress.read_durable_progress, progress.read_recovery_backlog])
def test_a_read_never_holds_the_log_tail_in_memory(full_log, read):
    read(full_log, GRAPH)   # what the first call sets up once is not the read's own
    tracemalloc.start()
    try:
        assert read(full_log, GRAPH)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < MOST_BYTES, f"one read held {peak:,} bytes at once"


def test_the_newest_lines_of_a_long_log_still_answer(full_log):
    found = progress.read_durable_progress(full_log, GRAPH)
    assert (found["safe_current_triples"], found["current_triples"], found["expected_triples"]) == (400, 450, 1000)
    assert progress.read_recovery_backlog(full_log, GRAPH) == progress.RecoveryBacklog(3, "2026-12-28 21:15:01", 812)
    assert progress.read_recovery_backlog(full_log, "another") is None
