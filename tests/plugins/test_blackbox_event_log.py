"""The engine's event log (``kernel.event_log``): what ``GET /api/v1/events`` reads — ordered, resumable, trimmed,
and never silently lossy (engine SDK design §5.4, P5 server side; LES-226, LES-167).

Contracts:
- events come back in order after a cursor ``<epoch>.<seq>``; ``"now"`` answers none and the head;
- a cursor whose place was trimmed, or whose epoch is gone (the log was lost), gets ONE ``gap`` event first —
  whatever kinds were asked;
- writers in several processes at once each get a unique, contiguous seq (one lock, one mechanism);
- an empty log keeps one epoch from read to read: a fresh engine's "now" cursor sent back gives no gap (the review);
- a finding the audit records is an event (``finding``, its id and the agent it belongs to);
- an event that can not be written never stops the recording of the finding itself.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]


@pytest.fixture()
def log(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    (tmp_path / "bb").mkdir()
    from plugins.blackbox.kernel import event_log
    return event_log


def test_events_come_back_in_order_after_a_cursor(log):
    first = log.emit("finding", "f-1", "one")
    log.emit("finding", "f-2", "two")
    log.emit("approval.waiting", "a-1", "held")
    page = log.after("")
    assert [event["ref"] for event in page.items] == ["f-1", "f-2", "a-1"]
    resumed = log.after(first["cursor"])
    assert [event["ref"] for event in resumed.items] == ["f-2", "a-1"] and resumed.next_cursor == page.next_cursor
    assert [event["ref"] for event in log.after("", kinds={"finding"}).items] == ["f-1", "f-2"]


def test_now_answers_nothing_and_the_head(log):
    log.emit("finding", "f-1")
    now = log.after("now")
    assert now.items == [] and now.next_cursor.endswith(".1")
    log.emit("finding", "f-2")
    assert [event["ref"] for event in log.after(now.next_cursor).items] == ["f-2"]


def test_an_empty_log_keeps_one_epoch_and_its_own_cursor_gives_no_gap(log):
    now = log.after("now")
    again = log.after(now.next_cursor)
    assert again.items == [] and again.next_cursor == now.next_cursor
    assert log.after("now").next_cursor == now.next_cursor
    event = log.emit("finding", "f-1")
    assert event["cursor"].split(".")[0] == now.next_cursor.split(".")[0]
    assert [row["ref"] for row in log.after(now.next_cursor).items] == ["f-1"]


def test_a_trimmed_place_gives_one_gap_first(log, monkeypatch):
    monkeypatch.setattr(log, "MAX_EVENTS", 3)
    monkeypatch.setattr(log, "TRIM_EVERY", 1)
    stale = log.emit("finding", "e1")["cursor"]
    for ref in ("e2", "e3", "e4", "e5"):
        log.emit("finding", ref)
    page = log.after(stale, kinds={"approval.done"})   # a gap comes whatever kinds were asked
    assert page.items[0]["kind"] == "gap" and page.items[0]["gap_from"] == stale
    assert [event["kind"] for event in page.items] == ["gap"]
    assert [event["ref"] for event in log.after(stale).items[1:]] == ["e3", "e4", "e5"]


def test_a_lost_log_starts_a_new_epoch_and_old_cursors_get_a_gap(log):
    old = log.emit("finding", "f-1")["cursor"]
    for path in (log.folder() / "head.json", log.folder() / "log.jsonl"):
        path.unlink()
    log.emit("finding", "r-1")
    page = log.after(old)
    assert page.items[0]["kind"] == "gap" and page.items[0]["gap_from"] == old
    assert [event["ref"] for event in page.items[1:]] == ["r-1"]
    assert page.next_cursor.split(".")[0] != old.split(".")[0]


def test_writers_in_several_processes_get_unique_contiguous_seqs(tmp_path):
    home = tmp_path / "bb"
    home.mkdir()
    code = (f"import sys; sys.path.insert(0, {str(REPO)!r})\n"
            "from plugins.blackbox.kernel import event_log\n"
            "for n in range(40): event_log.emit('finding', f'{sys.argv[1]}-{n}')\n")
    env = {"BLACKBOX_HOME": str(home), "PATH": "/usr/bin:/bin", "HOME": str(tmp_path)}
    workers = [subprocess.Popen([sys.executable, "-c", code, name], env=env) for name in ("a", "b", "c")]
    assert [worker.wait(timeout=120) for worker in workers] == [0, 0, 0]
    import os
    os.environ["BLACKBOX_HOME"] = str(home)
    try:
        from plugins.blackbox.kernel import event_log
        seqs = [int(event["cursor"].split(".")[1]) for event in event_log.after("", limit=1000).items]
    finally:
        del os.environ["BLACKBOX_HOME"]
    assert seqs == list(range(1, 121))


def test_a_finding_the_audit_records_is_an_event(log):
    from plugins.blackbox import audit
    audit.record_for("codex", event="tool_call", findings=[{"identifier": "f-9", "category": "dependency",
                                                            "severity": "high", "title": "a bad package"}])
    (event,) = log.after("").items
    assert (event["kind"], event["ref"], event["agent"]) == ("finding", "f-9", "codex")


def test_an_event_that_can_not_be_written_never_stops_the_finding(log, monkeypatch):
    from plugins.blackbox import audit

    def broken(*_args, **_kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(log, "_append", broken)
    audit.record_for("codex", event="tool_call", findings=[{"identifier": "f-10", "category": "dependency",
                                                            "severity": "high", "title": "kept"}])
    assert any(row.get("identifier") == "f-10" for row in audit.read_findings(limit=10))
