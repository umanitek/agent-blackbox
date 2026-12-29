"""An event is never dropped because another process holds the event log's lock (``kernel.event_log.waiting``).

Found by a flaky test (BB-PENDING-273d5e): a writer that waited 0.5 s for the lock gave up and dropped its event (119 of
120 in the log), and an app waiting for ``approval.done`` would have waited for good. Now the event is kept in a file of
its own, and the next writer or reader that has the lock puts it in the log.

Contracts:
- 120 processes writing at once lose nothing, number every event once, and each writer's events stay in its order;
- an event kept while the lock was held is given to the next reader, with no other event needed, and wakes a waiting one;
- it comes before anything its writer said later, once, also when a writer died before removing its file;
- a reader that can not get the lock either says nothing is new, and its cursor still leads to the event;
- a kept file that can not be read, or is damaged, holds nothing up and never makes a waiting reader spin;
- a kept file is read only as a small regular file, never through a link, and only a known kind reaches the log;
- one pass writes a bounded number of kept events, and a newer event never goes before those still waiting;
- an event that comes between a long poll's read and its wait ends the wait;
- an event that can not be kept either is counted and logged.
"""

from __future__ import annotations

import collections
import json
import logging
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
WRITERS, EVENTS_EACH = 120, 3

#: One process imports the log once, then forks the writers; they all start when the pipe they read closes.
STORM = """
import os, sys
sys.path.insert(0, sys.argv[1])
from plugins.blackbox.kernel import event_log
writers, each = int(sys.argv[2]), int(sys.argv[3])
gate, opener = os.pipe()
children = []
for writer in range(writers):
    child = os.fork()
    if child == 0:
        code = 1
        try:
            os.close(opener)
            os.read(gate, 1)
            for n in range(each):
                event_log.emit("finding", f"{writer}-{n}")
            code = 0
        finally:
            os._exit(code)
    children.append(child)
os.close(opener)
sys.exit(max(os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]) for child in children))
"""


@pytest.fixture()
def log(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    from plugins.blackbox.kernel import event_log
    monkeypatch.setattr(event_log, "LOCK_SECONDS", 0.01)
    return event_log


def _held(log):
    """The log's lock, held as another process holds it (a lock belongs to the open file, not to the process)."""
    from plugins.blackbox.kernel.bounded_files import file_lock
    return file_lock(log.folder() / "lock")


def _refs(page) -> list[str]:
    return [event["ref"] for event in page.items]


@pytest.mark.skipif(not hasattr(os, "fork"), reason="the writers are forked; test_blackbox_event_log starts processes on every OS")
@pytest.mark.parametrize("run", range(3))
def test_a_storm_of_writers_loses_nothing_and_keeps_each_writers_order(tmp_path, monkeypatch, run):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    env = {"BLACKBOX_HOME": str(tmp_path / "bb"), "PATH": "/usr/bin:/bin", "HOME": str(tmp_path)}
    done = subprocess.run([sys.executable, "-c", STORM, str(REPO), str(WRITERS), str(EVENTS_EACH)], env=env, timeout=240,
                          capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    from plugins.blackbox.kernel import event_log
    events = event_log.after("", limit=WRITERS * EVENTS_EACH * 2).items
    by_writer = collections.defaultdict(list)
    for event in events:
        writer, n = event["ref"].split("-")
        by_writer[int(writer)].append(int(n))
    assert by_writer == {writer: list(range(EVENTS_EACH)) for writer in range(WRITERS)}
    assert [int(event["cursor"].split(".")[1]) for event in events] == list(range(1, WRITERS * EVENTS_EACH + 1))


def test_an_event_kept_while_the_lock_was_held_reaches_the_next_reader_once(log):
    start = log.after("now").next_cursor
    with _held(log):
        assert log.emit("approval.done", "a-1", outcome="approved") is None
    page = log.after(start)
    assert _refs(page) == ["a-1"]
    assert _refs(log.after(start)) == ["a-1"] and _refs(log.after(page.next_cursor)) == []


def test_kept_events_come_before_what_the_writer_said_later(log):
    log.emit("finding", "f-1")
    with _held(log):
        for ref in ("f-2", "f-3"):
            log.emit("finding", ref)
    assert log.emit("finding", "f-4")["seq"] == 4
    assert _refs(log.after("")) == ["f-1", "f-2", "f-3", "f-4"]


def test_a_reader_that_can_not_have_the_lock_skips_nothing(log):
    log.emit("finding", "f-1")
    with _held(log):
        log.emit("finding", "f-2")
        page = log.after("")
        assert _refs(page) == ["f-1"]
    assert _refs(log.after(page.next_cursor)) == ["f-2"]


def test_a_kept_event_wakes_a_waiting_reader(log):
    log.emit("finding", "f-1")
    seen = log.stamp()
    assert log.stamp() == seen
    with _held(log):
        log.emit("approval.done", "a-1", outcome="approved")
    assert log.stamp() != seen
    log.after("")
    assert log.stamp() == log.stamp()


def test_a_writer_that_died_before_removing_a_kept_file_gives_no_second_event(log, monkeypatch):
    with _held(log):
        log.emit("finding", "f-1")
    with monkeypatch.context() as patch:
        patch.setattr(os, "unlink", lambda *_a, **_k: (_ for _ in ()).throw(OSError("died here")))
        assert _refs(log.after("")) == ["f-1"]
    log.emit("finding", "f-2")
    assert _refs(log.after("")) == ["f-1", "f-2"]


def test_an_event_whose_head_could_not_be_saved_is_there_once_with_a_number_of_its_own(log, monkeypatch):
    log.emit("finding", "f-1")
    real = log.atomic_write

    def no_head(path, *args, **kwargs):
        if path.name == "head.json":
            raise OSError("disk full")
        real(path, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(log, "atomic_write", no_head)
        assert log.emit("finding", "f-2") is None
    log.emit("finding", "f-3")
    events = log.after("").items
    assert [(event["ref"], event["cursor"].split(".")[1]) for event in events] == [("f-1", "1"), ("f-2", "2"), ("f-3", "3")]


def test_an_event_that_can_not_be_kept_either_is_counted_and_logged(log, caplog):
    log.folder().parent.mkdir(parents=True)
    log.folder().write_text("a file where the folder should be", encoding="utf-8")
    with caplog.at_level(logging.WARNING):
        assert log.emit("approval.done", "a-1", outcome="approved") is None
        assert log.emit("approval.done", "a-2", outcome="approved") is None
    lost = [record.getMessage() for record in caplog.records if "LOST" in record.getMessage()]
    assert len(lost) == 2 and "a-1" in lost[0] and "a-2" in lost[1] and lost[0] != lost[1].replace("a-2", "a-1")


def test_a_kept_file_that_can_not_be_read_wakes_a_waiting_reader_once_not_each_time(log):
    log.emit("finding", "f-1")
    (log.folder() / "waiting" / "0-stuck.json").mkdir(parents=True)   # opening it fails, as on a refused file
    seen = log.stamp()
    assert _refs(log.after("")) == ["f-1"] and log.stamp() == seen


def test_a_damaged_kept_file_is_set_aside_and_holds_nothing_up(log, caplog):
    with _held(log):
        log.emit("finding", "f-1")
    damaged = log.folder() / "waiting" / "0-odd.json"
    damaged.write_text("{half", encoding="utf-8")
    with caplog.at_level(logging.WARNING):
        assert _refs(log.after("")) == ["f-1"]
    assert "0-odd" in caplog.text
    assert [path.name for path in damaged.parent.iterdir()] == ["0-odd.damaged"]


def test_an_event_that_comes_right_after_the_read_ends_the_wait(log, tmp_path, monkeypatch):
    from plugins.blackbox.engine import facade
    cursor = log.after("now").next_cursor
    read, reads = log.after, []

    def read_then_an_event(*args, **kwargs):
        page = read(*args, **kwargs)
        reads.append(page)
        if len(reads) == 1:
            log.emit("approval.done", "a-1", outcome="approved")
        return page

    class NoPause:
        def wait(self, _seconds):
            raise AssertionError("it waits for the next event while one is there")

    monkeypatch.setattr(log, "after", read_then_an_event)
    monkeypatch.setattr(facade.threading, "Event", NoPause)
    page = facade.Engine(tmp_path / "bb", port=1).events_after(cursor=cursor, wait=20.0)
    assert [event.ref for event in page.items] == ["a-1"]


def test_an_event_in_the_same_clock_tick_as_the_read_ends_the_wait(log, tmp_path, monkeypatch):
    """BB-PENDING-55f51a: Linux stamps a file's change time from a coarse clock (one tick is a few ms), so a head
    written within the tick of the one before it keeps the same mtime, and a wait keyed on that mtime missed the event
    1 time in 5 on the Linux bench. Here the event comes right after the read and the head's mtime is put back to what
    it was, as a write inside the same tick leaves it: the wait still ends at once."""
    from plugins.blackbox.engine import facade
    cursor = log.after("now").next_cursor
    head = log.folder() / "head.json"
    read, reads = log.after, []

    def read_then_an_event_in_the_same_tick(*args, **kwargs):
        page = read(*args, **kwargs)
        reads.append(page)
        if len(reads) == 1:
            before = head.stat().st_mtime_ns
            log.emit("approval.done", "a-1", outcome="approved")
            os.utime(head, ns=(before, before))
        return page

    class NoPause:
        def wait(self, _seconds):
            raise AssertionError("it waits for the next event while one is there")

    monkeypatch.setattr(log, "after", read_then_an_event_in_the_same_tick)
    monkeypatch.setattr(facade.threading, "Event", NoPause)
    page = facade.Engine(tmp_path / "bb", port=1).events_after(cursor=cursor, wait=20.0)
    assert [event.ref for event in page.items] == ["a-1"]


def _plant(log, name: str, **fields) -> Path:
    """A file in the waiting folder that names itself as the log's own would (what something else could write there)."""
    path = log.folder() / "waiting" / f"{name}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    event = {"entry": name, "kind": "finding", "at": 1.0, "ref": name, "summary": "", "agent": "", "instance": "", **fields}
    path.write_text(json.dumps(event), encoding="utf-8")
    return path


def test_a_link_in_the_waiting_folder_is_never_followed(log, tmp_path):
    outside = _plant(log, "0-link").rename(tmp_path / "outside.json")
    try:
        (log.folder() / "waiting" / "0-link.json").symlink_to(outside)
    except OSError:
        pytest.skip("this account can not make a link")
    log.emit("finding", "f-1")
    assert _refs(log.after("")) == ["f-1"] and outside.exists()


def test_a_kept_file_past_the_size_limit_is_not_read_and_one_so_large_is_never_kept(log, caplog):
    _plant(log, "0-large", summary="x" * 200_000)
    log.emit("finding", "f-1")
    assert _refs(log.after("")) == ["f-1"]
    with _held(log), caplog.at_level(logging.WARNING):
        log.emit("finding", "r" * 200_000)
    assert "LOST" in caplog.text


def test_a_kept_event_of_an_unknown_kind_never_reaches_the_log(log, caplog):
    planted = _plant(log, "0-forged", kind="gap")
    _plant(log, "1-forged", kind="approval.done", outcome="no such way")
    with caplog.at_level(logging.WARNING):
        log.emit("finding", "f-1")
    assert [event["kind"] for event in log.after("").items] == ["finding"]
    assert "0-forged" in caplog.text and not planted.exists()
    assert log.emit("no.such.kind", "f-2") is None and _refs(log.after("")) == ["f-1"]


def test_a_pass_writes_a_bounded_number_and_a_new_event_waits_its_turn(log, monkeypatch):
    monkeypatch.setattr(log.waiting, "MAX_PER_PASS", 2, raising=False)
    with _held(log):
        for n in range(5):
            log.emit("finding", f"f-{n}")
    assert log.emit("finding", "f-5") is None                 # f-0 and f-1 are written; f-5 comes after f-4
    seen, before = [], log.stamp()
    page = log.after("")
    while page.items:
        assert log.stamp() != before                          # what is left wakes a waiting reader
        seen += _refs(page)
        before = log.stamp()
        page = log.after(page.next_cursor)
    assert seen == [f"f-{n}" for n in range(6)]


@pytest.mark.parametrize("torn", ["", '{"epoch": "half a li'], ids=["whole line", "a torn line after it"])
def test_a_writer_that_died_between_the_line_and_the_head_leaves_no_number_used_twice(log, torn):
    log.emit("finding", "f-1")
    head = (log.folder() / "head.json").read_bytes()
    log.emit("finding", "f-2", "s" * 5000 + "é")
    log.emit("finding", "r" * 9000)                            # longer than the first look at the log's end
    (log.folder() / "head.json").write_bytes(head)             # died here: the lines are there, the head is not
    with (log.folder() / "log.jsonl").open("a", encoding="utf-8") as lines:
        lines.write(torn)
    assert log.emit("finding", "f-4")["seq"] == 4
    events = log.after("").items
    assert [event["cursor"].split(".")[1] for event in events] == ["1", "2", "3", "4"] and events[-1]["ref"] == "f-4"


def test_an_event_written_between_the_head_and_the_rows_is_read_once(log, monkeypatch):
    log.emit("finding", "f-1")
    real, came = log.read_jsonl, []

    def an_event_comes_first(path):
        if not came:
            came.append("f-2")
            log.emit("finding", "f-2")
        return real(path)

    monkeypatch.setattr(log, "read_jsonl", an_event_comes_first)
    page = log.after("")
    assert _refs(page) == ["f-1", "f-2"]
    assert _refs(log.after(page.next_cursor)) == []
    log.emit("finding", "f-3")
    assert _refs(log.after(page.next_cursor)) == ["f-3"]


def test_past_the_most_that_may_wait_an_event_is_lost_loudly_and_the_first_ones_stay(log, monkeypatch, caplog):
    """An agent with no sandbox can hold the lock for good: the folder must not grow without end."""
    monkeypatch.setattr(log.waiting, "MAX_WAITING", 3, raising=False)
    with _held(log), caplog.at_level(logging.WARNING):
        for n in range(5):
            log.emit("finding", f"f-{n}")
    lost = [record.getMessage() for record in caplog.records if "LOST" in record.getMessage()]
    assert len(lost) == 2 and "f-3" in lost[0] and "f-4" in lost[1]
    assert _refs(log.after("")) == ["f-0", "f-1", "f-2"]
    log.emit("finding", "f-5")
    assert _refs(log.after(""))[-1] == "f-5"


def test_only_the_newest_few_damaged_files_are_kept(log, monkeypatch):
    monkeypatch.setattr(log.waiting, "MAX_DAMAGED", 2, raising=False)
    for n in range(4):
        path = log.folder() / "waiting" / f"{9 - n}-odd.json"      # the names say nothing about which is newest
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{half", encoding="utf-8")
        log.after("")
        for age, name in enumerate(sorted(path.parent.glob("*.damaged"), key=lambda each: each.name)):
            os.utime(name, (1000 - age, 1000 - age))               # the file set aside last is the newest
    assert sorted(each.name for each in path.parent.iterdir()) == ["6-odd.damaged", "7-odd.damaged"]


def test_a_read_while_the_lock_is_held_never_waits_for_it(log, monkeypatch):
    from plugins.blackbox.kernel.bounded_files import locking
    log.emit("finding", "f-1")
    with _held(log):
        log.emit("finding", "f-2")
        with monkeypatch.context() as patch:
            patch.setattr(log, "LOCK_SECONDS", 60.0)
            patch.setattr(locking.time, "sleep", lambda _s: pytest.fail("the reader waits for the lock"))
            page = log.after("")
        assert _refs(page) == ["f-1"]
    assert _refs(log.after(page.next_cursor)) == ["f-2"]
