"""A hook's answer never waits while the past sessions' timelines are read (BB-422; plugins/blackbox/agent_hooks/instances/store.py).

On a much-used machine the live view and the notifier counted the kept prompt texts by reading every past session's file, under
the lock every hook's answer takes: harmless calls were refused as not checked in time. Contract: counting and erasing kept text
read the files without that lock, a file is read again only once its kept texts changed, and both stay exact.
"""

from __future__ import annotations

import threading
import time

import pytest

from plugins.blackbox.agent_hooks.instances import store
from plugins.blackbox.agent_hooks.instances.model import Action


@pytest.fixture(autouse=True)
def history(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    store.reset()
    for number in range(3):
        _prompt(f"s{number}", "kept")
        _prompt(f"s{number}", "")
    yield
    store.reset()


def _prompt(key: str, text: str, ts: float = 0.0) -> None:
    store.append_action(key, Action(ts or time.time(), "prompt", "", "a prompt", "allow", "", text, False), 1)


@pytest.mark.parametrize("read", [store.count_text, store.strip_text])
def test_a_hook_is_answered_while_the_timelines_are_read(monkeypatch, read):
    reading, go_on, real = threading.Event(), threading.Event(), store._rows_of

    def slowly(path):
        if not reading.is_set():
            reading.set()
            assert go_on.wait(20)
        return real(path)
    monkeypatch.setattr(store, "_rows_of", slowly)
    result, answered = [], threading.Event()
    reader = threading.Thread(target=lambda: result.append(read()), daemon=True)
    reader.start()
    assert reading.wait(20)
    threading.Thread(target=lambda: (store.get("s1"), answered.set()), daemon=True).start()
    in_time = answered.wait(5)
    go_on.set()
    reader.join(20)
    assert in_time, "the hook waited for the history to be read"
    assert result == [3]


def test_the_count_follows_every_change_and_reads_only_what_changed(monkeypatch):
    assert store.count_text() == 3
    read, real = [], store._rows_of
    monkeypatch.setattr(store, "_rows_of", lambda path: read.append(path) or real(path))
    assert store.count_text() == 3 and read == []
    _prompt("s0", "")
    assert store.count_text() == 3 and read == [], "nothing kept: nothing to count again"
    _prompt("s1", "another")
    assert store.count_text() == 4 and read == [store._actions_path("s1")]
    store._actions_path("s2").unlink()   # pruned
    assert store.count_text() == 3
    assert store.strip_text() == 3 and store.count_text() == 0


def test_a_text_kept_while_its_file_is_read_is_counted_the_next_time(monkeypatch):
    real = store._rows_of

    def then_kept(path):
        rows = real(path)
        monkeypatch.setattr(store, "_rows_of", real)
        store.append_action("s0", Action(time.time(), "prompt", text="new"), 1)
        store.append_action("s1", Action(time.time(), "prompt", text="new"), 1)
        store.append_action("s2", Action(time.time(), "prompt", text="new"), 1)
        return rows
    monkeypatch.setattr(store, "_rows_of", then_kept)
    store.count_text()
    assert store.count_text() == 6


def test_only_text_past_its_time_is_erased():
    _prompt("s0", "old", ts=1000.0)
    assert store.strip_text(older_than=2000.0) == 1
    assert store.count_text() == 3 and [bool(row.text) for row in store.timeline("s0")] == [True, False, False]
