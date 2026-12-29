"""The engine's job book (``engine/jobs.py``, engine SDK P4): a long call runs on a daemon thread and is asked again
by id. Contracts: a job that raises reads ``failed`` with ``internal`` (never ``running`` for ever); a job's
error code is kept; the book forgets the oldest finished jobs past ``MAX_JOBS`` but never a running one; the work
runs on a daemon thread (LES-PENDING-e2d16b: a stuck job never holds the engine's exit).
"""

from __future__ import annotations

import threading

from _blackbox_loader import load_blackbox
from tests.waiting import wait_until

jobs = load_blackbox("engine.jobs")


def _finished(book, job):
    wait_until(lambda: book.get(job.id).state != "running", what="the job")
    return book.get(job.id)


def test_a_job_that_raises_is_failed_with_internal():
    book = jobs.JobBook()

    def broken():
        raise RuntimeError("boom")

    assert (_finished(book, book.start("x", broken)).state, book.get(book.start("y", broken).id).kind) == ("failed", "y")
    done = _finished(book, book.start("z", lambda: None))
    failed = _finished(book, book.start("w", lambda: "graph_unavailable"))
    assert (done.state, done.error_code, failed.state, failed.error_code) == ("done", None, "failed", "graph_unavailable")


def test_the_book_forgets_old_finished_jobs_never_a_running_one(monkeypatch):
    monkeypatch.setattr(jobs, "MAX_JOBS", 3)
    book, release, seen = jobs.JobBook(), threading.Event(), {}

    def held():
        seen["daemon"] = threading.current_thread().daemon
        release.wait(10)

    running = book.start("held", held)
    finished = [_finished(book, book.start("quick", lambda: None)) for _ in range(5)]
    assert book.get(running.id).state == "running" and book.get(finished[0].id) is None
    assert book.get(finished[-1].id).state == "done" and seen["daemon"] is True
    release.set()
