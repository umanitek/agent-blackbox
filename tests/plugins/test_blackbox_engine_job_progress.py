"""A job says how far it is and what it is doing (the industry benchmark's job helper; the clients' ``jobs.wait`` /
``jobs.watch`` follow it, proven in the conformance suite's ``jobs_followed_to_their_end``). Contracts:

* inside its work a job reports its progress (clamped to 0..1, None while it can not tell) and its words (one line,
  cut at ``MAX_MESSAGE``); a report from any other thread changes nothing;
* a job that ends done reads progress 1; one that fails keeps the progress it had and names its error;
* v1's ``GET /api/v1/jobs/{id}`` carries both, as the public ``Job`` record.
"""

from __future__ import annotations

import threading

from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1

jobs = load_blackbox("engine.jobs")


def _started(book, work, kind="test.job"):
    job = book.start(kind, work)
    return job.id


def _settled(book, job_id):
    pause = threading.Event()
    for _ in range(500):
        if book.get(job_id).state != "running":
            return book.get(job_id)
        pause.wait(0.01)
    raise AssertionError("the job never ended")


def test_a_job_reports_its_progress_and_words_and_ends_at_one():
    book, reported, release = jobs.JobBook(), threading.Event(), threading.Event()

    def work():
        book.report(1.7, "  reading\n   the  graph ")
        reported.set()
        release.wait(5)
    job_id = _started(book, work)
    assert reported.wait(5)
    running = book.get(job_id)
    assert (running.state, running.progress, running.message) == ("running", 1.0, "reading the graph")
    release.set()
    done = _settled(book, job_id)
    assert (done.state, done.progress) == ("done", 1.0)


def test_a_failed_job_keeps_its_progress_and_a_long_message_is_cut():
    book = jobs.JobBook()

    def work():
        book.report(0.4, "x" * (jobs.MAX_MESSAGE + 50))
        return "graph_unavailable"
    failed = _settled(book, _started(book, work))
    assert (failed.state, failed.progress, failed.error_code) == ("failed", 0.4, "graph_unavailable")
    assert len(failed.message) == jobs.MAX_MESSAGE


def test_a_report_from_outside_a_job_changes_nothing():
    book, release = jobs.JobBook(), threading.Event()
    job_id = _started(book, lambda: release.wait(5) and None)
    book.report(0.9, "not this job's own thread")
    assert (book.get(job_id).progress, book.get(job_id).message) == (None, "")
    release.set()
    _settled(book, job_id)


def test_v1_serves_a_jobs_progress_and_words(tmp_path, monkeypatch):
    v1 = build_v1(tmp_path, monkeypatch)
    book, reported, release = v1.app.state.engine.jobs, threading.Event(), threading.Event()

    def work():
        book.report(0.25, "a quarter done")
        reported.set()
        release.wait(5)
    job_id = _started(book, work)
    assert reported.wait(5)
    as_plain_program(v1)
    answer = v1.client.get(f"/api/v1/jobs/{job_id}", headers={"X-Blackbox-Token": v1.bearer})
    release.set()
    assert answer.status_code == 200
    assert {key: answer.json()[key] for key in ("state", "progress", "message")} == {
        "state": "running", "progress": 0.25, "message": "a quarter done"}
