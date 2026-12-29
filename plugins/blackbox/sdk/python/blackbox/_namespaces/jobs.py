"""The long calls' namespace of a client (``bb.jobs``): read one job, or follow it to its end with its progress.
Split out of :mod:`blackbox.namespaces` by the size alarm; use it through ``bb.jobs``, never from here."""

from __future__ import annotations

import threading
import time
from typing import Callable, Iterator, Optional

from .. import errors, models
from ..namespaces import _Namespace, _op
from ..pages import POLL_SECONDS


#: How often ``jobs.wait`` asks at most, after its first quick asks (seconds).
MAX_JOB_POLL = 5.0


class Jobs(_Namespace):
    """Long calls running in the engine: read one, or follow it to its end with its progress."""

    def get(self, job_id: str) -> models.Job:
        return self._get(_op("jobs.get", job_id), models.Job)

    def watch(self, job_id: str, *, timeout: float = 60.0, poll_every: float = POLL_SECONDS,
              max_poll: float = MAX_JOB_POLL) -> Iterator[models.Job]:
        """Each new state of the job — its state, ``progress`` or ``message`` changed — until it ends or *timeout*
        passes. It asks again after *poll_every*, doubled each time up to *max_poll* (a backoff: a long sync is not
        asked every half second for an hour)."""
        deadline, pause, wait, seen = time.monotonic() + timeout, threading.Event(), poll_every, None
        while True:
            job = self.get(job_id)
            if (job.state, job.progress, job.message) != seen:
                seen = (job.state, job.progress, job.message)
                yield job
            left = deadline - time.monotonic()
            if job.state != "running" or left <= 0:
                return
            pause.wait(min(wait, left))
            wait = min(max_poll, wait * 2)

    def wait(self, job_id: str, *, timeout: float = 60.0, poll_every: float = POLL_SECONDS,
             max_poll: float = MAX_JOB_POLL, on_progress: Optional[Callable[[models.Job], None]] = None) -> models.Job:
        """Follow the job (:meth:`watch`) and return it done; *on_progress* is called with each new state. A failed job
        raises its typed error (its ``error_code``: ``graph_unavailable`` is an ``EngineError``, …). When *timeout*
        passes first, the job is returned still ``running``: ask again, or wait longer. A job the engine no longer
        knows (it restarted) is ``NotFound``."""
        last: Optional[models.Job] = None
        for job in self.watch(job_id, timeout=timeout, poll_every=poll_every, max_poll=max_poll):
            last = job
            if on_progress is not None:
                on_progress(job)
        assert last is not None   # watch yields the first state it reads
        if last.state == "failed":
            code = last.error_code or "internal"
            raise errors.BY_CODE.get(code, errors.EngineError)(f"the job {last.kind or job_id} failed ({code})", code=code)
        return last


__all__ = ["MAX_JOB_POLL", "Jobs"]
