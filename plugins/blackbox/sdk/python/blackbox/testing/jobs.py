"""The FakeEngine's jobs (``jobs.get``): the states a test scripts for a job id (``fake.script_job``), answered one per
read and the last one again once it is reached, so a client's wait sees a job move and end.

Usage (inside :mod:`blackbox.testing` only)::

    fake.script_job("job_1", [Job(id="job_1", state="running", progress=0.5), Job(id="job_1", state="done")])
    serve(fake, "jobs.get", "job_1", {}, plain=plain, missing=missing)   # the next state
"""

from __future__ import annotations

from typing import Callable


def serve(fake, op: str, ident: str, query: dict, *, plain: Callable[[object], object],
          missing: Callable[[], object]) -> object:
    """Answer *op* (only ``jobs.get``) for the job *ident*: its next scripted state; an unscripted job is not found."""
    states = fake.scripted_jobs.get(ident) if op == "jobs.get" else None
    if not states:
        return missing()
    return plain(states.pop(0) if len(states) > 1 else states[0])


__all__ = ["serve"]
