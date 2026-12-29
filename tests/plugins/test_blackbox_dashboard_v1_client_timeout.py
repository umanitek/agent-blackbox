"""The page's v1 client lets a live long-poll run as long as it asked to wait (engine SDK M2, the agents screen).

``dashboard/static/v1_client.js`` gave every request 10 s and the SDK's pages pass no timeout, so the agents screen's
live view — ``agents.instances`` with ``wait`` up to 25 s, the engine's own long-poll bound — would be cut at 10 s and
read as a failure. Contract: a request that carries ``wait``
seconds is given that long and a margin; any other keeps 10 s. Red on d590ccfbdf.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

NODE = shutil.which("node")
HARNESS = Path(__file__).with_name("v1_client_timeout.mjs")


@pytest.mark.skipif(NODE is None, reason="node runs the page's client")
def test_a_long_poll_is_given_its_wait_and_a_plain_read_ten_seconds():
    done = subprocess.run([NODE, str(HARNESS)], capture_output=True, text=True, timeout=60, check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    long_poll, plain = json.loads(done.stdout.strip().splitlines()[-1])[-2:]
    assert long_poll > 25_000, "a 25 s wait would be cut off before the engine answers"
    assert plain == 10_000


@pytest.mark.skipif(NODE is None, reason="node runs the page's client")
def test_a_wait_beyond_the_engines_bound_is_not_given_its_whole_length():
    """Review of d76b571015: the client gave any ``wait`` its whole length, so a caller asking an hour armed an hour;
    the engine holds a long-poll at most 25 s (engine.instances.MAX_WAIT_SECONDS)."""
    done = subprocess.run([NODE, str(HARNESS)], capture_output=True, text=True, timeout=60, check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    huge = json.loads(done.stdout.strip().splitlines()[-1])[-3]
    assert 25_000 < huge <= 35_000


@pytest.mark.skipif(NODE is None, reason="node runs the page's client")
def test_a_change_confirmed_after_the_requests_time_limit_still_applies():
    """Review of the attach modal's move: approvals.js resent a held change with the client's own abort signal, so a
    person who took longer than the request's time limit to confirm saw "Save failed." over a given approval. The
    person's time to answer is not the request's time."""
    answer = subprocess.run([NODE, str(HARNESS.with_name("approvals_resend.mjs"))], capture_output=True, text=True, timeout=60,
                            check=False)
    assert answer.returncode == 0, answer.stderr
    assert json.loads(answer.stdout.strip().splitlines()[-1]) == {"status": 200, "body": {"applied": True, "record": {"id": "x"}}}
