"""The SDK's read retries honour the engine's wait and spread their own (the industry benchmark's "Retry-After and
jitter"; both clients in the conformance suite's ``reads_wait_as_the_engine_asks``). Contracts, on the Python client:

* a ``Retry-After`` header is read strictly: ASCII digits (whole seconds from 0 to a day), or an HTTP date (IMF-fixdate:
  the seconds until then, 0 once past, none past a day); anything else names no wait and never raises (the review's
  change: ``²`` passed ``str.isdigit`` and then raised in ``int``), the same in both clients;
* without a named wait, the pause before retry *n* is a random wait from 0 up to the doubled backoff, capped
  (``MAX_BACKOFF``): full jitter, so clients turned away together do not return together;
* a named wait is waited exactly; one that would pass ``retry_budget`` is the error at once (``retry_after`` set).
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import calendar
import time
from email.utils import formatdate
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
if str(REPO / "plugins" / "blackbox" / "sdk" / "python") not in sys.path:
    sys.path.insert(0, str(REPO / "plugins" / "blackbox" / "sdk" / "python"))

from blackbox import client, errors, transport


NOW = float(calendar.timegm((2026, 12, 23, 12, 0, 0)))   # an explicit fixed "now" (epoch seconds), handed to a pure function
#: Values that are not a wait: never raised on, the client's own backoff applies.
NOT_A_WAIT = ("86401", "-1", "1.5", "soon", "", "\u00b2", "\u0663", "\uff13", "1\u00b2", "+3", "3 ", "0x10", "1e3",
              "Wed, 23 Dec 2026 12:00:60 GMT", "Wednesday, 23-Dec-26 12:01:00 GMT", "Wed, 23 Dec 2026 12:01:00 +0000",
              "Wed, 23 Dec 2026 12:01:00 \u00b2MT", "Wed, \u0662\u0663 Dec 2026 12:01:00 GMT",
              "Mon, 23 Dec 2026 12:01:00 GMT", "Wed, 31 Feb 2026 12:01:00 GMT")


@pytest.mark.parametrize(("header", "wait"), [("3", 3.0), ("0", 0.0), (" 120 ", 120.0), ("86400", 86400.0),
                                              ("Wed, 23 Dec 2026 12:01:00 GMT", 60.0),
                                              ("Wed, 23 Dec 2026 11:00:00 GMT", 0.0),
                                              ("Thu, 24 Dec 2026 12:00:00 GMT", 86400.0),
                                              ("Thu, 24 Dec 2026 12:00:01 GMT", None), (None, None)]
                         + [(value, None) for value in NOT_A_WAIT if value.strip() != "3"])
def test_a_retry_after_header_is_ascii_seconds_or_an_http_date(header, wait):
    assert transport.retry_after(header, now=NOW) == wait


TS_TRANSPORT = REPO / "plugins" / "blackbox" / "sdk" / "typescript" / "dist" / "transport.js"


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_both_clients_read_a_retry_after_header_alike():
    soon = formatdate(time.time() + 90, usegmt=True)
    values = ["3", "0", "86400", soon, "Wed, 23 Dec 2020 12:01:00 GMT", *NOT_A_WAIT]
    script = (f"import({json.dumps(TS_TRANSPORT.as_uri())}).then((m) => console.log(JSON.stringify("
              f"{json.dumps(values)}.map((value) => m.retryAfterOf(value)))))")
    shown = json.loads(subprocess.run([shutil.which("node"), "--input-type=module", "-e", script], capture_output=True,
                                      text=True, timeout=30, check=True).stdout)
    python = [transport.retry_after(value) for value in values]
    assert 85 <= shown[3] <= 91 and 85 <= python[3] <= 91   # "the seconds until then", read a moment apart
    assert shown[:3] + shown[4:] == python[:3] + python[4:]


def test_the_backoff_is_full_jitter_up_to_the_doubled_backoff_and_capped(monkeypatch):
    asked = []
    monkeypatch.setattr(errors.random, "uniform", lambda low, high: asked.append((low, high)) or high / 2)
    failure = errors.EngineUnavailable("busy", retryable=True)
    waits = [errors.pause_before_retry(failure, attempt, client.ClientOptions(retry_backoff=1.0).retry_backoff)
             for attempt in range(4)]
    assert asked == [(0.0, 1.0), (0.0, 2.0), (0.0, client.MAX_BACKOFF), (0.0, client.MAX_BACKOFF)]
    assert waits == [0.5, 1.0, client.MAX_BACKOFF / 2, client.MAX_BACKOFF / 2]


def test_a_named_wait_is_waited_exactly_and_never_jittered(monkeypatch):
    monkeypatch.setattr(errors.random, "uniform", lambda *_a: pytest.fail("a named wait is not jittered"))
    failure = errors.RateLimited("slow down", retry_after=7.0)
    assert errors.pause_before_retry(failure, 0, client.ClientOptions().retry_backoff) == 7.0


def test_the_budget_is_an_option_and_never_negative():
    assert client.ClientOptions().retry_budget == 10.0
    with pytest.raises(ValueError):
        client.ClientOptions(retry_budget=-1)
