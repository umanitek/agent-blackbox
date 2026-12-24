"""What the owner connection's proof costs per request (the industry benchmark's gap 16), measured on the REAL v1 app.

Every owner call opens a new connection and makes two exchanges on it: the signed-nonce proof (``GET /api/v1/health
?nonce=``), then the request with the derived bearer (``blackbox/transport.py``). Measured three ways, each over a
paging loop (``findings.recent``) and an event poll (``events.read``, a stream's step):

* ``client``: the Python client as it is: a new connection, the proof, the request;
* ``kept``: one connection proven once and kept, each request with the bearer on it (what reusing would cost);
* ``unproven``: a new connection per request with no proof (connection cost apart from the proof's), measurement only.

A MEASUREMENT, not a gate: it prints the table (median and 95th percentile, ms) and asserts only that every way
answered. Marked ``integration`` (excluded by default) and never run on a person's own machine (LES-120: it starts the
real app): run it on the test VM, ``misc/bb-tests/run.sh <rev> tests/plugins/test_blackbox_sdk_proof_cost.py -- -m
integration -s``. The engine is its own process (an app in the client's own process would share its interpreter
lock), with a temp home and none of the dashboard's start-up loops (``lifespan="off"``).
"""

from __future__ import annotations

import http.client
import json
import statistics
import sys
import time
from pathlib import Path
from urllib.parse import urlencode

import pytest

REPO = Path(__file__).resolve().parents[2]
if str(REPO / "plugins" / "blackbox" / "sdk" / "python") not in sys.path:
    sys.path.insert(0, str(REPO / "plugins" / "blackbox" / "sdk" / "python"))

import blackbox
from _real_engine import real_engine
from blackbox import discovery, proof

pytestmark = pytest.mark.integration
#: Requests per way; the first WARMUP of each are not counted.
ROUNDS, WARMUP = 300, 20


@pytest.fixture()
def engine(tmp_path, request):
    with real_engine(tmp_path, request) as home:
        yield home


def _timed(call, rounds: int = ROUNDS) -> list[float]:
    times = []
    for index in range(rounds):
        started = time.perf_counter()
        call()
        if index >= WARMUP:
            times.append((time.perf_counter() - started) * 1000)
    return times


def _summary(times: list[float]) -> str:
    ordered = sorted(times)
    return f"median {statistics.median(ordered):6.2f} ms   p95 {ordered[int(len(ordered) * 0.95)]:6.2f} ms"


def _kept_connection(home: Path):
    """One connection proven once (the signed nonce checked as the client does), then each request on it."""
    record, key = discovery.read_record(home), discovery.read_owner_key(home)
    connection = http.client.HTTPConnection("127.0.0.1", record.port, timeout=5)
    nonce = proof.new_nonce()
    connection.request("GET", "/api/v1/health?" + urlencode({"nonce": nonce}))
    answer = json.loads(connection.getresponse().read())
    assert proof.verify(key, nonce, record.port, record.instance_id, answer.get("proof"))
    headers = {"Accept": "application/json", "X-Blackbox-Token": proof.bearer(key)}

    def ask(path: str) -> None:
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        response.read()
        assert response.status == 200, response.status
    return ask, connection


def _unproven(home: Path):
    record, key = discovery.read_record(home), discovery.read_owner_key(home)
    headers = {"Accept": "application/json", "X-Blackbox-Token": proof.bearer(key)}

    def ask(path: str) -> None:
        connection = http.client.HTTPConnection("127.0.0.1", record.port, timeout=5)
        try:
            connection.request("GET", path, headers=headers)
            response = connection.getresponse()
            response.read()
            assert response.status == 200, response.status
        finally:
            connection.close()
    return ask


def test_the_per_request_proof_cost_on_the_real_engine(engine, capsys):
    bb = blackbox.connect(home=engine)
    cursor = bb.events.read(wait=0).next_cursor or ""
    kept, connection = _kept_connection(engine)
    unproven = _unproven(engine)
    paths = {"findings.recent (a page)": "/api/v1/findings?limit=20",
             "events.read (a stream's step)": "/api/v1/events?" + urlencode({"cursor": cursor, "wait": "0"})}
    calls = {"findings.recent (a page)": lambda: bb.findings.recent(limit=20),
             "events.read (a stream's step)": lambda: bb.events.read(cursor=cursor, wait=0)}
    rows = []
    for name, path in paths.items():
        rows.append((name, "client (new connection + proof)", _timed(calls[name])))
        rows.append((name, "kept (proven once, reused)", _timed(lambda: kept(path))))
        rows.append((name, "unproven (new connection, no proof)", _timed(lambda: unproven(path))))
    connection.close()
    with capsys.disabled():
        print(f"\nproof cost, {ROUNDS - WARMUP} requests each, {sys.platform}, Python {sys.version.split()[0]}")
        for name, way, times in rows:
            print(f"  {name:32} {way:38} {_summary(times)}")
    assert all(len(times) == ROUNDS - WARMUP for _, _, times in rows)
