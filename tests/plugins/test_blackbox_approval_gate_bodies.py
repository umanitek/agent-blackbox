"""The approval gate never passes on a body it could not judge (FIX-PENDING-429f33, pentest 2026-12-03).

The gate read a gated POST as UTF-8 JSON; a body it could not decode, or one longer than it reads,
went on to the route UNJUDGED — and the route's parser is more lenient (``json.loads(bytes)`` reads
UTF-16 and UTF-32; the route reads the whole body). So a UTF-16 ``{"stopped": true}`` stopped
Blackbox, and a UTF-16 ``{"mode": "audit"}`` switched off Block mode, with no approval. Now such a
body is refused at the gate (400 / 413), and the change is applied only by an approved UTF-8 body.
"""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from plugins.blackbox.approvals import terminal as approvals_terminal
from plugins.blackbox.approvals.store import Approvals
from plugins.blackbox.dashboard import approval_routes, protection_routes
from plugins.blackbox.kernel import protection_stop
from plugins.blackbox.kernel.browser_boundary import LOOPBACK_HOSTS, BrowserBoundary

STOP = '{"stopped": true}'


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    (tmp_path / "bb").mkdir()
    monkeypatch.setattr(approvals_terminal, "needed", lambda: False)
    app = FastAPI()
    BrowserBoundary(LOOPBACK_HOSTS, lambda _request: "T").install(app)
    protection_routes._register_stop(app)
    approval_routes.register(app, store=Approvals())
    test_client = TestClient(app, base_url="http://127.0.0.1")
    test_client.headers["X-Blackbox-Token"] = "T"
    return test_client


@pytest.mark.parametrize("raw", [STOP.encode("utf-16"), STOP.encode("utf-16-le"), STOP.encode("utf-16-be"), STOP.encode("utf-32"),
                                 b"\xff" + STOP.encode()])
def test_a_body_the_gate_can_not_read_is_refused_never_applied(client, raw):
    answer = client.post("/api/protection/stop", content=raw, headers={"content-type": "application/json"})
    assert answer.status_code == 400 and not protection_stop.stopped()


def test_a_body_too_long_to_judge_is_refused_never_applied(client):
    padded = b'{"stopped": true' + b" " * (approval_routes.MAX_BODY_BYTES + 16) + b"}"
    answer = client.post("/api/protection/stop", content=padded, headers={"content-type": "application/json"})
    assert answer.status_code == 413 and not protection_stop.stopped()


def test_a_readable_stop_still_waits_for_the_person_and_a_start_applies(client):
    held = client.post("/api/protection/stop", content=STOP.encode(), headers={"content-type": "application/json"})
    assert held.status_code == approval_routes.HELD_STATUS and not protection_stop.stopped()
    protection_stop.stop()
    started = client.post("/api/protection/stop", content=b'{"stopped": false}', headers={"content-type": "application/json"})
    assert started.status_code == 200 and not protection_stop.stopped()


def test_a_decision_the_gate_does_not_know_is_refused_never_applied(client, monkeypatch):
    """Owner review of approvals.decide (engine SDK I1): an outcome other than the four was read as held, with no held
    change to show (an AttributeError). The gate fails closed: refused, nothing applied."""
    from plugins.blackbox import approvals
    monkeypatch.setattr(approvals, "decide", lambda *args, **kwargs: approvals.decision.Decision("odd"))
    answer = client.post("/api/protection/stop", content=STOP.encode(), headers={"content-type": "application/json"})
    assert answer.status_code == 500 and not protection_stop.stopped()
