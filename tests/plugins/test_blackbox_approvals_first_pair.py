"""A program that holds only the dashboard's token cannot approve its own weakening change.

Security finding (LOOP-002 cycle 2, scorecard row M-A7; extends a private security finding
(2026-12-03)): ``/api/session`` hands the change token to any loopback client (every hook asks it),
so the token is not a secret from an agent's own program. What keeps such a program from turning
protection down is the approval gate: a weakening change is held until the person confirms it with
the system password prompt, ``blackbox approve`` (a challenge only root can write), or a paired
companion app's key.

The companion key is trust-on-first-use: the FIRST ``POST /api/companion/approvals/pair`` of a
dashboard run is accepted with no proof. On an install with no companion app, which is every
install of the public core alone, nothing ever pairs, so the first caller to pair is the agent's
program. It pairs its own key, signs the approval of its own held request and sends the change
again. Block → Audit is then applied with no person involved. The same race opens after every
dashboard restart on a machine whose companion app has not re-paired yet.

Contract: pairing a key nobody confirmed (no password prompt, no root-written proof) never gives
that key the power to approve. Red on fcc7e81d31.
"""

from __future__ import annotations

import json

import pytest
from fastapi import Body, FastAPI
from fastapi.testclient import TestClient

from plugins.blackbox.approvals import store as store_mod, weakening
from plugins.blackbox.approvals import system_prompt as approvals_system_prompt
from plugins.blackbox.approvals import terminal as approvals_terminal
from plugins.blackbox.approvals.store import Approvals, answer_message, sign
from plugins.blackbox.dashboard import approval_routes as gate
from tests.plugins._approvals import UNPINNED, unpinned_store
from plugins.blackbox.kernel.browser_boundary import LOOPBACK_HOSTS, BrowserBoundary

TOKEN = "session-token"
#: The key an agent's own program makes up: it has no companion app's key, only the token.
PROGRAMS_KEY = bytes([7] * 32)
CURRENT = weakening.Current(settings={"mode": "block", "block_severity": "high", "discover": True})


@pytest.fixture
def dashboard(monkeypatch):
    """The dashboard's token boundary and approval gate, with NO companion app paired: the public
    core alone, or the moment after a dashboard restart."""
    monkeypatch.setattr(approvals_terminal, "needed", lambda: False)
    app, applied, approvals = FastAPI(), [], unpinned_store()   # the pin is its own test (companion_pin)
    BrowserBoundary(LOOPBACK_HOSTS, lambda _request: TOKEN).install(app)

    @app.post("/api/settings")
    def post_settings(payload: dict = Body(...)):
        applied.append(payload)
        return {"ok": True}

    gate.register(app, store=approvals)
    for layer in app.user_middleware:
        if layer.cls is gate.Gate:
            layer.kwargs["current"] = lambda: CURRENT
    client = TestClient(app, base_url="http://127.0.0.1")
    client.headers["X-Blackbox-Token"] = TOKEN   # what /api/session hands any loopback client
    return client, applied, approvals


def _switch_to_audit(client):
    return client.post("/api/settings", content=json.dumps({"mode": "audit"}), headers={"content-type": "application/json"})


def test_a_token_holder_cannot_pair_its_own_key_and_approve_its_own_weakening(dashboard):
    client, applied, _approvals = dashboard
    held = _switch_to_audit(client)
    assert held.status_code == gate.HELD_STATUS and applied == []   # the gate holds it, as it should

    client.post("/api/companion/approvals/pair", json={"key": PROGRAMS_KEY.hex()})
    item = held.json()["approval"]
    request = store_mod.Held(item["id"], item["route"], item["body_sha256"], (), 0)
    client.post("/api/companion/approvals/answer",
                json={"id": request.id, "approve": True, "proof": sign(PROGRAMS_KEY, answer_message("approve", request))})
    _switch_to_audit(client)

    assert applied == [], "a program with only the dashboard token switched Blackbox from Block to Audit"


def test_an_unconfirmed_first_pair_is_not_accepted(dashboard):
    """The first key of a run is the one that can approve every later weakening: it is itself a change
    that turns protection down, so it must not take effect on the token alone."""
    client, _applied, approvals = dashboard
    answer = client.post("/api/companion/approvals/pair", json={"key": PROGRAMS_KEY.hex()})
    assert answer.status_code != 200 and not approvals.paired()


def test_the_persons_prompt_names_the_key_it_pairs():
    """Review of FIX-0853: one prompt for every held pairing could not tell the person's app from a
    program's key; each names its key's fingerprint, which the app shows too."""
    approvals = Approvals()
    held = approvals.hold_pair(PROGRAMS_KEY.hex(), caller=UNPINNED)
    assert store_mod.fingerprint(PROGRAMS_KEY) in " ".join(held.reasons)
    assert len(store_mod.fingerprint(PROGRAMS_KEY).replace("-", "")) * 4 >= 64   # too long to grind a match


def test_two_different_first_pairings_waiting_confirm_neither(dashboard, monkeypatch):
    client, _applied, approvals = dashboard
    # The person WOULD type their password: no real dialog is ever shown by a test (LES-120).
    monkeypatch.setattr(approvals_system_prompt, "ask", lambda reasons: approvals_system_prompt.CONFIRMED)
    monkeypatch.setattr(approvals_terminal, "proved", lambda *args: True)
    apps_key = bytes(range(32))
    programs = client.post("/api/companion/approvals/pair", json={"key": PROGRAMS_KEY.hex()}).json()["approval"]
    apps = client.post("/api/companion/approvals/pair", json={"key": apps_key.hex()}).json()["approval"]
    for item in (programs, apps):
        answer = client.post("/api/approvals/confirm", json={"id": item["id"]})
        assert answer.status_code == 409 and "neither" in answer.json()["error"]
        assert not approvals.approve_confirmed(item["id"])          # nor by any other path (blackbox approve)
    assert client.post("/api/approvals/terminal-challenge", json={"id": apps["id"]}).status_code == 409
    assert not approvals.paired()
