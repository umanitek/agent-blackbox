"""Turning community sharing on is the person's consent, so it waits for the person; turning it
off is recorded as a withdrawal (FIX-PENDING-de80ce).

Any local caller holding the dashboard session token could POST ``{"report": true}`` to
``/api/settings``: the write was accepted at once and recorded consent with no person involved,
and turning sharing off left the record without ``withdrawn_at``. The session token is a browser
boundary, not a process boundary; the approval gate is what holds a change for the person, so
switching sharing on now goes through it, like starting to keep prompt text.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from plugins.blackbox import approvals, community
from plugins.blackbox.dashboard import server
from plugins.blackbox.dashboard.approval_routes import HELD_STATUS
from plugins.blackbox.kernel import settings
from plugins.blackbox.kernel.config import load_blackbox_config


@pytest.fixture
def client(monkeypatch, tmp_path, real_consent):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bbhome"))
    with TestClient(server.create_app(), base_url="http://127.0.0.1:9700") as c:
        c.headers["X-Blackbox-Token"] = c.get("/api/session").json()["token"]
        yield c


def test_turning_sharing_on_waits_for_the_person_and_records_no_consent(client):
    answer = client.post("/api/settings", json={"report": True})
    assert answer.status_code == HELD_STATUS
    assert community.consent.current() is None and not community.consent.sharing_on(load_blackbox_config())


def test_turning_sharing_off_records_the_withdrawal(client):
    settings.write_settings({"report": True}, sharing_consent=community.consent.for_settings({"report": True}))
    assert community.consent.sharing_on(load_blackbox_config())
    assert client.post("/api/settings", json={"report": False}).status_code == 200
    record = community.consent.current()
    assert record is not None and record.withdrawn_at and not community.consent.in_force()


def _send_approved(client, body: dict):
    """Send *body*, the person says yes to what waits, and the same body is sent again (as a page does)."""
    answer = client.post("/api/settings", json=body)
    if answer.status_code != HELD_STATUS:
        return answer
    assert approvals.STORE.approve_confirmed(answer.json()["approval"]["id"])
    return client.post("/api/settings", json=body)


def test_a_refused_request_records_no_consent(client):
    answer = _send_approved(client, {"report": True, "block_severity": "not-a-severity"})
    assert answer.status_code == 400 and community.consent.current() is None


def test_a_refused_request_records_no_withdrawal_either(client):
    assert _send_approved(client, {"report": True}).status_code == 200
    assert _send_approved(client, {"report": False, "block_severity": "not-a-severity"}).status_code == 400
    assert community.consent.in_force(), "nothing of a refused request is applied"


@pytest.mark.parametrize("payload", [{"report": True, "block_severity": "not-a-severity"}, {"report": "yes"}])
def test_the_writer_itself_asks_for_consent_only_once_everything_is_valid(client, payload):
    """The same rule without the gate in front: `blackbox report --enable-sharing` writes this way too."""
    assert not community.consent.save_settings(payload)["ok"] and community.consent.current() is None


def test_a_change_that_could_not_be_saved_leaves_the_earlier_choice(client, monkeypatch):
    monkeypatch.setattr(settings, "_persist", lambda _updates: False)
    assert _send_approved(client, {"report": True}).status_code == 400 and community.consent.current() is None
    community.consent.record()
    community.consent.withdraw()
    earlier = community.consent.current()
    assert _send_approved(client, {"report": True}).status_code == 400 and community.consent.current() == earlier


def test_an_accepted_request_records_the_consent(client):
    assert _send_approved(client, {"report": True, "mode": "block"}).status_code == 200
    assert community.consent.in_force() and community.consent.sharing_on(load_blackbox_config())
