"""The root helper's v1 routes on the real dashboard app (engine SDK design §14.2, M6): each one answers exactly what
the old shield endpoint answers, by the same code path, and a v1 plan read must be a helper-signed request.

Contracts:
- a v1 plan read signed by the helper (§14.2.5) gets the same signed plan bytes the old route gives, signed for its
  own nonce; an unsigned, wrongly signed, old or replayed request, or one whose nonce is not the plan's, is 401;
- the old plan routes still answer an unsigned request (released helpers read them until M7);
- a v1 report with a valid v2 signature is accepted and recorded as the old route records it; an unsigned v1 report
  is 401, on every report row;
- the v1 helper rows pass the session gate without the change token (they prove themselves by the key), as the
  old shield routes do.
"""

from __future__ import annotations

import json
import time

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import build_v1

KEY = bytes([7]) * 32
PLANS = {
    "/api/v1/helper/plans/network": "/api/shields/network-shield/api/enforcement",
    "/api/v1/helper/plans/files": "/api/shields/file-shield/api/watch-plan",
    "/api/v1/helper/plans/system": "/api/shields/network-shield/api/system-plan",
}
REPORTS = ("/api/v1/helper/reports/network", "/api/v1/helper/reports/files", "/api/v1/helper/reports/system",
           "/api/v1/helper/reports/incident")


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "hermes"))
    app = build_v1(tmp_path, monkeypatch)
    app.link = load_blackbox("shields.helper_link")   # the copy the app loaded (LES-PENDING-c7e5f0)
    path = app.link.key_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(KEY)
    return app


_counter = iter(range(1, 10_000))


def _nonce() -> str:
    """A fresh 32-hex nonce per request (the seen-nonce store is process-wide)."""
    return f"{next(_counter):032x}"


def _plan_headers(v1, path: str, nonce: str, stamp: int | None = None, key: bytes = KEY) -> dict:
    stamp = int(time.time()) if stamp is None else stamp
    return {v1.link.HELPER_SIGNATURE_HEADER: v1.link.sign_plan_request(key, "GET", path, stamp, nonce),
            v1.link.HELPER_TIMESTAMP_HEADER: str(stamp), v1.link.HELPER_NONCE_HEADER: nonce}


def _report_headers(v1, body: bytes, nonce: str) -> dict:
    stamp = int(time.time())
    return {"content-type": "application/json", v1.link.HELPER_SIGNATURE_HEADER: v1.link.sign_report(KEY, stamp, nonce, body),
            v1.link.HELPER_TIMESTAMP_HEADER: str(stamp), v1.link.HELPER_NONCE_HEADER: nonce}


@pytest.mark.parametrize("path", sorted(PLANS))
def test_a_signed_v1_plan_read_gets_the_old_routes_signed_bytes(v1, path):
    old_nonce, new_nonce = _nonce(), _nonce()
    old = v1.client.get(f"{PLANS[path]}?nonce={old_nonce}")   # the old route: an unsigned request, as released helpers send
    new = v1.client.get(f"{path}?nonce={new_nonce}", headers=_plan_headers(v1, path, new_nonce))
    assert old.status_code == 200 and new.status_code == 200, (old.text, new.text)
    assert new.content == old.content
    assert new.headers[v1.link.SIGNATURE_HEADER] == v1.link.sign_plan(KEY, new_nonce, new.content)
    assert old.headers[v1.link.SIGNATURE_HEADER] == v1.link.sign_plan(KEY, old_nonce, old.content)


_NETWORK_PLAN = "/api/v1/helper/plans/network"


def _replayed(v1, nonce: str) -> tuple[dict, str]:
    headers = _plan_headers(v1, _NETWORK_PLAN, nonce)
    assert v1.client.get(f"{_NETWORK_PLAN}?nonce={nonce}", headers=headers).status_code == 200   # its first use
    return headers, nonce


#: Each way a v1 plan read is not the helper's own: (v1, nonce) -> (the request's headers, its nonce parameter).
_NOT_THE_HELPERS = {
    "unsigned": lambda v1, nonce: ({}, nonce),
    "wrong-key": lambda v1, nonce: (_plan_headers(v1, _NETWORK_PLAN, nonce, key=bytes(32)), nonce),
    "old": lambda v1, nonce: (_plan_headers(v1, _NETWORK_PLAN, nonce,
                                            stamp=int(time.time()) - v1.link.REPORT_FRESH_SECONDS - 5), nonce),
    "nonce-mismatch": lambda v1, nonce: (_plan_headers(v1, _NETWORK_PLAN, nonce), _nonce()),
    "replayed": _replayed,
    "other-plans-path": lambda v1, nonce: (_plan_headers(v1, "/api/v1/helper/plans/files", nonce), nonce),
}


@pytest.mark.parametrize("why", sorted(_NOT_THE_HELPERS))
def test_a_v1_plan_read_that_is_not_the_helpers_own_signed_request_is_refused(v1, why):
    headers, param = _NOT_THE_HELPERS[why](v1, _nonce())
    refused = v1.client.get(f"{_NETWORK_PLAN}?nonce={param}", headers=headers)
    assert refused.status_code == 401, refused.text
    assert "plan request" in refused.json()["error"]
    assert v1.link.SIGNATURE_HEADER not in refused.headers


def test_a_v1_report_with_a_v2_signature_is_recorded_as_the_old_route_records_it(v1, monkeypatch):
    enforcer_status = load_blackbox("shields.network.protect.enforcer_status")
    # The card counts a report only from an installed helper (FIX-0566).
    monkeypatch.setattr(enforcer_status.system_helper, "installed", lambda: True)

    def report(last_error: str) -> bytes:
        return json.dumps({"running": True, "dns_active": False, "firewall_active": False, "last_error": last_error}).encode()

    old_body, new_body = report("seen by the old route"), report("seen by the v1 route")
    old = v1.client.post("/api/shields/network-shield/api/enforcer-report", content=old_body,
                         headers=_report_headers(v1, old_body, _nonce()))
    new = v1.client.post("/api/v1/helper/reports/network", content=new_body, headers=_report_headers(v1, new_body, _nonce()))
    assert old.status_code == 200 and new.status_code == 200, (old.text, new.text)
    assert set(new.json()) == set(old.json())
    assert enforcer_status.summary()["last_error"] == "seen by the v1 route"
    files_body = b'{"events":[]}'
    old_files = v1.client.post("/api/shields/file-shield/api/file-report", content=files_body,
                               headers=_report_headers(v1, files_body, _nonce()))
    new_files = v1.client.post("/api/v1/helper/reports/files", content=files_body,
                               headers=_report_headers(v1, files_body, _nonce()))
    assert new_files.status_code == 200, new_files.text
    assert old_files.json() == new_files.json()


@pytest.mark.parametrize("path", REPORTS)
def test_an_unsigned_v1_report_is_refused(v1, path):
    body = b'{"running":true,"dns_active":false,"firewall_active":false,"events":[]}'
    refused = v1.client.post(path, content=body, headers={"content-type": "application/json"})
    assert refused.status_code == 401, refused.text
    assert "not signed by this Mac's system protection helper" in refused.json()["error"]


def test_the_v1_helper_rows_need_no_change_token_but_the_old_plan_routes_stay_open_to_old_helpers(v1):
    """The gate's part: neither the old nor the v1 helper routes carry the session token (the helper holds the key,
    not the token). The v1 plan read is the stricter one: it must be signed, the old one need not be (until M7)."""
    nonce = _nonce()
    path = "/api/v1/helper/plans/system"
    assert v1.client.get(f"{path}?nonce={nonce}", headers=_plan_headers(v1, path, nonce)).status_code == 200
    assert v1.client.get(f"{PLANS[path]}?nonce={_nonce()}").status_code == 200
    assert v1.client.get(f"{path}?nonce={_nonce()}").status_code == 401
