"""An id that holds "/", "?" or any other character is one path segment on v1, on the real app (found running the
conformance suite against the REAL engine: a scoped npm package's finding, ``@scope/name``, could never be read).
Contracts:

* a client sends an id percent-encoded as ONE segment (both clients' ``_one`` / ``one``); the engine routes on the
  still-encoded path and decodes the id once, so ``GET /api/v1/findings/<quote(id)>`` answers that finding;
* the plain spellings still route, and a path the contract does not have is still the ``not_found`` envelope.
"""

from __future__ import annotations

from urllib.parse import quote

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1

IDS = ("npm:@scope/name@1.0.0", "a/b?c=d", "urn:ioc:café.example", "100%-sure")


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    app = build_v1(tmp_path, monkeypatch)
    as_plain_program(app)
    audit = load_blackbox("audit")
    for identifier in IDS:
        audit.record(event="pre_tool_call", detail={"session_id": "20261222_101010_ids0", "tool_name": "terminal"},
                     findings=[{"identifier": identifier, "category": "dependency", "severity": "high",
                                "title": "a test finding", "evidence": "x"}])
    return app


def test_an_id_with_any_character_is_read_by_its_encoded_segment(v1):
    headers = {"X-Blackbox-Token": v1.bearer}
    for identifier in IDS:
        answer = v1.client.get(f"/api/v1/findings/{quote(identifier, safe='')}", headers=headers)
        assert answer.status_code == 200 and answer.json()["id"] == identifier, (identifier, answer.text[:200])


def test_plain_routes_still_route_and_an_unknown_path_is_not_found(v1):
    headers = {"X-Blackbox-Token": v1.bearer}
    assert v1.client.get("/api/v1/findings", headers=headers).status_code == 200
    missing = v1.client.get("/api/v1/findings/no-such-finding", headers=headers)
    assert missing.status_code == 404 and missing.json()["error"]["code"] == "not_found"
    nowhere = v1.client.get("/api/v1/no/such/route", headers=headers)
    assert nowhere.status_code == 404 and nowhere.json()["error"]["code"] == "not_found"
