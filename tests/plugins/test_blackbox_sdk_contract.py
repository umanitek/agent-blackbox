"""The v1 contract, run against the FakeEngine — and against the real v1 app once it is served (P4), so the
fake can not drift from the engine (engine SDK design §5.5; P3).

Contracts (for every engine in ENGINES):
- an owner client connects with the proof and gets typed answers that match the committed spec;
- an agent may check but never change state (403 ``agent_cannot_change``) and never reads owner-only data;
- an unidentified caller reads no findings (401) — every read needs a credential (DEC-276);
- a held change answers 428 with an approval the owner can read; once approved, the same change sent again
  applies, once;
- findings page with a cursor; an unknown route is a 404 envelope with a help link;
- every route the FakeEngine serves is in the spec with the same method and scopes.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

SDK = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "sdk"
if str(SDK / "python") not in sys.path:
    sys.path.insert(0, str(SDK / "python"))

from blackbox import errors, models, routes
from blackbox.testing import FakeEngine

SPEC = json.loads((SDK / "openapi.json").read_text(encoding="utf-8"))
#: The engines the suite runs against. P4 adds the real v1 app (TestClient on a temp home).
ENGINES = {"fake": FakeEngine}


def _schema(name: str) -> dict:
    return SPEC["components"]["schemas"][name]


def _matches(value: object, schema: dict) -> bool:
    """A small check of *value* against a spec schema: types, enums, required fields, nested records."""
    if "$ref" in schema:
        return _matches(value, _schema(schema["$ref"].rsplit("/", 1)[1]))
    if "anyOf" in schema:
        return any(_matches(value, option) for option in schema["anyOf"])
    kind = schema.get("type")
    checks = {"string": str, "integer": int, "number": (int, float), "boolean": bool, "null": type(None),
              "array": list, "object": dict}
    if kind and not isinstance(value, checks[kind]):
        return False
    if "enum" in schema and value not in schema["enum"]:
        return False
    if kind == "array":
        return all(_matches(item, schema["items"]) for item in value)
    if kind == "object" and "properties" in schema:
        if any(name not in value for name in schema.get("required", ())):
            return False
        return all(_matches(value[name], sub) for name, sub in schema["properties"].items() if name in value)
    return True


@pytest.fixture(params=sorted(ENGINES))
def running(request, monkeypatch):
    for name in ("BLACKBOX_HOME", "BLACKBOX_PORT", "HTTP_PROXY", "http_proxy"):
        monkeypatch.delenv(name, raising=False)
    with ENGINES[request.param]() as engine:
        yield engine


def test_an_owner_connects_and_gets_answers_that_match_the_spec(running):
    bb = running.connect()
    assert bb.scope == "owner"
    answer = bb.request("POST", "/api/v1/check", body={"tool": "bash", "args": {"command": "ls"}})
    assert _matches(answer.body, _schema("Verdict"))
    assert models.Verdict.from_json(answer.body).decision == "allow"


def test_a_scripted_block_comes_back_as_a_block(running):
    running.script_check(models.Verdict(decision="block", reason="verified threat", message="stopped"))
    body = running.connect().request("POST", "/api/v1/check", body={"tool": "bash"}).body
    assert models.Verdict.from_json(body).decision == "block"


def test_an_agent_may_check_but_never_change(running):
    bb = running.connect(as_agent=True)
    assert bb.scope == "agent"
    bb.request("POST", "/api/v1/check", body={"tool": "bash"})
    with pytest.raises(errors.ScopeRefused) as raised:
        bb.request("POST", "/api/v1/settings", body={"mode": "audit"})
    assert raised.value.code == "agent_cannot_change"
    with pytest.raises(errors.ScopeRefused):
        bb.request("GET", "/api/v1/settings")


def test_an_unidentified_caller_reads_no_findings(running):
    running.callers_are_unidentified = True
    bb = running.connect(as_agent=True)
    bb.request("POST", "/api/v1/check", body={"tool": "bash"})
    with pytest.raises(errors.NotAuthorized):
        bb.request("GET", "/api/v1/findings")


def test_a_held_change_waits_for_the_person(running):
    running.hold_changes = True
    bb = running.connect()
    answer = bb.request("POST", "/api/v1/settings", body={"mode": "audit"})
    assert answer.status == 428
    approval = models.Approval.from_json(answer.body["approval"])
    read = bb.request("GET", f"/api/v1/approvals/{approval.id}").body
    assert models.Approval.from_json(read).state == "waiting"
    assert models.Settings.from_json(bb.request("GET", "/api/v1/settings").body).mode == "block"
    running.approve(approval.id)
    assert models.Approval.from_json(bb.request("GET", f"/api/v1/approvals/{approval.id}").body).state == "approved"
    assert models.Settings.from_json(bb.request("GET", "/api/v1/settings").body).mode == "block"   # not until sent again
    resent = bb.request("POST", "/api/v1/settings", body={"mode": "audit"})
    assert resent.status == 200 and models.Settings.from_json(resent.body).mode == "audit"
    assert bb.request("POST", "/api/v1/settings", body={"mode": "audit"}).status == 428   # an approval applies once


def test_findings_page_with_a_cursor(running):
    for number in range(3):
        running.add_finding(models.Finding(id=f"f-{number}", category="dependency", severity="high"))
    bb = running.connect()
    first = bb.request("GET", "/api/v1/findings", query={"limit": "2"}).body
    assert [item["id"] for item in first["items"]] == ["f-0", "f-1"] and first["next_cursor"]
    second = bb.request("GET", "/api/v1/findings", query={"limit": "2", "cursor": first["next_cursor"]}).body
    assert [item["id"] for item in second["items"]] == ["f-2"] and second["next_cursor"] is None
    assert _matches(first["items"][0], _schema("Finding"))


def test_an_unknown_route_is_a_typed_404(running):
    with pytest.raises(errors.NotFound) as raised:
        running.connect().request("GET", "/api/v1/nothing-here")
    assert raised.value.doc_url.endswith("/docs/errors/not_found") and raised.value.request_id


def test_every_route_the_fake_serves_is_in_the_spec_with_its_scopes():
    for route in routes.ROUTES:
        operation = SPEC["paths"][route.path][route.method.lower()]
        assert operation["operationId"] == route.operation
        assert tuple(operation["x-blackbox-scopes"]) == route.scopes
    assert set(FakeEngine.SERVED) <= {route.operation for route in routes.ROUTES}


def test_the_spec_says_the_owner_header_carries_a_derived_bearer_never_the_raw_key():
    """A client written from the spec alone must not send the owner key to whatever answers the port (the
    code-quality review): the header carries the bearer the clients derive, only after the engine proved itself."""
    from blackbox import proof
    scheme = json.loads((SDK / "openapi.json").read_text(encoding="utf-8"))["components"]["securitySchemes"]["ownerKey"]
    words = scheme["description"]
    assert "never the key itself" in words and f'"{proof.BEARER_CONTEXT}"' in words
    assert f'"{proof.PROOF_KEY_CONTEXT}"' in words and "nonce" in words
