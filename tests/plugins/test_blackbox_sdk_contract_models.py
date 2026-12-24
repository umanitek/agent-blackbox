"""The engine SDK's contract: one source of typed models and v1 routes, a committed spec and client models
generated from it (engine SDK design §5.1–§5.3, DEC-263, DEC-274, DEC-276; part P2).

Contracts:
- the committed ``sdk/openapi.json``, ``sdk/python/blackbox/models.py`` and ``routes.py`` are exactly
  what the source generates (a drift test: edit the source, regenerate, commit both);
- no route that changes state accepts the agent scope, except an agent's own ask (an agent can never
  loosen its own permissions, design §4 rule 1); only owner changes may be held for the person;
- every read but health needs a credential (DEC-276): the unidentified scope reaches health, check
  and threat status only;
- every route is under /api/v1/, unique, documented (summary, tag), and names only known models;
- the client models parse nested models into models and lists into tuples, and keep what a newer
  engine adds in ``.extra`` (additive versioning never breaks an older client);
- a verdict's decision is one of allow / flag / ask / block, and a finding's tier never says "public".
"""

from __future__ import annotations

import dataclasses
import json
import sys
from pathlib import Path

import pytest

from plugins.blackbox import engine
from plugins.blackbox.engine import contract, models

ROOT = Path(__file__).resolve().parents[2]
SDK = ROOT / "plugins" / "blackbox" / "sdk"
if str(SDK / "python") not in sys.path:
    sys.path.insert(0, str(SDK / "python"))

from blackbox import models as client_models


def test_the_committed_spec_is_what_the_source_generates():
    committed = (SDK / "openapi.json").read_text(encoding="utf-8")
    assert committed == contract.openapi_text(), "run: python -m plugins.blackbox.engine.contract"


def test_the_committed_client_models_are_what_the_source_generates():
    committed = (SDK / "python" / "blackbox" / "models.py").read_text(encoding="utf-8")
    assert committed == contract.python_models_text(), "run: python -m plugins.blackbox.engine.contract"


def test_the_committed_client_record_base_is_what_the_source_generates():
    committed = (SDK / "python" / "blackbox" / "_record.py").read_text(encoding="utf-8")
    assert committed == contract.python_record_text(), "run: python -m plugins.blackbox.engine.contract"


def test_every_generated_model_part_is_committed_and_no_stale_one_is_left():
    """The client's models follow the engine's records file by file (the size alarm, both sides): every part the
    generator writes is committed byte for byte, ``models.py`` re-exports each, and a generated part the generator
    no longer writes (a records module merged or renamed) is not left behind to be imported."""
    folder = SDK / "python" / "blackbox"
    parts = contract.python_model_parts()
    assert parts, "the engine's records are split; so are the client's"
    for name, text in parts.items():
        assert (folder / name).read_text(encoding="utf-8") == text, f"{name}: run python -m plugins.blackbox.engine.contract"
    on_disk = {path.relative_to(folder).as_posix() for path in (folder / "_models").rglob("*.py")}
    assert not list(folder.glob("_*_models.py")), "a part left at the client's top (it lives in _models/)"
    assert on_disk == set(parts), on_disk ^ set(parts)
    assert set(client_models.__all__) == set(models.MODELS) and all(hasattr(client_models, n) for n in models.MODELS)


def test_the_committed_client_routes_are_what_the_source_generates():
    committed = (SDK / "python" / "blackbox" / "routes.py").read_text(encoding="utf-8")
    assert committed == contract.python_routes_text(), "run: python -m plugins.blackbox.engine.contract"


def test_no_change_route_accepts_an_agent_but_its_own_ask():
    agent_changes = {route.operation for route in contract.ROUTES
                     if route.changes and contract.AGENT in route.scopes}
    assert agent_changes == {"permissions.request"}


def test_only_owner_changes_may_be_held():
    for route in contract.ROUTES:
        if route.may_hold:
            assert route.changes and route.scopes == (contract.OWNER,), route.operation


def test_the_unidentified_scope_reaches_health_check_threat_status_hook_events_and_the_helper_only():
    """``hooks.event`` is the hook runner's event: open without a token as ``/api/agent-hooks/event`` always was, its
    handler records an event only when the agent's own runner sent it (DEC-144) — so it widens nothing. The root
    helper's rows (design §14) prove the helper by its key on every call (a signed plan request, a v2-signed report),
    as their old shield routes do, and are internal: no public client calls them."""
    reached = {route.operation for route in contract.ROUTES if contract.UNIDENTIFIED in route.scopes}
    helper = {route.operation for route in contract.ROUTES if route.tag == "helper"}
    assert len(helper) == 7 and all(route.internal for route in contract.ROUTES if route.operation in helper)
    assert reached == {"health.get", "check.run", "threats.status", "hooks.event"} | helper


def test_every_route_is_v1_unique_documented_and_typed():
    seen, operations = set(), set()
    known = set(models.MODELS)
    for route in contract.ROUTES:
        assert route.path.startswith("/api/v1/"), route.path
        assert (route.method, route.path) not in seen
        assert route.operation not in operations
        seen.add((route.method, route.path))
        operations.add(route.operation)
        assert route.summary and route.tag and route.scopes
        # An internal row (the root helper's) answers the shield's own bytes, never a public record.
        assert (route.response == contract.RAW if route.internal else route.response in known), route.operation
        assert route.request is None or route.request in known


def test_every_model_is_documented_and_every_field_has_a_supported_type():
    for name, model in models.MODELS.items():
        assert (model.__doc__ or "").strip(), name
        schema = models.json_schema(model)   # raises on an unsupported type
        assert schema["type"] == "object" and schema["description"]


def test_the_spec_names_every_route_and_model():
    spec = json.loads(contract.openapi_text())
    assert spec["openapi"].startswith("3.")
    assert spec["info"]["version"] == contract.API_VERSION
    assert set(spec["components"]["schemas"]) >= set(models.MODELS)
    operations = {op["operationId"] for path in spec["paths"].values() for op in path.values()}
    assert operations == {route.operation for route in contract.ROUTES}


def test_the_decision_and_tier_choices():
    assert models.choices(models.Verdict, "decision") == ("allow", "flag", "ask", "block")
    assert "public" not in models.choices(models.Finding, "tier")


def test_the_client_parses_nested_models_and_keeps_what_it_does_not_know():
    verdict = client_models.Verdict.from_json({
        "decision": "block", "checked": True, "reason": "verified threat", "message": "stopped",
        "findings": [{"id": "f-1", "category": "dependency", "severity": "high", "title": "t", "tier": "verified",
                      "confirmed": True, "new_in_v1_9": "kept"}],
        "overridden": False, "doc_url": "", "added_by_a_newer_engine": 7,
    })
    assert isinstance(verdict.findings, tuple) and isinstance(verdict.findings[0], client_models.Finding)
    assert verdict.findings[0].extra == {"new_in_v1_9": "kept"}
    assert verdict.extra == {"added_by_a_newer_engine": 7}
    assert verdict.ask_id is None


def test_the_client_fills_defaults_for_missing_optional_fields():
    health = client_models.Health.from_json({"state": "on", "api": "v1", "engine_version": "1.10.0", "home": "/h",
                                             "instance_id": "i"})
    assert health.proof is None and health.extra == {}


def test_the_engine_package_exports_its_contract():
    assert engine.contract is contract and engine.models is models


@pytest.mark.parametrize("name", sorted(models.MODELS))
def test_each_client_model_has_the_source_fields(name):
    source = [field.name for field in models.fields_of(models.MODELS[name])]
    client = [item.name for item in dataclasses.fields(getattr(client_models, name)) if item.name != "extra"]
    assert client == source


def test_every_record_is_built_by_the_client_from_its_required_fields_alone():
    """A part that names a record it can not see (one held in models.py, which imports every part first) fails here,
    not in a developer's import: every engine record exists in the client and builds from an answer holding only its
    required fields (every field the engine may leave out takes its default)."""
    for name, model in models.MODELS.items():
        required = {fact.name: None for fact in models.fields_of(model) if fact.required}
        built = getattr(client_models, name).from_json(required)
        assert type(built).__name__ == name, name
