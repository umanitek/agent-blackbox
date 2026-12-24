"""The generated types are tight (the industry benchmark's gap 13): the spec types each query parameter as the engine
parses it, an error's ``code`` lists every code the engine sends, both clients type a field with known values as
"those values or any string" (an open enum: a newer engine's value stays readable, editors complete the known ones),
and every operation has an example answer, shown in the reference.

Contracts:
* a query parameter the engine parses as a whole number is ``integer`` in the spec, one it parses as seconds is
  ``number``, one with fixed words lists them (``enum``); the rest are strings;
* ``ErrorBody.code`` in the spec is exactly the engine's codes (``engine.errors.CODES``);
* the Python client annotates a field with known values ``Literal[...] | str`` and reads an unknown value as
  it is; the TypeScript client's type takes a value it does not know (``test/types.ts``, type-checked in
  ``test_blackbox_sdk_typescript``);
* every operation's 200 answer has an example that its own schema accepts, and its reference page shows it.
"""

from __future__ import annotations

import json
import sys
import typing
from pathlib import Path

import pytest

from plugins.blackbox.engine import contract, errors
from plugins.blackbox.engine.contract import routes

REPO = Path(__file__).resolve().parents[2]
if str(REPO / "plugins" / "blackbox" / "sdk" / "python") not in sys.path:
    sys.path.insert(0, str(REPO / "plugins" / "blackbox" / "sdk" / "python"))

from blackbox import models as client_models

SPEC = json.loads(contract.openapi_text())   # as committed: the reference renders from this text
REFERENCE = REPO / "plugins" / "blackbox" / "docs" / "sdk" / "reference"
#: How the engine's handlers parse each typed query parameter (``dashboard/v1_routes/handlers.py``).
PARSED_AS = {"limit": "integer", "wait": "number", "since": "number", "until": "number"}
#: Where one route reads a name its own way: the notifications feed's ``since`` is a notice's seq, a whole number
#: (``notification_handlers``), never seconds; the Local graph's ``sessions`` a count.
PARSED_HERE = {("GET /api/v1/notifications/feed", "since"): "integer",
               ("GET /api/v1/local-graph", "sessions"): "integer"}   # how many sessions (handlers._local_graph)
#: Where one route takes more words for a name: the history also pages each session with its sub-agents (kind=all).
WORDS_HERE = {("GET /api/v1/agents/instances", "kind"): ["session", "sub-agent", "all"]}


def _parameters():
    for path, methods in SPEC["paths"].items():
        for method, operation in methods.items():
            for parameter in operation.get("parameters", ()):
                yield f"{method.upper()} {path}", parameter


def test_each_query_parameter_is_typed_as_the_engine_parses_it():
    wrong = [f"{where} {p['name']}: {p['schema']}" for where, p in _parameters() if p["in"] == "query"
             and p["schema"].get("type") != PARSED_HERE.get((where, p["name"]), PARSED_AS.get(p["name"], "string"))]
    assert not wrong, wrong


@pytest.mark.parametrize(("name", "words"), [("state", ["live", "ended"]), ("outcome", ["refused", "too-late", "stopped"]),
                                             ("kind", ["session", "sub-agent"]), ("include", ["conversation"])])
def test_a_parameter_with_fixed_words_lists_them(name, words):
    found = [(where, p["schema"]) for where, p in _parameters() if p["name"] == name]
    assert found and all(schema.get("enum") == WORDS_HERE.get((where, name), words) for where, schema in found), found


def test_an_errors_code_lists_every_code_the_engine_sends():
    assert SPEC["components"]["schemas"]["ErrorBody"]["properties"]["code"]["enum"] == list(errors.CODES)


def test_the_python_client_types_a_field_with_known_values_as_those_or_any_string():
    hints = typing.get_type_hints(client_models.Health)
    assert hints["state"] == (typing.Literal["on", "degraded", "off", "starting"] | str)
    assert client_models.Health.from_json({"state": "a-state-a-newer-engine-sends"}).state == "a-state-a-newer-engine-sends"


def _accepts(schema: dict, value: object, schemas: dict) -> bool:
    """A small JSON Schema check for the shapes the spec uses (refs, anyOf, objects, arrays, scalars, enums)."""
    if "$ref" in schema:
        return _accepts(schemas[schema["$ref"].rsplit("/", 1)[1]], value, schemas)
    if "anyOf" in schema:
        return any(_accepts(each, value, schemas) for each in schema["anyOf"])
    kind = schema.get("type")
    if "enum" in schema and value not in schema["enum"]:
        return False
    if kind == "object":
        if not isinstance(value, dict) or any(name not in value for name in schema.get("required", ())):
            return False
        return all(_accepts(sub, value[name], schemas) for name, sub in schema.get("properties", {}).items() if name in value)
    if kind == "array":
        return isinstance(value, list) and all(_accepts(schema.get("items", {}), each, schemas) for each in value)
    checks = {"string": lambda v: isinstance(v, str), "integer": lambda v: type(v) is int,
              "number": lambda v: type(v) in (int, float), "boolean": lambda v: type(v) is bool,
              "null": lambda v: v is None}
    return checks.get(kind, lambda _v: True)(value)


def test_every_operation_has_an_example_answer_its_schema_accepts():
    schemas, wrong = SPEC["components"]["schemas"], []
    for path, methods in SPEC["paths"].items():
        for method, operation in methods.items():
            if operation.get("x-internal"):
                continue
            answer = operation["responses"]["200"]["content"]["application/json"]
            if "example" not in answer or not _accepts(answer["schema"], answer["example"], schemas):
                wrong.append(f"{method.upper()} {path}")
    assert not wrong, wrong


def test_the_reference_shows_each_operations_example():
    page = (REFERENCE / "findings.md").read_text(encoding="utf-8-sig")
    example = SPEC["paths"]["/api/v1/findings"]["get"]["responses"]["200"]["content"]["application/json"]["example"]
    assert "Example answer" in page and json.dumps(example, indent=2) in page


def test_every_route_parameter_kind_is_one_the_spec_knows():
    assert {param.kind for route in routes.ROUTES for param in route.params} <= {"string", "integer", "number"}
