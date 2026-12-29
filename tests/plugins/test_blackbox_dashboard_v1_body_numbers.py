"""Every number a v1 write reads from its body, on the real dashboard app: never negative, never a fraction where the
contract says integer, never NaN or infinity; refused with a 400 ``invalid_request`` naming the field.

The engine SDK's every-call test found three writes that took a negative number (Network Shield's remote settings'
window and block minutes, the notification lease's seconds, the delivered mark's seq). Every number field of every
v1 write's request record is a count, a time, a port, a length or a sequence: none is negative. The walk below reads
the contract itself (every route with a request record, every integer or number field, nested records and lists
included), so a new write is covered with no list kept by hand (the same walk the query values have,
test_blackbox_dashboard_v1_query_values.py).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

import pytest

from _v1_app import as_plain_program, build_v1

#: What no number field takes: a sign, and the floats that are not finite.
BAD_NUMBERS = (-1, float("nan"), float("inf"))
#: What an integer field also refuses: a fraction.
BAD_INTEGERS = (1.5,)


def _sample(model: type) -> dict:
    """A body every required field of *model* is filled in (a value of its type), the rest left to their defaults."""
    from plugins.blackbox.engine.models.fields.schema import fields_of
    body: dict = {}
    for fact in fields_of(model, inline=True):
        if not fact.required:
            continue
        one = (_sample(fact.inner) if fact.kind == "record" else fact.choices[0] if fact.choices
               else {"str": "x", "int": 1, "float": 1.0, "bool": False, "object": {}, "map": {}}.get(fact.kind, "x"))
        body[fact.name] = [one] if fact.many else one
    return body


#: One step down a body: the field's name, whether it is a list (its first item is taken), and the record a step into
#: a nested record holds (None for the number field itself).
Step = tuple[str, bool, object]


def _number_fields(model: type, param: str = "", path: tuple = ()) -> list[tuple[str, str, tuple]]:
    """(the field's param as an error names it, its kind, its path as Steps) for every number field of *model*: in
    nested records and in records nested in lists too (review: a number added there later is walked with no change
    here), the list's first item standing for every item."""
    from plugins.blackbox.engine.models.fields.schema import fields_of
    found = []
    for fact in fields_of(model, inline=True):
        named = param + fact.name + ("[0]" if fact.many else "")
        if fact.kind in ("int", "float"):
            found.append((named, fact.kind, (*path, (fact.name, fact.many, None))))
        elif fact.kind == "record":
            found += _number_fields(fact.inner, named + ".", (*path, (fact.name, fact.many, fact.inner)))
    return found


def _cases() -> list[tuple[str, str, str, str, tuple, object]]:
    from plugins.blackbox.engine import models
    from plugins.blackbox.engine.contract import ROUTES
    out = []
    for route in ROUTES:
        model = getattr(models, route.request or "", None)
        if route.method != "POST" or model is None:
            continue
        for param, kind, path in _number_fields(model):
            for value in BAD_NUMBERS + (BAD_INTEGERS if kind == "int" else ()):
                out.append((route.path, route.request, param, kind, path, value))
    return out


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _body(model_name: str, path: tuple, value: object) -> dict:
    """The model's sample body with the number at *path* set to *value* (a list item: the list's first item)."""
    from plugins.blackbox.engine import models
    body = _sample(getattr(models, model_name))
    where = body
    for name, many, inner in path[:-1]:
        if many:
            items = where.get(name) or [_sample(inner)]
            where[name] = items
            where = items[0]
        else:
            where = where.setdefault(name, _sample(inner))
    name, many, _inner = path[-1]
    where[name] = [value] if many else value
    return body


@pytest.mark.parametrize(("route", "record", "param", "kind", "path", "value"), _cases(), ids=lambda value: str(value))
def test_every_number_a_v1_write_reads_refuses_a_sign_a_fraction_where_whole_and_nan(v1, route, record, param, kind,
                                                                                         path, value):
    from fastapi.testclient import TestClient
    as_plain_program(v1)
    client = TestClient(v1.app, base_url=str(v1.client.base_url), raise_server_exceptions=False)
    body = json.dumps(_body(record, path, value))   # NaN and Infinity as Python's json writes them
    answer = client.post(route.replace("{id}", "file-shield"), content=body,
                         headers={"X-Blackbox-Token": v1.bearer, "Content-Type": "application/json"})
    assert answer.status_code == 400, (route, param, value, answer.status_code, answer.text[:300])
    error = answer.json()["error"]
    assert (error["code"], error["param"]) == ("invalid_request", param), error


def test_the_walk_reaches_the_three_fields_the_sdk_test_found():
    names = {(record, param) for _route, record, param, _kind, _path, _value in _cases()}
    assert {("RemoteSettingsChange", "brute_force_window_minutes"), ("RemoteSettingsChange", "brute_force_block_minutes"),
            ("LeaseRequest", "seconds"), ("DeliveredMark", "seq")} <= names



@dataclass(frozen=True)
class _Item:
    """A stand-in record held in a list, with a number (module level: the hints are read by name)."""
    name: str
    count: int = 0


@dataclass(frozen=True)
class _Inner:
    seconds: float = 0.0


@dataclass(frozen=True)
class _Outer:
    items: tuple[_Item, ...] = ()
    inner: _Inner = field(default_factory=_Inner)


def test_the_walk_descends_into_records_nested_in_records_and_in_lists():
    """A number added later to a record held in a list (SettingsChange.categories, ShieldSettingsChange.values hold
    none today) is walked, and its body is built, with no change to this file."""
    walked = {param: path for param, _kind, path in _number_fields(_Outer)}
    assert set(walked) == {"items[0].count", "inner.seconds"}
    from plugins.blackbox.engine import models
    models.Outer = _Outer   # _body reads the record by name, as the contract names it
    try:
        assert _body("Outer", walked["items[0].count"], -1) == {"items": [{"name": "x", "count": -1}]}
        assert _body("Outer", walked["inner.seconds"], -1) == {"inner": {"seconds": -1}}
    finally:
        del models.Outer
