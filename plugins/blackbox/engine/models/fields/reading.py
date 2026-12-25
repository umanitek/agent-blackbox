"""``read_record(model, data)``: a request body as a public record, strictly — the fields the record declares, each
of its type and, where the record names them, one of its values; nothing else gets in.

Usage::

    change = read_record(models.PermissionChange, json.loads(body))   # raises BadRecord with words for the caller
    # BadRecord.param names the field refused: "mode", a nested record's "scope.folder", a list item's "rules[2]"

A field left out takes the record's default; a required one left out, an unknown field, a wrong type or a value the
record does not allow is refused (the handler answers 400 ``invalid_request`` with the words). A nested record is
read the same way. ``bool`` is never read as a number, a number never as text. A number is never negative, NaN or
infinite: every number a v1 write takes is a count, a time, a port, a length or a sequence (the engine SDK's
every-call test found writes that took -1).
"""

from __future__ import annotations

import math
from typing import Any, Mapping

from .schema import FieldFact, fields_of

_TYPES = {"str": str, "int": int, "float": (int, float), "bool": bool}


class BadRecord(ValueError):
    """The body is not this record: the message says why, for the caller, and ``param`` names the field refused
    ("" when the body as a whole is wrong), as the error envelope's ``param``."""

    def __init__(self, message: str, *, param: str = "") -> None:
        super().__init__(message)
        self.param = param


def _inside(where: str, bad: BadRecord) -> BadRecord:
    """*bad*, refused inside the field *where*: its ``param`` gets *where* in front."""
    return BadRecord(str(bad), param=f"{where}.{bad.param}" if bad.param else where)


def _value(fact: FieldFact, value: Any) -> Any:
    if value is None:
        if fact.optional:
            return None
        raise BadRecord(f"{fact.name} can not be empty", param=fact.name)
    if fact.many:
        if not isinstance(value, list):
            raise BadRecord(f"{fact.name} is a list", param=fact.name)
        return tuple(_one(fact, each, f"{fact.name}[{index}]") for index, each in enumerate(value))
    return _one(fact, value, fact.name)


def _one(fact: FieldFact, value: Any, where: str) -> Any:
    if fact.kind == "record":
        try:
            return read_record(fact.inner, value)
        except BadRecord as bad:
            raise _inside(where, bad) from None
    if fact.kind == "object":   # a JSON object a record carries whole (an add-on's own body, DEC-346)
        if not isinstance(value, dict):
            raise BadRecord(f"{fact.name} is a JSON object", param=where)
        return dict(value)
    wanted = _TYPES.get(fact.kind)
    if wanted is None or isinstance(value, bool) and fact.kind != "bool" or not isinstance(value, wanted):
        raise BadRecord(f"{fact.name} is a {fact.kind}", param=where)
    if fact.kind in ("int", "float") and not 0 <= value < math.inf:   # NaN fails both comparisons
        raise BadRecord(f"{fact.name} is a finite number, 0 or more", param=where)
    if fact.choices and value not in fact.choices:
        raise BadRecord(f"{fact.name} is one of: {', '.join(fact.choices)}", param=where)
    return float(value) if fact.kind == "float" else value


def read_record(model: type, data: Any) -> Any:
    if not isinstance(data, Mapping):
        raise BadRecord(f"a {model.__name__} is a JSON object")
    facts = {fact.name: fact for fact in fields_of(model)}
    unknown = sorted(set(data) - set(facts))
    if unknown:
        raise BadRecord(f"{model.__name__} has no field {unknown[0]}", param=str(unknown[0]))
    missing = [name for name, fact in facts.items() if fact.required and name not in data]
    if missing:
        raise BadRecord(f"{model.__name__} needs {missing[0]}", param=missing[0])
    return model(**{name: _value(facts[name], value) for name, value in data.items()})


__all__ = ["BadRecord", "read_record"]
