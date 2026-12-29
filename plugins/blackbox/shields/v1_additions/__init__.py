"""An add-on's opt-in, typed additions to a shield on the engine's v1 API (DEC-346, reviewed: BE1-BE4).

The core names no addition: an add-on registers each endpoint it wants on v1 (``Registrar.add_v1``) and the engine
serves them under three generic routes (``engine.additions``), owner only. One :class:`V1Addition` says:

* ``shield_id`` / ``name`` — whose and which (``name`` as a shield endpoint's: lower-case words and hyphens);
* ``method`` — ``GET`` reads and NEVER changes anything (no side effects: a GET may be sent again, prefetched or sent
  by the read-only view); ``POST`` changes. A GET named like a write of the same shield is refused (BE3);
* ``record`` — the frozen dataclass the handler returns; its fields are plain values (str, int, float, bool), an
  ``Optional`` of one, a ``tuple[X, ...]`` (of one of those, never of optionals or tuples), a ``Mapping[str, Any]`` or
  another such frozen dataclass. The engine serves
  its JSON Schema, so a client decodes it typed without the core spec naming it;
* ``handler(context, params_or_body) -> record`` — called with the dashboard's ``ShieldContext``; a GET gets the query
  (only the names in ``params``), a POST the JSON body. Long work goes through a job (the shields' ``*-job`` writes),
  never inside the call: the engine stops waiting at its limit;
* ``weakens(body) -> reasons`` / ``unbound`` — a POST that can turn protection down, and the body fields its approval
  never binds (LES-330). ONE judge per write (BE1): when the add-on also serves the write on the old route
  (``ShieldApi.writes``), that route's judge and field list judge the addition too, and the addition may bring
  neither; a v1-only write brings its own, and it joins the shield's API judges, so the approvals gate reads one place;
* ``viewer(record) -> record`` — the read-only view's reduction of a GET; without one the view never sees the addition.

Usage (an add-on's ``register``)::

    registrar.add_v1(V1Addition(shield_id="file-shield", name="downloads", method="GET", record=Downloads,
                                handler=downloads, params=("folder",)))
"""

from __future__ import annotations

import collections.abc
import dataclasses
import re
import typing
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping, Optional

from ..shield_api import NAME_PATTERN, ShieldApi

METHODS = ("GET", "POST")
#: The query name the v1 route itself reads (which addition): never one of an addition's own.
RESERVED_PARAM = "name"
_NAME = re.compile(NAME_PATTERN)
_SHIELD_ID = re.compile(r"[a-z][a-z0-9-]{0,31}")
_PARAM = re.compile(r"[a-z][a-z0-9_]{0,31}")
_PLAIN = (str, int, float, bool)


@dataclass(frozen=True)
class V1Addition:
    """One endpoint an add-on serves on v1 (module doc)."""

    shield_id: str
    name: str
    method: str
    record: type
    handler: Callable[[Any, Mapping[str, Any]], Any]
    params: tuple[str, ...] = ()
    weakens: Optional[Callable[[Mapping[str, Any]], Iterable[str]]] = None
    unbound: frozenset[str] = frozenset()
    viewer: Optional[Callable[[Any], Any]] = None


def _readable(hint: Any, seen: frozenset[type] = frozenset()) -> bool:
    """True when the clients can read a field of type *hint* (module doc). WHY here and not the engine's schema
    reader: shields may not import the engine; the engine builds the schema itself and refuses again if it can not."""
    origin, args = typing.get_origin(hint), typing.get_args(hint)
    if origin is typing.Union:
        return len(args) == 2 and type(None) in args and _readable(next(a for a in args if a is not type(None)), seen)
    if origin is tuple:   # one level: a tuple of optionals or of tuples has no client shape (the engine refuses it too)
        nested = typing.get_origin(args[0]) in (tuple, typing.Union) if args else False
        return len(args) == 2 and args[1] is Ellipsis and not nested and _readable(args[0], seen)
    if origin in (collections.abc.Mapping, dict):
        return bool(args) and args[0] is str
    if hint in _PLAIN:
        return True
    return isinstance(hint, type) and _record(hint, seen)


def _record(model: type, seen: frozenset[type] = frozenset()) -> bool:
    if model in seen or not dataclasses.is_dataclass(model) or not model.__dataclass_params__.frozen:
        return False
    hints = typing.get_type_hints(model)
    return all(_readable(hints[item.name], seen | {model}) for item in dataclasses.fields(model))


def checked(addition: V1Addition) -> V1Addition:
    """*addition*, or ValueError / TypeError naming what is wrong with it on its own."""
    where = f"v1 addition {addition.shield_id}/{addition.name}"
    if not _SHIELD_ID.fullmatch(addition.shield_id) or not _NAME.fullmatch(addition.name):
        raise ValueError(f"{where}: a shield id and an endpoint name of lower-case words and hyphens")
    if addition.method not in METHODS:
        raise ValueError(f"{where}: the method is GET or POST")
    if not isinstance(addition.record, type) or not _record(addition.record):
        raise TypeError(f"{where}: the record is a frozen dataclass of fields the clients can read")
    if not callable(addition.handler) or not all(_PARAM.fullmatch(name) and name != RESERVED_PARAM
                                                 for name in addition.params):
        raise ValueError(f"{where}: a handler, and query names of lower-case words (never {RESERVED_PARAM!r})")
    if addition.method == "GET" and (addition.weakens is not None or addition.unbound):
        raise ValueError(f"{where}: a GET only reads, so it has no judge")
    if addition.method == "POST" and (addition.viewer is not None or addition.params):
        raise ValueError(f"{where}: a POST takes a body, and the read-only view never sends one")
    return addition


def clash(addition: V1Addition, api: Optional[ShieldApi]) -> str:
    """Why *addition* may not be served beside the shield's (merged) *api*; "" when it may (BE1, BE3)."""
    writes = api.writes if api is not None else {}
    where = f"v1 addition {addition.shield_id}/{addition.name}"
    if addition.method == "GET" and addition.name in writes:
        return f"{where}: a GET named like the shield's write {addition.name!r} (a GET only reads)"
    if addition.method == "POST" and addition.name in writes and (addition.weakens is not None or addition.unbound):
        return f"{where}: the old route's judge judges this write; the addition may not bring its own"
    return ""


def judges(additions: Iterable[V1Addition], writes: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, frozenset[str]]]:
    """The judges and unbound fields of the v1-only writes among *additions* (none for a write *writes* already has:
    its old route's judge stands, BE1), to join the shield's API."""
    own = [addition for addition in additions if addition.method == "POST" and addition.name not in writes]
    return ({addition.name: addition.weakens for addition in own if addition.weakens is not None},
            {addition.name: frozenset(addition.unbound) for addition in own if addition.unbound})


__all__ = ["METHODS", "V1Addition", "checked", "clash", "judges"]
