"""Every engine SDK call, driven from the one table of their places (``plugins/blackbox/sdk/placement.json``), for the
tests that make each call: ``test_blackbox_sdk_every_call`` (both clients on the FakeEngines) and
``test_blackbox_sdk_every_call_real`` (bad inputs, both clients on the real engine). Test support only.

Usage::

    from tests.plugins._blackbox_every_call import CALLS, ROUTE, make, record_of
    for path, entry in CALLS.items():
        route = ROUTE[entry["op"]]          # the generated route table's row: method, path, many, changes, may_hold
        answer = make(bb, path, entry)      # the call made with the table's example arguments

A call's TypeScript spelling is its path camel-cased (:func:`camel`); its example arguments there are ``ts`` (else
``args``).
"""

from __future__ import annotations

import inspect
import json
import re
import sys
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
SDK = REPO / "plugins" / "blackbox" / "sdk"
if str(SDK / "python") not in sys.path:
    sys.path.insert(0, str(SDK / "python"))

from blackbox import events, models, routes

TABLE = json.loads((SDK / "placement.json").read_text(encoding="utf-8"))
CALLS: dict[str, dict] = TABLE["calls"]
AGENT_CALLS = frozenset(TABLE["agent"])
ROUTE = {route.operation: route for route in routes.ROUTES}
#: Calls that start a background reader instead of sending a request where they are called: held to their place by
#: the placement test; ``events.read`` and ``events.stream`` reach the same operation and are made here.
NOT_MADE = frozenset({"events.on"})
#: Extra keyword arguments that keep a call from waiting for an engine that will not change (a job that never ends, a
#: long-poll with nothing new): the call still reaches its operation and decodes its answer.
QUICK = {"jobs.wait": {"timeout": 0.3, "poll_every": 0.05}, "jobs.watch": {"timeout": 0.3, "poll_every": 0.05},
         "events.read": {"wait": 0}, "events.stream": {"wait": 0}, "agents.sessions.list": {"wait": 0},
         "notifications.feed": {"wait": 0}}
QUICK_TS = {"jobs.wait": {"timeoutMs": 300, "pollMs": 50}, "jobs.watch": {"timeoutMs": 300, "pollMs": 50},
            "events.read": {"wait": 0}, "events.stream": {"wait": 0}, "agents.sessions.list": {"wait": 0},
            "notifications.feed": {"wait": 0}}


def camel(path: str) -> str:
    return ".".join(re.sub(r"_([a-z])", lambda m: m.group(1).upper(), part) for part in path.split("."))


def target(bb: Any, path: str) -> Any:
    """The bound method at *path* on client *bb*."""
    found = bb
    for part in path.split("."):
        found = getattr(found, part)
    return found


def arguments(path: str, entry: dict, method: Any) -> tuple[list, dict]:
    """The Python call's example arguments: the table's, "x" for any other required positional parameter, and
    :data:`QUICK`'s keywords."""
    args = list(entry.get("args", []))
    required = [p for p in inspect.signature(method).parameters.values()
                if p.default is inspect.Parameter.empty and p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)]
    args += ["x"] * (len(required) - len(args))
    return args, {**entry.get("kwargs", {}), **QUICK.get(path, {})}


def make(bb: Any, path: str, entry: dict) -> Any:
    """Make the call at *path* on *bb* with its example arguments; a generator's or a stream's first item."""
    method = target(bb, path)
    args, kwargs = arguments(path, entry, method)
    return first(method(*args, **kwargs))


def record_of(operation: str) -> type:
    """The record *operation* answers with, by the generated route table (never by the method's own annotation)."""
    return getattr(models, ROUTE[operation].response)


def ts_arguments(path: str, entry: dict) -> list:
    """The TypeScript call's example arguments (the table's ``ts``, else ``args``), with :data:`QUICK_TS` merged into a
    trailing options object (or added as one)."""
    args = [dict(each) if isinstance(each, dict) else each for each in entry.get("ts", entry.get("args", []))]
    quick = QUICK_TS.get(path)
    if quick:
        if args and isinstance(args[-1], dict):
            args[-1].update(quick)
        else:
            args.append(dict(quick))
    return args


def kind_of(annotation: object) -> str:
    """What a parameter takes, by its annotation: "map", "list", "bool", "number" or "text" (a mapping of lists is a
    map; a list of records is a list)."""
    text = str(annotation)
    for word, kind in (("Mapping", "map"), ("dict", "map"), ("Sequence", "list"), ("tuple", "list"), ("list", "list"),
                       ("bool", "bool"), ("int", "number"), ("float", "number")):
        if re.search(rf"\b{word}\b", text):
            return kind
    return "text"


def first(answer: Any) -> Any:
    """*answer*, or a generator's or a stream's first item (so a call that answers lazily is made)."""
    if hasattr(answer, "__next__") or isinstance(answer, events.EventStream):
        stream = iter(answer)
        try:
            return next(stream)
        finally:
            getattr(answer, "close", lambda: None)()
    return answer


#: The calls the real-engine tests leave out: the stream rides out trouble by design (it never raises), and events.on
#: reads in the background.
NOT_HERE = NOT_MADE | {"events.stream"}
#: Odd strings: empty, a NUL, a path that climbs, 20,000 characters, an emoji.
ODD = ("", "\x00", "../../etc/passwd", "x" * 20_000, "\U0001F600")


def bad_inputs(kind: str) -> list[tuple[str, object]]:
    """(why, value) pairs of bad input for a parameter of *kind*."""
    if kind == "number":
        return [("wrong type", "seven"), ("negative", -1), ("huge", 10 ** 15)]
    if kind == "bool":
        return [("wrong type", "yes")]
    if kind == "list":
        return [("wrong type", "not-a-list")] + [("odd", [each]) for each in ODD[1:3]]
    if kind == "map":
        return [("wrong type", "not-a-map")]
    return [("odd", each) for each in ODD]   # a number is text on the wire too: a word's only bad input is an odd one


#: Bad input the engine still takes, (call, parameter, why) to the reason, each held as a strict xfail until the
#: engine's fix lands (the test then turns red, XPASS, and its entry comes off). None today: the v1 writes refuse a
#: negative number in their body since the write-number fix.
ENGINE_GAPS: dict[tuple[str, str, str], str] = {}
