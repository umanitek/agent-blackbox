"""The read front relays a query only when it has the shape of one Blackbox's readers send (LES-238).

LOOP-002 cycle 32: a read can cost the whole store (a whole-store aggregate, an unbounded scan,
a cross join), and the store does not cancel a query its client gave up on (LES-186), so a program
in the agent sandbox could keep the node busy until it is killed. A text check cannot tell an
expensive query from a cheap one. So the front classifies by what is KNOWN safe and refuses the
rest: the readers' own query shapes (``ruleset.reader_queries``), with the caps each reader keeps.

A query's shape is its words with every IRI, literal and number replaced by its type, and every run
of values (a VALUES block, a list, a group of pairs) collapsed into one. Two queries with the same
shape differ only in the values they carry: which rows they read, never the work the plan does on
each. What a value can still change is bounded by the caps: the run's length (``max_values``) and
the ``LIMIT`` / ``OFFSET`` numbers (``max_limit`` / ``max_offset``). An IRI in a graph or predicate
place and a literal in a function call are values too: the store's regex engine is linear time, and
every shape that reads by a graph without a VALUES list reads one asset, as its reader does.

Some values name WHERE the query reads (the review: a fingerprint's ``VALUES ?g`` naming
``<graph>/_meta`` or ``_shared_memory``, or a ``STRSTARTS`` prefix of ``""``, read far more than an
asset). Each value slot keeps the rule its reader's sample shows: a slot that held the sample
graph's asset IRI must hold an asset IRI under the verified graph's ``_verifiable_memory/`` prefix;
one that held its ``_meta`` IRI, its memory prefix, its data prefix or a lifecycle prefix must hold
exactly the verified graph's. The verified graph is the configured one or the active one the last
refresh read (``ruleset.peek``); with none, such a slot is never satisfied (refused).

This is a filter, not the store's own setting (LES-238): it is exact (a word added, moved or
dropped is another shape) and fails closed (a query it cannot read is refused).

Usage::

    refusal = refusal_of(query_text)     # "" when the query has a reader's shape and is within its caps
"""

from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional

#: One token at a position, in this order: space, a comment, a long string, a short string (each with
#: an optional language tag or datatype), an IRI, a variable, a number, a name (keyword, prefixed name,
#: function), a two-character operator, any one character.
_TOKEN = re.compile(r"""
    (?P<space>\s+)
  | (?P<comment>\#[^\n]*)
  | (?P<string>(?:\"\"\"(?:[^"\\]|\\.|"(?!""))*\"\"\"|'''(?:[^'\\]|\\.|'(?!''))*'''|"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')
               (?:@[A-Za-z]+(?:-[A-Za-z0-9]+)*|\^\^(?:<[^<>"{}|^`\\\x00-\x20]*>|[A-Za-z][\w.\-]*:[\w.\-]*))?)
  | (?P<iri><[^<>"{}|^`\\\x00-\x20]*>)
  | (?P<variable>[?$][A-Za-z0-9_]+)
  | (?P<number>(?:\d+\.?\d*(?:[eE][+-]?\d+)?|\.\d+(?:[eE][+-]?\d+)?))
  | (?P<name>[A-Za-z_][\w\-]*(?::[\w\-.]*)?|:[\w\-.]*)
  | (?P<operator>&&|\|\||!=|<=|>=|\^\^)
  | (?P<other>.)
""", re.VERBOSE | re.DOTALL)
_VALUE_KINDS = {"string": "S", "iri": "I", "number": "N"}
#: A value placeholder after collapsing a run (with how many values it held).
_RUN = "V"


#: One value in a run: its column (its place in a bracketed group; 0 outside one) and its text.
Slot = tuple[int, str]


@dataclass(frozen=True)
class Shape:
    """A query's shape: ``text`` (words, with each run of values as ``V``), ``longest_run`` (the most
    values in one run), ``limit`` / ``offset`` (the numbers after those keywords; 0 when absent),
    ``runs`` (each ``V``'s values, in order, as :data:`Slot`)."""

    text: str
    longest_run: int
    limit: int
    offset: int
    runs: tuple[tuple[Slot, ...], ...] = ()


def shape_of(query: str) -> Optional[Shape]:
    """The shape of *query*, or None when it cannot be read token by token."""
    words: list[tuple[str, str]] = []   # (kind, text): kind "value" for an IRI, literal or number
    for match in _TOKEN.finditer(query):
        kind = match.lastgroup
        if kind in ("space", "comment"):
            continue
        if kind == "other" and match.group() in "\"'<":   # an unclosed string or IRI: not readable one way
            return None
        if kind in _VALUE_KINDS:
            words.append(("value", match.group()))
        elif kind == "name" and match.group().upper() == "UNDEF":
            words.append(("value", "UNDEF"))
        else:
            words.append((kind or "", match.group()))
    limit = _number_after(words, "LIMIT")
    offset = _number_after(words, "OFFSET")
    if limit is None or offset is None:
        return None
    text, runs = _collapsed(words)
    return Shape(text=text, longest_run=max((len(run) for run in runs), default=0), limit=limit, offset=offset,
                 runs=runs)


def _number_after(words: list[tuple[str, str]], keyword: str) -> Optional[int]:
    """The number after the last *keyword* (0 when there is none); None when it is not a plain integer."""
    found = 0
    for index, (kind, text) in enumerate(words):
        if kind == "name" and text.upper() == keyword:
            following = words[index + 1][1] if index + 1 < len(words) else ""
            if not following.isdigit():
                return None
            found = int(following)
    return found


def _collapsed(words: list[tuple[str, str]]) -> tuple[str, tuple[tuple[Slot, ...], ...]]:
    """The shape text and its runs. A run is values, optionally separated by commas, and then
    consecutive bracketed groups of runs (``(a b) (c d)``) — each becomes one ``V``."""
    out: list[str] = []
    values: list[list[str]] = []   # per V in out: its values
    index = 0
    while index < len(words):
        kind, text = words[index]
        if kind == "value":
            held: list[str] = []
            while index < len(words) and (words[index][0] == "value"
                                          or (words[index][1] == "," and index + 1 < len(words) and words[index + 1][0] == "value")):
                if words[index][0] == "value":
                    held.append(words[index][1])
                index += 1
            out.append(_RUN)
            values.append(held)
            continue
        out.append(text)
        index += 1
    # ( V ) ( V ) … → ( V ): a VALUES block of tuples, however many rows it carries; each value keeps
    # its column (its place in its group).
    merged: list[str] = []
    runs: list[tuple[Slot, ...]] = []
    run_index = position = 0
    while position < len(out):
        if out[position:position + 3] == ["(", _RUN, ")"]:
            slots: list[Slot] = []
            while out[position:position + 3] == ["(", _RUN, ")"]:
                slots += list(enumerate(values[run_index]))
                run_index += 1
                position += 3
            merged += ["(", _RUN, ")"]
            runs.append(tuple(slots))
            continue
        if out[position] == _RUN:
            runs.append(tuple((0, value) for value in values[run_index]))
            run_index += 1
        merged.append(out[position])
        position += 1
    return " ".join(merged), tuple(runs)


# -- what a value slot may hold -------------------------------------------------------------------

FREE, ASSET, META, MEMORY_PREFIX, DATA_PREFIX, LIFECYCLE = "free", "asset", "meta", "memory-prefix", "data-prefix", "lifecycle"
_MEMORY = "_verifiable_memory/"
_LIFECYCLE_START = "urn:dkg:assertion:"
#: How long the verified graphs read from the config and the last refresh are kept.
_GRAPHS_SECONDS = 60.0
_ESCAPED = re.compile(r"\\(.)")


def _plain(value: str) -> tuple[str, str]:
    """``("iri", text)`` / ``("string", text)`` (a plain literal, escapes read) / ``("other", value)``."""
    if value.startswith("<") and value.endswith(">"):
        return "iri", value[1:-1]
    for quote in ('"', "'"):
        if len(value) >= 2 and value[0] == quote and value[-1] == quote and not value.startswith(quote * 3):
            return "string", _ESCAPED.sub(r"\1", value[1:-1])
    return "other", value


def _data_prefix(graph: str) -> str:
    return f"did:dkg:context-graph:{graph}/"


def slot_class(value: str, graph: str) -> str:
    """What the value *value* of a reader's sample, made for the verified graph *graph*, stands for."""
    kind, text = _plain(value)
    data = _data_prefix(graph)
    if kind == "iri" and text.startswith(data + _MEMORY) and len(text) > len(data + _MEMORY):
        return ASSET
    if kind == "iri" and text == data + "_meta":
        return META
    if kind == "string" and text == data + _MEMORY:
        return MEMORY_PREFIX
    if kind == "string" and text == data:
        return DATA_PREFIX
    if kind == "string" and text.startswith(f"{_LIFECYCLE_START}{graph}:".lower()):
        return LIFECYCLE
    return FREE


def satisfies(rule: str, value: str, graphs: frozenset[str]) -> bool:
    """True when *value* may stand in a slot of rule *rule* for one of the verified *graphs*."""
    return rule == FREE or any(slot_class(value, graph) == rule for graph in graphs)


def _sample_rules(shape: Shape, graph: str) -> tuple[dict[int, str], ...]:
    """Per run, per column: the rule the sample's values show (FREE when they disagree)."""
    rules = []
    for run in shape.runs:
        columns: dict[int, str] = {}
        for column, value in run:
            found = slot_class(value, graph)
            columns[column] = found if columns.get(column, found) == found else FREE
        rules.append(columns)
    return tuple(rules)


def _values_allowed(shape: Shape, rules: tuple[dict[int, str], ...], graphs: frozenset[str]) -> bool:
    return all(satisfies(columns.get(column, FREE), value, graphs)
               for run, columns in zip(shape.runs, rules) for column, value in run)


_graphs_cache: dict[str, object] = {"at": 0.0, "graphs": frozenset()}


def _read_verified_graphs() -> frozenset[str]:
    """The configured verified graph and the one the last refresh read (a successor, once followed)."""
    from ... import ruleset
    from ...kernel.config import load_blackbox_config
    config = load_blackbox_config()
    scope = getattr(ruleset.peek(config), "verified_scope", None)
    return frozenset(filter(None, (config.context_graph_id, getattr(scope, "context_graph_id", ""))))


def verified_graphs(read: Callable[[], frozenset[str]] = _read_verified_graphs) -> frozenset[str]:
    """The verified graphs a graph-bound slot may name (kept :data:`_GRAPHS_SECONDS`)."""
    now = time.monotonic()
    if now - float(_graphs_cache["at"]) > _GRAPHS_SECONDS or not _graphs_cache["graphs"]:   # type: ignore[arg-type]
        _graphs_cache["graphs"], _graphs_cache["at"] = read(), now
    return _graphs_cache["graphs"]   # type: ignore[return-value]


@dataclass(frozen=True)
class _Caps:
    max_values: int
    max_limit: int
    max_offset: int
    rules: tuple[tuple[dict[int, str], ...], ...] = ()   # one per sample of this shape: any may match


_known: dict[str, _Caps] = {}
_known_lock = threading.Lock()


def _known_shapes() -> dict[str, _Caps]:
    """Every reader shape with its caps, read from ``ruleset.reader_queries`` once (lazily: the front
    imports the readers only when it judges its first query)."""
    with _known_lock:
        if not _known:
            from ... import ruleset
            for query in ruleset.reader_queries():
                shape = shape_of(query.text)
                if shape is None:   # a reader query the front cannot read is a bug the drift test shows
                    continue
                caps = _known.get(shape.text)
                _known[shape.text] = _Caps(max(query.max_values, shape.longest_run, caps.max_values if caps else 0),
                                           max(query.max_limit, caps.max_limit if caps else 0),
                                           max(query.max_offset, caps.max_offset if caps else 0),
                                           (caps.rules if caps else ()) + (_sample_rules(shape, ruleset.SAMPLE_GRAPH),))
        return _known


def refusal_of(query: str) -> str:
    """Why the front refuses *query* ("" when it has a reader's shape and stays within its caps)."""
    shape = shape_of(query)
    if shape is None:
        return "the read front cannot read this query word by word"
    caps = _known_shapes().get(shape.text)
    if caps is None:
        return "the read front relays only the queries Blackbox's readers send"
    if shape.longest_run > caps.max_values:
        return f"the read front relays at most {caps.max_values} values in one list for this query"
    if shape.limit > caps.max_limit or shape.offset > caps.max_offset:
        return "the read front relays this query only with the LIMIT and OFFSET Blackbox's readers use"
    bound = any(rule != FREE for rules in caps.rules for columns in rules for rule in columns.values())
    graphs = verified_graphs() if bound else frozenset()
    if not any(_values_allowed(shape, rules, graphs) for rules in caps.rules):
        return "the read front relays this query only for the verified graph's own assets and prefixes"
    return ""
