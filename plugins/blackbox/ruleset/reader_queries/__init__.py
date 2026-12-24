"""Every query shape Blackbox's readers send to the node's store, built by the readers' own builders.

The store read front (``sync.read_front``, DEC-140) is a sandboxed agent's only route to the rule
store, so it relays only these shapes (LOOP-002 cycle 32: any read could cost the whole store,
and the store does not cancel a query its client gave up on, LES-186). Each entry is ONE sample of a
reader's query, made by the builder that reader calls, plus the most the reader ever puts in it:

* ``max_values`` — the most data values in one run (a VALUES block, a list): a lookup chunk of
  :data:`.live.lookup.CHUNK` packages, a batch of :data:`.live.asset_facts.BATCH` assets…;
* ``max_limit`` / ``max_offset`` — the largest ``LIMIT`` / ``OFFSET`` it writes.

The front reads a query's shape (its words, with every IRI, literal and number as a typed value) and
relays it only when that shape is one of these and its values and numbers are within the caps. The
values can then change WHICH rows are read, never HOW MANY the store may visit beyond what the
reader itself costs. A builder whose structure depends on its arguments (a cursor, a filter) has one
sample per structure.

A new reader query, or a changed builder, is relayed only once it is listed here: the drift test
(``tests/plugins/test_blackbox_read_front_shapes.py``) runs the readers against a recording store and
fails on any query the front would refuse.

Pattern: Registry — the readers' query shapes, kept beside the builders that make them.

Usage::

    for query in reader_queries():
        query.name, query.text, query.max_values, query.max_limit, query.max_offset
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache

from ...kernel.signing import promotion_statement as statement
from .. import fetching, graph_queries
from ..live import asset_facts, asset_integrity, browse, lookup, network_lists, promoted
from ..live import envelope_tier

#: The verified graph the samples are made for, and two of its assets. The read front keeps each value
#: slot's rule from what it held here (an asset of this graph, its ``_meta``, its prefixes), and asks
#: the same of the real verified graph.
SAMPLE_GRAPH = "0x0000000000000000000000000000000000000001/agent-blackbox-vm"
_VM = f"did:dkg:context-graph:{SAMPLE_GRAPH}/_verifiable_memory/"
_ASSETS = [f"{_VM}0x0000000000000000000000000000000000000002/1", f"{_VM}0x0000000000000000000000000000000000000002/2"]
_REPORTS = ["urn:guardian:report:0x0000000000000000000000000000000000000003:0000000000000001"]
_COPY = statement.ReportCopy(subject=_REPORTS[0], text="", layer="_shared_memory", sub_graph="reports",
                             author="0x0000000000000000000000000000000000000003", number="1")
#: The most subjects one report-copies read names: the promoted reader's chunk (the curator tool and
#: the kernel's one-report check ask for fewer).
_REPORT_SUBJECTS = promoted.SUBJECTS_PER_QUERY
_REPORT_ROWS = promoted.COPIES_PER_REPORT * _REPORT_SUBJECTS


@dataclass(frozen=True)
class ReaderQuery:
    """One reader query shape: ``name`` (who sends it), ``text`` (a sample built by the reader's own
    builder), and the caps of what the reader puts in it (see the module doc)."""

    name: str
    text: str
    max_values: int
    max_limit: int = 0
    max_offset: int = 0


@lru_cache(maxsize=1)
def reader_queries() -> tuple[ReaderQuery, ...]:
    """Every reader query shape (built once)."""
    return (*_lookups(), *_asset_reads(), *_browse(), *_reports(), *_lanes())


def _lookups() -> tuple[ReaderQuery, ...]:
    return (
        ReaderQuery("live lookup: packages", lookup._dependency_sparql([("left-pad", "npm")]),
                    2 * lookup.CHUNK, lookup.ROW_LIMIT),
        ReaderQuery("live lookup: indicators", lookup._ioc_sparql(["example.com"]), lookup.CHUNK, lookup.ROW_LIMIT),
        ReaderQuery("network lists: one asset", network_lists._query(_ASSETS[0]), 2),
        ReaderQuery("network lists: probe", network_lists._PROBE_QUERY, 1),
    )


def _asset_reads() -> tuple[ReaderQuery, ...]:
    batch = asset_facts.BATCH
    facts = tuple(ReaderQuery(f"asset facts: {kind}", text, batch, 50_000)
                  for kind, text in asset_facts._queries(_ASSETS))
    return (*facts,
            ReaderQuery("asset facts: UAL and day", asset_facts.meta_sparql(_ASSETS), 2 * batch),
            ReaderQuery("asset fingerprint: count", asset_integrity.count_sparql(_ASSETS), asset_integrity.BATCH),
            ReaderQuery("asset fingerprint: hash", asset_integrity.fingerprint_sparql(_ASSETS), asset_integrity.BATCH),
            ReaderQuery("asset presence before clean", asset_integrity.present_sparql(_ASSETS), asset_integrity.WITNESSES),
            ReaderQuery("asset tier: signed rows", graph_queries.signed_rows_sparql(_ASSETS, envelope_tier.ROW_LIMIT),
                        batch, envelope_tier.ROW_LIMIT))


def _browse() -> tuple[ReaderQuery, ...]:
    prefix = _VM
    patterns = [browse.subject_pattern("dependency", ecosystem, needle, prefix)
                for ecosystem in ("", "npm") for needle in ("", "left-pad")]
    patterns += [browse.subject_pattern("ioc", "", needle, prefix) for needle in ("", "example.com")]
    depth, page = browse.MAX_DEPTH, browse.MAX_PAGE
    queries = []
    for pattern in patterns:
        queries.append(ReaderQuery("browse: search", browse.search_sparql(pattern, depth), 2, depth + 1))
        queries.append(ReaderQuery("browse: window", browse.window_sparql(pattern, depth - page, page), 2, page, depth))
    pairs = [(_ASSETS[0], "urn:defender:signal:1")]
    queries.append(ReaderQuery("browse: triples", browse.triples_sparql(pairs), 2 * page, page * browse._TRIPLES_PER_SUBJECT))
    return tuple(queries)


def _reports() -> tuple[ReaderQuery, ...]:
    return tuple(
        ReaderQuery(f"report copies ({'verified' if verified else 'any layer'})",
                    statement.report_copies_sparql(SAMPLE_GRAPH, _REPORTS, _REPORT_ROWS, verified_only=verified),
                    2 * _REPORT_SUBJECTS, _REPORT_ROWS)
        for verified in (False, True)
    ) + (ReaderQuery("sealed names", statement.sealed_names_sparql(SAMPLE_GRAPH, [_COPY], _REPORT_ROWS),
                     2 * _REPORT_ROWS, _REPORT_ROWS),)   # one (number, record beginning) pair per copy read


def _lanes() -> tuple[ReaderQuery, ...]:
    """The small verified tiers' cursor-paged lanes (``fetching``): the first page and every next one."""
    size = fetching._PAGE_SIZE
    return tuple(ReaderQuery("small-tier lane", text, 2, size)
                 for after in ("", "urn:defender:signal:1")
                 for text in graph_queries._verified_small_tier_lanes(size, after, _VM))


__all__ = ["SAMPLE_GRAPH", "ReaderQuery", "reader_queries"]
