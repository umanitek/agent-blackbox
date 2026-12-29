"""The store queries give the same rows on the node's own engine (Oxigraph 0.5.8) as on rdflib, and
their cost grows linearly with the store (FIX-1157, LES-334; LES-182, LES-186).

1.9.2c on the test VM: a compile lane held a store core for hours. Oxigraph 0.5.8 plans a
``GRAPH ?g`` group of several patterns, or one with an OPTIONAL, joined with a page sub-select or a
VALUES, as a join with no keys: a cross join whose cost grows with the square of the store. rdflib
proves a query's answers, never its cost (LES-184), so these tests run every store query on
pyoxigraph, the store's own planner:

* the same rows on pyoxigraph and on rdflib, over one fixture store built from the queries' own
  predicates and types (a new lane is covered with no list kept by hand);
* the cost at N and 4N subjects: linear is about x4, a cross join x16; more than
  :data:`GROWTH_BOUND` fails, measured in CPU time in turns with a second look (``_blackbox_store_cost``, BB-143).

Without pyoxigraph the module skips and says why; CI installs ``pyoxigraph==0.5.8`` beside rdflib.
"""

from __future__ import annotations

import random
import re

import pytest

pytest.importorskip("rdflib", reason="rdflib is the second engine the rows are compared on; CI installs it (blackbox-ci.yml)")
ox = pytest.importorskip("pyoxigraph", reason="pyoxigraph==0.5.8 runs the node store's own planner; CI installs it beside rdflib")
from rdflib import Dataset, Literal, URIRef
from rdflib.namespace import XSD

from plugins.blackbox.kernel.signing import promotion_statement as statement
from plugins.blackbox.ruleset import graph_queries
from plugins.blackbox.ruleset.live import asset_facts, browse
from tests.plugins import _blackbox_store_cost as store_cost

CG = "0x" + "a" * 40 + "/blackbox-threats"
DATA = f"did:dkg:context-graph:{CG}"
VM = f"{DATA}/_verifiable_memory/"
META = f"{DATA}/_meta"
AUTHOR = "0x" + "b" * 40
RDF_TYPE = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"
DKG = "http://dkg.io/ontology/"
ASSETS = 6
#: x4 subjects may cost at most this many times as much (linear is about 4, a cross join 16).
GROWTH_BOUND = 9.0
#: Below this the larger run is too quick to tell a growth from noise, and passes.
MEASURABLE_SECONDS = 0.05
#: How an unbound variable is spelled in a compared row.
UNBOUND = "<unbound>"
SMALL, LARGE = 1000, 4000


def _lanes(limit: int) -> dict[str, str]:
    """Every compile lane, first page and after a cursor, by a readable name."""
    out = {}
    for after in ("", "urn:s:00010"):
        for index, query in enumerate(graph_queries._verified_small_tier_lanes(limit, after, VM)):
            out[f"lane{index}{'-after' if after else ''}-limit{limit}"] = query
    return out


def _asset_graph(n: int) -> str:
    return f"{VM}{AUTHOR}/{n}"


def _copies() -> list[statement.ReportCopy]:
    return [statement.ReportCopy(subject=f"urn:guardian:report:{AUTHOR}:{n:016d}", text="", layer="_shared_memory",
                                 sub_graph="reports", author=AUTHOR, number=str(n)) for n in range(1, 4)]


def _store_queries() -> dict[str, str]:
    queries = {**_lanes(2), **_lanes(500)}
    queries["ual-and-day"] = asset_facts.meta_sparql([_asset_graph(n) for n in range(ASSETS)])
    queries["sealed-names"] = statement.sealed_names_sparql(CG, _copies(), 64)
    return queries


def _vocabulary(queries) -> tuple[set[str], set[str]]:
    """The predicates and types the lanes read, as full IRIs."""
    prefixes, predicates, types = {}, set(), set()
    for text in queries:
        prefixes.update(re.findall(r"PREFIX (\w*): <([^>]+)>", text))
    def iri(term: str) -> str:
        if term.startswith("<"):
            return term[1:-1]
        prefix, local = term.split(":", 1)
        return prefixes[prefix] + local
    for text in queries:
        predicates |= {iri(p) for p in re.findall(r"\?threat ((?:\w+:\w+)|<[^>]+>) \?\w+", text)}
        types |= {iri(t) for t in re.findall(r"\?threat a ((?:\w+:\w+)|<[^>]+>)", text)}
    return predicates - {RDF_TYPE}, types


def _quads(subjects: int, *, seed: int = 7):
    """(subject, predicate, object, graph) rows: every lane's types and predicates over *subjects*,
    in several asset graphs, a graph outside the verified prefix and the default graph (graph None);
    objects are ("iri", value), ("str", value) or ("int", value)."""
    predicates, types = _vocabulary(_lanes(2).values())
    rnd, graphs = random.Random(seed), [_asset_graph(n) for n in range(ASSETS)] + ["urn:other:graph"]
    for n in range(subjects):
        subject = f"urn:s:{n:05d}"
        for graph in rnd.sample(graphs, rnd.choice([1, 1, 2])):
            for kind in rnd.sample(sorted(types), rnd.choice([1, 2])):
                yield subject, RDF_TYPE, ("iri", kind), graph
            for predicate in sorted(predicates):
                if rnd.random() < 0.45:
                    value = rnd.choice(["skill", "injection", "ioc", "ioc"]) if predicate.endswith("canonicalType") else f"v{rnd.randint(0, 3)}"
                    yield subject, predicate, ("str", value), graph
        if rnd.random() < 0.1:
            yield subject, RDF_TYPE, ("iri", sorted(types)[0]), None
    yield from _meta_quads(subjects, rnd)


def _meta_quads(subjects: int, rnd: random.Random):
    """The ``_meta`` records the UAL-and-day read and the sealed-names read look up: one asset record
    per asset graph (some with a day), and one lifecycle record per KA number, some sealed."""
    for n in range(max(ASSETS, subjects)):
        ka = f"urn:ka:{n}"
        yield ka, f"{DKG}assertionGraph", ("iri", _asset_graph(n)), META
        yield ka, f"{DKG}kaUal", ("str", f"did:dkg:base:8453/{AUTHOR}/{n}"), META
        if n % 2:
            yield ka, f"{DKG}publishedAt", ("str", "2026-12-01T00:00:00Z"), META
        author = AUTHOR if n % 3 else "0x" + "c" * 40
        lifecycle = f"urn:dkg:assertion:{CG}:reports:{author}:name-{n}"
        yield lifecycle, f"{DKG}kaId", ("int", str(n % 7)), META
        yield lifecycle, f"{DKG}assertionName", ("str", f"name-{n}"), META
        yield lifecycle, f"{DKG}swmShareComplete", ("str", "true" if rnd.random() < 0.7 else "false"), META


def _oxigraph(quads) -> ox.Store:
    def term(obj):
        kind, value = obj
        if kind == "iri":
            return ox.NamedNode(value)
        return ox.Literal(value, datatype=ox.NamedNode(str(XSD.integer))) if kind == "int" else ox.Literal(value)
    store = ox.Store()
    store.bulk_extend(ox.Quad(ox.NamedNode(s), ox.NamedNode(p), term(o), ox.NamedNode(g) if g else ox.DefaultGraph())
                      for s, p, o, g in quads)
    return store


def _rdflib(quads) -> Dataset:
    dataset = Dataset()
    for s, p, (kind, value), g in quads:
        obj = URIRef(value) if kind == "iri" else Literal(value, datatype=XSD.integer) if kind == "int" else Literal(value)
        (dataset.graph(URIRef(g)) if g else dataset.default_graph).add((URIRef(s), URIRef(p), obj))
    return dataset


def _ox_rows(store, query: str) -> list[tuple]:
    answer = store.query(query)
    names = [variable.value for variable in answer.variables]
    return sorted(tuple((name, UNBOUND if solution[name] is None else solution[name].value) for name in names)
                  for solution in answer)


def _rdflib_rows(dataset, query: str) -> list[tuple]:
    answer = dataset.query(query)
    names = [str(variable) for variable in answer.vars]
    return sorted(tuple((name, UNBOUND if row[name] is None else str(row[name])) for name in names) for row in answer)


@pytest.fixture(scope="module")
def stores():
    quads = list(_quads(60))
    return _oxigraph(quads), _rdflib(quads)


@pytest.mark.parametrize("name", sorted(_store_queries()))
def test_a_store_query_gives_the_same_rows_on_oxigraph_and_rdflib(stores, name):
    query = _store_queries()[name]
    oxigraph, dataset = stores
    rows = _ox_rows(oxigraph, query)
    assert rows == _rdflib_rows(dataset, query), f"{name}: Oxigraph and rdflib answer differently"
    if not name.startswith("lane") or "-after" not in name:
        assert rows, f"{name}: the fixture store holds what it reads, yet it read nothing"


def _grows_past(small, large, query: str, too_much) -> store_cost.Cost | None:
    """The read's cost from *small* to *large* when it is *too_much* in every measurement (BB-143), else None."""
    return store_cost.grows_past(lambda: store_cost.paired(lambda: _ox_rows(small, query), lambda: _ox_rows(large, query)),
                                 too_much)


@pytest.fixture(scope="module")
def sized_stores():
    return _oxigraph(_quads(SMALL, seed=11)), _oxigraph(_quads(LARGE, seed=11))


_COSTED = [name for name in _store_queries() if "-after" not in name and "limit2" not in name]


@pytest.mark.parametrize("name", sorted(_COSTED))
def test_a_store_query_costs_linearly_in_the_store(sized_stores, name):
    query = _store_queries()[name]
    cost = _grows_past(*sized_stores, query, lambda cost: cost.large >= MEASURABLE_SECONDS and cost.ratio > GROWTH_BOUND)
    assert cost is None, (f"{name}: x4 subjects took x{cost.ratio:.1f} ({cost.small:.3f} s -> {cost.large:.3f} s, "
                          "twice); a GRAPH group joined without keys? (LES-334)")


def _sealed_assets(count: int):
    """One author's *count* sealed lifecycle records in ``_meta`` (a curator node holding many)."""
    for n in range(count):
        lifecycle = f"urn:dkg:assertion:{CG}:reports:{AUTHOR}:asset-{n:04d}"
        yield lifecycle, f"{DKG}kaId", ("int", str(n)), META
        yield lifecycle, f"{DKG}assertionName", ("str", f"asset-{n:04d}"), META
        yield lifecycle, f"{DKG}swmShareComplete", ("str", "true"), META


@pytest.mark.parametrize("engine", ["oxigraph", "rdflib"])
def test_a_sealed_name_is_found_however_many_assets_its_author_sealed(engine):
    """The curator publishes a member's shared report by the name its seal record carries. Read by
    the record's beginning alone, the LIMIT filled with the author's OTHER sealed assets, so on a
    node holding many the wanted record was cut off and the report could not be published as itself."""
    quads = list(_sealed_assets(200))
    copy = statement.ReportCopy(subject=f"urn:guardian:report:{AUTHOR}:{1:016d}", text="", layer="_shared_memory",
                                sub_graph="reports", author=AUTHOR, number="150")
    query = statement.sealed_names_sparql(CG, [copy], 16)
    rows = _ox_rows(_oxigraph(quads), query) if engine == "oxigraph" else _rdflib_rows(_rdflib(quads), query)
    names = [statement.sealed_name(CG, copy, dict(row)) for row in rows]
    assert "asset-0150" in names, f"the sealed record of asset 150 was not read ({len(rows)} rows)"


# ---------------------------------------------- the Graph page's browse reads (BB-138)
#
# bb-test-1221 (2.6M rules, 2026-12-23): the Graph page's exact package search (``/api/graph?q=``, v1's
# ``threats.browse``) took 4.7 s for one name. Oxigraph 0.5.8 planned it from ``?t rdf:type DependencySignal`` (every
# package in the graph) and filtered by name: 66 ms at 8,000 packages, 215 ms at 32,000. With the bound name first it
# is an index lookup (9-10 ms at both). An indicator search was keyed already (its VALUES drives the plan).

BROWSE_SMALL, BROWSE_LARGE = 2_000, 32_000
#: x16 packages may make a read the page sends on every search or page cost at most this many times as much: a keyed
#: lookup or a page that stops at its LIMIT is about x1, a scan of every package x16.
KEYED_BOUND = 4.0
#: x16 packages may make a read that walks every match (a search with no name, a page deep past the rest) cost at most
#: this many times as much: linear is x16, a join without keys (LES-334) x256.
LINEAR_BOUND = 32.0
#: Below this the larger read is cheap however it grew. On the bb-tests VM a keyed read takes about 0.1 ms at
#: 32,000 packages and the type-first package search 19-25 ms, so the floor sits well between (20 ms let it pass).
KEYED_SECONDS = 0.005
#: The equivalence fixture's packages: few enough that every search and every first page holds all its matches, so
#: both engines must give exactly the same rows (no ORDER BY: a cut-off LIMIT may keep any of them).
BROWSE_ROWS = 60
#: A walked page's size in the equivalence check: small, so the walk crosses several OFFSETs.
WALK_PAGE = 7
DP, BP, TYPE = "urn:defender:p:", "urn:blackbox:p:", "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"
#: Every filter the Graph page and v1's threats.browse combine: (kind, ecosystem, searched value).
BROWSE_FILTERS = (("dependency", "", ""), ("dependency", "npm", ""), ("dependency", "", "left-pad"),
                  ("dependency", "npm", "left-pad"), ("ioc", "", ""), ("ioc", "", "example.com"))


def _browse_quads(packages: int):
    """*packages* dependency signals (one named ``left-pad`` in npm, one in pypi), indicators and source observations
    (one each for ``example.com``), in the verified graph's assets and one asset outside it."""
    graphs = [_asset_graph(n) for n in range(ASSETS)] + ["urn:other:graph"]
    for n in range(packages):
        g, t = graphs[n % len(graphs)], f"urn:dep:{n:06d}"
        name = "left-pad" if n in (5, 6, 7) else f"pkg-{n}"
        yield t, TYPE, ("iri", "urn:defender:DependencySignal"), g
        yield t, f"{DP}package", ("str", name), g
        yield t, f"{DP}ecosystem", ("str", "pypi" if n == 6 else "npm"), g
        if n % 10 == 0:
            value = "example.com" if n == 10 else f"h{n}.example"
            yield f"urn:ioc:{n:06d}", TYPE, ("iri", "urn:defender:IocSignal"), g
            yield f"urn:ioc:{n:06d}", f"{DP}value", ("str", value), g
            yield f"urn:obs:{n:06d}", TYPE, ("iri", "urn:blackbox:SourceObservation"), g
            yield f"urn:obs:{n:06d}", f"{BP}lifecycleStatus", ("str", "active"), g
            yield f"urn:obs:{n:06d}", f"{BP}normalizedValue", ("str", value), g


def _pattern(kind: str, ecosystem: str, needle: str) -> str:
    return browse.subject_pattern(kind, ecosystem, needle, VM)


def _filter_name(kind: str, ecosystem: str, needle: str) -> str:
    return f"{kind}-{ecosystem or 'any'}-{needle or 'all'}"


def _browse_queries() -> dict[str, str]:
    """Every browse read shape, as the browser and the reader-query list send it: for each filter a search (to the
    page's depth), a first page and a page deep past the rest."""
    out = {}
    for kind, ecosystem, needle in BROWSE_FILTERS:
        pattern, name = _pattern(kind, ecosystem, needle), _filter_name(kind, ecosystem, needle)
        out[f"search-{name}"] = browse.search_sparql(pattern, browse.MAX_DEPTH)
        out[f"window-{name}"] = browse.window_sparql(pattern, 0, browse.MAX_PAGE)
        out[f"window-deep-{name}"] = browse.window_sparql(pattern, browse.MAX_DEPTH - browse.MAX_PAGE, browse.MAX_PAGE)
    return out


def _walks_every_match(name: str) -> bool:
    """A search with no searched value or a deep page reads every match before it: its cost is linear by design."""
    return name.endswith("-all") and (name.startswith("search-") or name.startswith("window-deep-"))


def _pairs(rows: list[tuple], count: int = 20) -> list[tuple[str, str]]:
    return sorted((dict(row)["g"], dict(row)["t"]) for row in rows)[:count]


@pytest.fixture(scope="module")
def browse_stores():
    quads = list(_browse_quads(BROWSE_ROWS))
    return _oxigraph(quads), _rdflib(quads)


@pytest.mark.parametrize("name", sorted(_browse_queries()))
def test_a_browse_read_gives_the_same_rows_on_oxigraph_and_rdflib(browse_stores, name):
    """Every shape's ROWS match: the fixture is small enough that no LIMIT cuts a search or a first page."""
    query = _browse_queries()[name]
    oxigraph, dataset = browse_stores
    rows = _ox_rows(oxigraph, query)
    assert rows == _rdflib_rows(dataset, query), f"{name}: Oxigraph and rdflib answer differently"
    if not name.startswith("window-deep-"):
        assert rows, f"{name}: the fixture store holds what it reads, yet it read nothing"
        assert len(rows) < browse.MAX_PAGE, f"{name}: the fixture outgrew the page; a LIMIT now cuts the rows"


@pytest.mark.parametrize("filters", BROWSE_FILTERS, ids=lambda f: _filter_name(*f))
@pytest.mark.parametrize("engine", ["oxigraph", "rdflib"])
def test_walking_the_pages_gives_every_match_once(browse_stores, engine, filters):
    """Pages read in turn (OFFSET 0, 7, 14, ... until a short page) give exactly the rows one read of every match
    gives, none twice and none missed, on both engines."""
    pattern = _pattern(*filters)
    oxigraph, dataset = browse_stores
    read = (lambda q: _ox_rows(oxigraph, q)) if engine == "oxigraph" else (lambda q: _rdflib_rows(dataset, q))
    walked, offset = [], 0
    while True:
        page = read(browse.window_sparql(pattern, offset, WALK_PAGE))
        walked += page
        if len(page) < WALK_PAGE:
            break
        offset += WALK_PAGE
    assert sorted(walked) == read(browse.window_sparql(pattern, 0, browse.MAX_PAGE)), "the pages skipped or repeated a row"


@pytest.mark.parametrize("filters", BROWSE_FILTERS, ids=lambda f: _filter_name(*f))
def test_a_page_s_triples_read_gives_the_same_rows_on_oxigraph_and_rdflib(browse_stores, filters):
    oxigraph, dataset = browse_stores
    pairs = _pairs(_ox_rows(oxigraph, browse.window_sparql(_pattern(*filters), 0, browse.MAX_PAGE)))
    query = browse.triples_sparql(pairs)
    rows = _ox_rows(oxigraph, query)
    assert rows == _rdflib_rows(dataset, query), "Oxigraph and rdflib answer the triples read differently"
    assert {(dict(row)["g"], dict(row)["t"]) for row in rows} == set(pairs), "a subject's triples were not read"


@pytest.fixture(scope="module")
def browse_sized_stores():
    return _oxigraph(_browse_quads(BROWSE_SMALL)), _oxigraph(_browse_quads(BROWSE_LARGE))


def _browse_costed() -> dict[str, str]:
    """Every browse shape timed, the triples read of a first page among them (its pairs read from the small store,
    the same subjects in both: the fixture names and places them alike)."""
    small = _oxigraph(_browse_quads(BROWSE_ROWS))
    out = dict(_browse_queries())
    for filters in BROWSE_FILTERS:
        pairs = _pairs(_ox_rows(small, browse.window_sparql(_pattern(*filters), 0, browse.MAX_PAGE)))
        out[f"triples-{_filter_name(*filters)}"] = browse.triples_sparql(pairs)
    return out


@pytest.mark.parametrize("name", sorted(_browse_costed()))
def test_a_browse_read_costs_what_its_shape_allows(browse_sized_stores, name):
    """x16 packages: a searched value, a first page and a page's triples are keyed or stop at their LIMIT
    (:data:`KEYED_BOUND`); a read that walks every match grows at most linearly (:data:`LINEAR_BOUND`). The old
    package search, type first, scanned every package: x23.7 here, 4.7 s on bb-test-1221 (BB-138)."""
    query = _browse_costed()[name]
    bound = LINEAR_BOUND if _walks_every_match(name) else KEYED_BOUND
    cost = _grows_past(*browse_sized_stores, query, lambda cost: cost.large > KEYED_SECONDS and cost.ratio > bound)
    assert cost is None, (
        f"{name}: x16 packages took x{cost.ratio:.1f} ({cost.small:.4f} s -> {cost.large:.4f} s CPU, twice), "
        f"more than x{bound:g}: a scan where a lookup should be, or a join without keys (BB-138, LES-334)")
