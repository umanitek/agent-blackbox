"""The store read front relays the readers' own query shapes and nothing else, and caps its store queries.

Fix for LOOP-002 cycle 32 Medium (red test ``test_blackbox_read_front_cost.py``): the front
relayed any read, and a read can cost the whole store. ``sync.read_front.shapes`` now relays a query
only when its shape is one ``ruleset.reader_queries`` lists, within that reader's caps, and the front
sends at most ``MAX_STORE_QUERIES`` to the store at once.

The drift guard: the real readers (refresh, lookups, browse, network lists, the small-tier lanes)
run against a store that judges every query they send as the front would. A reader whose query is
not listed fails here, not on a person's machine.
"""

from __future__ import annotations

import threading

import pytest

from plugins.blackbox import ruleset
from plugins.blackbox.ruleset import fetching, graph_queries
from plugins.blackbox.ruleset import live
from plugins.blackbox.ruleset.live import browse, lookup, network_lists
from plugins.blackbox.sync.read_front import policy, server, shapes
from tests.plugins.test_blackbox_live_lookup import CG, GRAPHS, PART_A, PART_B, SCOPE
from tests.plugins.test_blackbox_live_lookup_store_tamper import WATCHED, _Node, _quiet_and_fresh, _RealStore

pytest.importorskip("rdflib")

PORT = 7900
HEADERS = {"Host": f"127.0.0.1:{PORT}", "Content-Type": policy.SPARQL_QUERY}


@pytest.fixture(autouse=True)
def _verified_graph(monkeypatch):
    """The verified graph the front checks graph-bound values against: the tests' graph and the samples'."""
    monkeypatch.setattr(shapes, "verified_graphs", lambda: frozenset({CG, ruleset.SAMPLE_GRAPH}))


def _refused(text: str) -> str:
    verdict = policy.judge("POST", "/query", HEADERS, text.encode("utf-8"), PORT)
    return verdict.reason if verdict.refused else ""


#: rdflib's query parser is not thread-safe, and the live lookup asks its chunks side by side.
_RDFLIB = threading.Lock()


class _JudgedStore(_RealStore):
    """An rdflib store that first judges every query as the read front would."""

    def __init__(self, graphs: dict) -> None:
        super().__init__(graphs)
        self.refused: list[tuple[str, str]] = []
        self.asked = 0

    def select(self, sparql: str, *, timeout=None):
        self.asked += 1
        reason = _refused(sparql)
        if reason:
            self.refused.append((reason, sparql[:300]))
        with _RDFLIB:
            return super().select(sparql, timeout=timeout)


# ------------------------------------------------ drift: every query the readers send is relayed

def test_every_reader_sample_is_relayed():
    refused = [(query.name, _refused(query.text)) for query in ruleset.reader_queries() if _refused(query.text)]
    assert refused == []


def test_the_refresh_and_the_lookups_send_only_relayed_shapes():
    store = _JudgedStore(GRAPHS)
    node = _Node()
    scope = None
    for _ in range(2):   # the second refresh reads the fingerprints a second time
        scope = live.refresh_scope(node, CG, previous=scope, confirmed=[PART_A, PART_B],
                                   suppressed=SCOPE.suppressed_subjects, revoked=SCOPE.revoked_identifiers, store=store)
    found = live.VerifiedLookup(scope, store)
    found.dependencies([WATCHED, ("npm", "left-pad", "*")] + [("pypi", f"pkg-{n}", "1.0") for n in range(450)])
    found.iocs([f"ioc:domain:host-{n}.example" for n in range(450)])
    assert store.asked > 5 and store.refused == []


@pytest.mark.parametrize("filters", [
    {}, {"category": "dependency"}, {"category": "dependency", "ecosystem": "npm"},
    {"category": "dependency", "needle": "wallet-security-checker"}, {"category": "ioc"},
    {"category": "ioc", "needle": "evil.example"}, {"offset": browse.MAX_DEPTH - browse.MAX_PAGE, "limit": browse.MAX_PAGE},
])
def test_every_browse_page_sends_only_relayed_shapes(filters):
    from dataclasses import replace
    from plugins.blackbox.ruleset.live.asset_facts import ECOSYSTEM_COUNT_PREFIX
    store = _JudgedStore(GRAPHS)
    counted = replace(SCOPE, verified_counts={"dependency": 60_000, "ioc": 60_000, f"{ECOSYSTEM_COUNT_PREFIX}npm": 60_000})
    browse.public_page(counted, store, **filters)
    assert store.asked and store.refused == []


def test_the_network_lists_send_only_relayed_shapes():
    store = _JudgedStore(GRAPHS)
    network_lists.read_assets(store, [PART_A, PART_B], {})
    network_lists.graph_reachable(SCOPE, store_factory=lambda _url: store, now=1e12)
    assert store.asked >= 2 and store.refused == []


def test_the_small_tier_lanes_send_only_relayed_shapes():
    sent: list[str] = []

    class _Lanes:
        def query(self, sparql, _cg, **_):
            sent.append(sparql)
            return []

    vm = PART_A.rsplit("/", 2)[0] + "/"
    fetching._fetch_paged_lanes(_Lanes(), CG, lambda limit, after: graph_queries._verified_small_tier_lanes(limit, after, vm),
                                view=None)
    sent += graph_queries._verified_small_tier_lanes(fetching._PAGE_SIZE, "urn:defender:signal:x", vm)
    assert sent and [text for text in sent if _refused(text)] == []


# ------------------------------------------------ the caps and the exact shape

def test_a_reader_shape_past_its_value_cap_is_refused():
    packages = [(f"pkg-{n}", "npm") for n in range(lookup.CHUNK + 1)]
    assert _refused(lookup._dependency_sparql(packages[:lookup.CHUNK])) == ""
    assert "values" in _refused(lookup._dependency_sparql(packages))


def test_a_reader_shape_past_its_limit_is_refused():
    text = lookup._ioc_sparql(["example.com"])
    assert "LIMIT" in _refused(text.replace(f"LIMIT {lookup.ROW_LIMIT}", f"LIMIT {lookup.ROW_LIMIT + 1}"))


def test_a_word_added_to_a_reader_shape_is_another_shape():
    text = lookup._ioc_sparql(["example.com"])
    widened = text.replace("?t ?p ?o .", "?t ?p ?o . ?a ?b ?c .")
    assert "only the queries" in _refused(widened)


def test_an_unclosed_string_or_iri_is_refused():
    assert _refused('SELECT ?s WHERE { ?s ?p "open }') and _refused("SELECT ?s WHERE { ?s ?p <urn:open }")


# ------------------------------------------------ the store queries in flight

class _Sink:
    streaming = False

    def __init__(self) -> None:
        self.status = 0

    def send_plain(self, status, body, kind="text/plain"):
        self.status = status


def test_a_query_past_the_in_flight_cap_is_answered_busy(monkeypatch):
    monkeypatch.setattr(server, "STORE_SLOT_WAIT_SECONDS", 0.0)
    front = server.ReadFront(0, lambda: "http://127.0.0.1:1/query")
    for _ in range(server.MAX_STORE_QUERIES):
        front._store_slots.acquire()
    sink = _Sink()
    front.relay("SELECT (1 AS ?ok) WHERE {}", "", sink)
    assert sink.status == 503


def test_a_timed_out_query_keeps_its_slot_while_the_store_still_runs_it(monkeypatch):
    released = threading.Event()
    front = server.ReadFront(0, lambda: "http://127.0.0.1:1/query")
    monkeypatch.setattr(front, "_relay_held", lambda *_args: True)   # the store did not answer in time

    class _Timer:
        def __init__(self, seconds, action):
            self.seconds, self.action, self.daemon = seconds, action, False

        def start(self):
            released.set()

    monkeypatch.setattr(server.threading, "Timer", _Timer)
    front.relay("SELECT (1 AS ?ok) WHERE {}", "", _Sink())
    assert released.is_set()
    held = sum(front._store_slots.acquire(blocking=False) for _ in range(server.MAX_STORE_QUERIES))
    assert held == server.MAX_STORE_QUERIES - 1, "the abandoned query's slot was given back at once"


def test_a_shape_is_the_same_whatever_the_values():
    one = shapes.shape_of(lookup._dependency_sparql([("a", "npm")]))
    many = shapes.shape_of(lookup._dependency_sparql([(f"p{n}", "pypi") for n in range(30)]))
    assert one is not None and many is not None and one.text == many.text and many.longest_run == 60


# ------------------------------------------------ per-slot value rules (the review of 6ddd8cdeee)

DATA = f"did:dkg:context-graph:{CG}/"


@pytest.mark.parametrize("graph", [
    f"{DATA}_meta", f"{DATA}_shared_memory/0x0000000000000000000000000000000000000002/1", f"{DATA}_verifiable_memory/",
    "did:dkg:context-graph:0x00000000000000000000000000000000000000ff/other/_verifiable_memory/0xab/1", "urn:x",
])
def test_a_fingerprint_over_a_graph_that_is_not_a_verified_asset_is_refused(graph):
    from plugins.blackbox.ruleset.live import asset_integrity
    for text in (asset_integrity.count_sparql([PART_A, graph]), asset_integrity.fingerprint_sparql([graph])):
        assert "verified graph" in _refused(text), text[:120]


def test_a_fingerprint_over_verified_assets_is_relayed():
    from plugins.blackbox.ruleset.live import asset_integrity
    assert _refused(asset_integrity.count_sparql([PART_A, PART_B])) == ""
    assert _refused(asset_integrity.fingerprint_sparql([PART_A])) == ""


@pytest.mark.parametrize("prefix", ["", "did:", DATA, f"{DATA}_verifiable_memory/0x"])
def test_a_browse_prefix_other_than_the_verified_memory_is_refused(prefix):
    pattern = browse.subject_pattern("dependency", "", "", prefix)
    assert "verified graph" in _refused(browse.window_sparql(pattern, 0, 50))


def test_the_browse_prefix_of_the_verified_memory_is_relayed():
    pattern = browse.subject_pattern("dependency", "", "", f"{DATA}_verifiable_memory/")
    assert _refused(browse.window_sparql(pattern, 0, 50)) == ""


def test_the_meta_read_names_exactly_the_verified_graphs_meta():
    from plugins.blackbox.ruleset.live import asset_facts
    good = asset_facts.meta_sparql([PART_A])
    assert _refused(good) == ""
    assert "verified graph" in _refused(good.replace(f"<{DATA}_meta>", f"<{DATA}_shared_memory>"))


def test_with_no_verified_graph_a_graph_bound_query_is_refused_and_a_plain_one_relayed(monkeypatch):
    from plugins.blackbox.ruleset.live import asset_integrity
    monkeypatch.setattr(shapes, "verified_graphs", lambda: frozenset())
    assert _refused(asset_integrity.count_sparql([PART_A]))
    assert _refused(network_lists._PROBE_QUERY) == ""
