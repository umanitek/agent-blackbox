"""The store read front relays only the query shapes Blackbox's readers send, never a whole-store scan.

Security finding (LOOP-002 cycle 32, map N1 depth 2: the read front, a sandboxed agent's only
route to the rule store, DEC-140). The front refuses writes, other endpoints, SERVICE and
ambiguous text, but relays ANY read query. A read can cost the whole store: a whole-store
aggregate, an unbounded triple scan or a cross join. Oxigraph does not cancel a query when the
client gives up (LES-186), so the front's 35 s upstream timeout frees its own thread while the
store keeps running. A program in the agent sandbox, which may reach the front's port by design,
can keep up to 32 such queries starting every 35 s. The store's memory then grows until the node is
killed (BB-044 class), and every live lookup answers could-not-tell meanwhile. Package installs
are then held or only flagged, and the person's machine bears the load. LES-184 already rules
"never run whole-store aggregates on a node". LES-238 says classify by what is known safe, refuse
the rest.

Contract: ``read_front.policy.judge`` refuses a query no Blackbox reader sends, and still relays
a reader's own query shape. Red on land/engine-2026-12-12 @ a1ed3c2467.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.sync.read_front import policy

PORT = 7900
HEADERS = {"Host": f"127.0.0.1:{PORT}", "Content-Type": policy.SPARQL_QUERY}

WHOLE_STORE = {
    "count_every_triple": "SELECT (COUNT(*) AS ?n) WHERE { ?s ?p ?o }",
    "unbounded_scan": "SELECT * WHERE { GRAPH ?g { ?s ?p ?o } }",
    "cross_join": "SELECT * WHERE { ?a ?b ?c . ?d ?e ?f }",
}


def _judge(text: str) -> policy.Verdict:
    return policy.judge("POST", "/query", HEADERS, text.encode("utf-8"), PORT)


@pytest.mark.parametrize("name", sorted(WHOLE_STORE))
def test_a_whole_store_query_is_not_relayed(name):
    verdict = _judge(WHOLE_STORE[name])
    assert verdict.refused, f"the read front relays a whole-store query ({name}) to the node's store"


def test_a_bounded_lookup_is_still_relayed():
    # The live lookup's own query (a hand-written bounded query is not a reader's shape: refused too).
    from plugins.blackbox.ruleset.live import lookup
    assert not _judge(lookup._dependency_sparql([("left-pad", "npm")])).refused
