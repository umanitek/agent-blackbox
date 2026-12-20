"""Store — read-only SPARQL access to the DKG node's LOCAL triple store.

A kernel sub-package (the kernel folder reached its file alarm). Why it
exists: the node's ``/api/query`` evaluates a query against a memory view
and answers an exact one-threat lookup in about 2 s; the store it reads from
(Oxigraph or Blazegraph, on loopback) answers the same lookup in about 2 ms
(bench bb-swm-c, DKG 10.0.23, 2026-10-10). The hot path asks the store.

* :class:`StoreClient` — ``select(sparql)`` with a hard timeout.
* :class:`StoreAnswer` — the three-outcome result: rows, or could-not-tell.
* :func:`loopback_store_url` — the store endpoint the node reports, accepted
  only when it is on this machine.
* :data:`STORE_FOLDER` — the folder under the node's home that holds its Oxigraph store;
  :func:`node_identity` — a short id of the node set up in a home (a hash of its token);
  :func:`node_proof` — the read front's answer to a reader's challenge (an HMAC keyed on the token).
* :data:`BROWSER_BLOCKED_PORTS` — the ports the node's own store may listen on (no browser opens them).
* :func:`configured_ports` — the ports the node's own config gives its store (what
  self-protection guards a write to).
* :func:`store_endpoints` / :func:`reader_url` — the ONE definition of where the writable store
  and Blackbox's query-only read front listen, and which of them a Blackbox reader asks
  (``endpoints.py``, DEC-140); :func:`explain_failure` names the front in a could-not-tell reason.

Usage::

    from ..kernel.store import StoreClient, loopback_store_url
    client = StoreClient(reader_url(node_status))
    answer = client.select("SELECT ?s WHERE { ... } LIMIT 10")
    if answer.known: rows = answer.rows
"""

from .blocked_ports import BROWSER_BLOCKED_PORTS
from .client import LOOKUP_TIMEOUT_SECONDS, StoreAnswer, StoreClient, loopback_store_url
from .endpoints import (DEFAULT_READ_FRONT_PORT, FRONT_EXPECTED_MARK, HEALTH_PATH, QUERY_PATH, READ_FRONT_RECORD,
                        ReaderEndpoint, StoreEndpoints, current_store_url, explain_failure, front_expected, front_url, prove_front,
                        read_front_port, reader_endpoint, reader_url, store_endpoints, write_read_front_record)
from .identity import STORE_FOLDER, node_identity, node_proof
from .node_config import configured_ports

__all__ = ["BROWSER_BLOCKED_PORTS", "DEFAULT_READ_FRONT_PORT", "FRONT_EXPECTED_MARK", "HEALTH_PATH", "LOOKUP_TIMEOUT_SECONDS", "QUERY_PATH",
           "READ_FRONT_RECORD", "STORE_FOLDER", "ReaderEndpoint", "StoreAnswer", "StoreClient", "StoreEndpoints",
           "configured_ports", "current_store_url", "explain_failure", "front_expected", "front_url", "loopback_store_url", "node_identity", "node_proof",
           "prove_front", "read_front_port", "reader_endpoint", "reader_url", "store_endpoints", "write_read_front_record"]
