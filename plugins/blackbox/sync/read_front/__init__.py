"""The store read front: a query-only relay between every Blackbox reader and the node's store.

DEC-140 (root fix under the 2026-12-03 store finding): the node's store takes SPARQL updates on
its loopback port with no authentication, and Blackbox only ever reads it. Readers ask this front
instead (``kernel.store.reader_url``), so the store's port can be closed to everyone but the node
— by the agent sandbox and, on a Linux root install, the firewall.

* :class:`ReadFront` — the relay (:mod:`.policy` decides what passes: one query, nothing else)
  and its supervision (``run`` starts the listener again when it fails).
* :func:`enable` — put the front in service on a port (writes ``kernel.store``'s record); the
  installer's step, after it registers the front as a service beside the node.
* :func:`serve` — run the front for a Blackbox config until stopped: the service's entry
  (``blackbox read-front serve``, :mod:`.command`; ``python -m plugins.blackbox.sync.read_front`` still runs it).
* :func:`add_read_front_parser` / :func:`prove_and_enable` — the ``blackbox read-front`` command the installer starts
  the front and proves it with, in every engine layout (BBD-025).

Fail-open: a front that is down is a lookup that could not tell (the health alarm says the front
did not answer), never a block and never a quiet return to the store's port.

Pattern: Proxy (a protection proxy: the same query protocol, with only the read operation).

Usage::

    from plugins.blackbox.sync import read_front
    read_front.enable(7980)                       # installer, once
    read_front.serve(cfg, stopping)               # the service, blocks until *stopping* is set
"""

from __future__ import annotations

from .command import add_read_front_parser, prove_and_enable
from .policy import MAX_BODY_BYTES, Verdict, judge
from .server import ReadFront
from .service import enable, serve, store_query_url

__all__ = ["MAX_BODY_BYTES", "ReadFront", "Verdict", "add_read_front_parser", "enable", "judge", "prove_and_enable", "serve",
           "store_query_url"]
