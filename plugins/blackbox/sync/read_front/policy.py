"""What the read front lets through: one SPARQL query, and nothing else (DEC-140).

The front relays a request to the store's QUERY endpoint only, as a form ``query=`` POST — the
SPARQL 1.1 protocol's query operation, which the store evaluates as a query and never as an update
(Oxigraph keeps updates on ``/update`` and the Graph Store Protocol on ``/store``; Blazegraph takes
updates only under ``update=``). So the front does not parse SPARQL: it refuses every request that
is not exactly one query, and the store's query endpoint refuses an update spelled as a query.

Accepted (exactly what ``kernel.store.StoreClient`` sends, plus the protocol's other query forms):

* ``POST /query`` with ``application/x-www-form-urlencoded`` holding one ``query`` field;
* ``POST /query`` with ``application/sparql-query`` (the query is the body);
* ``GET /query?query=…``.

Refused: any other path (``/update``, ``/store``, ``/``), any other method, any other field
(``update``, ``using-graph-uri``, ``default-graph-uri``…), a body past :data:`MAX_BODY_BYTES`, a
``Host`` that is not this machine (a web page that renamed a hostname to 127.0.0.1 must not reach
the front — DNS rebinding), and a federated query: the ``SERVICE`` keyword makes the store itself
fetch a URL of the asker's choosing (another loopback service, the internet), and no Blackbox reader
uses it. Refused too: any query whose shape no Blackbox reader sends, or past that reader's caps
(:mod:`.shapes`, LOOP-002 cycle 32: a read can cost the whole store). The keyword is looked for outside string literals, IRIs and comments (:mod:`.keywords`, a
small lexer), and not as part of a name (``?service``, ``ex:service``), so a package called
"service" is still looked up. Refused with it: a query that can be read two ways (a ``<`` that
could be less-than or an IRI's start), unbalanced brackets, and any codepoint escape.

The front also answers ``GET`` ``kernel.store.HEALTH_PATH?nonce=…`` with proof that it serves this
node (``server``), so a reader can tell this front from a program that took its port.

Usage::

    verdict = judge(method, path, headers, body, front_port)
    if verdict.refused: answer verdict.status, verdict.reason
    else: relay verdict.query
"""

from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass
from typing import Mapping, Optional

from ...kernel import store
from . import shapes
from .keywords import Ambiguous, keyword_text

#: The largest request the front reads. A live lookup asks for at most 4,000 values in one query
#: (``ruleset.live.lookup.MAX_VALUES``), a few hundred KB; this keeps a margin and nothing more.
MAX_BODY_BYTES = 2 * 1024 * 1024
FORM = "application/x-www-form-urlencoded"
SPARQL_QUERY = "application/sparql-query"
_HOSTS = ("127.0.0.1", "localhost")
#: SERVICE as a keyword: not inside a variable, prefixed or blank-node name, or language tag.
#: ``SERVICE:x`` counts (re-review 2026-12-12): with an empty prefix it is the keyword and ``:x``.
_SERVICE = re.compile(r"(?<![\w:?$@\-])SERVICE(?![\w\-])", re.IGNORECASE)
#: A codepoint escape (``\u0053``, ``\U00000053``), refused ANYWHERE: the parser decodes them before it
#: reads the query (SPARQL 1.1 19.2), so one inside a string could spell the quote that ends it.
_ESCAPE = re.compile(r"\\[uU]")


@dataclass(frozen=True)
class Verdict:
    """``query`` — the SPARQL text to relay ("" when refused); ``status`` / ``reason`` — the
    HTTP answer for a refusal (``status`` 0 when allowed)."""

    query: str = ""
    status: int = 0
    reason: str = ""

    @property
    def refused(self) -> bool:
        return self.status != 0


def _refuse(status: int, reason: str) -> Verdict:
    return Verdict(status=status, reason=reason)


def body_length(headers: Mapping[str, str]) -> Optional[int]:
    """The declared body length, or None when it is missing or not a number."""
    try:
        length = int(headers.get("Content-Length", ""))
    except ValueError:
        return None
    return length if length >= 0 else None


def host_allowed(headers: Mapping[str, str], front_port: int) -> bool:
    """True when the request names this machine and the front's port (DNS rebinding guard)."""
    return str(headers.get("Host") or "") in {f"{name}:{front_port}" for name in _HOSTS}


def judge(method: str, target: str, headers: Mapping[str, str], body: bytes, front_port: int) -> Verdict:
    """The verdict on one request to the front listening on *front_port*."""
    if not host_allowed(headers, front_port):
        return _refuse(403, "the read front answers only this machine")
    parts = urllib.parse.urlsplit(target)
    if parts.path != store.QUERY_PATH:
        return _refuse(404, "the read front answers only SPARQL queries on /query")
    if method == "GET":
        return _one_query(urllib.parse.parse_qs(parts.query, keep_blank_values=True))
    if method != "POST":
        return _refuse(405, "the read front answers only GET and POST")
    if parts.query:
        return _refuse(400, "a POST to the read front carries its query in the body")
    kind = str(headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
    if kind == FORM:
        try:
            fields = urllib.parse.parse_qs(body.decode("utf-8"), keep_blank_values=True, strict_parsing=True)
        except (UnicodeDecodeError, ValueError):
            return _refuse(400, "the form could not be read")
        return _one_query(fields)
    if kind == SPARQL_QUERY:
        try:
            return _query_text(body.decode("utf-8"))
        except UnicodeDecodeError:
            return _refuse(400, "the query is not UTF-8")
    return _refuse(415, "the read front takes only a SPARQL query")


def _one_query(fields: Mapping[str, list[str]]) -> Verdict:
    if set(fields) != {"query"} or len(fields["query"]) != 1:
        return _refuse(400, "the read front takes exactly one query field and nothing else")
    return _query_text(fields["query"][0])


def _query_text(text: str) -> Verdict:
    if not text.strip():
        return _refuse(400, "empty query")
    if _ESCAPE.search(text):
        return _refuse(400, "the read front does not relay codepoint escapes")
    try:
        keywords = keyword_text(text)
    except Ambiguous as exc:
        return _refuse(400, f"the read front cannot read this query one way only ({exc})")
    if _SERVICE.search(keywords):
        return _refuse(400, "the read front does not relay federated queries (SERVICE)")
    # Only a reader's own query shape, within that reader's caps: never a whole-store read (:mod:`.shapes`).
    refusal = shapes.refusal_of(text)
    if refusal:
        return _refuse(400, refusal)
    return Verdict(query=text)
