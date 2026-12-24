"""The store read front: a write through it is refused, a read answers as the store does (DEC-140).

Root fix under the 2026-12-03 store finding (the node's store takes SPARQL updates on loopback
with no authentication) and a 2026-12-12 finding that went round it: Blackbox's readers ask a query-only front,
so the store's own port can be closed to everyone but the node. The store here is a stand-in on
loopback that answers ``/query`` and records every request it gets, so "refused" means the store
was never asked. Loopback only: no live network.
"""

from __future__ import annotations

import http.client
import http.server
import json
import socket
import threading
import urllib.parse

import pytest

from plugins.blackbox.kernel import store
from plugins.blackbox.ruleset.live.health import LookupHealth
from plugins.blackbox.ruleset.live.lookup import VerifiedLookup
from plugins.blackbox.ruleset.live.scope import VerifiedScope
from plugins.blackbox.sync import read_front
from tests.waiting import wait_until

ROWS = {"head": {"vars": ["s"]}, "results": {"bindings": [
    {"s": {"type": "uri", "value": "urn:threat:1"}},
    {"s": {"type": "literal", "value": "left-pad"}}]}}


class _Store:
    """A loopback stand-in for the node's store: answers every request, records each one."""

    def __init__(self) -> None:
        self.requests: list[tuple[str, str, bytes]] = []
        owner = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _any(self) -> None:
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                owner.requests.append((self.command, self.path, body))
                answer = json.dumps(ROWS).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/sparql-results+json")
                self.send_header("Content-Length", str(len(answer)))
                self.end_headers()
                self.wfile.write(answer)

            do_GET = do_POST = do_PUT = do_DELETE = _any

            def log_message(self, *args) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/query"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def writes(self) -> list[tuple[str, str, bytes]]:
        """Every request that was not the front's one allowed relay (a form POST to /query)."""
        return [r for r in self.requests if not (r[0] == "POST" and r[1] == "/query"
                                                 and set(urllib.parse.parse_qs(r[2].decode())) == {"query"})]

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def homes(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    monkeypatch.setenv("BLACKBOX_DKG_HOME", str(tmp_path / "dkg"))
    (tmp_path / "bb").mkdir()
    (tmp_path / "dkg").mkdir()
    return tmp_path


@pytest.fixture
def stand_in():
    backing = _Store()
    yield backing
    backing.close()


@pytest.fixture
def front(stand_in):
    relay = read_front.ReadFront(0, upstream=lambda: stand_in.url)
    relay.start()
    yield relay
    relay.stop()


def _ask(front, method, path, body=b"", headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", front.port, timeout=5)
    sent = {"Host": f"127.0.0.1:{front.port}", **(headers or {})}
    connection.request(method, path, body=body or None, headers=sent)
    response = connection.getresponse()
    return response.status, response.read()


FORM = {"Content-Type": "application/x-www-form-urlencoded"}
WRITE = "INSERT DATA { <urn:x> <urn:y> <urn:z> }"
#: A query a Blackbox reader sends (the network lists' probe): the front relays only reader shapes
#: (``sync.read_front.shapes``, LOOP-002 cycle 32).
READER = "SELECT (1 AS ?ok) WHERE {}"


def test_a_read_through_the_front_answers_the_same_as_the_store(stand_in, front):
    query = READER
    direct = store.StoreClient(stand_in.url).select(query)
    through = store.StoreClient(store.front_url(front.port)).select(query)
    assert direct.known and through.known
    assert through.rows == direct.rows == [{"s": "urn:threat:1"}, {"s": '"left-pad"'}]
    status, _ = _ask(front, "GET", "/query?" + urllib.parse.urlencode({"query": query}))
    assert status == 200
    assert stand_in.writes() == []


@pytest.mark.parametrize("method, path, body, headers", [
    ("POST", "/update", urllib.parse.urlencode({"update": WRITE}).encode(), FORM),            # the update endpoint
    ("POST", "/query", urllib.parse.urlencode({"update": WRITE}).encode(), FORM),             # an update field on /query
    ("POST", "/query", urllib.parse.urlencode({"query": "SELECT * {}", "update": WRITE}).encode(), FORM),
    ("POST", "/query", WRITE.encode(), {"Content-Type": "application/sparql-update"}),        # an update body
    ("PUT", "/store?default", b"<urn:x> <urn:y> <urn:z> .", {"Content-Type": "application/n-triples"}),
    ("DELETE", "/store?default", b"", {}),
    ("POST", "/store", b"<urn:x> <urn:y> <urn:z> .", {"Content-Type": "application/n-triples"}),
    ("GET", "/update?" + urllib.parse.urlencode({"update": WRITE}), b"", {}),
    ("POST", "/query?update=x", urllib.parse.urlencode({"query": "SELECT * {}"}).encode(), FORM),
    ("POST", "/", urllib.parse.urlencode({"update": WRITE}).encode(), FORM),
])
def test_a_write_through_the_front_is_refused_and_never_reaches_the_store(stand_in, front, method, path, body, headers):
    status, _ = _ask(front, method, path, body, headers)
    assert 400 <= status < 500, status
    assert stand_in.requests == []


def test_a_request_naming_another_host_is_refused(stand_in, front):
    status, _ = _ask(front, "GET", "/query?query=ASK%7B%7D", headers={"Host": f"evil.example:{front.port}"})
    assert status == 403 and stand_in.requests == []


def test_a_stopped_front_is_not_serving_while_its_thread_is_still_ending(stand_in, monkeypatch):
    """BB-139: ``serving()`` is False once ``stop()`` returns, even while the serve thread has not yet ended.

    The thread is held alive past the end of its serve loop, as a slow thread exit would be. Read as "the thread is
    alive", ``serving()`` said yes with nothing listening, so ``run()`` skipped a restart beat and a reader in that
    window was refused."""
    from plugins.blackbox.sync.read_front import server as front_server
    ending = threading.Event()
    serve = front_server._BoundedServer.serve_forever

    def serve_then_linger(self, *args, **kwargs):
        serve(self, *args, **kwargs)
        ending.wait(5)                                       # the thread outlives its listener for a moment

    monkeypatch.setattr(front_server._BoundedServer, "serve_forever", serve_then_linger)
    relay = read_front.ReadFront(0, upstream=lambda: stand_in.url)
    relay.start()
    try:
        assert relay.serving()
        relay.stop()
        assert not relay.serving(), "a front with its listener closed said it was serving"
    finally:
        ending.set()


def test_the_front_starts_again_when_its_listener_stops(stand_in):
    relay = read_front.ReadFront(0, upstream=lambda: stand_in.url)
    stopping = threading.Event()
    runner = threading.Thread(target=relay.run, args=(stopping,), kwargs={"check_every": 0.01}, daemon=True)
    runner.start()
    try:
        wait_until(relay.serving, what="the front listening")
        relay.stop()                                         # the listener dies
        wait_until(relay.serving, what="the front listening again")
        assert store.StoreClient(store.front_url(relay.port)).select(READER).known
    finally:
        stopping.set()
        runner.join(5)


def test_readers_ask_the_front_once_it_is_in_service_and_the_store_until_then(homes, stand_in):
    home = _node_home(homes)
    status = {"storeUrl": "http://127.0.0.1:7879/query"}
    assert store.reader_url(status) == "http://127.0.0.1:7879/query"      # no front yet: as before
    relay = _proving_front(stand_in, home)
    relay.start()
    try:
        read_front.enable(relay.port)
        assert store.reader_url(status) == store.front_url(relay.port)
        assert store.reader_url({}) == store.front_url(relay.port)          # no quiet return to the store
    finally:
        relay.stop()
    down = store.reader_endpoint(status)                                    # the front stopped: no endpoint, a reason
    assert down.url == "" and "did not answer" in down.problem


def test_one_definition_names_the_store_ports_and_the_front_and_they_never_meet(homes):
    (homes / "dkg" / "config.json").write_text(json.dumps({"store": {"backend": "oxigraph-server",
                                                                     "options": {"port": 7879}}}), encoding="utf-8")
    assert store.store_endpoints() == store.StoreEndpoints(tuple(sorted({7879, *store.BROWSER_BLOCKED_PORTS})), None)
    with pytest.raises(ValueError):
        read_front.enable(7879)                              # a front on the store's own port
    read_front.enable(7980)
    ends = store.store_endpoints()
    assert 7879 in ends.store_ports and 7980 not in ends.store_ports and ends.front_port == 7980
    assert ends.front_url == "http://127.0.0.1:7980/query"


def _closed_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def test_a_front_that_is_down_is_could_not_tell_and_the_alarm_names_it(homes, tmp_path):
    port = read_front.enable(_closed_port())                 # in service, but nothing listens there
    health = LookupHealth(tmp_path / "lookup.json")
    scope = VerifiedScope(context_graph_id="g", store_url=store.front_url(port),
                          assertion_graphs=frozenset({"urn:g"}))
    lookup = VerifiedLookup(scope, store.StoreClient(scope.store_url, timeout=1.0), health=health)
    answer = lookup.dependencies([("npm", "left-pad", "1.0.0")])
    assert not answer.known                                  # fail-open: could not tell, never a block
    state = health.read()
    assert state.degraded and f"read front on port {port} did not answer" in state.problem()


# ---------------------------------------------- review fixes (2026-12-12, on 7ac1945e8b)


@pytest.mark.parametrize("query", [
    "SELECT * WHERE { SERVICE <http://127.0.0.1:1/x> { ?s ?p ?o } }",
    "select * where { service silent <http://127.0.0.1:1/x> { ?s ?p ?o } }",
    "SELECT * WHERE { ?a ?b ?c .SERVICE ?where { ?s ?p ?o } }",
    "SELECT * WHERE {\n  Service\t<http://127.0.0.1:1/x> { ?s ?p ?o } }",
    # re-review (2026-12-12, on 3963175bcf):
    "PREFIX : <http://127.0.0.1:1/> SELECT * WHERE { SERVICE:query { ?s ?p ?o } }",
    "SELECT * WHERE { ?s ?p ?o FILTER(1<2)SERVICE#>\n<http://127.0.0.1:1/x>{ ?a ?b ?c } }",
    "SELECT * WHERE { ?s ?p ?o FILTER(?o<?s)SERVICE#>\n<http://127.0.0.1:1/x>{ ?a ?b ?c } }",
    "SELECT * WHERE { <urn:a#> ?p ?o FILTER(1<2)SERVICE#>\n<http://127.0.0.1:1/x>{ ?a ?b ?c } }",
    'SELECT * WHERE { ?s ?p ?o # """\nSERVICE <http://127.0.0.1:1/x> { ?a ?b ?c } # """\n}',
    "SELECT * WHERE { ?s ?p ?o FILTER(1<2#>\"\"\"\n) SERVICE <http://127.0.0.1:1/x> { ?a ?b ?c } #\"\"\"\n}",
    "SELECT * WHERE { ?s ?p ?o FILTER(1<'>' ) SERVICE<http://127.0.0.1:1/x>{ ?a ?b ?c }#'\n}",
    'SELECT * WHERE { ?s ?p "\\u0022 } SERVICE <http://127.0.0.1:1/x> { ?a ?b ?c } { \\u0022" }',
    "SELECT * WHERE { ?s ?p ?o ) SERVICE <http://127.0.0.1:1/x> { ?a ?b ?c } }",
    # re-review (2026-12-12, on cf3d2154aa): a prefixed name ending in ':', '-' or '·'
    "PREFIX ex: <urn:x:> SELECT * WHERE { ?s ?p ?o FILTER(ex:<ex:)SERVICE#>)\n<http://127.0.0.1:1/x>{ ?a ?b ?c } }",
    "PREFIX ex: <urn:x:> SELECT * WHERE { ?s ?p ?o FILTER(ex:a-<ex:)SERVICE#>)\n<http://127.0.0.1:1/x>{ ?a ?b ?c } }",
    "PREFIX ex: <urn:x:> SELECT * WHERE { ?s ?p ?o FILTER(ex:a\u00b7<ex:)SERVICE#>)\n<http://127.0.0.1:1/x>{ ?a ?b ?c } }",   # a real middle dot, not an escape
])
def test_a_federated_query_is_refused_and_never_reaches_the_store(stand_in, front, query):
    """SERVICE makes the store fetch a URL of the asker's choosing; no Blackbox reader uses it."""
    status, _ = _ask(front, "POST", "/query", urllib.parse.urlencode({"query": query}).encode(), FORM)
    assert status == 400 and stand_in.requests == []


@pytest.mark.parametrize("query", [
    'SELECT ?t WHERE { ?t <urn:defender:p:package> "service" }',
    "SELECT ?service WHERE { ?service ?p <urn:service> }",
    "PREFIX ex: <urn:x:> SELECT ?t WHERE { ?t ex:service ?o }",
    "SELECT ?t WHERE { ?t ?p ?o } # SERVICE in a comment\n",
    # the shapes Blackbox's readers write must keep passing the lexer:
    "SELECT ?t WHERE { ?t <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:defender:IocSignal> . }",
    "SELECT ?g ?n WHERE { VALUES (?g ?m) { (<did:dkg:a/1> <did:dkg:a/1/m>) (<did:dkg:a/2> <did:dkg:a/2/m>) } GRAPH ?g { ?s ?p ?o } }",
    'SELECT ?t WHERE { ?t ?p ?v FILTER(STR(?t) > "urn:x" && ?v IN (<urn:a>, <urn:b>) && ?v != <urn:c>) }',
    'SELECT (COUNT(DISTINCT ?t) AS ?n) WHERE { ?t ?p "5"^^<http://www.w3.org/2001/XMLSchema#int> FILTER(?n <= 3) }',
    "SELECT ?t WHERE { ?t ?p ?o FILTER(?o < ?t) FILTER EXISTS { ?t <urn:a#b> ?x } }",
])
def test_the_word_service_inside_a_value_a_name_or_a_comment_still_passes(stand_in, front, query, monkeypatch):
    # The SERVICE check's own layer: these hand-written queries are no reader's shape, so the shape
    # check (tested in test_blackbox_read_front_shapes.py) is set aside here.
    from plugins.blackbox.sync.read_front import shapes
    monkeypatch.setattr(shapes, "refusal_of", lambda _query: "")
    status, _ = _ask(front, "POST", "/query", urllib.parse.urlencode({"query": query}).encode(), FORM)
    assert status == 200 and len(stand_in.requests) == 1


def test_an_answer_past_the_cap_is_cut_and_never_reads_as_whole(stand_in, front, monkeypatch):
    from plugins.blackbox.sync.read_front import server
    monkeypatch.setattr(server, "MAX_ANSWER_BYTES", 64)                 # ROWS is larger than this
    answer = store.StoreClient(store.front_url(front.port)).select(READER)
    assert not answer.known


def test_requests_past_the_concurrency_cap_are_turned_away_at_once(monkeypatch):
    from plugins.blackbox.sync.read_front import server
    monkeypatch.setattr(server, "MAX_CONNECTIONS", 2)
    monkeypatch.setattr(server, "UPSTREAM_TIMEOUT_SECONDS", 120.0)   # the front's own wait frees no slot either
    # Event-based (a flake seen in a loaded run): the two held requests stay held until the test
    # lets them go — no timer on either side can free a slot before the third request is judged.
    release, both_held = threading.Event(), threading.Event()
    held_count, count_lock = [0], threading.Lock()
    slow = _Store()
    original = slow.server.RequestHandlerClass._any

    def held(handler):
        with count_lock:
            held_count[0] += 1
            if held_count[0] == 2:
                both_held.set()
        release.wait(120)
        original(handler)
    slow.server.RequestHandlerClass.do_POST = held
    relay = read_front.ReadFront(0, upstream=lambda: slow.url)
    relay.start()
    try:
        waiting = [threading.Thread(target=store.StoreClient(store.front_url(relay.port), timeout=120).select,
                                    args=(READER,), daemon=True) for _ in range(2)]
        for thread in waiting:
            thread.start()
        wait_until(both_held.is_set, timeout=60, what="both requests held at the store")
        assert relay.active() == 2
        # Turned away = a 503, or the connection closed under a client still sending (the front answers
        # and closes without reading the request: the client may see a broken pipe or a reset first).
        try:
            status, _ = _ask(relay, "POST", "/query", urllib.parse.urlencode({"query": READER}).encode(), FORM)
        except (BrokenPipeError, ConnectionResetError):
            status = 503
        assert status == 503 and held_count[0] == 2, "the third request reached the store"
    finally:
        release.set()
        relay.stop()
        slow.close()


def test_the_relay_gives_up_just_after_the_longest_reader_does():
    from plugins.blackbox.ruleset.fetching import STORE_LANE_TIMEOUT_SECONDS
    from plugins.blackbox.ruleset.live import asset_facts, browse, network_lists
    from plugins.blackbox.sync.read_front import server
    longest = max(STORE_LANE_TIMEOUT_SECONDS, asset_facts.QUERY_TIMEOUT_SECONDS, browse.BROWSE_TIMEOUT_SECONDS,
                  network_lists.QUERY_TIMEOUT_SECONDS, store.LOOKUP_TIMEOUT_SECONDS)
    assert longest < server.UPSTREAM_TIMEOUT_SECONDS <= longest + 10


def test_a_store_that_never_answers_is_a_gateway_timeout(stand_in, monkeypatch):
    from plugins.blackbox.sync.read_front import server
    monkeypatch.setattr(server, "UPSTREAM_TIMEOUT_SECONDS", 0.3)
    hung = threading.Event()
    stand_in.server.RequestHandlerClass.do_POST = lambda handler: hung.wait(5)
    relay = read_front.ReadFront(0, upstream=lambda: stand_in.url)
    relay.start()
    try:
        status, _ = _ask(relay, "POST", "/query", urllib.parse.urlencode({"query": READER}).encode(), FORM)
        assert status in (502, 504)
    finally:
        hung.set()
        relay.stop()


def _node_home(homes, token="node-token-1"):
    (homes / "dkg" / "auth.token").write_text(token, encoding="utf-8")
    return homes / "dkg"


def test_a_record_that_is_a_link_or_writable_by_others_is_not_believed(homes):
    read_front.enable(7980)
    record = homes / "bb" / store.READ_FRONT_RECORD
    assert store.read_front_port() == 7980
    record.chmod(0o622)
    assert store.read_front_port() is None                    # writable by group / others
    record.chmod(0o600)
    elsewhere = homes / "planted.json"
    elsewhere.write_text(json.dumps({"port": 7981}), encoding="utf-8")
    elsewhere.chmod(0o600)
    record.unlink()
    record.symlink_to(elsewhere)
    assert store.read_front_port() is None                    # a link is never followed


def test_readers_ask_only_a_front_that_proves_it_serves_this_node(homes, stand_in):
    home = _node_home(homes)
    ours = _proving_front(stand_in, home)
    other = read_front.ReadFront(0, upstream=lambda: stand_in.url, prove=lambda nonce: "0" * 64)
    ours.start()
    other.start()
    try:
        read_front.enable(ours.port)
        assert store.reader_endpoint({}).url == store.front_url(ours.port)
        read_front.enable(other.port)
        refused = store.reader_endpoint({"storeUrl": "http://127.0.0.1:7879/query"})
        assert refused.url == "" and "not this node" in refused.problem
    finally:
        ours.stop()
        other.stop()


def test_a_front_that_is_expected_but_has_no_record_is_an_alarm_never_the_store(homes):
    read_front.enable(_closed_port())
    (homes / "bb" / store.READ_FRONT_RECORD).unlink()          # the record removed; the install mark stays
    endpoint = store.reader_endpoint({"storeUrl": "http://127.0.0.1:7879/query"})
    assert endpoint.url == "" and "record is missing" in endpoint.problem


def test_the_refresh_raises_the_lookup_alarm_when_the_front_cannot_be_used(homes, tmp_path, monkeypatch):
    from plugins.blackbox.ruleset import live
    from plugins.blackbox.ruleset.live import health
    fresh = LookupHealth(tmp_path / "lookup.json")
    monkeypatch.setattr(health, "HEALTH", fresh)
    read_front.enable(_closed_port())
    (homes / "bb" / store.READ_FRONT_RECORD).unlink()

    class _Node:
        def status(self, timeout=None):
            return {"storeUrl": "http://127.0.0.1:7879/query"}
    scope = live.refresh_scope(_Node(), "g", previous=live.VerifiedScope(store_url="http://127.0.0.1:7879/query"),
                               confirmed=[], suppressed=[], revoked=[])
    assert scope.store_url == "" and fresh.read().degraded and "read front" in fresh.read().problem()


def test_a_keyword_spelled_with_a_codepoint_escape_is_refused(stand_in, front):
    query = "SELECT * WHERE { \\u0053ERVICE <http://127.0.0.1:1/x> { ?s ?p ?o } }"
    status, _ = _ask(front, "POST", "/query", urllib.parse.urlencode({"query": query}).encode(), FORM)
    assert status == 400 and stand_in.requests == []



# ---------------------------------------------- re-review fixes (2026-12-12, on 3963175bcf)


def test_a_request_dribbled_a_byte_at_a_time_is_closed_at_the_deadline_from_accept(stand_in, monkeypatch):
    """The probe held a slot by sending one byte every 0.5 s: a per-read timeout never fires."""
    import socket as sockets
    import time
    from plugins.blackbox.sync.read_front import server
    monkeypatch.setattr(server, "REQUEST_READ_SECONDS", 0.5)
    relay = read_front.ReadFront(0, upstream=lambda: stand_in.url)
    relay.start()
    pacing = threading.Event()
    try:
        connection = sockets.create_connection(("127.0.0.1", relay.port), timeout=5)
        started = time.monotonic()
        closed = False
        for byte in b"POST /query HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Slow: " + b"a" * 400:
            try:
                connection.sendall(bytes([byte]))
            except OSError:
                closed = True
                break
            pacing.wait(0.05)
            if time.monotonic() - started > 4:
                break
        if not closed:
            connection.settimeout(1)
            try:
                closed = connection.recv(1) == b""
            except OSError:
                closed = True
        assert closed and time.monotonic() - started < 4
        wait_until(lambda: relay.active() == 0, what="the slot given back")
    finally:
        connection.close()
        relay.stop()


def _proving_front(stand_in, home):
    from plugins.blackbox.kernel.store import node_proof
    return read_front.ReadFront(0, upstream=lambda: stand_in.url, prove=lambda nonce: node_proof(home, nonce))


def test_the_front_answers_a_fresh_challenge_a_recorded_answer_does_not_pass(homes, stand_in):
    """The proof is an HMAC of the reader's random value keyed on the node token: a value read off
    the real front once (the old public identity) proves nothing the next time."""
    from plugins.blackbox.kernel.store import node_identity
    home = _node_home(homes)
    real = _proving_front(stand_in, home)
    replaying = read_front.ReadFront(0, upstream=lambda: stand_in.url, prove=lambda nonce: node_identity(home))
    real.start()
    replaying.start()
    try:
        read_front.enable(real.port)
        assert store.reader_endpoint({}).url == store.front_url(real.port)
        read_front.enable(replaying.port)
        refused = store.reader_endpoint({})
        assert refused.url == "" and "not this node" in refused.problem
    finally:
        real.stop()
        replaying.stop()


def test_without_the_token_the_listening_sockets_owner_must_be_the_node_user(homes, stand_in, tmp_path, monkeypatch):
    from plugins.blackbox.kernel.store import endpoints
    elsewhere = tmp_path / "node-home"
    elsewhere.mkdir()
    (elsewhere / "auth.token").write_text("node-token-1", encoding="utf-8")   # the reader cannot read this one
    relay = _proving_front(stand_in, elsewhere)
    relay.start()
    try:
        read_front.enable(relay.port, node_uid=4242)
        monkeypatch.setattr(endpoints.platform, "listening_uid", lambda port: 4242)
        assert store.reader_endpoint({}).url == store.front_url(relay.port)
        monkeypatch.setattr(endpoints.platform, "listening_uid", lambda port: 1001)
        assert "not the node's user" in store.reader_endpoint({}).problem
        monkeypatch.setattr(endpoints.platform, "listening_uid", lambda port: None)
        assert store.reader_endpoint({}).url == ""                            # could not check: never trusted
    finally:
        relay.stop()


def test_the_linux_socket_table_names_the_owner_of_a_listening_port():
    from plugins.blackbox.kernel.store.platform import linux
    table = ("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
             "   0: 0100007F:1F2C 00000000:0000 0A 00000000:00000000 00:00000000 00000000   998        0 1 1\n"
             "   1: 0100007F:1F2D 0100007F:9C40 01 00000000:00000000 00:00000000 00000000  1000        0 2 1\n")
    assert linux.owner_of(table, 0x1F2C) == 998          # listening on 127.0.0.1:7980
    assert linux.owner_of(table, 0x1F2D) is None         # established, not listening
    assert linux.owner_of(table, 7) is None


def test_a_health_check_without_a_fresh_nonce_is_refused(front):
    status, _ = _ask(front, "GET", store.HEALTH_PATH, b"", {})
    assert status == 400


def test_a_front_answering_a_proof_out_of_ascii_is_refused_never_raised(homes, stand_in):
    """Review Low (after BB-150): the reader compared the front's proof as text, and ``compare_digest`` raised on a
    character outside ASCII, so a program on the port answering one made the reader fail instead of refusing it."""
    _node_home(homes)
    other = read_front.ReadFront(0, upstream=lambda: stand_in.url, prove=lambda nonce: "é" * 64)
    other.start()
    try:
        read_front.enable(other.port)
        refused = store.reader_endpoint({"storeUrl": "http://127.0.0.1:7879/query"})
        assert refused.url == "" and "not this node" in refused.problem
    finally:
        other.stop()
