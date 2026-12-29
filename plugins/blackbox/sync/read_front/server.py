"""The read front's relay and its supervision (DEC-140).

:class:`ReadFront` listens on a loopback port, judges each request (:mod:`.policy`) and relays an
allowed query to the store's query endpoint as one form ``query=`` POST, answering with the
store's status, content type and body. It never sends anything to any other store route.

:meth:`ReadFront.run` is the supervision: it serves until told to stop, and when the listener
fails (it cannot bind, or serving raises) it logs a WARNING and starts it again after a back-off
(:data:`RESTART_FIRST_SECONDS` doubling to :data:`RESTART_MAX_SECONDS`). WHY in-process: the front
runs as its own process under the node's service user (the installer registers it); the service manager restarts the process, this restarts the listener.

Threads, not an executor (LES-PENDING-e2d16b): requests are served on daemon threads
(``ThreadingHTTPServer``), so a request stuck on a slow store never holds the process's exit.

Limits (review 2026-12-12): at most :data:`MAX_STORE_QUERIES` queries at the store at once (one
that timed out still counts for :data:`ABANDONED_HOLD_SECONDS`: the store keeps running it, LES-186);
at most :data:`MAX_CONNECTIONS` requests at once (one more is answered
503 at once and closed, never queued); the WHOLE request must arrive within
:data:`REQUEST_READ_SECONDS` of the connection being accepted — a deadline, not a per-read timeout, so
a client sending a byte at a time cannot hold a slot (re-review 2026-12-12); the store gets :data:`UPSTREAM_TIMEOUT_SECONDS` (504 after);
the answer is STREAMED to the reader in :data:`CHUNK_BYTES` pieces, never held whole, and cut at
:data:`MAX_ANSWER_BYTES`. A cut answer must never read as a whole one: it is sent without a
``Content-Length`` and ends by closing the connection, so a cut leaves truncated SPARQL-JSON, which
``kernel.store.StoreClient`` reads as "malformed results" — could not tell.

``GET /health?nonce=<hex>`` answers ``{"proof": <HMAC of the nonce keyed on the node's token>}``
(*prove*, ``kernel.store.node_proof``): a reader sends a fresh random nonce and checks the answer
before trusting the port (``kernel.store.reader_endpoint``); a recorded answer proves nothing next
time.

Where the store is: *upstream* is asked for the store's query URL (the loopback URL the node
reports in ``GET /api/status``); the answer is kept :data:`UPSTREAM_REFRESH_SECONDS` and asked
again at once after a relay that could not reach it (a node restart may move nothing, or the port).

Usage::

    front = ReadFront(port, upstream=lambda: store.loopback_store_url(client.status()))
    front.run(stop_event)          # blocks; or front.start() / front.stop() around a test
"""

from __future__ import annotations

import http.server
import io
import json
import logging
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Optional, Protocol

from ...kernel import local_http, store
from . import policy

logger = logging.getLogger(__name__)

#: The longest the front waits for the store: just above the longest reader's own timeout (the
#: network lists' 30 s), so the reader gives up first and says "could not tell", and a query no
#: reader still waits for does not keep a thread and the store busy for long.
UPSTREAM_TIMEOUT_SECONDS = 35.0
#: The largest answer relayed. The biggest reader answer is one asset's whole IOC list (network
#: lists, tens of MB); the cap stops an endless answer, the streaming keeps memory flat below it.
MAX_ANSWER_BYTES = 256 * 1024 * 1024
CHUNK_BYTES = 64 * 1024
#: Requests served at once. A lookup asks a few queries side by side per process; several agents
#: and the refresh together stay well under this.
MAX_CONNECTIONS = 32
#: Queries sent to the store at once (LOOP-002 cycle 32): the cost the front can put on the node,
#: whoever asks. A lookup asks up to 4 side by side (``ruleset.live.lookup.PARALLEL_QUERIES``); a
#: query past this waits up to :data:`STORE_SLOT_WAIT_SECONDS` for a slot, then is answered 503.
MAX_STORE_QUERIES = 6
STORE_SLOT_WAIT_SECONDS = 5.0
#: How long a query the front stopped waiting for still holds its slot: the store does not cancel
#: it (LES-186), so it is counted as running for one more upstream timeout.
ABANDONED_HOLD_SECONDS = UPSTREAM_TIMEOUT_SECONDS
#: How long a client may take to send its WHOLE request, from the connection's accept.
REQUEST_READ_SECONDS = 10.0
#: How long one write of an answer to the reader may wait (a reader that stops reading lets go).
ANSWER_WRITE_SECONDS = UPSTREAM_TIMEOUT_SECONDS
#: A challenge's nonce: hex, of a size a reader's ``secrets.token_hex`` gives.
_NONCE = re.compile(r"[0-9a-f]{32,128}")
_BUSY = b"HTTP/1.0 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: 25\r\n\r\nthe read front is busy.\r\n"
_TEXT = "text/plain; charset=utf-8"
#: How long the store URL the node reported is reused before asking again.
UPSTREAM_REFRESH_SECONDS = 30.0
RESTART_FIRST_SECONDS = 1.0
RESTART_MAX_SECONDS = 30.0


class AnswerSink(Protocol):
    """Where the relay writes an answer: the request handler of one connection."""

    streaming: bool
    wfile: Any

    def send_plain(self, status: int, body: bytes, kind: str = ...) -> None: ...

    def begin_stream(self, status: int, kind: str) -> None: ...


class _Upstream:
    """The store's query URL, asked of *resolve* and kept for a while (see the module doc)."""

    def __init__(self, resolve: Callable[[], str], front_port: int) -> None:
        self._resolve = resolve
        self.front_port = front_port   # set again once the listener knows its port
        self._lock = threading.Lock()
        self._url = ""
        self._at = 0.0

    def url(self) -> str:
        with self._lock:
            if not self._url or time.monotonic() - self._at >= UPSTREAM_REFRESH_SECONDS:
                self._url, self._at = self._checked(self._resolve()), time.monotonic()
            return self._url

    def forget(self) -> None:
        with self._lock:
            self._url = ""

    def _checked(self, url: str) -> str:
        """*url* when it is a loopback store that is not this front (a front relaying to itself
        would loop), else ""."""
        if not url or not local_http.is_loopback_url(url):
            return ""
        return "" if urllib.parse.urlsplit(url).port == self.front_port else url


class _BoundedServer(http.server.ThreadingHTTPServer):
    """A threading server that serves at most :data:`MAX_CONNECTIONS` requests at once: one more is
    answered 503 at once and closed (never queued behind a slow store)."""

    daemon_threads = True

    def __init__(self, address: tuple[str, int], handler: type[http.server.BaseHTTPRequestHandler]) -> None:
        super().__init__(address, handler)
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self._count_lock = threading.Lock()
        self.active = 0

    def process_request(self, request: socket.socket, client_address: tuple[str, int]) -> None:
        if not self._slots.acquire(blocking=False):
            try:
                request.sendall(_BUSY)
            except OSError:
                pass   # the client went away: nothing to tell it
            self.shutdown_request(request)
            return
        with self._count_lock:
            self.active += 1
        super().process_request(request, client_address)

    def process_request_thread(self, request: socket.socket, client_address: tuple[str, int]) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self._count_lock:
                self.active -= 1
            self._slots.release()


class _DeadlineReader(io.RawIOBase):
    """The request side of a connection, readable until a deadline: each read may wait only for
    what is left of it, so the deadline bounds the whole request however it is paced."""

    def __init__(self, connection: socket.socket, deadline: float) -> None:
        super().__init__()
        self._connection = connection
        self._deadline = deadline

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        left = self._deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("the request did not arrive in time")
        self._connection.settimeout(left)
        return self._connection.recv_into(buffer)


class _Handler(http.server.BaseHTTPRequestHandler):
    """One connection to the front; :func:`_handler_class` binds :attr:`front`."""

    front: ReadFront
    server_version = "blackbox-read-front"
    sys_version = ""

    def setup(self) -> None:
        super().setup()
        # The handler starts as the connection is accepted: the deadline runs from there.
        self.rfile = io.BufferedReader(_DeadlineReader(self.connection, time.monotonic() + REQUEST_READ_SECONDS))

    def do_GET(self) -> None:   # the stdlib's handler names
        if urllib.parse.urlsplit(self.path).path == store.HEALTH_PATH:
            self._health()
            return
        self._answer(b"")

    def do_POST(self) -> None:
        length = policy.body_length(self.headers)
        if length is None:
            self.send_plain(411, b"a POST to the read front needs a Content-Length\n")
            return
        if length > policy.MAX_BODY_BYTES:
            self.send_plain(413, b"the query is larger than the read front takes\n")
            return
        self._answer(self.rfile.read(length))

    def _refuse_method(self) -> None:
        self.send_plain(405, b"the read front answers only GET and POST\n")

    do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _refuse_method

    def _health(self) -> None:
        if not policy.host_allowed(self.headers, self.front.port):
            self.send_plain(403, b"the read front answers only this machine\n")
            return
        nonce = "".join(urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).get("nonce", []))
        if not _NONCE.fullmatch(nonce):
            self.send_plain(400, b"a health check carries a nonce\n")
            return
        self._replying()
        self.send_plain(200, json.dumps({"proof": self.front.prove(nonce)}).encode("utf-8"), "application/json")

    def _replying(self) -> None:
        """The request is read: from here on only writes wait, each for at most
        :data:`ANSWER_WRITE_SECONDS`."""
        self.connection.settimeout(ANSWER_WRITE_SECONDS)

    def _answer(self, body: bytes) -> None:
        verdict = policy.judge(self.command, self.path, self.headers, body, self.front.port)
        if verdict.refused:
            self.send_plain(verdict.status, (verdict.reason + "\n").encode("utf-8"))
            return
        self._replying()
        self.front.relay(verdict.query, str(self.headers.get("Accept") or ""), self)

    streaming = False   # True once an answer's head is sent: an error can then only close the line

    def begin_stream(self, status: int, kind: str) -> None:
        """Send the head of a streamed answer: no length, and the connection closes at its end
        (so a cut answer reads as cut)."""
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.streaming = True
        self.close_connection = True

    def send_plain(self, status: int, body: bytes, kind: str = _TEXT) -> None:
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:   # the stdlib's signature
        logger.debug("blackbox read front: " + format, *args)   # queries carry what the agent does: never at INFO



def _handler_class(front: ReadFront) -> type[http.server.BaseHTTPRequestHandler]:
    """The handler class for *front*'s server (the stdlib builds one handler per connection)."""
    return type("Handler", (_Handler,), {"front": front})


class ReadFront:
    """A query-only relay to the node's store on ``127.0.0.1:<port>`` (port 0: any free one, for
    tests; :attr:`port` is the bound port once started). *prove* answers a reader's challenge
    nonce (``kernel.store.node_proof`` of the node's home) on ``GET /health``; "" by default."""

    def __init__(self, port: int, upstream: Callable[[], str], prove: Callable[[str], str] = lambda nonce: "") -> None:
        self.port = int(port)
        self.prove = prove
        self._upstream = _Upstream(upstream, self.port)
        self._store_slots = threading.BoundedSemaphore(MAX_STORE_QUERIES)
        self._server: Optional[_BoundedServer] = None
        self._thread: Optional[threading.Thread] = None

    # -- relay ---------------------------------------------------------------------------------

    def relay(self, query: str, accept: str, handler: AnswerSink) -> None:
        """Answer *handler* with the store's answer to *query*, streamed and capped (see the module
        doc); 502 when the store could not be reached, 504 when it did not answer in time."""
        url = self._upstream.url()
        if not url:
            handler.send_plain(502, b"the node reports no local store\n")
            return
        if not self._store_slots.acquire(timeout=STORE_SLOT_WAIT_SECONDS):
            handler.send_plain(503, b"the store is busy with other queries; ask again\n")
            return
        timed_out = False
        try:
            timed_out = self._relay_held(url, query, accept, handler)
        finally:
            if timed_out:   # the store is still running it (LES-186): count it a while longer
                timer = threading.Timer(ABANDONED_HOLD_SECONDS, self._store_slots.release)
                timer.daemon = True
                timer.start()
            else:
                self._store_slots.release()

    def _relay_held(self, url: str, query: str, accept: str, handler: AnswerSink) -> bool:
        """:meth:`relay`'s exchange with the store while a slot is held; True when it timed out."""
        request = urllib.request.Request(
            url, data=urllib.parse.urlencode({"query": query}).encode("utf-8"), method="POST",
            headers={"Content-Type": policy.FORM, "Accept": accept or "application/sparql-results+json"})
        try:
            with local_http.open_direct(request, timeout=UPSTREAM_TIMEOUT_SECONDS) as response:
                self._stream(response, handler)
        except urllib.error.HTTPError as exc:   # the store's own refusal (a bad query, an update spelled as one)
            handler.send_plain(exc.code, exc.read(64 * 1024), str(exc.headers.get("Content-Type") or _TEXT))
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            timed_out = isinstance(exc, (TimeoutError, socket.timeout)) or "timed out" in str(exc)
            if not timed_out:
                self._upstream.forget()
            logger.debug("blackbox read front: store not answered: %s", exc)
            if not handler.streaming:   # once the answer has begun, closing the connection is the only signal left
                handler.send_plain(504 if timed_out else 502,
                                   b"the store did not answer in time\n" if timed_out else b"the store did not answer\n")
            return timed_out
        return False

    @staticmethod
    def _stream(response: Any, handler: AnswerSink) -> None:
        """Copy the store's answer to *handler* piece by piece, stopping (and so cutting the answer
        short) past :data:`MAX_ANSWER_BYTES`."""
        handler.begin_stream(response.status, str(response.headers.get("Content-Type") or ""))
        sent = 0
        while chunk := response.read(CHUNK_BYTES):
            if sent + len(chunk) > MAX_ANSWER_BYTES:
                logger.warning("blackbox read front: an answer passed %d bytes and was cut", MAX_ANSWER_BYTES)
                return
            handler.wfile.write(chunk)
            sent += len(chunk)

    # -- listener ------------------------------------------------------------------------------

    def start(self) -> None:
        """Bind and serve on a daemon thread. Raises ``OSError`` when the port cannot be bound."""
        server = _BoundedServer(("127.0.0.1", self.port), _handler_class(self))
        self.port = server.server_address[1]
        self._upstream.front_port = self.port
        self._server = server
        # A bare Thread on purpose: the front carries no profile credentials (the store has no auth,
        # the node's status route is public), and it runs as its own process, not in a profile.
        self._thread = threading.Thread(target=server.serve_forever, name="blackbox-read-front", daemon=True)
        self._thread.start()

    def active(self) -> int:
        """Requests being served now (0 when not listening)."""
        return self._server.active if self._server is not None else 0

    def serving(self) -> bool:
        """Whether the listener is up. WHY both (BB-139): ``stop()`` closes the listener before its thread has
        ended, and a live thread alone would say yes with nothing listening, skipping ``run()``'s restart beat."""
        return self._server is not None and self._thread is not None and self._thread.is_alive()

    def stop(self) -> None:
        server, self._server = self._server, None
        if server is not None:
            server.shutdown()
            server.server_close()

    def run(self, stopping: threading.Event, *, check_every: float = 1.0) -> None:
        """Serve until *stopping* is set, starting the listener again whenever it is down."""
        pause = RESTART_FIRST_SECONDS
        while not stopping.is_set():
            if not self.serving():
                try:
                    self.stop()
                    self.start()
                    logger.info("blackbox: the store read front listens on 127.0.0.1:%d", self.port)
                    pause = RESTART_FIRST_SECONDS
                except OSError as exc:
                    logger.warning("blackbox: the store read front could not listen on port %d (%s); "
                                   "trying again in %.0f s — lookups say 'could not tell' meanwhile",
                                   self.port, exc, pause)
                    stopping.wait(pause)
                    pause = min(RESTART_MAX_SECONDS, pause * 2)
                    continue
            stopping.wait(check_every)
        self.stop()
