"""The one way the client sends a request: HTTP to 127.0.0.1, one connection per request, proven first.

Usage::

    wire = Transport("127.0.0.1", 9700, timeout=5.0)
    wire.send("GET", "/api/v1/health")                                       # no credential
    wire.send("GET", "/api/v1/findings", owner=OwnerProof(key, port, iid))   # proven, then the bearer

For an OWNER request the connection is proven before the credential goes on it (security review J13): on that very
connection the client asks ``GET /api/v1/health?nonce=…``, checks the engine signed the nonce for the recorded
port and instance, and only then sends the request carrying the bearer (``proof.bearer``, derived from the
key — the raw key never crosses the wire). If the engine closed the proven connection, nothing is sent on a
new one: :class:`errors.EngineIdentityUnproven`. A program that took the port after the client connected
never sees a credential.

``send`` raises :class:`errors.EngineNotRunning` when the connection is refused, :class:`errors.EngineTimeout`
when the engine was reached and did not answer in time, :class:`errors.EngineConnectionLost` when the
connection ended without a whole answer, and the typed error for any error status — except 428 (a change held
for the person), which is returned.

WHY ``http.client`` and 127.0.0.1 only: the engine binds 127.0.0.1 and nothing else, ``http.client`` reads no
proxy settings and follows no redirect, and only it lets the proof and the request share one connection.
"""

from __future__ import annotations

import contextvars
import email.utils
import errno
import http.client
import json
import math
import re
import socket
import time
import uuid
from dataclasses import dataclass, field
from typing import Mapping, Optional
from urllib.parse import urlencode

from . import errors, proof
from .routes import ROUTES

#: The one host the client ever asks.
LOOPBACK_HOSTS = frozenset({"127.0.0.1"})
#: The most bytes of one answer the client reads (a contract answer is small; a list is paged).
MAX_ANSWER_BYTES = 4 * 1024 * 1024
#: The status of a change the engine holds for the person (returned, never raised).
HELD = 428
#: This client's version (pyproject.toml's and ``blackbox.__version__``; a test keeps them equal), and how it names
#: itself on EVERY request, the connection proof's included: ``Blackbox-Client`` (``python/<version>``) is what the
#: engine reads and records; ``User-Agent`` (``blackbox-python/<version>``) the same for any HTTP tool between.
VERSION = "0.1.0"
CLIENT_HEADER = "Blackbox-Client"
CLIENT_HEADERS = {CLIENT_HEADER: f"python/{VERSION}", "User-Agent": f"blackbox-python/{VERSION}"}
TOKEN_HEADER = "X-Blackbox-Token"
REQUEST_ID_HEADER = "X-Request-Id"
RETRY_AFTER_HEADER = "Retry-After"
#: A change's key (sent by the client), and the engine's mark on an answer it replayed for a key it had seen.
IDEMPOTENCY_KEY_HEADER, REPLAYED_HEADER = "Idempotency-Key", "Idempotent-Replayed"
#: The longest wait a Retry-After is read as (a day): a larger or malformed value is no wait named.
MAX_RETRY_AFTER = 86_400
#: The key every change sent inside a client's ``idempotency_key()`` carries (None outside: each change gets its own).
_CHANGE_KEY: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar("blackbox_change_key", default=None)


def new_idempotency_key() -> str:
    """A fresh key for one change (a random UUID's 32 hex digits), sent as :data:`IDEMPOTENCY_KEY_HEADER`."""
    return uuid.uuid4().hex

#: Asked first on every connection; from the generated route table, like every other path (S1).
HEALTH_PATH = next(route.path for route in ROUTES if route.operation == "health.get")
#: Connect errors that mean nothing can be reached on the port (as good as refused).
_UNREACHABLE = frozenset({errno.EHOSTUNREACH, errno.ENETUNREACH, errno.EADDRNOTAVAIL})



def _late() -> tuple[type, ...]:
    """What a socket raises when an answer is late. WHY both: ``socket.timeout`` is ``TimeoutError`` only from
    Python 3.10; on 3.9, which this package supports, it is a plain ``OSError`` and read as a lost connection
    (the code-quality review). Read at each call, so a test can stand in a 3.9 ``socket.timeout``."""
    return (TimeoutError, socket.timeout)

@dataclass(frozen=True)
class Answer:
    """One answer: its HTTP status, its decoded JSON body (``{}`` when empty), its request id and the wait it asked
    for (``Retry-After`` in seconds; None when it named none)."""

    status: int
    body: object = field(default_factory=dict)
    request_id: str = ""
    retry_after: Optional[float] = None
    #: True when the engine answered a change's FIRST outcome again, for an Idempotency-Key it had seen.
    replayed: bool = False


@dataclass(frozen=True)
class OwnerProof:
    """What proves an owner connection: the owner key and the recorded port and instance it must be signed for."""

    key: str
    port: int
    instance_id: str

    def __repr__(self) -> str:   # the key is never shown
        return f"OwnerProof(port={self.port}, instance_id={self.instance_id!r})"


class Transport:
    """Sends requests to one 127.0.0.1 port. Holds no credential: the caller passes the owner proof per call."""

    def __init__(self, host: str, port: int, *, timeout: float = 5.0):
        if host not in LOOPBACK_HOSTS:
            raise ValueError(f"the engine is reached on 127.0.0.1 only, not {host!r}")
        if not 0 < int(port) < 65536:
            raise ValueError(f"not a port: {port!r}")
        self.host, self.port, self.timeout = host, int(port), timeout
        self.base_url = f"http://{host}:{self.port}"

    def send(self, method: str, path: str, *, query: Optional[Mapping[str, str]] = None, body: object = None,
             owner: Optional[OwnerProof] = None, timeout: Optional[float] = None,
             extra: Optional[Mapping[str, str]] = None) -> Answer:
        """Send one request (on a connection proven first when *owner* is given) and return its answer. *extra*:
        headers of this request alone (a change's Idempotency-Key)."""
        connection = http.client.HTTPConnection(self.host, self.port, timeout=timeout or self.timeout)
        try:
            headers = {**CLIENT_HEADERS, "Accept": "application/json", **(extra or {})}
            if owner is not None:
                proven = self._prove(connection, owner)
                if connection.sock is None or connection.sock is not proven:
                    raise errors.EngineIdentityUnproven("the engine closed the proven connection; the credential "
                                                        "was not sent on another one")
                headers[TOKEN_HEADER] = proof.bearer(owner.key)
            answer = self._exchange(connection, method, path + ("?" + urlencode(dict(query)) if query else ""),
                                    body, headers)
        except _late() as late:
            raise errors.EngineTimeout(f"the engine on port {self.port} did not answer in time", base_url=self.base_url) from late
        except OSError as failure:
            raise self._failure(failure) from None
        except http.client.HTTPException as failure:   # not HTTP, or a cut body: the engine was reached
            raise errors.EngineConnectionLost(f"the engine on port {self.port} gave no proper answer "
                                              f"({type(failure).__name__})", base_url=self.base_url) from None
        finally:
            connection.close()
        if answer.status >= 300 and answer.status != HELD:
            raise errors.from_answer(answer.status, answer.body, base_url=self.base_url, request_id=answer.request_id,
                                     retry_after=answer.retry_after)
        return answer

    def _prove(self, connection: http.client.HTTPConnection, owner: OwnerProof) -> object:
        """Ask for a signed nonce on *connection*; return its socket when the engine proved itself on it."""
        nonce = proof.new_nonce()
        answer = self._exchange(connection, "GET", f"{HEALTH_PATH}?{urlencode({'nonce': nonce})}", None,
                                {**CLIENT_HEADERS, "Accept": "application/json"})
        if answer.status != 200:
            refused = errors.from_answer(answer.status, answer.body, base_url=errors.DEFAULT_ENGINE_URL,
                                         request_id=answer.request_id, retry_after=answer.retry_after)
            # WHY "starting" passes and nothing else does: inside its start window the engine has not taken its port,
            # so it can sign for none and says so (503 engine_starting). That is "not yet", never "proven": no
            # credential was sent, the next connection proves again. Its help link is the default engine's page,
            # as every error from a program not yet proven (the identity errors' rule).
            if isinstance(refused, errors.EngineStarting):
                raise refused
        signed = answer.body.get("proof") if isinstance(answer.body, dict) else None
        if answer.status != 200 or not proof.verify(owner.key, nonce, owner.port, owner.instance_id, signed):
            raise errors.EngineIdentityUnproven(f"the program on port {self.port} could not prove it is the recorded "
                                                "engine; the credential was not sent")
        return connection.sock

    def _exchange(self, connection: http.client.HTTPConnection, method: str, path: str, body: object,
                  headers: dict) -> Answer:
        data = None if body is None else json.dumps(body).encode("utf-8")
        if data is not None:
            headers = {**headers, "Content-Type": "application/json"}
        connection.request(method, path, body=data, headers=headers)
        response = connection.getresponse()
        return self._answer(response.status, response.read(MAX_ANSWER_BYTES + 1), response.headers)

    def _failure(self, reason: object) -> errors.EngineUnavailable:
        """The typed error for a connection failure. Only a REFUSED connection (or no route to the host) is
        "not running"; anything after the engine took the connection is lost or late."""
        if isinstance(reason, _late()):
            return errors.EngineTimeout(f"the engine on port {self.port} did not answer in time", base_url=self.base_url)
        if isinstance(reason, (ConnectionRefusedError, FileNotFoundError)) or getattr(reason, "errno", None) in _UNREACHABLE:
            return errors.EngineNotRunning(f"nothing answers on port {self.port}", base_url=self.base_url)
        return errors.EngineConnectionLost(f"the connection to the engine on port {self.port} ended without an answer "
                                           f"({type(reason).__name__})", base_url=self.base_url)

    def _answer(self, status: int, raw: bytes, headers) -> Answer:
        request_id = str(headers.get(REQUEST_ID_HEADER, "") if headers else "")
        wait = retry_after(headers.get(RETRY_AFTER_HEADER) if headers else None)
        replayed = bool(headers) and str(headers.get(REPLAYED_HEADER, "")).strip().lower() == "true"
        internal = self.base_url + errors.DOC_PATH + "internal"
        if len(raw) > MAX_ANSWER_BYTES:
            raise errors.EngineError("the engine's answer is larger than the client reads", status=status,
                                     request_id=request_id, doc_url=internal)
        if 300 <= status < 400:
            raise errors.EngineError(f"the engine answered a redirect ({status}); it is never followed", status=status,
                                     request_id=request_id, doc_url=internal)
        try:
            return Answer(status, json.loads(raw.decode("utf-8")) if raw.strip() else {}, request_id, wait, replayed)
        except (UnicodeDecodeError, ValueError, RecursionError):   # RecursionError: JSON nested too deep to read
            if status < 400:
                raise errors.EngineError("the engine's answer is not JSON", status=status, request_id=request_id,
                                         doc_url=internal) from None
            return Answer(status, {}, request_id, wait, replayed)


#: The two forms a Retry-After is read in, ASCII only (WHY not ``str.isdigit``: it is true for ``²`` and other Unicode
#: digits, which ``int`` then refuses, so a stray header raised instead of being ignored): whole seconds, or an HTTP
#: date in its one fixed form (IMF-fixdate, RFC 9110 §5.6.7).
_SECONDS = re.compile(r"[0-9]{1,9}")
_HTTP_DATE = re.compile(r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), [0-9]{2} (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) "
                        r"[0-9]{4} (?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9] GMT")


def retry_after(value: Optional[str], *, now: Optional[float] = None) -> Optional[float]:
    """A ``Retry-After`` header's wait in seconds, read strictly: whole seconds from 0 to :data:`MAX_RETRY_AFTER`, or
    an HTTP date (the seconds from *now*, epoch seconds, the clock's when None, to then: 0 once past, rounded up). Anything else (a
    negative, fractional or huge number, another date form, text) names no wait and never raises."""
    text = (value or "").strip()
    if _SECONDS.fullmatch(text):
        seconds = int(text)
    elif _HTTP_DATE.fullmatch(text):
        try:
            then = email.utils.parsedate_to_datetime(text)
        except (TypeError, ValueError):   # a day that does not exist (31 Feb)
            return None
        if email.utils.format_datetime(then, usegmt=True) != text:   # its weekday is wrong: not a date
            return None
        seconds = max(0, math.ceil(then.timestamp() - (time.time() if now is None else now)))
    else:
        return None
    return float(seconds) if seconds <= MAX_RETRY_AFTER else None


__all__ = ["CLIENT_HEADER", "CLIENT_HEADERS", "HELD", "LOOPBACK_HOSTS", "MAX_ANSWER_BYTES", "TOKEN_HEADER", "VERSION", "Answer", "OwnerProof", "Transport",
           "new_idempotency_key", "retry_after"]
