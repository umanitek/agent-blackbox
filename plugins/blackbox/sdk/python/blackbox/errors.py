"""Every error the client raises: one hierarchy, one stable ``code`` each, with ``doc_url`` and ``request_id``.

Usage::

    try:
        bb.findings.list()
    except errors.EngineUnavailable:   # not running, not proven, too old, or late: decide what fail-open means
        ...
    except errors.BlackboxError as error:
        print(error.code, error.message, error.doc_url, error.request_id)

The engine answers every failure with one envelope, ``{"error": {code, message, doc_url, request_id,
retryable, details}}`` (engine SDK design §5.3); :func:`from_answer` turns it into the class its code
names. An answer without the envelope (an older route, a proxy page) is classed by its HTTP status so a
caller still gets a code and a help link. A held change (428) is not an error: the client returns it.

WHY ``EngineTimeout`` and ``EngineConnectionLost`` are apart from ``EngineNotRunning``: a fail-open caller lets
a call through when the engine is not there at all (the connection was refused), but refuses one the engine
was asked about and did not answer — in time, or at all.
"""

from __future__ import annotations

import random
from types import MappingProxyType
from typing import Mapping, Optional

#: Where the help pages for each code live on the local engine (served by its docs pages, offline).
DOC_PATH = "/docs/errors/"
#: The engine's address when a client raises an error before it knows one (its default port, ``discovery.DEFAULT_PORT``).
DEFAULT_ENGINE_URL = "http://127.0.0.1:9700"


def help_url(code: str, base_url: str = "") -> str:
    """The help page of *code* on the engine at *base_url* (the default engine when it is not known)."""
    return (base_url or DEFAULT_ENGINE_URL).rstrip("/") + DOC_PATH + code


class BlackboxError(Exception):
    """The base of every client error. ``code`` is stable across versions; ``message`` is for people."""

    default_code = "internal"

    def __init__(self, message: str, *, code: str = "", doc_url: str = "", request_id: str = "",
                 retryable: bool = False, details: Optional[Mapping[str, object]] = None, status: int = 0,
                 base_url: str = "", param: str = "", retry_after: Optional[float] = None, enveloped: bool = False):
        super().__init__(message)
        self.message = message
        self.code = code or self.default_code
        # WHY never empty: an error the client raises itself (no engine answered) still links its help page, on the
        # engine at *base_url* when the client knows it, else the default engine's address.
        self.doc_url = doc_url or help_url(self.code, base_url)
        self.request_id = request_id
        self.retryable = retryable
        self.details = dict(details or {})
        self.status = status
        #: The request field the engine refused ("scope.folder", "rules[2]"; "" when no one field is).
        self.param = param
        #: The seconds the engine asked the caller to wait before asking again (its ``Retry-After``; None: it named
        #: no wait). A read the client retries waits exactly this long, when it fits the client's retry budget.
        self.retry_after = retry_after
        #: True when the engine's answer carried the v1 error envelope; False for a bare answer (an engine older than
        #: v1: the released 1.9 gate refuses every /api/v1 path with a bare 403) and for an error no engine answered.
        #: A caller that falls back for an older engine keys on this, never on the status alone.
        self.enveloped = enveloped
        #: The Idempotency-Key of the change this error is about ("" for any other call): send the SAME change again
        #: inside ``bb.idempotency_key(this)`` and it is applied once, whether or not the first one reached the engine.
        self.idempotency_key = ""

    def __repr__(self) -> str:
        return f"{type(self).__name__}(code={self.code!r}, message={self.message!r}, request_id={self.request_id!r})"


class EngineUnavailable(BlackboxError):
    """The engine could not be used: see the subclasses."""

    default_code = "engine_unavailable"


class EngineStarting(EngineUnavailable):
    """The engine is running but starting: it has not read its saved settings, or taken its port, yet. Retryable; its
    ``retry_after`` is the engine's wait. Show "starting", never "down"."""

    default_code = "engine_starting"


class EngineNotRunning(EngineUnavailable):
    """No engine record, or nothing listening on its port."""

    default_code = "engine_not_running"


class OtherProgram(EngineNotRunning):
    """Another program answers on the engine's port, and nothing it says is an engine's (a web page, another service):
    the engine is not there. A program that answers like one and can not prove it is :class:`EngineIdentityUnproven`."""


class EngineTimeout(EngineUnavailable):
    """The engine was reached but did not answer in time."""

    default_code = "engine_timeout"


class EngineConnectionLost(EngineUnavailable):
    """The engine took the connection, then it ended without a whole answer (the engine died mid-request,
    or something cut the line). Not "not running": a ``check()`` that gets this blocks."""

    default_code = "engine_connection_lost"


#: Why a client ``connect()`` gave is not connected, by the error it caught (``Client.why_not_running``): the errors
#: that leave a client anyway, which connects on its next call (the narrower class first: the first match is the
#: reason). An engine that can not prove itself or is too old is an error of ``connect()`` instead.
NOT_CONNECTED_WHY: Mapping[type, str] = MappingProxyType({
    EngineStarting: "starting", OtherProgram: "another program", EngineNotRunning: "not running",
    EngineTimeout: "timed out", EngineConnectionLost: "connection lost"})


def not_connected_why(failure: BaseException) -> str:
    """The reason :data:`NOT_CONNECTED_WHY` gives *failure* ("" for an error that is not one of them)."""
    return next((why for kind, why in NOT_CONNECTED_WHY.items() if isinstance(failure, kind)), "")


class EngineIdentityUnproven(EngineUnavailable):
    """The listener could not prove it is the engine the record names; no secret was sent to it."""

    default_code = "engine_identity_unproven"


class EngineTooOld(EngineUnavailable):
    """The engine is older than this client needs."""

    default_code = "engine_too_old"


class NotAuthorized(BlackboxError):
    default_code = "not_authorized"


class ScopeRefused(BlackboxError):
    """The caller's scope may not do this (an agent may never change state; design §4)."""

    default_code = "scope_refused"


class ApprovalDenied(BlackboxError):
    default_code = "approval_denied"


class ApprovalExpired(BlackboxError):
    default_code = "approval_expired"


class NotFound(BlackboxError):
    default_code = "not_found"


class InvalidRequest(BlackboxError):
    default_code = "invalid_request"


class IdempotencyKeyReused(InvalidRequest):
    """An ``Idempotency-Key`` already sent with another change: a key names one change (a new change, a new key)."""

    default_code = "idempotency_key_reused"


class TooLarge(BlackboxError):
    default_code = "too_large"


class RateLimited(BlackboxError):
    default_code = "rate_limited"


class Blocked(BlackboxError):
    """A guarded call was refused before it ran (``agent.guard``); ``verdict`` says why. Raised by the
    client, never sent by the engine."""

    default_code = "blocked"

    def __init__(self, message: str, *, verdict: object = None, **facts: object):
        super().__init__(message, **facts)   # type: ignore[arg-type]
        self.verdict = verdict


class EngineError(BlackboxError):
    """The engine failed, or answered something that is not the contract."""

    default_code = "internal"


#: The class each code the engine sends maps to (design §5.3). Unknown codes fall back to the status.
BY_CODE: dict[str, type[BlackboxError]] = {
    "engine_unavailable": EngineUnavailable,
    "engine_starting": EngineStarting,
    "engine_identity_unproven": EngineIdentityUnproven,
    "engine_too_old": EngineTooOld,
    "not_authorized": NotAuthorized,
    "scope_refused": ScopeRefused,
    "agent_cannot_change": ScopeRefused,
    "read_only_view": ScopeRefused,   # the dashboard's read-only view: it changes nothing
    "caller_unverified": ScopeRefused,
    "conversation_text_off": ScopeRefused,   # the person's switch
    "agent_not_trusted": ScopeRefused,
    "approval_denied": ApprovalDenied,
    "approval_expired": ApprovalExpired,
    "not_found": NotFound,
    "invalid_request": InvalidRequest,
    "query_limit": InvalidRequest,
    "idempotency_key_reused": IdempotencyKeyReused,
    "too_large": TooLarge,
    "rate_limited": RateLimited,
    "graph_unavailable": EngineError,
    "addon_unavailable": EngineError,   # an add-on's addition failed; the engine itself did not
    "internal": EngineError,
}
#: The code an answer without the envelope gets, by its HTTP status.
BY_STATUS: dict[int, str] = {400: "invalid_request", 401: "not_authorized", 403: "scope_refused",
                             404: "not_found", 413: "too_large", 422: "invalid_request", 429: "rate_limited",
                             503: "engine_unavailable"}


def from_answer(status: int, body: object, *, base_url: str, request_id: str = "",
                retry_after: Optional[float] = None) -> BlackboxError:
    """The typed error for an error answer with HTTP *status* and decoded JSON *body* (anything)."""
    envelope = body.get("error") if isinstance(body, dict) else None
    if isinstance(envelope, dict):
        code = str(envelope.get("code") or BY_STATUS.get(status, "internal"))
        message = str(envelope.get("message") or f"the engine answered {status}")
        doc_url = str(envelope.get("doc_url") or "")
        request_id = str(envelope.get("request_id") or request_id)
        retryable = bool(envelope.get("retryable"))
        details = envelope.get("details") if isinstance(envelope.get("details"), dict) else {}
        param = str(envelope.get("param") or "")
    else:
        code = BY_STATUS.get(status, "internal")
        message, doc_url, retryable, details, param = f"the engine answered {status}", "", status >= 500, {}, ""
    cls = BY_CODE.get(code) or BY_CODE.get(BY_STATUS.get(status, "internal"), EngineError)
    return cls(message, code=code, doc_url=doc_url or base_url + DOC_PATH + code, request_id=request_id,
               retryable=retryable, details=details, status=status, param=param, retry_after=retry_after,
               enveloped=isinstance(envelope, dict))


#: The longest computed pause between two read attempts (seconds); the engine's own Retry-After is not capped.
MAX_BACKOFF = 4.0


def retryable(failure: BlackboxError) -> bool:
    """Whether a read may be asked again: the engine said so (``retryable`` on any answer: its own 503 is
    ``engine_unavailable``), or the engine was not reached, late or cut off, or asked us to slow down."""
    return failure.retryable or isinstance(failure, (EngineNotRunning, EngineTimeout, EngineConnectionLost, RateLimited))


def pause_before_retry(failure: BlackboxError, attempt: int, backoff: float) -> float:
    """How long to wait before retry *attempt* + 1: the engine's ``Retry-After`` exactly, else "full jitter" — a
    random wait up to the doubled *backoff*, capped — so many clients turned away at once do not come back at once.
    (The client's read retries use both; they live here, beside the errors they judge, by the size alarm.)"""
    if failure.retry_after is not None:
        return failure.retry_after
    return random.uniform(0.0, min(MAX_BACKOFF, backoff * (2 ** attempt)))


__all__ = [
    "BY_CODE",
    "BY_STATUS",
    "DEFAULT_ENGINE_URL",
    "MAX_BACKOFF",
    "NOT_CONNECTED_WHY",
    "ApprovalDenied",
    "ApprovalExpired",
    "BlackboxError",
    "EngineError",
    "EngineIdentityUnproven",
    "EngineNotRunning",
    "EngineStarting",
    "EngineTimeout",
    "EngineTooOld",
    "EngineUnavailable",
    "IdempotencyKeyReused",
    "InvalidRequest",
    "NotAuthorized",
    "NotFound",
    "OtherProgram",
    "RateLimited",
    "ScopeRefused",
    "TooLarge",
    "from_answer",
    "help_url",
    "not_connected_why",
    "pause_before_retry",
    "retryable",
]
