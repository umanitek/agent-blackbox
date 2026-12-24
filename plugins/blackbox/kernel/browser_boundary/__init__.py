"""The browser boundary two web apps share (KI-028 / LES-006).

Binding a web app to loopback (or to a tailnet name) keeps the network out,
but the operator's BROWSER is on the same side: a malicious webpage can fire
cross-origin POSTs at the app, and DNS rebinding makes an attacker page look
same-origin. Two structural gates, enforced in ONE middleware:

1. Host + Origin allowlist — only the app's genuine host names pass. The
   Host header defeats DNS rebinding; an Origin, when present (cross-site and
   ``fetch()`` requests carry one), must name an allowed host too AND the port
   the request arrived on (KI-390): another server on the same loopback
   (``http://127.0.0.1:8000``, a dev server, a hostile local page) is a
   different origin, not the app. The port compared is the Host header's (the
   browser writes the port it connected to there); a header without one means
   the default port of the Origin's scheme.
2. A change token on every state-changing request (anything but GET, HEAD,
   OPTIONS), read from the ``X-Blackbox-Token`` header and compared in
   constant time — and, when the app asks (``reads_need_token``), on its
   reads too: a loopback port is open to every local process, so a read
   of what Blackbox recorded needs the same proof a change does. A READ may
   carry a second token instead when the app names one (``read_token_for``:
   the dashboard's read-only view's key); a change never may. A read that
   carries it is never let through by the token alone: the boundary hands
   it to the app's ``read_token_answer``, which admits, reduces or refuses
   it (security review AS1: the view's key opened every read whole).

Pattern: Strategy for the token source. ``token_for(request)`` returns the
token the request must carry: the dashboard passes a per-process lookup
(one token minted at start-up, handed to the UI by ``/api/session``); the
curator key console passes a per-session lookup (the token bound to the
request's session cookie). A lookup that returns no token fails closed —
the change is refused.

Usage::

    token = secrets.token_urlsafe(32)
    BrowserBoundary(LOOPBACK_HOSTS, lambda request: token).install(app)

    # per session, on a MagicDNS host:
    BrowserBoundary({"node.tailnet.ts.net"}, sessions.token_for_request).install(app)

Host names are compared case-insensitively; IPv6 literals are listed in
brackets (``[::1]``), as they appear in a Host header. The allowlist holds
names only — the port check compares an Origin with the Host header.
"""

from __future__ import annotations

from typing import Any, Awaitable, Callable, Iterable, Optional
from urllib.parse import urlsplit

from ..secret_compare import same_secret

TOKEN_HEADER = "x-blackbox-token"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

_DEFAULT_PORTS = {"http": "80", "https": "443"}


#: The Host names of a page served on this machine only (IPv6 bracketed, as a Host header spells it).
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "[::1]"})


def _split_authority(value: str) -> tuple[str, str]:
    """``(host, port)`` of a ``host[:port]`` authority, host lower-case; an IPv6 literal
    keeps its brackets (``[::1]``) as Host headers write it; port ``""`` when absent."""
    value = (value or "").strip().lower()
    if value.startswith("["):
        host, _, rest = value.partition("]")
        return host + "]", rest[1:] if rest.startswith(":") else ""
    host, _, port = value.partition(":")
    return host, port


TokenLookup = Callable[[Any], Optional[str]]
"""``token_for(request) -> expected token``, or None/"" when the request has none."""

ReadTokenAnswer = Callable[[Any, Callable[[Any], Awaitable[Any]]], Awaitable[Any]]
"""``await read_token_answer(request, call_next) -> response``: the app's answer to a READ that carries the read token
(it calls ``call_next(request)`` for what it admits, and may change that answer before it returns it)."""


class BrowserBoundary:
    """The Host + Origin allowlist and change-token gate for one FastAPI app.

    ``allowed_hosts`` — host names (no port) the app answers to.
    ``token_for`` — the token-source Strategy, called per state-changing request.
    ``open_changes`` — paths whose changes need no token because the handler proves its caller itself.
    ``open_prefixes`` — path prefixes the same holds for, reads included (``/api/v1/``: its scope resolver decides
    each caller).
    ``reads_need_token`` — optional ``(path) -> bool``: a READ (GET, HEAD) of such a path must carry the token
    too; None (the default) keeps reads open, as the curator console wants.
    ``read_token_for`` — optional, a second token-source Strategy: the token a READ may carry instead of the change
    token (the dashboard's read-only view's key); never accepted on a change.
    ``read_token_answer`` — required with ``read_token_for``: what a GET or HEAD carrying that token is answered
    (:data:`ReadTokenAnswer`), on every path outside ``open_prefixes``, a path that needs no token included.
    """

    def __init__(self, allowed_hosts: Iterable[str], token_for: TokenLookup, open_changes: Iterable[str] = (),
                 open_prefixes: Iterable[str] = (), reads_need_token: Optional[Callable[[str], bool]] = None,
                 read_token_for: Optional[TokenLookup] = None,
                 read_token_answer: Optional[ReadTokenAnswer] = None) -> None:
        if (read_token_for is None) != (read_token_answer is None):
            raise ValueError("read_token_for and read_token_answer go together: a read token is never a pass alone")
        self._allowed_hosts = frozenset(host.strip().lower() for host in allowed_hosts)
        self._token_for = token_for
        #: Paths whose changes need no token: each handler proves its caller itself (a signature, a password).
        self._open_changes = frozenset(open_changes)
        self._open_prefixes = tuple(open_prefixes)
        #: Which read paths must carry the token too (None: only changes do).
        self._reads_need_token = reads_need_token
        self._read_token_for = read_token_for
        self._read_token_answer = read_token_answer

    def allows_host(self, value: str) -> bool:
        """True when a Host header (or an Origin's netloc) names an allowed host."""
        return _split_authority(value)[0] in self._allowed_hosts

    def allows_origin(self, origin: str, host_header: str) -> bool:
        """True when *origin* names an allowed host on the same port as the request's
        *host_header* — the app's own origin (see the module doc)."""
        parts = urlsplit(origin)
        origin_host, origin_port = _split_authority(parts.netloc)
        if origin_host not in self._allowed_hosts:
            return False
        default = _DEFAULT_PORTS.get(parts.scheme.lower(), "")
        return (origin_port or default) == (_split_authority(host_header)[1] or default)

    def install(self, app: Any) -> None:
        """Register the boundary as HTTP middleware on *app* (a FastAPI app)."""
        from starlette.responses import JSONResponse

        boundary = self

        @app.middleware("http")
        async def _browser_boundary(request, call_next):
            if not boundary.allows_host(request.headers.get("host", "")):
                return JSONResponse({"error": "forbidden host"}, status_code=403)
            origin = request.headers.get("origin", "")
            # Same-origin UI requests carry an allowed origin or none at all.
            if origin and not boundary.allows_origin(origin, request.headers.get("host", "")):
                return JSONResponse({"error": "forbidden origin"}, status_code=403)
            if boundary._carries_read_token(request):
                return await boundary._read_token_answer(request, call_next)
            if boundary._needs_token(request) and not boundary._token_matches(request):
                return JSONResponse(
                    {"error": "missing or invalid session token"}, status_code=403
                )
            return await call_next(request)

    def _needs_token(self, request: Any) -> bool:
        """A change needs the token unless its path is open; a read only when ``reads_need_token`` says so
        (OPTIONS never: a preflight carries no headers of the page's own)."""
        path = request.url.path
        if path.startswith(self._open_prefixes):   # a prefix whose own resolver decides each caller: reads and changes
            return False
        if request.method not in SAFE_METHODS:
            return path not in self._open_changes
        return request.method != "OPTIONS" and self._reads_need_token is not None and self._reads_need_token(path)

    def _carries_read_token(self, request: Any) -> bool:
        """A GET or HEAD outside ``open_prefixes`` (whose own resolver decides each caller) carrying the read token."""
        if self._read_token_for is None or request.method not in ("GET", "HEAD"):
            return False
        if request.url.path.startswith(self._open_prefixes):
            return False
        return same_secret(request.headers.get(TOKEN_HEADER, ""), self._read_token_for(request) or "")

    def _token_matches(self, request: Any) -> bool:
        """The change token (the read token is answered by ``read_token_answer``, never here)."""
        return same_secret(request.headers.get(TOKEN_HEADER, ""), self._token_for(request) or "")




__all__ = ["LOOPBACK_HOSTS", "SAFE_METHODS", "TOKEN_HEADER", "BrowserBoundary", "ReadTokenAnswer", "TokenLookup"]
