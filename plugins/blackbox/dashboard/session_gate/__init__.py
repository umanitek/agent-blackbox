"""Who gets the dashboard's change token: a browser the person paired, and Blackbox's own programs.

WHY (private security finding (2026-12-03); scorecard M-A7 / X1;
CWE-306, CWE-352; OWASP ASVS V3.4, V4.2.2): ``GET /api/session`` handed the change token to any local
program that sent ``Host: 127.0.0.1``, and the dashboard port stays open to sandboxed agents (DEC-193),
so any agent could take it and switch Blackbox off. What a browser sends (``Origin``,
``Sec-Fetch-Site``) proves nothing — any program can send those headers — so the gate is a secret
the person granted, behind their password:

* a browser is PAIRED once: the person confirms with their password (the approvals system prompt,
  or ``blackbox approve`` in a terminal); it then holds an HttpOnly, SameSite=Strict cookie
  (:data:`BROWSER_COOKIE`) whose hash is kept in :data:`BROWSERS_FILE`, and ``/api/session`` gives the
  token only to a request that carries a paired cookie;
* Blackbox's own programs (its CLI, the companion link, the root helper) read the token from
  ``kernel.session_token``, a key file in Blackbox's home that both layers refuse to agents (``*.key``: the
  hooks refuse a read by its path and by its name in code, ``detection.paths.guard_secrets``; the sandbox
  denies it; a hooks-only agent's script that makes the name some other way at run time is the residual
  every Blackbox key shares);
* every READ of ``/api/`` needs the token too, but :data:`OPEN_READS` (a plain GET read every finding, FIX-0919);
* the read-only view's key (``engine.viewer_token``, derived one way from the token; DEC-332), which its proxy adds to
  the reads it lets through, is never a pass by itself: every GET carrying it goes to the ``viewer_reads`` answer
  :func:`install` is given (``dashboard.v1_routes.viewer_old_read``: only the listed reads, reduced, never from an
  agent's process; security review AS1); without one the key opens nothing; never a change, never ``/api/session``;
* the changes whose handler proves its caller itself pass without the token (:data:`OPEN_CHANGES`):
  the pairing steps (the person's password), a hook event (its sending process, DEC-144), the
  system protection helper's reports (their signature, ``shields.helper_link``), the sandbox
  broker's requests (decided per asking agent, ``permissions.broker_decision``) and an agent
  runtime's verdict ask (``/api/guard/verdict`` / ``after``: it judges a tool call and changes nothing).

ONE connection rule follows (BB-PENDING-d11842, the engine SDK's): the person and Blackbox's own programs
carry the token; an agent or the runtime it runs in carries NONE — any file it could read, the agent could
read — and calls only endpoints that ask about itself, none of which can approve, answer or loosen.

Usage (``dashboard.server``)::

    token = session_gate.install(app)   # the browser boundary, /api/session, the pairing routes
"""

# No ``from __future__ import annotations``: FastAPI reads the routes' ``Request`` annotations at run time.
import hashlib
import json
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from ... import agent_hooks, approvals, engine
from ...kernel import constants, display_safety, key_files
from ...kernel.bounded_files import atomic_write, read_json_object
from ...kernel.browser_boundary import LOOPBACK_HOSTS, BrowserBoundary, ReadTokenAnswer
from ...kernel.secret_compare import same_secret

#: The hashes of the paired browsers' cookies (a key file too).
BROWSERS_FILE = key_files.DASHBOARD_BROWSERS
#: The cookie a paired browser carries, and how long it lasts (a year: one password per browser).
BROWSER_COOKIE, COOKIE_SECONDS = "blackbox_browser", 365 * 24 * 3600
#: The held change a pairing is, in the approvals store; how many may wait at once, and the pause after
#: one closes unconfirmed (a refused password, an expiry) before the next may ask.
PAIR_ROUTE, MAX_OPEN, COOL_DOWN_SECONDS = "/api/browser-pair", 1, 60.0
#: The v1 API's prefix: the browser boundary still checks its Host and Origin, but no raw change token: its scope
#: resolver decides every caller (``dashboard.v1_routes.scope``: the derived bearer, or the asking process).
V1_PREFIX = "/api/v1/"
#: The pairing card every page loads first (``browser_pair.js``).
SCRIPT_PATH = "/browser-pair.js"
_SCRIPT = Path(__file__).with_name("browser_pair.js")
#: Changes that need no change token: each handler proves its caller itself.
OPEN_CHANGES = frozenset({
    PAIR_ROUTE, PAIR_ROUTE + "/confirm", PAIR_ROUTE + "/claim",
    "/api/agent-hooks/event",
    "/api/shields/network-shield/api/enforcer-report", "/api/shields/network-shield/api/system-report",
    "/api/shields/network-shield/api/incident-collection", "/api/shields/file-shield/api/file-report",
    # The sandbox broker (shields/files/sandbox: packages + brokered): each handler decides per asking agent
    # (permissions.broker_decision — allowed, held for the person, or refused); its client holds no token.
    *(f"/api/shields/file-shield/api/{name}" for name in ("brew", "install", "open-link", "open-app", "applescript",
                                                           "keychain", "admin")),
    # An agent runtime's verdict ask (OpenClaw): the same checks a hook runs, on the call it describes; it records,
    # approves and changes nothing, so it needs no token — which no agent-side caller can hold safely anyway.
    "/api/guard/verdict", "/api/guard/after",
})
#: Reads that need no token — every other ``/api/`` read does (FIX-0919, rebuilt for W1: a sandboxed agent on
#: 1.9.1 read every finding, the audit trail and the sessions with a plain GET; the dashboard port stays open to
#: sandboxed agents, DEC-193). Each is for a caller that holds no token:
#: the pairing check itself (the pages); the installer's liveness and model checks; the system protection
#: helper's plan reads (each answer signed for the helper's nonce — an installed helper sends no token on them,
#: and closing them waits for a helper that proves its key on the read, LES-230); the sandbox broker's job reads
#: (an agent follows the job it started, by its random id; the agent's side holds no token).
OPEN_READS = frozenset({
    "/api/session",
    "/api/health", "/api/agent-model",
    "/api/shields/network-shield/api/enforcement", "/api/shields/network-shield/api/system-plan",
    "/api/shields/network-shield/api/incident-collection", "/api/shields/file-shield/api/watch-plan",
    *(f"/api/shields/file-shield/api/{name}" for name in ("brew-job", "install-job", "action-job")),
})


def read_needs_token(path: str) -> bool:
    """Whether a GET or HEAD of *path* must carry the session token: every ``/api/`` path but :data:`OPEN_READS` and
    :data:`V1_PREFIX` (the engine SDK's routes resolve each caller's scope themselves: an agent reads its own instance
    there with no session token)."""
    return path.startswith("/api/") and not path.startswith(V1_PREFIX) and path not in OPEN_READS


def _hash(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def _paired_hashes() -> list[str]:
    stored = (read_json_object(constants.blackbox_home() / BROWSERS_FILE) or {}).get("browsers")
    return [str(item) for item in stored] if isinstance(stored, list) else []


def paired_browser(request: Any) -> bool:
    """True when *request* carries the cookie of a browser the person paired."""
    cookie = str(request.cookies.get(BROWSER_COOKIE) or "")
    # kernel.secret_compare: one remembered entry that is not ASCII matches nothing, never a 500 for every browser
    return bool(cookie) and any(same_secret(_hash(cookie), known) for known in _paired_hashes())


def _pair_new_browser() -> str:
    secret = secrets.token_urlsafe(32)
    known = _paired_hashes()[-63:]   # at most 64 browsers remembered
    atomic_write(constants.blackbox_home() / BROWSERS_FILE, json.dumps({"browsers": [*known, _hash(secret)]}), mode=0o600)
    return secret


def _with_cookie(response: Any, secret: str) -> Any:
    response.set_cookie(BROWSER_COOKIE, secret, max_age=COOKIE_SECONDS, httponly=True, samesite="strict", path="/")
    return response


def install(app: Any, viewer_reads: Optional[ReadTokenAnswer] = None) -> str:
    """Install the browser boundary (changes need the token, but :data:`OPEN_CHANGES` and :data:`V1_PREFIX`; reads too,
    but :data:`OPEN_READS` and :data:`V1_PREFIX`), ``/api/session`` and the pairing routes on *app*; keep the change
    token on ``app.state.change_token`` (the key file is written after the port is bound); return the change token.
    *viewer_reads* answers every GET outside :data:`V1_PREFIX` that carries the read-only view's key; None: the key
    opens no old route."""
    from fastapi import Request
    from fastapi.concurrency import run_in_threadpool
    from fastapi.responses import Response

    token = secrets.token_urlsafe(32)
    # The key file is written only once the port is bound (``v1_routes.publish``, G2): a second dashboard that
    # fails to bind must never overwrite the running one's key.
    app.state.change_token = token
    viewer = engine.viewer_token(token)
    BrowserBoundary(LOOPBACK_HOSTS, lambda _request: token, open_changes=OPEN_CHANGES,
                    open_prefixes=(V1_PREFIX,), reads_need_token=read_needs_token,
                    read_token_for=(lambda _request: viewer) if viewer_reads else None,
                    read_token_answer=viewer_reads).install(app)

    @app.get("/api/session")
    async def session(request: Request) -> Any:   # async: an unpaired ask never waits for a pool thread (KI-552)
        """The session token for a paired browser held by a browser no agent started; ``{"token": "", "pair":
        "needed"}`` for anyone else. The cookie alone is not enough (X2): a process an agent started may hold a
        copied cookie or drive the paired browser's profile, so the asker check the pairing route makes applies
        here too — on a worker thread, and only once the cookie checked out."""
        if paired_browser(request) and (await run_in_threadpool(asker_of, request)).may_pair:
            return {"token": token}
        return {"token": "", "pair": "needed"}

    @app.get(SCRIPT_PATH, include_in_schema=False)
    def browser_pair_script() -> Any:
        return Response(_SCRIPT.read_text(encoding="utf-8-sig"), media_type="application/javascript", headers={"Cache-Control": "no-store"})

    _install_pairing(app)
    return token


def asker_of(request: Any) -> agent_hooks.Asker:
    """The process holding the client end of *request*'s connection (``agent_hooks.who_asks``)."""
    client, server = request.client, request.scope.get("server") or ("", 0)
    return agent_hooks.who_asks(int(client.port) if client else 0, int(server[1] or 0))


def _now() -> float:
    return time.monotonic()


@dataclass
class _Pairing:
    code: str
    pid: int
    label: str


class _Pairings:
    """The pairings waiting for the person (State): at most :data:`MAX_OPEN` at once, each tied to the
    browser process that asked, and a :data:`COOL_DOWN_SECONDS` pause after one closes unconfirmed
    (review of the pairing fix: 40 pairings raised 40 prompts)."""

    def __init__(self) -> None:
        self.open: dict[str, _Pairing] = {}
        self.quiet_until = 0.0

    def _tidy(self) -> None:
        for held_id in [held_id for held_id in self.open if approvals.STORE.state(held_id) == approvals.GONE]:
            self.open.pop(held_id)
            self.quiet_until = _now() + COOL_DOWN_SECONDS   # expired or refused: the next one waits

    def refusal(self, asker: agent_hooks.Asker) -> str:
        """Why *asker* may not start a pairing now ("" when it may)."""
        self._tidy()
        if not asker.may_pair:
            return asker.why_not
        if len(self.open) >= MAX_OPEN:
            return "a pairing is already waiting for your confirmation"
        return "please wait a minute before asking again" if _now() < self.quiet_until else ""

    def start(self, asker: agent_hooks.Asker) -> tuple[str, str]:
        code = "SHA256:" + secrets.token_urlsafe(32)[:43]
        held = approvals.STORE.hold(PAIR_ROUTE, code.encode("utf-8"), [_reason(asker.label, code)])
        self.open[held.id] = _Pairing(code, asker.pid, asker.label)
        return held.id, code[:19]

    def of(self, held_id: str, asker: agent_hooks.Asker) -> Optional[_Pairing]:
        """The pairing *held_id* when *asker* is the very process that started it, else None."""
        pairing = self.open.get(held_id)
        return pairing if pairing is not None and asker.pid and asker.pid == pairing.pid else None

    def failed(self, held_id: str) -> None:
        self.quiet_until = _now() + COOL_DOWN_SECONDS


def _reason(label: str, code: str) -> str:
    """What the person is shown, in the prompt and in ``blackbox approve``: WHO asks, and the code."""
    return f"Pair the web browser {display_safety.named(label)} with Blackbox's dashboard (code {code[:19]}) - only if you opened it just now"


def _install_pairing(app: Any) -> None:
    """The pairing routes: hold a pairing for the asking browser, confirm it with the person's password,
    or claim one the person confirmed in a terminal; each yes sets the paired-browser cookie once, and only
    for the process that asked."""
    from fastapi import Request
    from fastapi.concurrency import run_in_threadpool
    from fastapi.responses import JSONResponse

    pairings = _Pairings()

    @app.post(PAIR_ROUTE)
    async def pair_start(request: Request) -> Any:
        """Hold a pairing of the asking browser (no token); refused for anything but a browser no agent started."""
        asker = await run_in_threadpool(asker_of, request)
        why = pairings.refusal(asker)
        if why:
            return JSONResponse({"paired": False, "error": why}, status_code=403 if not asker.may_pair else 429)
        held_id, code = pairings.start(asker)
        return {"id": held_id, "code": code, "asker": asker.label}

    async def _pairing(request: Request) -> tuple[str, Optional[_Pairing]]:
        body = await request.json()
        held_id = str(body.get("id") or "") if isinstance(body, dict) else ""
        return held_id, pairings.of(held_id, await run_in_threadpool(asker_of, request))

    @app.post(PAIR_ROUTE + "/confirm")
    async def pair_confirm(request: Request) -> Any:
        """Ask the person, with their password, to confirm the held pairing; the cookie on yes."""
        held_id, pairing = await _pairing(request)
        if pairing is None or not approvals.STORE.mark_prompted(held_id):
            return JSONResponse({"error": "no pairing of this browser waits"}, status_code=404)
        outcome = await run_in_threadpool(approvals.system_prompt.ask, [_reason(pairing.label, pairing.code)])
        if outcome != approvals.system_prompt.CONFIRMED:
            approvals.STORE.release_prompt(held_id)
            pairings.failed(held_id)
            return JSONResponse({"paired": False, "outcome": outcome, "how": "or run `blackbox approve` in a terminal, then try again"},
                                status_code=403)
        approvals.STORE.approve_confirmed(held_id)
        return _claimed(held_id, pairing)

    @app.post(PAIR_ROUTE + "/claim")
    async def pair_claim(request: Request) -> Any:
        """The cookie for a pairing the person confirmed in a terminal (``blackbox approve``); 403 before."""
        return _claimed(*await _pairing(request))

    def _claimed(held_id: str, pairing: Optional[_Pairing]) -> Any:
        if pairing is None or not approvals.STORE.consume(PAIR_ROUTE, pairing.code.encode("utf-8")):
            return JSONResponse({"paired": False}, status_code=403)   # not confirmed yet: the code stays, try again
        pairings.open.pop(held_id, None)
        return _with_cookie(JSONResponse({"paired": True}), _pair_new_browser())

__all__ = ["BROWSERS_FILE", "BROWSER_COOKIE", "OPEN_CHANGES", "OPEN_READS", "PAIR_ROUTE", "SCRIPT_PATH", "install", "paired_browser",
           "read_needs_token"]
