"""Who is asking a v1 route, decided per request (engine SDK design §4; security review S1).

Usage::

    caller = resolve(request, change_token)   # -> Caller(scope="owner"|"viewer"|"agent"|"unidentified", agent, pid)
    refusal = admit(route, caller)            # None, or (status, code, message)

* OWNER — the request carries the bearer derived from the change token (``engine.bearer_token``, never the token
  itself) AND the process holding the connection is not an agent's by any signal (``agent_hooks.Asker.acting_agent``:
  its parents, its responsible process's parents, its sandbox scope) (S1: a hooks-only agent that read the key
  file is downgraded to AGENT, and a HIGH finding is recorded). The bearer from a process that can not be placed
  (none found, or its parents unread: ``Asker.placed``) is UNIDENTIFIED on every route, never OWNER, and a HIGH
  finding of its own is recorded (:func:`record_unplaced`; the security review's HIGH on S1 replaced P1's "such an
  owner reads": a failed lookup is what an agent holding the bearer can arrange);
* VIEWER — the request carries the read-only view's key (``engine.viewer_token``, derived one way from the change
  token: never the bearer) from a process that is no agent's (DEC-332). From an agent's process the key is that
  AGENT's, with S1's HIGH finding as for the owner's bearer; from a process whose parents can not be read it is
  UNIDENTIFIED on every route: the view's key is a read credential for its proxy, never for a process nobody could
  place;
* AGENT — no owner credential, and the asking process descends from an agent this machine knows;
* UNIDENTIFIED — anything else, an ancestry that could not be read included (never a guessed agent).

``admit`` refuses a VIEWER on every route that does not list it: ``read_only_view`` on a write (any method but GET,
a change, a held change), ``scope_refused`` on a read.
"""

from __future__ import annotations

import logging
import re
import time
import threading
from dataclasses import dataclass, replace
from typing import Any, Optional

from ... import agent_hooks, audit, engine
from ...kernel import secret_compare
from ..session_gate import asker_of

OWNER, AGENT, UNIDENTIFIED, VIEWER = (engine.contract.OWNER, engine.contract.AGENT, engine.contract.UNIDENTIFIED,
                                      engine.contract.VIEWER)
TOKEN_HEADER = "x-blackbox-token"
#: How an SDK names itself on every request (``python/0.1.0``, ``ts/0.1.0``); read only in this exact form.
CLIENT_HEADER = "blackbox-client"
CLIENT_FORM = re.compile(r"(python|ts)/[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(?:[-+][0-9A-Za-z.]{1,20})?")
logger = logging.getLogger(__name__)
#: The way round for the person's own program that could not be placed, said in the refusal and in its finding (BB-233).
#: WHY this line: `ssh host 'python3 program.py'` can leave sshd as the program's direct parent, and Blackbox then
#: can not read who started it; the `exit` after it keeps the login shell there as the parent.
STARTED_OVER_SSH = ("if you started it directly over SSH, start it from a shell that stays open, for example: "
                    "ssh host 'python3 program.py; exit $?'")


@dataclass(frozen=True)
class Caller:
    """The caller of one request: its scope, the agent it is (catalogue id, or the sandbox scope that names it; ""
    for none), its process, and whether that process could be placed (``verified``: an OWNER always was; no caller
    whose ancestry is unread uses a ``custom:`` name)."""

    scope: str
    agent: str = ""
    pid: int = 0
    verified: bool = True
    #: The asking process's program and the signer that vouches for it ("" when unknown): what a ``custom:`` agent
    #: name binds to (``engine.custom_agents``).
    program: str = ""
    signer: str = ""
    #: The whole process lookup this caller was decided from (None: none was made), for a check that needs more of it
    #: than the scope — the companion app's (``approval_routes.companion_caller``).
    asker: Optional[agent_hooks.Asker] = None
    #: The SDK the request names (``python/0.1.0``; "" when it names none, or not in the exact form: never free text).
    client: str = ""
    #: The request carried the owner's bearer, refused because its process could not be placed (:func:`record_unplaced`):
    #: the refusal then says so, and never that a credential is missing (BB-233).
    owner_unplaced: bool = False


def record_high(*, agent: str, pid: int, client: str = "", sandboxed: bool = False) -> None:
    """S1's HIGH finding: Blackbox's owner key was used from an agent's process (its bearer, or the read-only view's
    key derived from it: either means the agent read a key file it is refused). *sandboxed*: the agent is named by the
    agent-sandbox scope it runs in (filed as ``audit.SANDBOX_RECORDER``'s)."""
    if _record_escalation("sdk.owner_key_from_agent", "blackbox-owner-key-from-agent",
                          "An agent's process used Blackbox's owner key or its read-only key", agent=agent, pid=pid,
                          client=client, sandboxed=sandboxed):
        logger.warning("blackbox: the owner key was used from agent %s (pid %s); treated as that agent", agent, pid)


def record_unplaced(*, pid: int, client: str = "") -> None:
    """S1's sibling HIGH finding: the owner bearer came from a process Blackbox could not place (none found, or its
    parents unread), so it could not tell it was not an agent's; the request was answered as UNIDENTIFIED."""
    if _record_escalation("sdk.owner_key_unplaced", "blackbox-owner-key-from-unplaced-process",
                          "Blackbox's owner key was used, and Blackbox could not read which program started the one using it",
                          pid=pid, client=client,
                          evidence="It was refused: an agent holding the key could look the same. If the program is yours: "
                                   + STARTED_OVER_SSH):
        logger.warning("blackbox: the owner key was used from a process that could not be placed (pid %s); unidentified",
                       pid)


#: One row per (finding, process) at most this often; the repeats in between are counted on the next row.
MERGE_SECONDS = 60.0
_clock = time.monotonic
#: (finding id, pid) -> (when its last row was written, the repeats since).
_last_written: dict[tuple[str, int], tuple[float, int]] = {}
_merging = threading.Lock()


def _record_escalation(event: str, identifier: str, title: str, *, pid: int, client: str, agent: str = "",
                       sandboxed: bool = False, evidence: str = "") -> bool:
    """One HIGH escalation finding on the audit trail, in the shape S1's findings share — merged per process per
    minute (the security review, a Low: a host where every lookup fails, or a stolen key sent in a loop, must not
    flood the trail). Answers whether a row was written (False: counted on the next one)."""
    key, now = (identifier, pid), _clock()
    with _merging:
        last, repeats = _last_written.get(key, (None, 0))
        if last is not None and now - last < MERGE_SECONDS:
            _last_written[key] = (last, repeats + 1)
            return False
        _last_written[key] = (now, 0)
    finding = {"identifier": identifier, "category": "escalation", "severity": "high", "title": title,
               "tool_name": "blackbox-api", "confirmed": True, "source": "custom", **({"evidence": evidence} if evidence else {})}
    detail = {**({"agent": agent} if agent else {}), "pid": pid, **({"client": client} if client else {}),
              **({"repeats": repeats} if repeats else {})}
    # WHY named: a row with no framework is the Hermes agent's to every reader (BB-LINUX-PENDING-ab777a)
    framework = (agent if _PLAIN_AGENT.fullmatch(agent) else
                 audit.SANDBOX_RECORDER if sandboxed else audit.UNIDENTIFIED_RECORDER)
    audit.record_for(framework, event=event, findings=[finding], detail=detail)
    return True


#: An agent id a finding can be filed under (``audit.record_for``: no dot, no slash); another name stays in the detail.
_PLAIN_AGENT = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")


def _presents(request: Any, expected: str) -> bool:
    """Whether *request*'s token header is *expected* (``kernel.secret_compare``: constant time, as bytes)."""
    presented = request.headers.get(TOKEN_HEADER, "")
    return bool(presented) and secret_compare.same_secret(presented, expected)


def presents_viewer_key(request: Any, change_token: str) -> bool:
    """Whether *request* carries the read-only view's key (no process is looked up: the delegated routes' check)."""
    return bool(change_token) and _presents(request, engine.viewer_token(change_token))


def client_of(request: Any) -> str:
    """The SDK *request* names in ``Blackbox-Client`` (``python/0.1.0``), only in its exact form, else ""."""
    named = str(request.headers.get(CLIENT_HEADER, "") or "")
    return named if CLIENT_FORM.fullmatch(named) else ""


def resolve(request: Any, change_token: str) -> Caller:
    """The caller of *request* (module doc), with the SDK it names (:func:`client_of`)."""
    caller = _resolved(request, change_token)
    client = client_of(request)
    return replace(caller, client=client) if client else caller


def _resolved(request: Any, change_token: str) -> Caller:
    owner = bool(change_token) and _presents(request, engine.bearer_token(change_token))
    viewer = not owner and presents_viewer_key(request, change_token)
    asker = asker_of(request)
    # The agent by every signal the asker carries (``Asker.acting_agent``: its parents, its responsible process's
    # parents, its sandbox scope — its doc names what each survives), never by the parents alone (the security
    # review's HIGH on S1: a detached child kept the owner's scope).
    agent = asker.acting_agent
    program = asker.program if asker.pid else ""
    read = asker.placed
    if (owner or viewer) and agent:   # either key from an agent's process: that agent, never more (S1)
        record_high(agent=agent, pid=asker.pid, client=client_of(request), sandboxed=bool(asker.scope) and agent == asker.scope)
        return Caller(AGENT, agent, asker.pid, program=program, signer=asker.signer, asker=asker)
    if owner and not read:   # nobody could tell it is not an agent's: never the owner (the review's HIGH on S1)
        record_unplaced(pid=asker.pid, client=client_of(request))
        return Caller(UNIDENTIFIED, "", asker.pid, verified=False, program=program, signer=asker.signer, asker=asker,
                      owner_unplaced=True)
    if owner:
        return Caller(OWNER, "", asker.pid, program=program, signer=asker.signer, asker=asker)
    if viewer and read:
        return Caller(VIEWER, "", asker.pid, program=program, signer=asker.signer, asker=asker)
    if agent:
        return Caller(AGENT, agent, asker.pid, program=program, signer=asker.signer, asker=asker)
    # T2: an unidentified caller's ancestry is recorded too — it may use a bound name only when it was read.
    return Caller(UNIDENTIFIED, "", asker.pid, verified=read, program=program, signer=asker.signer, asker=asker)


def admit(route: engine.contract.Route, caller: Caller) -> Optional[tuple[int, str, str]]:
    """None when *caller* may use *route*; else the refusal: (status, code, message)."""
    if caller.scope in route.scopes:
        return None
    if caller.owner_unplaced:
        return 401, "not_authorized", ("Blackbox could not read which program started this one, so it does not accept the "
                                       "owner key from it; " + STARTED_OVER_SSH)
    if caller.scope == UNIDENTIFIED:
        return 401, "not_authorized", "this route needs a credential"
    if caller.scope == VIEWER:
        if route.method != "GET" or route.changes or route.may_hold:
            return 403, "read_only_view", "the dashboard's read-only view changes nothing"
        return 403, "scope_refused", "the dashboard's read-only view does not read this"
    if caller.scope == AGENT and route.changes:
        return 403, "agent_cannot_change", "an agent can not change this"
    return 403, "scope_refused", "this caller's scope can not use this route"


__all__ = ["AGENT", "OWNER", "UNIDENTIFIED", "VIEWER", "Caller", "admit", "presents_viewer_key", "record_high",
           "record_unplaced", "resolve"]
