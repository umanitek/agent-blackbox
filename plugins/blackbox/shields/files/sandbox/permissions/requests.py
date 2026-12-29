"""Permission requests: an agent inside the sandbox wanted a permission it does not have, and the
person is asked (Allow once / Always for this agent here / Keep blocked).

What raises one is always something Blackbox SAW, never the agent's word: a sandbox refusal read
from a sandboxed tool's output (``agent_hooks`` RefusalSeen, wired by the dashboard) or a broker
asked while the permission is on "ask". The agent, instance and project come from Blackbox's own
attribution. A forged request can only raise ONE de-duplicated, rate-limited question:

* one open request per (instance, permission, target); a second sighting refreshes nothing;
* after "Keep blocked" (or no answer) the same (instance, permission, target) is not asked again for
  :data:`COOLDOWN_SECONDS`, and that cool-down is never ended early: a flood of other denials refuses new
  questions instead (:data:`MAX_COOLDOWNS`, failing closed);
* per instance and permission (security review A3: one agent naming item after item must neither flood the person
  nor take the questions other agents need): at most :data:`MAX_OPEN_PER_ASKER` open requests and
  :data:`MAX_NEW_PER_MINUTE` new ones a minute; after :data:`DENIED_TARGETS` targets denied or unanswered the whole
  permission cools for that instance, and the person reads one summary instead (:func:`held_back`);
* at most :data:`MAX_OPEN` open requests on the machine (a memory bound: no one asker can reach it);
* ``what`` (the words shown) is built by Blackbox and capped at :data:`MAX_WHAT_CHARS`;
* an ask the AGENT writes (the v1 ask: its words are ``claim``, shown marked as its own) is limited per AGENT and
  permission across all its sessions, not per instance (review, security 9: nested sessions multiplied the limits);
  each session still has its own open request.

Kept in memory in the dashboard process (the broker): a request is a question for now, not a
record — the audit log keeps ``permission_requested`` and the answer.

Pattern: **Repository** (one bounded in-memory store behind functions).

Usage::

    request = raise_request("docker", "claude-code", "s-1", "/Users/me/shop", "Docker", 4242)
    pending()                         # [PermissionRequest(...)]
    take(request.id)                  # the request, removed (answered)
"""

from __future__ import annotations

import hashlib
import logging
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Iterator, Optional

from .....kernel import event_log
from .....kernel.agent_hosts import UNKNOWN_AGENT, product_name
from .model import PermissionRequest

logger = logging.getLogger(__name__)

#: Per (instance, permission): open requests, new ones a minute, and the denied targets that cool the whole permission.
MAX_OPEN_PER_ASKER, MAX_NEW_PER_MINUTE, DENIED_TARGETS = 3, 2, 3
#: The whole machine: open requests, and cool-downs kept (memory bounds; past the second no new question is asked).
MAX_OPEN, MAX_COOLDOWNS = 200, 10_000
COOLDOWN_SECONDS = 15 * 60
#: How long a request waits for the person; one nobody answered by then is a deny (DEC-257: no answer means deny),
#: cooled down like "Keep blocked", and nothing is added.
ANSWER_SECONDS = 15 * 60
#: How long a request a command is WAITING on stays open: the design's two minutes (DEC-257; security review A4: a
#: "yes" long after would run what the agent has moved on from). The waiting client's next ask is then told no. A
#: refusal the agent retries later itself keeps :data:`ANSWER_SECONDS`.
WAITING_ANSWER_SECONDS = 120
MAX_WHAT_CHARS = 200
#: The most text kept for the person to read in full (an AppleScript).
MAX_DETAIL_CHARS = 16 * 1024
_lock = threading.Lock()
_open: dict[str, PermissionRequest] = {}
#: Keyed (instance or agent, permission, target): a deny cools that one target, never the permission's others.
_kept_blocked: dict[tuple[str, str, str], float] = {}
#: Per (instance or agent, permission): when each new request was raised, and when each target was denied.
_recent: dict[tuple[str, str], list[float]] = {}
_denied: dict[tuple[str, str], list[float]] = {}
_held: dict[tuple[str, str], HeldBack] = {}


@dataclass
class HeldBack:
    """One instance's permission Blackbox stopped asking about (:data:`DENIED_TARGETS` denied): who, since when, and
    how many targets it has asked for in all — the one summary the person reads instead of more questions."""

    instance: str
    agent: str
    permission: str
    since: float
    asked: int

    @property
    def until(self) -> float:
        return self.since + COOLDOWN_SECONDS


def digest(permission: str, agent: str, project: str, what: str = "") -> str:
    """The request's identity: sha256 of what it is for (a grant is bound to it)."""
    return hashlib.sha256("\x00".join((permission, agent, project, what)).encode("utf-8")).hexdigest()


def _expire(now: float) -> list[PermissionRequest]:
    """Closes every request nobody answered within :data:`ANSWER_SECONDS` as a deny, and returns them (the caller
    holds the lock)."""
    closed = []
    for request_id, request in list(_open.items()):
        if now > (request.expires or request.created + ANSWER_SECONDS):
            del _open[request_id]
            _cool(request, now)
            closed.append(request)
            logger.info("blackbox: nobody answered the %s request of %s in time: denied", request.permission, request.agent or "an agent")
    return closed


@contextmanager
def _locked(now: float) -> Iterator[None]:
    """The store's lock, held with every request nobody answered in time closed first (:func:`_expire`). WHY the
    event after the lock: each closed one is told (``ask.answered``, outcome ``expired``) once it is gone, so the agent
    waiting on it hears it closed, as it hears an answer."""
    closed: list[PermissionRequest] = []
    try:
        with _lock:
            closed = _expire(now)
            yield
    finally:
        for request in closed:
            _announce("ask.answered", request, "expired")


def _key(request: PermissionRequest) -> tuple[str, str, str]:
    return request.instance or request.agent, request.permission, request.target


def _pair(request: PermissionRequest) -> tuple[str, str]:
    """Who a request's limits count against: the agent for an ask it wrote itself (a claim), else its instance."""
    return (request.agent if request.claim and request.agent else request.instance or request.agent), request.permission


def _cool(request: PermissionRequest, now: float) -> None:
    """A deny of *request*'s target (the caller holds the lock): its cool-down, and the whole permission's once
    :data:`DENIED_TARGETS` targets of this instance were denied within :data:`COOLDOWN_SECONDS`."""
    if len(_kept_blocked) >= MAX_COOLDOWNS:   # drop only what has expired; never end a running cool-down early
        for key in [key for key, when in _kept_blocked.items() if now - when >= COOLDOWN_SECONDS]:
            del _kept_blocked[key]
    _kept_blocked[_key(request)] = now
    pair = _pair(request)
    denied = [when for when in _denied.get(pair, []) if now - when < COOLDOWN_SECONDS] + [now]
    _denied[pair] = denied
    if len(denied) >= DENIED_TARGETS and pair not in _held:
        _held[pair] = HeldBack(pair[0], request.agent, request.permission, now, len(denied))


def _holding(pair: tuple[str, str], now: float) -> Optional[HeldBack]:
    held = _held.get(pair)
    if held is not None and now >= held.until:
        del _held[pair]
        _denied.pop(pair, None)
        return None
    return held


def raise_request(permission: str, agent: str, instance: str, project: str, what: str, pid: int = 0,
                  now: Optional[float] = None, detail: str = "", target: str = "",
                  waiting: bool = False, claim: str = "") -> Optional[PermissionRequest]:
    """Opens a request, or answers None when one is open for (instance, permission, target), the person
    kept it blocked lately, or the bounds are reached. *target*: the one host or item asked for. *waiting*: a command
    is held on the answer (a broker): the request expires after :data:`WAITING_ANSWER_SECONDS`. *claim*: the agent's
    own words (an ask it wrote): the request's limits are then the agent's (:func:`_pair`)."""
    now = time.time() if now is None else now
    key = (instance or agent, permission, target)
    pair = (agent if claim and agent else key[0]), permission
    with _locked(now):
        held = _holding(pair, now)
        if held is not None:
            held.asked += 1
            return None
        if any(_key(each) == key for each in _open.values()):
            return None
        if now - _kept_blocked.get(key, 0.0) < COOLDOWN_SECONDS or len(_kept_blocked) >= MAX_COOLDOWNS:
            return None
        recent = [ts for ts in _recent.get(pair, []) if now - ts < 60]
        _recent[pair] = recent
        if len(_open) >= MAX_OPEN or len(recent) >= MAX_NEW_PER_MINUTE \
                or sum(1 for each in _open.values() if _pair(each) == pair) >= MAX_OPEN_PER_ASKER:
            return None
        sealed = digest(permission, agent, project, what)   # the WHOLE request: a grant fits it exactly
        request = PermissionRequest(id=sealed[:16] + hashlib.sha256(f"{instance}{now}".encode()).hexdigest()[:8],
                                    permission=permission, agent=agent, instance=instance, project=project,
                                    what=what[:MAX_WHAT_CHARS], digest=sealed, pid=pid, created=now, detail=detail[:MAX_DETAIL_CHARS],
                                    target=target, expires=now + (WAITING_ANSWER_SECONDS if waiting else ANSWER_SECONDS),
                                    claim=claim[:MAX_WHAT_CHARS])
        _open[request.id] = request
        recent.append(now)
    _announce("ask.waiting", request)   # WHY after the lock: told only once the request is kept (after-commit)
    return request


def _announce(kind: str, request: PermissionRequest, outcome: str = "") -> None:
    """Tell an event about *request*, as its agent and instance may read it: the agent type and the permission only,
    never the project, the agent's words or the owner's sentence (``Ask.text`` is the owner's alone). *outcome*: how
    an ``ask.answered`` closed (``event_log.OUTCOMES``)."""
    named = product_name(request.agent) if request.agent else UNKNOWN_AGENT   # the words every surface shows
    event_log.emit(kind, request.id, f"{named} asks for {request.permission}",
                   agent=request.agent, instance=request.instance, outcome=outcome)


OPEN, COOLING = "open", "cooling"


def state(instance: str, permission: str, target: str = "", now: Optional[float] = None) -> Optional[str]:
    """``open`` while a request for (instance, permission, target) waits, ``cooling`` after the person
    kept it blocked lately (or nobody answered in time), None otherwise."""
    now = time.time() if now is None else now
    key = (instance, permission, target)
    with _locked(now):
        if any(_key(each) == key for each in _open.values()):
            return OPEN
        cooling = now - _kept_blocked.get(key, 0.0) < COOLDOWN_SECONDS or _holding(key[:2], now) is not None
        return COOLING if cooling else None


def pending(now: Optional[float] = None) -> list[PermissionRequest]:
    """Every open request, oldest first (one nobody answered in time is gone: denied)."""
    with _locked(time.time() if now is None else now):
        return sorted(_open.values(), key=lambda each: each.created)


def get(request_id: str) -> Optional[PermissionRequest]:
    with _locked(time.time()):
        return _open.get(request_id)


def take(request_id: str) -> Optional[PermissionRequest]:
    """Removes and answers the open request *request_id* (None when there is none)."""
    with _lock:
        taken = _open.pop(request_id, None)
    if taken is not None:
        _announce("ask.answered", taken, "answered")
    return taken


def keep_blocked(request: PermissionRequest, now: Optional[float] = None) -> None:
    """Starts the cool-down for the request's (instance, permission, target) (:func:`_cool`)."""
    with _lock:
        _cool(request, time.time() if now is None else now)


def held_back(now: Optional[float] = None) -> list[HeldBack]:
    """Every instance's permission Blackbox stopped asking about, oldest first (:class:`HeldBack`)."""
    now = time.time() if now is None else now
    with _lock:
        return sorted((held for pair in list(_held) if (held := _holding(pair, now)) is not None), key=lambda held: held.since)


def reset() -> None:
    """Tests: forget everything."""
    with _lock:
        _open.clear()
        _kept_blocked.clear()
        _recent.clear()
        _denied.clear()
        _held.clear()


__all__ = [
    "ANSWER_SECONDS",
    "COOLDOWN_SECONDS",
    "COOLING",
    "DENIED_TARGETS",
    "MAX_COOLDOWNS",
    "MAX_NEW_PER_MINUTE",
    "MAX_OPEN",
    "MAX_OPEN_PER_ASKER",
    "MAX_WHAT_CHARS",
    "OPEN",
    "WAITING_ANSWER_SECONDS",
    "HeldBack",
    "digest",
    "get",
    "held_back",
    "keep_blocked",
    "pending",
    "raise_request",
    "reset",
    "state",
    "take",
]
