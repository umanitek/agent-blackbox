"""Idempotency keys for v1 changes: a change sent again with the same ``Idempotency-Key`` answers its FIRST outcome,
marked ``Idempotent-Replayed: true``, and is never applied twice (the industry benchmark's item; Stripe's rule).

Usage (the v1 endpoint, for a route that changes state)::

    claim = BOOK.claim(who, key, operation, body)    # waits while the same key is being applied
    if claim.replay is not None: return replayed(claim.replay)
    if claim.reused: answer 409 idempotency_key_reused
    response = handler(call); BOOK.settle(claim, response.status_code, response.body)

The rules, each a WHY:

* A key is 8 to 128 characters of ``A-Z a-z 0-9 _ . : -`` (a UUID fits); another form is refused, never guessed at.
* A key belongs to its caller (the scope and the agent): another caller sending the same key is a request of its own.
* The operation, its TARGET (the path with its id, and the query) and the body are bound together, so one key sent to
  a second target (another agent's protection, another ask) is refused as reused, never answered with the first
  target's outcome. They are bound by an HMAC under a key this process makes at start and keeps in memory only:
  the book never holds a body, nor a plain digest of one, so a short secret in a change (a release code) is never
  kept guessable (LES-330).
* Kept: a FINAL answer — a 2xx, or a refusal the same request would get again (400, 403, 404, 409, 413) — for
  :data:`KEEP_SECONDS`, the newest :data:`MAX_KEPT`. NOT kept, so the same key may be sent again: a held change (428:
  sent again after the person's yes, it must apply), a 429 or a 5xx (try again later).
* The same key while its first request is still being applied waits for it (at most :data:`WAIT_SECONDS`, at most
  :data:`MAX_WAITERS` at once; more are answered busy), then answers its outcome; it never applies a second time.
* Each caller keeps at most :data:`MAX_PER_CALLER` keys, and when the book is full the caller holding the most loses
  its oldest: one caller (an agent sending many keys) can not push out the answers of a caller that keeps its fair
  share (no more keys than the one holding the most).
* The same key with another body or for another operation is refused (409 ``idempotency_key_reused``).
* Memory only: an engine restart forgets every key, so a change sent again after a restart applies again (a restart
  also changes the owner key, so a client reconnects before it sends).
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Optional

from ... import engine

KEY_HEADER = "idempotency-key"
REPLAYED_HEADER = "Idempotent-Replayed"
#: How long a final answer is kept for its key (seconds), and how many keys at most (the oldest go first).
KEEP_SECONDS = 600
MAX_KEPT = 512
#: The most keys one caller (scope + agent) keeps, and the most requests waiting on one key at once.
MAX_PER_CALLER = 128
MAX_WAITERS = 8
#: How long a request waits for the same key's first request to finish before it answers that it can not tell.
WAIT_SECONDS = 30.0
KEY_FORM = re.compile(engine.contract.IDEMPOTENCY_KEY_FORM)
#: The statuses whose answer is final for the same request; anything else is not kept.
KEPT_STATUSES = frozenset({400, 403, 404, 409, 413})


@dataclass
class Entry:
    """One key's first request: what it was (operation, body HMAC), and once settled, its answer."""

    operation: str
    bound: bytes
    started: float
    done: threading.Event = field(default_factory=threading.Event)
    status: int = 0
    content: bytes = b""
    waiters: int = 0


@dataclass(frozen=True)
class Claim:
    """What :meth:`Book.claim` decided: *go* (this request applies; settle it), *replay* (the first answer), *reused*
    (another body or operation under this key) or *busy* (the first request did not finish in time)."""

    slot: tuple[str, str] = ("", "")
    entry: Optional[Entry] = None
    replay: Optional[Entry] = None
    reused: bool = False
    busy: bool = False


def valid(key: str) -> bool:
    return bool(KEY_FORM.fullmatch(key))


class Book:
    """The keys this engine process has seen (module doc). Thread-safe; one per process (:data:`BOOK`)."""

    def __init__(self, *, clock=time.monotonic) -> None:
        self._entries: OrderedDict[tuple[str, str], Entry] = OrderedDict()
        self._lock = threading.Lock()
        self._secret = secrets.token_bytes(32)
        self._clock = clock

    def _bound(self, operation: str, target: str, body: bytes) -> bytes:
        message = operation.encode("utf-8") + b"\0" + target.encode("utf-8") + b"\0" + body
        return hmac.new(self._secret, message, hashlib.sha256).digest()

    def claim(self, who: str, key: str, operation: str, body: bytes, target: str = "") -> Claim:
        """Decide one request under *key* from caller *who* to *target* (its path with the id, and its query; module
        doc); may wait for the key's first request."""
        slot, bound = (who, key), self._bound(operation, target, body)
        with self._lock:
            self._forget_old(who)
            entry = self._entries.get(slot)
            if entry is None:
                entry = self._entries[slot] = Entry(operation, bound, self._clock())
                return Claim(slot=slot, entry=entry)
            if not hmac.compare_digest(entry.bound, bound) or entry.operation != operation:
                return Claim(reused=True)
            if not entry.done.is_set() and entry.waiters >= MAX_WAITERS:
                return Claim(busy=True)
            entry.waiters += 1
        try:
            done = entry.done.wait(WAIT_SECONDS)
        finally:
            with self._lock:
                entry.waiters -= 1
        if not done:
            return Claim(busy=True)
        with self._lock:
            if self._entries.get(slot) is entry:   # settled and kept: its answer
                return Claim(replay=entry)
        return self.claim(who, key, operation, body, target)   # settled and not kept (held, failed): this one goes

    def settle(self, claim: Claim, status: int, content: Optional[bytes]) -> None:
        """Keep the answer of the request *claim* let go, when it is final (module doc); else forget the key."""
        entry = claim.entry
        if entry is None:
            return
        with self._lock:
            final = content is not None and (200 <= status < 300 or status in KEPT_STATUSES)
            if final:
                entry.status, entry.content = status, content
            elif self._entries.get(claim.slot) is entry:
                del self._entries[claim.slot]
        entry.done.set()

    def _forget_old(self, who: str) -> None:
        """Forget expired keys; make room for one more key of *who*: past its own cap its oldest settled key goes,
        and with the book full the oldest settled key of the caller holding the most goes (never another's first)."""
        now = self._clock()
        for slot in [slot for slot, entry in self._entries.items()
                     if entry.done.is_set() and now - entry.started > KEEP_SECONDS]:
            del self._entries[slot]
        mine = [slot for slot, entry in self._entries.items() if slot[0] == who and entry.done.is_set()]
        while len(mine) >= MAX_PER_CALLER:
            del self._entries[mine.pop(0)]
        while len(self._entries) >= MAX_KEPT:
            settled = [slot for slot, entry in self._entries.items() if entry.done.is_set()]
            if not settled:
                return
            counts: dict[str, int] = {}
            for slot in settled:
                counts[slot[0]] = counts.get(slot[0], 0) + 1
            heaviest = max(counts, key=lambda caller: counts[caller])
            del self._entries[next(slot for slot in settled if slot[0] == heaviest)]


#: This engine process's book.
BOOK = Book()

__all__ = ["BOOK", "KEEP_SECONDS", "KEY_HEADER", "MAX_KEPT", "MAX_PER_CALLER", "MAX_WAITERS", "REPLAYED_HEADER",
           "WAIT_SECONDS", "Book", "Claim", "Entry", "valid"]
