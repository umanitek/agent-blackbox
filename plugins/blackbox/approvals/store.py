"""Pending approvals of changes that turn protection DOWN, and the paired companion app's key.

A change that weakens protection is not applied when it is asked for: it is HELD here and a
paired companion app asks the person in a native dialog. The app proves the answer with a
key only it holds — an HMAC-SHA256 over the answer, the request id, the route and the exact body
— so a program that can call the dashboard (an agent that got hold of its token) cannot approve
its own request. An approved request is applied when the same body is sent again to the same
route, once, within :data:`USE_WINDOW_SECONDS`.

The key is paired once per dashboard run: the first ``pair`` is accepted; a later one (the app
relaunched with a fresh per-launch key) only with a proof made with the key held now — and the
requests already waiting keep waiting for the new app to show them. The app
keeps its current key where only it can read it.

Pattern: **State** — each held request is ``pending`` → ``approved`` → used (gone), or denied /
expired (gone).

Usage::

    store = Approvals()
    store.pair(key_hex)                                   # the app, at launch
    held = store.hold("/api/settings", body, ["Switch from Block to Audit mode"])
    store.answer(held.id, approve=True, proof=sign(key, answer_message("approve", held)))
    store.consume("/api/settings", body)                  # True once: the change may be applied
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Callable, Optional

#: How long a held request waits for the person's answer.
APPROVAL_TTL_SECONDS = 300
#: How long an approved request may take to be sent again and applied.
USE_WINDOW_SECONDS = 120
#: Held requests kept at once (an agent repeating a request cannot grow this).
MAX_HELD = 20
#: The companion app's key length, in bytes.
KEY_BYTES = 32
#: Where a held request is (:meth:`Approvals.state`).
WAITING, APPROVED, GONE = "waiting", "approved", "gone"


def body_digest(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def sign(key: bytes, message: str) -> str:
    """The proof the companion app sends: HMAC-SHA256 of *message* with its key, as hex."""
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).hexdigest()


class PrivacyReason(str):
    """A reason that is a privacy choice (keeping prompt text, sharing reports), not a loosening of
    protection — so a companion app can word its dialog as one without matching the text (FIX-0607, KI-550).
    A plain ``str`` everywhere else."""


#: What a held change is: a loosening of protection, or a privacy choice the person makes.
PROTECTION, PRIVACY = "protection", "privacy"


def kind_of(reasons: tuple[str, ...] | list[str]) -> str:
    """:data:`PRIVACY` when every one of *reasons* is a :class:`PrivacyReason`, else
    :data:`PROTECTION` (a mixed change is worded the stricter way)."""
    return PRIVACY if reasons and all(isinstance(reason, PrivacyReason) for reason in reasons) else PROTECTION


def privacy(judge):
    """*judge* (a section judge) with every reason it gives marked a :class:`PrivacyReason`."""
    def judged(value):
        return [PrivacyReason(reason) for reason in judge(value)]
    return judged


@dataclass
class Held:
    """One change waiting for the person: what it is (``reasons``, shown in the dialog) and the
    exact request it was (route + body digest), so only THAT change can be applied with it."""

    id: str
    route: str
    body_sha256: str
    reasons: tuple[str, ...]
    created: float
    approved_at: Optional[float] = None
    #: :data:`PROTECTION` or :data:`PRIVACY` (:func:`kind_of` its reasons when it was held).
    kind: str = PROTECTION

    def as_json(self) -> dict[str, object]:
        return {"id": self.id, "route": self.route, "body_sha256": self.body_sha256, "kind": self.kind,
                "reasons": [str(reason) for reason in self.reasons], "created": self.created,
                "approved": self.approved_at is not None}


def answer_message(verb: str, held: Held) -> str:
    """What the app signs to answer *held*: ``<approve|deny>:<id>:<route>:<body sha256>``."""
    return f"{verb}:{held.id}:{held.route}:{held.body_sha256}"


def pair_message(new_key_hex: str) -> str:
    return f"pair:{new_key_hex}"


class Approvals:
    """The held requests and the paired key, for one dashboard run (memory only, thread-safe)."""

    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._key: Optional[bytes] = None
        self._held: OrderedDict[str, Held] = OrderedDict()
        self._prompted: set[str] = set()   # requests that already raised the system prompt
        self._terminal_claims: set[str] = set()   # requests whose one claim was a terminal challenge
        self._challenges: dict[str, str] = {}   # request id -> its terminal challenge (``challenge``)

    # ------------------------------------------------------------------ pairing

    def paired(self) -> bool:
        return self._key is not None

    def pair(self, key_hex: str, proof: str = "") -> bool:
        """Accept *key_hex* as the app's key: the first one, or a new one signed with the current
        key (``sign(current, pair_message(key_hex))``). Held requests KEEP waiting across a new key:
        the app relaunched (a fresh per-launch key, proven by the old one) shows them again and its
        answers are checked against the new key. WHY: dropping them (until 2026-11-21) silently
        cancelled a weakening request the person had not yet answered whenever the app restarted
        while the dashboard kept running — the requester was never told. An APPROVED request also
        stays usable within its window: the person's answer was already given."""
        try:
            key = bytes.fromhex(key_hex)
        except (TypeError, ValueError):
            return False
        if len(key) != KEY_BYTES:
            return False
        with self._lock:
            if self._key is not None and not hmac.compare_digest(str(proof), sign(self._key, pair_message(key_hex))):
                return False
            self._key = key
            self._prompted.clear()   # the new app may raise each request's prompt again
            return True

    # ------------------------------------------------------------------ requests

    def hold(self, route: str, body: bytes, reasons: list[str]) -> Held:
        """Hold the change (the same route + body already waiting is the same request)."""
        digest = body_digest(body)
        with self._lock:
            self._expire()
            for held in self._held.values():
                if held.route == route and held.body_sha256 == digest and held.approved_at is None:
                    return held
            held = Held(secrets.token_hex(12), route, digest, tuple(reasons), self._clock(), kind=kind_of(reasons))
            self._held[held.id] = held
            while len(self._held) > MAX_HELD:
                self._held.popitem(last=False)
            return held

    def waiting(self) -> list[Held]:
        """The requests still waiting for an answer, oldest first."""
        with self._lock:
            self._expire()
            return [held for held in self._held.values() if held.approved_at is None]

    def state(self, request_id: str) -> str:
        """Where *request_id* is: :data:`WAITING` for the person, :data:`APPROVED` (send the same
        change again to apply it, within :data:`USE_WINDOW_SECONDS`) or :data:`GONE` (refused,
        expired, already used or never held). A page that held a change polls this and sends it
        again once approved, so the person does not have to press twice (owner decision 7)."""
        with self._lock:
            self._expire()
            held = self._held.get(str(request_id))
            if held is None:
                return GONE
            return APPROVED if held.approved_at is not None else WAITING

    def answer(self, request_id: str, approve: bool, proof: str) -> bool:
        """The person's answer, as signed by the app. False for an unknown, expired or
        already-answered request, an unpaired store, or a proof that does not match."""
        with self._lock:
            self._expire()
            held = self._held.get(str(request_id))
            if held is None or held.approved_at is not None or self._key is None:
                return False
            expected = sign(self._key, answer_message("approve" if approve else "deny", held))
            if not hmac.compare_digest(str(proof), expected):
                return False
            if approve:
                held.approved_at = self._clock()
            else:
                del self._held[held.id]
            return True

    def approve_confirmed(self, request_id: str) -> bool:
        """Approve *request_id* after the system's password prompt was passed (:mod:`.system_prompt`;
        claim the prompt first with :meth:`mark_prompted`). False for an unknown, expired or
        already-approved request."""
        with self._lock:
            self._expire()
            held = self._held.get(str(request_id))
            if held is None or held.approved_at is not None:
                return False
            held.approved_at = self._clock()
            return True

    def challenge(self, request_id: str) -> Optional[str]:
        """A one-time challenge for confirming *request_id* from the person's own terminal
        (:mod:`.terminal`): claims its one prompt, like :meth:`mark_prompted`. None when it was
        already asked, or is unknown."""
        with self._lock:
            # A retry at the person's terminal after a wrong sudo password (FIX-0608, KI-709): the earlier
            # challenge was never proved, and a new one still needs root to write it — so it is
            # issued again instead of locking the person out until the request expires. The ONE
            # prompt rule stays for the system's password dialog (mark_prompted from elsewhere).
            again = str(request_id) in self._terminal_claims and str(request_id) in self._held
        if not again and not self.mark_prompted(request_id):
            return None
        with self._lock:
            self._expire()
            if str(request_id) not in self._held or self._held[str(request_id)].approved_at is not None:
                return None
            nonce = secrets.token_hex(16)
            self._challenges[str(request_id)] = nonce
            self._terminal_claims.add(str(request_id))
            return nonce

    def confirm_from_terminal(self, request_id: str, proved: Callable[[str, str], bool]) -> bool:
        """Approve *request_id* when *proved(request_id, its challenge)* — root wrote the challenge."""
        with self._lock:
            nonce = self._challenges.pop(str(request_id), "")
        return bool(nonce) and proved(str(request_id), nonce) and self.approve_confirmed(request_id)

    def mark_prompted(self, request_id: str) -> bool:
        """Claim the one system prompt *request_id* may raise (False: already asked, or unknown)."""
        with self._lock:
            self._expire()
            if str(request_id) not in self._held or str(request_id) in self._prompted:
                return False
            self._prompted.add(str(request_id))
            return True

    def consume(self, route: str, body: bytes) -> bool:
        """True ONCE for an approved request with this route and exact body (then it is gone)."""
        digest = body_digest(body)
        with self._lock:
            self._expire()
            for held in list(self._held.values()):
                if held.approved_at is not None and held.route == route and held.body_sha256 == digest:
                    del self._held[held.id]
                    return True
            return False

    def _expire(self) -> None:
        now = self._clock()
        for held in list(self._held.values()):
            limit = held.approved_at + USE_WINDOW_SECONDS if held.approved_at is not None else held.created + APPROVAL_TTL_SECONDS
            if now > limit:
                del self._held[held.id]
        self._prompted &= set(self._held)
        self._terminal_claims &= set(self._held)
