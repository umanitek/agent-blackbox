"""Pending approvals of changes that turn protection DOWN, and the paired companion app's key.

A change that weakens protection is not applied when it is asked for: it is HELD here and a
paired companion app asks the person in a native dialog. The app proves the answer with a
key only it holds — an HMAC-SHA256 over the answer, the request id, the route and the exact body
— so a program that can call the dashboard (an agent that got hold of its token) cannot approve
its own request. An approved request is applied when the same body is sent again to the same
route, once, within :data:`USE_WINDOW_SECONDS`, and means the same whole change (:func:`meaning_of`).

The key is paired once per dashboard run. The FIRST key is itself a change that turns protection
down (it can approve every later weakening), so it is held like one: :meth:`Approvals.hold_pair`
holds it and :meth:`Approvals.pair` accepts it only once the person confirmed that held request
with the system's password prompt or ``blackbox approve`` (root-written proof). WHY: the dashboard
token is handed to any loopback client, so an agent's own program holds it too; trust-on-first-use
let that program pair a key of its own and approve its own Block → Audit (scorecard M-A7). A later
key (the app relaunched with a fresh per-launch key) is accepted with a proof made with the key held
now, or, since the app keeps its key in memory only (DEC-336), from the pinned app's own running code; where
nothing is pinned it is held for the person — and the requests already waiting keep waiting for the new app.

Pattern: **State** — each held request is ``pending`` → ``approved`` → used (gone), or denied /
expired (gone).

Usage::

    store = Approvals()
    caller = store.companion.caller(program, pid, started, started_of)   # the asking process (``.companion``)
    first = store.hold_pair(key_hex, caller=caller)       # the app, at launch: held for the person
    store.approve_confirmed(first.id)                     # the person's password (or blackbox approve)
    store.pair(key_hex, caller=caller)                    # now accepted (and its program pinned)
    held = store.hold("/api/settings", body, ["Switch from Block to Audit mode"])
    store.answer(held.id, approve=True, proof=sign(key, answer_message("approve", held)), caller=caller)
    store.consume("/api/settings", body)                  # True once: the change may be applied
"""

from __future__ import annotations

import secrets
import threading
import time
from collections import OrderedDict
from contextlib import contextmanager
from typing import Callable, Iterator, Optional

from ..kernel import event_log
from ..kernel.secret_compare import same_secret
from .companion import Caller, CompanionPin, bound_to, named
from .held import Held, answer_message, body_digest, decoded_key, fingerprint, kind_of, pair_message, sign

#: How long a held request waits for the person's answer.
APPROVAL_TTL_SECONDS = 300
#: How long an approved request may take to be sent again and applied.
USE_WINDOW_SECONDS = 120
#: Held requests kept at once (an agent repeating a request cannot grow this).
MAX_HELD = 20
#: The route a first pairing is held under (the dashboard's pairing route), with its key as the body.
PAIRING_ROUTE = "/api/companion/approvals/pair"
#: What the person is asked to confirm for a first pairing.
PAIR_REASON = "Pair a companion app: it will be able to approve changes that turn protection down"
#: What the person is asked to confirm for a fresh key while one is paired, where no app is pinned (DEC-336).
REPAIR_REASON = "Pair a companion app in place of the paired one: it will be able to approve changes that turn protection down"
#: What the person is asked to confirm when another app — or the paired one signed with another certificate (DEC-317)
#: — asks to pair while an app is pinned: "Replace your paired companion app X with Y".
REPLACE_REASON = "Replace your paired companion app"
#: Where a held request is (:meth:`Approvals.state`).
WAITING, APPROVED, GONE = "waiting", "approved", "gone"


def _announce(kind: str, held: Held, outcome: str = "") -> None:
    """Tell an event about *held*: no agent's (agent ""), so only the person's own programs read it, with the words
    ``approvals.waiting`` shows them (BB-142: the companion app learns of a held change without polling). *outcome*:
    how an ``approval.done`` closed (``event_log.OUTCOMES``)."""
    event_log.emit(kind, held.id, "; ".join(str(reason) for reason in held.reasons), outcome=outcome)


class Approvals:
    """The held requests and the paired key, for one dashboard run (memory only, thread-safe)."""

    def __init__(self, clock: Callable[[], float] = time.time, companion: Optional[CompanionPin] = None) -> None:
        self._clock = clock
        #: The program a pairing or an answer must come from (:mod:`.companion`, Strategy).
        self.companion = companion or CompanionPin()
        self._lock = threading.Lock()
        self._key: Optional[bytes] = None
        self._held: OrderedDict[str, Held] = OrderedDict()
        #: Held changes closed with nobody's answer under the lock (expired, dropped), told once it is released.
        self._closed: list[tuple[Held, str]] = []
        self._prompted: set[str] = set()   # requests that already raised the system prompt
        self._terminal_claims: set[str] = set()   # requests whose one claim was a terminal challenge
        self._challenges: dict[str, str] = {}   # request id -> its terminal challenge (``challenge``)
        self._denied: OrderedDict[str, None] = OrderedDict()   # the newest requests the person refused (``denied``)
        self._paired_as = ""   # what the key in force was paired as (``Caller.held_as``)
        self._replacing: dict[str, str] = {}   # a held replacement no key vouched for -> the pinned app it replaces

    # ------------------------------------------------------------------ pairing

    def paired(self) -> bool:
        return self._key is not None

    def pair(self, key_hex: str, proof: str = "", *, caller: Caller) -> bool:
        """Accept *key_hex* as the app's key: the first one once the person confirmed it (:meth:`hold_pair`, then a
        confirmation; used once), a new one signed with the current key (``sign(current, pair_message(key_hex))``),
        or, where nothing is pinned, a new one the person confirmed in place of the current key. A proof given that
        does not fit is never a pairing. Held requests KEEP waiting across a new key: the app relaunched shows them
        again and its answers are checked against the new key. WHY: dropping them (until 2026-11-21) silently
        cancelled a weakening request the person had not yet answered whenever the app restarted while the dashboard
        kept running — the requester was never told. An APPROVED request also stays usable within its window.

        Where apps are pinned (``caller.enforced``, :mod:`.companion`) a key the person confirmed pins *caller*'s
        program; else only that program pairs: unasked when no key is in force (after a restart, DEC-316), and while
        one is in force only with its proof (a fresh key without it is held for the person by :meth:`hold_pair`: the
        key-replacement rule). Another program is refused and raised (``companion.alarm``)."""
        key = decoded_key(key_hex)
        if key is None:
            return False
        with self._locked():
            proved = self._key is not None and same_secret(str(proof), sign(self._key, pair_message(key_hex)))
            if proof and not proved:
                return False
            accepted, refused = self._admit(key.hex().encode(), proved, caller)
            if accepted:
                self._key, self._paired_as = key, caller.held_as
                self._prompted.clear()   # the new app may raise each request's prompt again
        if refused:
            self.companion.alarm(caller.program, refused)
        return accepted

    def _admit(self, body: bytes, proved: bool, caller: Caller) -> tuple[bool, str]:
        """Whether a pairing of *body* (the key, as held) by *caller* is accepted, and why it is refused ("" when
        nothing is raised) (hold the lock)."""
        if not caller.enforced:   # nothing pinned here: the current key's proof, or the person's confirmation
            return proved or self._take_approved(PAIRING_ROUTE, body), ""
        if caller.outdated:   # the person's own app, an older build: told to update it, never raised as another program
            return False, ""
        if self._approved(PAIRING_ROUTE, body, caller.held_as) is not None and caller.identity is not None:
            self.companion.save(caller.identity)   # the person confirmed this key from this program (AO2)
            return self._take_approved(PAIRING_ROUTE, body, caller.held_as), ""
        if caller.holds is True:
            # WHY not at once while a key is in force: the pinned app is judged by its running code alone, so whatever
            # got it to send a key would hold the only key that answers held changes (an agent's own included). A
            # fresh key replaces the one in force only with that key's proof, or once the person confirmed it (held by
            # hold_pair, taken above); with no key in force (the dashboard restarted) the pinned app pairs unasked.
            return self._key is None or proved, ""
        if self._key is None and self._approved(PAIRING_ROUTE, body, None) is None:
            return False, ""   # not the pinned app, and nothing confirmed: the route holds it for the person
        return False, "a pairing from a program that is not the pinned companion app"

    def hold_pair(self, key_hex: str, proof: str = "", *, caller: Caller) -> Optional[Held]:
        """Hold a pairing of *key_hex* for the person: a FIRST one (no *proof*); once a key is paired, a fresh key
        (no proof: the app kept none, DEC-336) that replaces it once confirmed; or a new key it proves from a program
        that is not the pinned app (a re-signed build, DEC-317). Where apps are pinned it is bound to *caller*'s
        identity, never held for one that could not be read (AO2), and another app's is held as a replacement of the
        pinned one (:data:`REPLACE_REASON`; :meth:`contested` while that app is paired or asks too, unless the key in
        force proved it). None: not a key, a proof given that does not fit, an outdated build of the pinned app
        (:attr:`Caller.outdated`: it is told to update), or a caller that is no program at all — one
        an agent started, one whose parents could not be read, one that runs automated or in an agent's scope
        (``dashboard/approval_routes.companion_caller``). WHY also where nothing is pinned: a fresh key is held there,
        so such a caller could raise a "pair in place" prompt at any time (AZ1). Keyed on the decoded key, so two
        spellings of one key are one request (LES-105)."""
        key, current = decoded_key(key_hex), self._key
        if key is None or not caller.program or (caller.enforced and caller.identity is None):
            return None
        if caller.outdated:   # an older build of the person's own app: told to update, never asked about (CH1)
            return None
        if proof and (current is None or not same_secret(str(proof), sign(current, pair_message(key_hex)))):
            return None
        pin = self.companion.saved() if caller.enforced else None
        replaces = pin is not None and caller.identity is not None and caller.identity != pin
        if replaces:
            reason = f"{REPLACE_REASON} {named(pin)} with {named(caller.identity)} (key {fingerprint(key)})"
        else:
            reason = f"{PAIR_REASON if current is None else REPAIR_REASON} (key {fingerprint(key)}{caller.shown})"
        held = self.hold(PAIRING_ROUTE, key.hex().encode(), [reason], meaning=caller.held_as)
        if replaces and not proof:   # with a proof, the key in force vouches for it (the paired app hands over)
            with self._lock:
                self._replacing[held.id] = bound_to(pin)
        return held

    def contested(self, request_id: str) -> bool:
        """True when *request_id* is a pairing and ANOTHER key's or another app's waits beside it, or it would replace
        the pinned app while that app's own pairing waits or is done (no key in force vouched for it). WHY none is
        confirmed then: one password prompt can not tell the person's app from a program's key held next to it
        (review of FIX-0853); the person closes the app they do not know and the other's request expires."""
        with self._locked():
            held = self._held.get(str(request_id))
            if held is None or held.route != PAIRING_ROUTE:
                return False
            pinned = self._replacing.get(held.id)
            if pinned is not None and (self._paired_as == pinned or any(
                    other.route == PAIRING_ROUTE and other.meaning == pinned for other in self._held.values())):
                return True
            return any(other.route == PAIRING_ROUTE and (other.body_sha256, other.meaning) != (held.body_sha256, held.meaning)
                       for other in self._held.values())

    # ------------------------------------------------------------------ requests

    def hold(self, route: str, body: bytes, reasons: list[str], meaning: str = "") -> Held:
        """Hold the change. The same route, body and *meaning* (:func:`meaning_of`) already waiting is the
        same request; a body that means something else now is a request of its own."""
        digest = body_digest(body)
        with self._locked():
            for held in self._held.values():
                if held.route == route and held.body_sha256 == digest and held.approved_at is None and held.meaning == meaning:
                    return held
            held = Held(secrets.token_hex(12), route, digest, tuple(reasons), self._clock(), kind=kind_of(reasons), meaning=meaning)
            self._held[held.id] = held
            while len(self._held) > MAX_HELD:
                _, dropped = self._held.popitem(last=False)
                if dropped.approved_at is None:   # an approved one was told approved: only an unanswered one is closed here
                    self._closed.append((dropped, "dropped"))
        _announce("approval.waiting", held)   # WHY after the lock: told only once the change is held (after-commit)
        return held

    def waiting(self) -> list[Held]:
        """The requests still waiting for an answer, oldest first."""
        with self._locked():
            return [held for held in self._held.values() if held.approved_at is None]

    def state(self, request_id: str) -> str:
        """Where *request_id* is: :data:`WAITING` for the person, :data:`APPROVED` (send the same
        change again to apply it, within :data:`USE_WINDOW_SECONDS`) or :data:`GONE` (refused,
        expired, already used or never held). A page that held a change polls this and sends it
        again once approved, so the person does not have to press twice (owner decision 7)."""
        with self._locked():
            held = self._held.get(str(request_id))
            if held is None:
                return GONE
            return APPROVED if held.approved_at is not None else WAITING

    def answer(self, request_id: str, approve: bool, proof: str, *, caller: Caller) -> bool:
        """The person's answer, as signed by the app. False for an unknown, expired or
        already-answered request, an unpaired store, or a proof that does not match — and, where apps
        are pinned, for an answer from any program but the pinned one (raised through ``companion.alarm``)."""
        if caller.enforced and caller.holds is not True:
            if not caller.outdated:   # an older build of the person's own app is told to update, never raised
                self.companion.alarm(caller.program, "an answer from a program that is not the pinned companion app")
            return False
        with self._locked():
            held = self._held.get(str(request_id))
            if held is None or held.approved_at is not None or self._key is None:
                return False
            expected = sign(self._key, answer_message("approve" if approve else "deny", held))
            if not same_secret(str(proof), expected):
                return False
            if approve:
                held.approved_at = self._clock()
            else:
                del self._held[held.id]
                self._denied[held.id] = None
                while len(self._denied) > MAX_HELD:
                    self._denied.popitem(last=False)
        _announce("approval.done", held, "approved" if approve else "denied")
        return True

    def get(self, request_id: str) -> Optional[Held]:
        """The change *request_id* while it is held (waiting or approved), else None."""
        with self._locked():
            return self._held.get(str(request_id))

    def denied(self, request_id: str) -> bool:
        """True when the person refused *request_id* (the newest :data:`MAX_HELD` refusals are remembered), so a
        caller can tell "they said no" from "it expired" — both are :data:`GONE` to :meth:`state`."""
        with self._lock:
            return str(request_id) in self._denied

    def approve_confirmed(self, request_id: str) -> bool:
        """Approve *request_id* after the system's password prompt was passed (:mod:`.system_prompt`;
        claim the prompt first with :meth:`mark_prompted`). False for an unknown, expired or
        already-approved request."""
        if self.contested(request_id):
            return False
        with self._locked():
            held = self._held.get(str(request_id))
            if held is None or held.approved_at is not None:
                return False
            held.approved_at = self._clock()
        _announce("approval.done", held, "approved")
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
        with self._locked():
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
        with self._locked():
            if str(request_id) not in self._held or str(request_id) in self._prompted:
                return False
            self._prompted.add(str(request_id))
            return True

    def release_prompt(self, request_id: str) -> None:
        """Give back *request_id*'s claim when its system prompt could not be shown (BB-025): no
        attempt was made, so the terminal (or a later prompt) may still confirm it."""
        with self._lock:
            self._prompted.discard(str(request_id))

    def consume(self, route: str, body: bytes, meaning: str = "") -> bool:
        """True ONCE for an approved request with this route, exact body and *meaning* (then it is
        gone): an approval covers the whole change as it was judged when the person was asked."""
        with self._locked():
            return self._take_approved(route, body, meaning)

    def _approved(self, route: str, body: bytes, meaning: Optional[str] = "") -> Optional[Held]:
        """The approved request for *route* + *body* + *meaning* (None: any) waiting to be used, or None (hold the lock)."""
        digest = body_digest(body)
        return next((held for held in self._held.values() if held.approved_at is not None and held.route == route
                     and held.body_sha256 == digest and meaning in (None, held.meaning)), None)

    def _take_approved(self, route: str, body: bytes, meaning: str = "") -> bool:
        """Remove and report the approved request for *route* + *body* (hold the lock)."""
        held = self._approved(route, body, meaning)
        if held is not None:
            del self._held[held.id]
        return held is not None

    @contextmanager
    def _locked(self) -> Iterator[None]:
        """The store's lock, held with every change past its time gone first (:meth:`_expire`). WHY the events after
        the lock: each change closed with nobody's answer inside it (expired, or dropped past :data:`MAX_HELD`) is told
        (``approval.done`` with that outcome) once it is gone, so a program waiting on events hears it closed."""
        closed: list[tuple[Held, str]] = []
        try:
            with self._lock:
                self._expire()
                try:
                    yield
                finally:
                    closed, self._closed = self._closed, []
        finally:
            for held, outcome in closed:
                _announce("approval.done", held, outcome)

    def _expire(self) -> None:
        now = self._clock()
        for held in list(self._held.values()):
            limit = held.approved_at + USE_WINDOW_SECONDS if held.approved_at is not None else held.created + APPROVAL_TTL_SECONDS
            if now > limit:
                del self._held[held.id]
                if held.approved_at is None:   # an approved one past its use window was told approved already
                    self._closed.append((held, "expired"))
        self._prompted &= set(self._held)
        self._replacing = {held_id: pinned for held_id, pinned in self._replacing.items() if held_id in self._held}
        self._terminal_claims &= set(self._held)
