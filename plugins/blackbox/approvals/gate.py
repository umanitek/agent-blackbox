"""``Gate``: what a caller outside the approvals package may do with the held changes (engine SDK I1: approvals) — list
the waiting ones, read one, and confirm one from the terminal in ``blackbox approve``'s two steps.

The two steps are a security decision this package owns: the person confirms from their own terminal, and the proof is
the challenge written by root into the root-held folder (``terminal.ROOT_FOLDER``, never a folder a caller names), so
an owner key alone can not confirm (security review of the SDK's approve, 8f8934fbd0). A caller gets the folder to
write into from :meth:`Gate.challenge` and never builds the proof check itself.

Pattern: **Facade** over the store (``Approvals``) and the terminal proof (``terminal``).

Usage::

    approvals.GATE.waiting()                  # tuple[Held, ...]
    approvals.GATE.get(request_id)            # Held | None;   .denied(request_id) -> bool
    step = approvals.GATE.challenge(request_id)   # Challenge(nonce, folder), or NotConfirmable
    approvals.GATE.confirm(request_id)        # True once root wrote the challenge's proof
    approvals.GATE.answer(request_id, True, proof, caller)   # the app's signed answer (caller: its checked process)
    approvals.GATE.pairing()                  # Pairing(paired, confirm_here, confirm_in_terminal)
    paired, held = approvals.GATE.pair(key_hex, proof, caller)   # (True, None) | (False, Held) | (False, None)

The pairing decision is ONE method for the old companion route and v1 alike, so the two can not judge a key or an app
differently.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Optional

from . import system_prompt, terminal
from .companion import Caller
from .held import Held
from .store import Approvals


@dataclass(frozen=True)
class Pairing:
    """Whether a companion app's key is *paired*, and where the person can confirm a held change: in the system's own
    dialog (*confirm_here*) or with ``blackbox approve`` in a terminal (*confirm_in_terminal*)."""

    paired: bool
    confirm_here: bool
    confirm_in_terminal: bool


class NotConfirmable(Exception):
    """The held change can not be confirmed from the terminal now (the words say why)."""


@dataclass(frozen=True)
class Challenge:
    """``blackbox approve``'s first step: the *nonce* root writes, and the root-held *folder* it writes it into."""

    nonce: str
    folder: str


class Gate:
    """The held changes, as callers outside the package use them (module doc). *store* gives the one store at the
    moment of each call (the dashboard run's ``approvals.STORE``)."""

    def __init__(self, store: Callable[[], Approvals]) -> None:
        self._store = store

    def waiting(self) -> tuple[Held, ...]:
        return tuple(self._store().waiting())

    def get(self, request_id: str) -> Optional[Held]:
        return self._store().get(request_id)

    def denied(self, request_id: str) -> bool:
        return self._store().denied(request_id)

    def challenge(self, request_id: str) -> Challenge:
        """Claim *request_id*'s one terminal prompt. Raises :class:`NotConfirmable` when two apps contest a pairing,
        or there is nothing to confirm (unknown, expired or already asked)."""
        store = self._store()
        if store.contested(request_id):
            raise NotConfirmable("two different apps ask to pair: neither can be confirmed")
        nonce = store.challenge(request_id)
        if nonce is None:
            raise NotConfirmable("nothing to confirm (unknown, expired or already asked)")
        return Challenge(nonce=nonce, folder=str(terminal.ROOT_FOLDER))

    def answer(self, request_id: str, approve: bool, proof: str, caller: Caller) -> bool:
        """A companion app's signed answer to *request_id* from *caller*, its process as the pairing route checks it
        (``CompanionPin.caller``): checked against the pinned app where apps are pinned (``Approvals.answer``)."""
        return self._store().answer(request_id, approve, proof, caller=caller)

    def pairing(self) -> Pairing:
        return Pairing(paired=self._store().paired(), confirm_here=system_prompt.available(),
                       confirm_in_terminal=terminal.needed())

    def pair(self, key_hex: str, proof: str, caller: Caller) -> tuple[bool, Optional[Held]]:
        """Pair *key_hex* from *caller* (its process as ``CompanionPin.caller`` checked it): ``(True, None)`` paired now
        (the key in force proved it, or the person confirmed it, or it is the pinned app's fresh key); ``(False, held)``
        held for the person (a first key, a fresh one, a re-signed app's: ``Approvals.hold_pair``); ``(False, None)``
        refused (not a key, a proof that does not fit, a caller that is no program at all)."""
        store = self._store()
        if store.pair(key_hex, proof, caller=caller):
            return True, None
        return False, store.hold_pair(key_hex, proof, caller=caller)

    def confirm(self, request_id: str) -> bool:
        """Approve *request_id* only when root wrote its challenge into the root-held folder (``terminal.proved``)."""
        folder = terminal.ROOT_FOLDER
        return self._store().confirm_from_terminal(request_id, lambda rid, nonce: terminal.proved(folder, rid, nonce))


__all__ = ["Challenge", "Gate", "NotConfirmable", "Pairing"]
