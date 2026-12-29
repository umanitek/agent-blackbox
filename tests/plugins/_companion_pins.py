"""A stand-in for the companion app's signature check, and a first pairing as the person confirms it.

Shared by the pin's tests (``test_blackbox_approvals_companion_pin.py``) and the fresh-key ones
(``test_blackbox_approvals_fresh_key.py``): the real pin file in a temp home, each program's signature read from
:data:`PROGRAMS`, every alarm and every notice kept.
"""

from __future__ import annotations

from typing import Optional

from plugins.blackbox.approvals.companion import Caller, CompanionPin
from plugins.blackbox.approvals.store import Approvals
from plugins.blackbox.kernel.code_signing.pinned import PinnedApp

APP = "/Applications/Companion.app"
OTHER = "/tmp/not-the-app"
RESIGNED = "/Applications/Companion-resigned.app"
COMPANION = PinnedApp("com.example.companion", "a" * 64, "b" * 40)
#: The same app signed with a new key: same identifier, another certificate.
NEW_CERTIFICATE = PinnedApp("com.example.companion", "c" * 64, "d" * 40)
PROGRAMS = {APP: COMPANION, RESIGNED: NEW_CERTIFICATE, OTHER: PinnedApp("org.example.other", "e" * 64, "f" * 40)}
FIRST_KEY, SECOND_KEY, PROGRAMS_KEY = bytes([1] * 32), bytes([2] * 32), bytes([7] * 32)


class StandIn(CompanionPin):
    """The real pin file in *home*; each program's signature read from :data:`PROGRAMS` (``unreadable``: none can
    be checked), and every alarm kept."""

    def __init__(self, home, unreadable: bool = False) -> None:
        super().__init__(home=lambda: home)
        self.unreadable, self.alarms = unreadable, []
        self.alarm = lambda program, why: self.alarms.append((program, why))

    def caller(self, program: Optional[str], *_running) -> Caller:
        if not program:
            return Caller("", enforced=True)
        saved, identity = self.saved(), None if self.unreadable else PROGRAMS.get(program)
        holds = None if self.unreadable or saved is None else identity == saved
        return Caller(program, True, identity, holds)


def first_pairing(store: Approvals, key: bytes, program: str) -> bool:
    """The app's first pairing: held, confirmed by the person (their password, or ``blackbox approve``), sent again."""
    held = store.hold_pair(key.hex(), caller=store.companion.caller(program))
    assert held is not None and store.approve_confirmed(held.id)
    return store.pair(key.hex(), caller=store.companion.caller(program))


def paired_store(pins: StandIn) -> Approvals:
    store = Approvals(companion=pins)
    assert first_pairing(store, FIRST_KEY, APP)
    return store
