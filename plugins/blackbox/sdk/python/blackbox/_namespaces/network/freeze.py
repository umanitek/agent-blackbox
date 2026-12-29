"""The freeze, a subject of Network Shield (``bb.shields.network.freeze``): whether this machine is frozen, freezing
it, and lifting the freeze.

Usage::

    bb.shields.network.freeze.get().frozen
    bb.shields.network.freeze.start(reason="investigating")           # at once, at the trusted level only
    change = bb.shields.network.freeze.lift()                          # the person's own yes: it waits for them

Every call is the owner's. ``start`` freezes at the trusted level only, which the person can lift themselves (a full
freeze, which only the organisation can lift, is never a client's). Lifting waits for the person.
"""

from __future__ import annotations

from typing import Optional

from ... import models
from ...namespaces import Change, _Namespace, _op


class NetworkFreeze(_Namespace):
    """The freeze: whether this machine is frozen, freezing it, and lifting the freeze."""

    def get(self) -> models.FreezeStatus:
        return self._get(_op("shields.network.freeze"), models.FreezeStatus)

    def start(self, *, reason: str = "", auto_release_seconds: int = 0) -> Change[models.FreezeStatus]:
        """Freeze this machine now (at once): only approved SSH keys and the organisation's addresses stay reachable.
        *reason* is shown with the freeze; *auto_release_seconds* lifts it by itself after that long (0 never).
        ``applied`` means the freeze was asked: the answer's ``agents_paused`` and ``network`` say what it does now
        (a Mac can not close its network yet: ``not_supported``)."""
        return self._change(_op("shields.network.freeze_machine"), {"reason": reason, "auto_release_seconds": auto_release_seconds},
                            models.FreezeStatus)

    def lift(self, *, release_code: Optional[str] = None) -> Change[models.FreezeStatus]:
        """Lift the freeze: with the organisation's *release_code*, or the person's own yes (that waits for them).
        While the system protection helper holds the freeze the answer is still ``frozen``: read :meth:`get` until it is not."""
        body = {"by": "code", "release_code": release_code} if release_code else {"by": "local"}
        return self._change(_op("shields.network.unfreeze"), body, models.FreezeStatus)

    def lift_signed(self, signature_hex: str, *, command_id: str = "", expires_at: int = 0,
                        machine_id: str = "") -> Change[models.FreezeStatus]:
        """Lift the freeze with the organisation's signed release: its ed25519 *signature_hex* and the *command_id*,
        *expires_at* and *machine_id* it is bound to (that waits for the person)."""
        body = {"by": "organisation", "signature_hex": signature_hex, "command_id": command_id,
                "expires_at": expires_at, "machine_id": machine_id}
        return self._change(_op("shields.network.unfreeze"), body, models.FreezeStatus)


__all__ = ["NetworkFreeze"]
