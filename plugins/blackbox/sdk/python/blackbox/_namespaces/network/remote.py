"""Remote access, a subject of Network Shield (``bb.shields.network.remote``): who is logged in, the lock and the
automatic block.

Usage::

    bb.shields.network.remote.get().sessions
    bb.shields.network.remote.block("203.0.113.9", minutes=60)         # at once: it only protects more
    change = bb.shields.network.remote.unblock("203.0.113.9")          # waits for the person

Every call is the owner's. Unlocking, switching the automatic block off, a looser rule and unblocking wait for the
person (``Change.wait``).
"""

from __future__ import annotations

from typing import Optional

from ... import models
from ...namespaces import Change, _Namespace, _op


class NetworkRemote(_Namespace):
    """Remote access: who is logged in, the lock and the automatic block."""

    def get(self) -> models.RemoteAccess:
        return self._get(_op("shields.network.remote"), models.RemoteAccess)

    def set(self, *, lock: Optional[bool] = None, auto_block: Optional[bool] = None,
                        failures: Optional[int] = None, window_minutes: Optional[int] = None,
                        block_minutes: Optional[int] = None) -> Change[models.RemoteLock]:
        """Lock or unlock remote access, switch the automatic block on or off, and/or set its rules: *failures* failed
        logins within *window_minutes* block an address for *block_minutes*. Unlocking, off and a looser rule wait for
        the person."""
        body = {name: value for name, value in (("lock", lock), ("brute_force_enabled", auto_block),
                                                ("brute_force_failures", failures),
                                                ("brute_force_window_minutes", window_minutes),
                                                ("brute_force_block_minutes", block_minutes)) if value is not None}
        return self._change(_op("shields.network.remote_settings"), body, models.RemoteLock)

    def end_session(self, session_id: str) -> Change[models.SessionEndRequested]:
        """End a live remote session (its ``RemoteSession.id``): at once, the system protection helper ends it.
        Refused on Linux, where it ends none yet: :meth:`block` its address instead."""
        return self._change(_op("shields.network.end_session"), {"session_id": session_id}, models.SessionEndRequested)

    def block(self, ip: str, *, minutes: int = 60) -> Change[models.RemoteLock]:
        """Refuse *ip* inbound for *minutes* (5 to 10080): at once, it only protects more."""
        return self._change(_op("shields.network.block_address"), {"ip": ip, "minutes": minutes}, models.RemoteLock)

    def unblock(self, ip: str) -> Change[models.RemoteLock]:
        """Unblock an address the automatic block blocked (that waits for the person)."""
        return self._change(_op("shields.network.unblock"), {"ip": ip}, models.RemoteLock)


__all__ = ["NetworkRemote"]
