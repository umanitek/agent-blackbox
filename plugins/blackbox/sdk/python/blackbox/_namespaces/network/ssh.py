"""SSH access, a subject of Network Shield (``bb.shields.network.ssh``): its level and the keys that may log in.

Usage::

    bb.shields.network.ssh.get().keys                 # the keys that can log in, and which are approved
    change = bb.shields.network.ssh.approve(fingerprint, users=["deploy"])   # waits for the person

Every call is the owner's. Approving a key and lowering the level wait for the person (``Change.wait``).
"""

from __future__ import annotations

from typing import Optional, Sequence

from ... import models
from ...namespaces import Change, _Namespace, _op
from ..arguments import words


class NetworkSsh(_Namespace):
    """SSH access: its level and the keys that may log in."""

    def get(self) -> models.SshAccessStatus:
        return self._get(_op("shields.network.ssh"), models.SshAccessStatus)

    def set(self, *, level: Optional[str] = None,
                     remove_unreadable: Sequence[str] = ()) -> Change[models.SshAccessStatus]:
        """Set SSH access's *level* (lowering it waits for the person) and/or remove stored approvals not in force."""
        body: dict = {"remove_unreadable": words("remove_unreadable", remove_unreadable)}
        if level is not None:
            body["level"] = level
        return self._change(_op("shields.network.ssh_settings"), body, models.SshAccessStatus)

    def approve(self, fingerprint: str, *, users: Sequence[str] = (), label: str = "") -> Change[models.SshAccessStatus]:
        """Let the key with this SHA256 fingerprint log in as *users*, under *label* ("" names it by the key's comment);
        that waits for the person."""
        body = {"fingerprint": fingerprint, "users": words("users", users), **({"label": label} if label else {})}
        return self._change(_op("shields.network.approve_key"), body, models.SshAccessStatus)

    def unapprove(self, fingerprint: str) -> Change[models.SshAccessStatus]:
        return self._change(_op("shields.network.unapprove_key"), {"fingerprint": fingerprint}, models.SshAccessStatus)

    def remove(self, user: str, fingerprint: str) -> Change[models.SshKeyRemovalRequested]:
        """Remove a key from *user*'s authorized-keys file (the system protection helper does it)."""
        return self._change(_op("shields.network.remove_key"), {"user": user, "fingerprint": fingerprint},
                            models.SshKeyRemovalRequested)


__all__ = ["NetworkSsh"]
