"""Network Shield's namespace of a client (``bb.shields.network``): the Network Shield page's reads and writes (engine
SDK A4), split out of ``namespaces`` by the size alarm.

Usage::

    bb.shields.network.traffic().apps          # which programs talk to the internet now
    bb.shields.network.ssh().keys              # the keys that can log in, and which are approved
    change = bb.shields.network.unblock("203.0.113.9")
    if not change.applied:
        change = change.wait(timeout=120)      # unblocking waits for the person

Every call is the owner's. What turns protection down — approving a key, lowering SSH access, lifting a freeze,
accepting a list's new size, unlocking remote access, switching the automatic block off, unblocking an address — waits
for the person (``Change.wait``); the rest apply at once. ``freeze_machine`` freezes at the trusted level only, which
the person can lift themselves (a full freeze, which only the organisation can lift, is never a client's).
"""

from __future__ import annotations

from typing import Optional, Sequence

from .. import models
from ..namespaces import Change, Page, _Namespace, _op


class NetworkShield(_Namespace):
    """Network Shield: the machine, its internet traffic, SSH access and the freeze, the public lists, remote access."""

    def system(self) -> models.SystemStatus:
        return self._get(_op("shields.network.system"), models.SystemStatus)

    def traffic(self) -> models.NetworkTraffic:
        return self._get(_op("shields.network.traffic"), models.NetworkTraffic)

    def ssh(self) -> models.SshAccessStatus:
        return self._get(_op("shields.network.ssh"), models.SshAccessStatus)

    def freeze(self) -> models.FreezeStatus:
        return self._get(_op("shields.network.freeze"), models.FreezeStatus)

    def lists(self) -> Page[models.PublicList]:
        return self._list(_op("shields.network.lists"), models.PublicList)

    def overview(self) -> models.NetworkOverview:
        """The page's top: the protections in force, the helper's report, the threat graph, the busiest refused names
        and the shield's alerts."""
        return self._get(_op("shields.network.overview"), models.NetworkOverview)

    def address(self, ip: str) -> models.AddressInfo:
        """What this machine knows of *ip*: the name DNS Shield saw it looked up as, and when; country and network are
        "unknown" (Blackbox never asks an outside service)."""
        return self._get(_op("shields.network.address"), models.AddressInfo, ip=ip)

    def blocks(self, *, limit: int = 100) -> Page[models.BlockedName]:
        """The latest names the helper refused, newest first (at most *limit*, 300 at most)."""
        return self._list(_op("shields.network.blocks"), models.BlockedName, limit=limit)

    def exposure(self) -> models.ExposureView:
        """What is exposed on this machine: what listens for connections, what starts by itself, the tamper look."""
        return self._get(_op("shields.network.exposure"), models.ExposureView)

    def posture(self) -> models.PostureView:
        """How well this machine is set up: the score, each check and the fixes wanted and applied."""
        return self._get(_op("shields.network.posture"), models.PostureView)

    def posture_fix(self, fix: str, *, apply: bool = True) -> Change[models.PostureFixes]:
        """Ask for a one-click fix (at once) or its undo (undoing a wanted fix waits for the person)."""
        return self._change(_op("shields.network.posture_fix"), {"fix": fix, "apply": apply}, models.PostureFixes)

    def posture_refresh(self) -> Change[models.PostureRefreshRequested]:
        """Ask the system protection helper for a fresh posture look (at once)."""
        return self._change(_op("shields.network.posture_refresh"), {}, models.PostureRefreshRequested)

    def tamper_guard(self, *, on: bool) -> Change[models.TamperGuardState]:
        """Switch the tamper guard on (at once) or off (while it is on, that waits for the person)."""
        return self._change(_op("shields.network.tamper_guard"), {"on": on}, models.TamperGuardState)

    def remote(self) -> models.RemoteAccess:
        return self._get(_op("shields.network.remote"), models.RemoteAccess)

    def ssh_settings(self, *, level: Optional[str] = None,
                     remove_unreadable: Sequence[str] = ()) -> Change[models.SshAccessStatus]:
        """Set SSH access's *level* (lowering it waits for the person) and/or remove stored approvals not in force."""
        body: dict = {"remove_unreadable": list(remove_unreadable)}
        if level is not None:
            body["level"] = level
        return self._change(_op("shields.network.ssh_settings"), body, models.SshAccessStatus)

    def approve_key(self, fingerprint: str, *, users: Sequence[str] = (), label: str = "") -> Change[models.SshAccessStatus]:
        """Let the key with this SHA256 fingerprint log in as *users*, under *label* ("" names it by the key's comment);
        that waits for the person."""
        body = {"fingerprint": fingerprint, "users": list(users), **({"label": label} if label else {})}
        return self._change(_op("shields.network.approve_key"), body, models.SshAccessStatus)

    def unapprove_key(self, fingerprint: str) -> Change[models.SshAccessStatus]:
        return self._change(_op("shields.network.unapprove_key"), {"fingerprint": fingerprint}, models.SshAccessStatus)

    def remove_key(self, user: str, fingerprint: str) -> Change[models.SshKeyRemovalRequested]:
        """Remove a key from *user*'s authorized-keys file (the system protection helper does it)."""
        return self._change(_op("shields.network.remove_key"), {"user": user, "fingerprint": fingerprint},
                            models.SshKeyRemovalRequested)

    def freeze_machine(self, *, reason: str = "", auto_release_seconds: int = 0) -> Change[models.FreezeStatus]:
        """Freeze this machine now (at once): only approved SSH keys and the organisation's addresses stay reachable.
        *reason* is shown with the freeze; *auto_release_seconds* lifts it by itself after that long (0 never)."""
        return self._change(_op("shields.network.freeze_machine"), {"reason": reason, "auto_release_seconds": auto_release_seconds},
                            models.FreezeStatus)

    def unfreeze(self, *, release_code: Optional[str] = None) -> Change[models.FreezeStatus]:
        """Lift the freeze: with the organisation's *release_code*, or the person's own yes (that waits for them)."""
        body = {"by": "code", "release_code": release_code} if release_code else {"by": "local"}
        return self._change(_op("shields.network.unfreeze"), body, models.FreezeStatus)

    def unfreeze_signed(self, signature_hex: str, *, command_id: str = "", expires_at: int = 0,
                        machine_id: str = "") -> Change[models.FreezeStatus]:
        """Lift the freeze with the organisation's signed release: its ed25519 *signature_hex* and the *command_id*,
        *expires_at* and *machine_id* it is bound to (that waits for the person)."""
        body = {"by": "organisation", "signature_hex": signature_hex, "command_id": command_id,
                "expires_at": expires_at, "machine_id": machine_id}
        return self._change(_op("shields.network.unfreeze"), body, models.FreezeStatus)

    def accept_list_size(self, list_id: str) -> Change[Page[models.PublicList]]:
        """Accept a public list's new size (that waits for the person); the change's value is every list."""
        return self._change(_op("shields.network.accept_list_size"), {"list": list_id}, models.PublicList, many=True)

    def remote_settings(self, *, lock: Optional[bool] = None, auto_block: Optional[bool] = None,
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
        """End a live remote session (its ``RemoteSession.id``): at once, the system protection helper ends it."""
        return self._change(_op("shields.network.end_session"), {"session_id": session_id}, models.SessionEndRequested)

    def block_address(self, ip: str, *, minutes: int = 60) -> Change[models.RemoteLock]:
        """Refuse *ip* inbound for *minutes* (5 to 10080): at once, it only protects more."""
        return self._change(_op("shields.network.block_address"), {"ip": ip, "minutes": minutes}, models.RemoteLock)

    def unblock(self, ip: str) -> Change[models.RemoteLock]:
        """Unblock an address the automatic block blocked (that waits for the person)."""
        return self._change(_op("shields.network.unblock"), {"ip": ip}, models.RemoteLock)


__all__ = ["NetworkShield"]
