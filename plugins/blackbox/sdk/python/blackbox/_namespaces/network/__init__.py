"""Network Shield's namespace of a client (``bb.shields.network``): the machine, its internet traffic and the public
lists at the top, and its four subjects as parts: SSH access (``.ssh``), the freeze (``.freeze``), remote access
(``.remote``) and posture (``.posture``).

Usage::

    bb.shields.network.traffic().apps              # which programs talk to the internet now
    bb.shields.network.ssh.get().keys              # the keys that can log in, and which are approved
    change = bb.shields.network.remote.unblock("203.0.113.9")
    if not change.applied:
        change = change.wait(timeout=120)          # unblocking waits for the person

Every call is the owner's. What turns protection down waits for the person (``Change.wait``); the rest apply at once.
"""

from __future__ import annotations

from ... import models
from ...namespaces import Change, Page, _Namespace, _op
from .freeze import NetworkFreeze
from .posture import NetworkPosture
from .remote import NetworkRemote
from .ssh import NetworkSsh


class NetworkShield(_Namespace):
    """Network Shield: the machine, its internet traffic and the public lists; SSH access, the freeze, remote access and
    posture are its parts."""

    def __init__(self, connection):
        super().__init__(connection)
        self.ssh = NetworkSsh(connection)
        self.freeze = NetworkFreeze(connection)
        self.remote = NetworkRemote(connection)
        self.posture = NetworkPosture(connection)

    def overview(self) -> models.NetworkOverview:
        """The page's top: the protections in force, the helper's report, the threat graph, the busiest refused names
        and the shield's alerts."""
        return self._get(_op("shields.network.overview"), models.NetworkOverview)

    def system(self) -> models.SystemStatus:
        return self._get(_op("shields.network.system"), models.SystemStatus)

    def traffic(self) -> models.NetworkTraffic:
        return self._get(_op("shields.network.traffic"), models.NetworkTraffic)

    def address(self, ip: str) -> models.AddressInfo:
        """What this machine knows of *ip*: the name DNS Shield saw it looked up as, and when; country and network are
        "unknown" (Blackbox never asks an outside service)."""
        return self._get(_op("shields.network.address"), models.AddressInfo, ip=ip)

    def blocked(self, *, limit: int = 100) -> Page[models.BlockedName]:
        """The latest names the helper refused, newest first (at most *limit*, 300 at most)."""
        return self._list(_op("shields.network.blocks"), models.BlockedName, limit=limit)

    def lists(self) -> Page[models.PublicList]:
        return self._list(_op("shields.network.lists"), models.PublicList)

    def accept_list_size(self, list_id: str) -> Change[Page[models.PublicList]]:
        """Accept a public list's new size (that waits for the person); the change's value is every list."""
        return self._change(_op("shields.network.accept_list_size"), {"list": list_id}, models.PublicList, many=True)


__all__ = ["NetworkFreeze", "NetworkPosture", "NetworkRemote", "NetworkShield", "NetworkSsh"]
