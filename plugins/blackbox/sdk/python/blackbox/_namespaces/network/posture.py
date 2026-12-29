"""Posture, a subject of Network Shield (``bb.shields.network.posture``): how well this machine is set up, what it
exposes, and the tamper guard.

Usage::

    bb.shields.network.posture.get().score
    bb.shields.network.posture.fix("firewall")                         # a one-click fix, at once
    bb.shields.network.posture.exposure().listening                    # what listens for connections

Every call is the owner's. Undoing a wanted fix and switching the tamper guard off wait for the person.
"""

from __future__ import annotations


from ... import models
from ...namespaces import Change, _Namespace, _op
from ..arguments import switch


class NetworkPosture(_Namespace):
    """Posture: how well this machine is set up, what it exposes, and the tamper guard."""

    def get(self) -> models.PostureView:
        """How well this machine is set up: the score, each check and the fixes wanted and applied."""
        return self._get(_op("shields.network.posture"), models.PostureView)

    def fix(self, fix: str, *, apply: bool = True) -> Change[models.PostureFixes]:
        """Ask for a one-click fix (at once) or its undo (undoing a wanted fix waits for the person)."""
        return self._change(_op("shields.network.posture_fix"), {"fix": fix, "apply": apply}, models.PostureFixes)

    def refresh(self) -> Change[models.PostureRefreshRequested]:
        """Ask the system protection helper for a fresh posture look (at once)."""
        return self._change(_op("shields.network.posture_refresh"), {}, models.PostureRefreshRequested)

    def exposure(self) -> models.ExposureView:
        """What is exposed on this machine: what listens for connections, what starts by itself, the tamper look."""
        return self._get(_op("shields.network.exposure"), models.ExposureView)

    def set_tamper_guard(self, *, on: bool) -> Change[models.TamperGuardState]:
        """Switch the tamper guard on (at once) or off (while it is on, that waits for the person)."""
        return self._change(_op("shields.network.tamper_guard"), {"on": switch("on", on)}, models.TamperGuardState)


__all__ = ["NetworkPosture"]
