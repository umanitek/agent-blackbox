"""System and app settings of security relevance an agent can change, refused in the macOS agent sandbox (DOM-007
N11). Entry of the ``settings`` sub-package. What costs normal work is in the opt-in STRICT profile only.

- :mod:`.backup`: excluding the person's files from Time Machine (N11.6).

Usage::

    from .settings import settings_lines
    settings_lines(allowances)   # rendered with the permission lines
"""

from __future__ import annotations

from ....permissions import Allowances
from ..strict import PERMISSION as STRICT
from .backup import BACKUP_EXCLUSION, backup_lines


def settings_lines(allowances: Allowances) -> list[str]:
    """The settings refusals for *allowances*: the backup ones only in the strict profile (:data:`STRICT` refused)."""
    return backup_lines() if STRICT in allowances.refused else []


__all__ = ["BACKUP_EXCLUSION", "backup_lines", "settings_lines"]
