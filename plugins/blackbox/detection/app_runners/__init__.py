"""Programs that make another app run work OUTSIDE Blackbox for an agent (entry).

- :mod:`.shortcuts`: Shortcuts and Automator (``shortcuts run``, osascript to Shortcuts Events,
  ``open shortcuts://``, ``automator``), refused for hooks-only agents.
- :mod:`.quarantine`: a downloaded file's quarantine mark taken off (``xattr -d com.apple.quarantine``, ``xattr -c``,
  ``removexattr`` in code), so Gatekeeper never checks it; refused for every agent (N11.2).
- :mod:`.backup_exclusion`: a file hidden from the person's Time Machine backups (``tmutil addexclusion``, the
  exclude attribute, the code forms), refused; ``tmutil disable`` / ``delete`` flagged.

Usage::

    from .app_runners import detect_app_runner, MATCHED
"""

from __future__ import annotations

from .backup_exclusion import detect_backup_exclusion
from .quarantine import detect_quarantine_removal
from .shortcuts import MATCHED, detect_app_runner

__all__ = ["MATCHED", "detect_app_runner", "detect_backup_exclusion", "detect_quarantine_removal"]
