"""Other vendors' root helpers, refused to every macOS agent sandbox (DOM-007 N26, M-S-56). Entry of the
``vendor_daemons`` sub-package (Facade over :mod:`.launch_daemons`).

Usage::

    from .vendor_daemons import vendor_daemon_lines
    vendor_daemon_lines()   # rendered with the never-list
"""

from __future__ import annotations

from .launch_daemons import LAUNCH_DAEMONS, OWN_LABELS, vendor_daemon_lines, vendor_services

__all__ = ["LAUNCH_DAEMONS", "OWN_LABELS", "vendor_daemon_lines", "vendor_services"]
