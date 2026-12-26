"""The operating-system seam of :mod:`kernel.system_helper`: where this OS's helper lives — one
module per OS (per-OS structure): ``macos.py`` (a LaunchDaemon under ``/Library``), ``linux.py``
(a systemd unit, ``/usr/local/libexec`` and ``/var/lib/blackbox``). Another OS reads macOS's
places, which never exist there (the helper is "not installed"). Only this machine's module is
imported or copied (``kernel.os_layout``).

Pattern: **Strategy** (one module per OS) behind a **Facade** (``kernel.system_helper``).
"""

from __future__ import annotations

import sys

from types import ModuleType
from typing import Callable, Optional

if sys.platform.startswith("linux"):
    from . import linux as _HERE
    from .linux import (BINARY, HOME, INSTALL_HOW, LABEL, RECEIPT, SERVICE, SERVICE_KIND, key_folder_problem,
                        running, user_key_folder, user_key_folders)
else:
    from . import macos as _HERE
    from .macos import (BINARY, HOME, INSTALL_HOW, LABEL, RECEIPT, SERVICE, SERVICE_KIND, key_folder_problem,
                        running, user_key_folder, user_key_folders)

_HERE: ModuleType
#: ``() -> the key folder below the account's home from the password database (None: unknown)``, or None on an OS
#: whose module does not offer it yet: Set up then refuses rather than read ``$HOME`` (LES-160).
account_key_folder: Optional[Callable[[], object]] = getattr(_HERE, "account_key_folder", None)

__all__ = ["BINARY", "HOME", "INSTALL_HOW", "LABEL", "RECEIPT", "SERVICE", "SERVICE_KIND", "account_key_folder",
           "key_folder_problem", "running", "user_key_folder", "user_key_folders"]
