"""The operating-system seam of :mod:`kernel.admin_prompt`: one module per OS (per-OS structure) — ``macos.py``
(``osascript``'s ``do shell script … with administrator privileges``), ``linux.py`` (the system's ``pkexec``). Another
OS has neither: :data:`HERE` is None. Only this machine's module is imported or copied (``kernel.os_layout``).

Pattern: **Strategy** (one module per OS) behind a **Facade** (``kernel.admin_prompt``).
"""

from __future__ import annotations

import sys
from types import ModuleType
from typing import Optional

HERE: Optional[ModuleType]
if sys.platform == "darwin":
    from . import macos as HERE
elif sys.platform.startswith("linux"):
    from . import linux as HERE
else:
    HERE = None

__all__ = ["HERE"]
