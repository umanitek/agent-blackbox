"""The listener proof's OS code (``blackbox.listener``): who listens on a port and when it started, one module per OS
(``linux``, ``macos``), as the TypeScript client's ``src/platform/``. Use it through :func:`blackbox.prove_listener`.

Usage::

    from .platform import for_platform
    linux = for_platform("linux")      # the module, imported now; None for an OS with none (Windows)

WHY one place that names the module and imports it when asked, never ``from .platform import linux, macos``: an
install copies only its own OS's files (the plugin's ``kernel.os_layout``: a ``platform`` folder keeps this machine's
entries), so a load-time import of another OS's module breaks the whole client on every install.
Pattern: **Strategy** (one module per OS), chosen here.
"""

from __future__ import annotations

import importlib
from types import ModuleType
from typing import Optional

#: ``sys.platform`` prefix → that OS's module here (the names the plugin's ``kernel.os_layout`` keeps for that OS).
MODULES = {"darwin": "macos", "linux": "linux"}


def for_platform(sys_platform: str) -> Optional[ModuleType]:
    """The OS code for *sys_platform* (a ``sys.platform`` value), imported on first use; None when it has none."""
    name = next((module for prefix, module in MODULES.items() if sys_platform.startswith(prefix)), None)
    return None if name is None else importlib.import_module(f"{__name__}.{name}")


__all__ = ["MODULES", "for_platform"]
