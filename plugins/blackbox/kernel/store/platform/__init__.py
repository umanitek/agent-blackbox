"""The operating-system seam of :mod:`kernel.store`: which user listens on a loopback port — one
module per OS (per-OS structure): ``linux.py`` (the kernel's socket table, ``/proc/net/tcp``),
``macos.py`` (``lsof``), ``unsupported.py`` elsewhere (always "could not check"). Only this
machine's module is imported or copied (``kernel.os_layout``).

WHY: a reader that cannot read the node's token cannot check the read front's challenge answer
(``endpoints.prove_front``); it checks instead that the port is held by the node's own user.

Pattern: **Strategy** (one module per OS) behind a **Facade** (this module).

Usage::

    from . import platform
    platform.listening_uid(7980)     # the uid listening on 127.0.0.1:7980, None = could not tell
"""

from __future__ import annotations

import sys

if sys.platform.startswith("linux"):
    from .linux import listening_uid
elif sys.platform == "darwin":
    from .macos import listening_uid
else:
    from .unsupported import listening_uid

__all__ = ["listening_uid"]
