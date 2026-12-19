"""The operating-system seam of :mod:`kernel.process_guard`: ``linux.py`` makes the process
non-dumpable; every other OS answers "not-supported" (``unsupported.py``) until it has its own
module. Only this machine's module is imported (``kernel.os_layout``)."""

from __future__ import annotations

import sys

if sys.platform.startswith("linux"):
    from .linux import make_private
else:
    from .unsupported import make_private

__all__ = ["make_private"]
