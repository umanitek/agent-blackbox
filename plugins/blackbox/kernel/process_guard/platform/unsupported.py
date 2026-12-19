"""Every OS without its own module: nothing done, and said (LES-160)."""

from __future__ import annotations

import sys


def make_private() -> str:
    return f"not-supported: no process guard for {sys.platform} yet"


__all__ = ["make_private"]
