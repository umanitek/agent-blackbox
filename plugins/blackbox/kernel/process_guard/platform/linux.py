"""Linux: this process made non-dumpable (see :mod:`kernel.process_guard`)."""

from __future__ import annotations

import ctypes
import ctypes.util

#: ``<linux/prctl.h>``.
PR_SET_DUMPABLE = 4
PR_GET_DUMPABLE = 3


def make_private() -> str:
    """``"private"`` once the kernel says this process is not dumpable; ``"failed: …"`` otherwise."""
    try:
        libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
        if libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
            return f"failed: prctl errno {ctypes.get_errno()}"
        # Proven, never assumed (LES-166): the kernel's own answer.
        return "private" if libc.prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) == 0 else "failed: still dumpable"
    except (OSError, AttributeError) as exc:
        return f"failed: {exc}"


__all__ = ["make_private"]
