"""Blackbox's own long-running processes kept out of reach of other programs of the same user
(the inventory L-S-52, L-S-51): an agent that runs OUTSIDE the sandbox (hooks only) runs as the
person, and where the kernel lets one process of a user read another's memory (Linux with
``kernel.yama.ptrace_scope=0``, Debian's and Fedora's default) it could attach to the dashboard
and read its change token out of memory, or make it dump core and read the dump.

:func:`make_private` asks this OS to refuse that for THIS process: on Linux the process is made
non-dumpable (``prctl(PR_SET_DUMPABLE, 0)``): no ptrace attach and no ``/proc/<pid>/mem`` read by
an unprivileged process of the same user, and no core dump. It answers what happened, never
silently nothing (LES-160): ``"private"``, or ``"not-supported: …"`` / ``"failed: …"``.

Pattern: **Strategy** (one module per OS in ``platform/``) behind this **Facade**.

Usage::

    said = process_guard.make_private()    # at the dashboard's start; log it when not "private"
"""

from __future__ import annotations

from .platform import make_private

PRIVATE = "private"

__all__ = ["PRIVATE", "make_private"]
