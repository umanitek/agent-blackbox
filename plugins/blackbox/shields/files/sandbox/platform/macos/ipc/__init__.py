"""Inter-process channels the macOS agent sandbox closes (entry).

- :mod:`.posix`: named POSIX shared memory and semaphores (DOM-007 N1.15).

Usage::

    from .ipc import posix_ipc_lines
"""

from __future__ import annotations

from .posix import AGENT_IPC_PREFIXES, QUIET_SEGMENTS, SYSTEM_READ_ONLY, posix_ipc_lines

__all__ = ["AGENT_IPC_PREFIXES", "QUIET_SEGMENTS", "SYSTEM_READ_ONLY", "posix_ipc_lines"]
