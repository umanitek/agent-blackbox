"""Named POSIX shared memory and semaphores: a sandboxed agent reaches only the families its own tools make
(DOM-007 N1.15; LOOP-007 cycle 6; the red test cd714d0271; the macOS twin of Linux's own IPC namespace).

The agent attack: the person's programs share memory and semaphores by NAME (``shm_open``, ``sem_open``).
The agent profile started ``(allow default)`` with no IPC rule, so an agent could read or rewrite what they
share, or hold their semaphores. Seatbelt has no IPC namespace and can not tell who made a segment, and the
names are chosen by libraries, not by Blackbox, so a per-agent prefix can not be imposed. What it CAN do is
refuse every name but the families agents' own tools create:

- :data:`AGENT_IPC_PREFIXES`: Python's multiprocessing semaphores and locks (``/mp-``), its
  ``shared_memory`` (``/psm_``), joblib's loky (``/loky-``), and a Postgres an agent starts for its tests
  (``/PostgreSQL.``);
- :data:`SYSTEM_READ_ONLY`: read-only, the system's notification state and cfprefs' segments, which GUI
  programs in the sandbox read;
- :data:`QUIET_SEGMENTS`: refused like the rest, but WITHOUT a report.

The keychain's change segment (1.9.1 everyday sandbox). Every Security-library client opens
``com.apple.AppleDatabaseChanged``, the keychain service's (securityd's) notice that a keychain changed:
``/usr/bin/security`` among them, the tool Claude Code reads its sign-in with. It asks to read, create and
WRITE it (a test Mac's trace: ``ipc-posix-shm-write-create``, then ``-write-data``), and the refusal costs
nothing: ``security find-generic-password`` answers the same with it refused (measured on the test Mac), so
the refusal was only a report, one pop-up per sign-in. It stays refused, without a report, the way the strict
profile refuses the Mach services nearly every program asks for (``strict.QUIET_MACH``). WHY not open it: the
client needs write access, and a writable segment would let an agent post false keychain-change notices into
every Security-library client on the Mac, root daemons included (16 KiB that each of them parses), which a
sandboxed agent must not reach. Only that exact name is quiet: a name beside it is refused with a report.
With the ``keychain`` permission BLOCKED it is refused WITH a report named ``keychain`` (BB-049): then the person's
block is what stops the agent's sign-in, and the refusal must reach them as a keychain one they can answer.

Measured on macOS 27.2.1 (real Seatbelt, 3 runs): multiprocessing Pool, ProcessPoolExecutor,
shared_memory and Lock, node worker_threads with SharedArrayBuffer, git and python all work. Refusing every
name broke multiprocessing at once (EPERM).

Residual, MEDIUM (known issue; the founder's trade-off): a program of the person's that uses one of these
families is still reachable by name, and guessing a name takes HOURS, not luck. ``/psm_`` (Python's
shared_memory) and ``/PostgreSQL.`` carry 32 random bits; an agent opens 0.5 to 1.1 million names a second
(measured on macOS 27.2.1), so all 2**32 take one to two and a half hours on one core, minutes on several.
``/mp-`` (8 characters of 36, about 2.8e12 names) takes about a month and is not practical. The alternative
is to refuse ``/psm_`` and ``/PostgreSQL.`` by default with a per-agent allow, at the cost of an agent's own
shared_memory and test Postgres.

Usage::

    posix_ipc_lines(keychain_blocked=False)   # rendered with the never-list, in every profile (allow-default and strict)
"""

from __future__ import annotations

from ..sbpl import quote, tagged

KIND = "posix-ipc"
#: The kind the keychain's change segment is refused as while the ``keychain`` permission is blocked (BB-049).
KEYCHAIN_KIND = "keychain"
#: The name families agents' own tools create; every other name is refused.
AGENT_IPC_PREFIXES = ("/mp-", "/psm_", "/loky-", "/PostgreSQL.")
#: System segments a sandboxed program may READ: (exact names, name prefixes).
SYSTEM_READ_ONLY = (("apple.shm.notification_center",), ("apple.cfprefs.",))
#: Segments refused WITHOUT a report: asked for by every program of a kind, harmless when refused (measured).
QUIET_SEGMENTS = ("com.apple.AppleDatabaseChanged",)   # the keychain service's change notice


def posix_ipc_lines(keychain_blocked: bool) -> list[str]:
    """Refuse every POSIX shared-memory segment and semaphore, then reopen the agent families (and the system's
    read-only segments for reading), then refuse :data:`QUIET_SEGMENTS` again: without a report, or named
    ``keychain`` while *keychain_blocked*. Later rules win in Seatbelt, so each line follows the one it narrows."""
    families = " ".join(f"(ipc-posix-name-prefix {quote(prefix)})" for prefix in AGENT_IPC_PREFIXES)
    names, prefixes = SYSTEM_READ_ONLY
    system = " ".join([*(f"(ipc-posix-name {quote(name)})" for name in names),
                       *(f"(ipc-posix-name-prefix {quote(prefix)})" for prefix in prefixes)])
    return [*tagged(["(deny ipc-posix-shm*)", "(deny ipc-posix-sem*)"], KIND),
            f"(allow ipc-posix-shm* ipc-posix-sem* {families})",
            f"(allow ipc-posix-shm-read* {system})",
            *_quiet_lines(keychain_blocked)]


def _quiet_lines(keychain_blocked: bool) -> list[str]:
    names = " ".join(f"(ipc-posix-name {quote(name)})" for name in QUIET_SEGMENTS)
    if keychain_blocked:
        return tagged([f"(deny ipc-posix-shm* {names})"], KEYCHAIN_KIND)
    return [f"(deny ipc-posix-shm* {names} (with no-report))"]


__all__ = ["AGENT_IPC_PREFIXES", "KEYCHAIN_KIND", "KIND", "QUIET_SEGMENTS", "SYSTEM_READ_ONLY", "posix_ipc_lines"]
