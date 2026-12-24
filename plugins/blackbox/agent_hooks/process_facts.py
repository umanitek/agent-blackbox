"""What a running process IS: its program, who signed it (verified) and whether it runs sandboxed
(KI-588 f) — read from the program and the kernel, never from what the process says of itself.

* *path*: the kernel's executable for the pid (``observe.platform.process_path``);
* *signer*: ``kernel.code_signing.describe`` — ``codesign`` held to what it claims (intact, chain
  to Apple, notarisation), kept per program version (path + modification time + size), so a view
  asking every second runs ``codesign`` once per program;
* *sandboxed*: the kernel's own answer for the RUNNING process (``sandbox_check``) — App Sandbox,
  Blackbox's agent sandbox or any ``sandbox-exec`` profile;
* *app_sandbox*: whether the program is signed with ``com.apple.security.app-sandbox`` — what it
  asks for, not proof that it runs so (*sandboxed* is that); kept per program version too.

Each is None / ``unknown`` when it cannot be read — never a guess. Read-only.

Usage::

    found = facts(4242)     # ProcessFacts(pid, path, signer, sandboxed, app_sandbox)
    asdict(found)
"""

from __future__ import annotations

import os
import plistlib
from xml.parsers.expat import ExpatError
import threading
from dataclasses import dataclass, field
from typing import Optional

from ..kernel import code_signing
from .observe import platform

APP_SANDBOX = "com.apple.security.app-sandbox"
MAX_CACHED = 2000

_lock = threading.Lock()
_entitled: dict[tuple[str, float, int], Optional[bool]] = {}


@dataclass(frozen=True)
class ProcessFacts:
    """One process: *path* ("" when gone or not readable — *found* False), its verified *signer*
    (``code_signing.Signer``), *sandboxed* (the kernel runs it in a sandbox; None: could not ask)
    and *app_sandbox* (its program asks for App Sandbox; None: could not read its entitlements)."""

    pid: int
    path: str
    found: bool
    signer: code_signing.Signer = field(default_factory=lambda: code_signing.Signer(kind="unknown"))
    sandboxed: Optional[bool] = None
    app_sandbox: Optional[bool] = None


def _app_sandbox(path: str) -> Optional[bool]:
    """Whether *path* is signed with the App Sandbox entitlement, kept per program version."""
    try:
        status = os.stat(path)
    except OSError:
        return None
    key = (path, status.st_mtime, status.st_size)
    with _lock:
        if key in _entitled:
            return _entitled[key]
    text = code_signing.entitlements(path)
    if text is None:
        return None   # not kept: a timeout is asked again next time
    try:
        declared = plistlib.loads(text.encode("utf-8")) if text.strip() else {}
    except (ValueError, plistlib.InvalidFileException, ExpatError):   # not a plist: could not read, never an error
        declared = None
    found = (declared.get(APP_SANDBOX) is True) if isinstance(declared, dict) else None
    with _lock:
        if len(_entitled) >= MAX_CACHED:
            _entitled.pop(next(iter(_entitled)))
        _entitled[key] = found
    return found


def facts(pid: int) -> ProcessFacts:
    """Everything above for *pid* (a gone process: *path* "" and the rest unknown)."""
    path = platform.process_path(pid)
    if not path:
        return ProcessFacts(pid=pid, path="", found=False)
    return ProcessFacts(pid=pid, path=path, found=True, signer=code_signing.describe(path),
                        sandboxed=platform.process_sandboxed(pid), app_sandbox=_app_sandbox(path))


def started(pid: int) -> Optional[int]:
    """When *pid* started, in the units this OS's hook runner compares (``protect.identity``): clock ticks since boot
    on Linux, seconds since the epoch on macOS; None where it can not be read."""
    return platform.process_started(pid)


#: The most words of a process's arguments :func:`arguments` answers, and the most characters of each.
MAX_ARGUMENT_WORDS, MAX_ARGUMENT_CHARS = 64, 1024


def arguments(pid: int) -> list[str]:
    """The words *pid* was started with, as the kernel keeps them, bounded (at most :data:`MAX_ARGUMENT_WORDS` words of
    :data:`MAX_ARGUMENT_CHARS`, then a "…(+N more)" word); ``[]`` when they can not be read: what an audit row names a
    reader by (DEC-290: which run of a program read the conversation)."""
    try:
        words = [str(word) for word in platform.process_argv(pid)] if pid > 0 else []
    except Exception:   # health: allow BLE001 -- unread arguments are named as unread by the caller
        return []
    kept = [word[:MAX_ARGUMENT_CHARS] for word in words[:MAX_ARGUMENT_WORDS]]
    return kept + ([f"…(+{len(words) - MAX_ARGUMENT_WORDS} more)"] if len(words) > MAX_ARGUMENT_WORDS else [])


def forget() -> None:
    """Drops the kept entitlement answers (tests)."""
    with _lock:
        _entitled.clear()


__all__ = ["APP_SANDBOX", "MAX_ARGUMENT_CHARS", "MAX_ARGUMENT_WORDS", "ProcessFacts", "arguments", "facts", "forget", "started"]
