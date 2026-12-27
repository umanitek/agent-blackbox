"""A thread that keeps its caller's context: the profile Hermes serves and its secret scope live in ContextVars, which a
bare ``threading.Thread`` does not carry, so a worker started without them reads the default profile.

WHY Blackbox's own and not Hermes's ``agent.memory_provider.spawn_context_thread`` (the same mechanism): three packages the
guard loads imported that one at the top, so a Hermes that moved it would have taken the whole guard down with it (found
2026-12-27: another such name was gone from a new Hermes and every tool call passed unchecked).

Usage::

    spawn_context_thread(work, name="blackbox-job", args=(job,)).start()
"""

from __future__ import annotations

import contextvars
import threading
from typing import Any, Callable

__all__ = ["spawn_context_thread"]


def spawn_context_thread(target: Callable[..., Any], *, name: str, args: tuple[Any, ...] = (), daemon: bool = True) -> threading.Thread:
    """An unstarted thread that runs ``target(*args)`` with a copy of the caller's ContextVars, taken now."""
    scope = contextvars.copy_context()
    return threading.Thread(target=scope.run, args=(target, *args), name=name, daemon=daemon)   # health: allow HX012 -- this IS the context-carrying thread
