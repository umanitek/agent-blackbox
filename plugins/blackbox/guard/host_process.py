"""What the Hermes agent's audit trail says about the process a session runs in (KI-572).

The coding agents' hooks name their project folder, process and launch; the Hermes agent's own
hooks recorded only its session id, so its instances showed the Hermes home as the project
(``.hermes``), pid 0 and launch "unknown" (real runs on the test VM, 2026-11-22). The guard runs
INSIDE the Hermes process, so it can say all three exactly:

* ``cwd`` — the folder the agent works in: Hermes's own ``TERMINAL_CWD`` (what its terminal tool
  and ``/checkpoints`` use), else the process's working folder;
* ``pid`` — this process;
* ``launch`` — ``headless`` for a one-shot query (``-q`` / ``--query`` / ``--query-file``),
  ``background`` for a session on a messaging platform or the gateway, else ``interactive``.

Usage::

    facts(platform="cli")   # {"cwd": "/Users/me/app", "pid": 4242, "launch": "headless"}

It also knows what of this process runs in Blackbox's sandbox (:func:`entered`), so :func:`refused_in` picks the sandbox's
refusals out of a tool's output before the audit drops that output (BB-318). They are read by ``agent_hooks``, which the
guard may not import: the plugin's root hands its reader in (:func:`read_refusals_with`, Strategy).
"""

from __future__ import annotations

import logging
import os
import sys
from typing import Any, Callable, Optional, Protocol, Sequence

logger = logging.getLogger(__name__)


class Cover(Protocol):
    """What the guard reads of ``shields.enter_hermes_process()``'s answer: which of Hermes' tools the sandbox holds."""

    @property
    def shells(self) -> bool: ...

    @property
    def execute_code(self) -> bool: ...


#: ``reader(tool_name, output) -> rows``: the sandbox refusals a program tool's output shows, as the audit row keeps them.
RefusalReader = Callable[[str, str], list[dict[str, str]]]
_reader: list[RefusalReader] = []
_cover: list[Cover] = []
#: Hermes' tool whose Python the sandbox can hold apart from its shells.
_CODE_TOOL = "execute_code"

#: The command-line options that make a Hermes run a single query with no terminal UI.
HEADLESS_OPTIONS = ("-q", "--query", "--query-file")
#: Platforms that are the person at a terminal; any other (telegram, slack, api…) runs in the background.
TERMINAL_PLATFORMS = ("", "cli", "tui", "desktop")


def launch(argv: Sequence[str], platform: str) -> str:
    """How this Hermes session was started (see the module doc)."""
    words = [str(word) for word in argv[1:40]]
    if any(word in HEADLESS_OPTIONS or word.startswith(("--query=", "--query-file=")) for word in words):
        return "headless"
    if "gateway" in words or (platform or "").lower() not in TERMINAL_PLATFORMS:
        return "background"
    return "interactive"


def facts(platform: str = "", argv: Optional[Sequence[str]] = None) -> dict[str, Any]:
    """The project folder, process and launch of the session starting in this process."""
    return {"cwd": (os.environ.get("TERMINAL_CWD") or os.getcwd())[:500], "pid": os.getpid(),
            "launch": launch(sys.argv if argv is None else argv, platform)}


def read_refusals_with(reader: RefusalReader) -> None:
    """Hands in what reads the sandbox's refusals from an output (one; the last wins)."""
    _reader[:] = [reader]


def entered(cover: Cover) -> Cover:
    """Remembers what of this process the sandbox holds (the same for all its sessions), and answers it."""
    _cover[:] = [cover]
    return cover


def refused_in(tool_name: str, result: Any) -> dict[str, Any]:
    """``{"refused": rows}`` for the audit row when *result* shows the sandbox's refusals; {} for none and outside it."""
    if not (_reader and _cover and result) or not (_cover[0].shells is True or (tool_name == _CODE_TOOL and _cover[0].execute_code is True)):
        return {}
    try:
        rows = _reader[0](tool_name, result if isinstance(result, str) else str(result))
    except Exception:   # health: allow BLE001 -- the call is still recorded; only its refusals are not counted, and said
        logger.warning("blackbox: the sandbox's refusals in a tool's output could not be read", exc_info=True)
        return {}
    return {"refused": rows} if rows else {}


__all__ = ["HEADLESS_OPTIONS", "entered", "facts", "launch", "read_refusals_with", "refused_in"]
