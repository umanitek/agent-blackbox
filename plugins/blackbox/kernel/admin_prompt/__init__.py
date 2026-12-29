"""Running one command as an administrator through the system's own password dialog — macOS's authorization
prompt (``osascript … with administrator privileges``), Linux's polkit (``pkexec``) — so Blackbox never sees the
password. Each OS's module (:mod:`.platform`) checks the command before anything is asked (a system program held by
root, run in ``/``, every value it names out of the asker's reach) and runs exactly what the dialog shows, once.

Pattern: **Facade** over one **Strategy** per OS. On an OS with neither, :func:`run_as_admin` is None (the caller
says it can not run here, LES-160) and :func:`admin_dialog_cancelled` is always False.

Usage::

    from plugins.blackbox.kernel import admin_prompt
    if admin_prompt.run_as_admin is not None:
        reason = admin_prompt.admin_refusal(argv, prompt, folder)        # "" when it would run
        code, output = admin_prompt.run_as_admin(argv, prompt, folder)   # (exit code, output)
        admin_prompt.admin_dialog_cancelled(code, output)                # the person said no
    if admin_prompt.run_fixed is not None:                               # Blackbox's own root step (setup only)
        code, output = admin_prompt.run_fixed(["/bin/sh", "-c", script, ...], prompt)
    admin_prompt.ADMIN_LOG_NOTE   # what the system logs of the command ("" when it says nothing)
"""

from __future__ import annotations

import os
import stat
from typing import Callable, Optional

from ..root_owned import held_by_root
from .platform import HERE

#: ``(argv, prompt, folder) -> (exit code, output)``, or None on an OS with no administrator runner.
run_as_admin: Optional[Callable[..., tuple[int, str]]] = getattr(HERE, "run_as_admin", None)
#: ``(argv, prompt) -> (exit code, output)``: Blackbox's OWN fixed root step, a ``/bin/sh -c`` script it built itself,
#: through the same dialog without the agent-word checks (DEC-355; only ``setup.elevate`` calls it); None on an OS whose
#: module has none yet (the caller says it can not run here).
run_fixed: Optional[Callable[[list[str], str], tuple[int, str]]] = getattr(HERE, "run_fixed", None)
#: Whether this OS has :data:`run_fixed`: what its one caller asks before it calls it (the choke-point guard lets
#: ``setup.elevate`` name ``run_fixed`` only in the call itself).
FIXED_DIALOG: bool = run_fixed is not None


def _no_refusal(argv: list[str], prompt: str, folder: str = "/") -> str:
    return ""


def _never_cancelled(code: int, output: str) -> bool:
    return False


#: ``(argv, prompt, folder) -> why it would be refused`` ("" when it would run).
admin_refusal: Callable[..., str] = getattr(HERE, "admin_refusal", _no_refusal)
#: ``(code, output) -> True`` when the person cancelled the system's dialog (nothing ran).
admin_dialog_cancelled: Callable[[int, str], bool] = getattr(HERE, "admin_dialog_cancelled", _never_cancelled)
#: What the system's log keeps of the command (Linux: pkexec logs it), "" where nothing is said.
ADMIN_LOG_NOTE: str = getattr(HERE, "ADMIN_LOG_NOTE", "")
#: macOS's ``osascript`` (the dialog's program, and the sandbox's AppleScript runner's), "" on another OS.
OSASCRIPT: str = getattr(HERE, "OSASCRIPT", "")
#: ``() -> path``: the system's own pkexec (setuid, held by root, in the system's folders), "" where there is none (Linux's;
#: "" on every other OS). WHY one definition: a dialog that runs a ``pkexec`` found on PATH can be answered by any
#: program of that name placed earlier on it (``approvals.system_prompt``, the person's confirmation).
system_pkexec: Callable[[], str] = getattr(HERE, "system_pkexec", lambda: "")
#: What the confirmation dialog runs through pkexec (Linux: Blackbox's own no-op when the helper placed it); "" elsewhere.
confirm_program: Callable[[], str] = getattr(HERE, "confirm_program", lambda: "")
#: Where this OS installs sudo (its module's list; none on an OS without one).
SUDO_PLACES: tuple[str, ...] = getattr(HERE, "SUDO_PLACES", ())


def system_sudo() -> str:
    """The system's own sudo: the first of :data:`SUDO_PLACES` that is a regular file, setuid and held by root with
    every folder above it; "" when this machine has none. Never the bare name "sudo": a program of that name placed
    earlier on PATH would be run instead (``approvals.approve_command``, ``setup.uninstall_outside``)."""
    for place in SUDO_PLACES:
        try:
            facts = os.stat(place)
        except OSError:
            continue
        if stat.S_ISREG(facts.st_mode) and facts.st_mode & stat.S_ISUID and held_by_root(place):
            return place
    return ""


#: The most output a run through the dialog keeps (macOS's; None, no cut, on an OS that does not cut it).
MAX_OUTPUT_CHARS: Optional[int] = getattr(HERE, "MAX_OUTPUT_CHARS", None)

__all__ = ["ADMIN_LOG_NOTE", "FIXED_DIALOG", "MAX_OUTPUT_CHARS", "OSASCRIPT", "SUDO_PLACES", "admin_dialog_cancelled", "admin_refusal",
           "confirm_program", "run_as_admin", "run_fixed", "system_pkexec", "system_sudo"]
