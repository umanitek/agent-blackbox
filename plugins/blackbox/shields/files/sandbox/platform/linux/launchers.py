"""The shell launchers on Linux: the POSIX ports' shared scripts (``platform/posix_scripts.py``) with
Linux's runner, ``blackbox-sandbox run --policy <profile> --``. A machine where the launcher is
not installed (no system protection helper yet) runs the agent with Blackbox's hooks only and says
so. With it installed, a missing policy starts nothing, and so does a launcher that can not set the
sandbox up (``helper/src/platform/linux/sandbox/mod.rs``): never an agent without the sandbox
the person chose for it.

Usage::

    launcher_script("claude", here, profile, canary)
    shell_shim("bash", here, profile, canary, launchers)
    command_shim(profile, canary, launchers)
"""

from __future__ import annotations

import sys

from ......kernel import engine_link
from .. import posix_scripts
from ..codex_start import AGENT as CODEX
from ..posix_scripts import ONCE_MINUTES, PROJECT_INDEX, RUN_INFIX, quote_shell
from .launch import codex_step
from .profile import PROFILE_SUFFIX, SANDBOX
from .tools import tools_dir

ONCE_SUFFIX = ".once" + PROFILE_SUFFIX
SUFFIXES = posix_scripts.Suffixes(PROFILE_SUFFIX, ONCE_SUFFIX)
#: How a launcher starts a program inside the policy.
RUNNER = f'{quote_shell(SANDBOX)} run --policy "$profile" --'
#: The engine's own Python, by a path that outlives an update (LES-179).
ENGINE_PYTHON = engine_link.stable(sys.executable)
#: The launcher is there (else: hooks only).
READY = f"[ -x {quote_shell(SANDBOX)} ]"


def launcher_script(command: str, here: str, profile: str, canary: str) -> str:
    """The launcher first on PATH for *command*, with ``<here>/sandbox-tools`` first on the sandboxed PATH."""
    return posix_scripts.launcher_script(command, here, profile, RUNNER, tools_dir(here), SUFFIXES, canary, READY, refuse=True,
                                         inside_step=codex_step(ENGINE_PYTHON) if command == CODEX else ("", ""))


def shell_shim(shell: str, here: str, profile: str, canary: str, launchers: str = "") -> str:
    """The Hermes agent's sandboxed *shell*."""
    return posix_scripts.shell_shim(shell, here, profile, RUNNER, tools_dir(launchers) if launchers else "", SUFFIXES, canary, READY, refuse=True)


def command_shim(profile: str, canary: str, launchers: str = "") -> str:
    """The Hermes agent's ``execute_code`` interpreter launcher."""
    return posix_scripts.command_shim(profile, RUNNER, tools_dir(launchers) if launchers else "", SUFFIXES, canary, READY, refuse=True)


__all__ = ["ONCE_MINUTES", "ONCE_SUFFIX", "PROJECT_INDEX", "READY", "RUNNER", "RUN_INFIX", "SUFFIXES", "command_shim",
           "launcher_script", "shell_shim"]
