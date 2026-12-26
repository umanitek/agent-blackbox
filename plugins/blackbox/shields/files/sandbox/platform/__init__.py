"""The operating-system seam of the agent sandbox: one module per OS (per-OS structure, product decision
2026-11-21) — ``macos/`` (Seatbelt), ``linux/`` (``blackbox-sandbox``: namespaces, seccomp,
Landlock scopes), ``unsupported.py`` elsewhere (with the Windows port described); the POSIX ports
share ``posix_scripts.py``. Only this machine's module is imported or copied (``kernel.os_layout``).

Pattern: **Strategy** (one module per OS) behind a **Facade** (this module).

Usage::

    from . import platform
    platform.unavailable()          # None when agents can be sandboxed here
    platform.render(places)         # the profile text
"""

from __future__ import annotations

import sys

if sys.platform == "darwin":
    from .macos import (APPS, BREW_PATHS, HELPER_REPORTS_REFUSALS, MANAGER_FOLDERS, ONCE_MINUTES, SYSTEM_NAME, ProcessFacts, describe, is_system, terminate, ONCE_SUFFIX, PROFILE_SUFFIX,
            PROJECT_INDEX, RUN_INFIX, SETUID_NOTE, TOOLS_FOLDER, FOLDER_OPENER, brew_shim, broker_shims, command_shim, find_app, find_person_app, is_driver,
            hides_socket, launcher_script, layers, manager_shims, network_rules, open_app, open_folder, open_shim, open_url, open_with, osascript_shim, prepare,
            refresh_tools, render, run_script, shell_shim, spawn_brew, startup_places, stop_group, unavailable, unprepare)
    from .macos import run_security, unserved_standin   # an agent's security, run outside
elif sys.platform.startswith("linux"):
    from .linux import (APPS, BREW_PATHS, HELPER_REPORTS_REFUSALS, MANAGER_FOLDERS, ONCE_MINUTES, SYSTEM_NAME, ProcessFacts, describe, is_system, terminate, ONCE_SUFFIX, PROFILE_SUFFIX,
            PROJECT_INDEX, RUN_INFIX, SETUID_NOTE, TOOLS_FOLDER, FOLDER_OPENER, brew_shim, broker_shims, command_shim, find_app, find_person_app, is_driver,
            hides_socket, launcher_script, layers, manager_shims, network_rules, open_app, open_folder, open_shim, open_url, open_with, osascript_shim, prepare,
            refresh_tools, render, run_script, shell_shim, spawn_brew, startup_places, stop_group, unavailable, unprepare)
else:
    from .unsupported import (APPS, BREW_PATHS, HELPER_REPORTS_REFUSALS, MANAGER_FOLDERS, ONCE_MINUTES, SYSTEM_NAME, ProcessFacts, describe, is_system, terminate, ONCE_SUFFIX, PROFILE_SUFFIX,
            PROJECT_INDEX, RUN_INFIX, SETUID_NOTE, TOOLS_FOLDER, FOLDER_OPENER, brew_shim, broker_shims, command_shim, find_app, find_person_app, is_driver,
            hides_socket, launcher_script, layers, manager_shims, network_rules, open_app, open_folder, open_shim, open_url, open_with, osascript_shim, prepare,
            refresh_tools, render, run_script, shell_shim, spawn_brew, startup_places, stop_group, unavailable, unprepare)

from .peer_process import connection_pid, peer_pid   # every OS: psutil reads the process table
from . import internet_limit, sandbox_check
from .sandbox_check import SandboxCheck, process_started   # the one start-time definition (L1)

# Whether an agent's process really runs in the sandbox (the session-start check, DEC-265): each OS module adds its own
# process_is_sandboxed(pid, reference_pid=None); one that has none answers COULD_NOT_TELL, never a pass (LES-160).
if sys.platform == "darwin":
    from . import macos as _this_os
elif sys.platform.startswith("linux"):
    from . import linux as _this_os
else:
    from . import unsupported as _this_os
# Which running agents started without their internet limit; None on an OS where none starts that way (LES-160).
internet_limits = getattr(_this_os, "internet_limits", internet_limit.no_such_start)
process_is_sandboxed = getattr(_this_os, "process_is_sandboxed", sandbox_check.not_told)

if sys.platform != "darwin":
    # None: this OS runs no agent's security outside yet, and no go-between stand-in; the go-betweens answer 501,
    # saying so (LES-160).
    run_security = None

    def unserved_standin(program: str) -> str:
        """No stand-in while a go-between has no endpoint: the program runs as it did before (the review, A1)."""
        return ""

__all__ = [
    "APPS",
    "BREW_PATHS",
    "FOLDER_OPENER",
    "HELPER_REPORTS_REFUSALS",
    "MANAGER_FOLDERS",
    "ONCE_MINUTES",
    "ONCE_SUFFIX",
    "PROFILE_SUFFIX",
    "PROJECT_INDEX",
    "RUN_INFIX",
    "SETUID_NOTE",
    "SYSTEM_NAME",
    "TOOLS_FOLDER",
    "ProcessFacts",
    "SandboxCheck",
    "brew_shim",
    "broker_shims",
    "command_shim",
    "connection_pid",
    "describe",
    "find_app",
    "find_person_app",
    "hides_socket",
    "internet_limits",
    "is_driver",
    "is_system",
    "launcher_script",
    "layers",
    "manager_shims",
    "network_rules",
    "open_app",
    "open_folder",
    "open_shim",
    "open_url",
    "open_with",
    "osascript_shim",
    "peer_pid",
    "prepare",
    "process_is_sandboxed",
    "process_started",
    "refresh_tools",
    "render",
    "run_script",
    "run_security",
    "sandbox_check",
    "shell_shim",
    "spawn_brew",
    "startup_places",
    "stop_group",
    "terminate",
    "unavailable",
    "unprepare",
    "unserved_standin",
]
