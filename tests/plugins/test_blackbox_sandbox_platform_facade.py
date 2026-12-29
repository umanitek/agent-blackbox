"""The sandbox's go-betweens get each OS's own functions, and a fallback meant for an OS without one never replaces
them: the administrator runner from ``kernel.admin_prompt`` (read by ``brokered.admin``), the rest from the sandbox's
platform facade (``shields/files/sandbox/platform/__init__``).

Merge of the 1.9.1 macOS and Linux branches (review condition 1): the macOS branch added a fallback for every
non-macOS system (``run_as_admin = None`` and an ``admin_dialog_cancelled`` that always says no), while the Linux
branch added Linux's own ``run_as_admin`` and ``admin_dialog_cancelled`` (pkexec; ``kernel.admin_prompt`` now). Had the
fallback won on Linux, every administrator command a sandboxed agent asked for would answer 501 and the person's
"no" in polkit's dialog would never start the cool-down. Linux's ``process_is_sandboxed`` (the session-start check,
DEC-265) comes through the same facade and is checked beside them.

Each case imports both in a fresh interpreter that believes it runs on the OS named (psutil is imported first,
as it reads the real platform), so the test process's own copy is never touched.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

_PROBE = r"""
import json, sys
sys.path.insert(0, sys.argv[2])
import psutil   # reads the real platform before it is renamed below
sys.platform = sys.argv[1]
from plugins.blackbox.shields.files.sandbox import platform as facade
from plugins.blackbox.shields.files.sandbox.brokered import admin
answer = {
    "run_as_admin": getattr(admin.run_as_admin, "__module__", None),
    "admin_dialog_cancelled": admin.dialog_cancelled.__module__,
    "process_is_sandboxed": facade.process_is_sandboxed.__module__,
    "admin_log_note": bool(admin.LOG_NOTE),
    "run_security": facade.run_security is None,
    "standin": facade.unserved_standin("sudo"),
    "cancelled_says": admin.dialog_cancelled(1, ""),
}
print(json.dumps(answer))
"""


def _facade_on(os_name: str) -> dict:
    """The facade's answers as an interpreter that believes it runs on *os_name* sees them."""
    done = subprocess.run([sys.executable, "-I", "-c", _PROBE, os_name, str(REPO)], capture_output=True, text=True,
                          timeout=120, check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout.strip().splitlines()[-1])


LINUX_ADMIN = "plugins.blackbox.kernel.admin_prompt.platform.linux"


def test_on_linux_the_administrator_runner_its_cool_down_and_the_sandbox_check_are_linux_s_own():
    seen = _facade_on("linux")
    assert seen["run_as_admin"] == LINUX_ADMIN                  # never the non-macOS fallback's None
    assert seen["admin_dialog_cancelled"] == LINUX_ADMIN        # never the fallback that always says no
    assert seen["process_is_sandboxed"].startswith("plugins.blackbox.shields.files.sandbox.platform.linux.sandboxed")
    assert seen["admin_log_note"] is True
    assert seen["run_security"] is True and seen["standin"] == ""   # Linux has no security runner or stand-in yet


def test_an_os_without_an_administrator_runner_gets_the_fallback_saying_so():
    # FreeBSD stands for any POSIX system without a port (Windows can not be imported on another OS: winreg).
    seen = _facade_on("freebsd14")
    assert seen["run_as_admin"] is None                         # the go-between answers 501 (LES-160)
    assert seen["cancelled_says"] is False
    assert seen["run_security"] is True and seen["standin"] == ""
    assert seen["admin_log_note"] is False


def test_every_name_the_facade_takes_from_the_linux_module_is_in_its_public_list():
    """The facade imports its OS module's names (``from .linux import (APPS, BREW_PATHS, ...)``): each one is that
    module's public surface, so it is in the module's ``__all__`` (lint read BREW_PATHS and MANAGER_FOLDERS as unused
    imports, and a tidy-up would have removed what the package manager jobs read on Linux)."""
    import importlib

    facade = importlib.import_module("plugins.blackbox.shields.files.sandbox.platform")
    linux = importlib.import_module("plugins.blackbox.shields.files.sandbox.platform.linux")
    taken = {name for name in facade.__all__ if hasattr(linux, name) and not name.startswith("_")}
    assert taken, "precondition: the facade names the Linux module's things"
    assert sorted(taken - set(linux.__all__)) == []
