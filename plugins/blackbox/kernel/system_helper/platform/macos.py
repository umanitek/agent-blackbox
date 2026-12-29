"""macOS's system protection helper: its root-only folder, its program, its LaunchDaemon (system
domain), its public receipt, and the person's key folder (``~/Library/Application Support/Blackbox/helper``)."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Optional

#: How long the read-only `launchctl print` query may take (it starts nothing).
_PRINT_SECONDS = 5.0
#: `launchctl print`'s exit when the service is not loaded — a shut-down helper ("Could not find service").
#: WHY it means stopped (measured on real systems in code review): status asks this only when the helper is installed, so a
#: definition in place with nothing loaded IS "installed, but not running" (BB-225), never "can not tell".
_NOT_LOADED = 113


def _running_from_print(code: int, text: str) -> Optional[bool]:
    """Read `launchctl print system/<label>`'s exit code and output: True when it names a running state or a pid,
    False when the service is not loaded (:data:`_NOT_LOADED`) or is loaded but not running, None when it can not be
    told (any other non-zero: the read was refused, e.g. needs root, or the answer is not understood)."""
    if code == _NOT_LOADED:
        return False
    if code != 0:
        return None
    if "state = running" in text or "\tpid = " in text or "\tpid =" in text:
        return True
    if "state = " in text:   # loaded, a state named, but not running
        return False
    return None


def running() -> Optional[bool]:
    """Whether the helper's LaunchDaemon is loaded and its process up right now, read-only (``launchctl print``,
    which starts nothing); for ``blackbox status`` to say "installed, but not running" (BB-225). Only a confident
    reading answers False (:func:`_running_from_print`), so an uncertain one leaves the line at "installed"."""
    try:
        done = subprocess.run(["launchctl", "print", f"system/{LABEL}"], capture_output=True,
                              text=True, encoding="utf-8", errors="replace", timeout=_PRINT_SECONDS, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    return _running_from_print(done.returncode, done.stdout)

HOME = Path("/Library/Application Support/Blackbox/netd")
BINARY = HOME / "blackbox-netd"
LABEL = "ai.umanitek.blackbox.netd"
#: The service definition the helper's own install writes (a LaunchDaemon).
SERVICE = Path("/Library/LaunchDaemons") / f"{LABEL}.plist"
SERVICE_KIND = "LaunchDaemon"
#: How a person installs it here (the cards that need it say this).
INSTALL_HOW = "Install it with Blackbox's installer (system protection), or from a companion app that offers it."
#: ``sha256 <hex>`` of the installed program, 0644, readable without root.
RECEIPT = HOME.parent / "netd-installed"


#: The key folder, below a home.
_KEY_FOLDER = Path("Library") / "Application Support" / "Blackbox" / "helper"


def user_key_folder() -> Path:
    """The person's folder holding the key that signs the helper's plans and checks its reports (below ``$HOME``:
    what this process reads as the person)."""
    return Path.home() / _KEY_FOLDER


def account_key_folder() -> Optional[Path]:
    """The key folder below this account's home as the password database names it, never ``$HOME``; None when the
    account is unknown or its home is not an absolute folder below ``/``. Root writes the plan key here at Set up
    (``--key-for``). WHY not :func:`user_key_folder`: ``$HOME`` is the caller's to set, and an agent that set it
    would have root hand it the key that signs the helper's plans (the 1.10 security sweep, finding 3)."""
    import pwd   # WHY here: this module is also read on Windows (no pwd there), where nothing calls this
    try:
        home = pwd.getpwuid(os.getuid()).pw_dir   # windows-footgun: ok -- macOS only
    except KeyError:
        return None
    if not home or not os.path.isabs(home) or os.path.normpath(home) == "/":
        return None
    return Path(os.path.normpath(home)) / _KEY_FOLDER


def key_folder_problem() -> str:
    """Always "" here: the helper writes the key in place itself (Linux's walks its folder, BB-LINUX-099)."""
    return ""


def user_key_folders() -> tuple[Path, ...]:
    """Every folder a plan key may be read from: on macOS the one (Linux has an older place too)."""
    return (user_key_folder(),)
