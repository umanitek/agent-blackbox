"""Where the system protection helper (``blackbox-netd``) is installed on this machine — one
definition for Network Shield, which checks whether it is there, File Shield's real-time watch, the
guard (its key folder is a built-in protected place) and ``blackbox uninstall``, which removes it.

The helper is root-owned: its folder, its program and its service definition (macOS's LaunchDaemon,
Linux's systemd unit: :data:`SERVICE`). It is installed by Blackbox's installer
or by a companion app. Each OS's places are in ``platform/<os>.py``.

Usage::

    from plugins.blackbox.kernel import system_helper
    system_helper.SERVICE.is_file()      # the helper is installed
    system_helper.user_key_folder()      # the person's copy of its plan key
    system_helper.account_key_folder     # where Set up has root write it (the password database's home), or None
    system_helper.shield_places.PF_ANCHOR  # what the helper puts into the system (``shield_places``)
"""

from __future__ import annotations

import sys

from .. import constants
from . import shield_places
from .platform import (BINARY, HOME, INSTALL_HOW, LABEL, RECEIPT, SERVICE, SERVICE_KIND, account_key_folder,
                       key_folder_problem, running, user_key_folder, user_key_folders)

__all__ = ["BINARY", "HOME", "INSTALL_HOW", "KEY_FILE_NAME", "LABEL", "RECEIPT", "SERVICE", "SERVICE_KIND", "account_key_folder", "installed", "key_folder_problem", "running", "shield_places", "skipped_on_purpose", "status_text", "user_key_folder", "user_key_folders"]

#: The key file in the person's key folder (the helper keeps its own root-only copy).
KEY_FILE_NAME = "plan.key"


#: Left in Blackbox's home by an install that left the helper out on purpose (a test's BLACKBOX_SYSTEM_PROTECTION=no).
SKIPPED_MARK = "system-protection-skipped"


def skipped_on_purpose() -> bool:
    """True when the install left the helper out on purpose: then it is said so, never only "not installed"."""
    try:
        return (constants.blackbox_home() / SKIPPED_MARK).is_file()
    except OSError:
        return False


#: The systems whose installs carry the helper; elsewhere `blackbox status` says nothing about it.
HELPER_PLATFORMS = ("darwin", "linux")


def status_text(platform: str = sys.platform) -> str:
    """One line for `blackbox status`: "installed", "installed, but not running", "not installed (skipped on
    purpose)" or "not installed"; empty on a system whose installs do not carry the helper.

    BB-225: the service being in place is not the helper running. When it is installed but its service is
    confidently NOT active (:func:`running` is False), say so, so the person knows protection is off. An
    uncertain reading (``running`` is None: no query tool, or the read was refused) leaves it at "installed"
    rather than cry wolf."""
    if installed():
        return "installed, but not running" if running() is False else "installed"
    if skipped_on_purpose():
        return "not installed (skipped on purpose)"
    return "not installed" if platform.startswith(HELPER_PLATFORMS) else ""


def installed() -> bool:
    """True when the helper's service definition is in place (an unreadable folder: not installed)."""
    try:
        return SERVICE.is_file()
    except OSError:
        return False
