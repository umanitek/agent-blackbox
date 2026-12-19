"""The keychain's search list and default keychain stay closed to writes from inside the agent sandbox
(DOM-007 N8.2; LOOP-007 cycle 3; the sandbox mirror of the hook rule in detection/paths/keychain.py).

The agent attack: ``security list-keychains -s`` / ``default-keychain -s`` / ``login-keychain -s`` put a
keychain whose password the agent chose first in the search list and make it the default, so the
person's apps save every NEW password where the agent can read it at will. macOS keeps that list and
the default in the person's security preferences (:data:`KEYCHAIN_SETTINGS_FILE`). The agent profile
puts preferences in direct mode (cfprefsd refused), so a sandboxed process writes that file itself,
and a file-write refusal holds whatever tool or library makes the change.

Normal work never writes it: reading the list or the default, and using the keychain, still work.

Usage::

    keychain_settings_lines(home)   # rendered with the never-list
"""

from __future__ import annotations

from .......kernel.protected_defaults import KEYCHAIN_SETTINGS_FILE as _KERNEL_FILE
from ..sbpl import quote, tagged
from .keychain_creation import keychain_creation_lines

KIND = "keychain-settings"
#: The person's security preferences, home-relative: read from the ONE kernel definition the hook
#: judgement reads too (``kernel.protected_defaults.KEYCHAIN_SETTINGS_FILE``, LES-137).
KEYCHAIN_SETTINGS_FILE = _KERNEL_FILE.removeprefix("~/")


def keychain_settings_lines(home: str) -> list[str]:
    """The refusal of writes (and renames or links onto it) to *home*'s :data:`KEYCHAIN_SETTINGS_FILE`, and of a
    new keychain made beside the person's (:mod:`.keychain_creation`): the two halves of re-plumbing it."""
    path = f"{home.rstrip('/')}/{KEYCHAIN_SETTINGS_FILE}"
    return tagged([f"(deny file-write* (literal {quote(path)}))"], KIND) + keychain_creation_lines(home)


__all__ = ["KEYCHAIN_SETTINGS_FILE", "KIND", "keychain_settings_lines"]
