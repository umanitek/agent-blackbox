"""Credential-store refusals of the macOS agent sandbox (entry).

- :mod:`.keychain_settings`: the keychain search list and default keychain (DOM-007 N8.2), with
  :mod:`.keychain_creation`: no new keychain beside the person's.
- :mod:`.browser_stores`: browsers' cookies and saved sign-ins, closed to reads and writes (BB-075).
- :mod:`.browser_profiles`: browsers' own profiles, closed to writes (``BROWSER_PROFILE_PLACES``).

Usage::

    from .credentials import credential_lines
    credential_lines(home)   # every list here, for the never-list
"""

from __future__ import annotations

from .browser_profiles import browser_profile_lines, browser_profile_places
from .browser_stores import browser_store_lines
from .keychain_settings import KEYCHAIN_SETTINGS_FILE, keychain_settings_lines


def credential_lines(home: str) -> list[str]:
    """Every credential-store refusal here, for the profile's never-list."""
    return keychain_settings_lines(home) + browser_profile_lines(home) + browser_store_lines(home)

__all__ = ["KEYCHAIN_SETTINGS_FILE", "browser_profile_lines", "browser_profile_places", "browser_store_lines", "credential_lines", "keychain_settings_lines"]
