"""Browsers' own profiles closed to an agent's WRITES in the macOS agent sandbox; reads stay open (the PM's
order after automation-browsers landed, 1c2bc80dbe; DOM-007 N8).

The agent attack: the dashboard pairs an automation browser only when it runs on a profile the browser made
itself (``kernel.protected_defaults.BROWSER_PROFILE_PLACES``). An agent that writes into a browser's own
profile folders (a folder made inside one, ``Local State``, ``Preferences``, ``Extensions``) or Firefox's
``profiles.ini`` / ``installs.ini`` could plant an extension or point a profile name at a folder it
prepared, and the pairing would trust it. The hooks refuse such a write (``detection.paths.guard_places``);
the sandbox refuses it from the SAME list (LES-137), so a write the hooks can not see (a path computed
while the command runs) is refused too. Reads stay open: a profile's files are read by the person's tools,
and its credential stores are a separate list (``BROWSER_CREDENTIAL_STORES``).

What an agent loses: a browser it starts INSIDE the sandbox on the person's own profile can not save to
it. A browser opened through ``open`` runs outside the sandbox and is unaffected; an automation browser
runs on its own profile.

Usage::

    browser_profile_lines(home)   # rendered with the never-list, so no permission re-opens it
"""

from __future__ import annotations

from .......kernel.protected_defaults import BROWSER_PROFILE_PLACES
from ..sbpl import quote, tagged

KIND = "browser-profiles"


def browser_profile_places(home: str) -> tuple[str, ...]:
    """:data:`BROWSER_PROFILE_PLACES` with ``~`` as *home*."""
    return tuple(home.rstrip("/") + place[1:] if place.startswith("~/") else place for place in BROWSER_PROFILE_PLACES)


def browser_profile_lines(home: str) -> list[str]:
    """Every browser profile place refused to writes (``subpath``: a root and everything in it, an ini file itself)."""
    places = " ".join(f"(subpath {quote(place)})" for place in browser_profile_places(home))
    return tagged([f"(deny file-write* {places})"], KIND)


__all__ = ["KIND", "browser_profile_lines", "browser_profile_places"]
