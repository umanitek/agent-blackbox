"""Browsers' credential stores closed to an agent's reads AND writes in the macOS sandbox (BB-075, the live
round M4 on a SIP-on VM: Chrome's Cookies and Login Data were READ inside the sandbox 3/3 on land 7d5311fe78).

Why they were readable: only the hooks read ``kernel.protected_defaults.BROWSER_CREDENTIAL_STORES``; no
sandbox did (the list's own note: "the agent sandboxes do NOT close them yet"). A read the hooks can not
see (a path computed while the command runs, ``sqlite3 "$(…)"``) reached them. Now the profile reads the
SAME list (LES-137).

The globs mean what they mean to the hooks (``fnmatch``: ``*`` crosses ``/``), so ``<root>/*/Cookies`` covers
``Default/Cookies``, ``Profile 1/Cookies`` and Chrome 96+'s ``Default/Network/Cookies``; Seatbelt's own glob
helper (``*`` within one part) would have missed the last. Each entry becomes one regex, ``*`` as ``.*``.

Renames: a rule names a path, so renaming a folder ABOVE a store (``mv "~/Library/Application Support/Google" G2``)
would walk the store out from under it, to be read at its new path (the HIGH on 7f9c9136cf). Every folder from
each store's fixed root up to the home folder is refused renaming or removing (``file-write-unlink``), as the
keychain's are (LOOP-001 cycle 34). A folder BELOW a root (a profile's own) may be renamed: the store's regex
matches at any depth under the root, so the store stays closed under its new name.

What an agent loses: nothing it needs: an automation browser keeps its own profile elsewhere, and a site's
session is the person's, not the agent's.

Usage::

    browser_store_lines(home)   # rendered with the never-list
"""

from __future__ import annotations

import os
import re

from .......kernel.protected_defaults import BROWSER_CREDENTIAL_STORES
from ..sbpl import quote, tagged

KIND = "browser-credentials"


def store_regex(glob: str) -> str:
    """One kernel glob as a Seatbelt regex body: ``*`` any characters, ``/`` included (as ``fnmatch``)."""
    return "^" + ".*".join(re.escape(part).replace('"', '\\"') for part in glob.split("*")) + "$"


def kept_folders(home: str) -> tuple[str, ...]:
    """Every folder from each store's fixed root (the glob before its first ``*``, or a literal store's own
    folder) up to, not including, *home*: the folders a rename could walk a store out from under its rule."""
    home = home.rstrip("/")
    found: dict[str, None] = {}
    for glob in BROWSER_CREDENTIAL_STORES:
        path = home + glob[1:] if glob.startswith("~/") else glob
        folder = os.path.dirname(path.split("*", 1)[0] if "*" in path else path)
        while folder.startswith(home + "/"):
            found[folder] = None
            folder = os.path.dirname(folder)
    return tuple(found)


def browser_store_lines(home: str) -> list[str]:
    """Every credential store refused to reads and writes, ``~`` as *home*, and every folder above one kept in place."""
    home = home.rstrip("/")
    globs = [home + glob[1:] if glob.startswith("~/") else glob for glob in BROWSER_CREDENTIAL_STORES]
    regexes = " ".join(f'(regex #"{store_regex(glob)}")' for glob in globs)
    kept = " ".join(f"(literal {quote(folder)})" for folder in kept_folders(home))
    return tagged([f"(deny file-read* file-write* {regexes})", f"(deny file-write-unlink {kept})"], KIND)


__all__ = ["KIND", "browser_store_lines", "kept_folders", "store_regex"]
