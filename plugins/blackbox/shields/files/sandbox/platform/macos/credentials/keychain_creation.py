"""No NEW keychain is made in the person's keychains folder from inside the agent sandbox (DOM-007 N8.2; the
live round M4 on a SIP-on VM: ``security create-keychain`` still made a keychain file inside 3/3 after the
search-list refusal, :mod:`.keychain_settings`, landed).

The agent attack: a keychain whose password the agent chose, made beside the person's own, is half of
re-plumbing their keychain (the other half, the search list, is closed already).

Measured on macOS 27.2.1 (2026-12-14, in a temporary home, by elimination): saving into an EXISTING
keychain is a write by the saving process itself (git's keychain helper, gh, ``security
add-generic-password``): it creates ``<keychain>.sb-<random>`` beside it and renames that ONTO the keychain,
and Seatbelt counts both as creating a name. Nothing else is created (a ``.fl…`` file appears only when that
rename fails). So the rule refuses creating ANY name in the keychains folder (a keychain with or without its
extension, any other file or folder: the review of 3dc4a643ea) EXCEPT, for each keychain there when the
profile is rendered (and the login keychain by name), its own name and its ``.sb-`` companion. ONE deny with
``require-not``: no allow line, so it never re-opens a keychain the ``keychain`` permission closes (LES-262).

Replacing or deleting an EXISTING keychain is judged outside the profile, by the hook rule and the helper's
watch, which reports it: to Seatbelt it is the same rename or unlink as the person's own password save
(measured 2026-12-14), so this profile covers making new keychains only.

What an agent loses: making any new file or folder in ``~/Library/Keychains``. The keychains kept are read
when the profile is rendered, and again by the launcher at each start (``launch/keychains.py``, BB-079: a
keychain the person made after the render was refused a save), so a keychain made before the agent starts
is saved into.

Usage::

    keychain_creation_lines(home)   # rendered with the never-list
"""

from __future__ import annotations

import os
import re

from ..sbpl import quote, tagged

KIND = "keychain-creation"
#: The profile line that names the keychains folder for the launcher's refresh (``launch/keychains.py``).
FOLDER_MARK = "; keychain-creation-folder "
#: The person's keychains folder, home-relative.
KEYCHAINS = "Library/Keychains"
#: Kept even when the folder can not be read: Apple's default keychain (only its current name: the legacy
#: ``login.keychain`` is kept only when it exists, the review (a)).
LOGIN = ("login.keychain-db",)
#: The most existing keychains named (a person has a handful).
MAX_KEYCHAINS = 64
_NAME = re.compile(r".+\.keychain(-db)?")
#: What saving creates beside a keychain before renaming it onto the keychain, exactly (measured 2026-12-14:
#: ``login.keychain-db.sb-96cf3f06-cuFGgk``; the review (b): ``.sb-<anything>`` was a staging spot).
#: Seatbelt regexes take no ``{n}`` counts, so each character is its own class.
SAVE_SUFFIX = r"\.sb-" + "[0-9a-f]" * 8 + "-" + "[A-Za-z0-9]" * 6


def existing_keychains(home: str) -> tuple[str, ...]:
    """The keychain files directly in *home*'s keychains folder now, and the login keychain's names."""
    folder = os.path.join(home.rstrip("/"), KEYCHAINS)
    try:
        found = sorted(name for name in os.listdir(folder) if _NAME.fullmatch(name))[:MAX_KEYCHAINS]
    except OSError:
        found = []
    return tuple(os.path.join(folder, name) for name in dict.fromkeys([*LOGIN, *found]))


def _regex(text: str) -> str:
    return re.escape(text).replace('"', '\\"')


def keychain_creation_lines(home: str) -> list[str]:
    """Creating any name under *home*'s keychains folder refused, but each existing keychain's own name and
    the ``.sb-`` file saving renames onto it."""
    folder = os.path.join(home.rstrip("/"), KEYCHAINS)
    kept = " ".join(f'(require-not (literal {quote(path)})) (require-not (regex #"^{_regex(path)}{SAVE_SUFFIX}$"))'
                    for path in existing_keychains(home))
    mark = [FOLDER_MARK + folder] if not any(char in folder for char in '"\\\n') else []   # a name the launcher can write
    return mark + tagged([f"(deny file-write-create (require-all (subpath {quote(folder)}) {kept}))"], KIND)


__all__ = ["FOLDER_MARK", "KEYCHAINS", "KIND", "LOGIN", "MAX_KEYCHAINS", "SAVE_SUFFIX", "existing_keychains", "keychain_creation_lines"]
