"""No file is excluded from Time Machine from inside the STRICT agent sandbox (DOM-007 N11.6; LOOP-007 cycles 9 and
12). Opt-in: the strict profile only (``strict.PERMISSION`` refused), decided after review.

The agent attack: ``tmutil addexclusion <path>`` needs no administrator. It marks the item with the extended
attribute :data:`BACKUP_EXCLUSION` and Time Machine stops backing it up, silently. An agent that excludes
``~/Documents``, a project or ``~/Library/Keychains`` (the way back the keychain watch points the person to)
prepares a loss nobody can undo. A CLONE carries the attribute with no attribute write (the review of
ecc358f3c4: ``cp -c`` of an excluded file, the person's content written into it and renamed over theirs), so
clones are refused too.

WHY strict only: both refusals cost normal work. Copying a file or folder that ALREADY carries the attribute
fails, because writing it onto the copy is refused (review: ``cp`` and ``cp -p`` exit 1, ``ditto`` makes no copy,
so copying cargo's excluded ``target/`` breaks); an explicit ``cp -c`` and Node's ``COPYFILE_FICLONE_FORCE`` fail
(plain ``cp``, ``ditto``, ``shutil.copy2``, ``npm install``, ``swift build`` fall back to copying when the source is
not excluded, measured 2026-12-14). The DEFAULT protection is the hooks (refusing ``tmutil addexclusion`` and
writes of the attribute, the Engine Lead's) and the root helper's watch of newly excluded items in the
person's folders, a HIGH naming the item.

Residual (stated): an item that is ALREADY excluded can be reused, the person's content written into it or
their files moved into it, then renamed into place; the helper's watch is the layer that sees it.

Usage::

    backup_lines()   # rendered while the strict profile is on
"""

from __future__ import annotations

from ..sbpl import quote, tagged

KIND = "backup-exclusion"
#: The attribute Time Machine's per-item exclusion is kept in (what ``tmutil addexclusion`` writes).
BACKUP_EXCLUSION = "com.apple.metadata:com_apple_backup_excludeItem"


def backup_lines() -> list[str]:
    """Writing (or removing) :data:`BACKUP_EXCLUSION` on any file refused, and cloning any file (a clone keeps it)."""
    return tagged([f"(deny file-write-xattr (xattr {quote(BACKUP_EXCLUSION)}))", "(deny file-clone)"], KIND)


__all__ = ["BACKUP_EXCLUSION", "KIND", "backup_lines"]
