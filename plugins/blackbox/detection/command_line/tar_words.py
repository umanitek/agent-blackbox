"""How ``tar`` names its archive, and whether it reads or writes it — every spelling.

Re-review 2026-12-03 (R3): only ``tar cf X`` / ``tar -cf X`` were read, so an archive written onto
a startup file or Blackbox's config by ``--file=X``, ``--file X``, a glued ``-fX``, an abbreviated
``--fil=X``, or after another valued letter (``tar cbf 20 X``) was not seen as a write there.

Usage::

    archive_of(["--create", "--file=~/.zshrc", "/tmp"])   # ("~/.zshrc", True)   — written
    archive_of(["xzf", "in.tgz"])                          # ("in.tgz", False)    — read
"""

from __future__ import annotations

#: The names tar goes by (GNU tar as ``gtar``, libarchive's ``bsdtar``).
TAR_NAMES = frozenset({"tar", "gtar", "bsdtar"})
#: Old-style and short letters that take the next word as their value, in the order written.
_VALUED_LETTERS = frozenset("fbCTXLNHVgKFI")
_READS = frozenset("xtd")
_READ_WORDS = ("--extract", "--get", "--list", "--diff", "--compare")


def _clusters(arguments: list[str]) -> list[tuple[int, str, bool]]:
    """``(position, letters, old style)`` of each run of short options: a ``-`` word, or tar's
    first word written without one (``tar czf``)."""
    return [(position, word.lstrip("-"), not word.startswith("-")) for position, word in enumerate(arguments)
            if (word.startswith("-") and not word.startswith("--") and len(word) > 1) or (position == 0 and word.isalpha())]


def archive_of(arguments: list[str]) -> tuple[str, bool]:
    """``(the archive tar's *arguments* name, whether tar WRITES it)``; ``("", …)`` when it names
    none (the archive is then stdin / stdout or the default device)."""
    clusters = _clusters(arguments)
    reads = any(set(letters) & _READS for _at, letters, _old in clusters) or any(
        word.split("=", 1)[0] != "--" and len(word.split("=", 1)[0]) >= 4 and any(full.startswith(word.split("=", 1)[0]) for full in _READ_WORDS)
        for word in arguments if word.startswith("--"))
    for position, word in enumerate(arguments):   # --file=X, --file X, and any unambiguous prefix (--fil=X)
        option, glued, value = word.partition("=")
        if option.startswith("--f") and "--file".startswith(option) and len(option) >= 3:
            return (value if glued else (arguments[position + 1] if position + 1 < len(arguments) else "")), not reads
    for position, letters, old_style in clusters:
        if "f" not in letters:
            continue
        at = letters.index("f")
        if not old_style and at < len(letters) - 1:   # ``-fX``: the value glued on
            return letters[at + 1:], not reads
        taken = sum(1 for letter in letters[:at] if letter in _VALUED_LETTERS) if old_style else 0
        value_at = position + 1 + taken
        return (arguments[value_at] if value_at < len(arguments) else ""), not reads
    return "", not reads
