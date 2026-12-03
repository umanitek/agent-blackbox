"""Whether a command only READS a folder tree — the sweeps a proven-sandboxed agent may run over a
folder above a protected item, the kernel skipping the item (FIX-0626, owner decision D-14).

ONE allow-list per program (``_SWEEP_OPTIONS``): a clustered, abbreviated or unlisted option, an
environment prefix or a wrapper is never a sweep (pentest 2026-12-03: a deny-list let ``zip -rm``,
``tar --remove-fil``, ``sort --compress-program`` and ``PATH=… grep`` through). Read by File Shield's
``protect._kernel_skips`` through ``detection.only_reads_sweep``.

Usage::

    only_reads_sweep("grep -r password ~")      # True
    only_reads_sweep("zip -rm b.zip ~/Documents")   # False
"""

from __future__ import annotations

import re

from ..paths import shell_words
from ..paths.guard_paths import _DECIDED_LATER, _program_at, command_of


#: Each sweep program's ONLY options: ``(plain letters, letters taking the next word as a value, long options)``.
_SWEEP_OPTIONS: dict[str, tuple[str, str, tuple[str, ...]]] = {
    "grep": ("rRilLnchvwxEFosqHhIa", "eAmBC", ("--include=", "--exclude=", "--exclude-dir=", "--color=", "--recursive",
                                                "--ignore-case", "--files-with-matches", "--line-number", "--count")),
    "rg": ("ilnwcFSuL", "egtTAB", ("--hidden", "--no-ignore", "--glob=", "--type=", "--files-with-matches", "--count")),
    "du": ("shacdkmx", "d", ("--max-depth=",)), "ls": ("laRh1tSrdFGAi", "", ()), "wc": ("lwcm", "", ()),
    "tree": ("adfh", "L", ()), "stat": ("Lf", "", ()), "file": ("bL", "", ()),
    "head": ("", "nc", ()), "tail": ("", "nc", ()), "cat": ("n", "", ()), "sort": ("rnufbdh", "kt", ()), "uniq": ("cdiu", "", ()),
    "cut": ("s", "dfc", ()), "tr": ("ds", "", ()),
    "zip": ("rqy0123456789", "x", ()),
}
#: ``find`` tests and actions that only select or print (every other primary may delete, run or write).
_FIND_READS = frozenset({"-name", "-iname", "-type", "-path", "-ipath", "-maxdepth", "-mindepth", "-size", "-mtime", "-mmin",
                         "-newer", "-print", "-print0", "-prune", "-o", "-a", "-not", "!", "(", ")", "-and", "-or", "-empty",
                         "-perm", "-user", "-group", "-depth", "-follow", "-xdev", "-L", "-H", "-P"})
_FIND_VALUES = frozenset({"-name", "-iname", "-type", "-path", "-ipath", "-maxdepth", "-mindepth", "-size", "-mtime", "-mmin",
                          "-newer", "-perm", "-user", "-group"})


def _sweep_options_ok(name: str, rest: list[str]) -> bool:
    """True when every option in *rest* is on *name*'s allow-list (:data:`_SWEEP_OPTIONS`)."""
    if name == "find":
        index = 0
        while index < len(rest):
            word = rest[index]
            if word.startswith(("-", "!", "(", ")")):
                if word not in _FIND_READS:
                    return False
                index += 2 if word in _FIND_VALUES else 1
                continue
            index += 1
        return True
    if name == "tar":   # create only, with compression and verbosity letters, and --exclude
        first = rest[0] if rest else ""
        letters = first.lstrip("-")
        if first.startswith("--") or "c" not in letters or set(letters) - set("czjJvfp"):
            return False
        return all(not word.startswith("-") or word.startswith("--exclude=") for word in rest[1:])
    plain, valued, long = _SWEEP_OPTIONS[name]
    skip = False
    for word in rest:
        if skip:
            skip = False
            continue
        if word == "--" or not word.startswith("-") or word == "-":
            continue
        if word.startswith("--"):
            if not any(word == option or (option.endswith("=") and word.startswith(option)) for option in long):
                return False
            continue
        for position, letter in enumerate(word[1:], start=1):
            if letter in valued:
                skip = position == len(word) - 1   # the value is the next word unless attached
                break
            if letter not in plain and not letter.isdigit():
                return False
    return True


#: Every program :func:`only_reads_sweep` accepts.
SWEEP_READERS = frozenset({*_SWEEP_OPTIONS, "find", "tar"})


def only_reads_sweep(command: str) -> bool:
    """True when every simple command in *command* is a :data:`SWEEP_READERS` program run directly
    (no ``NAME=value`` prefix, no ``env`` / ``sudo`` wrapper) with only allow-listed options — and
    nothing in it is decided at run time (a substitution, a variable program). Anything else: False
    (the hook keeps refusing; pentest 2026-12-03)."""
    if not command or re.search(r"[`]|\$\(|<\(|>\(", command):
        return False
    found = False
    for segment in shell_words.segments(shell_words.words(command)):
        name, rest = command_of(segment)
        if not name or name not in SWEEP_READERS or _program_at(segment) != 0 or _DECIDED_LATER.search(segment[0]):
            return False
        if not _sweep_options_ok(name, rest):
            return False
        found = True
    return found


__all__ = ["SWEEP_READERS", "only_reads_sweep"]
