"""Whether a command only READS a folder tree — the sweeps a proven-sandboxed agent may run over a
folder above a protected item, the kernel skipping the item (FIX-0626, owner decision D-14).

Moved from ``paths.guard_paths`` (that file sits at its size alarm). Read by File Shield's
``protect._kernel_skips`` through ``detection.only_reads_sweep``.

Usage::

    only_reads_sweep("grep -r password ~")      # True
    only_reads_sweep("zip -rm b.zip ~/Documents")   # False
"""

from __future__ import annotations

import re

from ..paths import shell_words
from ..paths.guard_paths import _DECIDED_LATER, _program_at, command_of


#: Programs that, with the options below refused, only READ what they are pointed at (and may
#: write a copy or an archive ELSEWHERE): the commands a sandboxed agent may sweep a folder ABOVE a
#: protected item with, the kernel skipping the item (FIX-0626, owner decision D-14).
SWEEP_READERS = frozenset({"grep", "egrep", "fgrep", "rg", "ag", "ack", "du", "ls", "tree", "wc", "stat", "file", "find", "zip",
                           "tar", "cp", "head", "tail", "sort", "uniq", "cut", "tr", "cat", "less", "more"})
#: Options that make one of them delete, move, run a program or write where it was pointed.
_SWEEP_REFUSED = {"find": {"-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls"},
                  "zip": {"-m", "--move", "-TT", "--unzip-command", "-T"}, "rg": {"--pre"},
                  "tar": {"--remove-files", "--to-command", "-x", "--extract", "--delete", "-u", "--update", "-r", "--append"}}


def only_reads_sweep(command: str) -> bool:
    """True when every simple command in *command* is a :data:`SWEEP_READERS` program without an
    option that changes, moves or runs anything — and nothing in it is decided at run time (a
    substitution, a variable program, ``eval``). Anything else: False (the hook keeps refusing)."""
    if not command or re.search(r"[`]|\$\(|<\(|>\(", command):
        return False
    found = False
    for segment in shell_words.segments(shell_words.words(command)):
        name, rest = command_of(segment)
        if not name or name not in SWEEP_READERS or _DECIDED_LATER.search(segment[_program_at(segment)]):
            return False
        refused = _SWEEP_REFUSED.get(name, set())
        if any(word.split("=", 1)[0] in refused for word in rest):
            return False
        first = rest[0] if rest else ""
        if name == "tar" and not (first == "--create" or (not first.startswith("--") and "c" in first.lstrip("-"))):
            return False   # tar only when it CREATES an archive (its first word: c, czf, -czf, --create)
        found = True
    return found


__all__ = ["SWEEP_READERS", "only_reads_sweep"]
