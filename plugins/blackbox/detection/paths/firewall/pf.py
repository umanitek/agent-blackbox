"""``pfctl`` taking Network Shield's macOS firewall down (LOOP-002/16, review of f3671b43e2).

Usage::

    takes_pf_down("sudo pfctl -a com.apple/250.BlackboxFirewall -F all")   # True
"""

from __future__ import annotations

import os
import re
from typing import Optional

from ....kernel import system_helper
from ..shell_words import _segment_end, _words


#: ``pfctl`` options that take a value (getopt: attached, ``-Fall``, or the next word).
_PF_VALUE_OPTIONS = frozenset("aDFfiKkLoprsTtxX")
#: What takes pf rules away: flush (``-F``) and load (``-f``); a ``-T`` table command unless it is a read.
_PF_CHANGES = frozenset("Ff")
#: The ``-T`` table commands that only read or zero counters. Every other one (add, delete, flush,
#: replace, expire, load, kill, an abbreviation, a variable) counts as a change: fail closed.
_PF_TABLE_READS = frozenset({"show", "test", "zero"})
_UNKNOWN = re.compile(r"[$`*?\[]")
#: ``pfctl`` as the program a word runs: by name or path, or inside ``$(which pfctl)`` / backticks /
#: quotes, as the nft twin matches ``nft`` anywhere in the command (review of f3671b43e2, F1).
PFCTL = re.compile(r"(?:^|[\s/(`'\"])pfctl(?=$|[\s)`'\"])")


def takes_pf_down(command: str) -> bool:
    """True when *command* runs ``pfctl`` to take Network Shield's macOS firewall down: disabling pf
    (``-d``) or releasing an enable reference (``-X``); flushing, loading or changing tables in
    Blackbox's anchor (``kernel.system_helper.shield_places.PF_ANCHOR``, or an anchor above it or
    one that cannot be told); or flushing or loading the MAIN ruleset, which is what evaluates the
    anchor (``pfctl -f /etc/pf.conf``). Another anchor's own rules stay the person's (LOOP-002/16)."""
    words = _words(command)
    for start, word in enumerate(words):
        found = PFCTL.search(word)
        if not found:
            continue
        inside = word[found.end():].strip(")`'\" ").split()   # options inside the same word (``"pfctl -d"``)
        letters, anchor, tables = _pf_options(inside + words[start + 1:_segment_end(words, start + 1)])
        if letters & {"d", "X"}:
            return True
        changes = letters & _PF_CHANGES or any(table.lower() not in _PF_TABLE_READS for table in tables)
        if changes and (anchor is None or _covers_own_anchor(anchor)):
            return True
    return False


def _pf_options(words: list[str]) -> tuple[set[str], Optional[str], list[str]]:
    """(the option letters given, the ``-a`` anchor or None, every ``-T`` table command) of
    ``pfctl``'s *words*; a ``-T`` with no value left is an unknown table command ("?")."""
    letters: set[str] = set()
    anchor: Optional[str] = None
    tables: list[str] = []
    index = 0
    while index < len(words):
        word = words[index]
        index += 1
        if not word.startswith("-") or word == "-":
            continue
        for position, letter in enumerate(word[1:], start=1):
            letters.add(letter)
            if letter in _PF_VALUE_OPTIONS:
                value = word[position + 1:]
                if not value and index < len(words):
                    value, index = words[index], index + 1
                if letter == "a":
                    anchor = value
                elif letter == "T":
                    tables.append(value or "?")
                break
    return letters, anchor, tables


def _covers_own_anchor(anchor: str) -> bool:
    """True when ``-a`` *anchor* is Blackbox's, holds it, or cannot be told (a variable, a pattern)."""
    own = system_helper.shield_places.PF_ANCHOR.lower()
    name = anchor.strip().lower().rstrip("/")
    return bool(_UNKNOWN.search(name)) or not name or own == name or own.startswith(name + "/")
