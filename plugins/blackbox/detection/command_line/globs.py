"""What a glob an agent wrote can name: one short name (:func:`names`), or a place on disk (:func:`overlaps`).

``names(glob, name)`` answers as ``fnmatch.fnmatchcase(name, glob)`` does. ``fnmatch`` turns the whole glob into an
expression first, and a word of a command can be as long as the command. Here each piece of the glob moves the set
of places in *name* it can end at, and reading stops when none is left.

Usage::

    names("shortcut?", "shortcuts")    # -> True
    names("[" * 40_000, "shortcuts")   # -> False, after one piece
    overlaps("/u/me/.herme?/**", "/u/me/.hermes/config.yaml")   # -> True

Pure.
"""

from __future__ import annotations

import fnmatch
import functools
import os


def names(glob: str, name: str) -> bool:
    """True when *glob* (``*``, ``?``, ``[…]``) matches the whole of *name*, letter case as written."""
    places, at, last_bracket = {0}, 0, glob.rfind("]")
    while at < len(glob) and places:
        char, end = glob[at], at + 1
        if char == "*":
            places = set(range(min(places), len(name) + 1))
        elif char == "[" and at < last_bracket and (close := glob.find("]", at + (3 if glob.startswith("!]", at + 1) else 2))) > 0:
            end = close + 1
            places = {place + 1 for place in places if place < len(name) and fnmatch.fnmatchcase(name[place], glob[at:end])}
        else:
            places = {place + 1 for place in places if place < len(name) and char in ("?", name[place])}
        at = end
    return len(name) in places


#: A part standing for any number of folders: ``**`` in a word (zsh, bash globstar), and a bare ``*``
#: part in a guarded pattern (written for fnmatch: ``/*/.claude/settings.json`` is a project at any depth).
_ANY_DEPTH_WORD, _ANY_DEPTH_PLACE = "**", "*"


def overlaps(word: str, place: str, above: bool = True) -> bool:
    """True when the absolute glob *word* can name *place*, a folder above it or a path inside it,
    matched part by part so a ``*`` never crosses a ``/`` (as the shell expands it). WHY against the
    PATTERNS, not only existing files (LOOP-002/26): ``rm ~/.herme?/blackbo?/config.yaml`` names a file
    no list of existing files held. The one matcher of every place set (``guard_places.judging``). The parts of
    *place* each word part can stand at are kept as a set, so every pair of parts is looked at once. *above* False: a *word* that
    ends in a bare ``*`` and can only name a folder above *place* does not count (``git add *`` beside ``.git/hooks``, BB-198)."""
    words, parts = _parts(word), _parts(place)
    if parts[0] != _ANY_DEPTH_PLACE and words[0] != _ANY_DEPTH_WORD and not _same_part(words[0], parts[0]):
        return False   # another folder of the root: most places, for most words (BB-259)
    reached = {0}
    for index, each in enumerate(words):
        following: set[int] = set()
        for at in range(min(reached), len(parts) + 1):
            if at not in reached:
                continue
            if at == len(parts) or each == _ANY_DEPTH_WORD:   # inside the place, or any number of folders
                return True
            if parts[at] == _ANY_DEPTH_PLACE:   # it never takes the word's last part: the rest must still match
                reached.add(at + 1)
                following |= {at} if index + 1 < len(words) else set()
            elif _same_part(each, parts[at]):
                following.add(at + 1)
        if not (reached := following):
            return False
    return above or words[-1] != "*" or len(parts) in reached   # else the word is a folder above the place


@functools.lru_cache(maxsize=4096)
def _parts(path: str) -> tuple[str, ...]:
    """The parts of a path, in lower case: a Mac disk answers to any letter case."""
    return tuple(path.strip(os.sep).lower().split(os.sep))


@functools.lru_cache(maxsize=4096)
def _same_part(word: str, part: str) -> bool:
    return word == part or names(word, part) or fnmatch.fnmatchcase(word, part)


__all__ = ["names", "overlaps"]
