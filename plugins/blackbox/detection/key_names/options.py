"""The options of the programs a command may name a credential variable with, each known to show no more than its row says.

WHY a table per program: the same letter means "names only" to one and "follow links" to another, and the options that show a
value (a patch, another file, another program) have no end, so the harmless ones are listed and any other is not read
(LES-363). A long option cut short (``--pat``) is not on the list either.

Usage::

    read("grep", ["-rn", "-e", "NAME", "src"])   # Read(flags={"r", "n"}, values=[("e", "NAME")], operands=["src"])
    read("git log", ["-u", "-S", "NAME"])        # None: ``-u`` is not listed
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional


@dataclass(frozen=True)
class Options:
    """One program's harmless options: single letters and long names without a value, and those that take one."""

    letters: str = ""
    letters_with_value: str = ""
    names: frozenset[str] = frozenset()
    names_with_value: frozenset[str] = frozenset()
    #: Which of them make the program print no line of a file: names, a count or nothing.
    silent: frozenset[str] = frozenset()


@dataclass(frozen=True)
class Read:
    """A program's arguments, told apart."""

    flags: set[str] = field(default_factory=set)
    values: list[tuple[str, str]] = field(default_factory=list)
    operands: list[str] = field(default_factory=list)

    def of(self, *options: str) -> list[str]:
        """The values given to any of *options*."""
        return [value for option, value in self.values if option in options]


def _names(text: str) -> frozenset[str]:
    return frozenset(text.split())


_GREP = Options("rRnHhiIwxEFGPosabclLqyT", "emABCdD",
                _names("recursive line-number ignore-case word-regexp line-regexp extended-regexp fixed-strings basic-regexp perl-regexp only-matching "
                       "no-filename with-filename no-messages text color colour files-with-matches files-without-match count quiet silent"),
                _names("regexp max-count include exclude exclude-dir context after-context before-context color colour"),
                _names("l L c q files-with-matches files-without-match count quiet silent"))
_OPTIONS: dict[str, Options] = {
    "grep": _GREP, "egrep": _GREP, "fgrep": _GREP,
    "rg": Options("nNHIisSwxFPolcq", "egtTmABC",
                  _names("line-number no-line-number ignore-case smart-case case-sensitive fixed-strings word-regexp line-regexp only-matching no-heading "
                         "heading no-filename with-filename files-with-matches files-without-match count count-matches quiet"),
                  _names("regexp glob type type-not max-count context after-context before-context color"),
                  _names("l c q files-with-matches files-without-match count count-matches quiet")),
    "ag": Options("isSwQlLc", "mABC", _names("ignore-case smart-case word-regexp literal files-with-matches files-without-matches count"), frozenset(),
                  _names("l L c files-with-matches files-without-matches count")),
    "cat": Options("nbsAETetv"), "head": Options("qv", "nc", _names("quiet verbose"), _names("lines bytes")),
    "tail": Options("qvfF", "nc", _names("quiet verbose follow"), _names("lines bytes")),
    "sort": Options("urnfbhVdg", "kt", _names("unique reverse numeric-sort ignore-case"), _names("key field-separator")),
    "uniq": Options("cdui", "", _names("count repeated unique ignore-case")), "sed": Options("Er", "e", _names("regexp-extended"), _names("expression")),
    "git commit": Options("aqsn", "m", _names("all amend no-edit quiet signoff allow-empty no-verify"), _names("message")),
    "git add": Options("AufNn", "", _names("all update force intent-to-add dry-run")), "git status": Options("sb", "", _names("short branch porcelain")),
    "git log": Options("is", "Sn", _names("oneline all stat shortstat name-only name-status no-merges merges reverse graph decorate follow no-patch "
                                          "regexp-ignore-case fixed-strings all-match pickaxe-regex"),
                       _names("grep author committer since until after before max-count date"))}
_LINES = re.compile(r"-\d{1,6}")


def read(program: str, arguments: list[str]) -> Optional[Read]:
    """*arguments* of *program* told apart, or None when it is no program of the table or any option is not on its list."""
    options = _OPTIONS.get(program)
    if options is None:
        return None
    found, waiting = Read(), list(arguments)
    while waiting:
        word = waiting.pop(0)
        if word == "--":
            found.operands.extend(waiting)
            break
        if not word.startswith("-") or word == "-":
            found.operands.append(word)
        elif word.startswith("--"):
            name, given, value = word[2:].partition("=")
            if name in options.names_with_value and (given or name not in options.names):
                if not given and not waiting:
                    return None
                found.values.append((name, value if given else waiting.pop(0)))
            elif name in options.names and not given:
                found.flags.add(name)
            else:
                return None
        elif not _LINES.fullmatch(word) and not _read_letters(word[1:], options, waiting, found):
            return None
    return found


def _read_letters(letters: str, options: Options, waiting: list[str], found: Read) -> bool:
    """Read one word of single letters into *found*; a letter that takes a value takes the rest of the word, or the next one."""
    for at, letter in enumerate(letters):
        if letter in options.letters_with_value:
            if not letters[at + 1:] and not waiting:
                return False
            found.values.append((letter, letters[at + 1:] or waiting.pop(0)))
            return True
        if letter not in options.letters:
            return False
        found.flags.add(letter)
    return True


def is_silent(program: str, given: Read) -> bool:
    """True when *program*, read as *given*, prints no line of a file."""
    return bool(given.flags & _OPTIONS[program].silent)


__all__ = ["Read", "is_silent", "read"]
