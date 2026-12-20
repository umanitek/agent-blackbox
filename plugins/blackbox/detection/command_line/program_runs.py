"""Each program a shell command RUNS, read the way the shell reads it: the ONE lexer, variables resolved,
redirections dropped, wrappers, shell keywords, ``xargs`` and ``find -exec`` stepped over (LES-PENDING-88dd94:
a rule that names a program finds it only through these shared readers, never a split of its own).

What other shells or interpreters run (``sh -c``, ``python -c``, ``eval``) reaches a rule through
:func:`..shell_shapes.command_from_args`, which appends it to the command a rule reads.

Usage::

    for word, arguments, run_by_xargs in program_runs(command):
        if is_program(word, "security"): ...
"""

from __future__ import annotations

from typing import Iterator

from ..hidden_commands import program_index
from ..paths.shell_words import segments, with_variables
from . import globs
from .lexer import split_words

#: Shell keywords a program may follow in one simple command (``if x; then security …``, ``{ security …; }``).
_SHELL_KEYWORDS = frozenset({"if", "then", "else", "elif", "do", "while", "until", "!", "{", "}", "time"})
#: Words after which the next word is the program run (``find … -exec security …``).
_RUNS_NEXT = frozenset({"-exec", "-execdir", "-ok", "-okdir"})
#: Redirection operators as the lexer gives them; each is followed by its target.
_REDIRECTIONS = frozenset({">", ">>", "<", ">&", "<&", "&>", ">|", "<>", "&>>"})
#: ``xargs`` options that take a value.
_XARGS_VALUED = frozenset({"-I", "-J", "-L", "-n", "-P", "-s", "-E", "-R", "-S"})


def program_starts(segment: list[str]) -> Iterator[tuple[int, bool]]:
    """Where a program starts in one simple command, and whether ``xargs`` runs it (its arguments then
    come partly from its input): after ``NAME=value`` words, wrappers (:func:`program_index`) and shell
    keywords, and after ``xargs`` / ``find -exec``, which run the command that follows them."""
    start = 0
    while start < len(segment) and segment[start] in _SHELL_KEYWORDS:
        start += 1
    index = start + program_index(segment[start:])
    yield index, False
    if index < len(segment) and segment[index].rsplit("/", 1)[-1] == "xargs":
        position = index + 1
        while position < len(segment) and segment[position].startswith("-"):
            position += 2 if segment[position] in _XARGS_VALUED else 1
        yield position, True
    yield from ((at + 1, False) for at, word in enumerate(segment) if word in _RUNS_NEXT)


def without_redirections(words: list[str]) -> list[str]:
    """*words* without redirections and their targets (``>/dev/null security …``, ``2>&1``): a
    redirection may stand anywhere in a simple command, even before its program."""
    kept: list[str] = []
    skip = False
    for at, word in enumerate(words):
        if skip:
            skip = False
            continue
        if word in _REDIRECTIONS:
            skip = True
            continue
        if word.isdigit() and at + 1 < len(words) and words[at + 1] in _REDIRECTIONS:
            continue   # the file descriptor of ``2>``
        kept.append(word)
    return kept


def is_program(word: str, program: str) -> bool:
    """Whether *word* may run *program* (lower case): any case (macOS's disk ignores case), or a glob that COULD
    match its name, whatever is on disk now. WHY not what is on disk: the check runs before the command, so a
    command that makes the file first (``touch shortcuts && shortcut? run x``) would pass a disk check and still
    run the program; a glob that could name it fails closed (LES-260, review of f1b4aa73f7). A plain patch body
    (``*** Begin Patch``) is taken out before a rule reads its command (``guard_patch.split``), so its markers
    are never read as programs."""
    name = word.rsplit("/", 1)[-1].lower()
    return name == program or (any(char in name for char in "*?[") and globs.names(name, program))


def program_runs(command: str) -> Iterator[tuple[str, list[str], bool]]:
    """Each program *command* RUNS, as ``(word, arguments, run_by_xargs)``, read the way the shell reads it:
    through the ONE lexer (quotes, escapes, line breaks, operators), variables resolved, redirections
    dropped, wrappers and keywords skipped (``echo security …`` only mentions it). What other shells or
    interpreters run (``sh -c``, ``python -c``) reaches here through
    :func:`shell_shapes.command_from_args`, which appends it."""
    for segment in segments(without_redirections(with_variables(list(split_words(command))))):
        for index, by_xargs in program_starts(segment):
            if index < len(segment):
                yield segment[index], segment[index + 1:], by_xargs


__all__ = ["is_program", "program_runs", "program_starts", "without_redirections"]
