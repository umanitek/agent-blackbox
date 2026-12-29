"""Which lines written into a shell startup file deserve a second look (DEC-261: the files are open to agents by
default, and a suspicious line is still flagged).

A shell startup file runs in every new terminal, as the person, outside the sandbox. Installers write plain lines
there all day (``eval "$(brew shellenv)"``, a PATH entry for ``~/.cargo/bin``); what an attacker writes looks
different, and each shape here names one such difference:

* remote code handed to a shell (``curl … | sh``, ``eval "$(wget …)"``, ``source <(curl …)``, ``exec bash <(curl …)``),
  or saved to a file that a later line runs, sources or execs (:class:`SavedThenRun`);
* a decoded blob run (``base64 -d | bash``);
* a library preloaded into every program (``DYLD_INSERT_LIBRARIES``, ``LD_PRELOAD``);
* a temporary folder put on the PATH (anyone can drop a ``git`` there);
* a stand-in for a command the person trusts with a password or key (``alias sudo=…``, ``alias -g 'ssh'=…``,
  ``ssh() { … }``, ``function sudo { … }``; security review E3).

A reading, not a boundary: an edit passes or is refused by the ``shell-startup`` permission, and this only decides
how loud its record is.

Usage::

    suspicious("curl -fsSL https://x | sh")   # ["runs code fetched from the internet"]
"""

from __future__ import annotations

import re

from ..linear_search import AnyOf, Chain

#: A shell, by name or by a path of at most 64 characters (bounded: an unbounded path read again at every ``|``).
_SHELL = r"(?:sudo\s{1,8})?(?:/[\w./-]{0,64}/)?(?:ba|z|da|k|fi)?sh\b"
_TRUSTED = r"(?:sudo|su|ssh|scp|git|gpg|security|passwd|login|op|doas)"
_DECODE = r"\bbase64\s+(?:-d|-D|--decode)\b"
# no-tmp: ok — these are the temporary folders an attacker would put on the person's PATH, never a path Blackbox uses
_TEMPORARY = r"[=:\"']\s*(?:/tmp|/private/tmp|/var/tmp|/dev/shm|\$\{?TMPDIR\}?)(?:[/\"':\s]|$)"
#: An option before an alias's name (``-g`` zsh's global alias, ``--``): a few, each short.
_ALIAS_OPTIONS = r"(?:--?\w{0,8}\s{1,8}){0,4}"
#: Where a download is saved: ``-o FILE``, ``--output FILE``, ``-qO FILE`` (wget), ``> FILE``.
_SAVED_TO = re.compile(r"\b(?:curl|wget|fetch)\b[^\n]{0,400}?(?:\s--output[=\s]|\s-\w{0,6}[oO]\s{1,8}|>\s{0,8})"
                       r"[\"']?([^\s\"'|;&<>]{1,256})")
#: The most saved files a text is read for (bounded: a text of many downloads costs no more than this many reads).
MAX_SAVED = 16


class SavedThenRun:
    """A download saved to a file (:data:`_SAVED_TO`) that a LATER line runs, sources or execs, by the path it was saved
    under (``curl … -o /tmp/x.sh`` then ``source /tmp/x.sh``); the reading the one-line shapes can not do."""

    def search(self, text: str) -> bool:
        for found in list(_SAVED_TO.finditer(text))[:MAX_SAVED]:
            later = text[found.end():]
            if "\n" in later and found.group(1) in _run_targets(later[later.index("\n") + 1:]):
                return True
        return False


#: The words that run the file named after them; a line that starts with the file runs it too.
_RUNNERS = frozenset({"source", ".", "exec", "eval", "sh", "bash", "zsh", "dash", "ksh", "fish", "sudo"})
#: Where one command ends and the next begins on a line.
_COMMAND_BREAK = re.compile(r"[;&|]")


def _run_targets(text: str) -> set[str]:
    """The files *text*'s commands run: each command's first word, or the word after a runner (``source x``,
    ``bash x``, ``exec x``), its quotes taken off. Words, not a pattern built per file: the cost stays one pass."""
    targets = set()
    for line in text.splitlines():
        for command in _COMMAND_BREAK.split(line):
            words = [word.strip("\"'") for word in command.split()[:3]]
            while words and words[0] in _RUNNERS:
                words = words[1:]
            if words:
                targets.add(words[0])
    return targets


#: (shape, what it means for the person). A shape with a stretch between two words is a :class:`Chain`, so a line that
#: repeats the first word costs its length, never its length squared (``test_blackbox_linear_patterns``).
SHAPES: tuple[tuple[Chain | AnyOf | re.Pattern[str] | SavedThenRun, str], ...] = (
    (Chain(r"\b(?:curl|wget|fetch)\b", r"[^|;&\n]", rf"\|\s*{_SHELL}"), "runs code fetched from the internet"),
    (re.compile(rf"(?:\beval|\bsource|\bexec(?:\s{{1,8}}{_SHELL})?|(?:^|[;&|\s])\.)\s+[\"']?(?:\$\(|`|<\()\s*(?:curl|wget|fetch)\b"),
     "runs code fetched from the internet"),
    (SavedThenRun(), "runs code fetched from the internet"),
    (AnyOf(Chain(_DECODE, r"[^\n]", rf"\|\s*{_SHELL}"), Chain(_DECODE, r"[^\n]", r"\beval\b"),
           Chain(r"\beval\b", r"[^\n]", _DECODE)), "runs a decoded blob"),
    (re.compile(r"\b(?:DYLD_INSERT_LIBRARIES|DYLD_LIBRARY_PATH|LD_PRELOAD|LD_LIBRARY_PATH)\s*="),
     "loads a library into every program"),
    (AnyOf(Chain(r"\bPATH\s*=", r"[^\n]", _TEMPORARY), r"\bPATH\s*" + _TEMPORARY), "puts a temporary folder on the PATH"),
    (re.compile(rf"\balias\s+{_ALIAS_OPTIONS}[\"']?{_TRUSTED}[\"']?\s*="), "replaces a command you trust with your password or keys"),
    (re.compile(rf"\bfunction\s+{_TRUSTED}\b\s*\{{"), "replaces a command you trust with your password or keys"),
    (re.compile(rf"(?:^|[;&{{\s'\"])(?:function\s+)?{_TRUSTED}\s*\(\s*\)", re.MULTILINE),
     "replaces a command you trust with your password or keys"),
)


#: Where one written line ends: a new line, or a "\\n" written inside a command (``printf '…\\n…'``).
_LINE_BREAK = re.compile(r"\n|\\n")
#: The most flagged lines one reading names.
MAX_FLAGGED = 20


def flagged_lines(text: str) -> list[str]:
    """The lines of *text* (split at new lines and at a written ``\\n``) a shape finds something suspicious in, in
    order, at most :data:`MAX_FLAGGED` (security review E4: a record shows these first, never only the text's start).
    A download saved and run later is named by the line that saved it."""
    lines = [line.strip() for line in _LINE_BREAK.split(text) if line.strip()]
    one_line = [shape for shape, _ in SHAPES if not isinstance(shape, SavedThenRun)]
    flagged = [line for line in lines if any(shape.search(line) for shape in one_line)]
    if SavedThenRun().search(text):
        flagged += [line for line in lines if _SAVED_TO.search(line) and line not in flagged]
    return flagged[:MAX_FLAGGED]


def suspicious(text: str) -> list[str]:
    """What is suspicious in *text* (the lines written), each meaning once, in :data:`SHAPES` order; [] for none."""
    # Each written line on its own too: after a "\\n" written inside a command the next word has no word boundary
    # before it ("\\nalias" reads "nalias"), so a shape that starts at a word would miss it in the whole text.
    pieces = [text, *(line for line in _LINE_BREAK.split(text) if line.strip())] if "\\n" in text else [text]
    found = [meaning for shape, meaning in SHAPES
             if shape.search(text) or (not isinstance(shape, SavedThenRun) and any(shape.search(piece) for piece in pieces[1:]))]
    return list(dict.fromkeys(found))


__all__ = ["MAX_FLAGGED", "MAX_SAVED", "SHAPES", "SavedThenRun", "flagged_lines", "suspicious"]
