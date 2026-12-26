"""The files a shell command writes, read off its words: heredocs, ``echo`` / ``printf`` into a
file and ``… | tee`` — the shell half of :mod:`.` (``detection.script_files``).

Split out of ``script_files.py`` (a move only, 2026-11-23): what a command line WRITES is read
here, what it RUNS in the package entry. Words are read as the shell joins them
(``'Doc''uments'`` is ``Documents``).

Usage::

    _shell_words("printf 'x' > r.py; python3 r.py")   # ['printf', 'x', '>', 'r.py', ';', 'python3', 'r.py']
    _shell_writes("cat > r.py <<'EOF'\nprint(1)\nEOF")  # [('r.py', 'print(1)')]

Pure and deterministic; reads no files.
"""

from __future__ import annotations

import itertools
import re
import shlex
from bisect import bisect_right
from typing import Optional

from ..command_line import commands_of

#: The most of one written content judged.
MAX_CONTENT_CHARS = 64 * 1024
#: The most written by all the heredocs of one command; side by side they hold no more than the command does.
_MAX_WRITTEN_CHARS = 4_000_000
#: A heredoc opener and where its text goes, on one line: ``cat > x.py <<'EOF'``, ``tee x.py <<EOF``.
_HEREDOC_OPEN = re.compile(r"<<-?\s*(['\"]?)(\w+)\1")
_HEREDOC_TARGET = re.compile(r"(?:>>?\s*|\btee\s++(?:-a\s++)?)([^\s<>|;&]+)")
#: The characters a word that ends one simple command is made of (as :func:`_shell_words` splits
#: them: ``;``, ``&&``, ``||``, ``&``, ``|`` and a line end, alone or run together like ``;\n``).
_COMMAND_END_CHARS = frozenset(";&|\n")
#: The escapes ``printf`` and ``echo -e`` turn into characters.
_ESCAPES = {"\\n": "\n", "\\t": "\t", "\\\\": "\\"}


def _shell_words(command: str, limit: Optional[int] = None) -> list[str]:
    """The words of *command* (its first *limit* characters), the commands it hands on split each on its own, a line
    end between them: a stray quote in one hides no run or write in the next (BB-174). See :func:`_split`."""
    pieces, out = commands_of(command), []
    for piece in pieces:
        text = piece if limit is None else piece[:limit]
        limit = None if limit is None else limit - len(text)
        words = _split(text)
        if len(pieces) > 1:   # beside others, one that can not be split still gives its words
            words = [*(words or text.split()), "\n"]
        out += words
    return out


def _split(command: str) -> list[str]:
    """*command* split as the shell splits it: quotes joined (``'Doc''uments'`` → ``Documents``),
    and ``>``, ``>>``, ``|``, ``;``, ``&&`` and a line end outside quotes as words of their own; []
    when it can not be split.

    WHY the line end (security round 4, 2026-11-23): ``detection.command_from_args`` hands every
    check a wrapped command with what it runs added on lines of its own (``bash -lc 'python3 r.py'``
    then ``python3 r.py``). Read as one command, the inner run was never seen as a run — a
    protected file leaked through ``bash -lc``. A newline ends a shell command; here too."""
    lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|<>\n")
    lexer.whitespace = " \t\r"
    lexer.whitespace_split = True
    try:
        return list(lexer)
    except ValueError:
        return []


def _ends_command(word: str) -> bool:
    """True when *word* (one of :func:`_shell_words`) ends a simple command."""
    return bool(word) and set(word) <= _COMMAND_END_CHARS


def _echoed(words: list[str]) -> str:
    """What ``echo``/``printf`` *words* print (``printf``'s format and ``echo -e`` escapes read)."""
    name, rest = words[0], words[1:]
    escapes = name == "printf"
    while name == "echo" and rest and re.fullmatch(r"-[neE]+", rest[0]):
        escapes = escapes or "e" in rest[0]
        rest = rest[1:]
    text = " ".join(rest)
    return re.sub(r"\\[nt\\]", lambda found: _ESCAPES[found.group(0)], text) if escapes else text


def _printed_into_files(command: str) -> list[tuple[str, str]]:
    """``(file, text)`` for each ``echo``/``printf`` whose output a command sends into a file:
    ``printf '…' > x.sh``, ``echo '…' >> x.py``, ``echo '…' | tee [-a] x.sh``."""
    words = _shell_words(command, MAX_CONTENT_CHARS * 2)
    out, start = [], 0
    while start < len(words):
        end = next((at for at in range(start, len(words)) if _ends_command(words[at])), len(words))
        segment = words[start:end]
        if segment and segment[0] in ("echo", "printf"):
            redirect = next((at for at, word in enumerate(segment) if word in (">", ">>")), -1)
            if redirect > 0 and redirect + 1 < len(segment):
                out.append((segment[redirect + 1], _echoed(segment[:redirect])))
            elif end < len(words) and words[end].strip("\n") == "|":
                tee_end = next((at for at in range(end + 1, len(words)) if _ends_command(words[at])), len(words))
                tee = words[end + 1:tee_end]
                if tee and tee[0] == "tee":
                    out += [(target, _echoed(segment)) for target in tee[1:] if not target.startswith("-") and target not in (">", ">>")]
        start = end + 1
    return [(path, text[:MAX_CONTENT_CHARS]) for path, text in out]


def _body(lines: list[str], start: int, end: int) -> str:
    """*lines* from *start* to *end* as one text, at most :data:`MAX_CONTENT_CHARS` of it."""
    body, size = [], 0
    for line in itertools.islice(lines, start, end):
        body.append(line)
        size += len(line) + 1
        if size > MAX_CONTENT_CHARS:
            break
    return "\n".join(body)[:MAX_CONTENT_CHARS]


def _shell_writes(command: str) -> list[tuple[str, str]]:
    """``(file, text)`` for every file *command* writes. Raises ValueError past :data:`_MAX_WRITTEN_CHARS`: heredocs
    opened inside each other, each holding the rest of the command (the call is refused as not read in full)."""
    out, written = [], 0
    lines = command.split("\n")
    closing: dict[str, list[int]] = {}   # where each line stands, so no opener looks for its end line by line
    for index, line in enumerate(lines if "<<" in command else ()):
        closing.setdefault(line.strip(), []).append(index)
    for index, line in enumerate(lines):
        opener, target = _HEREDOC_OPEN.search(line), _HEREDOC_TARGET.search(_HEREDOC_OPEN.sub(" ", line))
        if opener and target:
            ends = closing.get(opener.group(2), [])
            at = bisect_right(ends, index)
            body = _body(lines, index + 1, ends[at] if at < len(ends) else len(lines))
            written += len(body)
            if written > _MAX_WRITTEN_CHARS:
                raise ValueError("too many heredocs opened inside each other")
            out.append((target.group(1).strip("'\""), body))
    return out + _printed_into_files(command)


#: Programs that copy (or move, or link) the files they name to the last one.
_COPIERS = frozenset({"cp", "mv", "ln", "install", "ditto", "gcp", "gmv", "rsync"})
#: Their options that take a value (``install -m 644``, ``cp -t DIR`` is read as a folder below).
_COPY_VALUES = frozenset({"-m", "-o", "-g", "-t", "--target-directory", "-S", "--suffix"})


def _copy_of(segment: list[str]) -> list[tuple[str, str]]:
    """``(destination, source)`` for one simple command that copies, moves or links a single file
    (``cp a b``, ``mv a dir/``, ``cat a > b``); [] for anything else."""
    name = segment[0].rsplit("/", 1)[-1] if segment else ""
    if name == "cat":
        redirect = next((at for at, word in enumerate(segment) if word in (">", ">>")), -1)
        sources = [word for word in segment[1:redirect] if not word.startswith("-")] if redirect > 0 else []
        return [(segment[redirect + 1], sources[0])] if len(sources) == 1 and redirect + 1 < len(segment) else []
    if name not in _COPIERS:
        return []
    plain, at, folder = [], 1, ""
    while at < len(segment):
        word = segment[at]
        if word in _COPY_VALUES:
            folder = segment[at + 1] if word in ("-t", "--target-directory") and at + 1 < len(segment) else folder
            at += 2
            continue
        if not word.startswith("-"):
            plain.append(word)
        at += 1
    if folder and len(plain) == 1:
        return [(folder.rstrip("/") + "/" + plain[0].rsplit("/", 1)[-1], plain[0])]
    if len(plain) != 2:
        return []
    source, target = plain
    if target.endswith("/") or target in (".", ".."):
        target = target.rstrip("/") + "/" + source.rsplit("/", 1)[-1]
    return [(target, source)]


def _copies(command: str) -> list[tuple[str, str]]:
    """``(destination, source)`` for each single file *command* copies, moves or links, as written
    (relative paths stay relative): a script run from the copy in the same command is the source's
    text (security round 7: ``cp k.py k2.py && python3 k2.py …`` appended an SSH key)."""
    words = _shell_words(command, MAX_CONTENT_CHARS * 2)
    out, start = [], 0
    while start < len(words):
        end = next((at for at in range(start, len(words)) if _ends_command(words[at])), len(words))
        out += _copy_of(words[start:end])
        start = end + 1
    return out
