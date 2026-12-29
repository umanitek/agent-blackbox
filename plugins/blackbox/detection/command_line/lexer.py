"""How a shell splits one command line into words — the ONE lexer every shell check reads through.

:mod:`.shell_words` asks it; nothing else should split a command line by hand.

What it does, the way bash does it:

* whitespace separates words, and an unquoted line break ends a command the way ``;`` does (a ``;`` word), except
  straight after an operator that carries on to the next line (``&&``, ``||``, ``|``, ``|&``, ``(``) and at the start
  of the text; ``'…'`` keeps everything literal; ``"…"`` keeps everything but ``\\$``, ``\\```, ``\\"``, ``\\\\`` and a
  line continuation; a backslash outside quotes takes the next character literally;
* ``;`` ``&`` ``|`` ``<`` ``>`` runs are operator words (``&&``, ``>>``, ``2>&1`` → ``2`` ``>&`` ``1``), and ``(`` /
  ``)`` (a subshell, ``(cd ~ && cat x)``) are words of their own;
* ``$'…'`` is decoded as bash decodes it (:func:`.quoted.ansi_c_decoded`) and ``$"…"`` read as ``"…"`` (bash's locale
  translation changes nothing a check reads); a ``$'…'`` that can not be read as text leaves the line UNREAD — the call
  is refused in every mode (:func:`.unread.cut_short`), never judged as other words (BB-123);
* ``$(…)``, ``${…}`` and backticks stay whole inside their word, untouched (what they run is read by
  ``detection.hidden_commands``; ``${HOME:-x}`` by :func:`.shell_words.with_variables`);
* ``#`` starts a comment only at the start of a word (``https://x/#top`` is one word);
* brace expansion — ``~/.s{s,}h/id_rsa`` is the two words ``~/.ssh/id_rsa`` ``~/.sh/id_rsa``, ``f{1..3}`` three —
  bounded by :data:`MAX_BRACE_WORDS`; a group past the bound stays as written and the line is marked :func:`unresolved`
  (File Shield's "a hook cannot read this" flag).

Windows paths: a backslash is a separator there, not an escape. That is decided PER WORD — a word is a Windows path
from the backslash after a drive (``C:\\``), a ``%VAR%``, ``~``, ``$HOME``, ``$env:NAME`` or a leading ``.``/``..`` on
— so one Windows path never switches quote handling off for the other words of the line (``echo C:\\x; cat
~/.s"s"h/id_rsa`` reads ``~/.ssh/id_rsa``).

An unbalanced quote (a line the shell itself refuses) falls back to plain whitespace splitting, line by line with the
same ``;`` between lines, so a malformed command still yields its paths. The commands one hands on (:class:`.Commands`)
are split each on its own: a stray quote in one never reaches the next (BB-174).

WHY the line break: a file an agent writes is read as a command too (an install written into a README), and prose after
a bare ``npm install`` on the next line was read as its packages — ``npm install`` ⏎ ``It listens at 3000`` named the
npm packages ``at`` and ``listens`` (field report, 2026-11-27). A real two-line script was misread the same way.

Deterministic, linear; reads no files. Its one side effect: an undecodable ``$'…'`` notes the judgement as unread.

Usage::

    split_words('cat ~/.s{s,}h/"id_rsa"; ls')   # ('cat', '~/.ssh/id_rsa', '~/.sh/id_rsa', ';', 'ls')
    unresolved("echo {1..99999}")                 # True: past the bound, left as written
"""

from __future__ import annotations

import functools
import itertools
import re
from . import quoted, unread
from ..command_line import commands_of

#: The most words one brace-expanded word becomes; a group past it is left as written.
MAX_BRACE_WORDS = 64
#: The characters that make operator words (runs of them are one word, as ``shlex`` groups them).
_OPERATOR_CHARS = frozenset(";&|<>")
_SUBSHELL_CHARS = frozenset("()")
_WHITESPACE = frozenset(" \t\r\n")
#: The word an unquoted line break becomes, and the words after which a line break carries the
#: command on instead (bash reads ``a &&`` ⏎ ``b`` as one list).
_LINE_END = ";"
_CARRIES_ON = frozenset({"&&", "||", "|", "|&", "(", ";", "&"})
#: Brace-expansion marks for an UNQUOTED ``{`` ``,`` ``}`` while a word is built (a quoted or escaped
#: one is a literal character): private-use code points, never typed in a real command.
_OPEN, _COMMA, _CLOSE = "\ue000", "\ue001", "\ue002"
_MARKS = str.maketrans({_OPEN: "{", _COMMA: ",", _CLOSE: "}"})
#: What a word holds just before a backslash that makes it a Windows path (see the module doc).
_WINDOWS_BEFORE = re.compile(r"(?:^|[^A-Za-z0-9])[A-Za-z]:$|%[A-Za-z_][A-Za-z0-9_]*%$|^\.{1,2}$|^~$|^\$HOME$|^\$env:[A-Za-z_]\w*$",
                             re.IGNORECASE)
#: A Windows path inside double quotes (``"C:\\Program Files\\x"``): its backslashes stay as written.
_WINDOWS_INSIDE = re.compile(r"(?:^|[^A-Za-z0-9])[A-Za-z]:\\|%[A-Za-z_][A-Za-z0-9_]*%\\|^(?:\.{1,2}|~)\\")
#: How much of the word being built the Windows-path checks read: they look only at its end (a drive letter, ``%VAR%``,
#: ``~`` or ``..`` just before a backslash), so a bounded tail keeps the lexer linear. WHY: re-joining the whole word
#: at every quote or backslash was quadratic — a 900,000 character call of nested JSON hung the hook for minutes (CI,
#: 2026-11-27).
_WINDOWS_TAIL = 256
#: A run of characters that mean nothing special inside a word.
_PLAIN = re.compile(r"[^\s;&|<>()\\'\"$`{},]+")
#: The longest body a ``{1..3}`` / ``{a..c}`` sequence can have (two six-digit signed numbers and ``..``).
_MAX_SEQUENCE_BODY = 16
_SEQUENCE = re.compile(r"^(-?\d{1,6})\.\.(-?\d{1,6})$|^([A-Za-z])\.\.([A-Za-z])$")


class _Unbalanced(ValueError):
    """A quote or a ``$(`` that never closes."""


def _closing(text: str, start: int, open_char: str, close_char: str) -> int:
    """The index just past the *close_char* that balances the *open_char* before *start*, past any quotes inside."""
    depth, index, length = 1, start, len(text)
    while index < length:
        char = text[index]
        if char == "\\":
            index += 2
            continue
        if char in "'\"" and open_char != "`":
            end = text.find("'", index + 1) if char == "'" else _double_quote_end(text, index + 1)
            if end < 0:
                raise _Unbalanced(text)
            index = end + 1
            continue
        if char == close_char and (open_char != close_char or depth == 1):
            depth -= 1
            if depth == 0:
                return index + 1
        elif char == open_char:
            depth += 1
        index += 1
    raise _Unbalanced(text)


def _double_quote_end(text: str, start: int) -> int:
    """The index of the ``"`` that closes a double-quoted run starting at *start*, or -1."""
    index, length = start, len(text)
    while index < length:
        char = text[index]
        if char == "\\":
            index += 2
        elif char == '"':
            return index
        elif text.startswith("$(", index) or text.startswith("${", index):
            index = _closing(text, index + 2, text[index + 1], ")" if text[index + 1] == "(" else "}")
        elif char == "`":
            index = _closing(text, index + 1, "`", "`")
        else:
            index += 1
    return -1


class _Lexer:
    """One pass over one line (State: the word being built and whether it is a Windows path)."""

    def __init__(self, text: str) -> None:
        self.text, self.index = text, 0
        self.words: list[str] = []
        self.literal_spans: list[tuple[int, int]] = []   # each '…' and $'…' (quotes included): the shell runs none of it
        self.current: list[str] = []
        self.started = self.windows = self.unresolved = self.undecodable = False
        self._reset_word()

    def _reset_word(self) -> None:
        #: The last :data:`_WINDOWS_TAIL` characters of the word (marks made literal), whether the word
        #: is longer than that, and whether a Windows path showed anywhere in it so far.
        self.tail, self.long, self.windows_seen = "", False, False

    def add(self, piece: str) -> None:
        """Append *piece* to the word being built, keeping the bounded tail the Windows checks read."""
        self.current.append(piece)
        joined = self.tail + piece.translate(_MARKS)
        # A Windows path ends in a backslash: only a piece holding one can make a new match.
        if not self.windows_seen and "\\" in piece and _WINDOWS_INSIDE.search(self._anchored(joined)):
            self.windows_seen = True
        self.long = self.long or len(joined) > _WINDOWS_TAIL
        self.tail = joined[-_WINDOWS_TAIL:]

    def _anchored(self, text: str) -> str:
        """*text* as the checks read it. A word cut to its tail does not start where the word does, so a letter goes in
        front: nothing anchors at the cut, and the place it hides was read when it was the end of the word."""
        return "a" + text if self.long else text

    def finish(self) -> None:
        if self.started:
            self.words += _expanded("".join(self.current), self)
        self.current, self.started, self.windows = [], False, False
        self._reset_word()

    def run(self) -> tuple[str, ...]:
        text, length = self.text, len(self.text)
        while self.index < length:
            char = text[self.index]
            if char in _WHITESPACE:
                self.finish()
                if char == "\n":
                    self.end_line()
                self.index += 1
            elif char == "#" and not self.started:
                newline = text.find("\n", self.index)
                self.index = length if newline < 0 else newline
            elif char in _OPERATOR_CHARS or char in _SUBSHELL_CHARS:
                self.finish()
                end = self.index + 1
                while char in _OPERATOR_CHARS and end < length and text[end] in _OPERATOR_CHARS:
                    end += 1
                self.words.append(text[self.index:end])
                self.index = end
            else:
                self.started = True
                self.word_part(char)
        self.finish()
        return tuple(self.words)

    def end_line(self) -> None:
        """An unquoted line break: a ``;`` word unless the command carries on (see the module doc)."""
        if self.words and self.words[-1] not in _CARRIES_ON:
            self.words.append(_LINE_END)

    def word_part(self, char: str) -> None:
        text = self.text
        if char == "\\":
            self.backslash()
        elif char == "'":
            end = text.find("'", self.index + 1)
            if end < 0:
                raise _Unbalanced(text)
            self.add(text[self.index + 1:end])
            self.literal_spans.append((self.index, end + 1))
            self.index = end + 1
        elif char == '"':
            self.double_quoted()
        elif text.startswith("$'", self.index):
            self.ansi_c()
        elif text.startswith('$"', self.index):
            self.index += 1   # $"…": read as "…" (BB-123)
            self.double_quoted()
        elif text.startswith(("$(", "${"), self.index):
            end = _closing(text, self.index + 2, text[self.index + 1], ")" if text[self.index + 1] == "(" else "}")
            self.add(text[self.index:end])
            self.index = end
        elif char == "`":
            end = _closing(text, self.index + 1, "`", "`")
            self.add(text[self.index:end])
            self.index = end
        else:
            plain = _PLAIN.match(text, self.index)
            if plain:
                self.add(plain.group(0))
                self.index = plain.end()
            else:
                self.add({"{": _OPEN, ",": _COMMA, "}": _CLOSE}.get(char, char))
                self.index += 1

    def backslash(self) -> None:
        text, at = self.text, self.index
        if self.windows or _WINDOWS_BEFORE.search(self._anchored(self.tail)):
            self.windows = True
            self.add("\\")
            self.index = at + 1
        elif at + 1 < len(text):
            if text[at + 1] != "\n":   # a line continuation joins the lines
                self.add(text[at + 1])
            self.index = at + 2
        else:
            self.index = at + 1

    def ansi_c(self) -> None:
        """``$'…'`` as bash decodes it (BB-123); one not readable as text, or decoding to the brace marks, leaves the line unread."""
        end = quoted.ansi_c_end(self.text, self.index + 2)
        if end < 0:
            raise _Unbalanced(self.text)
        value = quoted.ansi_c_decoded(self.text[self.index + 2:end])
        if value is None or any(mark in value for mark in (_OPEN, _COMMA, _CLOSE)):
            self.undecodable, value = True, ""
        self.add(value)
        self.literal_spans.append((self.index, end + 1))
        self.index = end + 1

    def double_quoted(self) -> None:
        text = self.text
        end = _double_quote_end(text, self.index + 1)
        if end < 0:
            raise _Unbalanced(text)
        inner = text[self.index + 1:end]
        if self.windows_seen or ("\\" in inner and _WINDOWS_INSIDE.search(self._anchored(self.tail) + inner)):
            self.windows = True
        if not self.windows:
            inner = re.sub(r'\\([$`"\\\n])', lambda found: "" if found.group(1) == "\n" else found.group(1), inner)
        self.add(inner)
        self.index = end + 1


def _expanded(word: str, lexer: _Lexer) -> list[str]:
    """*word* (with brace marks) as the words brace expansion makes of it, marks made literal."""
    if _OPEN not in word:
        return [word.translate(_MARKS)]
    found = _alternatives(word)
    if found is None:
        lexer.unresolved = True
        return [word.translate(_MARKS)]
    return [each.translate(_MARKS) for each in found]


def _groups(word: str) -> dict[int, tuple[int, list[int]]]:
    """Every ``{`` mark of *word* that is closed: its index -> (the closing ``}`` mark's index, its top-level commas). One
    pass with a stack. WHY: a scan of the word for each ``{`` was quadratic — 150,000 nested braces hung the hook."""
    found: dict[int, tuple[int, list[int]]] = {}
    open_marks: list[tuple[int, list[int]]] = []
    for index, char in enumerate(word):
        if char == _OPEN:
            open_marks.append((index, []))
        elif char == _COMMA and open_marks:
            open_marks[-1][1].append(index)
        elif char == _CLOSE and open_marks:
            start, commas = open_marks.pop()
            found[start] = (index, commas)
    return found


def _sequence(body: str) -> list[str] | None:
    """``1..3`` / ``a..c`` as its items (at most one past :data:`MAX_BRACE_WORDS`, so a longer one
    is seen as too long), None when *body* is no sequence."""
    found = _SEQUENCE.match(body)
    if not found:
        return None
    numbers = found.group(1) is not None
    first, last = (int(found.group(1)), int(found.group(2))) if numbers else (ord(found.group(3)), ord(found.group(4)))
    step = 1 if last >= first else -1
    values = itertools.islice(range(first, last + step, step), MAX_BRACE_WORDS + 1)
    return [str(value) if numbers else chr(value) for value in values]


def _alternatives(word: str) -> list[str] | None:
    """Every word *word*'s brace groups make, at most :data:`MAX_BRACE_WORDS` (None past it)."""
    return _between(word, _groups(word), 0, len(word), 0)


def _between(word: str, groups: dict[int, tuple[int, list[int]]], start: int, stop: int, depth: int) -> list[str] | None:
    """The words *word* from *start* to *stop* makes, *depth* lists of choices inside each other (each adds a word, so
    :data:`MAX_BRACE_WORDS` bounds them too). WHY the place and not the rest of the word: handing every choice on with
    all that follows it read the word again at each group."""
    if depth > MAX_BRACE_WORDS:
        return None
    made: list[list[str]] = [[]]   # each word as its pieces
    literal = at = start
    while 0 <= (at := word.find(_OPEN, at, stop)):
        if at not in groups:   # no ``}`` closes it: the rest is literal
            break
        end = groups[at][0]
        choices = _choices(word, groups, at, depth)
        if choices is None or len(made) * len(choices) > MAX_BRACE_WORDS:
            return None
        if not choices:   # ``{}`` or ``{x}``: a literal brace; look further on
            at += 1
            continue
        ahead = word[literal:at]
        if len(choices) == 1:
            for pieces in made:
                pieces += [ahead, choices[0]]
        else:
            made = [[*pieces, ahead, choice] for pieces in made for choice in choices]
        literal = at = end + 1
    return ["".join([*pieces, word[literal:stop]]) for pieces in made]


def _choices(word: str, groups: dict[int, tuple[int, list[int]]], at: int, depth: int) -> list[str] | None:
    """What the group that opens at *at* stands for: its items, [] when it is no group (``{x}``), None past the bound."""
    end, commas = groups[at]
    if not commas:
        body = word[at + 1:end] if end - at - 1 <= _MAX_SEQUENCE_BODY else ""
        return (_sequence(body.translate(_MARKS)) if body and _OPEN not in body else None) or []
    out: list[str] = []
    for left, right in itertools.pairwise([at, *commas, end]):
        each = _between(word, groups, left + 1, right, depth + 1)
        if each is None or len(out) + len(each) > MAX_BRACE_WORDS:
            return None
        out += each
    return out


@unread.once_a_judgement()
@functools.lru_cache(maxsize=8)
def _lexed(command: str) -> tuple[tuple[str, ...], bool, bool]:
    """(words, a brace group left unexpanded, a ``$'…'`` not decoded); a ``;`` between commands split on their own."""
    read = [_lexed_alone(each) for each in commands_of(command)]
    words = [word for found, _unresolved, _undecodable in read for word in (_LINE_END, *found)][1:]
    return tuple(words), any(each[1] for each in read), any(each[2] for each in read)


def _lexed_alone(command: str) -> tuple[tuple[str, ...], bool, bool]:
    lexer = _Lexer(command)
    try:
        return lexer.run(), lexer.unresolved, lexer.undecodable
    except _Unbalanced:   # an unbalanced quote: still find the paths; a $'…' in them was not decoded
        return _plain_words(command), False, "$'" in command


def _plain_words(command: str) -> tuple[str, ...]:
    """*command* split on whitespace, a ``;`` between its lines (the fallback for an unbalanced quote)."""
    out: list[str] = []
    for words in map(str.split, command.split("\n")):
        if words and out and out[-1] not in _CARRIES_ON:
            out.append(_LINE_END)
        out += words
    return tuple(out)


def split_words(command: str) -> tuple[str, ...]:
    """The shell words of *command* (see the module doc). The last few lines are remembered:
    several checks split the same command of one call. A ``$'…'`` it could not decode is noted unread each time (the
    words are remembered, the judgement is new)."""
    words, _unresolved, undecodable = _lexed(command)
    if undecodable:
        unread.cut_short("the command reader", "a $'…' word it can not decode", every_mode=True)
    return words


def unresolved(command: str) -> bool:
    """True when *command* holds a brace group too large to expand (left as written)."""
    return _lexed(command)[1]


__all__ = ["MAX_BRACE_WORDS", "split_words", "unresolved"]
