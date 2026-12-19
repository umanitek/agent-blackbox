"""The heredocs of a command line whose text is judged apart from the command: a git message, a file ``cat`` writes,
code fed to an interpreter, a Codex patch.

As one regular expression (``…<<(\\w+)…\\n(.*?)\\n\\1$``) each opener reads on to the end of the text for its
closing line, so a command of many openers costs its length squared. Here the lines that can close a heredoc are
listed once (:class:`_Closers`) and each opener asks that list; the text is read a fixed number of times.

Usage::

    messages(command)                 # each ``git commit -F - <<EOF`` as a Heredoc
    written_files(command)            # each ``cat > notes.md <<EOF``; .target names the file
    interpreted(command)              # each ``python3 - <<EOF``; .program is "python3"
    patches(command)                  # each ``apply_patch <<PATCH``
    replaced(command, messages(command), lambda found: found.head)   # the command without the messages

Pure and deterministic; reads no files.
"""

from __future__ import annotations

import re
from bisect import bisect_left
from dataclasses import dataclass
from typing import Callable, Iterable, Iterator

_OPEN = r"<<-?[ \t]*(?P<quote>['\"]?)(?P<tag>\w+)(?P=quote)"
_OPENER = re.compile(_OPEN)
_INTERPRETER_OPENER = re.compile(_OPEN.replace(r"[ \t]", r"[^\S\n]"))
#: Only when ``git`` is the program of that simple command and nothing between it and ``<<`` ends the
#: command (a ``python3 - <<EOF`` after a ``;`` keeps its body judged as code).
_MESSAGE = re.compile(r"(?:^|&&|\|\||;)[ \t]*git(?:[ \t]+-[Cc][ \t]+[^\s;&|<>]+)?[ \t]+(?:commit|tag)\b(?P<options>[^\n;&|<>]*+)" + _OPEN)
_FROM_INPUT = re.compile(r"(?:-F|--file)[ =]?-[ \t]")
#: ``cat > notes.md <<EOF`` or ``cat <<EOF > notes.md`` (after ``cd x &&`` too), and nothing after it.
_WRITTEN = re.compile(r"(?:^|&&|;)[ \t]*cat[ \t]*(?:>>?[ \t]*(?P<target>[^\s|;&<>]+)[ \t]*)?" + _OPEN
                      + r"[ \t]*(?:>>?[ \t]*(?P<after>[^\s|;&<>]+)[ \t]*)?$")
_INTERPRETER = re.compile(r"\b(?:python[23]?|node|ruby|perl|php|bun)\b")
_PATCH_PROGRAM = re.compile(r"(?<![\w.-])apply_patch\b")
#: The lines that can close one: the tag alone. A patch's may carry the quote that ends a ``bash -lc '…'``.
_CLOSER = re.compile(r"(?m)^[ \t]*(?P<tag>\w+)[ \t]*$")
_ANY_SPACE_CLOSER = re.compile(r"(?m)^[^\S\n]*(?P<tag>\w+)[^\S\n]*$")
_QUOTED_CLOSER = re.compile(r"(?m)^[ \t]*(?P<tag>\w+)(?P<quote>['\"]?)[ \t]*$")
#: A tag up to this long that no line closes is also tried by its first letters (as a lazy reader would).
_MAX_SHORTENED_TAG = 64


@dataclass(frozen=True)
class Heredoc:
    """One closed heredoc: where it stands (*start* of its opening line, *end* of its closing one), its opening
    line (*head*), its text (*body*), its closing words (*closing*: the tag, with a quote after it), the *program*
    it is fed to and the file it is written to (*target*), "" when its kind names none."""

    start: int
    end: int
    head: str
    body: str
    closing: str
    program: str = ""
    target: str = ""


#: What one opening line offers: the tag, whether only the whole tag closes it, the program, the target.
_Offer = tuple[str, bool, str, str]


class _Closers:
    """Every line of *text* that can close a heredoc, by its tag, in order."""

    def __init__(self, text: str, closer: re.Pattern[str]) -> None:
        self._by_tag: dict[str, list[re.Match[str]]] = {}
        self._starts: dict[str, list[int]] = {}
        for found in closer.finditer(text):
            self._by_tag.setdefault(found["tag"], []).append(found)
            self._starts.setdefault(found["tag"], []).append(found.start())

    def after(self, tag: str, exact: bool, place: int) -> re.Match[str] | None:
        """The first line at or after *place* that closes *tag*, or None."""
        shortest = 1 if not exact and len(tag) <= _MAX_SHORTENED_TAG else len(tag)
        for size in range(len(tag), shortest - 1, -1):
            starts = self._starts.get(tag[:size], [])
            at = bisect_left(starts, place)
            if at < len(starts):
                return self._by_tag[tag[:size]][at]
        return None


def _closed(text: str, offers: Callable[[str], Iterable[_Offer]], closer: re.Pattern[str]) -> Iterator[Heredoc]:
    """Each heredoc of *text* whose opening line makes one of *offers* that a later line closes."""
    closers, at = None, text.find("<<")
    while at >= 0:
        start, eol = text.rfind("\n", 0, at) + 1, text.find("\n", at)
        if eol < 0:
            return
        following, head = eol, text[start:eol]
        for tag, exact, program, target in offers(head):
            closers = closers or _Closers(text, closer)
            close = closers.after(tag, exact, eol + 2)   # a body has its own line, even an empty one
            if close:
                yield Heredoc(start, close.end(), head, text[eol + 1:close.start() - 1],
                              close["tag"] + (close["quote"] if "quote" in closer.groupindex else ""), program, target)
                following = close.end()
                break
        at = text.find("<<", following)


def _inner_first(found: Iterable[re.Match[str]]) -> list[re.Match[str]]:
    """Commands after a separator before the one that starts the line."""
    return sorted(found, key=lambda match: match.start() == 0)


def messages(text: str) -> Iterator[Heredoc]:
    """The heredocs handed to ``git commit`` / ``git tag`` as the message on standard input (``-F -``)."""
    return _closed(text, lambda line: [(found["tag"], bool(found["quote"]), "git", "") for found in _inner_first(_MESSAGE.finditer(line))
                                       if _FROM_INPUT.search(found["options"])], _CLOSER)


def written_files(text: str) -> Iterator[Heredoc]:
    """The heredocs ``cat`` writes to a file (or prints: *target* "")."""
    return _closed(text, lambda line: [(found["tag"], True, "cat", found["target"] or found["after"] or "")
                                       for found in _inner_first(_WRITTEN.finditer(line))], _CLOSER)


def interpreted(text: str) -> Iterator[Heredoc]:
    """The heredocs on a line that names an interpreter: code, in the language of *program*."""
    def offers(line: str) -> list[_Offer]:
        program = _INTERPRETER.search(line)
        if program is None:
            return []
        openers = list(_INTERPRETER_OPENER.finditer(line, program.end()))
        return [(found["tag"], bool(found["quote"]), program.group(0), "") for found in reversed(openers)]   # the last one is fed
    return _closed(text, offers, _ANY_SPACE_CLOSER)


def patches(text: str) -> Iterator[Heredoc]:
    """The heredocs fed to Codex's ``apply_patch``."""
    def offers(line: str) -> list[_Offer]:
        program = _PATCH_PROGRAM.search(line)
        return [(found["tag"], bool(found["quote"]), "apply_patch", "") for found in _OPENER.finditer(line, program.end())] if program else []
    return _closed(text, offers, _QUOTED_CLOSER)


def replaced(text: str, found: Iterable[Heredoc], instead: Callable[[Heredoc], str]) -> str:
    """*text* with each heredoc of *found* (in order) written as *instead* gives it."""
    out, at = [], 0
    for each in found:
        out += [text[at:each.start], instead(each)]
        at = each.end
    return "".join([*out, text[at:]])


__all__ = ["Heredoc", "interpreted", "messages", "patches", "replaced", "written_files"]
