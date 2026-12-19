"""What the SPARQL parser reads as keywords in a query: a small lexer for the read front's SERVICE check.

WHY a lexer and not a pattern (re-review 2026-12-12): ``<`` is the start of an IRI or the less-than
operator. Blanking every ``<…>`` as an IRI hid a keyword behind a comparison
(``FILTER(1<2)SERVICE#>`` + a newline: the parser reads less-than, the keyword, then a comment);
looking a second time with the IRIs left in lets a ``#`` inside a real IRI (``<urn:a#>``) pose as a
comment and hide what follows on its line. So the lexer decides each ``<`` the way the grammar
does:

* less-than can only stand right after an operand inside an expression's brackets (a FILTER,
  BIND, function call or projection: every comparison in SPARQL sits inside round brackets);
* an IRI can stand wherever a term may;
* where BOTH fit — right after a value inside an expression's brackets, with a ``>`` that could
  close an IRI — the query is refused (:class:`Ambiguous`): no Blackbox reader writes one, and
  guessing is how the bypass worked. Every word is a value unless it is a known operator
  (:data:`_OPERATORS`), so a word the lexer does not know refuses rather than passes.

What a text check cannot do: prove it reads every query as the store's parser does. It is a
fail-closed filter in front of the real boundary, the store's own refusal of SERVICE (DEC-149).

The round brackets of a VALUES block hold data only (no expression). Unbalanced brackets are
refused too. Strings (long and short, with escapes) and comments are blanked; the caller refuses
codepoint escapes before calling (the parser decodes them before it reads anything).

Usage::

    try:
        text = keyword_text(query)     # strings, comments and IRIs blanked
    except Ambiguous:
        refuse
"""

from __future__ import annotations

import re

#: One token, tried in this order at each position: a string (long, then short, with escapes), a
#: comment, an IRI (the SPARQL IRIREF character class), a bracket, a run of anything else (names,
#: variables, numbers, operators), or one character the others did not take.
_TOKEN = re.compile(
    r'(?P<string>"""(?:[^\\]|\\.)*?"""'
    r"|'''(?:[^\\]|\\.)*?'''"
    r'|"(?:[^"\\\n]|\\.)*"'
    r"|'(?:[^'\\\n]|\\.)*')"
    r"|(?P<comment>#[^\n]*)"
    r'|(?P<iri><[^<>"{}|^`\\\x00-\x20]*>)'
    r"|(?P<open>[({\[])"
    r"|(?P<close>[)}\]])"
    r"|(?P<word>[^\s\"'#<>(){}\[\]]+)"
    r"|(?P<other>\S)", re.DOTALL)
_SPACE = re.compile(r"\s+")
#: What a bracket holds.
_EXPRESSION = "expression"   # ( … ) outside VALUES: where less-than can stand
_DATA = "data"               # ( … ) of a VALUES block
_GROUP = "group"             # { … }
_VALUES = "values"           # the { … } of a VALUES block
_NODE = "node"               # [ … ] a blank node's property list
_CLOSER = {_EXPRESSION: ")", _DATA: ")", _GROUP: "}", _VALUES: "}", _NODE: "]"}
#: The only words after which an IRI may follow inside an expression: operators and the keywords
#: that take an expression. EVERY other word counts as a value (fail-closed, re-review 2026-12-12:
#: a prefixed name may end in ``:``, ``-`` or ``·``, so "ends in a letter" let ``ex:<ex:)…`` through).
_OPERATORS = frozenset({"&&", "||", "=", "!=", "+", "-", "*", "/", "!", ",", ";", "^^", "IN", "NOT", "AS",
                        "DISTINCT", "SEPARATOR", "SEPARATOR="})


class Ambiguous(ValueError):
    """The query cannot be read one way only: refused, never guessed."""


class _Lexer:
    """One pass over a query (State: the open brackets, whether the last token was an operand,
    whether a VALUES block is about to open)."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.stack: list[str] = []
        self.out: list[str] = []
        self.operand = False
        self.values_next = False

    def run(self) -> str:
        position = 0
        while position < len(self.text):
            gap = _SPACE.match(self.text, position)
            if gap:
                self.out.append(" ")
                position = gap.end()
            elif self.text[position] == "<" and self._less_than_fits():
                if _TOKEN.match(self.text, position).lastgroup == "iri":
                    raise Ambiguous("a '<' that could be less-than or the start of an IRI")
                self.out.append("<")
                self.operand = False
                position += 1
            else:
                token = _TOKEN.match(self.text, position)
                self._take(token.lastgroup or "other", token.group())
                position = token.end()
        if self.stack:
            raise Ambiguous("unbalanced brackets")
        return "".join(self.out)

    def _less_than_fits(self) -> bool:
        return self.operand and bool(self.stack) and self.stack[-1] == _EXPRESSION

    def _take(self, kind: str, value: str) -> None:
        if kind in ("string", "iri", "comment"):
            self.out.append(" ")
            self.operand = kind != "comment" or self.operand
            return
        self.out.append(value)
        if kind == "open":
            self.stack.append(self._holds(value))
            self.values_next = self.values_next and value != "{"
            self.operand = False
        elif kind == "close":
            if not self.stack or _CLOSER[self.stack.pop()] != value:
                raise Ambiguous("unbalanced brackets")
            self.operand = value != "}"
        else:
            self.values_next = self.values_next or value.upper() == "VALUES"
            self.operand = kind == "word" and value.upper() not in _OPERATORS

    def _holds(self, opening: str) -> str:
        if opening == "{":
            return _VALUES if self.values_next else _GROUP
        if opening == "[":
            return _NODE
        inside = self.stack[-1] if self.stack else _GROUP
        return _DATA if self.values_next or inside in (_VALUES, _DATA) else _EXPRESSION


def keyword_text(text: str) -> str:
    """*text* with its strings, comments and IRIs blanked (each becomes one space). Raises
    :class:`Ambiguous` for a ``<`` that could be read two ways and for unbalanced brackets."""
    return _Lexer(text).run()


__all__ = ["Ambiguous", "keyword_text"]
