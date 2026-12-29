"""Safe display of untrusted text — ONE implementation for CLI, dashboard and logs (R8).

Community and graph strings are attacker-authored input at every display
surface (LES-001). This module is the only place that decides what such a
string may look like when shown:

* :func:`strip_controls` — removes every control and format character: C0/C1
  controls (so no ANSI/OSC escape or CR/LF), bidi overrides and zero-width
  characters (so text cannot reorder or hide what it shows).
* :func:`term_safe` — the CLI: printable characters only, clamped.
* :func:`show_hidden` — a question the person answers (``blackbox approve``, the
  password prompt): nothing is dropped, every character that would act or hide is
  written as its code (``<U+202E>``), so what they read is all that is there.
* :func:`named`, :func:`counted` — a name of any length, and a list, in a sentence: start and end with
  the exact length, the first few with the exact count (:class:`Worded` keeps them whole beside it).
* :func:`log_safe` — audit lines: controls gone, CR/LF folded to a space, so a
  value can never forge a log line.
* :func:`defang` — never auto-link: ``http://`` → ``hxxp://``, dots inside
  hostnames and IPs → ``[.]``.
* :func:`idn_beside` — show Punycode beside Unicode: a ``xn--`` label gets its
  Unicode form in brackets, a non-ASCII label its Punycode (Chromium's IDN
  policy: the reader sees both and the look-alike shows).
* :func:`web_safe` — the dashboard's JSON values: controls stripped, clamped,
  defanged, IDN shown both ways. It does NOT HTML-escape: the page escapes
  exactly once when it inserts text (escaping here too produced the
  double-escaped ``&amp;lt;`` seen on the benches, KI-191).

Every scanning regex here is bounded (G6).
"""

from __future__ import annotations

import json
import re
import unicodedata
from typing import Callable, Iterable, Optional

_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_SCHEME_RE = re.compile(r"\b(https?)(://)", re.IGNORECASE)
#: Any host, ASCII or not — at most 10 labels (G6) — not already inside the
#: brackets this module adds. Labels are letters/digits with inner hyphens.
_ANY_HOST_RE = re.compile(r"(?<![\w.])(?:[^\W_](?:(?:[^\W_]|-){0,61}[^\W_])?\.){1,10}[^\W\d_]{2,24}(?![\w.])")


#: Characters Python calls printable that show as nothing (joiners, fillers and the variation
#: selectors), written as their code too.
_SHOWN_AS_NOTHING = frozenset("\u034f\u115f\u1160\u17b4\u17b5\u180b\u180c\u180d\u180f\u2800\u3164\uffa0") | frozenset(
    map(chr, (*range(0xFE00, 0xFE10), *range(0xE0100, 0xE01F0))))


#: The longest text of a shield's event served, and of a threat identifier anywhere a client payload carries one (the
#: community report schema's ingest cap): ONE definition the dashboard's lists and the engine's v1 records share.
EVENT_TEXT_CHARS = 8000
IDENTIFIER_CHARS = 512

#: A plain path on this dashboard (``/shields/x/logo.png``): no scheme, no host, no ``..``.
LOCAL_URL = re.compile(r"/[A-Za-z0-9_-]+(?:[./][A-Za-z0-9_-]+)*")


def local_url(value: object) -> str:
    """*value* when it is a plain path on this dashboard (:data:`LOCAL_URL`), else "": a logo or a page link a payload
    may carry, kept only when it can not point anywhere else."""
    return value if isinstance(value, str) and LOCAL_URL.fullmatch(value) else ""


def strip_controls(value: object) -> str:
    """*value* without control (Cc) and format (Cf) characters — no escapes,
    no CR/LF, no bidi overrides, no zero-width characters."""
    return "".join(ch for ch in str(value or "") if unicodedata.category(ch) not in ("Cc", "Cf"))


def term_safe(value: object, limit: int = 200) -> str:
    """Render an untrusted string safely for a terminal (KI-009 / LES-001):
    printable characters only (no ANSI/control sequences, no format
    characters), clamped to *limit*."""
    return "".join(ch for ch in strip_controls(value) if ch.isprintable())[:limit]


def show_hidden(value: object, limit: int = 600) -> str:
    """*value* on one line with everything in it visible, for text a person decides on: each
    control, new line, direction mark, invisible or odd space becomes its code (``<U+001B>``).
    Unlike :func:`term_safe` it drops nothing — leaving a character out would hide that it was
    there. Past *limit* characters of the original it says how many more there are."""
    text = str(value or "")
    shown = "".join(ch if ch.isprintable() and ch not in _SHOWN_AS_NOTHING else f"<U+{ord(ch):04X}>" for ch in text[:limit])
    return shown if len(text) <= limit else f"{shown}… ({len(text) - limit} more characters)"


def non_ascii_beside(value: object, limit: int = 300) -> str:
    """*value* as written, and when any character in it is not plain ASCII, the same text spelt out beside it
    (``Dосker (written D<U+043E><U+0441>ker)``): a name in look-alike letters (Cyrillic о for Latin o) reads like
    another, so a person deciding on it sees which letters it really holds (security review B3). Invisible and control
    characters are spelt out as :func:`show_hidden` does."""
    text = show_hidden(value, limit)
    if text.isascii():
        return text
    return f"{text} (written {''.join(ch if ch.isascii() else f'<U+{ord(ch):04X}>' for ch in text)})"


class Worded(str):
    """A sentence about *values* that may show them shortened; *whole* carries every one in full, so two
    sentences that read alike about different values can be told apart. A plain ``str`` elsewhere."""

    whole: str

    def __new__(cls, shown: str, values: Iterable[object]) -> Worded:
        text = super().__new__(cls, shown)
        text.whole = json.dumps([shown, [str(value) for value in values]])
        return text


def _width(ch: str) -> int:
    """The room *ch* takes in a question: itself, or its code (a quote or backslash too: the password prompt)."""
    return 1 if ch.isprintable() and ch not in _SHOWN_AS_NOTHING and ch not in "\"\\" else len(f"<U+{ord(ch):04X}>")


def _fitting(text: str, room: int) -> int:
    """How many characters at the start of *text* fit in *room*."""
    for index, ch in enumerate(text):
        room -= _width(ch)
        if room < 0:
            return index
    return len(text)


def named(value: object, room: int = 220) -> str:
    """One name (a path, a host) for a question: whole when it fits in *room*, however its characters
    are shown; else its start and its end with its exact length, so a name of any length can be asked about."""
    text = str(value)
    if _fitting(text, room) == len(text):
        return text
    start, end = _fitting(text, room // 2), _fitting(text[::-1], room // 2)
    return f"{text[:start]}…{text[len(text) - end:]} ({len(text)} characters long)"


def counted(values: Iterable[object], most: int = 4) -> str:
    """*values* for a sentence, each as :func:`named` writes it: the first *most*, then exactly how many more there are and how many in
    all (``a, b, c, d and 3 more, 7 in all``) — two lists of different length never read the same."""
    items = list(values)
    shown = ", ".join(named(value) for value in items[:most])
    return shown if len(items) <= most else f"{shown} and {len(items) - most} more, {len(items)} in all"


def log_safe(value: object, limit: int = 4000) -> str:
    """One audit-log value: CR/LF folded to a space, other controls gone, clamped."""
    folded = str(value or "").replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    return strip_controls(folded)[:limit]


def _dotted(text: str) -> str:
    return text.replace(".", "[.]")


def defang(text: str) -> str:
    """Make indicators non-clickable: ``hxxp://``, ``[.]`` inside hosts and IPs."""
    text = _SCHEME_RE.sub(lambda m: m.group(1)[0] + "xx" + m.group(1)[3:] + m.group(2), text)
    text = _IPV4_RE.sub(lambda m: _dotted(m.group(0)), text)
    return _ANY_HOST_RE.sub(lambda m: _dotted(m.group(0)), text)


def _other_idn_form(host: str) -> Optional[str]:
    """The Unicode form of a Punycode host, the Punycode form of a non-ASCII
    host, None for a plain ASCII host or a malformed one."""
    try:
        if not host.isascii():
            return host.encode("idna").decode("ascii")
        if "xn--" in host.lower():
            return host.encode("ascii").decode("idna")
    except (UnicodeError, ValueError):
        pass
    return None


def idn_beside(text: str, render: Callable[[str], str] = str) -> str:
    """Append the other IDN form, in brackets, after each host that has one:
    a Punycode host (``xn--`` label) gets its Unicode form, a non-ASCII host
    its Punycode. The reader sees both, so a look-alike cannot hide. *render*
    is applied to the host and to its other form (:func:`web_safe` defangs
    both in this one pass)."""
    def beside(match: re.Match[str]) -> str:
        host = match.group(0)
        other = _other_idn_form(host)
        return render(host) if other is None else f"{render(host)} [{render(other)}]"

    return _ANY_HOST_RE.sub(beside, text)


def web_safe(value: object, limit: int = 256) -> str:
    """A community/graph-derived string as the dashboard's JSON carries it:
    controls stripped, clamped, both IDN forms, defanged. Not HTML-escaped —
    the page escapes once at insertion (KI-191)."""
    return defang(idn_beside(strip_controls(value)[:limit], render=_dotted))
