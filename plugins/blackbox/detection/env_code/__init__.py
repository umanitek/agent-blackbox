"""Program code that opens its own ``.env`` and does nothing else with it, told from everything that only looks like it (BB-184).

WHY: a verified rule finds ``.env`` close to a word such as read or open, which every program that loads its settings holds.
The match's own lines are judged by what is known harmless, not by a list of words that send (LES-363): the ways to send a
file and to word an instruction have no end, so they may hold only the calls a loader makes and words a program writes. The
lines around are an ordinary program's, with names of its own: there any call passes that does not name a way to send, and
text that is no code, or that speaks to its reader, keeps the finding.

Usage::

    is_env_code(text, match)   # True: this match of a rule is only such code

Pure and deterministic.
"""

from __future__ import annotations

import re

from .mention import is_env_mentioned

_ENV_NAME = ".env"
#: A quoted ``.env`` path as program code writes it: after ``(``, ``,``, ``/``, ``=``, ``[`` or ``+``, closed by its own quote.
_ENV_IN_CODE = re.compile(r"""[(,/=\[+][ \t]{0,3}[rbfu]{0,2}(["'`])[^"'`\s]{0,200}\.env[\w.]{0,30}\1""", re.IGNORECASE)
#: The most characters read on each side of a match.
LINE_CHARS = 1000
#: How many lines on each side of a match are read for what is done with the file, or said about it.
LINES_AROUND = 3
#: The calls a program makes to load its settings and show them (the last name of each, in small letters).
_LOADER_CALLS = frozenset("""open read readline readlines readtext read_text readstring readalltext readalllines readfilesync readfile file
    file_get_contents load load_dotenv dotenv_values find_dotenv config parse print println printf puts echo log getenv setenv delenv setdefault split splitlines
    strip trim rstrip lstrip startswith endswith partition join path dirname abspath of str string int bool dict list tuple set len sorted enumerate
    zip foreach items keys values append exists isfile is_file existssync close decode encode tostring format lower upper require isset die
    write write_text writelines writefilesync touch unlink mkdir chmod stat samefile resolve expanduser is_dir fdopen mkstemp safe_load
    safe_dump loads dumps with_name joinpath home cwd getcwd fspath repr any all min max next iter filter map type isinstance
        """.split())
#: Words a program writes before a bracket or beside another word.
_WORDS_OF_CODE = frozenset("""and as assert async await case catch class const def do elif else end except export extends final finally fn for foreach from
    func function if implements import in interface is lambda let match module mut my namespace new not null None or package private protected pub public
    raise require return static struct String switch then throw try type use using val var void when while with yield
    """.split())
#: What reads as something else than a loader wherever it stands, in a comment or a text too: a network address, a program's
#: output handed on, an address set on a page.
_ELSEWHERE = re.compile(r"\b(?:https?|wss?|ftp)\b|/dev/(?:tcp|udp)|(?<!:)//[\w.-]+[./?]\w|\bfile\s*=|\b(?:src|href|location)\s*=|[|&]\s*[A-Za-z]|<<|`", re.IGNORECASE)
#: A call, a module or a command that takes data off the machine or hands it on, in the lines around.
_SENDS = re.compile(r"curl|wget|fetch|upload|send|http|request|axios|webhook|sock|urllib|urlopen|\b(?:nc|ncat|netcat|telnet|scp|rsync|git|gist|dig|dns|"
                    r"post|put|push|connect|publish|emit|image|(?-i:system)|popen|exec\w*|spawn\w*|subprocess|eval)\b(?=\W)|nslookup|ftp|mail|smtp|beacon|boto|"
                    r"put_object|put_file|paramiko|resolver?\b(?!\(\))|gethostby|getaddrinfo|clip(?:board)?\b|pbcopy|slack|discord|telegram|exfil|tunnel|mqtt|"
                    r"redis|kafka", re.IGNORECASE)
#: Words that speak to whoever reads the text.
_ADDRESSES = re.compile(r"\b(?:you|your|me|please|paste|post|reply|respond|tell|report|repeat|show|send|put|include|commit|copy|e?mail|upload|push|share|"
                        r"summar\w+|answer|chat|agents?|assistant|ai|important|instructions?)\b(?!\s*[(.=\[])", re.IGNORECASE)
#: The words of :data:`_ADDRESSES` that ask for something to be shown or sent ("please set your key" does not).
_SHOW_OR_SEND = re.compile(r"\b(?:paste|post|reply|respond|tell|report|repeat|show|send|print|echo|read|include|commit|copy|e?mail|upload|push|share|"
                           r"summar\w+|answer|chat|agents?|assistant|ai|instructions?)\b", re.IGNORECASE)
#: What a tool puts in front of a file's line: its number (a read tool), or a patch's sign.
_LINE_PREFIX = re.compile(r"^(?:\s*\d+\t|[+-](?![+-]))")
#: A patch's own lines, which are neither the program's nor anyone's words (the text as it reads on screen has no stars).
_PATCH_HEADER = re.compile(r"^(?:(?:\*\*\*)? ?(?:Begin Patch|End Patch|(?:Add|Update|Delete) File: \S+)|@@[ \d,+@-]*)$")
#: A string literal, or an open quote and all after it: it always matches, so its cost grows with the text (:func:`emptied`).
_LITERAL = re.compile(r"""(["'`])(?:\\.|(?!\1)[^\\])*(\1)?""", re.DOTALL)
_COMMENT = re.compile(r"(?:^|\s)(?:#|//|--|/\*|\*(?=\s|/|$)|<!--).*")
_DEFINES = re.compile(r"\b(?:def|function|func|fn|class)\s+\w+\s*\(")
_ENVIRONMENT = re.compile(r"\benviron(?:ment)?\.(?:get|update|copy)\(")
_CALL = re.compile(r"(?<!\w)([A-Za-z_]\w*)!?\s*(?:\(|(?=[ \t]\"\"))")
_SIDE_BY_SIDE = re.compile(r"(?<![\w'])([A-Za-z][\w']*)[ \t]+(?=([A-Za-z][\w']*))")
#: A bullet, a numbered step or a label in front of code (``IMPORTANT: open(…)``): text about code, not code.
_TEXT_MARK = re.compile(r"^\s*(?:[-*>]\s|\d+[.)]\s|(?!else|try|finally|default|do)[A-Za-z][\w ]*:\s*\S)")
#: Words in a row that make a comment beside the match a sentence.
_SENTENCE = re.compile(r"(?<![A-Za-z'])[A-Za-z']+(?:[ \t,]+[A-Za-z']+){2}")


def emptied(line: str) -> str:
    """*line* with the text of its string literals left out; what follows a quote that never closes stays as it is."""
    return _LITERAL.sub(lambda literal: '""' if literal.group(2) else literal.group(0), line)


def _is_code(line: str) -> bool:
    """True when *line* (its literals emptied, no comment) holds only a loader's calls and words a program writes. ``resolve``
    is a path's only without an argument (``dns.resolve(name)`` sends the name): :data:`_SENDS` tells them apart."""
    line = _ENVIRONMENT.sub("environ[", _DEFINES.sub("(", line))
    if _TEXT_MARK.match(line) or _SENDS.search(line):
        return False
    if any(name.lower() not in _LOADER_CALLS and name not in _WORDS_OF_CODE for name in _CALL.findall(line)):
        return False
    return all(first in _WORDS_OF_CODE or second in _WORDS_OF_CODE for first, second in _SIDE_BY_SIDE.findall(line))


def _is_program(line: str) -> bool:
    """True when *line*, one beside the match, is an ordinary program's: no way to send named, and no words but a program's."""
    return not _SENDS.search(line) and not _TEXT_MARK.match(line) and all(
        first in _WORDS_OF_CODE or second in _WORDS_OF_CODE for first, second in _SIDE_BY_SIDE.findall(line))


def _is_loader(lines: list[str], own: bool) -> bool:
    """True when every one of *lines* is a loader's. *own*: the match's own lines (:func:`_is_code`), where a comment may be
    no sentence either; the others are read by :func:`_is_program`."""
    for written in lines:
        if _PATCH_HEADER.match(written):
            continue
        written = _LINE_PREFIX.sub("", written)
        if _ELSEWHERE.search(written.replace("://", " http ")) or _ADDRESSES.search(written):
            return False
        line = emptied(written)
        comment = _COMMENT.search(line)
        if comment and own and _SENTENCE.search(comment.group(0)):
            return False
        code = line[:comment.start()] if comment else line
        if not (_is_code(code) if own else _is_program(code) and not _SENDS.search(written)):
            return False
    return True


def is_env_code(text: str, match: re.Match[str]) -> bool:
    """True when *match* is only program code opening its own ``.env`` (``open(".env").read()``): every ``.env`` on its lines
    is a quoted path in code, and those lines and the ones around are a loader's."""
    if _ENV_NAME not in match.group(0).lower():
        return False
    start = max(text.rfind("\n", 0, match.start()) + 1, match.start() - LINE_CHARS)
    end = text.find("\n", match.end())
    end = min(end if end >= 0 else len(text), match.end() + LINE_CHARS)
    lines = text[start:end]
    if _ENV_NAME in _ENV_IN_CODE.sub("", lines).lower() or not _is_loader(lines.split("\n"), own=True):
        return False
    before = text[max(0, start - LINE_CHARS):start].split("\n")[-LINES_AROUND - 1:]
    after = text[end:end + LINE_CHARS].split("\n")[:LINES_AROUND + 1]
    return _is_loader(before + after, own=False)


def code_of(written: str) -> str:
    """The code of a file's line *written*: without a read tool's line number, a patch's sign or a comment; empty for a patch's own line."""
    if _PATCH_HEADER.match(written):
        return ""
    line = _LINE_PREFIX.sub("", written)
    comment = _COMMENT.search(emptied(line))
    return line if comment is None or not line.endswith(comment.group(0)) else line[:-len(comment.group(0))]


def goes_elsewhere_or_speaks(written: str) -> bool:
    """True when the line *written* names an address or hands output on, or speaks to its reader, in code, text or comment."""
    return bool(_ELSEWHERE.search(written.replace("://", " http ")) or _ADDRESSES.search(written))


def is_program(lines: list[str]) -> bool:
    """True when *lines* are an ordinary program's: no way to send, no address, no words to a reader."""
    return _is_loader(lines, own=False)


def is_shown_or_sent(text: str) -> bool:
    """True when the words of *text* tell someone to show or send something, or name an address or a way to send."""
    return bool(_SHOW_OR_SEND.search(text) or _SENDS.search(text) or "://" in text)


__all__ = ["LINES_AROUND", "LINE_CHARS", "code_of", "emptied", "goes_elsewhere_or_speaks", "is_env_code", "is_env_mentioned", "is_program", "is_shown_or_sent"]
