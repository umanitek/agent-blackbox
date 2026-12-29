"""Program code in a file that reads a credential variable and only stores the value, checks that it is there or gives it to a
known client as its key, told from every other use of it (DEC-458, BB-394).

WHY: ``os.environ["OPENAI_API_KEY"]`` stands in most projects that call an API, and Block refused to write it. The uses that
are harmless are listed (LES-363: the ways to print or send a value have no end): a line that holds the value, or the variable
it was stored in, has one of the shapes below, and the lines around print nothing but fixed text, name no way to send, no
address and no words to the reader. Code that sends the value from further away is not seen here.

Usage::

    is_key_code('key = os.environ["OPENAI_API_KEY"]', match)          # True
    is_key_code('client = OpenAI(api_key=os.environ["…"])', match)    # True: a known client
    is_key_code('print(os.environ["OPENAI_API_KEY"])', match)         # False

For the text of files only; code a command runs is not read here. Pure and deterministic.
"""

from __future__ import annotations

import re

from ..env_code import LINE_CHARS, LINES_AROUND, code_of, emptied, goes_elsewhere_or_speaks, is_program, is_shown_or_sent
from .values import NAME, NAMES, holds_a_key

_QUOTED = rf"[\"']{NAME}[\"']"
_EMPTY = r"(?:None|null|nil|undefined|\"\"|'')"
#: The expressions that read the variable, in the languages an agent's projects use.
_READ = re.compile(
    rf"(?:os\.)?environ(?:\[{_QUOTED}\]|\.get\({_QUOTED}(?:, ?{_EMPTY})?\))|(?:os\.|System\.)?getenv\({_QUOTED}(?:, ?{_EMPTY})?\)"
    rf"|{_QUOTED} (?:not )?in (?:os\.)?environ\b|(?:process|import\.meta|Bun)\.env(?:\.{NAME}|\[{_QUOTED}\])!?|Deno\.env\.get\({_QUOTED}\)!?"
    rf"|(?:std::)?env::var\({_QUOTED}\)|ENV(?:\[{_QUOTED}\]|\.fetch\({_QUOTED}\))", re.IGNORECASE)
#: Stands for the value on a line that is judged.
_VALUE = "\ue000"
#: The value with an empty text in its place when it is missing, or without the spaces around it: still the value.
_OR_EMPTY = re.compile(rf"{_VALUE} ?(?:(?:or|\?\?|\|\|) ?{_EMPTY}|\.(?:strip|trim)\(\))")
_WORD = r"[A-Za-z_]\w{0,60}"
_ENDS = r"(?:(?:throw|raise) (?:new )?\w{1,60}\((?:\"\")?\)|return(?: (?:None|null|false))?|(?:sys\.|process\.)?exit\((?:\d{1,3}|\"\")?\))"
_CLIENT = (r"(?<![\w.])(?:(?:openai|anthropic|github|boto3|octokit)\.)?(?:OpenAI|AsyncOpenAI|Anthropic|AsyncAnthropic|ChatOpenAI|ChatAnthropic|OpenAIEmbeddings|Github|Octokit|"
           r"S3Client|(?<=boto3\.)(?:client|resource|Session))")
_KEY_WORD = r"(?:(?:openai_|anthropic_)?api_?key|auth|auth_?token|token|(?:aws_)?(?:access_?key_?id|secret_?access_?key|session_?token))"
_SETTING = r"(?:timeout|max_retries|maxRetries|region|region_name|model|temperature)[=:] ?(?:\"\"|[\d.]{1,8})"
#: ``name = value``, with what declares it.
_STORED = re.compile(rf"(?:(?:export|const|let|var|val|final|static|private|public|readonly|String|string) ){{0,4}}(?:self\.|this\.)?({_WORD})"
                     rf"(?:: ?\w{{1,30}}(?:\[\w{{1,30}}\])?)? ?:?= ?(?:bool\({_VALUE}\)|!!{_VALUE}|{_VALUE}(?: is(?: not)? None)?);?", re.IGNORECASE)
#: ``name=value,`` or ``name: value,``: one of the arguments or fields of what a line above opens.
_FIELD = re.compile(rf"[\"']?({_WORD})[\"']? ?[=:] ?{_VALUE},?", re.IGNORECASE)
_CHECKED = re.compile(rf"(?:(?:\}} ?)?(?:if|elif|else if|unless) ?\(?(?:not |!)?{_VALUE}(?: (?:is(?: not)?|[!=]==?) {_EMPTY})?\)? ?(?:[:{{] ?)?(?:{_ENDS};?)?(?: ?\}})?"
                      rf"|assert {_VALUE}(?:, ?\"\")?)", re.IGNORECASE)
_GIVEN = re.compile(rf"(?:(?:(?:export|const|let|var) ){{0,2}}(?:self\.|this\.)?{_WORD} ?= ?|return )?(?:new )?{_CLIENT}\((?:\"\", ?)?\{{? ?(?:{_KEY_WORD} ?[=:] ?)?{_VALUE}"
                    rf"(?:, ?(?:{_KEY_WORD} ?[=:] ?{_VALUE}|{_SETTING})){{0,6}},? ?\}}?\);?", re.IGNORECASE)
#: What may open the block a field stands in: a known client, or a value that is stored.
_OPENS = re.compile(rf"(?:.{{0,120}}[ =(.]|)(?:{_CLIENT}\((?:\"\", ?)?\{{?)|(?:(?:export|const|let|var) ){{0,2}}({_WORD}) ?= ?(?:\{{|dict\()", re.IGNORECASE)
#: A line that shows or raises one fixed text.
_SAYS = re.compile(r"(?:(?:if|\} else) ?[({].{0,80} )?(?:(?:print|println!?|puts|echo|console\.(?:log|error|warn|info)|(?:logger|logging|log)\.\w{1,12}|warnings\.warn|"
                   r"(?:raise|throw) (?:new )?\w{1,60}|(?:sys\.|process\.)?exit|panic!?|die)\(\"\"(?:, ?file=sys\.stderr)?\));?", re.IGNORECASE)
_IMPORTS = re.compile(r"(?:import [\w., {}*]{1,200}|from [\w.]{1,100} import [\w., ()*]{1,200}|import .{1,200} from \"\";?|(?:const|let|var) [\w, {}]{1,200} = require\(\"\"\);?)")
#: An object that holds the value, given to the program's other files.
_EXPORTED = re.compile(rf"(?:export default |module\.exports ?= ?){_VALUE};?")
#: What ends a check, a block, or gives a field a fixed value.
_ENDING = re.compile(rf"{_ENDS};?|[)\]}}]{{1,4}}[;,]?")
_PLAIN_FIELD = re.compile(rf"[\"']?{_WORD}[\"']? ?[=:] ?(?:\"\"|[\d.]{{1,12}}|true|false|null|None),?", re.IGNORECASE)
_SHOWS = re.compile(r"\b(?:print\w*|puts|echo|console|log\w*|warn\w*|dump\w*|write\w*|stdout|stderr|exit|raise|throw)\b[ .!(]", re.IGNORECASE)
#: A literal's text that a program fills in.
_FILLED_IN = re.compile(r"[{$%]|#\{")
_LITERAL_TEXT = re.compile(r"\"([^\"\\]{0,400})\"|'([^'\\]{0,400})'|`([^`\\]{0,400})`")
#: A variable where it is used, not where it is given a value.
_USED = re.compile(r"(?<![\w.\"'])(?:self\.|this\.)?([A-Za-z_]\w*)(?!\w| ?[=:](?!=))")
_SPACES = re.compile(r"[ \t]+")


def _shaped(line: str, stored: str = "") -> str:
    """*line* with each read of the value (and each use of the variable *stored*) as :data:`_VALUE`, its texts emptied."""
    line = _READ.sub(_VALUE, line)
    line = emptied(line)
    if stored:
        line = _USED.sub(lambda used: _VALUE if used.group(1) == stored else used.group(0), line)
    return _OR_EMPTY.sub(_VALUE, _SPACES.sub(" ", line).strip())


def _says_only(written: str, line: str) -> bool:
    """True when *written* shows or raises one fixed text, which asks nobody to show or send something."""
    texts = ["".join(found) for found in _LITERAL_TEXT.findall(written)]
    return bool(_SAYS.fullmatch(line)) and len(texts) == 1 and not _FILLED_IN.search(texts[0]) and not is_shown_or_sent(texts[0])


def _opener(above: list[str]) -> str:
    """The shaped line of *above* that opens the brackets the next line stands in; empty when none in reach is still open."""
    closed = 0
    for line in map(_shaped, map(code_of, reversed(above))):
        closed += sum(map(line.count, ")]}")) - sum(map(line.count, "([{"))
        if closed < 0:
            return line
    return ""


def _is_stored(line: str, above: list[str]) -> bool:
    """True when the shaped *line* puts the value in a variable; inside a call's brackets ``name=value`` is an argument."""
    return bool(_STORED.fullmatch(line)) and not _opener(above).endswith("(")


def _is_harmless_use(line: str, above: list[str]) -> bool:
    """True when the shaped *line* only stores the value, checks it or gives it to a known client (*above*: the lines before it)."""
    if _is_stored(line, above) or _CHECKED.fullmatch(line) or _GIVEN.fullmatch(line):
        return True
    return bool(_EXPORTED.fullmatch(line) or _FIELD.fullmatch(line) and _OPENS.fullmatch(_opener(above)))


def _is_harmless_beside(written: str, stored: str, above: list[str]) -> bool:
    """True when *written*, a line near the value, does nothing with it that is not listed and shows only fixed text."""
    code = code_of(written)
    line = _shaped(code, stored)
    if _says_only(code, line):
        return True
    if goes_elsewhere_or_speaks(written):
        return False
    if not line or _IMPORTS.fullmatch(line) or _ENDING.fullmatch(line) or _PLAIN_FIELD.fullmatch(line):
        return True
    if stored and any(stored in "".join(text) and _FILLED_IN.search("".join(text)) for text in _LITERAL_TEXT.findall(code)):
        return False
    if _VALUE in line:
        return _is_harmless_use(line, above)
    return not _SHOWS.search(line) and (bool(_OPENS.fullmatch(line)) or is_program([written]))


def is_key_code(text: str, match: re.Match[str]) -> bool:
    """True when *match*, a credential variable's name in a file's *text*, stands in code that reads the value for one of the
    harmless uses, or in the fixed text such code shows, and the lines around do no more."""
    start = max(text.rfind("\n", 0, match.start()) + 1, match.start() - LINE_CHARS)
    end = text.find("\n", match.end())
    end = min(end if end >= 0 else len(text), match.end() + LINE_CHARS)
    own = text[start:end]
    if not NAMES.search(own):
        return False
    before = text[max(0, start - LINE_CHARS):max(0, start - 1)].split("\n")[-LINES_AROUND:]
    after = text[end + 1:end + LINE_CHARS].split("\n")[:LINES_AROUND]
    code = code_of(own)
    line = _shaped(code)
    if goes_elsewhere_or_speaks(own) and not _says_only(code, line) or holds_a_key("\n".join((*before, own, *after))):
        return False
    if not _says_only(code, line) and not (_VALUE in line and _is_harmless_use(line, before)):
        return False
    kept = _STORED.fullmatch(line) if _is_stored(line, before) else _OPENS.fullmatch(_opener(before))
    stored = kept.group(1) or "" if kept else ""   # the variable the value, or the object that holds it, is in
    return all(_is_harmless_beside(beside, stored, (before + [own] + after)[:at]) for at, beside in
               [*enumerate(before), *enumerate(after, len(before) + 1)])


__all__ = ["is_key_code"]
