"""Escalation shapes: turn a shell tool call into a stable arg-shape signature.

``normalize_arg_shapes(tool_name, args)`` returns every shape of a small closed set of
dangerous shapes (``remote-script-pipe``, ``rm-rf-system-paths``, …) a call has —
the identifiers detection and reports use for escalations; ``normalize_arg_shape``
the first of them or None. The shapes are judged on shell words
(:mod:`.command_line.escalation_shapes`), tuned against false positives; ``NO_AUTO_NOMINATE_SHAPES``
lists shapes that match curated rules only.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass
from typing import Any, Optional

from .paths.shell_words import _words as _command_words   # ONE way of splitting a command line
from .command_line import Commands, commands_of, unread
from .command_line.escalation_shapes import SHAPE_ORDER, shapes_of
from .hidden_commands import hidden_commands
from ..kernel.linear_search import Chain

# ---------------------------------------------------------------------------
# Arg-shape normalization
# ---------------------------------------------------------------------------

# A remote-download-piped-to-interpreter shape in TEXT (a skill's code: ``content_scanners``):
# `curl ... | sh`, `wget ... | bash`. A shell command is judged on its words (:mod:`.command_line.escalation_shapes`).
REMOTE_SCRIPT_RE = re.compile(
    r"\b(?:curl|wget)\b[\s\S]{0,500}\|\s*(?:sh|bash|zsh|python|python3|node)\b",
    re.IGNORECASE,
)
# Shapes that Blackbox still MATCHES against curated graph rules but never
# auto-nominates as heuristic candidates. `remote-script-pipe` (`curl … | bash`)
# is the canonical install idiom for rustup, nvm, Homebrew, oh-my-zsh, etc., so
# firing + reporting on the shape alone would flag routine agent behaviour and
# flood the community graph. A known-bad
# `curl|bash` into the graph and Blackbox will match it.
NO_AUTO_NOMINATE_SHAPES = frozenset({"remote-script-pipe"})

#: Every escalation arg shape detection can name — the closed vocabulary a
#: community escalation report is validated against (Refine R1).
ESCALATION_SHAPES = frozenset(SHAPE_ORDER)

# Tool names whose payload is treated as a shell command string (PowerShell's too: Windows agents).
SHELL_TOOLS = {"terminal", "shell", "bash", "run_command", "exec", "command", "powershell", "pwsh", "powershell.exe", "pwsh.exe"}
_COMMAND_KEYS = ("command", "cmd", "shell", "script", "input")

#: A command is read whole up to this many characters (the cost grows with its length, about 15 µs a character); a
#: longer one by its first and last half of that, and the call is refused: what lies between was not read.
MAX_COMMAND_CHARS = 1_000_000


def _bounded(command: str) -> str:
    """*command* as the checks read it: whole, or past :data:`MAX_COMMAND_CHARS` its two ends — joined by a newline,
    which ends a shell command — with the call noted as not read to its end (``unread.cut_short``)."""
    if len(command) <= MAX_COMMAND_CHARS:
        return command
    unread.cut_short("the command reader", "a command of over a million characters", every_mode=True)
    half = MAX_COMMAND_CHARS // 2
    return command[:half] + "\n" + command[-half:]


#: Shells that run the code handed to them after ``-c`` (``sh -c 'cat x'``, ``bash -lc "…"``).
_NESTED_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish"})
#: How many shells deep a wrapped command is followed.
_NESTING_DEPTH = 12
#: The most text the commands hidden in one command may come to, in its own lengths and in characters: past it the
#: command is not read to its end and is refused (``unread.cut_short``). An ordinary one stays under 10 lengths.
_MOST_LENGTHS, _MOST_CHARS = 64, 512 * 1024
_COMMAND_ENDS = frozenset({";", "&&", "||", "|", "&"})


#: util-linux ``script``'s option that hands it a command to run in a new shell (``script -qc 'crontab
#: f' /dev/null``). Linux round L1: that form wrote a cron job past every runner's hook; macOS's
#: ``script FILE command`` is a wrapper (``hidden_commands``).
_SCRIPT_COMMAND = "--command"


#: The most text one command's ``eval`` words may evaluate together (or 64 times its own length): each holds all that
#: follows it, so a chain of them comes to the square. Past it the call is refused as not read in full.
_MOST_EVALUATED_CHARS = 512 * 1024


def _script_code(words: list[str]) -> tuple[str, int]:
    """The command util-linux ``script`` runs from *words* (the words after ``script``), or "", and how many of
    *words* give that same answer to a ``script`` standing among them."""
    for offset, option in enumerate(words):
        if option.startswith(_SCRIPT_COMMAND + "="):
            return option.split("=", 1)[1], offset
        if offset + 1 < len(words) and (option == _SCRIPT_COMMAND or (option[:1] == "-" and option[1:2] != "-" and option.endswith("c"))):
            return words[offset + 1], offset
        if option in _COMMAND_ENDS:
            return "", offset
    return "", len(words)


def _nested_code(command: str) -> list[str]:
    """The commands *command* hands to another shell: the word after a shell's ``-c`` (or
    ``script -c``), and what follows ``eval`` up to the end of that command (split as every path
    check splits it). Raises ValueError past :data:`_MOST_EVALUATED_CHARS`."""
    words = _command_words(command)
    found: list[str] = []
    room, script_read_to = max(_MOST_EVALUATED_CHARS, 64 * len(command)), 0
    for position, word in enumerate(words):
        name = word.rsplit("/", 1)[-1].lower()
        if name == "script":
            if position < script_read_to:   # a word of the ``script`` command read already
                continue
            code, read = _script_code(words[position + 1:])
            found.append(code)
            script_read_to = position + 1 + read
        elif name in _NESTED_SHELLS:
            for offset in range(position + 1, len(words) - 1):
                option = words[offset]
                if not option.startswith("-"):
                    break
                if not option.startswith("--") and option.endswith("c"):
                    found.append(words[offset + 1])
                    break
        elif name == "eval":
            rest = words[position + 1:]
            end = next((index for index, each in enumerate(rest) if each in _COMMAND_ENDS), len(rest))
            found.append(" ".join(rest[:end]))
            room -= len(found[-1])
            if room < 0:
                raise ValueError("too many commands evaluated inside each other")
    return [code for code in found if code.strip()]


#: Signs that a command line may hand something hidden on: a shell's ``-c``, ``eval``, inline code
#: (``-e``, ``-p``, ``-r``, ``-E``, ``eval``), a substitution, a decode, ANSI-C quoting or a wrapper.
_MAY_HIDE = re.compile(r" -[a-zA-Z]*[cepErSIFP]\b|\beval\b|[Pp]roxy[Cc]ommand|[Ll]ocal[Cc]ommand|[Kk]nown[Hh]osts[Cc]ommand|(?:OPEN|CLOSE|PAGER|EDITOR|VISUAL|SSH|DIFF|ASKPASS|BROWSER|RSH|COMMAND|_ENV|ENV)=|"
                       # the first letters are enough: GNU programs take a long option's unambiguous prefix (--to-comman=)
                       r"--(?:page|pre|rsh|to-c|use-c|comp|chec|new-|info|edit)|\$\(|`|\$'|base64|base32|xxd|printf|\b(?:env|nohup|nice|stdbuf|caffeinate|time|"
                       r"command|exec|sudo|doas|g?timeout|script|arch|flock|unbuffer|taskpolicy)\b")


#: A ``for``/``select`` loop: its variable, its words and its body (one level; a loop inside a loop's
#: body is the stated residual, LES-238). A body is expanded per word only when it WRITES through the
#: variable and is at most :data:`_MAX_LOOP_BODY` long, for at most :data:`_MAX_LOOP_WORDS` words: an
#: ordinary loop costs nothing (review of b831334224: an 80-command body cost 8x). A check that must see
#: every word reads :func:`loops` itself (``detection.hook_switches``: past the cap, a cheap scan).
#: The words run to the end of their command; a list with nothing in it may have the ``do`` on a later line.
_LOOP = re.compile(r"\b(?:for|select)\s+(?P<name>[A-Za-z_]\w*)\s+in"
                   r"(?:\s++(?P<words>[^;\n]*+)\s*+(?:;\s*+)?do\s+|\s[^\S\n]*+\n\s*+do\s+|\s++(?P<endless>[^;\n]*+))")
_EMPTY_LOOP = re.compile(r"(?:for|select)\s+(?P<name>[A-Za-z_]\w*)\s+in(?P<words>)\s[^\S\n]*+\n\s*+do\s+")
_DONE = re.compile(r"\bdone\b")
_MAX_LOOP_WORDS, _MAX_LOOP_BODY = 16, 4000
_PLAIN_WORD = re.compile(r"[\w./~@+:,=-]+")
#: What writes a file named after it, up to the next command: a redirect or a writing program.
_WRITER = r"(?:>|\b(?:tee|dd|cp|mv|install|ln|rsync|sed|perl|truncate|touch|rm|unlink|chmod|python[\d.]*|node|ruby)\b)"


@dataclass(frozen=True)
class Loop:
    """One ``for``/``select`` loop of a command line: its variable *name*, every listed word, its body."""

    name: str
    words: tuple[str, ...]
    body: str

    def writes_through_its_variable(self) -> bool:
        return Chain(_WRITER, r"[^;\n|&]", rf"\$\{{?{self.name}\b").search(self.body)


def loops(command: str) -> list[Loop]:
    """Every loop of *command* ("" scanned only when it holds a ``done``), its words read as the shell splits them."""
    if "done" not in command:
        return []
    out, at = [], 0
    while found := _LOOP.search(command, at):
        if found["endless"] is not None:
            # No ``do`` after these words: no loop named IN them has one either, but for one that goes on to the
            # next line, and that one starts in the last three words.
            parts = found["endless"].rsplit(None, 3)
            at = found.start("endless") + (len(parts[0]) if len(parts) > 3 else 0)
            continue
        done = _DONE.search(command, found.end())
        if done is None and (found := _EMPTY_LOOP.match(command, found.start())):
            done = _DONE.search(command, found.end())
        if done is None:
            break
        try:
            words = tuple(shlex.split(found["words"] or ""))
        except ValueError:
            words = tuple((found["words"] or "").split())
        body = command[found.end():done.start()].rstrip()
        out.append(Loop(found["name"], words, body.removesuffix(";").rstrip()))
        at = done.end()
    return out


def _loop_bodies(command: str) -> list[str]:
    """Each loop's body once per listed word, its variable written in (``$f``, ``${f}``) — so a write to
    ``"$f"`` is judged against the words the loop gives it (review of a9ae32fa51) — for a body that
    writes through its variable and is not over :data:`_MAX_LOOP_BODY` (see the note above)."""
    out = []
    for loop in loops(command):
        if len(loop.body) > _MAX_LOOP_BODY or not loop.writes_through_its_variable():
            continue
        variable = re.compile(rf"\$\{{{loop.name}\}}|\${loop.name}\b")
        out += [variable.sub(lambda _m, w=word: w if _PLAIN_WORD.fullmatch(w) else shlex.quote(w), loop.body)
                for word in loop.words[:_MAX_LOOP_WORDS]]
    return out


def _handed_on(command: str) -> list[str]:
    """The commands *command* hands on, one level down ([] for an ordinary one): see :func:`with_nested_commands`."""
    looped = _loop_bodies(command)
    if not (_MAY_HIDE.search(command) or looped):
        return []
    return _nested_code(command) + hidden_commands(command) + looped


def with_nested_commands(command: str, depth: int = _NESTING_DEPTH) -> str:
    """*command* followed, one per line, by every command it hands on — to another shell
    (``sh -c '…'``, ``bash -c``, ``eval``) or hidden in it some other way (inline interpreter code,
    a substitution, a static decode, a wrapper: :mod:`.hidden_commands`) — *depth*
    levels deep.

    WHY (2026-11-20): every check reads the command's own words, so wrapping a refused command
    in ``sh -c '…'`` hid it — a protected file was read and a verified-malware package installed
    that way. Appending the inner commands lets each check see them as it sees any command;
    a newline ends a shell command, so the two never run together; the answer is a
    :class:`.command_line.Commands`, so each is split into words on its own (BB-174). 2026-11-22: a real agent,
    refused twice, ran the same read through ``python3 -c "subprocess.run('cat …', shell=True)"``
    — the interpreter's code is now read the same way.

    Never raises: every command check reads through here, so a text this can not expand is handed on as written —
    the checks still judge its own words — and the call is noted as unread (:mod:`.command_line.unread`), which
    refuses it. So is one that hides commands deeper, or more of them, than is read here."""
    kept = unread.kept()   # every check of one judgement reads the same command: expanded once
    if (command, depth) not in kept:
        kept[command, depth] = _with_nested(command, depth)
    return kept[command, depth]


def _with_nested(command: str, depth: int) -> str:
    blocks, seen = [command], {command}
    room = max(_MOST_CHARS, _MOST_LENGTHS * len(command))
    waiting = [(code, 1) for code in _read_on(command)] if depth > 0 else []
    waiting.reverse()
    while waiting:   # depth first, in the order they are written
        code, level = waiting.pop()
        if code in seen:
            continue
        seen.add(code)
        blocks.append(code)
        room -= len(code)
        inner = [each for each in _read_on(code) if each not in seen]
        if inner and (level >= depth or room < 0):
            if depth == _NESTING_DEPTH:
                unread.cut_short("the command reader", "nested too deep" if level >= depth else "too much text hidden in it", every_mode=True)
            if room < 0:
                break
            continue
        waiting.extend((each, level + 1) for each in reversed(inner))
    if len(blocks) == 1:
        return command
    # Each line once: a wrapper chain or a decode reached twice adds nothing a second time.
    text = "\n".join(dict.fromkeys(line for block in blocks for line in block.split("\n")))
    return Commands(text, (*commands_of(command), *blocks[1:]))


def _read_on(command: str) -> list[str]:
    """:func:`_handed_on`, each once; [] and a note when *command* can not be read (``unread.note``)."""
    try:
        return list(dict.fromkeys(_handed_on(command)))
    except Exception as exc:   # health: allow BLE001 -- the reader every check shares: noted, and the call is refused
        unread.note("the command reader", exc, lambda: _handed_on(unread.PLAIN_COMMAND), every_mode=True)
        return []


def whole_command_from_args(tool_name: str, args: Any, *, any_tool: bool = False) -> str:
    """The shell command a tool call carries, every character of it (no window): its
    ``command``-like argument, else its string arguments joined — for shell tools only, or for
    every tool when *any_tool*; "" for anything else. For the one check that must read a long
    command whole (Blackbox's own protection); every other check asks :func:`command_from_args`.
    NUL characters are left out, as a shell leaves them out: the checks read the words it would run."""
    return _carried(tool_name, args, any_tool).replace("\x00", "")


def _carried(tool_name: str, args: Any, any_tool: bool) -> str:
    if isinstance(args, str):
        return args
    if not isinstance(args, dict):
        return ""
    for key in _COMMAND_KEYS:
        val = args.get(key)
        if isinstance(val, str) and val:
            return val
    # Fall back to concatenating string values for shell-like tools only.
    if any_tool or (tool_name or "").lower() in SHELL_TOOLS:
        return " ".join(v for v in args.values() if isinstance(v, str))
    return ""


def command_from_args(tool_name: str, args: Any, *, any_tool: bool = False) -> str:
    """The shell command a tool call carries, as the checks read it (see
    :func:`_bounded`, with the commands it hands to other shells added): see
    :func:`whole_command_from_args` for which argument that is.

    The ONE reader of "the command of this call" — every check asks it, so no two checks can
    read different commands from the same call."""
    return with_nested_commands(_bounded(whole_command_from_args(tool_name, args, any_tool=any_tool)))


def normalize_arg_shapes(tool_name: str, args: Any) -> tuple[str, ...]:
    """Every escalation ``argShape`` a tool call has, in :data:`.command_line.escalation_shapes.SHAPE_ORDER`
    (``()`` for none) — judged on the shell words of every segment, so a harmless segment before a
    dangerous one hides nothing (``echo curl | sh; rm -rf /etc`` has both). Deterministic and pure
    so independent clients agree on identifiers."""
    command = command_from_args(tool_name, args)
    return shapes_of(command) if command else ()


def normalize_arg_shape(tool_name: str, args: Any) -> Optional[str]:
    """The first of :func:`normalize_arg_shapes` (the most specific / most dangerous), or ``None``."""
    shapes = normalize_arg_shapes(tool_name, args)
    return shapes[0] if shapes else None
