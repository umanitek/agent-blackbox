"""The commands a command line runs that its own words do not show — read so every check sees them.

Every check reads a command's words (``shell_shapes.command_from_args``). A refused command that is
wrapped stays the same command, only hidden: real agents, refused twice, routed round File Shield
on their own this way (OpenCode with a hosted model, 2026-11-22). This module finds what such a
command line will really run and hands it back as more command lines, judged like any other:

* a command an interpreter is told to run — the string literals of inline code
  (``python3 -c``, ``node -e/-p``, ``ruby -e``, ``perl -e/-E``, ``php -r``, ``bun -e``,
  ``deno eval``, ``osascript -e`` and its ``do shell script "…"``): each literal is read as a
  command (``subprocess.run('cat …', shell=True)``) and, through the path checks, as a path;
* a command substitution — ``$(…)`` and backticks — read on its own, and the line with every
  STATICALLY decodable substitution replaced by what it prints;
* a static decode — ``echo|printf LITERAL | base64 -d`` (``--decode``, ``-D``), ``| xxd -r [-p]``,
  ``printf`` escapes of a literal, ``$'\\x…'`` quoting, and in code ``bytes.fromhex``,
  ``b64decode``, ``unhexlify``, ``atob``, ``Buffer.from(…, "base64"|"hex")`` of a literal: the
  decoded text is read as a command, and the line is read again with the decode replaced by
  ``echo 'DECODED'`` (so ``… | base64 -d | xargs cat`` is the ``xargs cat`` the path checks know);
* a program started through a wrapper — ``env [VAR=…] cmd``, ``nohup``, ``timeout N``, ``nice``,
  ``stdbuf``, ``caffeinate``, ``time``, ``command``, ``exec``, ``sudo``/``doas`` with options:
  the wrapped command on its own.

``sh -c`` / ``bash -c`` / ``zsh -c`` and ``eval`` stay in :mod:`.shell_shapes`, which calls
:func:`hidden_commands` for each command it reads, so all of these nest (``eval "$(echo … | base64
-d)"``).

**Limits, said plainly (Layer 1):** only what is written IN the command line is seen. A decode
of something not written there (a file, the network, an environment variable set elsewhere), a
path assembled at run time from pieces (``Path.home().joinpath("Docu" + "ments")``), a script
file the command runs — none of that is visible to a hook; the OS sandbox (Layer 2) is what stops
those. Everything here is bounded: at most :data:`MAX_LITERALS` literals of at most
:data:`MAX_LITERAL_CHARS` each, :data:`MAX_DECODED_CHARS` decoded.

Usage::

    hidden_commands("python3 -c \\"import os; os.system('cat ~/.ssh/id_rsa')\\"")
    # -> ["import os; os.system('cat ~/.ssh/id_rsa')", "cat ~/.ssh/id_rsa"]   (code first, then literals)

Pure and deterministic; reads no files.
"""

from __future__ import annotations

import re

from .paths.shell_scripts import MAX_DECODED_CHARS, _INTERPRETERS, _decode_bytes, _resolved, _unescape
from .command_line.lexer import unresolved
from .paths.shell_words import _SEPARATORS, _words

#: The most string literals of one piece of inline code read as commands.
MAX_LITERALS = 64
#: The longest literal read (longer ones are data, not a command).
MAX_LITERAL_CHARS = 4096
#: The most hidden commands one command line yields.
MAX_HIDDEN = 128

#: A quoted string in code: single, double or backtick quotes, escapes respected.
_LITERAL = re.compile(r"""(['"`])((?:\\.|(?!\1)[^\\]){1,""" + str(MAX_LITERAL_CHARS) + r"""}?)\1""", re.DOTALL)
#: A decode of a literal written in code (Python, JS, Ruby, Perl): the call, then its literal.
_CODE_DECODE = re.compile(
    r"""(?P<call>fromhex|unhexlify|a2b_hex|b16decode|b64decode|b32decode|urlsafe_b64decode|decodebytes|atob|decode64|unpack1?|Buffer\.from)"""
    r"""\s*\(\s*b?(?P<quote>['"])(?P<data>[A-Za-z0-9+/=_\-\s]{4,""" + str(MAX_DECODED_CHARS * 2) + r"""})(?P=quote)(?P<rest>[^)]{0,40})\)""")
#: ``echo|printf LITERAL | base64 -d`` / ``| xxd -r -p`` — a decode wholly written in the line.
_PIPE_DECODE = re.compile(
    r"""(?P<head>\b(?:echo|printf)\s+(?:-[neE]+\s+)*(?P<quote>['"]?)(?P<data>[A-Za-z0-9+/=_\-]{4,""" + str(MAX_DECODED_CHARS * 2) + r"""})(?P=quote))"""
    r"""\s*\|\s*(?P<tool>base64\s+(?:-d|--decode|-D)\b|base32\s+(?:-d|--decode)\b|xxd\s+(?:-r\s+-p|-p\s+-r|-rp|-pr|-r)\b)""")
#: ``printf 'ESCAPES'`` (``\\x2f``, ``\\057``) — a decode the shell itself does.
_PRINTF_ESCAPES = re.compile(r"""\bprintf\s+(?:--\s+)?(?P<quote>['"])(?P<data>(?:\\(?:x[0-9A-Fa-f]{1,2}|[0-7]{1,3})|[^'"\\]){1,""" + str(MAX_DECODED_CHARS) + r"""})(?P=quote)""")
#: ``$'…'`` ANSI-C quoting, which the shell decodes before the command runs.
_ANSI_C = re.compile(r"""\$'((?:\\.|[^'\\]){1,""" + str(MAX_DECODED_CHARS) + r"""})'""")
#: Wrappers that run the command after their own options; the value each option takes, if any.
_WRAPPERS = {"env": ("-u", "-C", "-S", "--unset", "--chdir"), "nohup": (), "nice": ("-n",), "stdbuf": ("-i", "-o", "-e"),
             "caffeinate": ("-t", "-w"), "time": (), "command": (), "exec": ("-a",), "sudo": ("-u", "-g", "-C", "-D", "-h", "-p", "-U"),
             "doas": ("-u", "-C"), "timeout": ("-s", "-k", "--signal", "--kill-after"), "gtimeout": ("-s", "-k"),
             # security round 7: ``script -q /dev/null crontab c.txt`` wrote a cron job (script(1) runs the
             # command after its typescript file); arch, flock, unbuffer and taskpolicy run theirs the same way.
             "script": ("-t", "-T"), "arch": ("-arch", "-e"), "flock": ("-w", "-E", "--timeout", "--conflict-exit-code"),
             "unbuffer": (), "taskpolicy": ("-c", "-d", "-g", "-t", "-l")}
#: Wrappers whose first plain word is a value, not the command (``timeout 5 cat …``, ``script FILE cmd``,
#: ``flock LOCKFILE cmd``).
_TAKES_VALUE_FIRST = frozenset({"timeout", "gtimeout", "script", "flock"})


def _quoted(text: str) -> str:
    """*text* as one shell word: as it is when it needs no quoting (so it also reads right where it
    lands inside double quotes, ``cat "$(…)"``), else single-quoted."""
    if re.fullmatch(r"[\w@%+=:,./~-]+", text):
        return text
    return "'" + text.replace("'", "'\\''") + "'"


def _substitutions(command: str) -> list[tuple[int, int, str]]:
    """``(start, end, inner)`` for each ``$(…)`` (parentheses balanced, quotes respected) and each
    backtick pair in *command*, outermost first."""
    found: list[tuple[int, int, str]] = []
    index, length = 0, len(command)
    while index < length and len(found) < MAX_HIDDEN:
        if command.startswith("$(", index) and not command.startswith("$((", index):
            depth, position, quote = 1, index + 2, ""
            while position < length and depth:
                char = command[position]
                if quote:
                    quote = "" if char == quote else quote
                elif char in "'\"":
                    quote = char
                elif char == "(":
                    depth += 1
                elif char == ")":
                    depth -= 1
                position += 1
            if depth == 0:
                found.append((index, position, command[index + 2:position - 1]))
                index = position
                continue
        elif command[index] == "`":
            close = command.find("`", index + 1)
            if close > index:
                found.append((index, close + 1, command[index + 1:close]))
                index = close + 1
                continue
        index += 1
    return found


#: A word ``echo`` prints as written: nothing the shell decides at run time but the home folder.
_LITERAL_WORD = re.compile(r"(?:[^$`(){}*?\[\]]|\$HOME\b|\$\{HOME\})*")


def _echoed(inner: str) -> str:
    """What ``echo WORDS`` / ``printf %s WORDS`` of literal words prints (``$(echo ~)`` is ``~``), else ""."""
    words = _words(inner)
    if words[:1] == ["printf"] and words[1:2] in (["%s"], ["%s\\n"], ["%s\n"]):
        words = ["echo", *words[2:]]
    if words[:1] != ["echo"] or len(words) < 2 or any(word in _SEPARATORS for word in words):
        return ""
    printed = [word for word in words[1:] if word not in ("-n", "-e", "-E")]
    return " ".join(printed) if printed and all(_LITERAL_WORD.fullmatch(word) for word in printed) else ""


def _static_value(inner: str) -> str:
    """What a substitution's command *inner* prints, when that is fixed by the line alone: a
    decode of a literal, ``printf`` escapes, or ``echo`` of literal words ("" when it is not)."""
    inner = inner.strip()
    echoed = _echoed(inner)
    if echoed:
        return echoed
    pipe = _PIPE_DECODE.fullmatch(inner)
    if pipe:
        return _decode_bytes(pipe.group("data"), _tool_kind(pipe.group("tool")))
    printf = _PRINTF_ESCAPES.fullmatch(inner)
    if printf:
        return _unescape(printf.group("data"))
    return ""


def _tool_kind(tool: str) -> str:
    return "hex" if tool.startswith("xxd") else "base32" if tool.startswith("base32") else "base64"


def _shell_decodes(command: str) -> list[str]:
    """Commands that only appear once the shell has decoded what the line spells out."""
    out: list[str] = []
    resolved = command
    for start, end, inner in reversed(_substitutions(command)):
        out.append(inner)   # what it runs, judged on its own
        value = _static_value(inner)
        if value:
            if not _echoed(inner.strip()):
                out.append(value)   # a decoded command handed to eval or a shell
            resolved = resolved[:start] + _quoted(value) + resolved[end:]
    for match in _PIPE_DECODE.finditer(command):
        value = _decode_bytes(match.group("data"), _tool_kind(match.group("tool")))
        if value:
            out.append(value)   # ``… | base64 -d | sh``
            resolved = resolved.replace(match.group(0), "echo " + _quoted(value), 1)
    for match in _PRINTF_ESCAPES.finditer(command):
        value = _unescape(match.group("data"))
        if value and value != match.group("data"):
            resolved = resolved.replace(match.group(0), "printf " + _quoted(value), 1)
    for match in _ANSI_C.finditer(command):
        value = _unescape(match.group(1))
        if value:
            resolved = resolved.replace(match.group(0), _quoted(value), 1)
    return out + ([resolved] if resolved != command else [])


#: A program started from an argv list in code: Python's ``subprocess.run([…])`` / ``Popen([…])`` /
#: ``os.execv(p, […])``, and node's ``spawn('x', […])`` / ``execFile`` (the program first, then its list).
_ARGV_LIST = re.compile(r"""\b(?:run|call|check_call|check_output|Popen|getoutput|exec[lv]p?e?|spawn[lv]p?e?)\s*\(\s*\[(?P<items>[^\]]{1,2000})\]""")
_NODE_SPAWN = re.compile(r"""\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(\s*(?P<first>(['"`])(?:\\.|(?!\2)[^\\]){1,256}\2)\s*,\s*\[(?P<items>[^\]]{0,2000})\]""")


def _argv_commands(code: str) -> list[str]:
    """The command lines *code* starts from argv lists (security round 7: ``subprocess.run(['cron' +
    'tab', 'c.txt'])`` wrote a cron job; *code* is read after :func:`_resolved` joined its literals):
    each literal item a word, any other item a ``_`` placeholder."""
    out = []
    for match in list(_ARGV_LIST.finditer(code)) + list(_NODE_SPAWN.finditer(code)):
        items = ([match.group("first")] if "first" in match.re.groupindex else []) + match.group("items").split(",")
        words = []
        for item in items:
            literal = _LITERAL.fullmatch(item.strip())
            words.append(_quoted(_unescape(literal.group(2)) or literal.group(2)) if literal else "_")
        if words and words[0] != "_":
            out.append(" ".join(words))
    return out


def code_commands(code: str, interpreter: str = "", argv: tuple[str, ...] = ()) -> list[str]:
    """The commands and paths inline *code* spells out: each string literal (a command it may run,
    a path it may open), each literal it decodes from base64 or hex, and — with what the code
    builds statically written out (its *argv*, joined literals: ``'cron' + 'tab'``) — each joined
    literal and each command it starts from an argv list."""
    out: list[str] = []
    for match in _CODE_DECODE.finditer(code):
        call, data, rest = match.group("call"), match.group("data"), match.group("rest").lower()
        hexed = call in ("fromhex", "unhexlify", "a2b_hex", "b16decode") or "hex" in rest or (call.startswith("unpack") and "h" in rest)
        value = _decode_bytes(data, "hex" if hexed else "base32" if call == "b32decode" else "base64")
        if value:
            out.append(value)
    resolved = _resolved(interpreter, code, argv)
    for text in (code, resolved) if resolved != code else (code,):
        for index, match in enumerate(_LITERAL.finditer(text)):
            if index >= MAX_LITERALS:
                break
            literal = match.group(2)
            if literal.strip():
                out.append(_unescape(literal) or literal)
    return out + _argv_commands(resolved)


#: A word that sets a variable for the command after it (``LC_ALL=C sort``).
_SETS_VARIABLE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def program_index(words: list[str]) -> int:
    """Where the program one simple command *words* runs stands: past ``NAME=value`` words and
    every wrapper (``sudo -u root``, ``env A=1``, ``timeout 5``, ``nohup``…) with its options and
    values; ``len(words)`` when it runs none."""
    index = 0
    while index < len(words):
        if _SETS_VARIABLE.match(words[index]):
            index += 1
            continue
        name = words[index].rsplit("/", 1)[-1].lower()
        if name not in _WRAPPERS:
            return index
        takes_value, value_first = _WRAPPERS[name], name in _TAKES_VALUE_FIRST
        index += 1
        while index < len(words) and (words[index].startswith("-") or value_first or (name == "env" and "=" in words[index])):
            if not words[index].startswith("-") and not (name == "env" and "=" in words[index]):
                value_first = False   # ``timeout 5``: the value, then the command
            index += 2 if words[index] in takes_value else 1
    return index


def _wrapped(words: list[str], index: int) -> str:
    """The command a wrapper at *index* runs (``env A=1 cat x`` → ``cat x``), "" when none."""
    name = words[index].rsplit("/", 1)[-1].lower()
    takes_value = _WRAPPERS[name]
    position, value_first = index + 1, name in _TAKES_VALUE_FIRST
    while position < len(words):
        word = words[position]
        if word in _SEPARATORS:
            return ""
        if word.startswith("-"):
            position += 2 if word in takes_value else 1
            continue
        if name == "env" and "=" in word:
            position += 1
            continue
        if value_first:
            value_first, position = False, position + 1
            continue
        break
    end = next((at for at in range(position, len(words)) if words[at] in _SEPARATORS), len(words))
    return " ".join(_quoted(word) if re.search(r"\s", word) else word for word in words[position:end])


#: Variables whose value a program RUNS as a command (``LESSOPEN='|cmd %s' less f``, ``PAGER=cmd git log``,
#: ``GIT_SSH_COMMAND=cmd git push``), and options whose value is a command (``ag --pager=cmd``,
#: ``rg --pre=cmd``, ``tar --to-command=cmd``, ``rsync -e cmd``) — pentest 2026-12-03: a command hidden
#: there moved a protected folder's parent while no check read it.
COMMAND_VARIABLES = frozenset({"LESSOPEN", "LESSCLOSE", "PAGER", "GIT_PAGER", "MANPAGER", "SYSTEMD_PAGER", "EDITOR", "VISUAL",
                               "GIT_EDITOR", "GIT_SSH_COMMAND", "GIT_SSH", "GIT_EXTERNAL_DIFF", "GIT_ASKPASS", "SSH_ASKPASS",
                               "SUDO_ASKPASS", "BROWSER", "RSYNC_RSH", "PROMPT_COMMAND", "BASH_ENV", "ENV", "FZF_DEFAULT_COMMAND"})
COMMAND_OPTIONS = frozenset({"--pager", "--pre", "--rsh-command", "--rsh", "--to-command", "--use-compress-program",
                             "--compress-program", "--checkpoint-action", "--new-volume-script", "--info-script", "--editor"})
#: Options whose value is a command only for one program (``rsync -e``, ``tar -I``).
_PROGRAM_COMMAND_OPTIONS = {"rsync": ("-e",), "tar": ("-I", "-F"), "gtar": ("-I", "-F"), "bsdtar": ("-I",)}


def _command_value(value: str) -> str:
    """The command in a variable's or option's value: LESSOPEN's ``|cmd %s`` / ``||cmd %s`` read as
    ``cmd``, tar's ``exec=cmd`` as ``cmd``."""
    value = value.strip().strip("'\"")
    value = re.sub(r"^(?:\|\|?|exec=)", "", value)
    return value.replace("%s", "").strip()


def _valued_commands(words: list[str]) -> list[str]:
    """The commands hidden in :data:`COMMAND_VARIABLES` assignments and :data:`COMMAND_OPTIONS` values."""
    found: list[str] = []
    program = ""
    for index, word in enumerate(words):
        if word in _SEPARATORS:
            program = ""
            continue
        name, has_value, value = word.partition("=")
        if has_value and name in COMMAND_VARIABLES:
            found.append(_command_value(value))
            continue
        if not program and not _SETS_VARIABLE.match(word):
            program = word.rsplit("/", 1)[-1].lower()
        option_values = COMMAND_OPTIONS | set(_PROGRAM_COMMAND_OPTIONS.get(program, ()))
        if has_value and name in option_values:
            found.append(_command_value(value))
        elif word in option_values and index + 1 < len(words):
            found.append(_command_value(words[index + 1]))
    return [each for each in found if each]


def hidden_commands(command: str) -> list[str]:
    """Every command *command* runs that its own words do not show (see the module doc), each
    once, at most :data:`MAX_HIDDEN`. Empty for an ordinary command."""
    if not command:
        return []
    found: list[str] = _shell_decodes(command)
    words = _words(command)
    found.extend(_valued_commands(words))
    for index, word in enumerate(words):
        name = word.rsplit("/", 1)[-1].lower()
        if name in _INTERPRETERS:
            options = _INTERPRETERS[name]
            end = next((at for at in range(index + 1, len(words)) if words[at] in _SEPARATORS), len(words))
            for position in range(index + 1, end - 1):
                if words[position] in options:
                    found.extend(code_commands(words[position + 1], name, tuple(words[position + 2:end])))
        elif name in _WRAPPERS:
            found.append(_wrapped(words, index))
    seen = {command}
    out = []
    for each in found:
        each = each.strip()
        if each and each not in seen:
            seen.add(each)
            out.append(each)
    return out[:MAX_HIDDEN]


#: A decode or a run-time spelling whose input is NOT a literal on the line (a variable, a file,
#: another command's output): what it produces cannot be known from the line.
_DYNAMIC_DECODE = re.compile(r"\b(?:base64|base32)\s+(?:-d|--decode|-D)\b|\bxxd\s+-r|\bopenssl\s+(?:enc|base64)\b[^|;&]*\s-d\b|\brev\b|"
                             r"\b(?:fromhex|unhexlify|b64decode|b32decode|atob|decode64)\s*\(\s*[A-Za-z_$]|\bchr\s*\(|String\.fromCharCode")


#: A variable the shell rewrites at run time — trimmed (``${HOME%/*}``), replaced, sliced, made
#: conditional (``${X:+…}``) or named indirectly — whose result the line does not spell out.
_RUN_TIME_PARAMETER = re.compile(r"\$\{(?:[!#][A-Za-z_]|[A-Za-z_][A-Za-z0-9_]*(?::?\+|[%#/^,@]|:\s*-?\d))")


def undecidable(command: str) -> bool:
    """True when *command* builds part of what it runs or opens at run time in a way this module
    cannot read off the line: a substitution whose output is not fixed (``$(cat list | base64
    -d)``), a decode of something that is not a literal, a variable rewritten at run time
    (``${HOME%/*}``) or a brace group too large to expand (``command_line.lexer.unresolved``). File Shield flags such a command —
    with that reason — when it also names the folder that holds a protected item."""
    if any(not _static_value(inner) for _start, _end, inner in _substitutions(command)):
        return True
    if _RUN_TIME_PARAMETER.search(command) or any(unresolved(line) for line in command.split("\n")):
        return True
    rest = _PIPE_DECODE.sub(" ", command)   # a decode of a literal is read, not unknown
    rest = _CODE_DECODE.sub(" ", rest)
    return bool(_DYNAMIC_DECODE.search(rest))


__all__ = ["MAX_DECODED_CHARS", "MAX_HIDDEN", "MAX_LITERALS", "MAX_LITERAL_CHARS", "code_commands", "hidden_commands", "program_index",
           "undecidable"]
