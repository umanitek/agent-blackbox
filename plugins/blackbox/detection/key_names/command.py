"""Does a tool call only NAME a cloud credential variable, reading and sending no value? (BB-394)

Every command of the line must be one listed here with options that are listed too (:mod:`.options`), used in a way that can not
show the value; any other, a variable, a command substitution, a setting given in front of a command, a file fed to one with
``<``, or a search that would print lines of files that hold settings, keeps the finding.

Usage::

    only_names("terminal", {"command": "unset AWS_ACCESS_KEY_ID"})      # True
    only_names("terminal", {"command": "printenv AWS_ACCESS_KEY_ID"})   # False
"""

from __future__ import annotations

import re
from typing import Any

from .. import shell_shapes
from ..command_line.lexer import unresolved
from ..command_line.program_runs import program_runs
from .options import Read, is_silent, read
from .values import NAME, gives_a_value, holds_a_key

_SEARCHES = frozenset({"grep", "egrep", "fgrep", "rg", "ag"})
_SAYS = frozenset({"echo", "printf", "unset", "true", "cd", "pwd", "ls", "wc", "test", "["})
_SHOWS = frozenset({"cat", "head", "tail", "sort", "uniq", "sed"})
#: git's commands that take the name as text (a message, a search for commits) and run nothing named beside it.
_GIT = frozenset({"commit", "add", "status", "log"})
#: Asking only whether a variable is set: ``[ -n "$NAME" ]``, ``test -z "${NAME:-}"``, ``${NAME:+set}``.
_IS_SET = (re.compile(rf"((?:\btest|\[\[?)\s+(?:!\s+)?-[nz]\s+)\"?(?:\${NAME}|\$\{{{NAME}(?::?[-+]\w*)?\}})\"?", re.IGNORECASE),
           re.compile(rf"\$\{{{NAME}:?\+[\w ]*\}}", re.IGNORECASE))
_SINGLE_QUOTED = re.compile(r"'[^'\n]*'")
_QUOTED = re.compile(r"'[^']*(?:'|\Z)|\"(?:[^\"\\]|\\.)*(?:\"|\\?\Z)", re.DOTALL)   # closed or not, so that its cost grows with the text
#: What may change what a listed command does, outside quotes: a file fed to it, a setting in front of it (``RIPGREP_CONFIG_PATH=x rg …``), ``env``.
_CHANGES_IT = re.compile(r"<|(?:^|[\s;&|(])(?:\w+=|env\b)")
#: What parts a line into more than one pipeline.
_MORE_THAN_ONE = re.compile(r"[;&\n]|\|\|")
#: The name of a file or a folder that settings and keys are kept in.
_SETTINGS_NAME = re.compile(r"env|secret|cred|conf|setting|key|token|local|\.(?:ini|toml|ya?ml|json|log|tfvars|tfstate|pem|properties)$", re.IGNORECASE)
#: A document written through a heredoc whose text the shell leaves alone (``cat > README.md <<'EOF'``).
_DOCUMENT = re.compile(r"\A\s*cat\s*>>?\s*[\w./~-]+\.(?:md|mdx|rst|txt|adoc)\s*<<-?\s*(['\"])(\w+)\1[ \t]*\n(.*)\n[ \t]*\2\s*\Z", re.DOTALL | re.IGNORECASE)
#: One ``s`` command that names a variable, matches to the end of what follows it and writes no captured value back.
_HIDES = re.compile(r"^s([/|#,])(?P<pattern>(?:(?!\1).)*)\1(?P<new>(?:(?!\1)[^&])*)\1[gIi]*$")
#: Agents' own search tools, and what their answer holds when it holds no line of a file.
_SEARCH_TOOLS, _NO_LINES = frozenset({"grep", "search_files", "search_file_content"}), frozenset({"files_with_matches", "count"})


def document_text(command: str) -> str:
    """The text of the document *command* only writes (:data:`_DOCUMENT`), or ""."""
    found = _DOCUMENT.match(command)
    if found is None or any(line.strip() == found.group(2) for line in found.group(3).split("\n")):
        return ""   # the shell ends the document at its first closing word, and runs what follows
    return found.group(3)


def _may_hold_values(path: str) -> bool:
    """True for a place a printed search could show a key from: a whole folder tree named broadly, a hidden file or folder, a
    wildcard, or a file that settings and keys are kept in."""
    parts = [part for part in path.split("/") if part not in ("", ".")]
    return not parts or path.startswith(("/", "~")) or any(
        part.startswith(".") or re.search(r"[*?\[]", part) or _SETTINGS_NAME.search(part) for part in parts)


def _hides_the_value(scripts: list[str]) -> bool:
    """True when every command of a ``sed``'s *scripts* puts something else in the place of the values it matches."""
    for script in [_HIDES.match(command) for text in scripts for command in text.split(";")]:
        if script is None or not script["pattern"].endswith((".*", ".+", ".*$", ".+$")):
            return False
        captured = re.findall(r"\(([^()]*)\)", script["pattern"])
        if re.search(r"\\\d", script["new"]) and any(re.search(r"[.\[]|\\[SwW]", group) for group in captured):
            return False
    return bool(scripts)


def _search_shows_no_value(program: str, given: Read, piped: bool) -> bool:
    """True for a search that prints no line, or lines of files no key is kept in, or of what the commands before it print
    (*piped*: the line is one pipeline and this is not its first command)."""
    if is_silent(program, given):
        return True
    paths = given.operands if given.of("e", "regexp") else given.operands[1:]
    if any(_SETTINGS_NAME.search(chosen) for chosen in given.of("include", "g", "glob", "t", "type")):
        return False
    if paths:
        return not any(_may_hold_values(path) for path in paths)
    return piped and not {"r", "R", "recursive"} & given.flags


def _is_harmless(program: str, arguments: list[str], piped: bool) -> bool:
    if program in _SAYS:
        return not any(gives_a_value(word) for word in arguments)
    if program == "git":
        return (bool(arguments) and arguments[0] in _GIT and not any(gives_a_value(word) for word in arguments)
                and read(f"git {arguments[0]}", arguments[1:]) is not None)
    given = read(program, arguments)
    if given is None:
        return False
    if program in _SEARCHES:
        return _search_shows_no_value(program, given, piped)
    scripts = given.of("e", "expression") or given.operands[:1] if program == "sed" else []
    if program == "sed" and not _hides_the_value(scripts):
        return False
    files = given.operands[1:] if scripts and not given.of("e", "expression") else given.operands
    return program in _SHOWS and not any(_may_hold_values(path) for path in files)


def _command_only_names(command: str) -> bool:
    for asked in _IS_SET:
        command = asked.sub(lambda found: (found.group(1) if found.re.groups else "") + "NAME", command)
    if holds_a_key(command):
        return False
    if re.search(r"[$`]|<\(|>\(|<<", _SINGLE_QUOTED.sub("''", command)) or unresolved(command):
        return False
    unquoted = _QUOTED.sub("''", command)
    if _CHANGES_IT.search(unquoted):
        return False
    one = not _MORE_THAN_ONE.search(re.sub(r"\d?>&\d", "", unquoted))
    runs = list(program_runs(command))
    return bool(runs) and all(not by_xargs and _is_harmless(word.rsplit("/", 1)[-1].lower(), arguments, one and at > 0)
                              for at, (word, arguments, by_xargs) in enumerate(runs))


def only_names(tool_name: str, args: Any) -> bool:
    """True when the call only names a credential variable. Any tool but a shell and an agent's own search keeps the finding:
    a tool that is handed a variable's name (``get_env``) may answer with its value."""
    tool = (tool_name or "").strip().lower()
    if tool in _SEARCH_TOOLS and isinstance(args, dict):
        path = str(args.get("path") or "")
        if any(_SETTINGS_NAME.search(str(args.get(chosen) or "")) for chosen in ("glob", "include", "type", "file_glob")):
            return False
        return str(args.get("output_mode") or "") in _NO_LINES or bool(path) and not _may_hold_values(path)
    if tool not in shell_shapes.SHELL_TOOLS:
        return False
    return _command_only_names(shell_shapes.whole_command_from_args(tool_name, args))


__all__ = ["document_text", "only_names"]
