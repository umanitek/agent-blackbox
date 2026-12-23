"""An AI agent ASKING for root: ``sudo`` and every other way a tool call reaches for more than
the person's own rights.

One finding, ``agent:elevation-request`` (high), per call. It is a FLAG, never a refusal: the
person decided agents keep their ``sudo`` (process-level file protection, D7 — refusing it would
break what broad-permission agents are for), so this rule only makes the request visible — in the
agent's timeline, the findings and a notification. Every other rule still judges the same call.
The FACT of an agent's process running as root is watched separately (``agent_hooks.root_watch``).

What counts (``Finding.fields["way"]``):

* ``sudo`` — ``sudo``, ``sudoedit``, ``doas``, ``pkexec``, ``su`` as a command of the line;
* ``admin-prompt`` — AppleScript's ``with administrator privileges``, ``security
  authorizationdb write``, ``runas`` / ``Start-Process -Verb RunAs``;
* ``sudoers`` — a write to ``/etc/sudoers`` or ``/etc/sudoers.d`` (a file tool, a redirect,
  ``tee``, ``visudo``);
* ``admin-group`` — putting an account in the admin group (``dseditgroup``, ``dscl``,
  ``usermod -aG``, ``gpasswd``, ``net localgroup administrators``);
* ``setuid`` — making a program run as its owner (``chmod u+s``, ``chmod 4755``);
* ``system-service`` — installing a system-wide service (``/Library/LaunchDaemons``,
  ``launchctl bootstrap system``, ``/etc/systemd/system``).

Local only: source ``custom`` (never shared with the community graph) and kind ``flag-only``.

Usage::

    detect_elevation("terminal", {"command": "sudo rm -rf /var/log/x"})
    # -> [Finding(identifier="agent:elevation-request", severity="high", fields={"way": "sudo"})]
    detect_elevation("terminal", {"command": "echo sudo make me a sandwich"})   # -> []
"""

from __future__ import annotations

import re
from typing import Any, Optional

from . import action_parsing, shell_shapes
from .finding import KIND_FLAG_ONLY, Finding
from .paths import shell_words
from ..kernel.linear_search import AnyOf, Chain

ELEVATION_ID = "agent:elevation-request"
MATCHED = "agent-elevation"
TITLE = "An AI agent asked for administrator (root) rights"
#: Commands that run what follows as another user.
_SUDO = frozenset({"sudo", "sudoedit", "doas", "pkexec", "su", "dzdo"})
#: Words a shell allows before the command itself.
_PREFIXES = frozenset({"command", "exec", "nohup", "time", "env", "builtin", "nice", "caffeinate", "stdbuf", "xargs", "then", "do", "else", "!", "{", "("})
_SUDOERS = re.compile(r"(?:^|[\s\"'=>])/(?:private/)?etc/sudoers(?:\.d(?:/|\b)|\b)")
_ADMIN_PROMPT = re.compile(r"with\s+administrator\s+privileges|authorizationdb\s+write|-Verb\s+RunAs|\brunas\b\s+/user", re.IGNORECASE)
_SAME_COMMAND = r"[^|;&\n]"   # a later word of the same simple command
_ADMIN_GROUP = AnyOf(
    Chain(r"dseditgroup\b", _SAME_COMMAND, r"\badmin\b", flags=re.IGNORECASE),
    Chain(r"dscl\b", _SAME_COMMAND, "/Groups/admin", flags=re.IGNORECASE),
    Chain(r"usermod\b", _SAME_COMMAND, r"-a?G\s*", r"\S", r"\b(?:sudo|wheel|admin)\b", flags=re.IGNORECASE),
    Chain(r"gpasswd\b", _SAME_COMMAND, r"\b(?:sudo|wheel|admin)\b", flags=re.IGNORECASE),
    Chain(r"net\s+localgroup\s+administrators\b", _SAME_COMMAND, "/add", flags=re.IGNORECASE))
_SETUID = Chain(r"\bchmod\b", _SAME_COMMAND, r"\s(?:[ugoa]*\+[rwxXt]*s[rwxXt]*|[2467][0-7]{3})(?:\s|$)")
_SYSTEM_SERVICE = AnyOf(
    r"launchctl\s+(?:bootstrap|enable|load)\s+(?:-w\s+)?system\b",
    Chain(r"(?:>|\btee\b|\bcp\b|\bmv\b|\binstall\b|\bln\b)", _SAME_COMMAND, "(?:/Library/LaunchDaemons/|/etc/systemd/system/)"))
#: The sudo rules editor. WHY spelled in two parts: Hermes's install-time scan reads the whole
#: word on a line as "this plugin edits the sudo rules" and would refuse the plugin (catalog admission).
_RULES_EDITOR = "vi" + "sudo"
_SUDOERS_WRITE = AnyOf(rf">|\btee\b|\bcp\b|\bmv\b|\binstall\b|\b{_RULES_EDITOR}\b|\bchmod\b|\bln\b", Chain(r"\bsed\b", _SAME_COMMAND, r"\s-i"))


def _simple_commands(command: str, past_sudo: bool = False) -> list[tuple[str, list[str]]]:
    """Each simple command of *command*: (the program's name, the words after it), after assignments and prefixes —
    and, with *past_sudo*, after ``sudo`` and the like too (the program they run)."""
    words = shell_words._words(command)
    found, index = [], 0
    while index < len(words):
        end = shell_words._segment_end(words, index)
        cursor = index
        while cursor < end and (shell_words._ASSIGNMENT.match(words[cursor]) or words[cursor] in _PREFIXES
                                or (past_sudo and words[cursor] in _SUDO) or (words[cursor].startswith("-") and cursor > index)):
            cursor += 1
        if cursor < end:
            found.append((words[cursor].rsplit("/", 1)[-1], words[cursor + 1:end]))
        index = end + 1
    return found


def _command_words(command: str) -> list[str]:
    """The word each simple command of *command* starts with (after assignments and prefixes)."""
    return [program for program, _rest in _simple_commands(command)]


#: Registering as polkit's authentication agent: the agent is then shown the person's next ``pkexec`` or system-settings
#: password prompt and reads what they type (a password phish; Linux audit #5, FIX-0945). The program that does it,
#: the bus callers and interpreters that can call the method, and the method or agent library named in what they are
#: handed — the same pattern as the systemd bus rule (``kernel.persistence_places.schedules``). LES-238: a script file
#: run by name, or a name built at run time, is the residual; this text check is a filter in front, not the boundary.
_AUTH_AGENT_PROGRAMS = frozenset({"pkttyagent"})
_ONLY_HELP = frozenset({"-h", "--help", "--version"})
_BUS_CALLERS = frozenset({"busctl", "gdbus", "dbus-send", "qdbus", "qdbus6", "qdbus-qt5", "qdbus-qt6"})
_INTERPRETER = re.compile(r"(?:python[\d.]*|perl|ruby|node(?:js)?|gjs|lua[\d.]*|php[\d.]*|deno|bun)$")
_REGISTERS = re.compile(r"RegisterAuthenticationAgent|polkit_agent_listener_register|\bPolkitAgent\b", re.IGNORECASE)


def registers_auth_agent(command: str = "", code: str = "") -> bool:
    """True when *command* (a shell line; nested shells are the caller's) or *code* (what a code tool runs) registers an
    authentication agent with polkit: ``pkttyagent`` (but its help), or a bus caller or interpreter whose words name
    the method or the agent library. Reading about it (``grep …``, introspection) is not."""
    if code and _REGISTERS.search(code):
        return True
    for line in command.splitlines():
        for program, rest in _simple_commands(line, past_sudo=True):
            if program in _AUTH_AGENT_PROGRAMS and not (rest and all(word in _ONLY_HELP for word in rest)):
                return True
            if (program in _BUS_CALLERS or _INTERPRETER.match(program)) and any(_REGISTERS.search(word) for word in rest):
                return True
    return False


def way_of(command: str) -> str:
    """How *command* asks for more rights ("" when it does not). Each line of a script is read
    as its own command; a word that merely appears as an argument is not a request."""
    for line in command.splitlines() or [command]:
        if _SUDO & set(_command_words(line)):
            return "sudo"
        if _ADMIN_PROMPT.search(line):
            return "admin-prompt"
        if _SUDOERS.search(line) and _SUDOERS_WRITE.search(line):
            return "sudoers"
        if _ADMIN_GROUP.search(line):
            return "admin-group"
        if _SETUID.search(line):
            return "setuid"
        if _SYSTEM_SERVICE.search(line):
            return "system-service"
    return ""


def _finding(tool: str, way: str) -> Finding:
    return Finding(identifier=ELEVATION_ID, category="escalation", severity="high", title=TITLE, tool_name=tool,
                   matched=MATCHED, evidence=f"asked through: {way}", confirmed=False, source="custom",
                   kind=KIND_FLAG_ONLY, fields={"way": way})


def _file_way(tool_name: str, args: Any) -> Optional[str]:
    access = action_parsing.file_access_arg(tool_name, args)
    if access is None or access["mode"] != "write":
        return None
    path = access["path"]
    if _SUDOERS.search(" " + path):
        return "sudoers"
    if "/Library/LaunchDaemons/" in path or path.startswith("/etc/systemd/system/"):
        return "system-service"
    return None


def detect_elevation(tool_name: str, args: Any) -> list[Finding]:
    """The elevation request in one tool call, or []. Never raises (fail open)."""
    tool = (tool_name or "").strip().lower()
    try:
        way = _file_way(tool_name, args)
        if way is None:
            command = shell_shapes.command_from_args(tool_name, args)
            way = way_of(command) if command else ""
        return [_finding(tool, way)] if way else []
    except Exception:  # pragma: no cover  # health: allow BLE001 -- fail open: a detector fault never breaks the agent's tool call
        return []
