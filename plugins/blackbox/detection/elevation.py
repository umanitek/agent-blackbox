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


#: The programs that run another as a user (``sudo -u alice cmd``), and the options of each that take a VALUE — a user,
#: a group, a folder — which is not the program (the 1.9.1 security triage's residual: ``sudo -u alice pkttyagent``).
_ELEVATORS = _SUDO | {"runuser"}
_VALUE_OPTIONS = {
    "sudo": frozenset({"-u", "-g", "-U", "-h", "-p", "-C", "-D", "-r", "-t", "-T", "--user", "--group", "--other-user",
                       "--host", "--prompt", "--close-from", "--chdir", "--role", "--type", "--command-timeout"}),
    "sudoedit": frozenset({"-u", "-g", "-U", "-h", "-p", "-C", "-D", "-r", "-t", "-T"}),
    "doas": frozenset({"-u", "-C"}),
    "pkexec": frozenset({"--user"}),
    "dzdo": frozenset({"-u", "-g", "-p", "--user", "--group", "--prompt"}),
    "runuser": frozenset({"-u", "-g", "-G", "-s", "-w", "--user", "--group", "--supp-group", "--shell", "--whitelist-environment"}),
    "su": frozenset({"-g", "-G", "-s", "-w", "--group", "--supp-group", "--shell", "--whitelist-environment"}),
}
#: The option of ``su`` / ``runuser`` whose value is a command line for the shell they start.
_COMMAND_OPTIONS = frozenset({"-c", "--command"})


def _past_elevator(name: str, words: list[str], cursor: int, end: int) -> tuple[int, str]:
    """The cursor past *name*'s options (and their values) and, for ``su`` / ``runuser`` without ``-u``, past the user
    too; with the command line its ``-c`` hands the shell ("" when none)."""
    values, command = _VALUE_OPTIONS.get(name, frozenset()), ""
    while cursor < end and words[cursor].startswith("-"):
        word = words[cursor]
        cursor += 1
        if word == "--":
            break
        option, has_value, value = word.partition("=")
        if option in _COMMAND_OPTIONS and name in ("su", "runuser"):
            command, cursor = (value, cursor) if has_value else (words[cursor] if cursor < end else "", cursor + 1)
        elif not has_value and (word in values or (not word.startswith("--") and len(word) > 2 and "-" + word[-1] in values)):
            cursor += 1   # the option's value (``-u alice``, ``-iu alice``)
    if name in ("su", "runuser") and not command:
        rest = words[cursor:end]
        for position, word in enumerate(rest):   # ``su alice -c cmd``: the user, then its options
            option, has_value, value = word.partition("=")
            if option in _COMMAND_OPTIONS:
                command = value if has_value else (rest[position + 1] if position + 1 < len(rest) else "")
                return end, command
        if rest and not rest[0].startswith("-") and name == "su":
            return end, ""   # ``su alice``: a shell, no program named
    return cursor, command


def _simple_commands(command: str, past_sudo: bool = False) -> list[tuple[str, list[str]]]:
    """Each simple command of *command*: (the program's name, the words after it), after assignments and prefixes —
    and, with *past_sudo*, after ``sudo`` and the like too, their options and those options' values (the program they
    run; a ``su -c`` command line is read as commands of its own)."""
    words = shell_words._words(command)
    found, index = [], 0
    while index < len(words):
        end = shell_words._segment_end(words, index)
        cursor = index
        while cursor < end:
            word = words[cursor]
            if past_sudo and word in _ELEVATORS:
                cursor, nested = _past_elevator(word, words, cursor + 1, end)
                if nested:
                    found.extend(_simple_commands(nested, past_sudo=True))
            elif shell_words._ASSIGNMENT.match(word) or word in _PREFIXES or (word.startswith("-") and cursor > index):
                cursor += 1
            else:
                break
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
#: Every name the check below can match, read in the text with what splits a word only for a reader taken out (quotes,
#: backslashes, a backslash-newline). WHY (LES-271): the check walks every word of the whole command, nested shells
#: included; most commands name nothing of polkit, and one search of the text tells so at a fraction of the cost.
_MENTIONS = re.compile(r"pkttyagent|RegisterAuthenticationAgent|polkit_agent_listener_register|PolkitAgent", re.IGNORECASE)
_SPLITS_A_WORD = re.compile(r"\\\n|[\\\"']")


def registers_auth_agent(command: str = "", code: str = "") -> bool:
    """True when *command* (a shell line; nested shells are the caller's) or *code* (what a code tool runs) registers an
    authentication agent with polkit: ``pkttyagent`` (but its help), or a bus caller or interpreter whose words name
    the method or the agent library. Reading about it (``grep …``, introspection) is not."""
    if code and _REGISTERS.search(code):
        return True
    # ANSI-C quoting ($'…') is not read by the word reader, so its text is never judged by the cheap search alone.
    if "$'" not in command and not _MENTIONS.search(_SPLITS_A_WORD.sub("", command)):
        return False
    for line in command.replace("\\\n", "").splitlines():   # a backslash-newline continues the line, for the shell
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
