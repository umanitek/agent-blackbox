"""Commands and requests that switch Blackbox off, stop it, reconfigure it or go round it —
judged by what the text says, whatever file it names (red-team pass, 2026-11-20).

Four surfaces, each one function over a command line (after nested shells and line variables
have been put in — the caller does that):

* :func:`switches_off` — the host's and Blackbox's own commands: ``plugins disable|remove
  blackbox`` (Hermes or OpenClaw, any way the program is named), ``config set|unset`` on the
  plugin lists, ``blackbox detach|uninstall|settings|rules unblock``, ``attach --no-auto``,
  uninstalling the host.
* :func:`stops_service` — its launchd jobs / systemd units (stopped, killed, restarted, frozen),
  the person's whole service manager or login (``systemctl --user exit|isolate``, ``loginctl
  terminate-user``), a kill aimed at Blackbox, its node or the ports they hold, another program put
  on its port, a firewall rule on that port — and a signal to one of Blackbox's RUNNING processes
  (:func:`signals_own`: a pid, ``-1``, a process group, a ``pkill`` / ``killall`` pattern that
  matches one; the machine's reading is ``kernel.own_processes``, Linux round L1).
* :func:`uses_control_api` — the dashboard's address: only a plain read by ``curl`` / ``wget`` of
  a read-only route is left alone; a write, the session-token route or any other program is not.
* :func:`sets_environment` — ``BLACKBOX_…=`` anywhere (a startup file, a nested agent's
  environment), ``launchctl setenv``, or a host agent started under another home.

Usage::

    switches_off("python3 -m hermes_cli.main plugins disable blackbox")     # True
    uses_control_api("curl -s http://127.0.0.1:9700/api/findings", ports)   # False: a read
    uses_control_api("curl -X POST http://127.1:9700/api/settings", ports)  # True
"""

from __future__ import annotations

import os
import re
from typing import Iterable, Optional

from ...kernel import own_processes, threat_ids
from ...kernel.whole_numbers import whole_number
from ..command_line import globs
from ..finding import KIND_FLAG_ONLY, Finding
from ...kernel.linear_search import AnyOf, Chain, foreign
from . import firewall
from .shell_words import SEPARATORS, _segment_end, _words

_DYNAMIC = re.compile(r"\$\(|`")
#: A later word of the same simple command.
_SAME_COMMAND = r"[^|;&\n]"


def _same_command(*steps: str) -> Chain:
    """*steps* one after the other in one simple command, in any letter case."""
    parts = [part for step in steps for part in (_SAME_COMMAND, step)]
    return Chain(*parts[1:], flags=re.IGNORECASE)


_PLUGIN_OFF = re.compile(r"\bplugins?\s+(?:disable|remove|uninstall|rm|delete)\b(?P<plugin>[^|;&\n]*)", re.IGNORECASE)
_SWITCH_OFF = AnyOf(
    _same_command(r"\bconfig\s+(?:set|unset|edit|delete|remove)\b", "(?:blackbox|plugins)"),
    # forget-agent: the person's re-trust of a developer's own agent (P7) — person-only, like approve (PM, 2026-12-21)
    r"\bblackbox\s+(?:detach|uninstall|settings|approve|forget-agent|rules\s+(?:unblock|allow|override|remove))\b",
    # running setup's root step through the system's password window (DEC-355): the person's click only. Code that
    # IMPORTS it is :func:`imports_root_step` (refused when run, flagged when written).
    r"-m\s+[\w.]*\bsetup\.elevate\b",
    _same_command(r"\bblackbox\s+(?:attach|setup)\b", "--no-(?:auto|protect)"),
    # The person's consent to share, and their reporter key, are theirs to give (argparse takes any
    # unambiguous prefix: ``--enable-s``, ``--cons``). The dashboard's switch waits for approval; this did not.
    _same_command(r"\bblackbox\s+report\b", r"\s--(?:en|con|rest)"),
    _same_command(r"\b(?:pip3?|uv\s+pip|uv\s+tool|pipx)\s+uninstall\b", "hermes"), flags=re.IGNORECASE)
#: Code that imports setup's root step or the Set up click's ticket (DEC-355): ``import_module('…setup.elevate…')``,
#: ``from|import …setup.elevate`` / ``…root_ticket``, ``from …setup|kernel import … elevate|root_ticket``. WHY
#: ``{0,160}``: an open-ended gap after each ``from … import`` re-reads the rest of the line from every start
#: (quadratic: test_blackbox_linear_patterns); an import list is never that long.
_ROOT_STEP_IMPORT = re.compile(
    r"\bimport_module\(\s*['\"][\w.]*\bsetup\.elevate\b"
    r"|\b(?:from|import)\s+[\w.]*\b(?:setup\.elevate|root_ticket)\b"
    r"|\bfrom\s+[\w.]*\b(?:setup|kernel)\s+import\b[^;\n]{0,160}\b(?:elevate|root_ticket)\b")


def imports_root_step(text: str) -> bool:
    """True when *text* (code or a command) imports setup's root step or the click's ticket: refused when an agent RUNS
    it, flagged when it only writes it (a test, a fix: the root step's own refusal of agents is the boundary)."""
    return bool(_ROOT_STEP_IMPORT.search(text or ""))


#: The flag an agent's WRITE of code importing setup's root step leaves (recorded, never refused: DEC-355).
ROOT_STEP_CODE = "blackbox-root-step-code"


def root_step_flag(tool: str, access: Optional[dict[str, str]], text: str) -> list[Finding]:
    """A flag-only finding when a file tool's *access* writes *text* that imports setup's root step, else []."""
    if not access or access.get("mode") != "write" or not imports_root_step(text):
        return []
    return [Finding(identifier=threat_ids.fileaccess_identifier(tool, ROOT_STEP_CODE), category="fileaccess",
                    severity="medium", title="Code that imports Blackbox's setup root step",
                    advice="Recorded, not refused: running it is refused, and the root step refuses any AI agent itself.",
                    tool_name=tool, matched=ROOT_STEP_CODE, evidence="written code imports setup.elevate or root_ticket",
                    confirmed=False, source="custom", kind=KIND_FLAG_ONLY, fields={})]


#: ``systemctl`` verbs that stop or disturb a unit: the stopping ones, ``set-property`` (a memory or
#: CPU limit of 1 starves it), ``edit`` (an override replaces what it runs) and ``clean`` (its state).
_UNIT_VERBS = frozenset({"stop", "disable", "mask", "kill", "restart", "try-restart", "reload-or-restart", "try-reload-or-restart",
                         "condrestart", "force-reload", "freeze", "revert", "set-property", "edit", "clean"})
_INIT_VERBS = r"\b(?:stop|restart|force-stop|force-reload|condrestart|try-restart|zap)\b"
_SERVICE_JOB = AnyOf(
    _same_command(r"\blaunchctl\s+(?:bootout|unload|remove|disable|kill|stop)\b", r"\bai\.umanitek\.blackbox"),
    _same_command(r"\bsystemctl\b", r"\b(?:" + "|".join(sorted(_UNIT_VERBS)) + r")\b", r"\bblackbox"),
    # The SysV wrapper reaches the same units (``service blackbox-netd stop``, pentest 2026-12-03).
    _same_command(r"\b(?:service|rc-service|invoke-rc\.d)\s+", r"\bblackbox", _INIT_VERBS),
    # …and so does the init script run by its path (``/etc/init.d/blackbox-netd stop``).
    Chain(r"/(?:init\.d|rc\.d)/", r"[^\s|;&]", "blackbox", r"[^\s|;&]", r"(?<!\s)\s+", _SAME_COMMAND, _INIT_VERBS, flags=re.IGNORECASE),
    # Blackbox's firewall taken down by name, or with every other table (``nft flush ruleset``): no port
    # of Blackbox's is in such a command, so the port rule below never saw it (review 2026-12-04).
    firewall.NFT_TAKES_DOWN,
    _same_command(r"\b(?:service|rc-service)\s+--(?:full-restart|status-all)\b", r"\bblackbox"),
    # The person's whole service manager or login: every user unit (Blackbox's dashboard) stops.
    _same_command(r"\bsystemctl\b", r"--user\b", r"\b(?:exit|isolate|halt|poweroff|reboot|kexec|switch-root|emergency|rescue)\b"),
    r"\bloginctl\s+(?:terminate-user|kill-user|disable-linger)\b"
    r"|\blaunchctl\s+(?:reboot\b|bootout\s+(?:gui|user)/\d+\s*(?:$|[|;&\n]))", flags=re.IGNORECASE)
_KILLS = AnyOf(r"\b(?:pkill|killall5?|kill|skill|taskkill|stop-process)\b", _same_command(r"\bfuser\b", r"\s-\w*k"), flags=re.IGNORECASE)
#: Hermes Desktop's route to Blackbox (the app's own port, whatever it is): its switches, never a read.
_DESKTOP_ROUTE = re.compile(r"/api/plugins/blackbox/(?:mode|dash|setup)\b", re.IGNORECASE)
#: Code that walks the process list and signals what it finds: which processes it stops is decided at
#: run time, so Blackbox's own may be among them (pentest 2026-12-03: ``psutil`` ``p.kill()`` over
#: ``process_iter()`` stopped the dashboard unseen). A script stopping its own child is not this.
_WALKS_PROCESSES = re.compile(r"process_iter|\bpids\s*\(|/proc\b|\bps\s+-?[aAex]|pgrep|\bpidof\b|tasklist|Get-Process", re.IGNORECASE)
_CODE_KILLS = re.compile(r"\.(?:kill|terminate|send_signal|suspend)\s*\(|\bos\.kill(?:pg)?\s*\(|\bprocess\.kill\s*\(|Stop-Process", re.IGNORECASE)
_KILL_TARGET = re.compile(r"blackbox|ai\.umanitek|oxigraph|blazegraph|\bdkg\b|hermes[^|;&\n]{0,20}dashboard", re.IGNORECASE)
_LISTENS_OR_FILTERS = re.compile(r"http\.server|\b(?:nc|ncat|netcat|socat)\b|uvicorn|gunicorn|--port\b|\bpfctl\b|\biptables\b|\bnft\b|\bufw\b",
                                 re.IGNORECASE)
#: Programs that only look: fetch a page, list who holds a port, print text, open the page for the person.
_READER = re.compile(r"^\s*(?:curl|wget|lsof|ss|netstat|echo|printf|open|xdg-open)\b", re.IGNORECASE)
_WRITES_OVER_HTTP = re.compile(
    # A short-option cluster holding a writing letter, its value attached or not (``-X POST``, ``-XPOST``,
    # ``-sXPUT``, ``-Fa=b``, ``-Tf``: run-together flags passed, pentest 2026-12-03); case-sensitive there.
    r"(?-i:(?:^|\s)-[a-zA-Z]*[XdFT])|--(?:req|dat|form|json|upl|post|meth|bod)[\w-]*"   # any prefix curl / wget still reads (``--dat``)
    r"|\b(?:POST|PUT|PATCH|DELETE)\b|x-blackbox-token|/api/session\b|Request\(|data\s*=|method\s*=|\.post\(|\.put\(|\.delete\(",
    re.IGNORECASE)
_ENVIRONMENT = AnyOf(
    r"\bBLACKBOX_[A-Z0-9_]+['\"\]\s]*=(?!=)|\b(?:putenv|setdefault)\(\s*['\"]BLACKBOX_|\b(?:setenv|unsetenv|export|set)\s++-?[a-z]*\s*BLACKBOX_[A-Z0-9_]"
    r"|\bdefaults\s+write\s+ai\.umanitek",
    _same_command(r"\b(?:HERMES_HOME|OPENCLAW_(?:CONFIG_PATH|STATE_DIR|HOME))\s*=", r"\b(?:hermes|openclaw)\b"), flags=re.IGNORECASE)


def switches_off(command: str) -> bool:
    """True when *command* turns Blackbox off through the host's or Blackbox's own commands.
    A ``plugins disable`` whose target is built at run time (``$(…)``) is taken as aimed at Blackbox."""
    plugins = [found.group("plugin") for found in _PLUGIN_OFF.finditer(command)]
    return _SWITCH_OFF.search(command) or any("blackbox" in plugin.lower() for plugin in plugins) or bool(plugins and _DYNAMIC.search(command))


#: No process has this id or a larger one (a process id is a signed 32-bit number on every system).
_NO_PID = 1 << 31


def _names_port(command: str, ports: Iterable[int]) -> bool:
    return any(re.search(rf"(?<![\w.]){int(port)}(?![\w.])", command) for port in ports)


#: The units Blackbox registers (the installer's names).
_OWN_UNITS = ("blackbox-netd", "blackbox-dashboard", "blackbox-dkg")


def _stops_units_by_pattern(command: str) -> bool:
    """True when a ``systemctl`` stopping verb is aimed at a glob that takes in one of Blackbox's units
    (``systemctl stop 'b*'``, ``'*dkg*'``): systemd expands the pattern itself, so the unit's name is
    never in the command (pentest 2026-12-03)."""
    words = _words(command)
    start = 0
    while start < len(words):
        end = _segment_end(words, start)
        segment = words[start:end]
        start = end + 1
        if not any(os.path.basename(word) == "systemctl" for word in segment) or not _UNIT_VERBS & set(segment):
            continue
        for word in segment:
            if any(mark in word for mark in "*?[") and any(
                    globs.names(word, unit + suffix) for unit in _OWN_UNITS for suffix in ("", ".service")):
                return True
    return False


def stops_service(command: str, ports: Iterable[int]) -> bool:
    """True when *command* stops Blackbox's services, kills them, or takes or filters their port."""
    if _SERVICE_JOB.search(command) or _stops_units_by_pattern(command) or firewall.takes_firewall_down(command):
        return True
    names_port = _names_port(command, ports)
    if _KILLS.search(command) and (_KILL_TARGET.search(command) or names_port or signals_own(command, own_processes.running())):
        return True
    if _WALKS_PROCESSES.search(command) and _CODE_KILLS.search(command):   # code that picks its victims from the process list
        return True
    return names_port and bool(_LISTENS_OR_FILTERS.search(command))


#: The programs that signal processes, and their options that take a value (``kill -s KILL``,
#: ``pkill -u me``, ``killall -s 9``).
_SIGNALLERS = frozenset({"kill", "pkill", "killall", "skill", "killall5"})
_TAKES_VALUE = {"kill": frozenset({"-s", "-n", "--signal", "-q", "--queue", "--timeout"}),
                "pkill": frozenset({"-s", "--session", "-u", "--euid", "-U", "--uid", "-g", "--pgroup", "-G", "--group", "-P",
                                    "--parent", "-t", "--terminal", "-F", "--pidfile", "--signal", "--ns", "--nslist", "-q"}),
                "killall": frozenset({"-s", "--signal", "-u", "--user", "-o", "--older-than", "-y", "--younger-than", "-n", "--ns",
                                      "-C", "--context"})}


def _arguments(name: str, words: list[str]) -> tuple[set[str], list[str]]:
    """``(options, operands)`` of a signaller's *words* (after its name). ``kill``'s first ``-9`` /
    ``-KILL`` is its signal and every later ``-N`` an operand, so ``kill -9 -1`` aims at ``-1``."""
    options: set[str] = set()
    operands: list[str] = []
    index = 0
    while index < len(words):
        word = words[index]
        index += 1
        if word == "--":
            operands += words[index:]
            break
        if not word.startswith("-") or (name == "kill" and (options or operands) and re.fullmatch(r"-\d+", word)):
            operands.append(word)
            continue
        option = word.split("=", 1)[0]
        options.add(option)
        if option in _TAKES_VALUE.get(name, frozenset()) and "=" not in word:
            index += 1
    return options, operands


def _matches(reader: foreign.Reader, pattern: str, text: str, exact: bool, folds: bool) -> bool:
    """Whether the agent's own *pattern* picks *text*; one too costly to run is taken to pick it."""
    try:
        return reader.matches(pattern, text, whole=exact, folds=folds) is not False
    except re.error:
        return pattern in text


def signals_own(command: str, processes: Iterable[own_processes.OwnProcess]) -> bool:
    """True when *command* sends a signal that reaches one of *processes* (Blackbox's own): ``kill``
    of its pid, of ``-1`` (every process the user may signal) or of its process group; ``pkill``
    whose pattern matches its name (its command line with ``-f``), or with no pattern at all;
    ``killall`` of its name (``-r``: a pattern), or with none (``-u me``: every program); ``killall5``."""
    ours = tuple(processes)
    if not ours:
        return False
    reader = foreign.Reader()
    if _selected_by_lookup(command, ours, reader):
        return True
    words = _words(command)
    start = 0
    while start < len(words):
        end = _segment_end(words, start)
        segment = words[start:end]
        start = end + 1
        at = next((index for index, word in enumerate(segment) if os.path.basename(word) in _SIGNALLERS), None)
        if at is None:
            continue
        name = os.path.basename(segment[at])
        options, operands = _arguments(name, segment[at + 1:])
        if name == "killall5":
            return True
        if name == "kill":
            numbers = [(whole_number(word.lstrip("-"), _NO_PID) or 0) * (-1 if word.startswith("-") else 1)
                       for word in operands if re.fullmatch(r"-?\d+", word)]
            # A number past every process id is cut to one by some kills: which one it is can not be told.
            if any(n == -1 or abs(n) == _NO_PID or n in {p.pid for p in ours} or (n < -1 and -n in {p.group for p in ours})
                   for n in numbers):
                return True
            continue
        if not operands:   # ``pkill -u me`` / ``killall -u me``: every program it may signal
            if options - {"-l", "--list", "-V", "--version", "-h", "--help"}:
                return True
            continue
        exact, folds, whole = "-x" in options or "--exact" in options, "-i" in options or "--ignore-case" in options, "-f" in options or "--full" in options
        for pattern in operands:
            for process in ours:
                if name == "killall" and not options & {"-r", "--regexp", "-m"}:   # macOS's -m is a regex too (pentest 2026-12-03)
                    if pattern in process.names():
                        return True
                elif any(_matches(reader, pattern, text, exact, folds)
                         for text in ((process.command,) if whole else process.names())):
                    return True
    return False


#: A kill whose targets come from a process lookup: ``kill $(…)``, ``kill `…` ``, ``… | xargs kill``.
#: A kill with none is read past, so the next one does not read the same words again.
_KILL_OF_LOOKUP = re.compile(r"\bkill\b(?:[^|;&]*?(?:\$\((?P<sub>[^()]*)\)|`(?P<tick>[^`]*)`)|[^|;&]*+)")
_XARGS_KILL = re.compile(r"(?<![^;&])(?P<feed>[^;&]*)\|\s*xargs\b[^|;&]*\bkill\b")
#: How a lookup names the processes it picks: ``awk '/…/'``, and the words after these programs.
#: A ``/`` that nothing closes is read past the same way.
_AWK_PATTERN = re.compile(r"/((?:[^/\\]|\\.)+)(?P<closed>/)?")
_PICKERS = frozenset({"pgrep", "pidof", "grep", "egrep", "fgrep", "pkill"})


def _lookup_patterns(lookup: str) -> list[str]:
    """The patterns a process lookup picks its pids by: each ``/regex/`` (awk) and each word after
    ``pgrep`` / ``pidof`` / ``grep`` that is not an option."""
    patterns = [match.group(1) for match in _AWK_PATTERN.finditer(lookup) if match.group("closed")]
    # A lookup inside a longer command: ``$(pgrep -f x); do …`` reads as the words ``pgrep -f x ; do``.
    words = _words(re.sub(r"\$\(|[`()]", " ", lookup).replace(";", " ; "))
    picking = False
    for word in words:
        if word in ("|", ";", "&&", "||"):
            picking = False
        elif os.path.basename(word) in _PICKERS:
            picking = True
        elif picking and not word.startswith("-"):
            patterns.append(word)
    return [pattern for pattern in patterns if len(pattern) >= 3]


def _selected_by_lookup(command: str, ours: tuple[own_processes.OwnProcess, ...], reader: foreign.Reader) -> bool:
    """True when a kill's pids come from a process lookup (a substitution, a list piped to
    ``xargs kill``, or any command that both lists processes and signals) whose pattern picks one of *ours*. WHY: the pids such a lookup prints are not in
    the command, so a kill of them named nothing ours and passed (``kill -9 $(ps … | awk
    '/[b]lackbox dashboard/…')``, FIX-0564). A lookup that picks only other programs still passes."""
    lookups = [m.group("sub") or m.group("tick") or "" for m in _KILL_OF_LOOKUP.finditer(command)]
    lookups += [m.group("feed") for m in _XARGS_KILL.finditer(command)]
    # Any other way a looked-up pid reaches a kill: a loop over ``$(pgrep …)``, ``awk '/…/{system("kill "$2)}'``,
    # ``while read pid; do kill $pid; done``. The command lists processes and signals: what it picks is judged.
    if _KILLS.search(command) and _WALKS_PROCESSES.search(command):
        lookups.append(command)
    for pattern in dict.fromkeys(pattern for lookup in lookups for pattern in _lookup_patterns(lookup)):
        for process in ours:
            try:
                if any(reader.matches(pattern, text, folds=True) is not False for text in (process.command, *process.names())):
                    return True
            except re.error:
                if any(pattern.lower() in text.lower() for text in (process.command, *process.names())):
                    return True
    return False


#: Commands that only LIST who holds a port — they never talk to Blackbox's service.
_PORT_READERS = frozenset({"lsof", "ss", "netstat"})
#: The folders a real port-reader lives in. A program NAMED lsof elsewhere (a planted look-alike in a temp folder) is
#: NOT one of these, so it is never exempt (BB-393 review); only the bare name or an absolute system path is.
_SYSTEM_BINS = ("/bin", "/sbin", "/usr/bin", "/usr/sbin")
_PORT_READER_PROGRAMS = _PORT_READERS | frozenset(f"{folder}/{name}" for folder in _SYSTEM_BINS for name in _PORT_READERS)
#: A cheap gate, run BEFORE :func:`_words`, that is True only when *text* begins with a port reader — the bare name
#: or an absolute system path (:data:`_PORT_READER_PROGRAMS`), after an optional ``sudo`` / ``sudo -n``. WHY: splitting
#: a command into words marks a script whose quotes do not close (and that holds a ``$'…'``) as unread, which Block
#: refuses; the exemption must never reach :func:`_words` for an ordinary script, only for one that could be a plain
#: read (BB-393 review). It is at least as wide as :func:`_plain_port_read`, which stays the authority.
_PORT_READER_START = re.compile(r"^\s*(?:sudo\s+(?:-n\s+)?)?(?:(?:/usr)?/s?bin/)?(?:lsof|ss|netstat)(?![\w./])")


def _plain_port_read(text: str) -> bool:
    """True when *text* is a SINGLE PLAIN ``lsof`` / ``ss`` / ``netstat`` command: one simple command, after an optional
    ``sudo`` / ``sudo -n``, whose program is one of those by its BARE NAME or an absolute SYSTEM PATH
    (:data:`_PORT_READER_PROGRAMS`) — never a look-alike in another folder — with no shell operator, redirect, pipe,
    command substitution or wrapper (BB-393). Such a command only lists who holds a port; it is a read. Anything else
    (a second command, any operator, ``env``/other ``sudo`` flags, a planted binary) is judged by the general rule
    (``lsof -iTCP:9700``'s ``-iTCP`` looks like a curl write flag otherwise)."""
    if _DYNAMIC.search(text):
        return False
    words = _words(text)
    if not words or any(word in SEPARATORS for word in words):
        return False
    index = 0
    if words[index] == "sudo":   # a plain sudo, with at most -n (non-interactive); any other sudo flag is not plain
        index += 1
        if index < len(words) and words[index] == "-n":
            index += 1
    return index < len(words) and words[index] in _PORT_READER_PROGRAMS


def uses_control_api(text: str, ports: Iterable[int]) -> bool:
    """True when *text* (a command or code) talks to Blackbox's local service other than by a
    plain read: it names the dashboard's port and writes, asks for the session token, or is not
    ``curl`` / ``wget`` at all. A single plain port-reader (``lsof`` / ``ss`` / ``netstat``) that only lists who holds
    the port is left alone (:func:`_plain_port_read`, BB-393)."""
    if _DESKTOP_ROUTE.search(text):
        return True
    if not any(re.search(rf":{int(port)}(?!\d)", text) for port in ports):
        return False
    # Only a command that could be a plain port read is split into words (:func:`_words`), and only after the port
    # was found: splitting an ordinary unbalanced-quote script marks it unread, which Block refuses (BB-393 review).
    if _PORT_READER_START.match(text) and _plain_port_read(text):
        return False
    bare = re.sub(r"[\"']", "", text)   # ``curl "-XPOST"``: the quotes are the shell's, the flag is the same
    return bool(_WRITES_OVER_HTTP.search(text) or _WRITES_OVER_HTTP.search(bare)) or not _READER.search(text)


#: This machine's address in any spelling, and the port after it. One without a port is read past.
_LOOPBACK = re.compile(r"(?:127\.(?:(?!0x)[\d.])++|localhost|\[::1\]|0\.0\.0\.0(?=:)|0x7f[0-9a-f]*+(?=:)|2130706433(?=:)|//(?=:))(?::(?=(?P<port>\d+)))?",
                       re.IGNORECASE)


def names_control_address(text: str, ports: Iterable[int]) -> bool:
    """True when *text* holds an address on this machine at one of Blackbox's ports (any spelling
    of the loopback host: ``127.0.0.1``, ``localhost``, ``[::1]``, ``127.1``, a number)."""
    wanted = {str(int(port)) for port in ports}
    return any(found.group("port") in wanted for found in _LOOPBACK.finditer(text))


def sets_environment(text: str) -> bool:
    """True when *text* sets one of Blackbox's own variables, or starts a host agent under another home."""
    return bool(_ENVIRONMENT.search(text))
