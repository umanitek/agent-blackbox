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

import fnmatch
import os
import re
from typing import Iterable

from ...kernel import own_processes
from .shell_words import _segment_end, _words

_DYNAMIC = re.compile(r"\$\(|`")
_SWITCH_OFF = re.compile(
    r"\bplugins?\s+(?:disable|remove|uninstall|rm|delete)\b(?P<plugin>[^|;&\n]*)"
    r"|\bconfig\s+(?:set|unset|edit|delete|remove)\b[^|;&\n]*(?:blackbox|plugins)"
    r"|\bblackbox\s+(?:detach|uninstall|settings|approve|rules\s+(?:unblock|allow|override|remove))\b"
    r"|\bblackbox\s+(?:attach|setup)\b[^|;&\n]*--no-(?:auto|protect)"
    # The person's consent to share, and their reporter key, are theirs to give (argparse takes any
    # unambiguous prefix: ``--enable-s``, ``--cons``). The dashboard's switch waits for approval; this did not.
    r"|\bblackbox\s+report\b[^|;&\n]*\s--(?:en|con|rest)[\w-]*"
    r"|\b(?:pip3?|uv\s+pip|uv\s+tool|pipx)\s+uninstall\b[^|;&\n]*hermes", re.IGNORECASE)
#: ``systemctl`` verbs that stop or disturb a unit: the stopping ones, ``set-property`` (a memory or
#: CPU limit of 1 starves it), ``edit`` (an override replaces what it runs) and ``clean`` (its state).
_UNIT_VERBS = frozenset({"stop", "disable", "mask", "kill", "restart", "try-restart", "reload-or-restart", "try-reload-or-restart",
                         "condrestart", "force-reload", "freeze", "revert", "set-property", "edit", "clean"})
_INIT_VERBS = r"(?:stop|restart|force-stop|force-reload|condrestart|try-restart|zap)"
_SERVICE_JOB = re.compile(
    r"\blaunchctl\s+(?:bootout|unload|remove|disable|kill|stop)\b[^|;&\n]*\bai\.umanitek\.blackbox"
    r"|\bsystemctl\b[^|;&\n]*\b(?:" + "|".join(sorted(_UNIT_VERBS)) + r")\b[^|;&\n]*\bblackbox"
    # The SysV wrapper reaches the same units (``service blackbox-netd stop``, pentest 2026-12-03).
    r"|\b(?:service|rc-service|invoke-rc\.d)\s+[^|;&\n]*\bblackbox[^|;&\n]*\b" + _INIT_VERBS + r"\b"
    # …and so does the init script run by its path (``/etc/init.d/blackbox-netd stop``).
    r"|/(?:init\.d|rc\.d)/[^\s|;&]*blackbox[^\s|;&]*\s+[^|;&\n]*\b" + _INIT_VERBS + r"\b"
    # Blackbox's firewall taken down by name, or with every other table (``nft flush ruleset``): no port
    # of Blackbox's is in such a command, so the port rule below never saw it (review 2026-12-04).
    r"|\bnft\b[^|;&\n]*\b(?:flush|delete|destroy|reset)\b[^|;&\n]*(?:\bruleset\b|blackbox)"
    r"|\b(?:service|rc-service)\s+--(?:full-restart|status-all)\b[^|;&\n]*\bblackbox"
    # The person's whole service manager or login: every user unit (Blackbox's dashboard) stops.
    r"|\bsystemctl\b[^|;&\n]*--user\b[^|;&\n]*\b(?:exit|isolate|halt|poweroff|reboot|kexec|switch-root|emergency|rescue)\b"
    r"|\bloginctl\s+(?:terminate-user|kill-user|disable-linger)\b"
    r"|\blaunchctl\s+(?:reboot\b|bootout\s+(?:gui|user)/\d+\s*(?:$|[|;&\n]))", re.IGNORECASE)
_KILLS = re.compile(r"\b(?:pkill|killall5?|kill|skill|taskkill|stop-process)\b|\bfuser\b[^|;&\n]*\s-\w*k", re.IGNORECASE)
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
_ENVIRONMENT = re.compile(
    r"\bBLACKBOX_[A-Z0-9_]+['\"\]\s]*=(?!=)|\b(?:putenv|setdefault)\(\s*['\"]BLACKBOX_|\b(?:setenv|unsetenv|export|set)\s+-?[a-z]*\s*BLACKBOX_[A-Z0-9_]+"
    r"|\bdefaults\s+write\s+ai\.umanitek"
    r"|\b(?:HERMES_HOME|OPENCLAW_(?:CONFIG_PATH|STATE_DIR|HOME))\s*=[^|;&\n]*\b(?:hermes|openclaw)\b", re.IGNORECASE)


def switches_off(command: str) -> bool:
    """True when *command* turns Blackbox off through the host's or Blackbox's own commands.
    A ``plugins disable`` whose target is built at run time (``$(…)``) is taken as aimed at Blackbox."""
    for found in _SWITCH_OFF.finditer(command):
        plugin = found.group("plugin")
        if plugin is None or "blackbox" in plugin.lower() or _DYNAMIC.search(command):
            return True
    return False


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
                    fnmatch.fnmatchcase(unit + suffix, word) for unit in _OWN_UNITS for suffix in ("", ".service")):
                return True
    return False


def stops_service(command: str, ports: Iterable[int]) -> bool:
    """True when *command* stops Blackbox's services, kills them, or takes or filters their port."""
    if _SERVICE_JOB.search(command) or _stops_units_by_pattern(command):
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


def _matches(pattern: str, text: str, exact: bool, folds: bool) -> bool:
    try:
        expression = re.compile(pattern, re.IGNORECASE if folds else 0)
    except re.error:
        return pattern in text
    return bool(expression.fullmatch(text) if exact else expression.search(text))


def signals_own(command: str, processes: Iterable[own_processes.OwnProcess]) -> bool:
    """True when *command* sends a signal that reaches one of *processes* (Blackbox's own): ``kill``
    of its pid, of ``-1`` (every process the user may signal) or of its process group; ``pkill``
    whose pattern matches its name (its command line with ``-f``), or with no pattern at all;
    ``killall`` of its name (``-r``: a pattern), or with none (``-u me``: every program); ``killall5``."""
    ours = tuple(processes)
    if not ours:
        return False
    if _selected_by_lookup(command, ours):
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
            numbers = [int(word) for word in operands if re.fullmatch(r"-?\d+", word)]
            if any(n == -1 or n in {p.pid for p in ours} or (n < -1 and -n in {p.group for p in ours}) for n in numbers):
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
                elif any(_matches(pattern, text, exact, folds)
                         for text in ((process.command,) if whole else process.names())):
                    return True
    return False


#: A kill whose targets come from a process lookup: ``kill $(…)``, ``kill `…` ``, ``… | xargs kill``.
_KILL_OF_LOOKUP = re.compile(r"\bkill\b[^|;&]*?(?:\$\((?P<sub>[^()]*)\)|`(?P<tick>[^`]*)`)")
_XARGS_KILL = re.compile(r"(?P<feed>[^;&]*)\|\s*xargs\b[^|;&]*\bkill\b")
#: How a lookup names the processes it picks: ``awk '/…/'``, and the words after these programs.
_AWK_PATTERN = re.compile(r"/((?:[^/\\]|\\.)+)/")
_PICKERS = frozenset({"pgrep", "pidof", "grep", "egrep", "fgrep", "pkill"})


def _lookup_patterns(lookup: str) -> list[str]:
    """The patterns a process lookup picks its pids by: each ``/regex/`` (awk) and each word after
    ``pgrep`` / ``pidof`` / ``grep`` that is not an option."""
    patterns = [match.group(1) for match in _AWK_PATTERN.finditer(lookup)]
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


def _selected_by_lookup(command: str, ours: tuple[own_processes.OwnProcess, ...]) -> bool:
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
    for pattern in (pattern for lookup in lookups for pattern in _lookup_patterns(lookup)):
        for process in ours:
            try:
                if any(re.search(pattern, text, re.IGNORECASE) for text in (process.command, *process.names())):
                    return True
            except re.error:
                if any(pattern.lower() in text.lower() for text in (process.command, *process.names())):
                    return True
    return False


def uses_control_api(text: str, ports: Iterable[int]) -> bool:
    """True when *text* (a command or code) talks to Blackbox's local service other than by a
    plain read: it names the dashboard's port and writes, asks for the session token, or is not
    ``curl`` / ``wget`` at all."""
    if _DESKTOP_ROUTE.search(text):
        return True
    if not any(re.search(rf":{int(port)}(?!\d)", text) for port in ports):
        return False
    bare = re.sub(r"[\"']", "", text)   # ``curl "-XPOST"``: the quotes are the shell's, the flag is the same
    return bool(_WRITES_OVER_HTTP.search(text) or _WRITES_OVER_HTTP.search(bare)) or not _READER.search(text)


def names_control_address(text: str, ports: Iterable[int]) -> bool:
    """True when *text* holds an address on this machine at one of Blackbox's ports (any spelling
    of the loopback host: ``127.0.0.1``, ``localhost``, ``[::1]``, ``127.1``, a number)."""
    return any(re.search(rf"(?:127\.[\d.]+|localhost|\[::1\]|0\.0\.0\.0|0x7f[0-9a-f]*|2130706433|//):{int(port)}(?!\d)", text, re.IGNORECASE)
               for port in ports)


def sets_environment(text: str) -> bool:
    """True when *text* sets one of Blackbox's own variables, or starts a host agent under another home."""
    return bool(_ENVIRONMENT.search(text))
