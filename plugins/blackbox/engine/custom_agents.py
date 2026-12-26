"""A developer's own agent (``bb.agent(name)``, design P7): the label ``custom:<name>`` its checks carry, bound to the
program that first used it (trust on first use, LES-PENDING-40aed5).

Usage::

    label = custom_agents.decide("custom:my-bot", scope=OWNER, program="/usr/bin/python3", signer="")
    label.agent       # "custom:my-bot": the agent the check is judged and recorded as ("" for none)
    label.refusal     # None, or (status, code, words) to answer instead

The rules (design §2, P7):

* a label is always ``custom:<name>`` (a lowercase name, at most 48): it can never name a catalogue agent and borrow
  its rules — anything else is refused 400;
* an AGENT caller (its process descends from an agent instance) is judged as that agent: the label is ignored, an
  agent can not register or speak as another agent;
* the OWNER registers a name on its first use, binding it to the calling program — its path and signer AND the
  files its command line names (T1: for a script the program is the interpreter, so ``python3 other.py`` must not
  pass as ``python3 bot.py``; a launcher such as ``tsx bot.ts`` names the launcher and the script). An interpreter
  whose command line names no file (``-c``, ``-m``, stdin) or a command line that can not be read binds nothing and
  uses nothing (403 ``caller_unverified``). The same
  name from another program is refused 403 ``agent_not_trusted`` and recorded HIGH, until the person re-trusts it
  (:func:`forget`). A program that could not be named can not be bound (403 ``caller_unverified``);
* an UNIDENTIFIED caller may use a name already bound to its own program, and never registers one;
* every use, not only the binding, needs the caller's process ancestry read (T2): an unread one could be an agent's.

The bindings live in ``$BLACKBOX_HOME/custom-agents.json`` (at most :data:`MAX_AGENTS`), written whole by rename.
"""

from __future__ import annotations

import json
import re
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .contract import AGENT, OWNER

PREFIX = "custom:"
#: The name a developer gives their agent, as the clients check it.
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,47}")
FILE = "custom-agents.json"
MAX_AGENTS, MAX_FILE_BYTES = 64, 64 * 1024
#: The most files of a command line an identity names, and the longest path kept.
MAX_NAMED_FILES, MAX_PATH_CHARS = 16, 4096
#: Programs that run a file they are given: their identity is only as good as the files their command line names.
INTERPRETER = re.compile(r"(python|pypy)[\d.]*|node(js)?|bun|deno|ruby[\d.]*|perl[\d.]*|php[\d.]*|"
                         r"(ba|z|da|k|c|tc)?sh|fish|lua[\d.]*|rscript|osascript|java|tclsh[\d.]*|ts-node|tsx", re.IGNORECASE)
_lock = threading.Lock()


@dataclass(frozen=True)
class Label:
    """What to judge a check as (module doc)."""

    agent: str = ""
    refusal: Optional[tuple[int, str, str]] = None


def command_of(pid: int) -> tuple[list[str], str]:
    """The command line and working folder of process *pid*; ``([], "")`` when they can not be read."""
    import psutil
    try:
        process = psutil.Process(int(pid))
        return list(process.cmdline()), process.cwd()
    except (psutil.Error, OSError, ValueError):
        return [], ""


#: Per interpreter family, the short option LETTERS and long options that make it run code taken from its arguments
#: (or stdin) instead of a file. A short letter counts inside a cluster too (``python -Bc …``, ``python -um …``).
CODE_FROM_ARGUMENTS: tuple[tuple[re.Pattern, frozenset[str], frozenset[str]], ...] = (
    (re.compile(r"(python|pypy)[\d.]*", re.IGNORECASE), frozenset("cm"), frozenset()),
    (re.compile(r"node(js)?|bun|deno|tsx|ts-node", re.IGNORECASE), frozenset("ep"), frozenset({"--eval", "--print"})),
    (re.compile(r"(ruby|perl)[\d.]*", re.IGNORECASE), frozenset("eE"), frozenset()),
    (re.compile(r"php[\d.]*", re.IGNORECASE), frozenset("rRBE"), frozenset()),
    (re.compile(r"(ba|z|da|k|c|tc)?sh|fish", re.IGNORECASE), frozenset("cs"), frozenset({"--command"})),
    (re.compile(r"lua[\d.]*|osascript|rscript", re.IGNORECASE), frozenset("e"), frozenset()),
)


def runs_code_from_arguments(program: str, argv: list[str]) -> bool:
    """True when the interpreter *program* is told to run code from its command line or stdin (T3): then the files
    the line names prove nothing about what runs. ``-`` alone (stdin) counts for every interpreter; ``deno eval``
    too. Stops at ``--`` (the rest is the program's own arguments)."""
    name = Path(program).name
    letters, longs = next(((short, long) for family, short, long in CODE_FROM_ARGUMENTS if family.fullmatch(name)),
                          (frozenset(), frozenset()))
    for word in argv[1:]:
        if word == "--":
            break
        if word == "-" or (name.lower() == "deno" and word == "eval"):
            return True
        if word.startswith("--"):
            if word.split("=", 1)[0] in longs:
                return True
        elif word.startswith("-") and letters & set(word[1:]):
            return True
    return False


def named_files(program: str, pid: int) -> Optional[tuple[str, ...]]:
    """The files *pid*'s command line names (resolved against its own folder, links followed), in order; None when
    its command line can not be read, when an interpreter names no file (nothing to tell its scripts apart by), or
    when an interpreter is told to run code from its arguments or stdin (:func:`runs_code_from_arguments`, T3)."""
    argv, cwd = command_of(pid)
    if not argv or (INTERPRETER.fullmatch(Path(program).name) and runs_code_from_arguments(program, argv)):
        return None   # T3: code from the arguments — whatever files the line also names, they prove nothing
    found = []
    for word in argv[1:]:
        if word.startswith("-") or len(word) > MAX_PATH_CHARS:
            continue
        place = Path(word) if Path(word).is_absolute() else Path(cwd or "/") / word
        if place.is_file():
            found.append(str(place.resolve()))
        if len(found) == MAX_NAMED_FILES:
            break
    if not found and INTERPRETER.fullmatch(Path(program).name):
        return None
    return tuple(found)


def _path() -> Path:
    from ..kernel import constants
    return constants.blackbox_home() / FILE


def _read() -> dict[str, dict]:
    from ..kernel.bounded_files import read_small_text
    text = read_small_text(str(_path()), MAX_FILE_BYTES, nofollow=True)
    try:
        saved = json.loads(text) if text else {}
    except ValueError:
        return {}   # unreadable: nothing is bound, so nothing is trusted by it (a name must be registered again)
    return {name: row for name, row in saved.items() if isinstance(row, dict) and NAME.fullmatch(str(name))} \
        if isinstance(saved, dict) else {}


def _write(bound: dict[str, dict]) -> None:
    from ..kernel.bounded_files import atomic_write
    atomic_write(_path(), json.dumps(bound, sort_keys=True) + "\n", mode=0o600)


def _record_high(name: str, program: str) -> None:
    from .. import audit
    finding = {"identifier": "blackbox-custom-agent-other-program", "category": "escalation", "severity": "high",
               "title": f"Another program used the agent name custom:{name}", "tool_name": "blackbox-api",
               "confirmed": True, "source": "custom"}
    audit.record(event="sdk.custom_agent_other_program", findings=[finding],
                 detail={"name": name, "program": program[:512]})


def decide(label: Optional[str], *, scope: str, program: str, signer: str, pid: int = 0, agent: str = "",
           verified: bool = True) -> Label:
    """*verified*: the caller's process ancestry was read (P1, T2); *pid*: the asking process, whose command line
    names the files the identity binds (T1)."""
    if scope == AGENT:
        return Label(agent)
    if label is None:
        return Label("")
    name = label[len(PREFIX):] if label.startswith(PREFIX) else ""
    if not NAME.fullmatch(name):
        return Label(refusal=(400, "invalid_request", "an agent's label is custom:<name>, a lowercase name"))
    files = named_files(program, pid) if program and pid else None
    if not verified or files is None:
        return Label(refusal=(403, "caller_unverified", "the calling program could not be told apart from others (its "
                              "parents, its command line, or the file an interpreter runs could not be read)"))
    with _lock:
        bound = _read()
        row = bound.get(name)
        if row is None and scope == OWNER and len(bound) < MAX_AGENTS:
            bound[name] = {"program": program, "signer": signer, "files": list(files), "bound_at": time.time()}
            _write(bound)
            return Label(PREFIX + name)
    if row is not None and (row.get("program"), row.get("signer", ""), tuple(row.get("files") or ())) == (program, signer, files):
        return Label(PREFIX + name)
    if row is not None:
        _record_high(name, program)
        return Label(refusal=(403, "agent_not_trusted", f"custom:{name} is bound to another program. Use another "
                              f"name, or free this one with `blackbox forget-agent {name}`"))
    return Label(refusal=(403, "agent_not_trusted", f"custom:{name} is not registered. Register it first: "
                          "one check under the name by the same program with the owner's client (connect() without as_agent)"))


def bound() -> dict[str, dict]:
    """Every bound name and what it is bound to (``program``, ``signer``, ``files``, ``bound_at``)."""
    with _lock:
        return _read()


def forget(name: str) -> bool:
    """The person re-trusts *name*: its binding is removed, and the next owner use binds it again."""
    with _lock:
        bound = _read()
        if bound.pop(name, None) is None:
            return False
        _write(bound)
        return True


__all__ = ["CODE_FROM_ARGUMENTS", "FILE", "INTERPRETER", "MAX_AGENTS", "NAME", "PREFIX", "Label", "bound", "command_of", "decide", "forget", "named_files", "runs_code_from_arguments"]
