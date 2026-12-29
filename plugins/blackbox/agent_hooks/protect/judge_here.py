"""The hook runner's answer IN TIME: the dashboard first, then the installed plugin's own
judgement made here, inside one deadline — and the recording of a locally judged event after the answer.

Copied beside ``runner.py`` into Blackbox's data folder (``agent_hooks.RUNNER_FILES``; standard library only until it loads
the plugin). Private security finding (2026-11-24; Linux round L1, High): an agent
killed the dashboard and the hooks then let everything through. :func:`judge_here` loads the plugin folder ``agent_hooks``
named in :data:`JUDGE_HERE_FILE` and answers with its ``events.judge`` — the same guard, ruleset, graph lookup and checks, offline.

Linux round L7 (BB-LINUX-PENDING-7582d0, Medium): on the busy VM the dashboard did not answer, that judgement then took 15 s —
and Gemini CLI, told to wait 10 s, stopped waiting and RAN the call: a graph-listed package installed. Now (:func:`answer_in_time`):

* the dashboard has :data:`TIMEOUT_SECONDS` for both of its requests; the local judgement runs on its own thread
  until :data:`BUDGET_SECONDS` after the hook started — a tool call not judged by then is REFUSED (:data:`NOT_CHECKED_IN_TIME`),
  never passed unjudged; a prompt or a tool's output passes with a note (those checks never block, as in Hermes);
* only the VERDICT is worked out before the answer; what it leaves to record (the audit row, the session) runs
  AFTER it, in a detached child process (:func:`record_detached`); breakage (no plugin, an import error) fails open.

Usage (inside the runner): ``answer_in_time(url, event, body, started)`` (.answer, .record, .late); ``judge_here(body)`` alone.
"""

from __future__ import annotations

import json
import os
import signal
import sys
import time
from pathlib import Path

#: Beside the runner: where the plugin that installed it lives, and its homes —
#: ``{"plugin": <folder>, "hermes_home": …, "blackbox_home": …}`` (written by ``agent_hooks``).
JUDGE_HERE_FILE = "judge-here.json"
#: The stand-in for Hermes' plugins package that :func:`judge_here` loads the plugin under, as
#: ``blackbox_judge_here.<plugin folder>`` (never a name Hermes uses). WHY a parent and not the
#: plugin alone: an add-on is loaded beside the plugin (``<parent>.<add-on>``) and reaches it by its
#: documented entry, ``from ..blackbox import shields``; with the plugin as a top-level package
#: the add-on had no parent and could not import, so its places and checks were missing from every
#: local judgement — exactly while the dashboard is down (FIX-0575).
_HERE_PARENT = "blackbox_judge_here"


def judge_here(body: dict) -> tuple:
    """The dashboard's answer to *body*, worked out in this process: the installed plugin's own
    judgement, loaded from the folder :data:`JUDGE_HERE_FILE` names (its package ``__init__`` is
    not run — only the judgement and what it imports) — and what is left to record, a callable
    (None: nothing). ``({}, None)`` when it cannot be loaded."""
    if __package__:   # imported as the plugin's module (tests, the plugin itself)
        from . import events
        return judged_with(events, body)
    events = load_events()
    return ({}, None) if events is None else judged_with(events, body)


def load_events():
    """The installed plugin's ``agent_hooks.protect.events``, loaded from the folder :data:`JUDGE_HERE_FILE`
    names into this process; None when there is none."""
    import importlib
    where = _where()
    plugin = Path(str(where.get("plugin") or ""))
    if not (plugin / "agent_hooks" / "protect" / "events.py").is_file():
        return None
    for variable, key in (("HERMES_HOME", "hermes_home"), ("BLACKBOX_HOME", "blackbox_home")):
        if where.get(key):
            os.environ[variable] = str(where[key])   # this process only: the homes the dashboard runs with
    # -S keeps site off (no .pth runs): the config library's folder is put on the path by hand.
    sys.path.extend(str(folder) for folder in where.get(LIBRARY_KEY) or [] if str(folder) not in sys.path)
    return importlib.import_module(plugin_package(plugin) + ".agent_hooks.protect.events")


def records_here() -> bool:
    """True when the process that judged may record the event itself; else the runner spools it (:func:`keep`)."""
    home, spool = _homes()
    return not spool or _may_write(home)


def plugin_package(plugin: Path) -> str:
    """The package name the plugin in folder *plugin* is loaded under here (once per process):
    ``blackbox_judge_here.<folder name>``, the same shape as Hermes' ``hermes_plugins.<name>``.
    Stand-in packages only: neither the plugin's nor the parent's ``__init__`` is run."""
    import types
    name = f"{_HERE_PARENT}.{plugin.name}"
    for package_name, path in ((_HERE_PARENT, []), (name, [str(plugin)])):
        package = types.ModuleType(package_name)
        package.__path__ = path   # the parent finds nothing by itself: add-ons are loaded by file
        package.__package__ = package_name
        sys.modules.setdefault(package_name, package)
    return name


#: :data:`JUDGE_HERE_FILE`'s key: the pre-tool payload limit the person chose (``hook_payload_limit_mb``).
LIMIT_KEY = "hook_payload_limit_mb"
#: Its keys for the base interpreters the sender check believes and the config library's folder (``judge_python``).
INTERPRETERS_KEY, LIBRARY_KEY = "interpreters", "library"
#: Its choices and default in MiB — this file imports no plugin code, so a test holds them equal to
#: ``kernel.config_values.schema.HOOK_PAYLOAD_LIMITS_MB`` / ``DEFAULT_HOOK_PAYLOAD_LIMIT_MB``.
PAYLOAD_LIMITS_MB, DEFAULT_PAYLOAD_LIMIT_MB = (4, 16, 64), 16


def payload_limit_bytes() -> int:
    """The most of a pre-tool payload the runner reads, in bytes: the person's choice as the plugin
    last wrote it into :data:`JUDGE_HERE_FILE`. Unreadable, missing or not one of the choices: the
    default (16 MiB) — always bounded, and a call over the limit is refused, never passed."""
    chosen = _where().get(LIMIT_KEY)
    size = chosen if type(chosen) is int and chosen in PAYLOAD_LIMITS_MB else DEFAULT_PAYLOAD_LIMIT_MB
    return size * 1024 * 1024


def _where() -> dict:
    """What :data:`JUDGE_HERE_FILE` says (``{}`` when it can not be read)."""
    try:
        with open(Path(__file__).with_name(JUDGE_HERE_FILE), encoding="utf-8-sig") as handle:
            where = json.loads(handle.read(65536))
    except (OSError, ValueError):
        return {}
    return where if isinstance(where, dict) else {}


def judged_with(events, body: dict) -> tuple:
    answer, judged = getattr(events, "judge_here", events.judge)(body)   # judged here: nobody asked (an older plugin: judge)
    return answer, (None if judged is None else lambda: events.bookkeep(judged))


#: Events whose answer can stop the action.
BLOCKING_EVENTS = frozenset({"pre_tool", "prompt", "post_tool"})
#: How long the dashboard may take to answer (its two requests together) before the runner judges
#: the call itself. WHY 4 s: the dashboard holds the rules warm and answered in 0.1-3.3 s at load 12
#: on the L7 VM, while a fresh process's own judgement needs 8 s and more there (~700 modules to
#: import) — so a SLOW dashboard is worth waiting for, and an ABSENT one (connection refused, at
#: once) leaves the whole budget to the local judgement.
TIMEOUT_SECONDS = 4.0
#: The whole hook's time, from its start to its answer. WHY (Linux round L7, BB-LINUX-PENDING-7582d0):
#: every agent is told to wait 10 s for Blackbox (``kernel.agent_hosts.HOOK_WAIT_SECONDS``), and an
#: agent that stops waiting RUNS the call — on the busy VM the dashboard did not answer, the local
#: judgement then took 15 s, Gemini CLI gave up at 10 s and installed a graph-listed package. The
#: runner now answers by this deadline whatever happens; the rest of the 10 s is the interpreter's
#: start and exit on a busy machine (a whole run took up to 2.5 s more than its budget at load 12 on the L7 VM).
BUDGET_SECONDS = 6.5
#: What the agent is told when a call could not be judged inside :data:`BUDGET_SECONDS`: refused,
#: never passed unjudged (the same rule Hermes keeps for its own timed-out ``pre_tool_call``).
NOT_CHECKED_IN_TIME = ("Blackbox could not check this action in time, so it was refused. It takes too long to read, or the computer is "
                       "very busy. Try it once more; if it is refused again, run it in smaller steps.")
#: What an agent is told when its pre-tool payload could not be read whole (too large, nested too
#: deep, not a JSON object). WHY refused (review 2026-11-26): read as "no call", it was ALLOWED
#: unjudged on every agent — now the same rule as :data:`NOT_CHECKED_IN_TIME`.
NOT_READ = "Blackbox could not read this action in full (it is too large or malformed), so it was refused."
#: The most a detached recorder (:func:`_record_detached`) may run before it ends itself.
RECORD_SECONDS = 120


#: Where the runner sends an event: the v1 contract (``hooks.event``, DEC-283); the older route only when an engine
#: older than v1 answers 404 (an upgrade can leave the older engine running for a moment).
EVENT_ROUTE, OLD_EVENT_ROUTE = "/api/v1/hooks/event", "/api/agent-hooks/event"


def _left(deadline: float) -> float:
    """Seconds until *deadline*; raises TimeoutError once it passed (no request is started late)."""
    left = deadline - time.time()
    if left <= 0.05:
        raise TimeoutError("the dashboard's time is up")
    return left


def _direct():
    """An opener that goes straight to the dashboard, never through a proxy the agent's environment or the system names
    (``kernel.local_http``'s rule). WHY imported here and not at the top: on macOS ``urllib.request`` loads the system's
    proxy frameworks when it is imported, and the hook's frame forks before it asks anything (``judge_apart.framed``);
    a framework loaded before a fork can bring the forked process down."""
    import urllib.request
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def ask(url: str, body: dict, deadline: float = 0.0) -> dict:
    """POST *body* to the dashboard (no change token: DEC-144 proves the sender), inside *deadline*
    (epoch seconds; :data:`TIMEOUT_SECONDS` from now when 0); {} when it cannot answer."""
    deadline = deadline or time.time() + TIMEOUT_SECONDS
    if __package__:   # DEC-176: a verdict only from Blackbox's own dashboard (raises: judged here)
        from .identity import prove_dashboard
    else:   # the copied runner's sibling
        from identity import prove_dashboard
    prove_dashboard(url, body=body)
    # When this hook stops waiting for the dashboard: an answer after it reaches nobody, and the
    # dashboard records it as decided too late, never as stopped (KI-PENDING-f5765e).
    body = {**body, "answer_by": round(deadline, 3)}
    # UTF-8 as read (never ASCII-escaped, which is up to 6x larger): an event within the payload limit stays within the route's.
    data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    import urllib.error
    try:
        return _post(f"{url}{EVENT_ROUTE}", data, deadline)
    except urllib.error.HTTPError as answered:
        if answered.code != 404:
            raise
    return _post(f"{url}{OLD_EVENT_ROUTE}", data, deadline)   # an engine older than v1 (an upgrade in progress)


def _post(where: str, data: bytes, deadline: float) -> dict:
    import urllib.request
    request = urllib.request.Request(where, data=data, method="POST",
                                     headers={"content-type": "application/json"})   # no token: DEC-144 proves the sender
    with _direct().open(request, timeout=_left(deadline)) as response:
        answer = json.loads(response.read(65536))
    return answer if isinstance(answer, dict) else {}


class Verdict:
    """The local judgement's outcome: *answer* (as the dashboard's), *record* (what is left to
    record, run after the agent has its answer), *late* (the judgement did not finish in time —
    the process then ends without waiting for it), *unrecorded* (the dashboard did not answer, so
    nothing recorded the event yet: :func:`keep` does)."""

    def __init__(self, answer: dict, record=None, late: bool = False, unrecorded: bool = False) -> None:
        self.answer, self.record, self.late, self.unrecorded = answer, record, late, unrecorded


def _judge_in_time(event: str, body: dict, deadline: float) -> Verdict:
    """:func:`judge_here`'s answer by *deadline*: in a process of its own that is killed then (:mod:`.judge_apart`),
    in this one where that is not possible (the plugin's own callers, Windows)."""
    if __package__:
        from .judge_apart import judge_apart, judge_on_a_thread, possible
    else:   # the copied runner's sibling
        from judge_apart import judge_apart, judge_on_a_thread, possible
    return (judge_apart if possible() else judge_on_a_thread)(event, body, deadline)


def _answers():
    if __package__:
        from . import answers
    else:   # the copied runner's sibling
        import answers
    return answers


def answer_in_time(url: str, event: str, body: dict, started: float = 0.0) -> Verdict:
    """The dashboard's answer, or — when it does not answer in time and the event can stop the
    action — the same judgement made here (:func:`judge_here`) inside the hook's budget; an empty
    answer when neither can be had (fail open)."""
    started = started or time.time()
    body[_answers().NOTE_KEY] = os.urandom(16).hex()   # in the caller's body too: keep() signs its note with it
    try:
        return Verdict(ask(url, body, min(started + TIMEOUT_SECONDS, started + BUDGET_SECONDS)))
    except Exception as down:   # health: allow BLE001 -- the dashboard is down or slow: judge locally instead
        if event not in BLOCKING_EVENTS:
            return Verdict({}, unrecorded=True)
        sys.stderr.write(f"Blackbox: the dashboard did not answer ({type(down).__name__}); judging here.\n")
    return _judge_in_time(event, body, started + BUDGET_SECONDS)


#: :data:`JUDGE_HERE_FILE`'s key naming the spool folder (``agent_hooks.protect.spool``).
SPOOL_KEY = "spool"
#: The most events that wait in the spool; past it a refusal still leaves its journal mark.
MAX_SPOOLED = 2000
#: The largest spooled event (a write tool's whole file can be in it): past it its text is dropped.
MAX_SPOOLED_BYTES = 512 * 1024
#: The system journal's socket (Linux, systemd) and the tag of Blackbox's marks in it.
JOURNAL_SOCKET, JOURNAL_TAG = "/run/systemd/journal/socket", "blackbox-hook"
#: A journal mark's spool name when the event could not be written to the spool (full, no disk).
UNSPOOLED = "unspooled"
#: Events whose text is the person's own words: never written to the spool.
_PERSONS_WORDS = frozenset({"prompt", "session_start"})


def keep(verdict: Verdict, body: dict, detach: bool = False) -> None:
    """After the answer: record what the dashboard did not (it did not answer in time).

    WHY (Linux round L8, BB-LINUX-PENDING-e6e905, Medium): with the dashboard stopped, a SANDBOXED
    agent's refusal left no row, finding or session. Inside the sandbox Blackbox's data folder is
    read-only (``EROFS``), and below Linux 6.12 the sandbox is a PID namespace whose processes the
    kernel kills when the agent ends — so the detached recorder could neither write nor outlive
    it. Now: the detached recorder (:func:`record_detached`) only where this process may write
    Blackbox's data folder; everywhere else the event goes, before this process ends, into the
    spool the dashboard replays (``agent_hooks.protect.spool.replay``) — a 0600 file in a folder
    the sandbox leaves writable — and a refusal also into the system journal (Linux), which the
    agent can neither change nor delete: a spooled refusal removed before the dashboard read it is
    then itself reported. A call refused unjudged (:data:`NOT_CHECKED_IN_TIME`) is kept the same way."""
    if not verdict.unrecorded or not body or verdict.answer.get("recorded") is False:
        return
    home, spool = _homes()
    if verdict.record is not None and not verdict.late and (not spool or _may_write(home)):
        (record_detached if detach else _now)(verdict.record)
        return
    decided = str(verdict.answer.get("decision") or "allow")
    name = _spooled(spool, body, decided, verdict.late, str(verdict.answer.get("mode") or "")) if spool else ""
    if decided == "block":
        _journal_mark(name, body, verdict.late)


def _may_write(folder: str) -> bool:
    """True when this process may write *folder* (or, before it exists, the folder it would be made
    in). ``access`` answers False on a read-only mount (``EROFS``) — the sandbox's — whatever the modes say."""
    path = os.path.abspath(folder or "/")
    while not os.path.exists(path) and os.path.dirname(path) != path:
        path = os.path.dirname(path)
    return os.access(path, os.W_OK)


def _now(record) -> None:
    record()


def _homes() -> tuple:
    """``(Blackbox's data folder, the spool folder)`` this runner records into ("" when unknown)."""
    if __package__:
        from . import spool
        from ...kernel import constants
        return str(constants.blackbox_home()), str(spool.folder())
    where = _where()
    return str(where.get("blackbox_home") or ""), str(where.get(SPOOL_KEY) or "")


def _spooled(folder: str, body: dict, decided: str, late: bool, mode: str) -> str:
    """Write one event into the spool *folder* (whole or not at all), with the *mode* it was decided in ("": it was never
    judged); its name, "" when not written."""
    import secrets
    body = {**body, "text": ""} if body.get("event") in _PERSONS_WORDS else body
    answers = _answers()
    key = str(body.get(answers.NOTE_KEY) or "")
    body = {name: value for name, value in body.items() if name != answers.NOTE_KEY}   # the agent can read the spool
    entry = {"body": body, "decided": decided, "late": late, "mode": mode, "at": time.time()}   # signed whole, the mode too
    if len(json.dumps(entry, default=str)) > MAX_SPOOLED_BYTES - answers.SIGNATURE_BYTES:
        entry["body"] = {**body, "text": "", "args": {"dropped": "too long to keep"}}
    if key:
        entry[answers.SIGNATURE] = answers.note_signature(key, entry)
    raw = json.dumps(entry, default=str)
    try:
        os.makedirs(folder, mode=0o700, exist_ok=True)
        if len(os.listdir(folder)) >= MAX_SPOOLED:
            return ""
        name = f"{time.time_ns()}-{os.getpid()}-{secrets.token_hex(4)}"
        part = os.path.join(folder, name + ".part")
        handle = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(handle, "w", encoding="utf-8") as out:
            out.write(raw)
        os.replace(part, os.path.join(folder, name + ".json"))   # the replay never reads half an event
        return name
    except OSError:
        return ""


def _journal_mark(name: str, body: dict, late: bool, broken: bool = False) -> None:
    """A refusal's line in the system journal (Linux; nothing where there is none) — or, *broken*, the line that the hook
    let a call pass because Blackbox did not work: agent, event, tool and the spool name — never the call's arguments or
    text. The replay reports a mark whose note is gone."""
    if not os.path.exists(JOURNAL_SOCKET):
        return
    said = "let a {} action pass: Blackbox did not work here" if broken else "refused a {} action"
    fields = {"MESSAGE": f"Blackbox {said.format(body.get('agent'))} ({'not checked in time' if late else 'judged here'})",
              "SYSLOG_IDENTIFIER": JOURNAL_TAG, "PRIORITY": "5", "BLACKBOX_SPOOL_ID": name or UNSPOOLED,
              "BLACKBOX_AGENT": body.get("agent"), "BLACKBOX_EVENT": body.get("event"), "BLACKBOX_TOOL": body.get("tool_name"),
              "BLACKBOX_SESSION": body.get("session"), "BLACKBOX_LATE": "1" if late else "0", **({"BLACKBOX_BROKEN": "1"} if broken else {})}
    lines = "".join(f"{key}={str(value or '').replace(chr(10), ' ')[:300]}\n" for key, value in fields.items())
    try:
        import socket
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as journal:
            journal.settimeout(0.5)
            journal.sendto(lines.encode("utf-8", "replace"), JOURNAL_SOCKET)
    except OSError:
        pass   # no journal here: the spool file is the record


def record_detached(record) -> None:
    """Run *record* after the agent has its answer: in a child process that lets go of the
    agent's pipes at once (the agent waits for this process and its output to end), so recording
    never delays or loses a verdict. Where there is no fork (Windows) it runs here, after the
    answer was written."""
    if not hasattr(os, "fork"):
        record()
        return
    sys.stdout.flush()
    sys.stderr.flush()
    try:
        child = os.fork()   # windows-footgun: ok -- guarded above: no fork means record here
    except OSError:
        record()
        return
    if child:
        return
    try:   # the child: no pipe of the agent's, its own session, a bounded life
        os.setsid()   # windows-footgun: ok -- only in the forked child (POSIX)
        quiet = os.open(os.devnull, os.O_RDWR)
        for stream in (0, 1, 2):
            os.dup2(quiet, stream)
        if hasattr(signal, "alarm"):
            signal.alarm(RECORD_SECONDS)
        record()
    finally:
        os._exit(0)


__all__ = [
    "BLOCKING_EVENTS", "BUDGET_SECONDS", "DEFAULT_PAYLOAD_LIMIT_MB", "EVENT_ROUTE", "JOURNAL_SOCKET", "JOURNAL_TAG",
    "JUDGE_HERE_FILE", "LIMIT_KEY", "MAX_SPOOLED", "NOT_CHECKED_IN_TIME", "NOT_READ", "OLD_EVENT_ROUTE",
    "PAYLOAD_LIMITS_MB", "RECORD_SECONDS", "SPOOL_KEY", "TIMEOUT_SECONDS", "UNSPOOLED", "Verdict", "answer_in_time", "ask",
    "judge_here", "judged_with", "keep", "load_events", "payload_limit_bytes", "record_detached", "records_here",
]
