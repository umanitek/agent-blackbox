"""One hook event from a coding agent: recorded, and — before a tool runs — judged.

:func:`answer_event` is what ``POST /api/agent-hooks/event`` calls with the runner's summary
(:func:`.runner.summary`): :func:`judge` answers, and :func:`bookkeep` records on the recorder
thread after the agent has its answer (KI-552); :func:`record_event` does both before returning
(tests, direct callers). Together they

* judges a ``pre_tool`` call with the ONE guard (``guard.tool_call_verdict``, the same checks a
  Hermes agent's hook runs — threats AND self-protection) and answers ``{"decision": "block",
  "message"}`` or ``allow``; a Codex ``apply_patch`` is judged file by file;
* checks TEXT for prompt injection with the same guard (``guard.text_verdict``: only a verified
  pattern blocks, in Block mode): the prompt before it is sent, a tool's output before the model
  reads it, a file before a pre-read hook lets the agent read it. The text is checked in this
  process and not recorded — the records keep its length, and a finding only its matched phrase
  as local evidence (≤200 chars, redacted — as for a Hermes agent). One exception, the person's
  own choice: with ``agent_activity.record_prompt_text`` on (off by default), a PROMPT's redacted
  text is handed to the instance timeline (``agent_hooks.prompt_text``) — never to the audit log,
  a finding or a report;
* writes the event to the agent's own audit log (``audit.record_for``) under the Hermes event names
  Agent activity already rebuilds sessions from — so each agent's sessions and tool calls show;
* keeps a small per-agent record (:data:`STATE_FILE`): last event, events seen, sessions (hashed
  ids only), errors — what tells HOOKED from CONNECTED.

**Undo:** decides one call at a time with the guard; with protection off no hook calls it.
Session records stay in Blackbox's own data folder.
"""

from __future__ import annotations

import hashlib
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Mapping, Optional

from ... import audit, guard
from ...kernel import action_context, constants
from ...kernel.persistence_places import one_snapshot
from ...kernel.config import load_blackbox_config, one_entry_read
from ...kernel.bounded_files import read_json_object, write_json_object
from ...kernel.agent_hosts import BY_ID, DECISION_TOO_LATE, session_key   # session_key: moved to the kernel, still named here
from ..observe import Sender, acting_event, origin_of
from ..observe import session_start
from . import recorder, sandbox_errors, unverified
from .answers import REPLACES_OUTPUT
from .unverified import unplaced
from .event_fields import validate
from .tool_shapes import patch_sections

if TYPE_CHECKING:
    from ..tracking import Captured

#: Tools whose output is a fetched web page (an injection there names its site).
_FETCH_TOOLS = ("webfetch", "web_fetch", "fetch", "web_extract", "browse", "read_url", "url")
_EMPTY = {"findings": [], "blocked": [], "decision": "", "message": "", "notes": []}
#: The audit events a dependency check's results are recorded under — the Hermes hooks' own
#: (``guard.dependency_files``), so every agent's session reads the same (KI-602).
NOTES_EVENT = "dependency_check"
LANDED_EVENT = "post_install_dependencies"

#: An answer this close to the hook's limit may arrive after it (the bytes still travel): it is
#: recorded as too late rather than claimed as a stop — Blackbox under-claims, never over-claims.
LATE_MARGIN_SECONDS = 0.25

#: Sessions kept per agent (the oldest go first).
MAX_SESSIONS = 40
#: The audit event each hook event is written as (Agent activity's own vocabulary).
AUDIT_EVENT = {"session_start": "session_start", "prompt": "user_prompt", "pre_tool": "pre_tool_call",
               "post_tool": "post_tool_call", "turn_end": "agent_turn_end", "stop": "session_end",
               "subagent_start": "subagent_start", "subagent_stop": "subagent_stop", "config_change": "config_change",
               "attention": "agent_attention"}

_lock = threading.Lock()

#: How many sessions' answered calls are remembered (the least recently active go first), and
#: how many calls per session.
MAX_ANSWERED_SESSIONS = 256
MAX_ANSWERED_PER_SESSION = 256
#: ``session`` → ``(the agent's tool-call id, event)`` → the answer. WHY: an agent can report ONE
#: call through two hook forms (Cline's hook script and its SDK plugin; OpenCode's two plugin
#: files) or send the same event twice; the repeat gets the first answer and is not recorded or
#: counted again (KI-551). Keyed per session on the agent's OWN call id, with no time limit — the
#: same id is the same call however late it comes — and bounded per session and in sessions, so
#: a busy session cannot push another session's calls out.
_answered: OrderedDict[str, OrderedDict[tuple[str, str], dict[str, Any]]] = OrderedDict()


def _answered_before(session: str, call: tuple[str, str]) -> dict[str, Any] | None:
    with _lock:
        calls = _answered.get(session)
        return dict(calls[call]) if calls is not None and call in calls else None


def _note_answer(session: str, call: tuple[str, str], answer: Mapping[str, Any]) -> None:
    with _lock:
        calls = _answered.setdefault(session, OrderedDict())
        _answered.move_to_end(session)
        calls[call] = dict(answer)
        while len(calls) > MAX_ANSWERED_PER_SESSION:
            calls.popitem(last=False)
        while len(_answered) > MAX_ANSWERED_SESSIONS:
            _answered.popitem(last=False)


def state_path():
    return constants.blackbox_home() / "agent-hooks" / "state.json"


def read_state() -> dict[str, Any]:
    data = read_json_object(state_path()) or {}
    return data if isinstance(data.get("agents"), dict) else {"agents": {}}


def write_state(state: Mapping[str, Any]) -> None:
    write_json_object(state_path(), state, what="the agent hooks state")


def _merge(verdicts: list[Mapping[str, Any]]) -> dict[str, Any]:
    """One answer from several verdicts: blocked when any blocks, flagged when any flags."""
    findings = [finding for verdict in verdicts for finding in verdict.get("findings") or []]
    blocked = [identifier for verdict in verdicts for identifier in verdict.get("blocked") or []]
    decisions = [str(verdict.get("decision") or "") for verdict in verdicts]
    decision = "block" if "block" in decisions else next((d for d in decisions if d), "")
    message = next((str(v.get("message")) for v in verdicts if v.get("decision") == "block" and v.get("message")), "")
    notes = list(dict.fromkeys(note for verdict in verdicts for note in verdict.get("notes") or []))
    return {"findings": findings, "blocked": blocked, "decision": decision, "message": message, "notes": notes}


def _tool_verdicts(tool_name: str, args: Any, cwd: str = "", agent: str = "") -> list[Mapping[str, Any]]:
    """The tool call itself, run by *agent* in its folder *cwd* — and, for Codex's ``apply_patch``, each file
    it touches as a write (a deletion as a whole-file write, an update or addition with the patch)."""
    verdicts = [guard.tool_call_verdict(tool_name=tool_name, args=args, cwd=cwd, agent=agent)]
    if tool_name == "read_file" and isinstance(args, dict) and isinstance(args.get("paths"), list):
        # One call that reads several files (Cline's read_files): each file is judged.
        verdicts += [guard.tool_call_verdict(tool_name="read_file", args={"path": str(path)}, cwd=cwd, agent=agent)
                     for path in args["paths"][1:]]
    if tool_name == "apply_patch" and isinstance(args, dict):
        verdicts += [guard.tool_call_verdict(tool_name="write_file", cwd=cwd, agent=agent,
                                             args={"path": path, "content": ""} if deleted else {"path": path, "patch": lines})
                     for path, lines, deleted in patch_sections(str(args.get("patch") or ""))]
    return verdicts


def _verdict(event: Mapping[str, Any]) -> dict[str, Any]:
    kind, text = event["event"], event["text"]
    if kind == "pre_tool" and (event["tool_name"] or event["args"]):   # a call whose tool is not named is judged too
        with action_context.sandboxed_in(event["sandbox_profile"] if event["sandboxed"] is True else ""), one_entry_read(), \
                one_snapshot():   # FIX-0626: the settings once for every file; BB-151: the places' stamps once too
            verdicts = _tool_verdicts(event["tool_name"], event["args"], event["cwd"], event["agent"])
        if text:   # a file a pre-read hook is about to let the agent read
            verdicts.append(guard.text_verdict([("in-tool-output", text)], before_tool=event["tool_name"] or "read_file"))
        if (outside := session_start.refusal(event["agent"], event["session"], event.get(unplaced.FIELD))):
            # A session the OS did not show inside the sandbox, in Block mode (DEC-265's session-start check)
            verdicts.append({"findings": [outside], "blocked": [outside["identifier"]], "decision": "block",
                             "message": str(outside.get("advice") or "")})
        return _merge(verdicts)
    if kind in ("prompt", "session_start") and text:   # a task's first message comes with its start (Cline, KI-604)
        return _merge([guard.text_verdict([("in-user-prompt", text)])])
    if kind == "post_tool" and text:
        fetched = event["tool_name"].lower().startswith(_FETCH_TOOLS)
        return _merge([guard.text_verdict([("in-fetched-page" if fetched else "in-tool-output", text)],
                                          held_back=event["agent"] in REPLACES_OUTPUT)])
    return dict(_EMPTY)


def _landed(event: Mapping[str, Any]) -> dict[str, Any]:
    """After a tool ran: what an install added to its lockfile — the same after-install check the
    Hermes post hook runs (``guard.after_tool_call_verdict``, KI-602). Flags, never refuses."""
    if event["event"] != "post_tool" or not event["tool_name"]:
        return dict(_EMPTY)
    return dict(guard.after_tool_call_verdict(tool_name=event["tool_name"], args=event["args"], cwd=event["cwd"]))


def _remember(event: Mapping[str, Any], session: str, decision: str) -> None:
    now = time.time()
    with _lock:
        state = read_state()
        agent = state["agents"].setdefault(event["agent"], {})
        if unplaced.FIELD in event:
            unplaced.remember(agent, now)
        else:
            agent["last_event"] = now
            agent["events"] = int(agent.get("events", 0)) + 1
        sessions = agent.setdefault("sessions", {})
        row = sessions.setdefault(session, {"first": now, "events": 0, "tools": 0, "blocked": 0, "too_late": 0, "folder": ""})
        row["last"] = now
        row["events"] += 1
        row["tools"] += event["event"] == "pre_tool"
        row["blocked"] += decision == "block"
        row["too_late"] = int(row.get("too_late", 0)) + (decision == DECISION_TOO_LATE)
        row["folder"] = (event["cwd"].rstrip("/").rsplit("/", 1)[-1] or row["folder"])[:120]
        row["ended"] = event["event"] == "stop" or (row.get("ended", False) and event["event"] in ("turn_end", "subagent_stop"))
        # Inside File Shield's OS sandbox (the runner proved it with the canary): once seen, the session is.
        row["sandboxed"] = bool(row.get("sandboxed")) or event.get("sandboxed") is True
        for old in sorted(sessions, key=lambda key: sessions[key].get("last", 0))[:-MAX_SESSIONS]:
            sessions.pop(old)
        write_state(state)


def note_error(agent: str) -> None:
    """Counts a failed event for *agent* (shown as DEGRADED when errors outnumber good events lately)."""
    with _lock:
        state = read_state()
        row = state["agents"].setdefault(agent, {})
        row["errors"] = int(row.get("errors", 0)) + 1
        row["last_error"] = time.time()
        write_state(state)


@dataclass(frozen=True)
class Judged:
    """One event after its verdict: what :func:`bookkeep` records (the audit row, the per-agent
    state, the instance timeline). *process*: the agent process learned while the hook waited."""

    event: dict[str, Any]
    session: str
    verdict: dict[str, Any]
    findings: list[dict[str, Any]]
    blocked: bool
    process: Optional[Captured]
    decision: str = ""   # what is RECORDED: the verdict's, or DECISION_TOO_LATE for a stop the agent never got
    landed: tuple[dict[str, Any], ...] = ()   # after the call: listed packages an install added (critical when verified)
    notes: tuple[str, ...] = ()               # what could not be checked ("dependencies not checked: …")


def judge_here(body: Any) -> tuple[dict[str, Any], Optional[Judged]]:
    """:func:`judge` made in the agent's hook runner itself (``judge_here``: the engine's verdict could not be had),
    where no question reaches the person (``kernel.action_context.judging_here``); the answer names the ``mode`` it was judged in."""
    with action_context.judging_here(), one_entry_read():   # one read: the mode named is the mode judged in
        answer, judged = judge(body)
        return {**answer, "mode": load_blackbox_config().mode}, judged


def judge(body: Any, sender: Optional[Sender] = None) -> tuple[dict[str, Any], Optional[Judged]]:
    """:func:`_judge`'s answer — and, when it did not finish on a tool call while a plain call of the same agent is
    judged, a refusal: that call was not checked (``guard.refused_unjudged``). Raises when Blackbox itself is broken."""
    try:
        return _judge(body, sender)
    except Exception as exc:
        agent = body.get("agent") if isinstance(body, dict) else None
        if not isinstance(agent, str) or agent not in BY_ID or body.get("event") != "pre_tool":
            raise
        plain = {"agent": agent, "event": "pre_tool", "tool_name": guard.PLAIN_CALL[0], "args": guard.PLAIN_CALL[1]}
        refused = guard.refused_unjudged(exc, str(body.get("tool_name") or "")[:120], lambda: _judge(plain))
        if refused is None:
            raise
        return {**unverified.told(refused), "recorded": False}, None


def _from_sender(event: dict[str, Any], sender: Optional[Sender]) -> tuple[dict[str, Any], str]:
    """*event* as its *sender* lets it count, and why it was not sent by that agent's runner ("": it may be recorded). One from
    a copy of the agent Blackbox can not place is recorded in a session of its own, never dropped (BB-057, :mod:`.unverified.unplaced`)."""
    if sender is None:
        return event, ""
    origin = origin_of(sender, event["runner_pid"], event["pid"], event["agent"])
    return (unplaced.apart(event, origin.unplaced_copy), "") if origin.unplaced_copy else (event, origin.why_not)


def _recorded_decision(event: dict[str, Any], verdict: dict[str, Any], blocked: bool) -> str:
    """What is recorded for *event* (``Judged.decision``): the verdict's decision, or what became of a stop that stopped nothing."""
    if blocked and event["event"] == "post_tool" and event["agent"] not in REPLACES_OUTPUT:
        return "flag"   # the agent was shown the output, with the warning beside it (BB-184)
    if blocked and event["answer_by"] and time.time() > event["answer_by"] - LATE_MARGIN_SECONDS:
        return DECISION_TOO_LATE   # the hook had stopped waiting: the action ran
    return str(verdict.get("decision") or "")


def _judge(body: Any, sender: Optional[Sender] = None) -> tuple[dict[str, Any], Optional[Judged]]:
    """The answer to one hook event — and what is left to record (None: nothing); a ValueError for a
    malformed one. Only what the answer needs runs here: the checks, the verdict, the hook's ancestry
    (``tracking.capture``, microseconds). *sender*: its HTTP connection, recorded only when that agent's
    runner sent it (DEC-144, :mod:`.unverified`); None for in-process callers (the runner itself)."""
    event, reported = acting_event(validate(body))   # whose it is: Devin runs Claude Code's hook file too
    state = read_state()["agents"].get(event["agent"], {})
    if state.get("disabled"):
        return {"decision": "allow", "message": "", "recorded": False}, None   # a stale hook after "Stop protecting"
    event, unproven = _from_sender(event, sender)
    if unproven:
        return unverified.answer(event["agent"], _verdict(event), unproven), None
    if event["broken"]:   # the agent's own hook let a call pass: Blackbox's check crashes there (judge_apart.again)
        guard.check_broken("the agent's hook", event["broken"])
        return {"decision": "allow", "message": "", "recorded": True}, None
    if reported:   # judged here as well, recorded once: by the agent's own hook
        return {**unverified.told(_verdict(event)), "recorded": False}, None
    session = session_key(event["agent"], event["session"], event["cwd"])
    call_key = (event["tool_call_id"], event["event"])
    if event["tool_call_id"] and event["event"] in ("pre_tool", "post_tool"):
        again = _answered_before(session, call_key)
        if again is not None:
            return {**again, "recorded": False}, None   # the same call, reported through a second hook form
    verdict = _verdict(event)
    landed = _landed(event)
    findings = [{**finding, "tool_name": event["tool_name"]} for finding in verdict.get("findings") or []]
    blocked = verdict.get("decision") == "block"
    answer = {**unverified.told(verdict), "recorded": True}
    run = sandbox_errors.SandboxRun(event["sandbox_profile"], event["pid_namespace"])
    refused = sandbox_errors.refusals(event["text"], run) if event["event"] == "post_tool" and event["sandboxed"] is True \
        and sandbox_errors.read_output_of(event["tool_name"]) else []
    if refused and not blocked:   # the kernel refused part of the call: said to the agent, counted once each (KI-590, KI-637)
        said = sandbox_errors.note(refused, event["agent"], event["cwd"])
        if said:
            answer["note"] = said
        event["refused"] = sandbox_errors.counted(refused)
        if event["refused"]:
            verdict = {**verdict, "decision": "block", "message": sandbox_errors.reason(refused, event["agent"], event["cwd"])}
        recorder.submit(lambda: sandbox_errors.emit(refused, event["agent"], session, event["cwd"], event["pid"]))
    if event["tool_call_id"] and event["event"] in ("pre_tool", "post_tool"):
        _note_answer(session, call_key, answer)
    from .. import tracking   # late: tracking imports this package's editors
    process = tracking.capture(event, session)
    decision = _recorded_decision(event, verdict, blocked)
    notes = tuple(dict.fromkeys([*(verdict.get("notes") or []), *(landed.get("notes") or [])]))
    landed_findings = tuple({**finding, "tool_name": event["tool_name"]} for finding in landed.get("findings") or [])
    return answer, Judged(event, session, verdict, findings, blocked, process, decision, landed_findings, notes)


def bookkeep(judged: Judged) -> None:
    """Record a judged event: the agent's audit log, its per-agent state and its instance."""
    event, session, verdict, decision = judged.event, judged.session, judged.verdict, judged.decision
    detail: dict[str, Any] = {"session_id": session, **({unplaced.FIELD: True} if unplaced.FIELD in event else {})}
    if event["event"] in ("pre_tool", "post_tool"):
        detail.update(tool_name=event["tool_name"], tool_call_id=event["tool_call_id"] or f"{session}:{time.time()}")
    if event["event"] == "pre_tool":
        detail.update(args=event["args"], decision=decision or "allow")
    if event["event"] == "prompt":
        detail["prompt_chars"] = event["prompt_chars"]
    if event["text"]:
        detail["checked_chars"] = len(event["text"])   # the text itself is never recorded
    if decision and event["event"] != "pre_tool":
        detail["decision"] = decision
    if decision == "block":   # which findings refused the call (not a too-late one: that action ran, LES-142)
        detail["blocked"] = list(verdict.get("blocked") or [])
    if event["sub"] or event["event"] in ("subagent_start", "subagent_stop"):
        detail["sub_agent"] = hashlib.sha256(event["sub"].encode("utf-8")).hexdigest()[:12] if event["sub"] else ""
        detail["sub_agent_type"] = event["sub_type"]
    audit.record_for(event["agent"], event=AUDIT_EVENT[event["event"]], workspace=event["cwd"], findings=judged.findings or None, detail=detail)
    unverified.note_dashboard(event["agent"], event["unproven"])   # judged here: the dashboard was not proven (DEC-176)
    _record_dependency_results(judged)
    _remember(event, session, decision)
    from .. import tracking   # late: tracking imports this package's editors
    tracking.track(event, session, decision=decision, findings=len(judged.findings) + len(judged.landed),
                   reason=reason_of(verdict, judged.findings),
                   text=event["text"] if event["event"] == "prompt" else "",   # kept only if the person turned that on
                   process=judged.process)
    if event["event"] == "post_tool" and event["sandboxed"]:   # a refusal the kernel made during that call (KI-568)
        tracking.attribute_kernel_refusals()


def _record_dependency_results(judged: Judged) -> None:
    """The dependency check's results on the agent's session, as the Hermes hooks record them: a
    listed package an install added (its own row, so its alert names the removal), and what could
    not be checked — never silent (KI-602)."""
    event, session = judged.event, judged.session
    if judged.landed:
        audit.record_for(event["agent"], event=LANDED_EVENT, workspace=event["cwd"], findings=list(judged.landed),
                         detail={"session_id": session, "tool_name": event["tool_name"], "decision": "flag",
                                 "after_install": True, "tool_call_id": event["tool_call_id"] or f"{session}:{time.time()}"})
    if judged.notes:
        audit.record_for(event["agent"], event=NOTES_EVENT, workspace=event["cwd"],
                         detail={"session_id": session, "tool_name": event["tool_name"], "notes": list(judged.notes)[:10]})


#: The most finding titles a flagged row names as its reason.
MAX_REASON_TITLES = 3


def reason_of(verdict: Mapping[str, Any], findings: list[dict[str, Any]]) -> str:
    """Why an event was refused OR flagged, in words: what the agent was told when it was refused,
    else the titles of the findings that flagged it. WHY: a flagged row once carried no reason at
    all — the person saw "flagged" and nothing else (KI-573, real Cline and OpenCode runs
    2026-11-22). Empty only when nothing was found."""
    message = str(verdict.get("message") or "")
    if message:
        return message
    titles = list(dict.fromkeys(str(finding.get("title") or finding.get("identifier") or "") for finding in findings))
    titles = [title for title in titles if title]
    more = len(titles) - MAX_REASON_TITLES
    return "; ".join(titles[:MAX_REASON_TITLES]) + (f" (and {more} more)" if more > 0 else "")


def record_event(body: Any) -> dict[str, Any]:
    """Record one hook event and answer it, both before returning. Raises ValueError for a
    malformed event."""
    answer, judged = judge(body)
    if judged is not None:
        bookkeep(judged)
    return answer


def answer_event(body: Any, sender: Optional[Sender] = None) -> dict[str, Any]:
    """Answer one hook event now and record it right after, on the recorder thread (:mod:`.recorder`) —
    what ``POST /api/agent-hooks/event`` calls with its *sender*; a ValueError for a malformed event (KI-552).
    A session start then runs every :func:`on_session_start` listener there too."""
    answer, judged = judge(body, sender)
    if judged is not None:
        recorder.submit(lambda: bookkeep(judged))
        if judged.event["event"] == "session_start":
            session_start.started(judged.event["agent"], judged.event["session"], sender)
    return answer
