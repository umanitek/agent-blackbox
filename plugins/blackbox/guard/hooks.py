"""The five Hermes hook entry points — every tool call and model request passes here.

``on_pre_tool_call`` / ``on_pre_api_request`` run detection BEFORE execution
and may block (block mode, verified rules only); ``on_post_tool_call`` logs
local activity and starts background discovery; ``on_session_start`` /
``on_session_end`` manage per-session context. Fail-open at every boundary: a
Blackbox fault must never break the host agent.
"""

from __future__ import annotations

import functools
import json
import logging
from dataclasses import dataclass
from typing import Any, Callable, Optional, TypedDict
from .. import audit, detection, overrides, shields
from ..kernel import action_context, agent_hosts, config as config_mod, constants, persistence_places, threat_ids
from ..kernel.config import BlackboxConfig
from . import api_request, background, graph_rules
from . import injection_sites
from . import reporting
from .judgement import failure, raw_findings
from .reporting import blackbox_block_message
from .graph_rules import ALLOWED_BY_PERMISSION, asked_shell_startup, held as _held_unchecked
from . import dependency_files, effects, host_process, session_context
from .activity import record_activity as _record_activity

logger = logging.getLogger(__name__)


def _config() -> BlackboxConfig:
    return config_mod.load_blackbox_config()


# ---------------------------------------------------------------------------
# Hook handlers
# ---------------------------------------------------------------------------


def _decision(cfg: BlackboxConfig, findings: list[detection.Finding], blocking: list[detection.Finding],
              overridden: Optional[list[detection.Finding]] = None) -> str:
    """What the hook DID, for the audit row: "block", "flag", or "flag (local override)" when a
    verified rule would have blocked but the operator unblocked it here (R7b). *overridden*: what
    :func:`_split` demoted for this call (None: worked out here)."""
    if blocking:
        return "block"
    overridden = _split(cfg, findings)[1] if overridden is None else overridden
    return "flag (local override)" if overridden else "flag"


def _decision_detail(cfg: BlackboxConfig, findings: list[detection.Finding], blocking: list[detection.Finding],
                     overridden: list[detection.Finding]) -> dict[str, Any]:
    """The audit row's ``decision`` and, when something blocked, ``blocked`` —
    which findings did, so each report can say blocked or flagged (threat-profiles D3)."""
    out: dict[str, Any] = {"decision": _decision(cfg, findings, blocking, overridden)}
    if blocking:
        out["blocked"] = [f.identifier for f in blocking]
    return out


def _split(cfg: BlackboxConfig, findings: list[detection.Finding],
           permissions: Optional[shields.HookPermissions] = None) -> tuple[list[detection.Finding], list[detection.Finding]]:
    """``(blocking, overridden)`` for one call: :func:`_would_block` split by the operator's local overrides (R7b),
    ``overrides.json`` read once. An install not checked is held (FIX-0619) unless a rule blocks, never when one flags."""
    permissions = permissions or shields.hook_permissions(action_context.acting_agent(), action_context.working_folder())
    blocking, overridden = _would_block(cfg, findings, permissions), []
    if blocking:
        try:
            blocking, overridden = overrides.demote_blocking(blocking, overrides.OverrideStore().unblocked())
        except Exception:  # health: allow BLE001 -- fail open to the published rule (a malformed overrides.json)
            logger.warning("blackbox: overrides.json could not be read; every published rule applies", exc_info=True)
    if cfg.block_enabled and not blocking:
        blocking = _held_unchecked([finding for finding in findings if ALLOWED_BY_PERMISSION not in finding.fields],
                                   permissions, action_context.acting_agent(), action_context.working_folder())
    return blocking, overridden


def _blocking(cfg: BlackboxConfig, findings: list[detection.Finding]) -> list[detection.Finding]:
    """The findings that block this call (:func:`_split`'s first half)."""
    return _split(cfg, findings)[0]


def _permitted(findings: list[detection.Finding], permissions: shields.HookPermissions) -> list[detection.Finding]:
    """*findings* less those a HOOK-route permission the person ALLOWED (or allowed once) lets through, each marked.
    An allowed shell startup edit is recorded as information, or high when a line in it is suspicious (DEC-261)."""
    for finding in findings:
        if allowed := permissions.allowing(finding.matched, finding.kind or ""):
            finding.fields[ALLOWED_BY_PERMISSION] = allowed
    kept = asked_shell_startup([finding for finding in findings if ALLOWED_BY_PERMISSION not in finding.fields], permissions,
                               action_context.acting_agent(), action_context.working_folder())
    for finding in findings:
        if finding.matched == detection.SHELL_STARTUP and ALLOWED_BY_PERMISSION in finding.fields:
            finding.severity = "high" if finding.fields.get(detection.SHELL_SUSPICIOUS) else "info"
    return kept


def _would_block(cfg: BlackboxConfig, findings: list[detection.Finding],
                 permissions: Optional[shields.HookPermissions] = None) -> list[detection.Finding]:
    """The findings that block this call (empty unless block mode is on).

    Confirmed findings and custom rules block; community/heuristic ones only alert. Never blocking:
    ``flag-only`` (KI-385), ``vulnerability`` while ``vulnerable-packages`` allows it (its default: a
    legit-but-vulnerable package must keep working), and IOC findings (higher-churn blocklists, in
    audit first). *permissions*: the acting agent's HOOK-route permissions in its folder (None: read
    once here from ``kernel.action_context``); what one ALLOWS is only flagged (:func:`_permitted`),
    what one blocks keeps its rule — startup places in every mode, the rest in Block mode.
    """
    permissions = permissions or shields.hook_permissions(action_context.acting_agent(), action_context.working_folder())
    findings = _permitted(findings, permissions)
    # Refused in EVERY mode: Blackbox's own core (2026-11-20 — in Audit mode an agent could switch
    # the guard off and was merely flagged for it) and what the person protected with File Shield
    # (2026-11-21: their own explicit rule). Nothing else blocks unless Block mode is on.
    always = [f for f in findings if f.matched in detection.ALWAYS_BLOCKED_MATCHES]
    if not cfg.block_enabled:
        return always
    # The set the rule order reads too; every rule that covers an install is judged here (``Finding.others``).
    flag_kinds = threat_ids.package_rules.FLAGGING_KINDS - (
        {constants.KIND_VULNERABILITY} if permissions.blocks(constants.KIND_VULNERABILITY) else frozenset())
    return always + [
        f for f in findings
        if (f.confirmed or f.source in ("custom", "secret")) and getattr(f, "kind", None) not in flag_kinds
        and f.category != "ioc" and cfg.meets_block_threshold(f.severity) and f not in always
    ]


def _normalised_call(tool_name: Any, args: Any) -> tuple[str, Any]:
    """``(tool_name, args)`` the checks can read: the name as text, and *args* as the object it
    encodes when a host hands the arguments over as JSON text (Hermes passes a dict; another host,
    or a raw model reply, may pass the string) — the same fields are checked either way."""
    name = tool_name if isinstance(tool_name, str) else str(tool_name or "")
    if isinstance(args, str) and args.lstrip().startswith("{"):
        try:
            parsed = json.loads(args)
        except (ValueError, RecursionError):   # not JSON, or nested too deep to parse: checked as text
            return name, args
        return name, parsed if isinstance(parsed, dict) else args
    return name, args


def _with_normalised_call(hook: Callable[..., Any]) -> Callable[..., Any]:
    """Run *hook* on :func:`_normalised_call`'s ``(tool_name, args)`` — an odd shape there once made
    detection raise, and a raising hook lets the call through (fail-open)."""
    @functools.wraps(hook)
    def wrapper(tool_name: Any = "", args: Any = None, **kwargs: Any) -> Any:
        name, normalised = _normalised_call(tool_name, args)
        return hook(tool_name=name, args=normalised, **kwargs)
    return wrapper


@dataclass(frozen=True)
class _Judgement:
    """What the checks make of one tool call: the rules they ran on (and how they were read),
    the findings worth flagging, and the ones that block. Built once by :func:`_judge` for both
    the Hermes hook and :func:`tool_call_verdict`, so the two can never disagree."""

    cfg: BlackboxConfig
    rules: Any
    graph_evidence: Any
    findings: list[detection.Finding]
    blocking: list[detection.Finding]
    overridden: list[detection.Finding]   # would have blocked; a local override demoted them (R7b)
    notes: list[str]   # what could not be checked ("dependencies not checked: …"), said on the session


def _judge(tool_name: str, args: Any, cwd: str = "", agent: str = "", act: bool = True) -> _Judgement:
    """The checks on one call *agent* runs in the folder *cwd* (``kernel.action_context``: a script a
    command names by a relative path is the one there; a folder rule scoped to an agent is its own).
    *act* False: judge only — no git-settings snapshot is taken (a caller that holds no token, and so is
    not this agent's own hook, must never reset the take-back of DEC-218)."""
    # one read: config, shields, watch rules, permissions; and one snapshot of the places' stamps (BB-151: one per block re-stamped them ~10x)
    with config_mod.one_entry_read(), action_context.working_in(cwd, agent), persistence_places.one_snapshot():
        cfg = _config()
        # a repository's run-later git settings, before the call (DEC-218); never for a judge-only ask
        outside = effects.before(action_context.working_folder()) if act else []
        rs, graph_evidence = graph_rules.detection_rules(cfg, tool_name, args)
        notes: list[str] = [graph_evidence["unread"]] if graph_evidence.get("unread") else []
        active = shields.snapshot()   # every shield's mode, read once for this call
        raw = detection.refusing_unread(tool_name, lambda: raw_findings(cfg, rs, tool_name, args, active, notes), failure.check_failed)
        worthy = [*reporting._flag_worthy(cfg, detection.with_others(raw), active), *outside]
        # the acting agent's permissions, in its folder; one finding an install, a rule that blocks it first
        findings, blocking, overridden = detection.one_each(raw, worthy, *_split(cfg, worthy))
    return _Judgement(cfg, rs, graph_evidence, findings, blocking, overridden, notes)


def _refusals_after(exc: BaseException, tool_name: str, args: Any, last: bool = False) -> list[detection.Finding]:
    """Why a call whose judgement raised is refused; [] when Blackbox can not judge a plain call either (:mod:`.judgement.failure`)."""
    return failure.refusals_after(exc, tool_name, args, lambda: _judge(*failure.PLAIN_CALL), last=last)


def refused_unjudged(exc: BaseException, tool_name: str, judge_plain: Callable[[], Any]) -> Optional[dict[str, Any]]:
    """For a caller of the guard whose own handling of a tool call raised *exc*: the verdict that refuses the call,
    recorded as a guard error; None when *judge_plain* (the caller's own path on ``PLAIN_CALL``) raises too."""
    if not failure.works(judge_plain):
        return None
    reporting.hook_failed("pre_tool_call", exc, tool_name=tool_name, consequence="the action was refused")
    found = [detection.unread_finding(tool_name, [f"the judgement ({type(exc).__name__})"], every_mode=True)]
    return reporting.verdict_after_failure(exc, tool_name, found)


PLAIN_CALL = failure.PLAIN_CALL
#: Tell the person a check of Blackbox's does not work (HIGH, once an hour per cause): :func:`.judgement.failure.broken`.
check_broken = failure.broken


class ToolCallVerdict(TypedDict):
    """:func:`tool_call_verdict`'s (and :func:`after_tool_call_verdict`'s) answer. ``findings``
    are ``Finding.to_dict()`` rows; ``blocked`` the identifiers that block; ``decision`` is "",
    "flag", "flag (local override)" or "block"; ``message`` what the agent is told when blocked
    ("" otherwise); ``notes`` what could not be checked, for the caller to record on its session."""

    findings: list[dict[str, Any]]
    blocked: list[str]
    decision: str
    message: str
    notes: list[str]


@_with_normalised_call
def tool_call_verdict(tool_name: str = "", args: Any = None, cwd: str = "", agent: str = "", act: bool = True,
                      **_: Any) -> ToolCallVerdict:
    """What Blackbox makes of one tool call, for a runtime that is not Hermes (2026-11-20).

    The OpenClaw plugin asks this through the dashboard (``POST /api/guard/verdict``) before
    each tool call, so an OpenClaw agent is judged by the SAME checks as a Hermes agent — the
    verified threat graph, the protected paths, every shield, the kill list, local overrides —
    instead of by a second copy of them. Nothing is recorded or reported here: the asking
    runtime records the finding under its own agent's name. Raises on failure (the caller then
    falls back to its own built-in checks).

        verdict = guard.tool_call_verdict("exec", {"command": "npm install left-pad"})
        verdict["decision"], verdict["blocked"], verdict["message"]

    *cwd*: the folder the agent runs the call in (its hook names it), so a script a command names
    by a relative path is the right file (``kernel.action_context``). *agent*: the asking agent's
    catalogue id (``claude-code``), so a folder rule the person scoped to it applies.
    """
    try:
        judged = _judge(tool_name, args, cwd, agent, act)
    except Exception as exc:   # health: allow BLE001 -- raised again by verdict_after_failure when Blackbox itself is broken
        return ToolCallVerdict(**reporting.verdict_after_failure(exc, tool_name, _refusals_after(exc, tool_name, args)))
    decision = _decision(judged.cfg, judged.findings, judged.blocking, judged.overridden) if judged.findings else ""
    return ToolCallVerdict(findings=[finding.to_dict() for finding in judged.findings],
                           blocked=[finding.identifier for finding in judged.blocking], decision=decision,
                           message=blackbox_block_message(judged.blocking) if judged.blocking else "", notes=judged.notes)


@_with_normalised_call
def after_tool_call_verdict(tool_name: str = "", args: Any = None, cwd: str = "", agent: str = "", act: bool = True,
                            **_: Any) -> ToolCallVerdict:
    """What one tool call left AFTER it ran, for a runtime that is not Hermes (the Hermes post hook runs the same):
    the packages an install added (``dependency_files.after_check``, KI-602) and a repository's new run-later git
    settings, taken back (``effects``, DEC-218). Never blocks (it already ran). ``after_tool_call_verdict("terminal", args, cwd="/app")``"""
    check = dependency_files.after_check(_config(), tool_name, args, cwd)
    # *act* False (a caller holding no token): never take back keys in a repository the body names (security review V2)
    taken = effects.after(cwd, shields.hook_permissions(agent or action_context.acting_agent(), cwd), tool_name) if act else []
    found = [*check.findings, *taken]
    return ToolCallVerdict(findings=[finding.to_dict() for finding in found], blocked=[],
                           decision="flag" if found else "", message="", notes=check.notes)


@_with_normalised_call
def on_pre_tool_call(
    tool_name: str = "",
    args: Any = None,
    task_id: str = "",
    session_id: str = "",
    tool_call_id: str = "",
    **_: Any,
) -> Optional[dict[str, str]]:
    """Detect threats; audit + report; block in block mode for ≥ block_severity.

    Only CONFIRMED graph findings can block; discovery candidates only alert.
    """
    blocking: Optional[list[detection.Finding]] = None   # None until the judgement is made
    try:
        judged = _judge(tool_name, args, host_process.facts()["cwd"], agent_hosts.HERMES_ID)   # this Hermes process's folder
        cfg, findings, blocking = judged.cfg, judged.findings, judged.blocking
        dependency_files.record_notes(judged.notes, tool_name, session_id)
        _record_activity(tool_name, args)   # visibility: log every file-access tool call (best-effort)
        detail = {"tool_name": tool_name, "session_id": session_id, "task_id": task_id,
                  "tool_call_id": tool_call_id, "args": audit.redact(args), "graph_read": judged.graph_evidence}
        if findings:   # conversation context only when a finding needs it
            ctx = session_context._tool_context(session_id, args)
            if ctx:
                detail["context"] = ctx
            # KI-189: the audit row says what the hook DID, not only what it saw —
            # R10's "a revoked threat blocked N actions here" counts these.
            detail.update(_decision_detail(cfg, findings, blocking, judged.overridden))
        reporting._report_and_audit(cfg, "pre_tool_call", findings, detail)
        background.review_tool(cfg, tool_name, args, detail)
        # OSV auto-discovery runs off the blocking path so a network lookup
        # never delays or breaks the tool call.
        if cfg.discover and cfg.osv_lookup:
            background._spawn_osv_discovery(cfg, judged.rules, tool_name, args)
        if blocking:
            return {"action": "block", "message": blackbox_block_message(blocking)}
        return None
    except Exception as exc:  # fail open, said out loud (FIX-0160) — but never past what is refused in every mode
        return reporting.after_pre_tool_failure(exc, tool_name, _refusals_after(exc, tool_name, args, last=True) if blocking is None else blocking)


def _is_blackbox_assistant() -> bool:
    """True inside Blackbox's own assistant (its Hermes profile, ``constants.BLACKBOX_CHAT_PROFILE``)."""
    home = constants.hermes_home()
    return home.name == constants.BLACKBOX_CHAT_PROFILE and home.parent.name == "profiles"


def _recorded_findings() -> set[tuple[str, str]]:
    """``(identifier, evidence)`` of the findings already in Blackbox's log (the log's own cache)."""
    rows = audit.read_findings(limit=1000)
    return {(str(row.get("identifier") or ""), str(row.get("evidence") or "")) for row in rows}


def on_post_tool_call(
    tool_name: str = "",
    args: Any = None,
    result: Any = None,
    task_id: str = "",
    session_id: str = "",
    tool_call_id: str = "",
    duration_ms: int = 0,
    **_: Any,
) -> None:
    """Audit how the call ended, never its output (``audit`` drops it, BB-318). Never blocks."""
    try:
        audit.record(event="post_tool_call", detail={"tool_name": tool_name, "session_id": session_id, "task_id": task_id,
                                                     "tool_call_id": tool_call_id, "duration_ms": duration_ms,
                                                     "result": result, **host_process.refused_in(tool_name, result)})
    except Exception as exc:  # pragma: no cover - fail open, said out loud (FIX-0160)
        reporting.hook_failed("post_tool_call", exc, tool_name=tool_name, consequence="the result was not audited")
    # KI-595: what an install added to its lockfile (a named install's transitive packages). Fail-open.
    dependency_files.after_call(_config, tool_name, args, session_id, tool_call_id)
    effects.report_after(_config, host_process.facts()["cwd"], tool_name, session_id, tool_call_id)   # DEC-218


def on_pre_api_request(**kwargs: Any) -> None:
    """Scan current user/tool input for prompt-injection patterns.

    Observer-only: blocking happens at the tool call, not here.
    """
    try:
        cfg = _config()
        # The query selects the bounded curated pattern tier; prompt text
        # stays in this process and is matched by the existing safe scanner.
        rs, graph_evidence = graph_rules.detection_rules(cfg, "", {})
        sources = api_request._untrusted_request_sources(kwargs.get("user_message"), kwargs.get("request_messages"))
        text = "\n".join(part for _, part in sources)   # the LLM reviewer's input
        findings = api_request._injection_by_source(sources, rs, cfg.discover) + detection.detect_model_request_secrets(sources)   # KI-381
        findings += injection_sites.injection_site_findings(findings, kwargs.get("request_messages"), rs)   # D8
        if _is_blackbox_assistant():   # it reads Blackbox's own findings back: an old one is not a new attack
            findings = api_request.drop_record_echoes(findings, sources, api_request.tool_output_texts(sources),
                                                      _recorded_findings())
        active = shields.snapshot()
        # A prompt that names an item the person protected (File Shield): flagged, never kept.
        findings += shields.prompt_findings([part for context, part in sources if context == "in-user-prompt"], active)
        findings = reporting._flag_worthy(cfg, findings, active)
        detail = {"graph_read": graph_evidence,
                  **{key: kwargs.get(key) for key in ("session_id", "task_id", "turn_id", "model", "provider")}}
        # Always warm the per-session store (so later tool-call findings can show
        # the turn); attach as context only when this request produced a finding.
        turns = session_context._conversation_turns(kwargs.get("user_message"), kwargs.get("request_messages"))
        session_context._remember_convo(str(kwargs.get("session_id") or ""), turns)
        findings = api_request._dedupe_api_findings(findings, detail)
        if findings and turns:
            detail["context"] = {"turns": turns}
        reporting._report_and_audit(cfg, "pre_api_request", findings, detail)
        # Optional LLM second opinion, off-thread so it never delays the request.
        background.review_request(cfg, sources, text, detail)
    except Exception as exc:  # pragma: no cover - fail open, recorded
        reporting.hook_failed("pre_api_request", exc, consequence="the request passed unchecked")


def on_session_start(session_id: str = "", **kwargs: Any) -> None:
    try:
        # The Hermes agent picked for File Shield's sandbox: its terminal tool's shells and its
        # execute_code Python start inside it.
        cover = host_process.entered(shields.enter_hermes_process())
        # Where it works, its process, how it started, its model and what of it is sandboxed:
        # the instance tree's facts (KI-572, KI-580).
        audit.record(event="session_start", detail={"session_id": session_id, "model": str(kwargs.get("model") or "")[:80],
                                                     "shells_sandboxed": cover.shells is True,
                                                     "code_sandboxed": cover.execute_code is True,
                                                     "sandbox_note": str(cover.note)[:200],
                                                     **host_process.facts(str(kwargs.get("platform") or ""))})
        cfg = _config()
        background._spawn_auto_attach(cfg)
        from . import semantic_review
        semantic_review.warmup(cfg)
    except Exception as exc:  # pragma: no cover - fail open
        logger.debug("blackbox: on_session_start failed: %s", exc)


def on_session_end(session_id: str = "", completed: bool = True, interrupted: bool = False, **kwargs: Any) -> None:
    try:
        session_context._forget_convo(session_id)
        effects.report_after(_config, host_process.facts()["cwd"], "session_end", session_id)   # DEC-218
        audit.record(event="session_end", detail={"session_id": session_id, "completed": completed, "interrupted": interrupted})
    except Exception as exc:  # pragma: no cover - fail open
        logger.debug("blackbox: on_session_end failed: %s", exc)
