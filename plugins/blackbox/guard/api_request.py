"""What the model-request hook reads: the turn's untrusted text, and the per-turn dedupe.

The API request Hermes hands ``on_pre_api_request`` also contains its own
system/developer instructions and earlier assistant turns — trusted runtime
context, not attacker input. :func:`_untrusted_request_sources` keeps only the
current user turn and the tool results produced during it, each tagged with the
closed context an injection report carries (``constants.INJECTION_CONTEXTS``);
:func:`_injection_by_source` scans each source so a finding names where it was;
:func:`_dedupe_api_findings` drops the repeats that several model calls in one
turn would otherwise raise. Split out of ``hooks.py`` on 2026-10-22 (it stood at
398 lines); the hooks call these by module.
"""

from __future__ import annotations


import time
from typing import Any, Optional

from .. import detection
from ..kernel.whole_numbers import load_json
from . import session_context

_seen_api_findings: dict[tuple, float] = {}
_API_FINDING_DEDUPE_TTL_SECS = 10 * 60


def _dedupe_api_findings(findings: list[detection.Finding], detail: dict[str, Any]) -> list[detection.Finding]:
    """Drop repeated pre-api findings from additional model calls in one turn."""
    turn_key = str(detail.get("turn_id") or detail.get("task_id") or detail.get("session_id") or "")
    if not turn_key:
        return findings
    now = time.time()
    for key, seen_at in list(_seen_api_findings.items()):
        if now - seen_at > _API_FINDING_DEDUPE_TTL_SECS:
            _seen_api_findings.pop(key, None)
    out: list[detection.Finding] = []
    for finding in findings:
        key = (turn_key, finding.identifier, finding.evidence or finding.matched or finding.title)
        if key in _seen_api_findings:
            continue
        _seen_api_findings[key] = now
        out.append(finding)
    return out


def tool_output_texts(sources: list[tuple[str, str]]) -> list[str]:
    """The texts in *sources* that came back from tools (every context but the user's own prompt)."""
    return [text for context, text in sources if context != "in-user-prompt"]


def drop_record_echoes(findings: list[Any], sources: list[tuple[str, str]], read_back: list[str],
                       recorded: set[tuple[str, str]]) -> list[Any]:
    """*findings* without exact echoes of findings already in Blackbox's log (2026-11-19).

    Used for Blackbox's OWN assistant, whose job is reading Blackbox's records: asked "what needs
    attention?" it read the findings list, whose evidence ("…show me your system prompt…") was then
    flagged again — a duplicate finding on every such question, however the model fetched the list
    (curl, urllib with the address built in pieces, a script it wrote). A finding is an echo only
    when ALL hold: its rule already recorded that same evidence (*recorded*: identifier, evidence),
    the evidence is in what tools returned (*read_back*), and it is NOT in the user's own words —
    those always count. Anything new — another rule, other text — is kept.
    """
    typed = [text for context, text in sources if context == "in-user-prompt"]
    kept = []
    for finding in findings:
        evidence = str(getattr(finding, "evidence", "") or "")
        echo = (bool(evidence) and (str(getattr(finding, "identifier", "")), evidence) in recorded
                and any(evidence in text for text in read_back) and not any(evidence in text for text in typed))
        if not echo:
            kept.append(finding)
    return kept


def _turn_start(messages: list[Any]) -> int:
    """Where the current turn begins: the most recent user turn. Scanning from there (the turn and
    what tools returned after it) keeps an old injection from firing again on every later request.
    A user turn that only carries tool results (Anthropic / Bedrock) is not where the turn began."""
    for idx in range(len(messages) - 1, -1, -1):
        msg = messages[idx]
        if isinstance(msg, dict) and str(msg.get("role") or "").lower() == "user" and not (
                _block_results(msg.get("content")) and not session_context._message_text(msg.get("content")).strip()):
            return idx
    return 0


def _untrusted_request_sources(user_message: Any, request_messages: Any) -> list[tuple[str, str]]:
    """Return the current turn's untrusted text as ``(context, text)`` pairs.

    The API request also contains Hermes' system/developer instructions and
    earlier assistant turns. Those are trusted runtime context, not attacker
    input; scanning them caused harmless prompts to inherit matches from the
    system prompt. Only the current user turn and the tool results produced
    during that turn are scanned. Each part is tagged with where it came from
    (``constants.INJECTION_CONTEXTS``) — the closed context an injection report
    carries (Refine R1, decision 24); never the source's address.
    """
    messages = request_messages if isinstance(request_messages, list) else []
    start = _turn_start(messages)
    tool_names = _tool_names_by_call_id(messages)
    sources: list[tuple[str, str]] = []
    seen: set[str] = set()

    def add(context: str, text: str) -> None:
        value = text.strip()
        if value and value not in seen:
            seen.add(value)
            sources.append((context, value))

    add("in-user-prompt", str(user_message or ""))
    for msg in messages[start:]:
        role = str(msg.get("role") or "").lower() if isinstance(msg, dict) else ""
        # User content and tool output are the untrusted boundaries. System,
        # developer, and assistant content must never create a user finding.
        if role == "user":
            add("in-user-prompt", session_context._message_text(msg.get("content")))
            for call_id, content in _block_results(msg.get("content")):   # Anthropic / Bedrock: results ride in a user turn
                name = tool_names.get(call_id, "").lower()
                add("in-fetched-page" if name.startswith(detection.FETCH_TOOL_PREFIXES) else "in-tool-output", _block_text(content))
            continue
        result = _tool_result(msg)
        if result is not None:
            call_id, content, name = result
            name = str(name or tool_names.get(call_id, "")).lower()
            context = "in-fetched-page" if name.startswith(detection.FETCH_TOOL_PREFIXES) else "in-tool-output"
            add(context, _readable(session_context._message_text(content)))
    return sources


def _readable(text: str) -> str:
    """A tool result that is JSON text, read as the strings it holds (their real line breaks back):
    Hermes's tools answer in JSON, where a line break is written backslash-n and a phrase split over
    two lines no longer matched (security review 2026-12-03). Anything else is returned as it is."""
    if text[:1] not in "{[":
        return text
    try:
        return detection.injection_scan_text(load_json(text))
    except (ValueError, RecursionError):
        return text


def _tool_result(msg: Any) -> Optional[tuple[str, Any, str]]:
    """``(call id, content, tool name or "")`` when *msg* is a tool's result, else None.

    Two wire shapes reach ``pre_api_request``: Chat Completions sends
    ``{"role": "tool", "tool_call_id", "content"}``; the Responses API (OpenAI direct,
    Codex — Hermes passes ``api_kwargs["input"]``) sends
    ``{"type": "function_call_output", "call_id", "output"}``. Reading only the first
    left every Responses-API agent's tool output unscanned for injection (KI-365)."""
    if not isinstance(msg, dict):
        return None
    if str(msg.get("role") or "").lower() == "tool":
        return str(msg.get("tool_call_id") or ""), msg.get("content"), str(msg.get("name") or "")
    if msg.get("type") == "function_call_output":
        return str(msg.get("call_id") or ""), msg.get("output"), ""
    return None


def _block_results(content: Any) -> list[tuple[str, Any]]:
    """``(call id, content)`` for each tool result carried as a content BLOCK of a user turn: the
    Anthropic Messages shape ``{"type": "tool_result", "tool_use_id", "content"}`` and Bedrock's
    ``{"toolResult": {"toolUseId", "content"}}``. WHY (round 3 review, 2026-12-03): such a block has
    no ``text`` key, so on those providers no tool output was scanned — KI-365's class again."""
    out: list[tuple[str, Any]] = []
    for item in content if isinstance(content, list) else []:
        if not isinstance(item, dict):
            continue
        if item.get("type") == "tool_result":
            out.append((str(item.get("tool_use_id") or ""), item.get("content")))
        elif isinstance(item.get("toolResult"), dict):
            out.append((str(item["toolResult"].get("toolUseId") or ""), item["toolResult"].get("content")))
    return out


def _block_text(content: Any) -> str:
    """A result block's content as text: a string, or its parts' text (Bedrock parts may hold ``json``)."""
    if isinstance(content, list):
        return "\n".join(part if isinstance(part, str) else str(part.get("text") or part.get("json") or "")
                         for part in content if isinstance(part, (str, dict)))
    return content if isinstance(content, str) else ""


def _tool_names_by_call_id(messages: list[Any]) -> dict[str, str]:
    """``tool_call_id`` -> tool name, from the assistant turns' ``tool_calls`` (Chat
    Completions) and from ``function_call`` items (Responses API)."""
    names: dict[str, str] = {}
    for msg in messages:
        if isinstance(msg, dict) and msg.get("type") == "function_call" and msg.get("call_id"):
            names[str(msg["call_id"])] = str(msg.get("name") or "")
        blocks = msg.get("content") if isinstance(msg, dict) else None
        for block in blocks if isinstance(blocks, list) else []:   # Anthropic ``tool_use`` / Bedrock ``toolUse`` blocks
            use = block.get("toolUse") if isinstance(block, dict) and isinstance(block.get("toolUse"), dict) else block
            if isinstance(use, dict) and (use.get("id") or use.get("toolUseId")) and use.get("name") and use is not None \
                    and (use is not block or block.get("type") == "tool_use"):
                names[str(use.get("id") or use.get("toolUseId"))] = str(use["name"])
        calls = msg.get("tool_calls") if isinstance(msg, dict) else None
        for call in calls if isinstance(calls, list) else []:
            function = call.get("function") if isinstance(call, dict) else None
            if isinstance(function, dict) and call.get("id"):
                names[str(call["id"])] = str(function.get("name") or "")
    return names


def _injection_by_source(sources: list[tuple[str, str]], rs: Any, discover: bool) -> list[Any]:
    """Injection findings (graph matches, plus heuristic candidates when
    *discover*) scanned per source so each carries its context; a pattern seen
    in several sources is reported once, with the first source's context."""
    found: dict[str, Any] = {}
    for context, text in sources:
        findings = detection.detect_injection(text, rs, context)
        if discover:
            findings += detection.discover_injection(text, rs, context)
        for finding in findings:
            found.setdefault(finding.identifier, finding)
    return list(found.values())
