"""Prompt-injection check of TEXT an agent is about to send or read — for a runtime that is not
Hermes (a coding agent's own hooks: Claude Code, Codex, Cursor, Gemini CLI …).

Hermes scans a model request as it leaves (:func:`.hooks.on_pre_api_request`, observer-only: it
blocks at the tool call). A coding agent has no such hook; what it offers is a hook on the user's
prompt before it is sent and one on a tool's output before the model sees it. This answers for
those: the same injection patterns (the verified graph's injection tier, plus the built-in
heuristics as discovery candidates when ``discover`` is on), the same flag / block rules as a
tool call — only a VERIFIED pattern (``confirmed``) can block, and only in Block mode at or
above ``block_severity``; a heuristic match only flags. Nothing is recorded or reported here:
the asking runtime records under its own agent's name. The text never leaves this process.

Usage::

    verdict = guard.text_verdict([("in-tool-output", page_text)])
    verdict["decision"]   # "", "flag", "flag (local override)" or "block"
    guard.text_verdict([("in-tool-output", file_text)], before_tool="read_file")   # a read not yet done (see below)

*before_tool*: the text is what a tool is about to let the agent read (a pre-read hook). Part of it unchecked (a middle
past the read window, or cut by the sender) is then the unread-call finding: refused in Block mode, flagged in Audit
mode, as every check that could not read its call — never only a note.
"""

from __future__ import annotations

from typing import Sequence

from .. import detection, shields
from ..kernel import constants, scan_windows
from . import api_request, graph_rules, hooks, reporting
from .hooks import ToolCallVerdict
from .reporting import blackbox_block_message

#: The most text one check reads per source (a tool's whole output can be large). The agent
#: hooks send a longer text as its head and its tail, this long together; a text this long
#: therefore says so in the verdict's notes.
MAX_TEXT_CHARS = 256 * 1024


def text_verdict(texts: Sequence[tuple[str, str]], before_tool: str = "", held_back: bool = True) -> ToolCallVerdict:
    """What Blackbox makes of *texts* — ``(context, text)`` pairs, context one of
    ``constants.INJECTION_CONTEXTS`` (an unknown context is read as ``in-tool-output``).
    *held_back* False: the agent sees the text whatever the answer, so ``message`` warns instead of saying blocked.
    Raises on failure (the caller fails open)."""
    limit = scan_windows.FULL_READ_CHARS + 1 if before_tool else MAX_TEXT_CHARS   # a file about to be read: whole, as far as read in full
    sources = [(context if context in constants.INJECTION_CONTEXTS else "in-tool-output", str(text or "")[:limit])
               for context, text in texts if text]
    if not sources:
        return ToolCallVerdict(findings=[], blocked=[], decision="", message="", notes=[])
    notes = list(dict.fromkeys(note for _context, text in sources for note in scan_windows.unread_note(text, limit)))
    cfg = hooks._config()   # through the module: one config source with the tool-call hook
    rules, _evidence = graph_rules.detection_rules(cfg, "", {})
    findings = api_request._injection_by_source(sources, rules, cfg.discover)
    if before_tool and notes:
        findings.append(detection.unread_finding(before_tool, ["the injection check (the text is longer than it reads)"], every_mode=False))
    active = shields.snapshot()
    # A prompt that names an item the person protected (File Shield): flagged, never kept.
    findings += shields.prompt_findings([text for context, text in sources if context == "in-user-prompt"], active)
    findings = reporting._flag_worthy(cfg, findings, active)
    blocking, overridden = hooks._split(cfg, findings)   # overrides read once
    decision = hooks._decision(cfg, findings, blocking, overridden) if findings else ""
    return ToolCallVerdict(findings=[finding.to_dict() for finding in findings],
                           blocked=[finding.identifier for finding in blocking], decision=decision,
                           message=blackbox_block_message(blocking, sources[0][0] if len({c for c, _ in sources}) == 1 else "text", held_back)
                           if blocking else "", notes=notes)
