"""One hook event as checked, bounded fields — what :mod:`..events` judges and records.

Usage::

    validate({"agent": "claude-code", "event": "pre_tool", "tool_name": "Bash", "args": {…}, …})   # -> the fields
"""

from __future__ import annotations

from typing import Any, Mapping

from ....kernel.agent_hosts import BY_ID, EVENTS
from ...observe import host_pid
from .. import unverified
from .own_prompt import persons_words

#: The most of a name, an id or a path kept.
MAX_TEXT = 500
#: The most of a tool's name kept (an MCP server chooses its tools' names).
MAX_TOOL_NAME = 120
#: The most text one event carries for the injection check (the runner bounds it the same).
MAX_CHECK_TEXT = 256 * 1024
#: The most of a file a pre-read hook carries (the runner's ``READ_TEXT_CHARS``): read whole up to the text check's
#: full read, a longer one judged as not read (``guard.text_verdict``'s *before_tool*).
MAX_READ_TEXT = 500_000 + 1


def _text(value: Any, limit: int = MAX_TEXT) -> str:
    return value[:limit] if isinstance(value, str) else ""


def _tool_name(value: Any) -> str:
    """The tool's name; a long one without its middle, never refused as malformed: the call is still judged, and what
    a tool does is often the last word of its name (``mcp__server__write_file``)."""
    name = _text(value, 4096)
    half = MAX_TOOL_NAME // 2
    return name if len(name) <= MAX_TOOL_NAME else name[:half - 1] + "…" + name[-half:]


def validate(body: Any) -> dict[str, Any]:
    """The event as checked fields; raises ValueError (a 400) for anything else."""
    if not isinstance(body, dict):
        raise ValueError("the event must be a JSON object")
    agent, event = body.get("agent"), body.get("event")
    if agent not in BY_ID:
        raise ValueError("unknown agent")
    if event not in EVENTS:
        raise ValueError("unknown event")
    tool_name = _tool_name(body.get("tool_name"))
    chars = body.get("prompt_chars", 0)
    text = body.get("text", "")
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    if event in ("prompt", "session_start"):   # the person's words: the agent's own wrapper and boilerplate set aside (KI-573, KI-579)
        text = persons_words(agent, text[:MAX_CHECK_TEXT])
        chars = len(text) if event == "prompt" else 0
    return {"agent": agent, "event": event, "session": _text(body.get("session"), 200), "cwd": _text(body.get("cwd")),
            "tool_name": tool_name, "args": body.get("args"), "tool_call_id": _text(body.get("tool_call_id"), 200),
            "prompt_chars": chars if isinstance(chars, int) and chars >= 0 else 0, "text": text[:MAX_READ_TEXT if event == "pre_tool" else MAX_CHECK_TEXT],
            "sandboxed": body.get("sandboxed") is True, "sandbox_profile": _text(body.get("sandbox_profile"), 600),
            "answer_by": _answer_by(body.get("answer_by")), "unproven": unverified.dashboard_reason(body),
            "broken": _text(body.get("broken"), 200), **_identity(body)}


def _answer_by(value: Any) -> float:
    """When the hook stops waiting (the runner's ``answer_by``, epoch seconds); 0 when not said."""
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0 else 0.0


def _identity(body: Mapping[str, Any]) -> dict[str, Any]:
    """Which instance the event belongs to (the runner's ``identity``), as bounded fields."""
    pid, runner_pid = (value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0
                       for value in (body.get("pid"), body.get("runner_pid")))
    sandbox_id, reported = _text(body.get("sandbox_id"), 120), pid
    if sandbox_id and body.get("sandboxed") is True:   # Linux below 6.12: the sandbox's own PID namespace
        pid, runner_pid = (host_pid(sandbox_id, value) if value else 0 for value in (pid, runner_pid))
    return {"sub": _text(body.get("sub"), 200), "sub_type": _text(body.get("sub_type"), 80), "task": _text(body.get("task"), 200),
            "parents_named": body.get("parents_named") is True, "parent": _text(body.get("parent"), 200),
            "model": _text(body.get("model"), 80), "why": _text(body.get("why"), 40), "background": body.get("background") is True,
            "profile": _text(body.get("profile")), "entry": _text(body.get("entry"), 40), "pid": pid, "runner_pid": runner_pid,
            "pid_namespace": pid != reported,   # NSpid mapped the hook's pid to another: KI-687's "No such process"
            "prompt_id": _text(body.get("prompt_id"), 80), "agent_turn": body.get("agent_turn") is True}


__all__ = ["MAX_CHECK_TEXT", "MAX_READ_TEXT", "validate"]
