"""What the hook runner prints for each agent, in that agent's own documented hook format.

Split out of :mod:`.runner` (a move only): the runner asks the dashboard, then answers the agent
with one of these — a refusal before a tool runs (:func:`deny_output`), a refused prompt
(:func:`prompt_output`), a tool output kept from steering the model (:func:`post_output`), or
the "go ahead" an agent that expects an answer needs (:func:`allow_output`), and a note beside a
tool's output that the OS sandbox refused part of the call (:func:`note_output`, KI-590). Standard library
only; copied beside ``runner.py`` into Blackbox's data folder (``agent_hooks.RUNNER_FILES``).
docs/agent-compat/ has the per-agent references.

Usage::

    out, code = deny_output("claude-code", "Blocked by Blackbox: …")   # print out, exit code
"""

from __future__ import annotations

import json
import os
import select
import struct
import time

#: The agents whose hook after a tool REPLACES its output with the reason (:func:`post_output`). Every other agent's model
#: sees the output all the same, so a refusal there is recorded and explained as a warning, never as a block (BB-184).
REPLACES_OUTPUT = frozenset({"codex", "gemini-cli", "opencode"})


#: The field a hook's one-time key travels in, beside its question to the dashboard: never in its spooled note.
NOTE_KEY = "note_key"
#: The spooled note's own field for :func:`note_signature`, and the most bytes that field adds to the note.
SIGNATURE, SIGNATURE_BYTES = "signature", 100


def note_signature(key: str, entry: dict) -> str:
    """What proves that the hook which sent *key* with its question wrote the spooled note *entry*, whole and unchanged: any
    program of the person's can write into the spool, but only that hook and the dashboard know the key."""
    import hashlib   # late: only a hook the dashboard did not answer in time signs one
    import hmac
    said = json.loads(json.dumps({name: value for name, value in entry.items() if name != SIGNATURE}, default=str))
    return hmac.new(key.encode("utf-8"), json.dumps(said, sort_keys=True).encode("utf-8"), hashlib.sha256).hexdigest()


#: What the fork sends before its answer: exit code, length of stdout, length of stderr.
HEAD = struct.Struct(">iII")


def send(stream: int, data: bytes) -> None:
    while data:
        try:
            data = data[os.write(stream, data):]
        except OSError:
            return   # nobody reads it any more


def whole_answer(reader: int, deadline: float) -> tuple[tuple[int, str, str] | None, bool]:
    """The fork's answer (None when it sent none whole), and whether *deadline* came first."""
    data, wanted = b"", HEAD.size
    while len(data) < wanted:
        ready, _, _ = select.select([reader], [], [], max(0.0, deadline - time.time()))
        if not ready:
            return None, True
        chunk = os.read(reader, 65536)
        if not chunk:
            return None, False
        data += chunk
        if len(data) >= HEAD.size:
            wanted = HEAD.size + sum(HEAD.unpack(data[:HEAD.size])[1:])
    code, out, _err = HEAD.unpack(data[:HEAD.size])
    text = data[HEAD.size:wanted]
    return (code, text[:out].decode("utf-8", "replace"), text[out:].decode("utf-8", "replace")), False


def deny_output(agent: str, reason: str) -> tuple[str, int]:
    """(stdout, exit code) that make *agent* refuse the tool call, in its documented format."""
    if agent in ("claude-code", "codex", "devin"):
        return json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                                  "permissionDecisionReason": reason}}), 0
    if agent == "cursor":
        return json.dumps({"permission": "deny", "user_message": reason, "agent_message": reason}), 0
    if agent == "gemini-cli":
        return json.dumps({"decision": "deny", "reason": reason}), 0
    if agent == "copilot-cli":
        return json.dumps({"permissionDecision": "deny", "permissionDecisionReason": reason}), 0
    if agent == "cline":
        return json.dumps({"cancel": True, "errorMessage": reason}), 0
    if agent == "opencode":
        return json.dumps({"decision": "block", "reason": reason}), 0
    return "", 2   # windsurf: a pre-hook blocks by exiting 2; the reason goes to stderr


def prompt_output(agent: str, reason: str) -> tuple[str, int]:
    """(stdout, exit code) that make *agent* refuse to send a prompt carrying a known injection —
    where its prompt hook can refuse (Copilot CLI's and OpenCode's cannot: recorded only)."""
    if agent in ("claude-code", "codex", "devin"):
        return json.dumps({"decision": "block", "reason": reason}), 0
    if agent == "cursor":
        return json.dumps({"continue": False, "user_message": reason}), 0
    if agent == "gemini-cli":
        return json.dumps({"decision": "deny", "reason": reason}), 0
    if agent == "cline":
        return json.dumps({"cancel": True, "errorMessage": reason}), 0
    if agent == "windsurf":
        return "", 2
    return "", 0


def post_output(agent: str, reason: str) -> tuple[str, int]:
    """(stdout, exit code) that keep a tool output carrying a known injection from steering the
    model, as far as *agent*'s post-tool hook allows: Codex and Gemini CLI REPLACE the output with
    the reason; Claude Code puts the reason beside it; Cline adds it as context; OpenCode's plugin
    replaces the output itself; Cursor's, Copilot's and Windsurf's post hooks can only be
    recorded (their pre-read / pre-tool hooks are where they are protected)."""
    if agent == "claude-code":
        return json.dumps({"decision": "block", "reason": reason,
                           "hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": reason}}), 0
    if agent == "codex":
        return json.dumps({"decision": "block", "reason": reason}), 0
    if agent == "gemini-cli":
        return json.dumps({"decision": "deny", "reason": reason}), 0
    if agent == "cline":
        return json.dumps({"cancel": False, "contextModification": reason}), 0
    if agent == "opencode":
        return json.dumps({"decision": "block", "reason": reason}), 0
    return "", 0


def note_output(agent: str, note: str, hook_event: str = "") -> str:
    """What puts *note* (the OS sandbox refused part of this call, KI-590) BESIDE a tool's output
    for the model, without refusing the output, where *agent*'s post-tool hook takes added context;
    "" elsewhere (the runner says it on stderr then). *hook_event*: the agent's own event name
    (Claude Code's answer names the event it answers: PostToolUse or PostToolUseFailure)."""
    if agent in ("claude-code", "codex", "gemini-cli"):
        event = "AfterTool" if agent == "gemini-cli" else hook_event if hook_event == "PostToolUseFailure" else "PostToolUse"
        return json.dumps({"hookSpecificOutput": {"hookEventName": event, "additionalContext": note}})
    if agent == "cline":
        return json.dumps({"cancel": False, "contextModification": note})
    return ""


def allow_output(agent: str, event: str) -> str:
    """What an agent that expects an answer gets when the action may go ahead."""
    if agent == "cursor" and event in ("pre_tool", "prompt", "subagent_start"):
        return json.dumps({"continue": True} if event == "prompt" else {"permission": "allow"})
    if agent == "cline":
        return json.dumps({"cancel": False})
    return ""
