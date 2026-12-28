"""The hook command every protected coding agent runs: one payload in, Blackbox's answer out.

Installed (copied to ``$BLACKBOX_HOME/agent-hooks/runner.py``) and named in each agent's own hook
config as ``<python> <runner.py> <agent> <event> <dashboard url>``. It reads the agent's JSON on
stdin, turns it into ONE shape — ``{agent, event, session, cwd, tool_name, args}`` — and asks the
local Blackbox dashboard (``POST /api/agent-hooks/event``), which records the event and answers
with the same guard a Hermes agent gets: before a tool runs, the tool-call verdict (threats and
self-protection); for a prompt about to be sent and a tool's output about to reach the model, the
prompt-injection verdict of the verified threat graph (``guard.text_verdict``). Each answer goes
back in the agent's own documented format (:mod:`.answers`: ``deny_output``, ``prompt_output``,
``post_output``; docs/agent-compat/ has the per-agent references).

Standard library only and import-free of the plugin, so it starts in a few tens of milliseconds
under any Python: the judgement itself lives in the dashboard, which holds the compiled rules in
memory. WHEN THE DASHBOARD DOES NOT ANSWER (stopped, killed, hung, restarting) the runner judges
the call itself, locally and offline (:func:`judge_here`): it loads the installed plugin's own
judgement (``events.record_event`` — the same guard, ruleset file and local checks) from the
folder ``agent_hooks`` named in :data:`JUDGE_HERE_FILE`, so stopping the dashboard no longer switches the hooks off
(Linux round L1, 2026-11-24: an agent killed it and then read a protected file). The dashboard and that judgement
share ONE deadline (:mod:`.judge_here`: ``BUDGET_SECONDS``, inside the 10 s each agent waits): a tool call
not judged by then is refused, never left for the agent to run once it stops waiting, and a locally
judged event is recorded after the answer (Linux round L7). FAIL-OPEN for genuine breakage still holds: when that
judgement cannot run either (no plugin, an import error), the agent continues. The prompt and the tool output go only to the
LOCAL dashboard (127.0.0.1) to be checked; they are never recorded or shared — the records keep
their length, and a finding keeps only the matched phrase as its local evidence (as for Hermes).

Usage (what an agent runs)::

    python3 runner.py claude-code pre_tool http://127.0.0.1:9700 < payload.json

**Undo:** stateless; with protection off no agent's config names it. Fail-open, except while Blackbox is being
updated (``kernel.upgrade_window``): a tool call that can not be judged then is refused.
"""

from __future__ import annotations

import json
import os
import stat
import sys
import time
from pathlib import Path
from typing import NamedTuple

# Run as a script from Blackbox's data folder (its siblings beside it), and imported as a module by the plugin.
if __package__:
    from ...kernel.upgrade_window import say_begun
    from .answers import allow_output, deny_output, note_output, post_output, prompt_output
    from .judge_here import BLOCKING_EVENTS, NOT_READ, TIMEOUT_SECONDS, Verdict, answer_in_time, ask, keep, payload_limit_bytes
    from .identity import AGENT_TURN_MARKS, MODEL_EVENTS, identity, inside_sandbox, process_age, protection_stopped, transcript_model, workspace
    from .judge_apart import UNFRAMED, again, framed, possible, upgrading
    from .tool_shapes import READ_MANY_NAMES, cline_tool, edit_shape, first as _first, many_read, parsed_json, patch_text, plain_body
else:   # run with -I (isolated): its own folder is put first by hand, never PYTHONPATH or the user site
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    # Inside the sandbox this folder is closed: every call would try to save the compiled copies again, a refusal each.
    sys.dont_write_bytecode = not os.access(sys.path[0], os.W_OK)
    try:
        from upgrade_window import say_begun
        from answers import allow_output, deny_output, note_output, post_output, prompt_output
        from judge_here import BLOCKING_EVENTS, NOT_READ, Verdict, answer_in_time, ask, keep, payload_limit_bytes
        from identity import AGENT_TURN_MARKS, MODEL_EVENTS, identity, inside_sandbox, process_age, protection_stopped, transcript_model, workspace
        from judge_apart import UNFRAMED, again, framed, possible, upgrading
        from tool_shapes import READ_MANY_NAMES, cline_tool, edit_shape, first as _first, many_read, parsed_json, patch_text, plain_body
    except ImportError:   # an upgrade replaces these files one by one: from the start again, once they fit together
        from upgrade_window import start_again
        start_again(sys.argv, os.path.dirname(sys.path[0]), sys.path[0])
        raise

#: The most of stdin read by default (a write tool's whole file, or the file Cursor's beforeReadFile is
#: about to read, can be in the payload); the person picks 4, 16 or 64 MiB (``hook_payload_limit_mb``,
#: :func:`payload_limit_bytes`). A pre-tool payload larger than the limit is refused (:data:`NOT_READ`).
MAX_INPUT_BYTES = 16 * 1024 * 1024
#: The most text (a prompt, a tool's output, a file about to be read) sent for the injection check,
#: and how much of a longer text's end is kept in it.
MAX_TEXT_CHARS, TAIL_CHARS = 256 * 1024, 64 * 1024
#: A file a pre-read hook is about to let the agent read is carried whole up to the text check's full read
#: (``kernel.scan_windows.FULL_READ_CHARS``, a test holds them equal), one character more so a longer one shows it is longer.
READ_TEXT_CHARS = 500_000 + 1
#: Events whose TEXT is checked for prompt injection.
TEXT_EVENTS = frozenset({"prompt", "post_tool"})
#: Shell tools, PowerShell too (Copilot CLI's ``powershell``, Claude Code's ``PowerShell``: they once skipped every shell check).
SHELL_NAMES = frozenset({"bash", "shell", "run_shell_command", "run_terminal_cmd", "execute_command", "exec", "terminal", "command",
                         "powershell", "pwsh", "write_powershell", "write_bash"})
READ_NAMES = frozenset({"read", "read_file", "view", "readfile"})
WRITE_NAMES = frozenset({"write", "write_file", "edit", "multiedit", "replace", "write_to_file", "replace_in_file", "create_file",
                         "str_replace_editor", "create", "notebookedit", "notebook_edit", "edit_file"})
#: Where each agent's tools carry a file path, and a file's new text (Claude, Codex, Cursor,
#: Gemini, Copilot, Windsurf, Cline, OpenCode — each spells them its own way).
PATH_KEYS = ("file_path", "path", "absolute_path", "target_file", "notebook_path", "filePath", "filepath")
CONTENT_KEYS = ("content", "new_string", "new_str", "file_text", "newString", "new_source", "diff")


def _command_text(command: object) -> str:
    """A shell command as one line. Codex can send an argv list — ``["bash", "-lc", "npm i x"]``:
    the script after ``-c`` / ``-lc`` is the command; any other list is joined."""
    if isinstance(command, list):
        parts = [str(part) for part in command]
        if len(parts) >= 3 and parts[1] in ("-c", "-lc", "-ic"):
            return parts[2]
        return " ".join(parts)
    return str(command or "")


def _canonical(tool_name: str, args: object) -> tuple[str, object]:
    """The guard's own vocabulary: ``terminal`` / ``read_file`` / ``write_file``, else as given."""
    name = (tool_name or "").strip()
    lowered = name.lower()
    parsed = parsed_json(args)
    args = parsed if isinstance(parsed, dict) else args   # arguments sent as JSON text: the object they encode
    if lowered in SHELL_NAMES:
        command = _first(args, "command", "cmd", "command_line", "input") if isinstance(args, dict) else args
        return "terminal", {"command": _command_text(command)}
    if lowered == "apply_patch":
        return "apply_patch", {"patch": patch_text(args)}
    if lowered in READ_MANY_NAMES:
        return many_read(args)
    if lowered in READ_NAMES:
        return "read_file", {"path": str(_first(args, *PATH_KEYS) or "")}
    if lowered in WRITE_NAMES:
        path = _first(args, *PATH_KEYS)
        content = _first(args, *CONTENT_KEYS)
        canonical = {"path": str(path or ""), "content": str(content or "")}
        return "write_file", {**canonical, **edit_shape(args)}
    return name or "tool", args


def _text(value: object, depth: int = 0, limit: int = MAX_TEXT_CHARS) -> str:
    """Any value as text for the injection check, bounded: a dict's or list's strings one per line, their
    own line breaks kept. WHY not ``json.dumps`` (security review 2026-12-03): it writes a line break as
    the two characters backslash-n, so a phrase split over two lines of a tool's output passed unseen."""
    if isinstance(value, (dict, list, tuple)):
        items = (value.values() if isinstance(value, dict) else value) if depth < 8 else ()
        value = "\n".join(_text(item, depth + 1) for item in items)
    text = "" if value is None else str(value)   # a longer one: its head and tail (the guard notes the unread middle)
    if limit != MAX_TEXT_CHARS:   # a whole text, cut only past *limit* (the guard then knows it is longer)
        return text[:limit]
    return text if len(text) <= MAX_TEXT_CHARS else text[:MAX_TEXT_CHARS - TAIL_CHARS - 1] + "\n" + text[-TAIL_CHARS:]


def prompt_text(agent: str, payload: dict) -> str:
    """The user's prompt in *agent*'s payload (Windsurf nests it in ``tool_info``, Cline in its
    event) — as the agent sent it: the dashboard sets the agent's own wrapper and boilerplate
    aside (``protect.event_fields.own_prompt``, from the agent catalogue)."""
    nested = payload.get("tool_info") if agent == "windsurf" else payload.get("userPromptSubmit") if agent == "cline" else None
    return _text(_first(nested, "user_prompt", "prompt") if isinstance(nested, dict)
                 else _first(payload, "prompt", "user_prompt", "message"))


#: Where Cline's TaskStart carries the task the person started it with (its first message never
#: reaches UserPromptSubmit — KI-604): ``taskStart.task`` / ``.initialTask`` / ``.prompt``, or the
#: same keys inside ``taskStart.taskMetadata``.
TASK_KEYS = ("task", "initialTask", "initial_task", "prompt", "text")


def task_text(agent: str, payload: dict) -> str:
    """The person's FIRST message of a Cline task, from its TaskStart event ("" for any other)."""
    if agent != "cline":
        return ""
    start = payload.get("taskStart") if isinstance(payload.get("taskStart"), dict) else {}
    meta = start.get("taskMetadata") if isinstance(start.get("taskMetadata"), dict) else {}
    found = _first(start, *TASK_KEYS) or _first(meta, *TASK_KEYS)
    return _text(found) if isinstance(found, str) else ""


def output_text(agent: str, payload: dict) -> str:
    """The tool's output in *agent*'s post-tool payload — what the model is about to read."""
    if agent == "cline":
        return _text(_first(payload.get("postToolUse") or {}, "result", "output", "response"))
    if agent == "windsurf":
        return _text(_first(payload.get("tool_info") or {}, "output", "stdout", "response", "result"))
    if agent == "copilot-cli":
        result = payload.get("toolResult")
        return _text(_first(result, "textResultForLlm", "text") if isinstance(result, dict) else result)
    # A failed call's output: Claude Code's PostToolUseFailure carries it as ``error`` (KI-599).
    return _text(_first(payload, "tool_response", "tool_output", "output", "result_json", "result", "response", "error"))


def read_text(agent: str, payload: dict) -> str:
    """A file's text that the agent is about to READ, when its pre-read hook can refuse the read:
    Cursor sends it (``beforeReadFile`` ``content``); Windsurf sends only the path, so the file is
    read here (bounded, a regular file only)."""
    if agent == "cursor" and "file_path" in payload and "tool_name" not in payload:
        return _text(payload.get("content"), limit=READ_TEXT_CHARS)
    if agent == "windsurf" and str(payload.get("agent_action_name") or "") == "pre_read_code":
        path = str((payload.get("tool_info") or {}).get("file_path") or "")
        try:
            info = os.stat(path)
            if stat.S_ISREG(info.st_mode):
                with open(path, encoding="utf-8-sig", errors="replace") as handle:
                    return handle.read(READ_TEXT_CHARS)
        except OSError:
            return ""
    return ""


def _tool(agent: str, payload: dict) -> tuple[str, object]:
    """The tool call inside one agent's payload (each agent names the fields its own way)."""
    if agent == "cursor":
        if "command" in payload:                       # beforeShellExecution
            return _canonical("terminal", {"command": payload.get("command")})
        if "file_path" in payload and "tool_name" not in payload:   # beforeReadFile
            return _canonical("read_file", {"path": payload.get("file_path")})
    if agent == "windsurf":
        info = payload.get("tool_info") if isinstance(payload.get("tool_info"), dict) else {}
        if "command_line" in info:
            return _canonical("terminal", {"command": info.get("command_line")})
        if "mcp_tool_name" in info:
            return _canonical(str(info.get("mcp_tool_name")), info.get("mcp_tool_arguments"))
        if "file_path" in info:
            action = str(payload.get("agent_action_name") or "")
            if "write" not in action:
                return _canonical("read_file", {"path": info.get("file_path")})
            # The edits Windsurf is about to make: judged on what the file becomes (KI-602).
            edits = info.get("edits") if isinstance(info.get("edits"), list) else None
            return _canonical("write_file", {"path": info.get("file_path"), **({"edits": edits} if edits else {})})
    if agent == "cline":
        call = payload.get("preToolUse") or payload.get("postToolUse") or {}
        name = str(_first(call, "toolName", "tool") or "")
        # The CLI sends the call's real input beside ``parameters`` (which holds each value as text).
        raw = payload["tool_call"].get("input") if isinstance(payload.get("tool_call"), dict) else None
        args = raw if raw not in (None, "") else _first(call, "parameters", "params")
        return cline_tool(name, args) or _canonical(name, args)
    if agent == "copilot-cli":
        return _canonical(str(payload.get("toolName") or ""), payload.get("toolArgs"))
    if agent == "opencode":
        return _canonical(str(payload.get("tool") or ""), payload.get("args"))
    return _canonical(str(_first(payload, "tool_name", "toolName") or ""), _first(payload, "tool_input", "tool_args", "input", "arguments"))


def _call_id(payload: dict) -> str:
    """The agent's own id for this tool call (Cline nests it: ``tool_call.id``). WHY it matters:
    an agent that reports one call through two hook forms is answered once, by this id."""
    call = _first(payload, "tool_use_id", "toolCallId", "callID", "call_id", "execution_id")
    if not call and isinstance(payload.get("tool_call"), dict):
        call = payload["tool_call"].get("id")
    return str(call or "")[:200]


def _session(payload: dict) -> str:
    value = _first(payload, "session_id", "sessionId", "sessionID", "conversation_id", "trajectory_id", "taskId", "thread_id")
    return str(value or "")[:200]


#: Blackbox's home at run time. WHY: this runner is a COPY installed at
#: ``$BLACKBOX_HOME/agent-hooks/runner.py``, so its grandparent folder is that home — not the plugin
#: source tree. Files below it are created at run time, never shipped as package data.
INSTALLED_HOME = Path(__file__).resolve().parent.parent

#: The person's confirmed Stop (``kernel.protection_stop.MARK_NAME``): while it is there nothing is judged (FIX-0617).
STOPPED_MARK = INSTALLED_HOME / "protection-stopped.json"
#: The launcher's record of the profile an agent started in (``<file>#<sha256 prefix>``).
SANDBOX_PROFILE_ENV = "BLACKBOX_SANDBOX_PROFILE"
MAX_PROFILE_CHARS = 600
#: The Linux launcher's id of the sandbox an agent runs in (its cgroup scope's name).
SANDBOX_ID_ENV = "BLACKBOX_SANDBOX_ID"
MAX_SANDBOX_ID_CHARS = 120
#: File Shield's sandbox canary (``shields/files/sandbox``), written into Blackbox's home at run time.
CANARY = INSTALLED_HOME / "sandbox" / "canary"


def sandboxed() -> bool:
    """True when this hook (so the agent that started it) runs inside Blackbox's OS sandbox: only a
    sandboxed process is refused the canary — a variable could be faked, the kernel's refusal can not."""
    return inside_sandbox(CANARY)


def summary(agent: str, event: str, payload: dict) -> dict:
    """The one shape the dashboard checks: the call, and the TEXT to check for injection (never recorded)."""
    body = {"agent": agent, "event": event, "session": _session(payload),
            "cwd": workspace(payload, _first)[:500],
            "sandboxed": sandboxed(), **identity(agent, payload, _first)}
    if body["sandboxed"]:   # the profile its launcher chose, "<file>#<digest>": a changed permission needs a restart
        body["sandbox_profile"] = os.environ.get(SANDBOX_PROFILE_ENV, "")[:MAX_PROFILE_CHARS]
        # Linux below 6.12: the sandbox is a PID namespace, so "pid" is ITS number; the dashboard
        # maps it back with this id (the launcher's scope name).
        body["sandbox_id"] = os.environ.get(SANDBOX_ID_ENV, "")[:MAX_SANDBOX_ID_CHARS]
    if not body["model"] and event in MODEL_EVENTS:   # the payload names none: its transcript does (KI-566)
        body["model"] = transcript_model(payload)
    if event in ("pre_tool", "post_tool"):
        body["tool_name"], body["args"] = _tool(agent, payload)
        body["tool_call_id"] = _call_id(payload)
    if event == "pre_tool":
        body["text"] = read_text(agent, payload)
    if event == "post_tool":
        body["text"] = output_text(agent, payload)
    if event == "session_start":
        body["text"] = task_text(agent, payload)   # checked like a prompt, never kept (KI-604)
    if event == "prompt":
        body["text"] = prompt_text(agent, payload)
        body["prompt_chars"] = len(body["text"])
        # One person's prompt is counted once (KI-567): its id, and whether the agent itself sent
        # this turn (Claude Code delivers a background sub-agent's result as a new turn).
        body["prompt_id"] = str(payload.get("prompt_id") or "")[:80]
        body["agent_turn"] = body["text"].lstrip().startswith(AGENT_TURN_MARKS)
    return body


#: Said when a payload that can only be flagged could not be read whole: it passes, and never without a word.
NOT_CHECKED = "Blackbox: this event could not be read whole; this was not checked.\n"


class Said(NamedTuple):
    """One hook call's answer: the exit code, what goes to stdout and stderr, and what :func:`keep` records."""

    code: int
    out: str
    err: str
    verdict: Verdict
    body: dict


def decide(argv: list, raw: bytes, started: float) -> Said:
    """The answer to one hook call whose payload is *raw*. Never raises: what fails on this payload while an empty one
    is read was not checked, and a tool call is refused for it; a runner that can not read an empty one is broken
    (fail open, said on stderr)."""
    agent, event = argv[1], argv[2]
    try:
        return _decided(agent, event, argv[3].rstrip("/"), raw, started)
    except Exception as exc:   # health: allow BLE001 -- told apart here, see above
        body = plain_body(summary, agent, event)
        if event != "pre_tool" or not (body or upgrading()):
            return Said(0, allow_output(agent, event), f"Blackbox: its hook failed ({type(exc).__name__}); this was not checked.\n", Verdict({}), {})
        refused = Verdict({"decision": "block", "message": NOT_READ}, unrecorded=True)
        return Said(*_answer(agent, event, {}, refused.answer), refused, {**(body or {"agent": agent, "event": event}), "tool_name": "unread", "args": {}})


def _decided(agent: str, event: str, url: str, raw: bytes, started: float) -> Said:
    if protection_stopped(STOPPED_MARK):   # "off is off": the call passes, nothing is recorded
        return Said(0, allow_output(agent, event), "", Verdict({}), {})
    payload = _payload(raw)
    body = summary(agent, event, payload or {})
    if payload is None and event == "pre_tool" and body:   # not read whole: refused and kept, as a call not checked in time
        body, verdict = {**body, "tool_name": "unread", "args": {}}, Verdict({"decision": "block", "message": NOT_READ}, unrecorded=True)
    else:   # any other event not read whole fails open (it can only flag)
        verdict = answer_in_time(url, event, body, started) if body and payload is not None else Verdict({})
    code, out, err = _answer(agent, event, payload or {}, verdict.answer)
    return Said(code, out, err or ("" if payload is not None or not body else NOT_CHECKED), verdict, body)


def main(argv: list, detach: bool = False, started: float = 0.0) -> int:
    """Answer one hook call in this process: the plugin's own callers, Windows, and the events that can not stop
    anything (a tool call goes through :func:`judge_apart.framed`). *detach*: record a locally judged event in a
    child process after the answer. *started*: when the agent began to wait — the script the agent starts passes its
    own process's start; an in-process caller (0) waits from this call, never from when its own process began."""
    started = started or time.time()
    if len(argv) < 4:
        return 0
    said = decide(argv, sys.stdin.buffer.read(payload_limit_bytes() + 1), started)
    sys.stdout.write(said.out)
    sys.stderr.write(said.err)
    if said.body:   # what the dashboard did not record: here, or spooled for it
        keep(said.verdict, said.body, detach)
    if said.verdict.late and detach:   # the script only: the unfinished judgement holds its interpreter, end without it
        sys.stdout.flush()
        sys.stderr.flush()
        os._exit(said.code)
    return said.code   # an in-process caller goes on (its own process is not this hook's to end)


def tell_broken(argv: list, why: str, deadline: float) -> bool:
    """Tell the dashboard, over the hook's own direct connection, that this agent's hook let a call pass because
    Blackbox's check crashes here (*why*); True when it recorded the finding. WHY the dashboard first: inside an agent's
    sandbox Blackbox's data folder is read-only and the spool is the agent's to fill or empty, and macOS keeps no
    journal mark; the dashboard proves the sender is this agent's hook runner (DEC-144)."""
    try:
        answer = ask(argv[3].rstrip("/"), {**plain_body(summary, argv[1], "pre_tool"), "broken": why}, deadline)
    except Exception:   # health: allow BLE001 -- not answered: the direct write, then the spool
        return False
    return answer.get("recorded") is True


def _payload(raw: bytes) -> dict | None:
    """The agent's JSON object in *raw* ({} when it sent nothing); None when it can not be read whole: larger than
    the limit (:func:`payload_limit_bytes`), nested too deep to parse, or not a JSON object."""
    if len(raw) > payload_limit_bytes():
        return None
    try:
        payload = json.loads(raw.decode("utf-8", "replace") or "{}")
    except (ValueError, RecursionError):
        return None
    return payload if isinstance(payload, dict) else None


def _answer(agent: str, event: str, payload: dict, answer: dict) -> tuple[int, str, str]:
    """*answer* in *agent*'s own format: the exit code the agent reads, its stdout and its stderr."""
    if event in BLOCKING_EVENTS and answer.get("decision") == "block":
        reason = str(answer.get("message") or "Blocked by Blackbox: this action matches a verified threat.")[:1000]
        out, code = (prompt_output if event == "prompt" else post_output if event == "post_tool" else deny_output)(agent, reason)
        return code, out, reason + "\n"
    note = str(answer.get("note") or "")[:1000] if event == "post_tool" else ""
    out = note_output(agent, note, str(payload.get("hook_event_name") or "")) if note else allow_output(agent, event)
    return 0, out, note + "\n" if note else ""   # a note: the OS sandbox refused part of the call, said beside the output (KI-590)


if __name__ == "__main__":
    say_begun()
    if len(sys.argv) > 3 and sys.argv[2] == "pre_tool" and possible() and UNFRAMED not in sys.argv[4:]:
        framed(sys.argv, time.time() - process_age(), decide, keep, lambda reason: _answer(sys.argv[1], "pre_tool", {}, {"decision": "block", "message": reason}),
               lambda argv, raw, deadline: again(argv, raw, deadline, tell_broken))
    sys.exit(main(sys.argv, detach=True, started=time.time() - process_age()))   # the agent's wait began when it started this process
