"""Which instance and which agent a hook event belongs to — the runner's sibling (standard
library only; copied beside ``runner.py`` into Blackbox's data folder).

``identity`` reads the fields each agent's documented payload names an instance by;
``effective_agent`` tells a Devin session that runs Claude Code's hook file from Claude Code.
"""

from __future__ import annotations

import errno
import json
import os
import re
import stat
from pathlib import Path

#: The environment variable that moves each agent's config home — its PROFILE (the catalogue's
#: ``Host.home_env``, repeated here because the runner imports nothing of the plugin).
HOME_ENV = {"claude-code": "CLAUDE_CONFIG_DIR", "codex": "CODEX_HOME", "gemini-cli": "GEMINI_CLI_HOME",
            "copilot-cli": "COPILOT_HOME", "cline": "CLINE_DIR"}


def identity(agent: str, payload: dict, _first) -> dict:
    """Which INSTANCE this event belongs to, as each agent's documented payload names it: the
    sub-agent (``agent_id`` — Claude Code, Codex, Copilot CLI; ``subagent_id`` — Cursor) and its
    type, the parent session a Cursor sub-agent names, the model, why a session started or ended,
    whether it is a background agent, the profile (a moved config home) and the process that ran
    this hook. Ids are hashed by the dashboard; nothing here is prompt text."""
    sub = str(_first(payload, "agent_id", "agentId", "subagent_id") or "")[:200]
    if agent == "cline" and not payload.get("parent_agent_id"):
        sub = ""   # Cline names agent_id on EVERY event; only an agent with a parent was spawned
    return {
        "sub": sub,
        # A sub-agent's task title as its agent names it (Cursor's ``task``; OpenCode's plugin sends
        # its ``task`` call's description) — never a prompt.
        "task": str(payload.get("task") or "")[:200] if sub and isinstance(payload.get("task"), str) else "",
        # Hooks that always name a child session's parent (OpenCode 1's plugin): no other link is guessed.
        "parents_named": payload.get("parents_named") is True,
        "sub_type": str(_first(payload, "agent_type", "agentType", "subagent_type") or "")[:80],
        "parent": str(_first(payload, "parent_conversation_id", "parent_session_id") or "")[:200],
        "model": str(_first(payload, "model", "subagent_model", "model_id") or "")[:80],
        "why": str(_first(payload, "source", "reason", "status", "notification_type") or "")[:40],
        "background": payload.get("is_background_agent") is True or payload.get("is_parallel_worker") is True,
        "profile": os.environ.get(HOME_ENV.get(agent, ""), "")[:500] if agent in HOME_ENV else "",
        "entry": os.environ.get("CLAUDE_CODE_ENTRYPOINT", "")[:40] if agent == "claude-code" else "",
        "pid": os.getppid(),
    }


def workspace(payload: dict, _first) -> str:
    """The project folder the event comes from, as each agent's payload names it: ``cwd`` (Claude
    Code, Codex, Gemini CLI, Copilot CLI, Devin), ``workspace_roots`` (Cursor, a list),
    ``workspaceRoots`` (Cline, a list), ``tool_info.cwd`` (Windsurf's command hooks). When the
    payload names none (Windsurf's other hooks, OpenCode without a directory), the hook's own
    working folder — a hook starts in its agent's — unless that is ``/`` or the person's home,
    which name no project (KI-547)."""
    named = _first(payload, "cwd", "workspace", "workspaceRoot")
    roots = payload.get("workspace_roots") or payload.get("workspaceRoots")
    info = payload.get("tool_info") if isinstance(payload.get("tool_info"), dict) else {}
    found = named or (roots[0] if isinstance(roots, list) and roots else "") or info.get("cwd") or ""
    if found:
        return str(found)
    try:
        here = os.getcwd()
    except OSError:
        return ""
    return "" if here in ("/", str(Path.home())) else here


#: Devin CLI sets this for every hook it runs.
DEVIN_ENV = "DEVIN_PROJECT_DIR"


def devin_config() -> Path:
    """Devin's user config (read at call time: the home folder can differ per profile)."""
    return Path.home() / ".config" / "devin" / "config.json"


def effective_agent(agent: str) -> str:
    """The agent an event really comes from. WHY: Devin CLI reads Claude Code's hook files by
    default, so a Devin session runs the hook written for Claude Code. That event is Devin's —
    and it is DROPPED ("") when Devin's own config already carries Blackbox's hooks, so one
    action is never checked and counted twice."""
    if agent != "claude-code" or not os.environ.get(DEVIN_ENV):
        return agent
    try:
        with open(devin_config(), encoding="utf-8-sig") as handle:
            if "agent-hooks" in handle.read(256 * 1024):
                return ""
    except OSError:
        pass
    return "devin"


#: Events after which the agent's transcript holds a model answer (and so the model's name).
MODEL_EVENTS = frozenset({"turn_end", "stop", "subagent_stop"})
#: The most of a transcript read for its model's name (its first lines). WHY 512 KiB: Claude Code
#: 2.1.330 writes its whole tool list as one early attachment line (~80 KiB on the test VM) before
#: the session's first answer.
MAX_TRANSCRIPT_BYTES = 512 * 1024
#: A model name as agents spell it; placeholders (``<synthetic>``) are not names.
_MODEL_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{1,79}$")


def _turn_model(record: object) -> str:
    """The model of ONE transcript record when it is the session's OWN turn, else "".

    Only these records name the session's model: Claude Code's ``assistant`` record
    (``message.model``, not a sub-agent's sidechain), its ``system`` / ``init`` record
    (``model``), its ``api-request`` record (``params.model``) and Gemini CLI's ``gemini`` message
    (``model``). WHY (KI-575, real Claude Code 2.1.330, 2026-11-22): the transcript also holds the
    tool list, and the advisor tool's definition names ITS model (``claude-opus-5-5``) before the
    session's first answer — any other record's ``model`` is a tool's, an advisor's or a
    sub-agent's, never the session's."""
    if not isinstance(record, dict) or record.get("isSidechain") is True:
        return ""
    kind = record.get("type")
    message = record.get("message") if isinstance(record.get("message"), dict) else {}
    params = record.get("params") if isinstance(record.get("params"), dict) else {}
    found = {"assistant": message.get("model"), "api-request": params.get("model"), "gemini": record.get("model"),
             "system": record.get("model") if record.get("subtype") == "init" else None}.get(str(kind))
    return found if isinstance(found, str) and _MODEL_NAME.match(found) else ""


def _records(head: str) -> list:
    """The whole JSON records in a transcript's first bytes: one per line (JSONL — Claude Code,
    Gemini CLI's newer files) or the messages of one JSON document (Gemini CLI's older
    ``{"messages": […]}``). A line cut off by the read bound is not a record."""
    try:
        document = json.loads(head)   # a JSONL file of two or more records is not one document
    except ValueError:
        document = None
    if isinstance(document, dict) and isinstance(document.get("messages"), list):
        return document["messages"]
    records = []
    for line in head.splitlines():
        try:
            records.append(json.loads(line))
        except ValueError:
            continue
    return records


def transcript_model(payload: dict) -> str:
    """The model an agent's session ran on, from its transcript's first records
    (``transcript_path`` in Claude Code's and Gemini CLI's payloads) — the model of the session's
    OWN turns only (:func:`_turn_model`); nothing else read is kept or sent. WHY (KI-566): neither
    agent's hook payload names the model (real Claude Code 2.1.330 and Gemini CLI 0.70.0 payloads,
    2026-11-22). "" when there is no transcript or no turn of the session in it yet."""
    path = payload.get("transcript_path")
    if not isinstance(path, str) or not path.startswith("/"):
        return ""
    try:
        with open(path, "rb") as handle:   # windows-footgun: ok (bytes, decoded below)
            head = handle.read(MAX_TRANSCRIPT_BYTES).decode("utf-8", "replace")
    except OSError:
        return ""
    return next((found for found in map(_turn_model, _records(head)) if found), "")


#: How a turn the AGENT starts (not its person) begins: Claude Code's background-task result (KI-567).
AGENT_TURN_MARKS = ("<task-notification", "<system-reminder")


def protection_stopped(mark: Path) -> bool:
    """True while the person's confirmed Stop is in force: *mark* is a regular file, never a link
    (the same rule as ``kernel.protection_stop.stopped``; FIX-0617)."""
    try:
        return stat.S_ISREG(os.lstat(mark).st_mode)
    except OSError:
        return False


def inside_sandbox(canary: Path) -> bool:
    """True when this process runs inside Blackbox's OS sandbox: only a sandboxed process is refused
    *canary*. A refusal counts only when the canary's own permissions can not explain it, the same
    rule as ``shields.files.sandbox.proven`` (review 2026-11-27: ``chmod 000`` on the canary, outside
    any sandbox, used to read as "inside"): its folder is a real folder and the canary no link, and
    the refusal is EPERM (Seatbelt; a refused ``lstat`` too) or EACCES from a regular file on another
    device than its folder (the Linux sandbox's mode-0000 mask, mounted over it)."""
    try:
        folder = os.lstat(canary.parent)
    except OSError:
        return False
    try:
        with open(canary, "rb") as handle:
            handle.read(1)
        return False
    except PermissionError as refused:
        if not stat.S_ISDIR(folder.st_mode):
            return False
        try:
            facts = os.lstat(canary)
        except PermissionError:
            return refused.errno == errno.EPERM
        except OSError:
            return False
        return stat.S_ISREG(facts.st_mode) and (
            refused.errno == errno.EPERM or (refused.errno == errno.EACCES and facts.st_dev != folder.st_dev))
    except OSError:
        return False
