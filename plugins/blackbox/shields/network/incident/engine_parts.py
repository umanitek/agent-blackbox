"""The sections Blackbox fills from its own records: SSH access (level, keys, sessions, the
freeze), Blackbox's findings, tamper counts and protection log head, and the AI agents' recent
actions — each read through its package's entry, each field whitelisted (no titles, evidence,
commands, arguments or prompts: what an action was is its tool's name and the event).

Usage::

    ssh_section(now, since)   blackbox_section(now, since)   agents_section(now, since)
"""

from __future__ import annotations

import platform
import re
from dataclasses import asdict
from typing import Any, Mapping

from .... import audit
from .. import ssh_access
from . import host_keys
from .model import Section

#: The most findings, events and actions listed (newest first).
MAX_FINDINGS = 500
MAX_EVENTS = 200
MAX_ACTIONS_PER_AGENT = 20
#: How many audit rows are read back to find the window's actions.
AUDIT_ROWS = 5000
_NAME = re.compile(r"^[A-Za-z0-9_.:@/-]{0,64}$")
_FINDING_FIELDS = ("identifier", "category", "severity", "source", "framework", "decision", "event")


def _name(value: Any) -> str:
    """A tool or framework name as given when it is a plain name, else ""."""
    text = str(value or "")
    return text if _NAME.match(text) else ""


def _ts(row: Mapping[str, Any]) -> float:
    try:
        return float(row.get("ts") or 0)
    except (TypeError, ValueError):
        return 0.0


def ssh_section(now: float) -> Section:
    """The level in force, the keys that can log in, the live sessions, the freeze and the machine's
    host public keys (``host_keys``, :mod:`.host_keys`)."""
    current = ssh_access.effective(now)
    stored = ssh_access.settings()
    inventory = ssh_access.inventory(now, current)
    items: list[dict[str, Any]] = [
        {"kind": "level", "level": stored.level, "effective_level": current.level,
         "organisation": current.organisation.name if current.organisation else ""},
        {"kind": "freeze", **asdict(ssh_access.freeze_state(now))},
    ]
    items += [{"kind": "key", **asdict(key)} for key in inventory.keys]
    items += [{"kind": "session", **asdict(session)} for session in ssh_access.sessions(now, current)]
    keys, keys_reason = host_keys.read()
    reason = "; ".join(why for why in (inventory.reason, keys_reason) if why)
    return Section(name="ssh", complete=inventory.complete and not keys_reason, reason=reason, source="engine", collected_at=now,
                   items=tuple(items), host_keys=keys)


def _findings(since: float) -> list[dict[str, Any]]:
    rows = [row for row in audit.read_findings(limit=MAX_FINDINGS * 4) if _ts(row) >= since]
    return [{"kind": "finding", "ts": _ts(row), "tool_name": _name(row.get("tool_name")), "confirmed": bool(row.get("confirmed")),
             **{key: _name(row.get(key)) if key in ("framework", "event") else str(row.get(key) or "")[:128] for key in _FINDING_FIELDS}}
            for row in rows[:MAX_FINDINGS]]


def blackbox_section(now: float, since: float) -> Section:
    """Blackbox's findings in the window, its tamper counts, its protection log's head and the SSH
    access events in the window."""
    items = _findings(since)
    for category, count in audit.tamper_counts().items():
        items.append({"kind": "tamper", "category": category, "count": int(count.get("count") or 0),
                      "last_at": float(count.get("last_at") or 0), "last_agent": _name(count.get("last_agent"))})
    head = audit.protection_log.head()
    items.append({"kind": "protection_log", "seq": head.seq, "hash": head.hash, "state": head.state, "first_bad": head.first_bad})
    events = [event for event in ssh_access.recent_events(MAX_EVENTS) if _ts(event) >= since]
    items += [{"kind": "ssh_event", **{key: value for key, value in event.items() if isinstance(value, (str, int, float, bool))}}
              for event in events]
    complete, reason = head.state in ("ok", "empty"), ""
    if not complete:
        reason = f"Blackbox's protection log reads {head.state}: its records may have been changed"
    return Section(name="blackbox", complete=complete, reason=reason, source="engine", collected_at=now, items=tuple(items))


def agents_section(now: float, since: float) -> Section:
    """Each AI agent Blackbox watched, with its last actions in the window (tool and event only)."""
    by_agent: dict[str, dict[str, Any]] = {name: {"kind": "agent", "framework": name, "actions": 0, "last_at": 0.0, "last_actions": []}
                                           for name in (_name(fw) for fw in audit.local_active_frameworks()) if name}
    rows = audit.read_audit(limit=AUDIT_ROWS)
    for row in rows:
        if _ts(row) < since:
            continue
        framework = _name(row.get("framework")) or "unknown"
        agent = by_agent.setdefault(framework, {"kind": "agent", "framework": framework, "actions": 0, "last_at": 0.0, "last_actions": []})
        agent["actions"] += 1
        agent["last_at"] = max(agent["last_at"], _ts(row))
        if len(agent["last_actions"]) < MAX_ACTIONS_PER_AGENT:
            detail = row.get("detail") if isinstance(row.get("detail"), dict) else {}
            agent["last_actions"].append({"ts": _ts(row), "event": _name(row.get("event")), "severity": _name(row.get("severity")),
                                          "tool_name": _name(row.get("tool_name") or detail.get("tool_name"))})
    complete = len(rows) < AUDIT_ROWS or (rows and _ts(rows[-1]) < since)
    reason = "" if complete else f"more than {AUDIT_ROWS} actions in the window: only the newest were read"
    return Section(name="agents", complete=bool(complete), reason=reason, source="engine", collected_at=now, items=tuple(by_agent.values()))


def machine_fallback(now: float, why: str) -> Section:
    """What the engine can tell of the machine without the helper (no uptime or boot time)."""
    uname = platform.uname()
    item = {"os": f"{uname.system} {uname.release}", "kernel": uname.version[:600], "architecture": uname.machine, "hostname": uname.node}
    return Section(name="machine", complete=False, reason=why, source="engine", collected_at=now, items=(item,))

