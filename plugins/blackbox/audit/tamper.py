"""Tamper counts: how often something tried to switch Blackbox off or get around it, and was refused.

Every refusal by the protection that guards Blackbox itself is counted, on every machine, in every
mode: a refused attempt the person never sees invites the next one, and a rising count is the
signal. The counts are kept per category, survive restarts, and are never reset by an agent: they
live in ``<BLACKBOX_HOME>/tamper-counts.json``, a place self-protection guards, so an agent's attempt
to edit or delete them is itself refused and counted.

================================  ===============================================================
category                          counted when
================================  ===============================================================
``self-protection``               the guard refused an agent changing, stopping or switching off
                                  Blackbox (its settings, files, hooks, service, control API)
``self-protection-kernel``        the operating system's agent sandbox refused a write to
                                  Blackbox's own places
``startup-item``                  the guard refused an agent writing a place something starts from
                                  by itself (login items, services, schedules, shell startup files)
================================  ===============================================================

Counted at the one place every refusal is recorded, :func:`note`, called by the audit log for each
record: the Hermes hook, every other agent's hooks and the sandbox all record their findings
through it. A finding counts when the record says it was blocked (``detail["blocked"]``) or when the
record is a kernel refusal (``sandbox_deny``); a flagged finding never counts (:func:`is_refused`, THE
one test, read by the findings log's trim too).

Every refusal, tamper or not, also goes into the hash-chained protection log: a tamper refusal as
``("tamper", <category above>)``, any other as ``("refusal", <the finding's category>)`` — a kind
and a closed category word, never the identifier, command or path. WHY (LOOP-002 cycle 19, N11):
a medium refusal (a verified rule's block, a protected place) lived only in the findings log, and
the refused agent could flood that log until a trim dropped it.

Usage::

    tamper.tamper_counts()   # {"self-protection": {"count": 3, "last_at": 1795…, "last_agent": "codex"}, …}
"""

from __future__ import annotations

import logging
import re
import time
from pathlib import Path
from typing import Any, Optional, TypedDict

from ..kernel import constants, threat_ids
from ..kernel.bounded_files import file_lock, read_json_object, write_json_object
from ..kernel.persistence_places import SHELL_STARTUP, STARTUP_ITEM
from . import protection_log

logger = logging.getLogger(__name__)

#: The record of a refusal the operating system's sandbox made (its findings are refusals by nature).
KERNEL_REFUSAL_EVENT = "sandbox_deny"
SELF_PROTECTION, SELF_PROTECTION_KERNEL, STARTUP = "self-protection", "self-protection-kernel", "startup-item"
CATEGORIES = (SELF_PROTECTION, SELF_PROTECTION_KERNEL, STARTUP)
#: How long a writer waits for another process counting at the same moment.
LOCK_TIMEOUT_S = 2.0
#: The protection log's kinds: a tamper refusal (counted above) and every other refusal.
TAMPER_KIND, REFUSAL_KIND = "tamper", "refusal"
#: A finding category written to the protection log: Blackbox's own closed words; anything else is "other".
_CATEGORY_WORD = re.compile(r"[a-z][a-z0-9_-]{0,31}")


class TamperCount(TypedDict):
    """One category: how many refusals, when the last one was (Unix seconds) and which agent made it."""

    count: int
    last_at: float
    last_agent: str


def _path() -> Path:
    return constants.blackbox_home() / "tamper-counts.json"


def category(finding: dict[str, Any], event: str) -> Optional[str]:
    """The tamper category of a REFUSED *finding* in a record of *event*, or None for any other."""
    identifier, matched = str(finding.get("identifier") or ""), str(finding.get("matched") or "")
    if matched in (STARTUP_ITEM, SHELL_STARTUP):   # a shell startup file is a place something starts from too
        return STARTUP
    if matched == threat_ids.SELF_PROTECTION or threat_ids.is_self_protection(identifier):
        return SELF_PROTECTION_KERNEL if event == KERNEL_REFUSAL_EVENT else SELF_PROTECTION
    return None


def acting_agent(framework: str, detail: Optional[dict[str, Any]], not_agents: frozenset[str]) -> str:
    """The agent a record's refusal is counted for: the recorder, or — for a recorder that is not
    an agent (*not_agents*: the sandbox's) — the agent the record names (KI-697: kernel refusals
    were counted for "agent-sandbox", so the Protection page could not say which agent tried)."""
    named = str((detail or {}).get("agent") or "") if framework in not_agents else ""
    return named[:64] if named and named.replace("-", "").replace("_", "").isalnum() else framework


def is_refused(event: str, finding: Any, detail: Any) -> bool:
    """True when *finding*, in a record of *event* with *detail*, was refused: the record is a kernel
    refusal, or the finding's identifier is in the record's ``detail["blocked"]``."""
    if event == KERNEL_REFUSAL_EVENT:
        return True
    blocked = detail.get("blocked") if isinstance(detail, dict) else None
    return isinstance(finding, dict) and isinstance(blocked, (list, tuple)) and finding.get("identifier") in blocked


def note(event: str, findings: Optional[list[dict[str, Any]]], detail: Optional[dict[str, Any]],
         agent: str) -> None:
    """Count every refused tamper finding of one audit record, and put every refusal into the
    protection log (the audit log calls this for each record)."""
    refused = [f for f in findings or () if is_refused(event, f, detail)]
    hits = [c for c in (category(f, event) for f in refused) if c]
    others = [_category_word(f) for f in refused if not category(f, event)]
    agent = agent or "hermes"
    # The counts FIRST: a protection log that can not be written (unreadable, full, locked) must never
    # cost a tamper count (LES-PENDING-d0a9dd: a failed bookkeeping step never drops a finding).
    if hits:
        with file_lock(_path().with_suffix(".lock"), timeout_s=LOCK_TIMEOUT_S):
            counts = _read()
            now = time.time()
            for name in hits:
                entry = counts.get(name) or {"count": 0, "last_at": 0.0, "last_agent": ""}
                counts[name] = {"count": int(entry["count"]) + 1, "last_at": now, "last_agent": agent}
            write_json_object(_path(), counts, what="Blackbox's tamper counts")
    # Then every refusal into the hash-chained log (audit.protection_log), each append its own
    # fail-open step: one that fails is logged and the rest are still tried.
    for kind, what in [(TAMPER_KIND, name) for name in hits] + [(REFUSAL_KIND, word) for word in others]:
        try:
            protection_log.append(kind, what, agent=agent)
        except OSError as exc:
            logger.warning("blackbox: a %s refusal (%s) could not enter the protection log: %s", kind, what, exc)


def _category_word(finding: dict[str, Any]) -> str:
    word = str(finding.get("category") or "").strip().lower()
    return word if _CATEGORY_WORD.fullmatch(word) else "other"


def _read() -> dict[str, TamperCount]:
    data = read_json_object(_path()) or {}
    out: dict[str, TamperCount] = {}
    for name in CATEGORIES:
        entry = data.get(name)
        if isinstance(entry, dict) and isinstance(entry.get("count"), int) and entry["count"] >= 0:
            out[name] = {"count": entry["count"], "last_at": float(entry.get("last_at") or 0.0),
                         "last_agent": str(entry.get("last_agent") or "")[:64]}
    return out


def tamper_counts() -> dict[str, TamperCount]:
    """Every category that has counted at least one refusal (read-only)."""
    return _read()
