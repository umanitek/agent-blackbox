"""Says what the entry watch found (``attach.entry_watch``): one HIGH finding per lost or unreadable agent entry, in the
audit log, from where the notifications pick it up. Run after every sweep of the dashboard, so what another process's
sweep found (a Hermes session's, ``blackbox attach``'s) is said here too.

Usage::

    attach.AgentRescan(stopped=..., report=entry_reports.record)
"""

from __future__ import annotations

import time
from typing import Any, Mapping

from ... import attach, audit
from ...kernel.config import SETTINGS_BACK, SETTINGS_GONE

#: How the person switches an agent off for good: anything else is put back.
_SWITCH_OFF = "To leave this agent without Blackbox, switch it off under Manage local agents on Blackbox's dashboard."


#: What became of Blackbox's settings (the mode, the protected folders …) that were gone with its entry.
_SETTINGS = {SETTINGS_BACK: " Its settings were gone too: they are back as they were.",
             SETTINGS_GONE: " Its settings are not there either and it kept no copy: it runs on its defaults."}


def _finding(loss: Mapping[str, str]) -> dict[str, Any]:
    outcome, target = str(loss.get("outcome") or ""), str(loss.get("target") or "")
    label = attach.agent_label(str(loss.get("kind") or ""), target)
    restart = f"Restart every {label} session started since then: it runs without Blackbox."
    if outcome == attach.entry_watch.UNREADABLE:
        identifier, title = attach.entry_watch.UNREADABLE_ID, f"Blackbox could not read {label}'s settings"
        evidence = f"Blackbox could not read the settings in {target}, so it can not tell whether it is still in them; nothing was written."
        advice = f"Check that {label}'s settings file is whole. Until it can be read, {label} may run without Blackbox."
    elif outcome == attach.entry_watch.RESTORED:
        identifier, title = attach.entry_watch.ENTRY_LOST_ID, f"Blackbox was removed from {label}'s settings"
        settings = str(loss.get("settings") or "")
        evidence = f"Its entry was gone from the settings in {target[:200]}, not through Blackbox. Blackbox put it back.{_SETTINGS.get(settings, '')}"
        again = "Set the mode and your protected folders again on Blackbox's dashboard. " if settings == SETTINGS_GONE else ""
        advice = f"{again}{restart} {_SWITCH_OFF}"
    else:
        identifier, title = attach.entry_watch.ENTRY_LOST_ID, f"Blackbox was removed from {label}'s settings"
        evidence = f"Its entry was gone from the settings in {target}, not through Blackbox. Blackbox could not put it back and keeps trying."
        advice = f"{label} runs without Blackbox. Protect it again under Manage local agents on Blackbox's dashboard, then restart it."
    return {"identifier": identifier, "category": "self-protection", "severity": "high", "title": title, "tool_name": "",
            "evidence": evidence[:400], "advice": advice, "confirmed": False, "source": "custom", "fields": {"outcome": outcome}}


def _say(loss: Mapping[str, str]) -> None:
    audit.record_for("openclaw" if loss.get("kind") == "openclaw" else "hermes", event="agent_entry_changed",
                     workspace=str(loss.get("target") or ""), findings=[_finding(loss)],
                     detail={"decision": "flag", "tool_call_id": f"agent-entry:{time.time():.6f}"})   # its own: two losses are two rows


def record() -> None:
    """Say every loss still waiting."""
    attach.entry_watch.record.say_each(_say)


__all__ = ["record"]
