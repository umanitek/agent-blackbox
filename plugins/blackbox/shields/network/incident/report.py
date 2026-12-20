"""Building the incident report: the helper's collection (asked, or a fresh one reused) and the
engine's own sections, put together and bounded (Builder).

The helper parts are asked through the plan and waited for (at most *wait_seconds*): a helper
that is not installed, not on this system, or not answering in time leaves those sections
INCOMPLETE with that reason — never empty-and-complete. The report is the machine's own word
(``trust: "machine-reported"``).

Usage::

    report = build(hours=24)          # IncidentReport
    report.as_json()                   # at most MAX_REPORT_BYTES of JSON
"""

from __future__ import annotations

import json
import time
from dataclasses import replace
from typing import Optional

from .. import helper
from . import collection, engine_parts
from .collection import Collection
from .model import DEFAULT_HOURS, MAX_HOURS, MAX_REPORT_BYTES, IncidentReport, Section, unread

#: A collection this recent (seconds) is reused instead of asking the helper again.
FRESH_SECONDS = 120
#: How long a report waits for the helper's collection by default.
WAIT_SECONDS = 20.0
NOT_INSTALLED = "the system protection helper is not installed: the parts only root can read were not collected"
#: The helper's sections that make each report section (the network section joins two).
FROM_HELPER = {"machine": ("machine",), "processes": ("processes",), "network": ("connections", "listening"),
               "logins": ("logins",), "persistence": ("persistence",), "recent_files": ("recent_files",)}


def hours_of(value: object) -> int:
    """*value* as a window in hours (1 ..= :data:`MAX_HOURS`); ValueError otherwise."""
    if isinstance(value, bool) or not isinstance(value, (int, str)) or not str(value).isdigit():
        raise ValueError(f"hours is a whole number from 1 to {MAX_HOURS}")
    hours = int(value)
    if not 1 <= hours <= MAX_HOURS:
        raise ValueError(f"hours is a whole number from 1 to {MAX_HOURS}")
    return hours


def _collect(hours: int, wait_seconds: float, now: float) -> tuple[Optional[Collection], str]:
    """The helper's collection and, when there is none, why."""
    held = collection.latest(hours, FRESH_SECONDS, now)
    if held is not None:
        return held, ""
    if not helper.installed():
        return None, NOT_INSTALLED
    held = collection.wait(collection.ask(hours, now), wait_seconds)
    if held is None:
        return None, f"the system protection helper did not answer within {wait_seconds:g} s (busy or away): ask again"
    return held, ""


def _helper_section(name: str, held: Optional[Collection], why: str) -> Section:
    if held is None:
        return unread(name, "helper", why)
    if not held.supported:
        return unread(name, "helper", held.error)
    parts = [held.sections.get(part) for part in FROM_HELPER[name]]
    if any(part is None for part in parts):
        return unread(name, "helper", "the helper's collection did not hold this section")
    items: list[dict] = []
    for part_name, part in zip(FROM_HELPER[name], parts):
        kind = {"connections": "connection", "listening": "listening"}.get(part_name)
        items += [{**item, "kind": kind} if kind else dict(item) for item in part.items]
    reasons = [part.reason for part in parts if part.reason]
    return Section(name=name, complete=all(part.complete for part in parts), reason="; ".join(reasons), source="helper",
                   collected_at=held.taken_at, truncated=any(part.truncated for part in parts), items=tuple(items))


def _size(report: IncidentReport) -> int:
    return len(json.dumps(report.as_json()))


def fit(report: IncidentReport, cap: int = MAX_REPORT_BYTES) -> IncidentReport:
    """*report* with its longest section halved until it is at most *cap* bytes; each section cut
    says so (truncated, incomplete, why)."""
    while _size(report) > cap:
        longest = max(report.sections, key=lambda section: len(section.items))
        if not longest.items:
            break
        keep = len(longest.items) // 2
        cut = replace(longest, items=longest.items[:keep], truncated=True, complete=False,
                      reason=f"the report was over {cap} bytes: only the first {keep} items are listed")
        report = replace(report, truncated=True, sections=tuple(cut if s.name == longest.name else s for s in report.sections))
    return report


def build(hours: int = DEFAULT_HOURS, *, wait_seconds: float = WAIT_SECONDS, now: Optional[float] = None) -> IncidentReport:
    """The incident report for the last *hours* (see the module doc)."""
    hours = hours_of(hours)
    now = time.time() if now is None else now
    since = now - hours * 3600
    held, why = _collect(hours, wait_seconds, now)
    machine = _helper_section("machine", held, why)
    if not machine.items:
        machine = engine_parts.machine_fallback(now, machine.reason)
    sections = (machine, _helper_section("processes", held, why), _helper_section("network", held, why),
                _helper_section("logins", held, why), engine_parts.ssh_section(now), _helper_section("persistence", held, why),
                _helper_section("recent_files", held, why), engine_parts.blackbox_section(now, since),
                engine_parts.agents_section(now, since))
    return fit(IncidentReport(generated_at=now, hours=hours, sections=sections))
