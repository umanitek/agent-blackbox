"""Incident report — when something is wrong (a freeze, an organisation asks), the machine's own
full diagnostic report.

Network Shield's feature module for investigations. :func:`incident_report` gives a typed,
bounded (2 MB) :class:`IncidentReport` of the last *hours*: the machine, its processes (each
program's SHA-256, never a command line), connections and listening ports with their processes,
logins (current, the last 50, failed logins counted per source), SSH access (keys, sessions,
level, the freeze, and the machine's host public keys as ``host_keys`` for pinning), what starts by itself, recently changed files in watched places, Blackbox's
findings, tamper counts and protection log head, and the AI agents' recent actions. Every section
says whether it is complete and why not (could-not-tell is never "nothing").

The parts only root can read are collected by the root helper through its plan and report path
(:mod:`.collection`), with the same collectors an organisation's investigators reach read-only
through ``blackbox-inspect`` — so the two can be compared. The report is the machine's own word: a
compromised machine can lie, which is why the outside look exists.

Modules: :mod:`.model` the records; :mod:`.collection` asking the helper and keeping its parts;
:mod:`.validate` the parts checked; :mod:`.engine_parts` the sections from Blackbox's records; :mod:`.host_keys` the
machine's SSH host public keys;
:mod:`.report` putting it together; :mod:`.api` the endpoints.

Usage (an add-on, or the dashboard)::

    from ..blackbox.shields.network import incident
    report = incident.incident_report(hours=24)
    report.section("processes").complete
    report.as_json()               # what ``GET …/incident-report?hours=24`` answers
"""

from __future__ import annotations

from typing import Optional

from .collection import plan_key, plan_part
from .model import MAX_REPORT_BYTES, SCHEMA, SECTION_NAMES, HostKey, IncidentReport, Section
from .report import WAIT_SECONDS, build

__all__ = [
    "MAX_REPORT_BYTES",
    "SCHEMA",
    "SECTION_NAMES",
    "HostKey",
    "IncidentReport",
    "Section",
    "incident_report",
    "plan_key",
    "plan_part",
]


def incident_report(hours: int = 24, *, wait_seconds: float = WAIT_SECONDS, now: Optional[float] = None) -> IncidentReport:
    """The incident report for the last *hours* (1–720). Waits at most *wait_seconds* for the root
    helper's collection; without it those sections are incomplete with why. ValueError for hours
    out of range."""
    return build(hours, wait_seconds=wait_seconds, now=now)
