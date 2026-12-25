"""The owner key's HIGH findings name the agent they came from, or none — never the Hermes agent by default
(BB-LINUX-PENDING-ab777a).

S1's two escalation findings were written as Blackbox's own Hermes rows (no framework), and every reader shows a row
with no framework as the Hermes agent: the dashboard's Threats list said "Hermes - High - Escalation" and the desktop
"Blackbox flagged Your Hermes agent" for a process nobody could place, while the person ran no Hermes agent (live round
2026-12-24, Ubuntu 24.04). Contracts:

* the key used from a process Blackbox could not place is that: a finding of no agent's, worded as a program Blackbox
  could not identify;
* the key used from an agent's process names that agent.
"""

from __future__ import annotations

import pytest

from plugins.blackbox import audit
from plugins.blackbox.dashboard.v1_routes import scope
from plugins.blackbox.notify import wording


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    monkeypatch.setattr(scope, "_last_written", {}, raising=False)


def _row(identifier: str) -> dict:
    return next(row for row in audit.read_findings(limit=20) if row.get("identifier") == identifier)


def test_the_key_from_a_process_no_one_could_place_names_no_agent():
    scope.record_unplaced(pid=0)
    row = _row("blackbox-owner-key-from-unplaced-process")
    assert row.get("framework") == audit.UNIDENTIFIED_RECORDER
    notice = wording.finding(row)
    assert "Hermes" not in notice.title + notice.body and "could not identify" in notice.title + notice.body


def test_the_key_from_an_agents_process_names_that_agent():
    scope.record_high(agent="gemini-cli", pid=4242)
    row = _row("blackbox-owner-key-from-agent")
    assert row.get("framework") == "gemini-cli"
    assert "Gemini CLI" in wording.finding(row).title
