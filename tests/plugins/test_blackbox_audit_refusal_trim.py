"""A refusal stays on the record when an agent floods the findings log past its cap.

Security finding (LOOP-002 cycle 19, map N11: audit log and protection-log integrity). The findings
log is trimmed at 8 MB to its newest 4 MB (``audit.log_store._trim_if_needed``). A trim keeps the
dropped part's findings by SEVERITY (``_CARRIED_SEVERITIES``: high, critical), not by decision. Only
tamper refusals reach the hash-chained protection log (``audit.tamper``). So a MEDIUM refusal, such
as a verified rule's block or a protected place refused, lives only in the findings log, and an agent
that is refused and then produces enough flagged findings (each carries the tool's redacted
details) pushes it out. The person and the dashboard then find no trace that anything was refused.

Contract: after a medium-severity refusal and a flood of flagged findings large enough to trim the
log, the refusal can still be read (``audit.read_findings``). Red on fcc7e81d31.
"""

from __future__ import annotations

import pytest

from plugins.blackbox import audit

REFUSED = "ioc:domain:refused-here.example"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / ".hermes" / "blackbox"))
    (tmp_path / ".hermes" / "blackbox").mkdir(parents=True)
    return tmp_path


def _finding(identifier: str, severity: str, outcome: str) -> dict:
    return {"identifier": identifier, "category": "ioc", "severity": severity, "title": "a listed domain", "source": "public",
            "sighting": {"outcome": outcome, "agent_tool": "terminal"}}


def _flood_until_trimmed() -> None:
    """Flagged (not refused) low findings, each with the redacted tool details the guard keeps."""
    details = {f"arg{i}": "x" * 1900 for i in range(45)}
    for n in range(140):
        identifier = f"ioc:domain:flagged-{n}.example"
        audit.record(event="pre_tool_call", findings=[_finding(identifier, "low", "flagged")],
                     detail={"tool_name": "terminal", "blocked": [], **details})


def _identifiers() -> set[str]:
    return {str(row.get("identifier") or (row.get("finding") or {}).get("identifier") or "") for row in audit.read_findings(limit=100_000)}


def test_the_flood_does_trim_the_log(home):
    _flood_until_trimmed()
    assert "ioc:domain:flagged-0.example" not in _identifiers(), "the flood must be big enough to trim, or the test proves nothing"


def test_a_medium_refusal_survives_a_flood(home):
    audit.record(event="pre_tool_call", findings=[_finding(REFUSED, "medium", "blocked")],
                 detail={"tool_name": "terminal", "blocked": [REFUSED]})
    assert REFUSED in _identifiers()
    _flood_until_trimmed()
    assert REFUSED in _identifiers(), "an agent's flood of flagged findings erased the record of its refusal"


# ------------------------------------------------ the fix: every refusal reaches the hash-chained log too

def _protection_entries() -> list[dict]:
    import json
    from plugins.blackbox.kernel import constants
    path = constants.blackbox_home() / "protection-log.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()] if path.exists() else []


def test_every_refusal_reaches_the_protection_log_as_a_kind_and_a_category_only(home):
    from plugins.blackbox.audit import protection_log
    audit.record(event="pre_tool_call", findings=[_finding(REFUSED, "medium", "blocked")],
                 detail={"tool_name": "terminal", "blocked": [REFUSED]})
    entries = _protection_entries()
    assert [(e["kind"], e["what"]) for e in entries] == [("refusal", "ioc")]
    assert "refused-here" not in json_text(entries), "the log holds no identifier, command or path"
    assert protection_log.verify().state == "ok"


def test_a_flagged_finding_never_reaches_the_protection_log(home):
    audit.record(event="pre_tool_call", findings=[_finding("ioc:domain:flagged.example", "high", "flagged")],
                 detail={"tool_name": "terminal", "blocked": []})
    assert _protection_entries() == []


def test_an_odd_category_is_written_as_other(home):
    finding = {**_finding(REFUSED, "low", "blocked"), "category": "Not A Word; rm -rf"}
    audit.record(event="pre_tool_call", findings=[finding], detail={"tool_name": "terminal", "blocked": [REFUSED]})
    assert [(e["kind"], e["what"]) for e in _protection_entries()] == [("refusal", "other")]


def test_a_carried_refusal_still_reads_as_refused(home):
    audit.record(event="pre_tool_call", findings=[_finding(REFUSED, "low", "blocked")],
                 detail={"tool_name": "terminal", "blocked": [REFUSED], "decision": "block"})
    _flood_until_trimmed()
    rows = [row for row in audit.read_findings(limit=100_000)
            if (row.get("identifier") or (row.get("finding") or {}).get("identifier")) == REFUSED]
    assert rows, "a LOW refusal is carried over too"
    assert rows[0].get("decision") == "block", "the carried row still says it was refused"
    assert audit.blocked_counts_by_identifier().get(REFUSED) == 1


def json_text(entries: list[dict]) -> str:
    import json
    return json.dumps(entries)


# ------------------------------------------------ an unwritable protection log never costs a tamper count (FIX FIRST)

def test_an_unreadable_protection_log_still_counts_every_tamper_and_keeps_the_refusal(home):
    from plugins.blackbox.audit import tamper
    from plugins.blackbox.kernel import constants, threat_ids
    (constants.blackbox_home() / "protection-log.jsonl").mkdir()   # a log that can not be read or written
    tamper_finding = {**_finding("self-protection:hook-switch", "high", "blocked"), "matched": threat_ids.SELF_PROTECTION}
    other = _finding(REFUSED, "medium", "blocked")
    audit.record(event="pre_tool_call", findings=[other, tamper_finding],
                 detail={"tool_name": "terminal", "blocked": [REFUSED, "self-protection:hook-switch"]})
    assert tamper.tamper_counts()[tamper.SELF_PROTECTION]["count"] == 1, "a failed log append lost the tamper count"
    assert REFUSED in _identifiers()


def test_one_failed_append_does_not_stop_the_next(home, monkeypatch):
    from plugins.blackbox.audit import protection_log, tamper
    from plugins.blackbox.kernel import threat_ids
    real, calls = protection_log.append, []

    def first_fails(kind, what, *, agent=""):
        calls.append((kind, what))
        if len(calls) == 1:
            raise OSError("the protection log is busy")
        return real(kind, what, agent=agent)

    monkeypatch.setattr(protection_log, "append", first_fails)
    tamper_finding = {**_finding("self-protection:hook-switch", "high", "blocked"), "matched": threat_ids.SELF_PROTECTION}
    tamper.note("pre_tool_call", [tamper_finding, _finding(REFUSED, "medium", "blocked")],
                {"blocked": ["self-protection:hook-switch", REFUSED]}, "codex")
    assert calls == [("tamper", tamper.SELF_PROTECTION), ("refusal", "ioc")]
    assert [(e["kind"], e["what"]) for e in _protection_entries()] == [("refusal", "ioc")]
