"""Every finding row is one occurrence (DEC-290, the privacy review L1): a finding's ``id`` is the threat's identifier, so
two sessions' rows share it, and a read by it could answer another session's row. Contracts:

* the audit writer gives each finding row its own occurrence id (128 random bits, hex), written in BOTH logs
  (``findings*.jsonl`` and the summary in ``audit*.jsonl``), so a later delete finds every copy;
* two findings with the same identifier, in two sessions, are two occurrences;
* v1's ``Finding.occurrence`` carries it; a row written before it existed reads "" (never a made-up id).
"""

from __future__ import annotations

import json
import re

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1

HEX_128 = re.compile(r"[0-9a-f]{32}")


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _two_sessions():
    audit = load_blackbox("audit")
    for session in ("20261222_010101_aaaa", "20261222_020202_bbbb"):
        audit.record(event="pre_tool_call", detail={"session_id": session, "tool_name": "terminal"},
                     findings=[{"identifier": "urn:ioc:evil.example", "category": "ioc", "severity": "high",
                                "title": "a listed domain", "evidence": "curl evil.example"}])
    return audit


def test_each_row_of_the_same_threat_in_two_sessions_is_its_own_occurrence_in_both_logs(v1):
    audit = _two_sessions()
    home = load_blackbox("kernel.constants").blackbox_home()
    rows = [json.loads(line) for line in (home / "findings.jsonl").read_text(encoding="utf-8").splitlines()]
    kept = [row["finding"]["occurrence"] for row in rows]
    assert len(kept) == 2 and len(set(kept)) == 2 and all(HEX_128.fullmatch(each) for each in kept)
    summaries = [summary["occurrence"] for line in (home / "audit.jsonl").read_text(encoding="utf-8").splitlines()
                 for summary in json.loads(line).get("findings") or ()]
    assert summaries == kept   # the audit log's copy carries the same id: a delete finds every copy
    assert sorted(row["occurrence"] for row in audit.read_findings(limit=10)) == sorted(kept)


def test_v1_names_each_occurrence_and_an_older_row_none(v1, monkeypatch):
    _two_sessions()
    as_plain_program(v1)
    items = v1.client.get("/api/v1/findings", headers={"X-Blackbox-Token": v1.bearer}).json()["items"]
    assert len({item["occurrence"] for item in items}) == 2 and {item["id"] for item in items} == {"urn:ioc:evil.example"}
    older = load_blackbox("audit").FindingRow.of({"identifier": "urn:ioc:evil.example", "framework": "hermes"})
    assert older.occurrence == ""
