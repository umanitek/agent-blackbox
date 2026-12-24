"""A v1 Finding names the one tool call it was met in (``tool_call_id``; engine SDK, the companion app's Activity
screen).

The audit log keeps each finding row's ``tool_call_id`` (``audit.findings._flatten_finding_row``: distinct calls stay
distinct rows), and the activity trail names it on each entry (``activity.recent``), but a v1 ``Finding`` dropped it:
the companion app could not tie a finding to the entry of the call that set it off. Contracts:
- ``audit.FindingRow.of`` reads the row's ``tool_call_id``; ``engine.verdicts.to_finding`` carries it (capped);
- ``findings.recent`` and ``findings.get`` answer it;
- a finding with no call (an older row, a sandbox refusal) answers "";
- both clients decode it (``Finding.tool_call_id``; an answer without it reads "").
Red on the branch before the field existed.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1

REPO = Path(__file__).resolve().parents[2]
TS_DIST = REPO / "plugins" / "blackbox" / "sdk" / "typescript" / "dist"


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _met(identifier: str, tool_call_id: str = "") -> None:
    detail = {"session_id": "s1", "tool_name": "terminal", **({"tool_call_id": tool_call_id} if tool_call_id else {})}
    load_blackbox("audit").record(event="pre_tool_call", detail=detail, findings=[
        {"identifier": identifier, "category": "ioc", "severity": "high", "title": "a listed domain"}])


def test_the_finding_row_and_the_record_carry_the_call():
    audit, verdicts = load_blackbox("audit"), load_blackbox("engine.verdicts")
    row = audit.FindingRow.of({"identifier": "x:y", "tool_call_id": "call-7"})
    assert row.tool_call_id == "call-7" and verdicts.to_finding(row).tool_call_id == "call-7"
    assert verdicts.to_finding(audit.FindingRow.of({"identifier": "x:y"})).tool_call_id == ""
    assert len(verdicts.to_finding(audit.FindingRow.of({"tool_call_id": "c" * 5000})).tool_call_id) <= 200


def test_the_owner_reads_each_findings_call(v1):
    _met("ioc:domain:one.example", "call-1")
    _met("ioc:domain:two.example")
    as_plain_program(v1)
    headers = {"X-Blackbox-Token": v1.bearer}
    items = v1.client.get("/api/v1/findings", headers=headers).json()["items"]
    assert [(item["id"], item["tool_call_id"]) for item in items] == [("ioc:domain:two.example", ""),
                                                                       ("ioc:domain:one.example", "call-1")]
    assert v1.client.get("/api/v1/findings/ioc:domain:one.example", headers=headers).json()["tool_call_id"] == "call-1"


def test_the_python_client_decodes_the_call():
    from blackbox import models
    assert models.Finding.from_json({"id": "a", "category": "b", "severity": "high",
                                     "tool_call_id": "call-1"}).tool_call_id == "call-1"
    assert models.Finding.from_json({"id": "a", "category": "b", "severity": "high"}).tool_call_id == ""


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_the_typescript_client_decodes_the_call():
    script = f"""
      const {{ decodeFinding }} = await import({json.dumps((TS_DIST / 'generated' / 'decode.js').as_uri())});
      console.log(JSON.stringify([decodeFinding({{ id: "a", category: "b", severity: "high", tool_call_id: "call-1" }}),
                                  decodeFinding({{ id: "a", category: "b", severity: "high" }})]));"""
    shown = json.loads(subprocess.run([shutil.which("node"), "--input-type=module", "-e", script], capture_output=True,
                                      text=True, timeout=60, check=True).stdout)
    assert [each.get("tool_call_id") for each in shown] == ["call-1", ""]
