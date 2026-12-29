"""What the main page says of a threat is what the audit stored (BB-261, BB-262, the macOS live round's DSH-01).

* BB-261: the activity list called every refused call "Threat flagged"; "Threat blocked" was never shown. The label now
  follows the decision stored with the finding's row.
* BB-262: "N critical" counted only the findings the table had loaded (4 of 166). It is now the audit's own count
  (``findings_critical`` in ``GET /api/graph-status``); until that has answered, "4+ critical".

The rows are the real guard's and the real audit writer's, read back through the real routes; index.html's own code draws
them in Node (tests/plugins/agent_views_render.mjs).
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1

STATIC = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "dashboard" / "static"
RENDER = Path(__file__).with_name("agent_views_render.mjs")
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node runs the page's own code")

COMMON = ["function $(", "function esc(", "function num(", "function asList(", "function sevClass(", "var SEV ",
          "function fmtTime(", "function emptyRow(", "function agentName(", "function fwLabel(", "function profileOf("]
ACTIVITY = [*COMMON, "var auditRendered", "var activityCache", "var activityFilter", "var toolCmdById", "var auditLoaded", "var sandboxLocal",
            "function evtGroup(", "var EVT_LABEL", "function evtLabel(", "function threatEvent(", "function toolActionText(",
            "function parseToolResult(", "function fmtDuration(", "function detailCellHTML(", "function auditRowHTML(",
            "function sandboxAuditEntries(", "function renderAuditTrail("]
COUNTS = ["function $(", "function sevClass(", "var SEV ", "var lastStatus", "function criticalsIn(", "function criticalText("]
PRELUDE = "function fwIcon() { return ''; }"


@pytest.fixture
def v1(tmp_path, monkeypatch):
    app = build_v1(tmp_path, monkeypatch)
    as_plain_program(app)
    return app


def _get(v1, path):
    answer = v1.client.get(path, headers={"X-Blackbox-Token": v1.token})
    assert answer.status_code == 200, answer.text
    return answer.json()


def _draw(tmp_path, blocks, elements, run, prelude=PRELUDE):
    fixture = tmp_path / "page.json"
    fixture.write_text(json.dumps({
        "scripts": [], "answers": [], "sequence": {}, "elements": elements, "run": run, "show": [name for _tag, name in elements],
        "index": {"file": str(STATIC / "index.html"), "blocks": blocks, "prelude": prelude}}), encoding="utf-8")
    result = subprocess.run([NODE, str(RENDER), str(fixture)], capture_output=True, text=True, timeout=120, check=False)
    assert result.returncode == 0, result.stderr[-2000:]
    drawn = json.loads(result.stdout)
    assert drawn["errors"] == [], drawn["errors"]
    return {name: shown["text"] for name, shown in drawn["shown"].items()}


@needs_node
def test_a_refused_call_reads_blocked_and_an_audited_one_flagged(v1, tmp_path):
    guard = load_blackbox("guard")
    guard.on_pre_tool_call(tool_name="read_file", args={"path": str(Path.home() / ".ssh" / "id_rsa")}, session_id="s", tool_call_id="read")
    guard.on_pre_tool_call(tool_name="terminal", args={"command": f"rm -rf {v1.home}"}, session_id="s", tool_call_id="remove")
    trail = _get(v1, "/api/audit?limit=50")
    threats = [row for row in trail["entries"] if row["event"] == "flagged"]
    decisions = {row["detail"]["decision"] for row in threats}
    assert "block" in decisions and len(decisions) > 1, "the guard refused one call and only flagged the other"
    drawn = _draw(tmp_path, ACTIVITY, [["tbody", "audit-body"], ["div", "audit-total"], ["div", "audit-shown"], ["button", "audit-more"]],
                  [f"renderAuditTrail({json.dumps(trail)})"])
    labels = re.findall(r'class="au-event ev-threat">([^<]+)<', drawn["audit-body"])
    assert labels == ["Threat blocked" if row["detail"]["decision"] == "block" else "Threat flagged" for row in threats]


def test_the_status_counts_every_critical_finding_the_audit_holds(v1):
    audit = load_blackbox("audit")
    for number in range(30):
        audit.record(event="pre_tool_call", detail={"session_id": "s1", "tool_name": "web_fetch", "tool_call_id": f"c-{number}"},
                     findings=[{"identifier": f"ioc:domain:n{number}.example", "title": "a threat", "category": "ioc", "source": "public",
                                "severity": "critical" if number < 12 else "high"}])
    status = _get(v1, "/api/graph-status")
    assert (status["findings_logged"], status["findings_critical"]) == (30, 12)


@needs_node
@pytest.mark.parametrize("status, loaded_all, says", [
    ({"findings_critical": 166}, False, "166 critical"),   # the audit's count, not the 4 loaded
    ({}, False, "4+ critical"),                            # not answered yet: at least the ones loaded
    ({"findings_critical": 3}, True, "4 critical"),        # all loaded: the table's own, never behind it
])
def test_the_critical_count_is_the_audits_unless_every_finding_is_loaded(tmp_path, status, loaded_all, says):
    loaded = [{"severity": "critical"}] * 4 + [{"severity": "high"}]
    run = [f"lastStatus = {json.dumps(status)}; document.getElementById('said').textContent = "
           f"criticalText({json.dumps(loaded)}, 0, {json.dumps(loaded_all)})"]
    assert _draw(tmp_path, COUNTS, [["div", "said"]], run)["said"] == says
