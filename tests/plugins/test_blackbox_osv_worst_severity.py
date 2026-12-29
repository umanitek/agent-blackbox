"""The vulnerability database lookup reports a package's WORST advisory, in Python (``detection/osv.py``) and in
OpenClaw's copy (``integrations/openclaw/src/osv.ts``) alike (BB-PENDING-4adb93).

It took the first advisory of the answer. lodash 4.17.20 has four, the first moderate and two high: it read "medium",
and an unconfirmed finding below ``report_min_severity`` (high by default) is dropped, so nothing was recorded.
Contracts, on answers captured from OSV (``fixtures/osv_answers.json``) and small made-up ones:

* the severity is the worst label, whatever the order, and the advisory named is one that has it;
* an advisory with no usable label never raises a package above its labelled ones (PyPI lists most advisories twice,
  once without a label: idna 3.4 is medium); it reads "high" only when no advisory has a label;
* a malicious-package advisory is the one named, and never reads below "high";
* an install through the Hermes hook leaves that flag in the audit, in Block mode too (BB-371).
"""

from __future__ import annotations

import json
import shutil
import subprocess
import threading
from pathlib import Path

import pytest

from plugins.blackbox import detection
from plugins.blackbox.detection import osv
from plugins.blackbox.guard import reporting
from plugins.blackbox.kernel.config import BlackboxConfig

TSX = Path(__file__).resolve().parents[2] / "node_modules" / ".bin" / "tsx"
HARNESS = Path(__file__).with_name("openclaw_osv_severity.mjs")
CAPTURED = json.loads((Path(__file__).parent / "fixtures" / "osv_answers.json").read_text(encoding="utf-8"))["cases"]


def _advisory(advisory_id: str, label: str = "") -> dict:
    return {"id": advisory_id, **({"database_specific": {"severity": label}} if label else {})}


#: (advisories in the answer's order, the advisory named, the severity)
MADE_UP = [
    ([_advisory("GHSA-a", "LOW"), _advisory("GHSA-b", "CRITICAL"), _advisory("GHSA-c", "HIGH")], "GHSA-b", "critical"),
    ([_advisory("GHSA-a", "HIGH"), _advisory("GHSA-b", "LOW")], "GHSA-a", "high"),
    ([_advisory("PYSEC-1"), _advisory("GHSA-a", "LOW")], "GHSA-a", "low"),
    ([_advisory("GHSA-a", "not-a-level"), _advisory("GHSA-b", "MODERATE")], "GHSA-b", "medium"),
    ([_advisory("RUSTSEC-1"), _advisory("RUSTSEC-2")], "RUSTSEC-1", "high"),
    ([_advisory("GHSA-a", "LOW"), _advisory("MAL-1")], "MAL-1", "high"),
    ([_advisory("GHSA-a", "CRITICAL"), _advisory("MAL-1")], "MAL-1", "critical"),
]
ANSWERS = [case["answer"] for case in CAPTURED] + [{"vulns": vulns} for vulns, _id, _severity in MADE_UP] + [{"vulns": []}]
EXPECTED = [(case["advisory_id"], case["severity"]) for case in CAPTURED] + [each[1:] for each in MADE_UP] + [None]


@pytest.fixture
def answers(monkeypatch):
    """Serves the OSV answer the test puts in, with nothing remembered from another test."""
    served: dict = {}
    monkeypatch.setattr(osv, "_cache", {})
    monkeypatch.setattr(osv, "_query", lambda *_: served["answer"])
    return served


def test_the_worst_advisory_is_reported_in_python(answers):
    found = []
    for index, answer in enumerate(ANSWERS):
        answers["answer"] = answer
        hit = osv.lookup("npm", f"package-{index}", "1.0.0")
        found.append(hit and (hit["advisory_id"], hit["severity"]))
    assert found == EXPECTED


@pytest.mark.skipif(not TSX.exists() or shutil.which("node") is None, reason="tsx/node not installed")
def test_openclaws_copy_reads_every_answer_the_same():
    done = subprocess.run([str(TSX), str(HARNESS)], input=json.dumps(ANSWERS), capture_output=True, text=True, encoding="utf-8",
                          timeout=60, check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    hits = json.loads(done.stdout.strip().splitlines()[-1])
    assert [hit and (hit["advisoryId"], hit["severity"]) for hit in hits] == EXPECTED


def test_an_install_of_lodash_4_17_20_is_worth_a_flag_by_default(answers):
    """The effect the person sees: the finding passes the default ``report_min_severity``."""
    from plugins.blackbox import shields
    from plugins.blackbox.ruleset import Ruleset

    answers["answer"] = CAPTURED[0]["answer"]
    found = detection.discover_dependency_candidates("terminal", {"command": "npm install lodash@4.17.20"}, Ruleset(), osv.lookup)
    assert [each.severity for each in found] == ["high"]
    assert reporting._flag_worthy(BlackboxConfig(), found, shields.snapshot()) == found


@pytest.mark.parametrize("permission", ["allow", "block"])
def test_hermes_installing_lodash_4_17_20_in_block_mode_leaves_a_flag(answers, monkeypatch, tmp_path, permission):
    """The live round's own case (BB-371), through the Hermes hook and into the audit: Block mode, and "Packages with known
    vulnerabilities" at its default and on block. The lookup only flags, so the install goes ahead and the flag is there."""
    from plugins.blackbox import audit, ruleset
    from plugins.blackbox.guard import hooks
    from plugins.blackbox.kernel import config

    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    monkeypatch.setattr(config, "_blackbox_entry", lambda: {
        "mode": "block", "report": False, "agent_sandbox": {"permissions": [{"permission": "vulnerable-packages", "mode": permission}]}})
    monkeypatch.setattr(ruleset, "get", lambda cfg=None: ruleset.Ruleset())
    answers["answer"] = CAPTURED[0]["answer"]
    before = set(threading.enumerate())
    refused = hooks.on_pre_tool_call(tool_name="terminal", args={"command": "npm install lodash@4.17.20"}, session_id="s", tool_call_id="c")
    for lookup in set(threading.enumerate()) - before:
        if lookup.name == "blackbox-osv":
            lookup.join(timeout=20)
    flagged = [row for row in audit.read_findings(limit=20) if row.get("identifier") == "dep:npm:lodash@4.17.20"]
    assert refused is None
    assert [row["severity"] for row in flagged] == ["high"], audit.read_findings(limit=20)
