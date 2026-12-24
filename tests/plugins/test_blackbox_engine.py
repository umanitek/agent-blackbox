"""The Engine object: the one front the v1 handlers use over guard and audit (engine SDK design §6; P3).

Contracts:
- ``check`` hands the asking agent and folder to the guard (G5: the old verdict route dropped the agent,
  so a folder rule the person scoped to that agent never applied to OpenClaw);
- a guard verdict becomes a typed ``Verdict``: no finding is allow, "flag (local override)" is a flag
  marked overridden, a block keeps its message; a finding's "public" source is the tier "verified" and
  a severity the contract does not know is "info", never dropped;
- ``findings_recent`` maps the audit rows and, for an agent, returns only that agent's own rows, paged
  with a cursor, and names no rule (security review S6);
- the engine's proof is the one the client checks (the two sides can not drift);
- an engine failure is raised to the caller, never turned into an allow here (the caller's fail-open
  policy decides, design §4.8);
- every engine error carries its help page, and the engine's codes are both clients' codes.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from plugins.blackbox import audit, engine, guard
from plugins.blackbox.engine import models

SDK = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "sdk" / "python"
if str(SDK) not in sys.path:
    sys.path.insert(0, str(SDK))

from blackbox import proof as client_proof


def _verdict(decision="", findings=(), message=""):
    return {"findings": list(findings), "blocked": [], "decision": decision, "message": message, "notes": []}


def _finding(**overrides):
    row = {"identifier": "f-1", "category": "dependency", "severity": "high", "title": "a bad package",
           "tool_name": "bash", "matched": "x", "evidence": "secret-ish text", "confirmed": True,
           "candidate": False, "source": "public", "kind": "malware", "fields": {"pattern": "p"},
           "rule_subject": "urn:rule:1", "advice": "do not install it"}
    row.update(overrides)
    return row


@pytest.fixture()
def the_engine(tmp_path):
    return engine.Engine(home=tmp_path, port=9700)


def test_check_hands_the_agent_and_folder_to_the_guard(the_engine, monkeypatch):
    asked = {}

    def fake(tool_name="", args=None, cwd="", agent="", **_):
        asked.update(tool=tool_name, args=args, cwd=cwd, agent=agent)
        return _verdict()

    monkeypatch.setattr(guard, "tool_call_verdict", fake)
    the_engine.check(models.CheckRequest(tool="bash", args={"command": "ls"}, cwd="/work"), agent="openclaw")
    assert asked == {"tool": "bash", "args": {"command": "ls"}, "cwd": "/work", "agent": "openclaw"}


@pytest.mark.parametrize(("decision", "expected", "overridden"), [
    ("", "allow", False), ("flag", "flag", False), ("flag (local override)", "flag", True), ("block", "block", False),
])
def test_a_guard_verdict_becomes_a_typed_verdict(the_engine, monkeypatch, decision, expected, overridden):
    findings = [_finding()] if decision else []
    monkeypatch.setattr(guard, "tool_call_verdict",
                        lambda **_: _verdict(decision, findings, "stopped" if decision == "block" else ""))
    verdict = the_engine.check(models.CheckRequest(tool="bash"))
    assert (verdict.decision, verdict.overridden, verdict.checked) == (expected, overridden, True)
    assert verdict.message == ("stopped" if decision == "block" else "")


def test_a_decision_word_the_contract_does_not_know_is_a_block(the_engine, monkeypatch):
    """The security review (Low): an unknown decision word was read as "flag" and the call ran; it is a block."""
    monkeypatch.setattr(guard, "tool_call_verdict", lambda **_: _verdict("quarantine", [_finding()]))
    assert the_engine.check(models.CheckRequest(tool="bash")).decision == "block"


def test_a_finding_is_mapped_to_the_public_record(the_engine, monkeypatch):
    monkeypatch.setattr(guard, "tool_call_verdict", lambda **_: _verdict("flag", [_finding()]))
    (found,) = the_engine.check(models.CheckRequest(tool="bash"), owner_view=True).findings
    assert found == models.Finding(id="f-1", category="dependency", severity="high", title="a bad package",
                                   tier="verified", confirmed=True, tool="bash", kind="malware", rule="urn:rule:1",
                                   advice="do not install it", matched="x", evidence="secret-ish text",
                                   fields={"pattern": "p"}, source="public")


def test_the_findings_that_block_the_call_are_marked(the_engine, monkeypatch):
    verdict = {**_verdict("block", [_finding(), _finding(identifier="f-2")]), "blocked": ["f-2"]}
    monkeypatch.setattr(guard, "tool_call_verdict", lambda **_: verdict)
    found = the_engine.check(models.CheckRequest(tool="bash"), owner_view=True).findings
    assert [(each.id, each.blocking) for each in found] == [("f-1", False), ("f-2", True)]


def test_matched_evidence_and_extras_reach_a_client_only_redacted_and_capped(the_engine, monkeypatch):
    secret = "export OPENAI_API_KEY=sk-proj-SECRETVALUE1234567890"   # the fake key the redaction tests use
    row = _finding(evidence=secret + " " + "x" * 5000, matched=secret, fields={"cmd": secret, "nested": {"a": 1},
                                                                                **{f"k{n}": "v" for n in range(40)}})
    monkeypatch.setattr(guard, "tool_call_verdict", lambda **_: _verdict("flag", [row]))
    (found,) = the_engine.check(models.CheckRequest(tool="bash"), owner_view=True).findings
    shown = found.matched + found.evidence + "".join(found.fields.values())
    assert "SECRETVALUE" not in shown and "nested" not in found.fields
    assert found.evidence.endswith("[truncated]") and len(found.evidence) <= engine.verdicts.MAX_EVIDENCE + 32
    assert len(found.fields) <= 32


def test_an_audit_row_gives_its_time_agent_project_and_display_key():
    def to_finding(row):   # an audit row, read once as audit's typed record (engine SDK I1)
        return engine.verdicts.to_finding(audit.FindingRow.of(row))
    row = _finding(ts=1766361600, framework="codex", workspace="/work/app", display_key="k-1")
    found = to_finding(row)
    assert (found.at, found.agent, found.project, found.key) == (1766361600.0, "codex", "/work/app", "k-1")
    assert to_finding(_finding(ts="2025-12-22T00:00:00Z")).at == 1766361600.0
    assert to_finding(_finding(ts="not a time")).at is None and to_finding(_finding()).at is None


def test_an_unknown_severity_or_source_is_kept_not_dropped(the_engine, monkeypatch):
    monkeypatch.setattr(guard, "tool_call_verdict",
                        lambda **_: _verdict("flag", [_finding(severity="weird", source="mystery")]))
    (found,) = the_engine.check(models.CheckRequest(tool="bash"), owner_view=True).findings
    assert (found.severity, found.tier) == ("info", "local")   # an unnamed source is never a community match (BB-127)


def test_an_engine_failure_is_raised_never_allowed_here(the_engine, monkeypatch):
    def broken(**_):
        raise RuntimeError("guard is broken")

    monkeypatch.setattr(guard, "tool_call_verdict", broken)
    with pytest.raises(RuntimeError):
        the_engine.check(models.CheckRequest(tool="bash"))


def test_recent_findings_are_mapped_and_paged(the_engine, monkeypatch):
    rows = [_finding(identifier=f"f-{n}", framework="claude-code" if n % 2 else "codex") for n in range(5)]
    monkeypatch.setattr(audit, "read_findings", lambda limit=100, offset=0: rows[offset:offset + limit])
    first = the_engine.findings_recent(limit=2)
    assert [item.id for item in first.items] == ["f-0", "f-1"] and first.next_cursor == "2"
    second = the_engine.findings_recent(limit=2, cursor=first.next_cursor)
    assert [item.id for item in second.items] == ["f-2", "f-3"]


def test_an_agent_sees_only_its_own_findings(the_engine, monkeypatch):
    """Its own INSTANCE's rows (U1): not another agent type's, not another instance of its own type, nothing when its
    instance can not be told."""
    rows = [_finding(identifier=f"f-{n}", framework="claude-code" if n % 2 else "codex",
                     session_id="codex:mine" if n in (0, 4) else "codex:other") for n in range(6)]
    monkeypatch.setattr(audit, "read_findings", lambda limit=100, offset=0: rows[offset:offset + limit])
    page = the_engine.findings_recent(limit=10, agent="codex", instance="codex:mine")
    assert [item.id for item in page.items] == ["f-0", "f-4"] and page.next_cursor is None
    assert the_engine.findings_recent(limit=10, agent="codex").items == ()


def test_an_agents_view_names_no_rule(the_engine, monkeypatch):
    """Security review S6: rule ids would let an agent map which rules exist and probe around them."""
    rows = [_finding(identifier="f-0", framework="codex", session_id="codex:mine")]
    monkeypatch.setattr(audit, "read_findings", lambda limit=100, offset=0: rows[offset:offset + limit])
    assert the_engine.findings_recent(agent="codex", instance="codex:mine").items[0].rule == ""
    assert the_engine.findings_recent().items[0].rule == "urn:rule:1"


def test_the_engine_proof_is_the_one_the_client_checks():
    signed = engine.sign_proof("k", "nonce-1", 9700, "inst")
    assert client_proof.verify("k", "nonce-1", 9700, "inst", signed)
    assert not client_proof.verify("k", "nonce-1", 9701, "inst", signed)


def test_health_signs_a_nonce_only_when_asked_and_only_for_its_bound_port(the_engine):
    """J15: the engine signs the port it BOUND; a health call can not name another."""
    plain = the_engine.health(instance_id="inst", key="k")
    assert plain.proof is None and plain.home == str(the_engine.home) and plain.api == "v1"
    signed = the_engine.health(instance_id="inst", key="k", nonce="n")
    assert client_proof.verify("k", "n", 9700, "inst", signed.proof)
    assert not client_proof.verify("k", "n", 9701, "inst", signed.proof)
    with pytest.raises(TypeError):
        the_engine.health(port=9701, instance_id="inst", key="k", nonce="n")


def test_the_bearer_is_derived_and_the_same_on_both_sides():
    """The raw key never crosses the wire: the engine and the client derive the same bearer, and the proof
    key is another derivation (one key does not double as both)."""
    assert engine.bearer_token("k") == client_proof.bearer("k") != "k"
    assert engine.bearer_token("k") not in (engine.sign_proof("k", "n", 9700, "i"),)


def test_every_engine_error_carries_its_help_page():
    """The open-source review: the engine fills ``doc_url`` for every error; an unknown code is ``internal``."""
    for code in engine.errors.CODES:
        body = engine.errors.error_body(code, "words", request_id="r-1", base_url="http://127.0.0.1:9700/")
        assert body.doc_url == f"http://127.0.0.1:9700/docs/errors/{code}" and body.code == code
    assert engine.errors.error_body("made-up", "x", request_id="r", base_url="http://h").code == "internal"


def test_the_engine_codes_are_the_clients_codes():
    """One list of codes: the engine's, the Python client's table and the TypeScript client's table agree."""
    import json
    import shutil
    import subprocess
    from blackbox import errors as client_errors
    assert set(engine.errors.CODES) == set(client_errors.BY_CODE)
    node = shutil.which("node")
    if node is None:
        pytest.skip("node not installed")
    built = SDK.parent / "typescript" / "dist" / "errors.js"
    script = f"import {{ BY_CODE }} from {json.dumps(built.as_uri())}; console.log(JSON.stringify(Object.keys(BY_CODE)));"
    listed = subprocess.run([node, "--input-type=module", "-e", script], capture_output=True, text=True, timeout=60,
                            check=True).stdout
    assert set(json.loads(listed)) == set(engine.errors.CODES)


def test_every_typescript_client_error_links_a_help_page_the_engine_serves():
    """The TypeScript twin of the Python client's help links (the benchmark's gap): an error the client throws itself
    links its page on the engine it asked, else the default engine, and every code a client error carries has a page."""
    import json
    import shutil
    import subprocess
    node = shutil.which("node")
    if node is None:
        pytest.skip("node not installed")
    built = (SDK.parent / "typescript" / "dist" / "errors.js").as_uri()
    script = (f"import * as e from {json.dumps(built)};"
              "const codes = Object.values(e).filter((c) => typeof c === 'function' && c.prototype instanceof Error)"
              ".map((c) => c.defaultCode).filter(Boolean);"
              "console.log(JSON.stringify({codes, given: new e.EngineNotRunning('x', {baseUrl: 'http://127.0.0.1:1234'})"
              ".docUrl, fallback: new e.Blocked('x', {}).docUrl}));")
    told = json.loads(subprocess.run([node, "--input-type=module", "-e", script], capture_output=True, text=True,
                                     timeout=60, check=True).stdout)
    assert told["given"] == "http://127.0.0.1:1234/docs/errors/engine_not_running"
    assert told["fallback"] == "http://127.0.0.1:9700/docs/errors/blocked"
    assert set(told["codes"]) <= set(engine.errors.HELP_CODES), set(told["codes"]) - set(engine.errors.HELP_CODES)


def test_an_audit_row_gives_what_happened_and_never_the_persons_words():
    """Batch 1 of the findings screen's fields (DEC-298): rank, event, decision, where found, session, folder and
    after-install come from the row; the conversation snapshot (``context``) never reaches the record (DEC-290)."""
    row = _finding(display_rank=3, event="pre_tool", decision="block", found_in="in-tool-output", session_id="s-1",
                   folder="/work/app", after_install=True, context=[{"role": "user", "text": "my words"}])
    found = engine.verdicts.to_finding(audit.FindingRow.of(row))
    assert (found.rank, found.event, found.decision, found.found_in, found.session, found.folder, found.after_install) \
        == (3, "pre_tool", "block", "in-tool-output", "s-1", "/work/app", True)
    assert not hasattr(found, "context") and "my words" not in repr(found)
    assert engine.verdicts.to_finding(audit.FindingRow.of(_finding(display_rank=True))).rank == 0   # a bool is not a rank


def test_the_owners_findings_page_has_the_exact_total_an_agents_has_none(the_engine, monkeypatch):
    rows = [_finding(identifier=f"f-{n}", framework="codex") for n in range(3)]
    monkeypatch.setattr(audit, "read_findings", lambda limit=100, offset=0: rows[offset:offset + limit])
    monkeypatch.setattr(audit, "count_findings", lambda: 3)
    assert the_engine.findings_recent(limit=2).total == 3
    assert the_engine.findings_recent(limit=2, agent="codex").total is None
