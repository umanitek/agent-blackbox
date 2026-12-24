"""v1 suggests a watch rule from a stored finding, owner only (engine SDK, the findings screen's move; DEC-324).

The findings dialog's "Watch this" link posted the whole finding row — its conversation included — to
``/api/protection/watch/suggest``, and read the answer wrongly, so the link never showed. v1 computes the suggestion
on the server from the finding it stored, by the occurrence's id. Contracts for
``GET /api/v1/findings/occurrences/{id}/watch``:
- a finding that names a host or a package answers ``suggested`` with its kind, value and a note naming the finding;
- a watch rule's own finding (the rule already exists) answers ``suggested: false``;
- an unknown occurrence is 404; an agent is refused.
"""

from __future__ import annotations

import os

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _met(identifier: str, title: str) -> str:
    audit = load_blackbox("audit")
    audit.record(event="pre_tool_call", detail={"session_id": "s1", "tool_name": "terminal"},
                 findings=[{"identifier": identifier, "category": "ioc", "severity": "high", "title": title}])
    return audit.read_findings(limit=1)[0]["occurrence"]


def _owner(v1, occurrence):
    as_plain_program(v1)
    return v1.client.get(f"/api/v1/findings/occurrences/{occurrence}/watch", headers={"X-Blackbox-Token": v1.bearer})


def test_a_finding_naming_a_host_suggests_watching_it(v1):
    answer = _owner(v1, _met("ioc:domain:evil.example", "a listed domain"))
    assert answer.status_code == 200, answer.text
    assert answer.json() == {"suggested": True, "kind": "host", "value": "evil.example",
                             "note": "from a finding: a listed domain"}


def test_a_finding_naming_a_package_suggests_watching_it(v1):
    body = _owner(v1, _met("dep:npm:left-pad@1.3.0", "a bad package")).json()
    assert body["suggested"] is True and body["kind"] == "package" and body["value"] == "npm:left-pad"


def test_a_watch_rules_own_finding_suggests_nothing(v1):
    category = load_blackbox("watch").CATEGORY
    body = _owner(v1, _met(f"{category}:host:evil.example", "watched host")).json()
    assert body == {"suggested": False, "kind": "", "value": "", "note": ""}


def test_an_unknown_occurrence_is_not_found_and_an_agent_is_refused(v1):
    assert _owner(v1, "0" * 32).status_code == 404
    occurrence = _met("ioc:domain:evil.example", "a listed domain")
    v1.caller["asker"] = v1.asker(pid=os.getpid(), program="/usr/bin/claude", signer="", agent="claude-code", read=True)
    assert v1.client.get(f"/api/v1/findings/occurrences/{occurrence}/watch").status_code == 403
