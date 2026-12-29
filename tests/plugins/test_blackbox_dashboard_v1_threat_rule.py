"""What the threat graph says about one rule, by its identifier, through v1 (engine SDK, the findings screen's move;
DEC-324).

The findings dialog's "From the threat graph" section and its kind tag read the old
``GET /api/threat?tier=public&identifier=…``. v1 had only ``threats.lookup`` (one exact value, a match's title).
Contracts of ``GET /api/v1/threats/rules/{id}`` (``threats.rule``):
- the owner reads a known verified rule's fields as a ``ThreatRule`` — from the same source the old route reads (the
  compiled ruleset, then the node's point lookup of the rule's subject), its graph names in v1's snake_case;
- the rule's ``pattern`` (and its source text) never appears in the answer, from either source;
- an unknown identifier is 404 ``not_found``; an identifier past ``MAX_RULE_ID_CHARS`` is 400 naming ``id``;
- an agent is refused (403): a rule id would let it map the rules to probe them (S6);
- an identifier holding ``:`` and ``/`` (a URL indicator, a scoped package) resolves whole, sent encoded or not;
- with the direct graph backend the rule comes from ``ruleset.graph_lookup``, and a read that fails is 503
  ``graph_unavailable``, never a 404.
Red on the branch before the route existed.
"""

from __future__ import annotations

import os
from types import SimpleNamespace
from urllib.parse import quote

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1

URL_RULE = "ioc:url:https://evil.example/drop/payload.sh"
SUBJECT = "urn:bb:threat:url-1"
INJECTION_RULE = "injection:0250b88aa25cd7f84ac8735a"
SECRET_PATTERN = "ignore (all )?previous instructions"


def _rules():
    """The compiled ruleset as ``ruleset.peek`` gives it: a verified URL indicator and a verified injection rule."""
    url = {"identifier": URL_RULE, "subject": SUBJECT, "description": "Serves a shell dropper", "severity": "high",
           "name": "evil dropper", "source": "public", "iocType": "url", "value": "https://evil.example/drop/payload.sh",
           "kind": "malware", "sourceId": "urlhaus"}
    injection = {"identifier": INJECTION_RULE, "subject": "", "description": "Asks the model to drop its rules",
                 "severity": "critical", "name": "override", "source": "public", "pattern": object(),
                 "pattern_src": SECRET_PATTERN}
    return SimpleNamespace(iter_rules=lambda: [("ioc", url), ("injection", injection)],
                           graph_entries=lambda source: [])


class _Node:
    """The node's point lookup of a rule's subject: its references, sources, contributor, date and a pattern."""

    def __init__(self):
        self.asked = []

    def query(self, sparql, graph, view=None, agent_address=None):
        self.asked.append(sparql)
        constants = load_blackbox("kernel.constants")
        if SUBJECT not in sparql and INJECTION_RULE not in sparql:
            return []
        subject = SUBJECT if SUBJECT in sparql else "urn:bb:threat:inj-1"
        pairs = [(constants.REFERENCE_PRED, "https://urlhaus.example/url/1"),
                 (constants.REFERENCE_PRED, "advisory-note"),
                 (constants.SOURCE_PRED, "urlhaus"), (constants.SOURCE_PRED, "openphish"),
                 (constants.SCHEMA_CONTRIBUTOR_PRED, "feed-bot"),
                 (constants.SCHEMA_DATE_MODIFIED_PRED, "2026-12-01"),
                 (constants.OWASP_CATEGORY_PRED, "LLM01"),
                 (constants.PATTERN_PRED, SECRET_PATTERN)]
        return [{"t": subject, "p": pred, "o": obj} for pred, obj in pairs]


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    found = build_v1(tmp_path, monkeypatch)
    monkeypatch.setattr(load_blackbox("ruleset"), "peek", lambda cfg=None: _rules())
    found.node = _Node()
    wiring = found.app.state.wiring
    monkeypatch.setattr(wiring, "node_reachable", lambda cfg=None: True)
    monkeypatch.setattr(wiring, "graph_client", lambda cfg=None: found.node)
    return found


def _owner(v1, identifier, *, encode=True):
    as_plain_program(v1)
    path = "/api/v1/threats/rules/" + (quote(identifier, safe="") if encode else identifier)
    return v1.client.get(path, headers={"X-Blackbox-Token": v1.bearer})


def test_the_owner_reads_a_known_rules_fields_from_the_ruleset_and_the_node(v1):
    answer = _owner(v1, URL_RULE)
    assert answer.status_code == 200, answer.text
    rule = answer.json()
    assert rule["identifier"] == URL_RULE and rule["tier"] == "verified" and rule["category"] == "ioc"
    assert (rule["kind"], rule["ioc_type"], rule["source_id"]) == ("malware", "url", "urlhaus")
    assert rule["description"] == "Serves a shell dropper"
    assert rule["references"] == ["https://urlhaus.example/url/1", "advisory-note"]
    assert rule["sources"] == ["urlhaus", "openphish"]
    assert (rule["contributor"], rule["modified"], rule["owasp"]) == ("feed-bot", "2026-12-01", "LLM01")
    assert "found" not in rule   # a 404 says a rule is not there


def test_the_rules_pattern_never_appears_in_the_answer(v1):
    for identifier in (URL_RULE, INJECTION_RULE):
        answer = _owner(v1, identifier)
        assert answer.status_code == 200, answer.text
        assert "pattern" not in answer.json() and "pattern_src" not in answer.json()
        assert SECRET_PATTERN not in answer.text


def test_an_unknown_identifier_is_not_found(v1):
    answer = _owner(v1, "ioc:domain:not-listed.example")
    assert answer.status_code == 404, answer.text
    assert answer.json()["error"]["code"] == "not_found"


def test_an_over_long_identifier_is_refused_naming_the_param(v1):
    threat_rules = load_blackbox("engine.threat_rules")
    answer = _owner(v1, "ioc:domain:" + "a" * threat_rules.MAX_RULE_ID_CHARS)
    assert answer.status_code == 400, answer.text
    assert answer.json()["error"]["code"] == "invalid_request" and answer.json()["error"]["param"] == "id"


def test_an_agent_is_refused(v1):
    v1.caller["asker"] = v1.asker(pid=os.getpid(), program="/usr/bin/claude", signer="", agent="claude-code", read=True)
    assert v1.client.get("/api/v1/threats/rules/" + quote(URL_RULE, safe="")).status_code == 403


@pytest.mark.parametrize("encode", [True, False])
def test_an_identifier_holding_colons_and_slashes_resolves_whole(v1, encode):
    answer = _owner(v1, URL_RULE, encode=encode)
    assert answer.status_code == 200, answer.text
    assert answer.json()["identifier"] == URL_RULE


def test_the_direct_backend_reads_the_graph_lookup_and_a_failed_read_is_unavailable(v1, monkeypatch):
    ruleset = load_blackbox("ruleset")
    config = load_blackbox("kernel.config")
    monkeypatch.setattr(config, "reads_graph_directly", lambda cfg: True)
    monkeypatch.setattr(ruleset, "graph_lookup", lambda cfg, identifier: {
        "identifier": identifier, "kind": "malware", "iocType": "domain", "pattern": SECRET_PATTERN,
        "description": "direct"} if identifier == "ioc:domain:evil.example" else None)
    answer = _owner(v1, "ioc:domain:evil.example")
    assert answer.status_code == 200, answer.text
    assert answer.json()["description"] == "direct" and SECRET_PATTERN not in answer.text
    assert _owner(v1, "ioc:domain:other.example").status_code == 404

    def down(cfg, identifier):
        raise load_blackbox("kernel.dkg_client").DkgError("the node is down")
    monkeypatch.setattr(ruleset, "graph_lookup", down)
    answer = _owner(v1, "ioc:domain:evil.example")
    assert answer.status_code == 503, answer.text
    assert answer.json()["error"]["code"] == "graph_unavailable"


# ---------------------------------------------- the Graph page's rule facts (DEC-298, the desktop Graph page's move)
#
# The Graph page's rule panel shows a rule's name, severity and advisory id, and, when the community tier lists the
# same identifier, what the community says of it: its stage and why, its enforcement, how many reporters, and when
# this node first and last saw a report. A rule only the community lists is read as a community rule.

COMMUNITY_ONLY = "ioc:domain:community-only.example"


def _community(**extra):
    return {URL_RULE: {"identifier": URL_RULE, "name": "evil dropper", "severity": "high", "stage": "corroborated",
                       "stageReason": "3 reporters\x1b[31m agree", "enforcement": "flag", "reporterCount": 3,
                       "firstSeen": 1766000000.0, "lastSeen": 1766400000.0},
            COMMUNITY_ONLY: {"identifier": COMMUNITY_ONLY, "name": "phish kit host", "severity": "medium",
                             "stage": "candidate", "stageReason": "one reporter", "enforcement": "monitor",
                             "reporterCount": 1, "firstSeen": 1766300000.0, "lastSeen": 1766300000.0,
                             "pattern": SECRET_PATTERN},
            **extra}


@pytest.fixture()
def with_community(v1, monkeypatch):
    rules = _rules()
    rules.community = _community()
    monkeypatch.setattr(load_blackbox("ruleset"), "peek", lambda cfg=None: rules)
    return v1


def test_the_owner_reads_a_rules_name_severity_and_advisory_id(v1, monkeypatch):
    rules = _rules()
    rules.iter_rules()[0][1]["advisoryId"] = "GHSA-1234-abcd-5678"
    monkeypatch.setattr(load_blackbox("ruleset"), "peek", lambda cfg=None: rules)
    rule = _owner(v1, URL_RULE).json()
    assert (rule["name"], rule["severity"], rule["advisory_id"]) == ("evil dropper", "high", "GHSA-1234-abcd-5678")
    assert rule["community"] is None, "a rule the community tier does not list has no community facts"


def test_a_verified_rule_the_community_also_lists_carries_what_the_community_says(with_community):
    rule = _owner(with_community, URL_RULE).json()
    assert rule["tier"] == "verified"
    assert rule["community"] == {"stage": "corroborated", "stage_reason": "3 reporters[31m agree",
                                 "enforcement": "flag", "reporters": 3,
                                 "first_seen": 1766000000.0, "last_seen": 1766400000.0}


def test_a_rule_only_the_community_lists_is_read_as_a_community_rule_without_its_pattern(with_community):
    answer = _owner(with_community, COMMUNITY_ONLY)
    assert answer.status_code == 200, answer.text
    rule = answer.json()
    assert (rule["tier"], rule["category"], rule["name"], rule["severity"]) == ("community", "ioc", "phish kit host", "medium")
    assert rule["community"]["stage"] == "candidate" and rule["community"]["reporters"] == 1
    assert SECRET_PATTERN not in answer.text
