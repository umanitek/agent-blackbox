"""A v1 finding says where its rule came from in the detector's own word, and which agent inside its host met it
(engine SDK, the findings screen's move; DEC-324).

The findings table badges a finding by its rule's source (verified graph, community, built-in candidate, the person's
own rule, the AI reviewer, the secret checks) and names an OpenClaw row "OpenClaw / <its agent>". v1's ``tier`` folds
the built-in sources into "local" (DEC-315) and ``agent`` is the host, so both were lost. Contracts:
- ``source`` is the detector's word: public, community, heuristic, custom, llm, secret, engine or helper; a row that
  names none is "public" when confirmed, else "heuristic" (as the audit log writes it); a word this build does not
  name is a local check added later, read as "engine" with the tier "local" (DEC-315); the tier always comes from it;
- ``host_agent`` is the agent inside its host that met it (an OpenClaw agent's name), "" when the row names none;
- both reach the owner through ``GET /api/v1/findings``.
"""

from __future__ import annotations

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _finding(**row):
    engine, audit = load_blackbox("engine.verdicts"), load_blackbox("audit")
    return engine.to_finding(audit.FindingRow.of({"identifier": "urn:x", "category": "ioc", **row}))


@pytest.mark.parametrize("source, tier", [("public", "verified"), ("community", "community"), ("heuristic", "heuristic"),
                                          ("custom", "custom"), ("llm", "local"), ("secret", "local"), ("engine", "local"),
                                          ("helper", "local")])
def test_the_source_is_the_detectors_own_word_beside_its_tier(source, tier):
    finding = _finding(source=source)
    assert finding.source == source and finding.tier == tier


def test_a_row_without_a_source_is_a_candidate_and_an_unnamed_one_a_local_check():
    assert (_finding().source, _finding().tier) == ("heuristic", "heuristic")
    unnamed = _finding(source="something-new")   # a local check added later: never a community match (DEC-315)
    assert (unnamed.source, unnamed.tier) == ("engine", "local")


def test_the_agent_inside_its_host_is_named_and_reaches_the_owner(v1):
    assert _finding(framework="openclaw", agent="research").host_agent == "research"
    assert _finding(framework="hermes").host_agent == ""
    audit = load_blackbox("audit")
    audit.record(event="pre_tool_call", detail={"session_id": "s1", "tool_name": "web_fetch", "agent": "research"},
                 findings=[{"identifier": "urn:ioc:evil.example", "category": "ioc", "severity": "high", "source": "secret",
                            "title": "a listed domain", "framework": "openclaw"}])
    as_plain_program(v1)
    item, = v1.client.get("/api/v1/findings", headers={"X-Blackbox-Token": v1.bearer}).json()["items"]
    assert item["source"] == "secret" and item["tier"] == "local"
    assert item["agent"] == "openclaw" and item["host_agent"] == "research"


# Review of 4a607a93bc: host_agent went out raw, an agent could learn which detector caught it, and the tier was
# read from the row's source by a second rule.

def test_the_agent_inside_its_host_is_sanitised_like_every_text_field():
    token = "ghp_" + "Ab1" * 12
    found = _finding(framework="openclaw", agent=f"res\x1b[31mearch {token} " + "x" * 300)
    assert "\x1b" not in found.host_agent and token not in found.host_agent and len(found.host_agent) <= 140


def test_an_agent_sees_the_tier_but_never_which_detector_caught_it():
    engine = load_blackbox("engine.verdicts")
    seen = engine.agent_view(_finding(source="llm"))
    assert seen.source == "" and seen.tier == "local"


def test_a_confirmed_row_naming_no_source_is_public_and_verified_at_once():
    found = _finding(confirmed=True)
    assert (found.source, found.tier) == ("public", "verified")
