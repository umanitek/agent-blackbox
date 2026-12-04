"""A held change says whether it is a privacy choice or a loosening of protection (FIX-0607, KI-550).

A companion app words its native dialog for the opt-in prompt-text recording as a privacy choice;
it could only tell by matching the start of the reason's wording, so a rewording in the core would
silently fall back to the protection dialog. A held change now carries ``kind``.
"""

from __future__ import annotations

import json

from plugins.blackbox import approvals, community

PROMPT_TEXT_ON = {"agent_activity": {"record_prompt_text": True, "history_days": 30}}
NOW = approvals.Current(settings={"mode": "block", "agent_activity": {"record_prompt_text": False}})


def _held(body: dict) -> dict:
    reasons = approvals.reasons("/api/settings", body, NOW)
    assert reasons, "the change is held"
    held = approvals.Approvals().hold("/api/settings", json.dumps(body).encode(), reasons)
    return json.loads(json.dumps(held.as_json()))          # what the companion app reads


def test_keeping_prompt_text_is_held_as_a_privacy_choice():
    assert _held(PROMPT_TEXT_ON)["kind"] == "privacy"


def test_a_loosening_alone_or_mixed_with_privacy_is_held_as_protection():
    assert _held({"mode": "audit"})["kind"] == "protection"
    assert _held({**PROMPT_TEXT_ON, "mode": "audit"})["kind"] == "protection"   # the stricter wording wins


def test_turning_community_sharing_on_is_held_as_a_privacy_choice(monkeypatch):
    monkeypatch.setitem(approvals.SECTION_JUDGES, community.consent.SHARING_KEY,
                        approvals.privacy(lambda value: ["Start sharing privacy-safe threat reports with the community graph"]
                                          if value is True else []))
    assert _held({community.consent.SHARING_KEY: True})["kind"] == "privacy"
