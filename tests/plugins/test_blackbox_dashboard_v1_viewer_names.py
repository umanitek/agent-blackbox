"""The read-only view reads no word the person chose: only Blackbox's own closed words and the catalogues' names (BB-137,
DEC-332; the security lead's rulings on the field review, AU1).

Contracts, each proven by a planted marker that no viewer answer may carry while a catalogue word in the same answer
stays:
- an agent instance's end reason and what it waits for are read only when they are one of the words Blackbox's own
  code writes (``agent_hooks.tracking.OWN_END_REASONS``, ``agent_hooks.tracking.WAITING_FOR``); an agent's own word
  (its hook's ``reason``) reads empty;
- a sub-agent's type (a built-in one, or an agent the person defined) reads empty: no catalogue of types exists;
- a public list's id and name are read only for the lists Network Shield ships (``shields.front.BUILT_IN_LISTS``); a
  list added beside them reads an opaque id and "A list you added";
- an agent's id and name are read only when the agent catalogue (``kernel.agent_hosts``, the attach kinds) names them:
  a custom agent (``custom:<name>``) reads an opaque id and "a custom agent" — on findings, agents, unprotected runs,
  connected cards, the coverage bar, shield events (the "Agent" fact, the session);
- a tool's name is read only when the privacy-safe report vocabulary names it a host tool
  (``community.canonical_tool``); an MCP tool reads "an MCP tool", any other tool empty.
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1

MARK = "marker-viewer-chosen"
OPAQUE = re.compile(r"local:[0-9a-f]{16}")
LISTS_FOLDER = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "shields" / "network" / "lists"


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _viewer_get(v1, path):
    as_plain_program(v1)
    answer = v1.client.get(path, headers={"X-Blackbox-Token": load_blackbox("engine").viewer_token(v1.token)})
    assert answer.status_code == 200, (path, answer.text[:300])
    return answer


# -- ruling 1: an instance's end reason and type --------------------------------------------------------------------

def test_an_instances_end_reason_is_read_only_as_blackboxs_own_word_and_its_type_never(v1):
    instances, model = load_blackbox("agent_hooks.instances"), load_blackbox("agent_hooks.instances.model")
    now = time.time()
    for key, why, kind in (("a", f"{MARK}-why", "session"), ("b", "process-exit", "session")):
        instances.store.put(model.Instance(key="claude-code:" + key * 16, agent="claude-code", kind=kind, started=now,
                                           last=now, ended=now, end_reason=why, type=f"{MARK}-type"), flush=True)
    answer = _viewer_get(v1, "/api/v1/agents/instances?state=ended")
    assert MARK not in answer.text
    reasons = sorted(item["end_reason"] for item in answer.json()["items"])
    assert reasons == ["", "process-exit"]   # Blackbox's own word stays


def test_the_closed_words_are_the_ones_the_tracker_writes():
    """The view's lists are the tracker's own: every end it writes itself is one of them, and an agent's word is not."""
    tracking = load_blackbox("agent_hooks").tracking
    assert {"finished", "ended", "session-ended", "process-exit", "quiet"} == set(tracking.OWN_END_REASONS)
    assert "your next message" in tracking.WAITING_FOR.values()


# -- ruling 2: a public list outside the shipped catalogue ------------------------------------------------------------

def test_the_built_in_lists_are_the_folders_network_shield_ships():
    shipped = {entry.name for entry in LISTS_FOLDER.iterdir() if entry.is_dir() and (entry / "list.json").exists()}
    assert set(load_blackbox("shields.front").BUILT_IN_LISTS) == shipped


def test_a_list_added_beside_the_shipped_ones_reaches_the_view_as_an_opaque_id_and_plain_words(v1, monkeypatch):
    shipped = json.loads((LISTS_FOLDER / "hagezi-multi" / "list.json").read_text(encoding="utf-8"))
    monkeypatch.setattr(load_blackbox("shields").front, "network_read", lambda name: [
        {"id": "hagezi-multi", "name": shipped["name"], "names": 4}, {"id": f"{MARK}-list", "name": f"{MARK} list"}])
    answer = _viewer_get(v1, "/api/v1/shields/network-shield/lists")
    assert MARK not in answer.text
    built_in, added = answer.json()["items"]
    assert (built_in["id"], built_in["name"]) == ("hagezi-multi", shipped["name"])
    assert OPAQUE.fullmatch(added["id"]) and added["name"] == "A list you added"


# -- ruling 3 (AU1): custom agents and MCP tools ----------------------------------------------------------------------

def test_a_findings_custom_agent_and_mcp_tool_reach_the_view_generic_and_a_catalogue_ones_stay(v1):
    audit = load_blackbox("audit")
    audit.record(event="pre_tool_call", detail={"session_id": "s1", "tool_name": f"mcp__{MARK}__fetch"},
                 findings=[{"identifier": "ioc:domain:evil.example", "category": "ioc", "severity": "high",
                            "title": "a listed domain", "framework": f"custom:{MARK}", "source": "public",
                            "confirmed": True}])
    audit.record(event="pre_tool_call", detail={"session_id": "s2", "tool_name": "Bash"},
                 findings=[{"identifier": "ioc:domain:evil2.example", "category": "ioc", "severity": "high",
                            "title": "a listed domain", "framework": "claude-code", "source": "public",
                            "confirmed": True}])
    answer = _viewer_get(v1, "/api/v1/findings")
    assert MARK not in answer.text
    by_id = {item["id"]: item for item in answer.json()["items"]}
    custom, catalogue = by_id["ioc:domain:evil.example"], by_id["ioc:domain:evil2.example"]
    assert OPAQUE.fullmatch(custom["agent"]) and custom["tool"] == "an MCP tool"
    assert (catalogue["agent"], catalogue["tool"]) == ("claude-code", "Bash")


def test_a_custom_agent_reaches_the_agents_list_as_an_opaque_id_and_a_generic_name(v1, monkeypatch):
    monkeypatch.setattr(load_blackbox("engine.custom_agents"), "bound", lambda: {MARK: {}})
    answer = _viewer_get(v1, "/api/v1/agents")
    assert MARK not in answer.text
    custom, = [item for item in answer.json()["items"] if item["custom"]]
    assert OPAQUE.fullmatch(custom["id"]) and custom["name"] == "a custom agent"


def test_an_unprotected_custom_agent_run_reaches_the_view_generic(v1, monkeypatch):
    runs = [{"pid": 77, "agent": f"custom:{MARK}", "name": MARK, "started": 1.0},
            {"pid": 78, "agent": "claude-code", "name": "Claude Code", "started": 1.0}]
    monkeypatch.setattr(load_blackbox("agent_hooks").tracking, "live", lambda *_a, **_k: {"unprotected": runs})
    answer = _viewer_get(v1, "/api/v1/agents/unprotected")
    assert MARK not in answer.text
    custom, catalogue = answer.json()["items"]
    assert OPAQUE.fullmatch(custom["agent"]) and custom["name"] == "a custom agent"
    assert (catalogue["agent"], catalogue["name"]) == ("claude-code", "Claude Code")


def test_a_connected_card_and_the_coverage_bar_name_no_profile_or_agent_the_person_chose(v1, monkeypatch):
    rows = [{"framework": f"custom:{MARK}", "workspace_label": MARK}, {"framework": "hermes", "workspace_label": f"Hermes · {MARK}"},
            {"framework": "openclaw", "workspace_label": "OpenClaw"}]
    monkeypatch.setattr(load_blackbox("dashboard.agents_routes"), "agents_payload", lambda _sources: {"agents": rows})
    v1.app.state.agent_sources = getattr(v1.app.state, "agent_sources", None) or SimpleNamespace()
    connected = _viewer_get(v1, "/api/v1/agents/connected")
    assert MARK not in connected.text
    assert [(card["kind"] if not OPAQUE.fullmatch(card["kind"]) else "opaque", card["label"])
            for card in connected.json()["items"]] == [("opaque", "a custom agent"), ("hermes", "Hermes"),
                                                       ("openclaw", "OpenClaw")]
    row = {"kind": "hermes", "target": "", "label": f"Hermes · {MARK}", "seq": 1, "at": 1.0}
    monkeypatch.setattr(load_blackbox("attach"), "coverage",
                        lambda: {"auto_attach": True, "unprotected": [row], "recent": []})
    bar = _viewer_get(v1, "/api/v1/agents/attach-coverage")
    assert MARK not in bar.text and bar.json()["unprotected"][0]["label"] == "Hermes"


def test_a_shield_events_custom_agent_and_mcp_tools_reach_the_view_generic(v1, monkeypatch):
    contract = load_blackbox("shields.contract")
    session = contract.SessionSummary(id="", agent=f"custom:{MARK}", model="", start="", end="", status="", steps=1)
    step = contract.TimelineStep(type="tool", ts=1.0, tool=f"mcp__{MARK}__send", label="", result="")
    custom = contract.ShieldEvent(ts=2.0, identifier="x", title="t", severity="high", outcome="blocked",
                                  tool=f"mcp__{MARK}__send", command="", asked="", logo="", story="", session=session,
                                  facts=(contract.EventFact("Agent", f"custom:{MARK}", identity=True),), timeline=(step,))
    catalogue = contract.ShieldEvent(ts=1.0, identifier="y", title="t", severity="high", outcome="blocked", tool="Read",
                                     command="", asked="", logo="", story="", session=session,
                                     facts=(contract.EventFact("Agent", "claude-code", identity=True),))
    monkeypatch.setattr(load_blackbox("shields"), "events",
                        lambda shield_id: [custom, catalogue] if shield_id == "file-shield" else [])
    answer = _viewer_get(v1, "/api/v1/shields/file-shield/events")
    assert MARK not in answer.text
    first, second = answer.json()["items"]
    assert first["tool"] == "an MCP tool" and first["timeline"][0]["tool"] == "an MCP tool"
    assert {"label": "Agent", "value": "a custom agent", "mono": False} in first["facts"]
    assert OPAQUE.fullmatch(first["session"]["agent"])
    assert second["tool"] == "Read" and {"label": "Agent", "value": "claude-code", "mono": False} in second["facts"]


def test_a_custom_agents_opaque_id_is_the_same_in_every_record_of_one_answer(v1, monkeypatch):
    """Ids stay consistent: one custom agent reads one opaque id wherever the view names it."""
    runs = [{"pid": pid, "agent": f"custom:{MARK}", "name": MARK, "started": 1.0} for pid in (77, 78)]
    monkeypatch.setattr(load_blackbox("agent_hooks").tracking, "live", lambda *_a, **_k: {"unprotected": runs})
    items = _viewer_get(v1, "/api/v1/agents/unprotected").json()["items"]
    assert len({item["agent"] for item in items}) == 1



def test_an_agent_the_shield_could_not_name_keeps_blackboxs_own_words(v1, monkeypatch):
    """Review of the AU1 change: the shields' own word for an agent they could not name ("An AI agent") is Blackbox's,
    not a name the person chose: it stays as it is, beside a custom agent's generic label."""
    contract = load_blackbox("shields.contract")
    unknown = load_blackbox("kernel.agent_hosts").UNKNOWN_AGENT
    none = contract.SessionSummary(id="", agent="", model="", start="", end="", status="", steps=0)
    event = contract.ShieldEvent(ts=1.0, identifier="files:file-hit", title="t", severity="high", outcome="blocked",
                                 tool="", command="", asked="", logo="", story="", session=none,
                                 facts=(contract.EventFact("Agent", unknown, identity=True),))
    monkeypatch.setattr(load_blackbox("shields"), "events", lambda shield_id: [event] if shield_id == "file-shield" else [])
    as_plain_program(v1)
    headers = {"X-Blackbox-Token": load_blackbox("engine").viewer_token(v1.token)}
    item, = v1.client.get("/api/v1/shields/file-shield/events", headers=headers).json()["items"]
    assert {"label": "Agent", "value": unknown, "mono": False} in item["facts"]
