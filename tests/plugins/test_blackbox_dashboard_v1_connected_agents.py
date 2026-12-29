"""The agents screen's Connected agents strip through v1 (engine SDK M2; DEC-298).

The strip reads ``/api/agents`` (``dashboard/agents_routes.agents_payload``) and v1 had none of it. Contracts for ``GET /api/v1/agents/connected``:
- the owner reads one card per protected agent (kind, its folder and a label, whether it is active, how many findings
  it has, whether it is local, whether it is the Hermes home Blackbox runs in or the one the dashboard manages) —
  the same builder the dashboard's own route uses, so the two can not drift;
- no card carries the node's wallet address, the community report counts or the community's agents (decided:
  community work is parked, the address was only a tooltip);
- an agent is refused.
Red on d76b571015.

The strip itself (dashboard/static/index.html's ``poll`` and ``renderAgents``) reads these cards through the page's v1
client, run in Node by the page harness (tests/plugins/agent_views_render.mjs, ``index`` mode) from the real answer:
one card per agent with its name, its folder as the tooltip (never the wallet), "Connected" / "Protected profile",
"N connected agent(s)" counted from ``active``, cards sharing a name numbered in folder order whatever the row order,
active cards first, then the one the dashboard manages, the Hermes home Blackbox runs in named as such, and nothing
drawn while v1 can not be read. Nothing reads ``/api/agents`` any more.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, as_plain_program, build_v1

try:
    import hermes_yaml as yaml  # Hermes 0.21.7+
except ImportError:  # older Hermes
    import yaml

WALLET = "0x" + "ab" * 20


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """A fake home: the main Hermes home, protected, and the real v1 app with a node whose wallet is WALLET."""
    home = tmp_path / "home"
    main = home / ".hermes"
    (main / "profiles" / "work").mkdir(parents=True)
    (main / "config.yaml").write_text(yaml.safe_dump({"plugins": {"enabled": []}}), encoding="utf-8")
    monkeypatch.setattr("pathlib.Path.home", lambda: home)
    monkeypatch.setenv("HERMES_HOME", str(main))
    monkeypatch.delenv("BLACKBOX_AUTO_ATTACH", raising=False)
    dkg = load_blackbox("kernel.dkg_client")
    monkeypatch.setattr(dkg.DkgClient, "agent_identity", lambda self: {"agentAddress": WALLET})
    monkeypatch.setattr(dkg.DkgClient, "reachable", lambda self, timeout=None: True)
    v1 = build_v1(tmp_path, monkeypatch)
    load_blackbox("attach").attach_hermes(main)
    return v1, main


def test_the_owner_reads_a_card_per_protected_agent_and_never_the_wallet(machine):
    v1, main = machine
    as_plain_program(v1)
    answer = v1.client.get("/api/v1/agents/connected", headers={"X-Blackbox-Token": v1.bearer})
    assert answer.status_code == 200, answer.text
    cards = answer.json()["items"]
    card = next(card for card in cards if card["folder"] == str(main))
    assert (card["kind"], card["label"], card["local"]) == ("hermes", main.name, True)
    assert isinstance(card["active"], bool) and isinstance(card["findings"], int)
    for name in ("blackbox_host", "dashboard_managed"):
        assert isinstance(card[name], bool)
    assert WALLET not in answer.text and "address" not in card and "reports" not in card


def test_an_agent_is_refused_the_strip(machine):
    v1, _main = machine
    as_agent(v1)
    assert v1.client.get("/api/v1/agents/connected").status_code == 403


STATIC = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "dashboard" / "static"
RENDER = Path(__file__).with_name("agent_views_render.mjs")
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node runs the page's own code")
#: The page's functions poll() and the strip are made of (index.html); the rest of the poll is stood in for.
STRIP_BLOCKS = ["function $(", "function esc(", "function num(", "function asList(", "function getJSON(", "function fwLabel(",
                "var attachTargets", "var attachWaiting", "function renderAgents(", "function v1(",
                "function poll("]
STRIP_PRELUDE = "\n".join([
    "function fwIcon() { return ''; }", "function fwColor() { return ''; }",
    *(f"function {name}() {{ return Promise.resolve(); }}" for name in (
        "loadAudit", "loadCommunityStatements", "loadHealth", "loadSyncMeter", "loadCommunityStats", "loadAskBanner", "loadFindings",
        "loadGraphTier", "searchGraphTier")),
    "function renderGraphStatus() {}", "function renderGraphTab() {}",
    "function setBanner(down) { document.getElementById('conn-banner').textContent = down ? 'down' : 'up'; }",
    "var graphSearchQuery = {}, graphSearchCache = {}, graphSearchInFlight = {}, localCache = null, connOk = false;"])


def _strip(tmp_path, answers):
    """The strip and its note after one poll() of index.html, answered by *answers* ([[path prefix, JSON], ...])."""
    fixture = tmp_path / "strip.json"
    fixture.write_text(json.dumps({
        "scripts": [], "answers": answers, "index": {"file": str(STATIC / "index.html"), "blocks": STRIP_BLOCKS, "prelude": STRIP_PRELUDE},
        "elements": [["div", "agents-strip"], ["span", "agents-note"], ["div", "conn-banner"]], "run": ["poll()"],
        "show": ["agents-strip", "agents-note", "conn-banner"]}), encoding="utf-8")
    result = subprocess.run([NODE, str(RENDER), str(fixture)], capture_output=True, text=True, timeout=60, check=False)
    assert result.returncode == 0, result.stderr[-2000:]
    drawn = json.loads(result.stdout)
    assert drawn["errors"] == [], drawn["errors"]
    assert "/api/agents" not in drawn["fetched"], drawn["fetched"]   # the old route: never read by the page any more
    return drawn


def _cards(v1):
    as_plain_program(v1)
    answer = v1.client.get("/api/v1/agents/connected", headers={"X-Blackbox-Token": v1.bearer})
    assert answer.status_code == 200, answer.text
    return answer.json()


def _titles(strip):
    """Each card's (slug, tooltip) in the order drawn."""
    return re.findall(r'<div class="agent-addr" title="([^"]*)">([^<]*)</div>', strip)


@needs_node
def test_the_strip_draws_each_v1_card_with_its_folder_and_never_the_wallet(machine, tmp_path):
    v1, main = machine
    cards = _cards(v1)
    drawn = _strip(tmp_path, [["/api/v1/agents/connected", cards]])
    assert "/api/v1/agents/connected" in drawn["fetched"], drawn["fetched"]
    strip = drawn["shown"]["agents-strip"]["text"]
    card = next(card for card in cards["items"] if card["folder"] == str(main))
    assert WALLET not in strip and "report" not in strip
    assert (str(main) if not card["blackbox_host"] and not card["dashboard_managed"] else "Hermes agent hosting Agent Blackbox",
            "blackbox" if card["dashboard_managed"] else main.name) in _titles(strip)
    assert ("Connected" if card["active"] else "Protected profile") in strip
    active = sum(1 for each in cards["items"] if each["active"])
    assert drawn["shown"]["agents-note"]["text"] == (f"{active} connected agent" + ("" if active == 1 else "s") if active else "")


@needs_node
def test_cards_sharing_a_name_are_numbered_by_folder_whatever_the_row_order(machine, tmp_path):
    """Two cards whose folders have the same name (the real card, and the same card in a second folder of that name),
    one of them active: numbered in folder order both ways round, the active one first, the note counting it."""
    v1, main = machine
    card = next(card for card in _cards(v1)["items"] if card["folder"] == str(main))
    card = {**card, "blackbox_host": False, "dashboard_managed": False, "active": False}
    other = {**card, "folder": str(main.parent / "elsewhere" / main.name), "active": True}
    shown = []
    for items in ([card, other], [other, card]):
        drawn = _strip(tmp_path, [["/api/v1/agents/connected", {"items": items, "next_cursor": None}]])
        shown.append(_titles(drawn["shown"]["agents-strip"]["text"]))
        assert drawn["shown"]["agents-note"]["text"] == "1 connected agent"
    numbered = sorted([card["folder"], other["folder"]])
    expected = [(other["folder"], f"{main.name}-{numbered.index(other['folder']) + 1}"),
                (card["folder"], f"{main.name}-{numbered.index(card['folder']) + 1}")]
    assert shown == [expected, expected]


@needs_node
def test_the_strip_draws_nothing_while_v1_can_not_be_read(tmp_path):
    drawn = _strip(tmp_path, [])   # no answer: v1's 404 — renderAgents is not called, as for a failed read of the old route
    assert "/api/v1/agents/connected" in drawn["fetched"]
    assert drawn["shown"]["agents-strip"]["text"] == "" and drawn["shown"]["agents-note"]["text"] == ""


@needs_node
def test_active_cards_lead_then_the_managed_one_and_the_blackbox_host_is_named_as_such(machine, tmp_path):
    """The real card three ways: as the Hermes home Blackbox runs in, as the one the dashboard manages, and active."""
    v1, main = machine
    card = next(card for card in _cards(v1)["items"] if card["folder"] == str(main))
    plain = {**card, "blackbox_host": False, "dashboard_managed": False, "active": False}
    host = {**plain, "folder": str(main.parent / "host"), "label": "host", "blackbox_host": True}
    managed = {**plain, "folder": str(main.parent / "managed"), "label": "managed", "dashboard_managed": True}
    active = {**plain, "folder": str(main.parent / "busy"), "label": "busy", "active": True}
    drawn = _strip(tmp_path, [["/api/v1/agents/connected", {"items": [plain, host, managed, active], "next_cursor": None}]])
    strip = drawn["shown"]["agents-strip"]["text"]
    assert [slug for _tip, slug in _titles(strip)] == ["busy", "blackbox", main.name, "host"]
    assert _titles(strip)[3] == ("Hermes agent hosting Agent Blackbox", "host") and strip.count("Blackbox Hermes Agent") == 2
