"""A waiting ask shows on the dashboard's main page too (BB-LINUX-PENDING-4527cf; product decision 2026-12-24).

The asks card lives on the Security page, which the person may never open: an agent's ask waited unseen on the main
page, the Threats list, Protection and File Shield's page. The main page now shows a small banner while one waits —
"An AI agent asks for your answer", with the count when several do — linking to the Security page's ask card, and
gone once answered. It carries no words of the agent's (its claim, its project, its name).

The banner is index.html's own code (``askBannerText`` / ``loadAskBanner``), run in Node by the page harness
(tests/plugins/agent_views_render.mjs, ``index`` mode) against the engine's real v1 ask rows.
"""

from __future__ import annotations

import dataclasses
import json
import shutil
import subprocess
from pathlib import Path

import pytest

STATIC = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "dashboard" / "static"
RENDER = Path(__file__).with_name("agent_views_render.mjs")
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node runs the page's own code")
BLOCKS = ["function $(", "function esc(", "function v1(", "function askBannerText(", "function loadAskBanner("]


def _ask(request_id: str) -> dict:
    """One open ask as the engine's v1 asks route answers it, from File Shield's own request row."""
    from plugins.blackbox.engine import asks as engine_asks
    from plugins.blackbox.shields import front
    from plugins.blackbox.shields.files.sandbox.permissions import answers, model
    asked = model.PermissionRequest(id=request_id, permission="docker", agent="codex", instance="codex:1",
                                    project="/Users/me/shop", what="build the image", digest="d", pid=4242, created=5.0)
    return dataclasses.asdict(engine_asks._ask(front.OpenAsk.of(answers.row(asked))))


def _banner(tmp_path, answers) -> str:
    fixture = tmp_path / "banner.json"
    fixture.write_text(json.dumps({
        "scripts": [], "answers": answers, "index": {"file": str(STATIC / "index.html"), "blocks": BLOCKS, "prelude": ""},
        "elements": [["div", "ask-banner"]], "run": ["loadAskBanner()"], "show": ["ask-banner"]}), encoding="utf-8")
    result = subprocess.run([NODE, str(RENDER), str(fixture)], capture_output=True, text=True, timeout=60, check=False)
    assert result.returncode == 0, result.stderr[-2000:]
    drawn = json.loads(result.stdout)
    assert drawn["errors"] == [] and drawn["missing"] == [], (drawn["errors"], drawn["missing"])
    return drawn["shown"]["ask-banner"]["text"]


@needs_node
def test_a_waiting_ask_shows_a_banner_to_the_security_pages_card_with_no_words_of_the_agents(tmp_path):
    shown = _banner(tmp_path, [["/api/v1/asks", {"items": [_ask("r-1")], "next_cursor": None}]])
    assert "An AI agent asks for your answer" in shown and "/security#sec-asks" in shown
    assert "build the image" not in shown and "shop" not in shown and "Codex" not in shown and "codex" not in shown


@needs_node
def test_several_waiting_asks_are_counted(tmp_path):
    shown = _banner(tmp_path, [["/api/v1/asks", {"items": [_ask("r-1"), _ask("r-2"), _ask("r-3")], "next_cursor": None}]])
    assert "AI agents ask for your answer (3)" in shown


@needs_node
def test_no_banner_when_none_waits_or_the_asks_can_not_be_read(tmp_path):
    assert _banner(tmp_path, [["/api/v1/asks", {"items": [], "next_cursor": None}]]).strip() == ""
    assert _banner(tmp_path, []).strip() == ""   # the read fails (404): nothing claimed either way
