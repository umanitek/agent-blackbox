"""The dashboard's Settings let the person read and change the conversation-text switch (DEC-290, DEC-299): it is off by
default, and until now only a program could turn it on through v1.

The control is ``static/conversation_text.js`` (``/conversation-text.js``), mounted in the Settings window's Agents
group. It reads and writes the ONE switch through the page's v1 client (``settings.get`` / ``settings.update
{conversation_text}``; no second implementation). Contracts:

* it shows the three values with the one in force selected, and while "on" lasts, until when;
* choosing a value sends exactly ``settings.update({conversation_text: value})``; a step up is held by the engine and
  confirmed in the page's approvals dialog, and one still held afterwards is said, not shown as done;
* the read-only (guest) view never sees or changes it: the script is not served to it, and a refused read leaves the
  control hidden and unwired.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from _blackbox_loader import load_blackbox

STATIC = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "dashboard" / "static"
MODULE = STATIC / "conversation_text.js"


def _node() -> str:
    node = shutil.which("node")
    if node is None:
        if os.environ.get("CI"):
            pytest.fail("node is not installed in CI: the Settings control can not be run")
        pytest.skip("node not installed (CI fails here instead)")
    return node


def _run(script: str) -> object:
    done = subprocess.run([_node(), "--input-type=module", "-e",
                           f"const m = await import({json.dumps(MODULE.as_uri())});\n" + script],
                          capture_output=True, text=True, timeout=60, check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout)


def test_it_shows_the_three_values_with_the_one_in_force_selected_and_how_long_on_lasts():
    drawn = _run("""
      const off = m.render({ conversation_text: "off", conversation_text_until: null });
      const on = m.render({ conversation_text: "on", conversation_text_until: 1798070400 });
      console.log(JSON.stringify({ off, on }));""")
    for value in ("off", "this-dashboard", "on"):
        assert f'value="{value}"' in drawn["off"]
    assert 'value="off" selected' in drawn["off"] and 'value="on" selected' in drawn["on"]
    assert "until" in drawn["on"].lower() and "until" not in drawn["off"].lower()


def test_choosing_a_value_sends_the_one_v1_change_and_a_change_still_held_is_said():
    told = _run("""
      const sent = [];
      const api = (applied) => ({ settings: { update: async (change) => { sent.push(change); return { applied }; } } });
      const done = await m.change(api(true), "this-dashboard");
      const held = await m.change(api(false), "on");
      console.log(JSON.stringify({ sent, done, held }));""")
    assert told["sent"] == [{"conversation_text": "this-dashboard"}, {"conversation_text": "on"}]
    assert told["done"]["applied"] is True and told["held"]["applied"] is False
    assert "approval" in told["held"]["words"].lower()


def test_a_refused_read_leaves_the_control_hidden_and_unwired():
    told = _run("""
      const host = { hidden: true, innerHTML: "", querySelector: () => { throw new Error("wired"); } };
      const refused = Object.assign(new Error("read-only view"), { code: "read_only_view" });
      await m.mount(host, { settings: { get: async () => { throw refused; } } });
      console.log(JSON.stringify({ hidden: host.hidden, drawn: host.innerHTML }));""")
    assert told == {"hidden": True, "drawn": ""}


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    from _v1_app import build_v1
    return build_v1(tmp_path, monkeypatch)


def test_the_script_is_served_to_the_page_and_never_to_the_guest_view(v1):
    from _v1_app import as_plain_program
    page = v1.client.get("/conversation-text.js")   # as the page's import() asks: no token header
    assert page.status_code == 200 and "javascript" in page.headers["content-type"]
    as_plain_program(v1)
    guest = {"X-Blackbox-Token": load_blackbox("engine").viewer_token(v1.token)}
    assert v1.client.get("/conversation-text.js", headers=guest).status_code in (401, 403)
    assert v1.client.post("/api/v1/settings", json={"conversation_text": "on"}, headers=guest).status_code == 403


def test_the_settings_window_mounts_the_control():
    page = load_blackbox("dashboard.server").create_app()
    from fastapi.testclient import TestClient
    client = TestClient(page, base_url="http://127.0.0.1:9700")   # never `with`: no start-up loops
    html = client.get("/").text
    assert 'id="set-conversation-text"' in html and "/conversation-text.js" in html
