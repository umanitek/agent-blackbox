"""The Network Shield page reads and changes through the engine's v1 API, whole (engine SDK: the page move; one page,
one API). Drawn in Node (``files_page_render.mjs``) against the REAL v1 answers of the dashboard app, with Network
Shield's own data faked (``_v1_network``). Contracts:

* every live read the page asks is a v1 route; it never asks Network Shield's own page endpoints;
* what it draws comes from the v1 records: the traffic table, the keys with their buttons, the sessions, the lists, the
  blocked addresses and failed logins, the freeze;
* each button sends its v1 change with the body the SDK sends: Freeze this machine (the owner's, at the trusted
  level), Unfreeze, Approve, Unblock.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from _v1_app import as_plain_program
from _v1_network import FREEZE, SSH_VIEW, network_v1

REPO = Path(__file__).resolve().parents[2]
PAGE = REPO / "plugins" / "blackbox" / "shields" / "network" / "page" / "network.html"
RENDER = Path(__file__).with_name("files_page_render.mjs")
NODE = shutil.which("node")
BASE = "/api/v1/shields/network-shield"
READS = ("/system", "/traffic", "/ssh", "/lists", "/remote")
HOSTS = ["system", "rates", "connections", "ssh-freeze", "ssh-keys", "ssh-sessions", "ssh-events", "lists",
         "remote-status", "remote-blocked", "remote-failed"]
OLD_API = "/api/shields/network-shield/api/"

pytestmark = pytest.mark.skipif(NODE is None, reason="node draws the page")


def _answers(v1) -> list:
    """The page's reads, each answered by the real v1 app (the owner's bearer, as the page derives it)."""
    as_plain_program(v1)
    headers = {"X-Blackbox-Token": v1.bearer}
    found = [[BASE + read, v1.client.get(BASE + read, headers=headers)] for read in READS]
    found.append([BASE, v1.client.get(BASE, headers=headers)])   # the shield's card: is it on
    for path, answer in found:
        assert answer.status_code == 200, (path, answer.text)
    answers = [[path, answer.json()] for path, answer in found]
    answers[-1][1] = {**answers[-1][1], "enabled": True}   # the shield switched on (the temp home has it off)
    return answers + [["content.json", {}], ["attacks.json", {}]]


def _render(tmp_path: Path, fixture: dict, env: dict | None = None) -> dict:
    path = tmp_path / "fixture.json"
    path.write_text(json.dumps({"hosts": HOSTS, **fixture}), encoding="utf-8")
    done = subprocess.run([NODE, str(RENDER), str(PAGE), str(path)], capture_output=True, text=True, timeout=60,
                          check=False, env={**os.environ, **(env or {})})
    assert done.returncode == 0, done.stderr[-2000:]
    drawn = json.loads(done.stdout)
    assert drawn["errors"] == [], drawn["errors"]
    return drawn


def _text(drawn: dict, host: str) -> str:
    return "\n".join(drawn["hosts"][host])


def test_the_page_reads_only_v1_and_draws_its_records(tmp_path, monkeypatch):
    v1 = network_v1(tmp_path, monkeypatch)
    drawn = _render(tmp_path, {"answers": _answers(v1)})
    live = [url for url in drawn["gets"] if url.split("?")[0] not in ("content.json", "attacks.json")]
    assert live and all(url.startswith("/api/v1/") for url in live), live
    assert not [url for url in drawn["gets"] if OLD_API in url]
    assert "CPU" in _text(drawn, "system") and "1 apps online" in _text(drawn, "rates")
    assert "node · Codex" in _text(drawn, "connections") and "198.51.100.7:443" in _text(drawn, "connections")
    assert "Listed in the verified threat graph" in _text(drawn, "connections")
    keys = _text(drawn, "ssh-keys")
    assert "me · laptop" in keys and "SHA256:k1" in keys and "button Approve" in keys and "not approved" in keys
    assert "In from 192.0.2.4 · me · publickey" in _text(drawn, "ssh-sessions")
    assert "A key logged in" in _text(drawn, "ssh-events")
    assert ("URLhaus — using the copy from 2026-12-20 (1200 names); the newest was not taken: "
            "it held 2000 names, fewer than 2500") in _text(drawn, "lists")
    assert "203.0.113.9 · failed logins" in _text(drawn, "remote-blocked")
    assert "203.0.113.9 · 6 failed · root" in _text(drawn, "remote-failed")
    assert "Auto-block is ON" in _text(drawn, "remote-status")
    assert "button Unfreeze" in _text(drawn, "ssh-freeze")   # frozen at the trusted level: the person can lift it


@pytest.mark.parametrize(("frozen", "host", "text", "path", "body"), [
    (False, "ssh-freeze", "Freeze this machine", "/freeze", {"reason": "", "auto_release_seconds": 0}),
    (True, "ssh-freeze", "Unfreeze", "/freeze/lift", {"by": "local"}),
    (True, "ssh-keys", "Approve", "/ssh/keys/approve", {"fingerprint": "SHA256:k1", "users": ["me"]}),
    (True, "remote-blocked", "Unblock", "/remote/unblock", {"ip": "203.0.113.9"}),
])
def test_each_button_sends_its_v1_change(tmp_path, monkeypatch, frozen, host, text, path, body):
    ssh = SSH_VIEW if frozen else {**SSH_VIEW, "freeze": {**FREEZE, "frozen": False}}
    v1 = network_v1(tmp_path, monkeypatch, reads={"ssh-access": ssh})
    drawn = _render(tmp_path, {"answers": _answers(v1), "clicks": [[host, text]]})
    assert drawn["posts"] == [[BASE + path, body]]
    assert not [url for url in drawn["gets"] if OLD_API in url]


def test_a_v1_client_that_did_not_load_is_loaded_again_on_the_next_read(tmp_path, monkeypatch):
    """Review FOLLOW: the page imported /v1-client.js once and kept the failed promise, so one failed load (the engine
    restarting) left the Network Shield page dead until a reload. The next poll now loads the client again."""
    v1 = network_v1(tmp_path, monkeypatch)
    drawn = _render(tmp_path, {"answers": _answers(v1), "run_intervals": True}, env={"BB_V1_CLIENT_FAILS": "1"})
    live = [url for url in drawn["gets"] if url.startswith(BASE)]
    assert any(url.split("?")[0] == BASE + "/system" for url in live), drawn["gets"]
