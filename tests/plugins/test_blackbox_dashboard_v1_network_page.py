"""The Network Shield page reads and changes through the engine's v1 API, whole (engine SDK: the page move; one page,
one API). Drawn in Node (``files_page_render.mjs``) against the REAL v1 answers of the dashboard app, with Network
Shield's own data faked (``_v1_network``). Contracts:

* every live read the page asks is a v1 route; it never asks Network Shield's own page endpoints;
* what it draws comes from the v1 records: the traffic table, the keys with their buttons, the sessions, the lists, the
  blocked addresses and failed logins, the freeze;
* each button sends its v1 change with the body the SDK sends: Freeze this machine (the owner's, at the trusted
  level), Unfreeze, Approve, Unblock;
* every open remote session is listed with what stops it: End session where it has a process of its own, else Block this
  address. The lock leaves open sessions open, so the page never says it closed them;
* on Linux, where the helper lists SSH sessions only and ends none (BB-237), the page says so and offers the block.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from _v1_app import as_plain_program
from _v1_network import FREEZE, REMOTE, SSH_VIEW, network_v1

REPO = Path(__file__).resolve().parents[2]
PAGE = REPO / "plugins" / "blackbox" / "shields" / "network" / "page" / "network.html"
RENDER = Path(__file__).with_name("files_page_render.mjs")
NODE = shutil.which("node")
BASE = "/api/v1/shields/network-shield"
READS = ("/system", "/traffic", "/ssh", "/lists", "/remote")
HOSTS = ["system", "rates", "connections", "ssh-freeze", "ssh-keys", "ssh-sessions", "ssh-events", "lists",
         "remote-status", "remote-note", "remote-sessions", "remote-blocked", "remote-failed"]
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


def _session(how: str, **fields) -> dict:
    return {"id": f"{how}-1", "how": how, "how_label": how, "user": "me", "remote_ip": "192.0.2.4", "remote_port": 5000,
            "local_port": 22, "pid": 99, "started": 1.0, "duration": 60, **fields}


def _remote_page(tmp_path, monkeypatch, remote: dict, **fixture) -> dict:
    v1 = network_v1(tmp_path, monkeypatch, reads={"remote-access": {**REMOTE, **remote}})
    return _render(tmp_path, {"answers": _answers(v1), **fixture})


def test_every_kind_of_open_session_has_the_button_that_stops_it(tmp_path, monkeypatch):
    """A session the helper can end has End session; any other has Block this address, never a button that is refused."""
    from plugins.blackbox.shields.network.monitor.platform import linux, macos

    for system in (macos, linux):
        sessions = [_session(how) for how in system.LISTED_SESSIONS]
        home = tmp_path / system.__name__.rsplit(".", 1)[-1]
        home.mkdir()
        drawn = _remote_page(home, monkeypatch, {"sessions": sessions, "listed_kinds": list(system.LISTED_SESSIONS),
                                                 "endable_kinds": list(system.ENDABLE_SESSIONS)})
        text = _text(drawn, "remote-sessions")
        assert all(how in text for how in system.LISTED_SESSIONS) and "192.0.2.4" in text, text
        assert text.count("button End session") == len(system.ENDABLE_SESSIONS), text
        assert text.count("button Block this address") == len(sessions) - len(system.ENDABLE_SESSIONS), text


#: Remote access as Linux answers it: SSH sessions are the only ones listed, and none can be ended.
LINUX = {"listed_kinds": ["ssh"], "endable_kinds": []}


def test_on_linux_an_open_session_is_stopped_by_blocking_its_address(tmp_path, monkeypatch):
    """BB-237: End session was offered, answered "closes within seconds", and nothing was ended."""
    drawn = _remote_page(tmp_path, monkeypatch, {**LINUX, "sessions": [_session("ssh")]},
                         clicks=[["remote-sessions", "Block this address for 24 hours"]])
    assert drawn["posts"] == [[BASE + "/remote/block", {"ip": "192.0.2.4", "minutes": 1440}]]
    assert "End session" not in _text(drawn, "remote-sessions")
    note = _text(drawn, "remote-note")
    assert "nothing more from this address gets in" in note and "closes" not in note, note


def test_on_linux_the_page_says_only_ssh_sessions_are_listed(tmp_path, monkeypatch):
    """An open VNC or RDP session is not listed there, and the lock leaves it open: "none is open" would be untrue."""
    text = _text(_remote_page(tmp_path, monkeypatch, {**LINUX, "lock": True}), "remote-sessions")
    assert "No remote session is open" not in text
    assert "Only SSH sessions are listed here" in text and "VNC" in text, text


def test_the_page_says_tailscale_ssh_is_not_covered():
    page = " ".join(PAGE.read_text(encoding="utf-8").split())
    assert ("Tailscale's own SSH server is not covered: its sessions may not be listed, and neither the lock nor a blocked "
            "address may stop them. Turn it off in Tailscale.") in page


@pytest.mark.parametrize(("how", "text", "path", "body"), [
    ("screen-sharing", "End session", "/remote/sessions/end", {"session_id": "screen-sharing-1"}),
    ("smb", "Block this address for 24 hours", "/remote/block", {"ip": "192.0.2.4", "minutes": 1440}),
])
def test_a_sessions_button_sends_its_v1_change(tmp_path, monkeypatch, how, text, path, body):
    drawn = _remote_page(tmp_path, monkeypatch, {"sessions": [_session(how)]}, clicks=[["remote-sessions", text]])
    assert drawn["posts"] == [[BASE + path, body]]


def test_a_refused_change_stays_on_the_page_after_the_next_read(tmp_path, monkeypatch):
    """The reads that follow a change redrew the status line over the refusal, so nobody saw why nothing happened."""
    refusal = {"error": {"code": "conflict", "message": "This address is your organisation's server."}}
    drawn = _remote_page(tmp_path, monkeypatch, {"sessions": [_session("smb")]},
                         clicks=[["remote-sessions", "Block this address for 24 hours"]],
                         post={BASE + "/remote/block": [409, refusal]})
    assert "organisation's server" in _text(drawn, "remote-note")


@pytest.mark.parametrize(("remote", "says", "locked"), [
    ({"lock": True, "lock_active": True}, "Remote access is locked:", True),
    ({"lock": True, "lock_active": False}, "Locking remote access", False),
    ({"lock": True, "lock_active": False, "lock_error": "nft is missing"}, "Could not lock remote access: nft is missing", False),
    ({"lock": True, "lock_active": False, "watching": False, "lock_error": "the helper is not reporting"}, "Could not lock", False),
    ({"lock": False, "lock_active": True}, "Unlocking remote access", False),
    ({"lock": False, "lock_active": False}, "Remote access is not locked.", False),
], ids=["in-force", "locking", "failed", "helper-quiet", "unlocking", "off"])
def test_the_page_says_locked_only_while_the_lock_is_saved_and_in_force(tmp_path, monkeypatch, remote, says, locked):
    """BB-375 (LES-166): the page read the saved switch and said "locked" while another machine could still connect."""
    drawn = _text(_remote_page(tmp_path, monkeypatch, remote), "remote-status")
    assert says in drawn, drawn
    assert ("Remote access is locked" in drawn) == locked, drawn
    if remote["lock"] and not locked:
        assert "Other machines may still" in drawn or "other machines can still connect" in drawn, drawn


def test_the_locked_page_says_open_sessions_stay(tmp_path, monkeypatch):
    drawn = _text(_remote_page(tmp_path, monkeypatch, {"lock": True, "lock_active": True}), "remote-status")
    assert "only this machine can reach" not in drawn
    assert "new connections" in drawn and "already open" in drawn


def test_no_session_is_said_only_while_the_helper_watches(tmp_path, monkeypatch):
    for watching, words in ((True, "No remote session is open."), (False, "could not be read")):
        home = tmp_path / str(watching)
        home.mkdir()
        assert words in _text(_remote_page(home, monkeypatch, {"watching": watching}), "remote-sessions")
