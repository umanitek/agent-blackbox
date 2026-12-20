"""Whatever the person can add, they can take off again: a name of any length and any characters has a
question that can be shown whole, by its start, its end and its exact length
(``kernel.display_safety.named``), and the change it stands for is compared in full.
"""

from __future__ import annotations

import io
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from plugins.blackbox import approvals, attach, shields
from plugins.blackbox.approvals import approve_command, system_prompt
from plugins.blackbox.dashboard import server
from plugins.blackbox.dashboard.approval_routes import HELD_STATUS
from plugins.blackbox.kernel import display_safety, session_token, settings
from plugins.blackbox.shields.files import mode as files_mode

API = "/api/shields/file-shield/api/"
NAMES = {"quotes": "~/" + '"' * 132, "longest": "~/" + "/".join(["d" * 200] * 5), "longest-of-quotes": "~/" + "/".join(['"' * 200] * 5)}


@pytest.fixture
def machine(tmp_path, monkeypatch):
    home = tmp_path.resolve() / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    monkeypatch.setattr(approvals, "STORE", approvals.Approvals())
    assert settings.write_settings({"shields": {"file-shield": {"enabled": True}}}, validators=shields.settings_validators())["ok"]
    client = TestClient(server.create_app(), base_url="http://127.0.0.1:9700")   # no start-up: no background loops
    client.headers["X-Blackbox-Token"] = client.get("/api/session").json()["token"]
    return SimpleNamespace(client=client, home=home)


def _confirmed(machine, route: str, body: dict) -> str:
    """The change is asked about, the question fits the password prompt, and after a yes it is applied."""
    held = machine.client.post(route, json=body)
    assert held.status_code == HELD_STATUS, held.json()
    reasons = held.json()["approval"]["reasons"]
    assert system_prompt.prompt_text(reasons)
    assert approvals.STORE.approve_confirmed(held.json()["approval"]["id"])
    assert machine.client.post(route, json=body).status_code == 200
    return reasons[0]


@pytest.mark.parametrize("name", NAMES.values(), ids=NAMES.keys())
def test_an_item_that_can_be_added_can_be_taken_off(machine, name):
    assert machine.client.post(API + "protect", json={"path": name}).status_code == 200
    asked = _confirmed(machine, API + "unprotect", {"path": name})
    assert f"({len(name)} characters long)" in asked or name in asked
    assert files_mode.current().options[files_mode.OPT_PROTECTED] == ()
    assert machine.client.post(API + "protect", json={"path": name}).status_code == 200
    _confirmed(machine, "/api/settings", {"shields": {"file-shield": {"protected": []}}})
    assert files_mode.current().options[files_mode.OPT_PROTECTED] == ()


@pytest.mark.parametrize("name", NAMES.values(), ids=NAMES.keys())
def test_a_sandbox_rule_that_can_be_added_can_be_taken_off(machine, name):
    folder = {"path": name, "access": "none", "agent": "codex", "project": name}
    assert machine.client.post(API + "folder-set", json=folder).status_code == 200
    _confirmed(machine, API + "folder-set", {**folder, "access": "read"})
    _confirmed(machine, API + "folder-clear", folder)
    rule = {"permission": "open-apps", "mode": "block", "agent": "codex", "project": name}
    assert machine.client.post(API + "permission-set", json=rule).status_code == 200
    _confirmed(machine, API + "permission-set", {**rule, "mode": "allow"})


def test_an_agent_in_a_folder_of_any_name_can_be_switched_off(machine, monkeypatch):
    deep = machine.home / ('"' * 200) / ('"' * 200)
    home = deep / "profiles" / ('"' * 200)
    home.mkdir(parents=True)
    monkeypatch.setenv("HERMES_HOME", str(deep))
    attach.attach_hermes(home)
    _confirmed(machine, "/api/agents/protection", {"targets": [{"kind": "hermes", "target": str(home), "enabled": False}]})
    assert not attach.is_attached("hermes", home)


def test_approve_asks_about_a_long_name_too(machine, monkeypatch):
    name = NAMES["longest-of-quotes"]
    machine.client.post(API + "protect", json={"path": name})
    reasons = machine.client.post(API + "unprotect", json={"path": name}).json()["approval"]["reasons"]
    tty = io.StringIO()
    tty.readline = lambda: "n\n"
    monkeypatch.setattr(session_token, "read", lambda: "token")
    monkeypatch.setattr(approve_command, "_call", lambda *_a, **_k: {"waiting": [{"id": "a" * 24, "reasons": reasons}]})
    assert approve_command.approve("http://127.0.0.1:9", tty, run=lambda *_a: 1) == 0
    assert f"({len(name)} characters long)" in tty.getvalue()


def test_two_long_names_that_read_alike_are_two_changes(machine):
    one, other = ("~/" + "a" * 120 + "/" + middle * 100 + "/" + "z" * 120 for middle in "xy")
    assert display_safety.named(one) == display_safety.named(other)
    for name in (one, other):
        assert machine.client.post(API + "protect", json={"path": name}).status_code == 200
    meanings = {approvals.judge(API + "unprotect", {"path": name}, approvals.Current.read()).meaning for name in (one, other)}
    assert len(meanings) == 2


def test_an_ordinary_name_is_shown_whole():
    path = "~/Documents/Clients 2026/Résumé “final”.pdf"
    assert display_safety.named(path) == path and display_safety.counted([path]) == path and display_safety.named("x" * 220) == "x" * 220
    assert display_safety.named("x" * 221).endswith("(221 characters long)")
