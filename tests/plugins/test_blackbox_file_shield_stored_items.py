"""A save never changes an entry it was not asked to change (``shields.setting_lists.saved``; BB-085).

File Shield's protected list is kept as it is stored: adding, removing or saving another entry writes every
other one back exactly as it is, also one that protects nothing at the moment, and only the entry being
added is resolved. Leaving an entry out of a saved list is taking it off, so it waits for the person.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from plugins.blackbox import approvals, shields
from plugins.blackbox.dashboard import server
from plugins.blackbox.dashboard.approval_routes import HELD_STATUS
from plugins.blackbox.kernel import config, settings
from plugins.blackbox.shields.files import mode as files_mode

API = "/api/shields/file-shield/api/"
STORED = ["$HOME/Taxes", "~/Notes", "not a path", "~/My Photos"]
REPO = Path(__file__).resolve().parents[2]


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """The dashboard over a home whose list was partly written by hand (:data:`STORED`)."""
    home = tmp_path.resolve() / "home"
    for name in ("Taxes", "Notes", "Other", "My Photos"):
        (home / name).mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    monkeypatch.setattr(approvals, "STORE", approvals.Approvals())
    assert settings._persist({"mode": "block", "shields": {"file-shield": {
        "enabled": True, "protected": STORED, "sandboxed": ["an-agent-of-tomorrow"], "folders": ["~/Downloads/"]}}})
    client = TestClient(server.create_app(), base_url="http://127.0.0.1:9700")   # no start-up: no background loops
    client.headers["X-Blackbox-Token"] = client.get("/api/session").json()["token"]
    return SimpleNamespace(client=client, home=home)


def _section() -> dict:
    return config.shield_entry()["shields"]["file-shield"]


def _leads_to(home: Path, name: str, target: str) -> None:
    """The stored folder *name* is moved away and its name now leads to *target*."""
    (home / name).rename(home / f"{name}.moved")
    os.symlink(target, home / name)


def _yes() -> str:
    [held] = approvals.STORE.waiting()
    assert approvals.STORE.approve_confirmed(held.id)
    return held.reasons[0]


def _off(machine, path: str):
    """Unprotect *path* with the person's yes; what they were asked."""
    assert machine.client.post(API + "unprotect", json={"path": path}).status_code == HELD_STATUS
    asked = _yes()
    assert machine.client.post(API + "unprotect", json={"path": path}).status_code == 200
    return asked


@pytest.mark.parametrize("target", ["/", "Other"], ids=["nothing-to-protect", "another-folder"])
def test_adding_and_removing_leaves_every_other_entry_as_stored(machine, target):
    _leads_to(machine.home, "Notes", target if target == "/" else str(machine.home / target))
    assert machine.client.post(API + "protect", json={"path": "~/New"}).status_code == 200
    assert _section()["protected"] == [*STORED, "~/New"]
    assert "~/Taxes" in _off(machine, "~/Taxes")
    assert _section()["protected"] == [*STORED[1:], "~/New"]


def test_a_settings_save_of_something_else_changes_no_entry(machine):
    _leads_to(machine.home, "Notes", "/")
    assert machine.client.post("/api/settings", json={"shields": {"file-shield": {"enabled": True, "sandboxed": ["codex"]}}}).status_code == 200
    section = _section()
    assert section["protected"] == STORED and section["folders"] == ["~/Downloads/"]
    assert section["sandboxed"] == ["an-agent-of-tomorrow", "codex"]


def test_the_list_as_the_page_reads_it_saves_unchanged_and_asks_nothing(machine):
    _leads_to(machine.home, "Notes", "/")
    view = shields.settings_view()["file-shield"]["mode"]
    assert view["protected"] == ["~/Taxes", "~/Notes", "~/My Photos"] and view["problems"]
    body = {"shields": {"file-shield": {key: view[key] for key in ("enabled", "protected", "sandboxed", "folders")}}}
    assert machine.client.post("/api/settings", json=json.loads(json.dumps(body))).status_code == 200
    assert _section()["protected"] == STORED


def test_leaving_out_an_entry_that_protects_nothing_now_still_asks(machine):
    _leads_to(machine.home, "Notes", "/")
    body = {"shields": {"file-shield": {"protected": ["~/Taxes", "~/My Photos"]}}}
    assert machine.client.post("/api/settings", json=body).status_code == HELD_STATUS
    assert "~/Notes" in _yes()
    assert machine.client.post("/api/settings", json=body).status_code == 200
    assert "~/Notes" not in _section()["protected"] and "not a path" in _section()["protected"]


def test_an_entry_is_in_force_at_the_place_it_names_now(machine):
    assert files_mode.protected(files_mode.current()) == ("~/Taxes", "~/Notes", "~/My Photos")
    _leads_to(machine.home, "Notes", str(machine.home / "Other"))
    assert files_mode.protected(files_mode.current()) == ("~/Taxes", "~/Other", "~/My Photos")
    (machine.home / "Notes").unlink()
    (machine.home / "Notes").symlink_to("/")
    assert files_mode.protected(files_mode.current()) == ("~/Taxes", "~/My Photos"), "the whole disk is never in force"
    assert "which protects nothing now" in _off(machine, "~/Notes")


@pytest.mark.skipif(shutil.which("node") is None, reason="node draws the Settings page")
def test_the_page_keeps_a_path_with_a_space_whole(machine, tmp_path):
    view, edit = tmp_path / "view.json", tmp_path / "edit.json"
    view.write_text(json.dumps({"file-shield": shields.settings_view()["file-shield"]}), encoding="utf-8")
    edit.write_text(json.dumps({"id": "file-shield", "field": "protected", "value": "~/Taxes\n~/Notes\n~/My Photos\n~/New\n"}), encoding="utf-8")
    drawn = subprocess.run([shutil.which("node"), str(REPO / "tests/plugins/shields_settings_render.mjs"),
                            str(REPO / "plugins/blackbox/dashboard/static/shields.js"), str(view), str(edit)],
                           capture_output=True, text=True, timeout=60, check=True)
    assert json.loads(drawn.stdout)["payload"]["file-shield"]["protected"] == ["~/Taxes", "~/Notes", "~/My Photos", "~/New"]
