"""A change that can turn protection down is one change from the first check to the last write: checked
once, every path in it resolved once, written as it was judged, and covered by an approval only while it
means what the person was shown (``approvals.judge``, ``shields.one_resolution``, ``store.meaning_of``).

Every test goes through the real dashboard app. A path is given another meaning at one fixed moment —
between the gate and the route, or between the person's yes and the second request — so nothing waits."""

from __future__ import annotations

import os
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from plugins.blackbox import approvals
from plugins.blackbox.dashboard import server
from plugins.blackbox.dashboard.approval_routes import HELD_STATUS, Gate
from plugins.blackbox.kernel import settings
from plugins.blackbox.shields.files import mode as files_mode

TAXES, NOTES = "~/Taxes", "~/Notes"
UNPROTECT = "/api/shields/file-shield/api/unprotect"


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """The dashboard over a home with File Shield on and Taxes and Notes protected, in Block mode.
    ``link``: a link in the home that a test points somewhere else. ``between``: what a test runs at
    the one moment between the gate's answer and the route that applies the change (each run once)."""
    between: list = []
    inner = Gate.__init__

    def build(self, app, *args, **kwargs):   # set before the app is made: the stack is built on its first request
        async def route(scope, receive, send):
            while scope.get("method") == "POST" and between:
                between.pop()()
            await app(scope, receive, send)
        inner(self, route, *args, **kwargs)
    monkeypatch.setattr(Gate, "__init__", build)
    home = tmp_path.resolve() / "home"
    (home / "Taxes").mkdir(parents=True)
    (home / "Notes").mkdir()
    (home / "Other").mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    store = approvals.Approvals()
    monkeypatch.setattr(approvals, "STORE", store)
    from plugins.blackbox import shields
    assert settings.write_settings({"mode": "block", "shields": {"file-shield": {"enabled": True, "protected": [TAXES, NOTES]}}},
                                   validators=shields.settings_validators())["ok"]
    client = TestClient(server.create_app(), base_url="http://127.0.0.1:9700")   # no start-up: no background loops
    client.headers["X-Blackbox-Token"] = client.get("/api/session").json()["token"]
    return SimpleNamespace(client=client, home=home, store=store, link=home / "link", between=between)


def _point(link, target) -> None:
    """*link* now names *target* (swapped in one step, as a rename does)."""
    fresh = link.with_name("link.new")
    fresh.symlink_to(target)
    os.replace(fresh, link)


def _protected() -> list[str]:
    return list(files_mode.current().options[files_mode.OPT_PROTECTED])


def test_a_settings_change_refused_as_invalid_stays_refused(machine):
    _point(machine.link, "/")   # the whole disk: never a protected item, so the change is invalid
    machine.between.append(lambda: _point(machine.link, machine.home / "Other"))
    answer = machine.client.post("/api/settings", json={
        "mode": "audit", "shields": {"file-shield": {"enabled": False, "protected": ["~/link"]}}})
    assert answer.status_code == 400 and answer.json()["ok"] is False and answer.json()["errors"]
    assert settings.read_settings()["mode"] == "block"
    assert files_mode.current().enabled and _protected() == [TAXES, NOTES]


def test_a_settings_list_is_saved_with_the_paths_that_were_judged(machine):
    _point(machine.link, machine.home / "Taxes")
    machine.between.append(lambda: _point(machine.link, machine.home / "Other"))
    body = {"shields": {"file-shield": {"protected": [NOTES, "~/link", TAXES]}}}
    assert machine.client.post("/api/settings", json=body).status_code == 200
    assert _protected() == [TAXES, NOTES], "the link is saved as the folder it named when it was judged, in the stored order"


def test_a_valid_weakening_still_waits_and_a_stronger_change_still_applies(machine):
    held = machine.client.post("/api/settings", json={"mode": "audit"})
    assert held.status_code == HELD_STATUS
    added = machine.client.post("/api/settings", json={"shields": {"file-shield": {"protected": [TAXES, NOTES, "~/Other"]}}})
    assert added.status_code == 200 and _protected() == [TAXES, NOTES, "~/Other"]


# -- taking one item off the protected list ---------------------------------------------------------


def _approve_the_one_waiting(store) -> str:
    """The person says yes to the one change that waits; what they were shown."""
    [held] = store.waiting()
    assert store.approve_confirmed(held.id)
    return "; ".join(held.reasons)


def test_unprotect_acts_on_the_item_that_was_judged(machine):
    _point(machine.link, machine.home / "Other")   # on no list: nothing to ask about
    machine.between.append(lambda: _point(machine.link, machine.home / "Taxes"))
    answer = machine.client.post(UNPROTECT, json={"path": "~/link"})
    assert not machine.between, "the link was moved after the gate answered"
    assert answer.status_code == 404 and _protected() == [TAXES, NOTES]


def test_a_yes_covers_only_the_item_the_person_was_shown(machine):
    _point(machine.link, machine.home / "Notes")
    assert machine.client.post(UNPROTECT, json={"path": "~/link"}).status_code == HELD_STATUS
    assert NOTES in _approve_the_one_waiting(machine.store)
    _point(machine.link, machine.home / "Taxes")
    again = machine.client.post(UNPROTECT, json={"path": "~/link"})
    assert again.status_code == HELD_STATUS and _protected() == [TAXES, NOTES]
    assert TAXES in again.json()["approval"]["reasons"][0], "asked again, with the item it names now"


def test_the_item_the_person_approved_is_removed_once(machine):
    assert machine.client.post(UNPROTECT, json={"path": TAXES}).status_code == HELD_STATUS
    assert TAXES in _approve_the_one_waiting(machine.store)
    assert machine.client.post(UNPROTECT, json={"path": TAXES}).status_code == 200
    assert _protected() == [NOTES]


def test_a_folder_rule_is_saved_for_the_folder_that_was_judged(machine):
    """The sandbox's folder rules are paths behind the same gate: opening a protected folder asks."""
    _point(machine.link, machine.home / "Other")
    machine.between.append(lambda: _point(machine.link, machine.home / "Taxes"))
    machine.client.post("/api/shields/file-shield/api/folder-set", json={"path": "~/link", "access": "none"})
    from plugins.blackbox.shields.files.sandbox import permissions
    assert not machine.between and [rule.path for rule in permissions.current().folders] == ["~/Other"]


# -- an approval covers the whole change, however it is worded ---------------------------------------


def _protect_many(machine, count: int) -> list[str]:
    names = [f"~/item-{number}" for number in range(count)]
    for name in names:
        assert machine.client.post("/api/shields/file-shield/api/protect", json={"path": name}).status_code == 200
    return names


def test_a_long_list_says_how_many_and_one_more_is_a_new_question(machine):
    _protect_many(machine, 3)   # with Taxes and Notes: five
    empty = {"shields": {"file-shield": {"protected": []}}}
    assert machine.client.post("/api/settings", json=empty).status_code == HELD_STATUS
    assert "and 1 more, 5 in all" in _approve_the_one_waiting(machine.store)
    assert machine.client.post("/api/shields/file-shield/api/protect", json={"path": "~/Other"}).status_code == 200
    again = machine.client.post("/api/settings", json=empty)
    assert again.status_code == HELD_STATUS and len(_protected()) == 6
    assert "and 2 more, 6 in all" in again.json()["approval"]["reasons"][0]


def test_two_changes_worded_alike_are_still_two_changes(machine):
    """The same count and the same first names: the last one differs, and that is what is compared."""
    from plugins.blackbox.approvals import weakening
    body = {"shields": {"file-shield": {"protected": []}}}
    first, second = (weakening.judge("/api/settings", body, weakening.Current(
        settings={"mode": "block"}, shields={"file-shield": {"enabled": True, "protected": ["~/a", "~/b", "~/c", "~/d", last]}},
        allow_lists={"file-shield": frozenset()})) for last in ("~/e", "~/Taxes"))
    assert first.reasons == second.reasons and first.meaning != second.meaning
    held = machine.store.hold("/api/settings", b"{}", list(first.reasons), first.meaning)
    assert machine.store.approve_confirmed(held.id)
    assert not machine.store.consume("/api/settings", b"{}", second.meaning)
    assert machine.store.consume("/api/settings", b"{}", first.meaning)


def test_what_an_approved_list_adds_is_part_of_what_was_approved(machine):
    _point(machine.link, machine.home / "Other")
    body = {"shields": {"file-shield": {"protected": [NOTES, "~/link"]}}}   # Taxes off, the link's folder on
    assert machine.client.post("/api/settings", json=body).status_code == HELD_STATUS
    _approve_the_one_waiting(machine.store)
    _point(machine.link, machine.home / "link-target")
    assert machine.client.post("/api/settings", json=body).status_code == HELD_STATUS and _protected() == [TAXES, NOTES]


def test_every_shortened_list_gives_its_exact_count():
    from plugins.blackbox.kernel.display_safety import counted
    from plugins.blackbox.shields import describe_change
    assert counted("abcd") == "a, b, c, d" and counted("abcde") == "a, b, c, d and 1 more, 5 in all"
    for shield, option in (("file-shield", "protected"), ("file-shield", "folders"), ("network-shield", "block"), ("none-such", "x")):
        assert "and 2 more, 6 in all" in describe_change(shield, option, list("abcdef"), added=False), (shield, option)
