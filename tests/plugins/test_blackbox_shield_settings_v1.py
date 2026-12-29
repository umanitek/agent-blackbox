"""The Settings page's shield groups (static/shields.js ``settings``) read and save each shield's settings through the
engine's v1 API (DEC-298, piece 2 of the shared shield code's move): drawn in Node (shield_cards_render.mjs — no
browser), every request answered LIVE by the real dashboard app's v1 routes on a temp home whose saved settings are
held in memory (the real validators and the real approvals judge run on them). Contracts:

* each shield's group is drawn from ``GET /api/v1/shields/{id}/settings`` (its fields, its values, the stored entries
  not in force) for every shield the v1 list serves — never from ``/api/settings``;
* Save sends each shield whose values the person changed through ``POST /api/v1/shields/{id}/settings``, naming only
  the fields that changed (the switch as ``enabled``); a shield nobody changed is not sent;
* a change that tightens (one more protected place, a shield switched on) applies and says so;
* a change that turns protection down (a protected place removed, File Shield switched off) is held: the 428 opens
  the approvals dialog, nothing is saved while it waits or when the person keeps protection on (said beside that
  shield), and the same change applies once confirmed;
* the Remove button of an entry not in force sends ``remove_unreadable`` by the entry's stored text;
* a refusal of one shield's change is shown beside that shield, and the save says which shields did save (an apply
  that can half-succeed says what it changed);
* the page's Save never posts a ``shields`` key to the old ``/api/settings`` (its other sections still go there);
* carried over from the old settings-view render tests (shields_settings_render.mjs, retired with that view's use
  here): only a really unavailable choice is greyed out (BB-SHIELDS-001), a field not served is never sent as a
  default (KI-582, FIX-0364), a path with a space is one entry, and an entry not in force is shown escaped.
"""

from __future__ import annotations

import copy
import json
import re
import subprocess
from pathlib import Path

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1
from test_blackbox_shield_cards_v1 import INDEX, NODE, _render

NET, FILES, TRADER = "network-shield", "file-shield", "trader"
#: What is saved before each test: Network Shield off with one blocked host and an allowed entry it can not read,
#: File Shield on with two protected places.
SAVED = {"mode": "block", "shields": {NET: {"enabled": False, "block": ["evil.example"], "allow": ["fine.example", "not a host"]},
                                      FILES: {"enabled": True, "protected": ["~/Taxes", "~/Notes"]}}}
LOAD = [{"call": ["settings.load"]}, {"call": ["settings.render"]}]
SAVE = {"call": ["settings.save"]}
pytestmark = pytest.mark.skipif(NODE is None, reason="node draws the Settings page")


@pytest.fixture()
def saved(monkeypatch):
    """The person's saved settings, in memory: read by the real settings view, written by the real save."""
    state = copy.deepcopy(SAVED)
    monkeypatch.setattr(load_blackbox("kernel.config"), "_blackbox_entry", lambda: state)

    def persist(updates):
        for shield, section in updates.get("shields", {}).items():
            state["shields"].setdefault(shield, {}).update(section)
        return True
    monkeypatch.setattr(load_blackbox("kernel.settings"), "_persist", persist)
    return state


@pytest.fixture()
def v1(tmp_path, monkeypatch, saved):
    return build_v1(tmp_path, monkeypatch)


def _form(v1, shield: str) -> dict:
    as_plain_program(v1)
    return v1.client.get(f"/api/v1/shields/{shield}/settings", headers={"X-Blackbox-Token": v1.bearer}).json()


def _values(form: dict) -> dict:
    return {row["key"]: row["values"] for row in form["values"]}


def _posts(out) -> list:
    """Every change the page sent, as [path, body] — the approvals dialog's confirmation included."""
    return [[path, body] for method, path, body in out["requests"] if method == "POST"]


def _old_settings_route(out) -> list:
    return [path for _method, path, _body in out["requests"] if path.startswith("/api/settings")] + \
           [url for url, _body in out["posted"]]


def _group(out, shield: str) -> str:
    return out["settings"].split(f'data-shield-settings="{shield}"', 1)[1].split('data-shield-settings="', 1)[0]


def _confirmed(v1):
    """The approvals dialog's "Confirm with your password", answered as the person's yes (never a real prompt)."""
    approvals = load_blackbox("approvals")

    def answer(request, real):
        if request["path"] == "/api/approvals/confirm":
            assert approvals.STORE.approve_confirmed(request["body"]["id"])
            return {"status": 200, "body": {"ok": True}}
        return real()
    return answer


def test_each_shields_group_is_drawn_from_its_v1_settings_form(v1, tmp_path):
    out = _render(v1, tmp_path, LOAD)
    shields = [item["id"] for item in v1.client.get("/api/v1/shields", headers={"X-Blackbox-Token": v1.bearer}).json()["items"]]
    assert {NET, FILES, TRADER} <= set(shields)
    for shield in shields:
        assert ["GET", f"/api/v1/shields/{shield}/settings", None] in out["requests"], shield
        group = _group(out, shield)
        assert all(field["label"] in out["text"]["settings"] for field in _form(v1, shield)["fields"]), shield
        assert 'data-field="enabled"' in group
    assert _old_settings_route(out) == []
    network, files = _group(out, NET), _group(out, FILES)
    assert "evil.example" in network.split('data-field="block"', 1)[1].split("</textarea>", 1)[0]
    assert "checked" not in network.split('data-field="enabled"', 1)[1].split(">", 1)[0]          # off as saved
    assert "checked" in files.split('data-field="enabled"', 1)[1].split(">", 1)[0]                # on as saved
    assert "~/Taxes\n~/Notes" in files.split('data-field="protected"', 1)[1].split("</textarea>", 1)[0]
    # the stored entry not in force: its text, why, and its Remove button
    assert "not a host" in network and 'data-unread-shield="network-shield"' in network
    assert "Stored entries not in force" in out["text"]["settings"]


def test_a_stricter_change_saves_through_the_v1_route_and_applies(v1, tmp_path, saved):
    out = _render(v1, tmp_path, LOAD + [{"edit": [FILES, "protected", "~/Taxes\n~/Notes\n~/Vault"]},
                                        {"tick": [NET, "enabled", None, True]}, SAVE])
    assert _posts(out) == [[f"/api/v1/shields/{NET}/settings", {"values": [], "remove_unreadable": [], "enabled": True}],
                           [f"/api/v1/shields/{FILES}/settings",
                            {"values": [{"key": "protected", "values": ["~/Taxes", "~/Notes", "~/Vault"]}], "remove_unreadable": []}]]
    report = out["calls"][-1]
    assert report["complete"] is True and report["failed"] == [] and report["held"] == [] and len(report["saved"]) == 2
    assert _form(v1, NET)["enabled"] is True and _values(_form(v1, FILES))["protected"] == ["~/Taxes", "~/Notes", "~/Vault"]
    assert _old_settings_route(out) == []


WEAKENING = [pytest.param({"edit": [FILES, "protected", "~/Taxes"]}, {"protected": ["~/Taxes"]}, id="a-protected-place-removed"),
             pytest.param({"tick": [FILES, "enabled", None, False]}, {"enabled": False}, id="file-shield-switched-off")]


@pytest.mark.parametrize("edit, sent", WEAKENING)
def test_a_weakening_change_is_held_and_nothing_changes_when_protection_is_kept_on(v1, tmp_path, saved, edit, sent):
    before = _form(v1, FILES)
    out = _render(v1, tmp_path, LOAD + [edit, SAVE, {"dialog": "Keep protection on"}])   # the harness fails without that dialog
    assert out["text"]["dialog"] == ""                                                # closed once answered
    held = [body for path, body in _posts(out) if path == f"/api/v1/shields/{FILES}/settings"]
    assert len(held) == 1 and (held[0].get("enabled") is False if "enabled" in sent else
                               held[0]["values"] == [{"key": "protected", "values": sent["protected"]}])
    assert _form(v1, FILES) == before                                                 # nothing saved
    report = out["calls"][-1]
    assert report["complete"] is False and report["saved"] == [] and len(report["held"]) == 1
    assert "kept protection on" in _group(out, FILES) and "kept protection on" in report["text"]


@pytest.mark.parametrize("edit, sent", WEAKENING)
def test_a_weakening_change_waits_in_the_dialog_and_applies_once_confirmed(v1, tmp_path, saved, edit, sent):
    before = _form(v1, FILES)
    asked = _render(v1, tmp_path, LOAD + [edit, SAVE])                             # the dialog left open
    assert "Turn Blackbox's protection down?" in asked["text"]["dialog"]
    assert _form(v1, FILES) == before and asked["calls"][-1] == {}                    # still waiting: nothing saved
    out = _render(v1, tmp_path, LOAD + [edit, SAVE, {"dialog": "Confirm with your password"}], alter=_confirmed(v1))
    sends = [body for path, body in _posts(out) if path == f"/api/v1/shields/{FILES}/settings"]
    assert len(sends) == 2 and sends[0] == sends[1]                                    # held, then the same change again
    report = out["calls"][-1]
    assert report["complete"] is True and len(report["saved"]) == 1
    form = _form(v1, FILES)
    assert form["enabled"] is False if "enabled" in sent else _values(form)["protected"] == sent["protected"]


def test_the_remove_button_of_an_entry_not_in_force_sends_remove_unreadable(v1, tmp_path, saved):
    out = _render(v1, tmp_path, LOAD + [{"click": ["data-unread-shield", NET]}])
    assert _posts(out) == [[f"/api/v1/shields/{NET}/settings",
                            {"values": [], "remove_unreadable": [{"key": "allow", "values": ["not a host"]}]}]]
    assert out["toasts"] == [["Removed.", "ok"]] and _old_settings_route(out) == []
    assert saved["shields"][NET]["allow"] == ["fine.example"] and _form(v1, NET)["unreadable"] == []
    assert "not a host" not in _group(out, NET) and "Stored entries not in force" not in out["text"]["settings"]


def test_only_a_changed_shield_is_sent_with_only_its_changed_fields(v1, tmp_path):
    untouched = _render(v1, tmp_path, LOAD + [SAVE])
    assert _posts(untouched) == [] and untouched["calls"][-1]["complete"] is True
    out = _render(v1, tmp_path, LOAD + [{"edit": [NET, "block", "evil.example\nworse.example\nnot/a/host"]}, SAVE])
    assert _posts(out) == [[f"/api/v1/shields/{NET}/settings",
                            {"values": [{"key": "block", "values": ["evil.example", "worse.example"]}], "remove_unreadable": []}]]
    assert _values(_form(v1, NET))["block"] == ["evil.example", "worse.example"]


def test_a_refused_shield_is_named_beside_it_and_the_others_saves_are_reported(v1, tmp_path):
    # "~/" passes the field's pattern (the page sends it); File Shield refuses the whole home folder.
    out = _render(v1, tmp_path, LOAD + [{"edit": [NET, "block", "evil.example\nworse.example"]},
                                        {"edit": [FILES, "protected", "~/Taxes\n~/Notes\n~/"]}, SAVE])
    assert [path for path, _body in _posts(out)] == [f"/api/v1/shields/{NET}/settings", f"/api/v1/shields/{FILES}/settings"]
    report = out["calls"][-1]
    network, files = (next(item["name"] for item in v1.client.get("/api/v1/shields", headers={"X-Blackbox-Token": v1.bearer})
                           .json()["items"] if item["id"] == shield) for shield in (NET, FILES))
    assert report["complete"] is False and report["saved"] == [network] and [name for name, _why in report["failed"]] == [files]
    why = report["failed"][0][1]
    assert "whole home folder" in why and why in _group(out, FILES) and "Not saved" in _group(out, FILES)   # the engine's words
    assert "Not saved" not in _group(out, NET)
    assert report["text"].startswith(f"{network} saved.") and f"{files} not saved: {why}" in report["text"]
    assert _values(_form(v1, NET))["block"] == ["evil.example", "worse.example"]        # the other shield's save stands
    assert _values(_form(v1, FILES))["protected"] == ["~/Taxes", "~/Notes"]
    # the person's typing is kept for another try
    assert "~/Notes\n~/" in _group(out, FILES).split('data-field="protected"', 1)[1].split("</textarea>", 1)[0]


def test_the_pages_save_never_posts_shields_to_the_old_settings_route(tmp_path):
    """The other sections still go to /api/settings (settings_payload_render.mjs runs the page's own buildPayload)."""
    view = {"mode": "block", "report": False, "discover": True, "osv_lookup": True, "protected_paths": ["~/x"],
            "shields": {NET: {"mode": {"enabled": True}, "fields": []}}}
    (tmp_path / "view.json").write_text(json.dumps(view), encoding="utf-8")
    script = Path(__file__).with_name("settings_payload_render.mjs")
    drawn = subprocess.run([NODE, str(script), str(INDEX), str(tmp_path / "view.json")], capture_output=True, text=True,
                           timeout=60, check=False)
    assert drawn.returncode == 0, drawn.stderr[-2000:]
    payload = json.loads(drawn.stdout)["payload"]
    assert "shields" not in payload and payload["protected_paths"] == ["~/x"]


# ------------------------------------------------------------------ carried over from the settings-view render tests

def _serving(form: dict):
    """Answer File Shield's form (and a save of it) with *form*; everything else from the real app."""
    def answer(request, real):
        if request["path"] == f"/api/v1/shields/{FILES}/settings":
            return {"status": 200, "body": form}
        return real()
    return answer


def test_only_a_really_unavailable_choice_is_drawn_greyed_out(v1, tmp_path):
    """BB-SHIELDS-001: a choice with no status, or one not installed yet, stays pickable; only ``unavailable`` /
    ``needs-helper`` / ``planned`` are greyed, with the server's reason."""
    options = [{"id": "a", "name": "Agent A", "status": "supported"},
               {"id": "b", "name": "Agent B", "status": "not installed", "note": "not installed on this machine yet"},
               {"id": "c", "name": "Agent C", "status": ""},
               {"id": "d", "name": "Agent D", "status": "unavailable", "note": "This Mac has no sandbox-exec."},
               {"id": "e", "name": "Agent E", "status": "needs-helper"}]
    form = {"id": FILES, "enabled": True, "values": [{"key": "sandboxed", "values": ["b"]}], "unreadable": [],
            "fields": [{"key": "enabled", "kind": "toggle", "label": "Engage"},
                       {"key": "sandboxed", "kind": "multi-pick", "label": "Sandbox", "options": options}]}
    out = _render(v1, tmp_path, LOAD + [{"call": ["settings.pathRows"]}], alter=_serving(form))
    labels = {re.search(r"Agent [A-E]", label).group(0): label
              for label in re.findall(r'<label[^>]*class="wallet-pick.*?</label>', _group(out, FILES))}   # the harness draws title first
    pickable = {name for name, label in labels.items() if 'data-option="' in label and "disabled" not in label}
    assert pickable == {"Agent A", "Agent B", "Agent C"}, labels
    assert "checked" in labels["Agent B"] and "not installed" in labels["Agent B"]
    assert "This Mac has no sandbox-exec." in labels["Agent D"] and "needs the system protection helper" in labels["Agent E"]
    assert out["calls"][-1] == ""   # a sandboxed agent is not a key place: no "everywhere it keeps its keys" row


def test_the_real_file_shield_choices_are_pickable_where_the_sandbox_runs(v1, tmp_path, monkeypatch):
    monkeypatch.setattr(load_blackbox("shields.files.sandbox").platform, "unavailable", lambda: None)
    files = _group(_render(v1, tmp_path, LOAD), FILES)
    assert 'class="wallet-pick soon"' not in files and 'data-option="hermes"' in files


def test_a_shield_field_the_server_did_not_serve_is_never_sent_as_a_default(v1, tmp_path):
    """KI-582 (FIX-0364): Save sends what the person changed, never a default for a field it was not served — the page
    once posted a weakening the person never made."""
    form = {"id": FILES, "enabled": True, "values": [{"key": "sandboxed", "values": ["a"]}], "unreadable": [],
            "fields": [{"key": "enabled", "kind": "toggle", "label": "Engage"},
                       {"key": "sandboxed", "kind": "multi-pick", "label": "Sandbox", "options": [{"id": "a", "name": "A", "status": "supported"}]},
                       {"key": "protected", "kind": "lines", "label": "Protected"}]}
    assert _posts(_render(v1, tmp_path, LOAD + [SAVE], alter=_serving(form))) == []
    out = _render(v1, tmp_path, LOAD + [{"edit": [FILES, "protected", "~/Vault"]}, SAVE], alter=_serving(form))
    assert _posts(out) == [[f"/api/v1/shields/{FILES}/settings",
                            {"values": [{"key": "protected", "values": ["~/Vault"]}], "remove_unreadable": []}]]


def test_a_path_with_a_space_is_sent_whole(v1, tmp_path, saved):
    """test_blackbox_file_shield_stored_items: File Shield's places are read line by line, so "~/My Photos" stays one."""
    out = _render(v1, tmp_path, LOAD + [{"edit": [FILES, "protected", "~/Taxes\n~/Notes\n~/My Photos\n~/New\n"]}, SAVE])
    assert _posts(out)[0][1]["values"] == [{"key": "protected", "values": ["~/Taxes", "~/Notes", "~/My Photos", "~/New"]}]
    assert saved["shields"][FILES]["protected"] == ["~/Taxes", "~/Notes", "~/My Photos", "~/New"]


def test_an_entry_not_in_force_is_shown_escaped_with_why_and_removed_by_its_stored_text(v1, tmp_path, saved):
    """test_blackbox_shields_unreadable_visible: the entry is shown by the server's safe text, never as markup."""
    hostile = "<img src=x onerror=alert(1)>"
    saved["shields"][NET]["allow"] = ["fine.example", hostile]
    shown = _group(_render(v1, tmp_path, LOAD), NET)
    assert "&lt;img src=x onerror=alert(1)&gt;" in shown and "<img" not in shown
    assert "Always allow · can not be read as" in shown and 'data-unread-index="0"' in shown
    out = _render(v1, tmp_path, LOAD + [{"click": ["data-unread-shield", NET]}])
    assert _posts(out) == [[f"/api/v1/shields/{NET}/settings",
                            {"values": [], "remove_unreadable": [{"key": "allow", "values": [hostile]}]}]]
    assert saved["shields"][NET]["allow"] == ["fine.example"]
