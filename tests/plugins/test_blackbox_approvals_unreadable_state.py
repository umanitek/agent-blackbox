"""A shield's current settings that can not be read never let a list change through unjudged (security finding
2026-12-22-weakening-judge-reads-an-unreadable-shie-e0df00; LES-159: unknown takes the protective branch).

Found in review: with the shields' state unreadable, the judge compared a list change against an EMPTY list, so it saw
no removal, and emptying Network Shield's block list or its protections saved at once (200) on the old route and v1.
Contracts:

* with a shield's current state unreadable, ANY new value for one of its protecting lists (every multi-pick and lines
  field of every shield in the registry that is not an allow-list) is never saved at once — emptied or not, what it
  would remove can not be told: an emptied list waits for the person, another value waits or is refused;
* the same while the allow-lists' direction is unreadable too (every list is then judged as protecting);
* an allow-list addition still waits, and emptying an allow-list still does not (it only protects more);
* the dashboard's own Save holds it end to end (428, nothing saved) when the state can not be read.
"""

from __future__ import annotations

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import build_v1

from plugins.blackbox import shields
from plugins.blackbox.approvals import weakening

PROTECTING = sorted((shield.id, field.key) for shield in shields.all_shields() for field in shield.settings_fields()
                    if field.kind in ("multi-pick", "lines") and field.key not in shield.allow_lists)
ALLOW = sorted((shield.id, key) for shield in shields.all_shields() for key in shield.allow_lists)
UNREAD = weakening.Current(settings={"mode": "block"}, shields={},
                           allow_lists={shield.id: shield.allow_lists for shield in shields.all_shields()})


def _reasons(current, shield_id, option, values):
    return weakening.reasons("/api/settings", {"shields": {shield_id: {option: values}}}, current)


def _applies_at_once(current, shield_id, option, values) -> bool:
    """Whether the gate would save the change without the person: neither refused (problems) nor held (reasons)."""
    verdict = weakening.judge("/api/settings", {"shields": {shield_id: {option: values}}}, current)
    return not verdict.problems and not verdict.reasons


def test_every_shield_has_a_protecting_list_to_judge():
    assert ("network-shield", "block") in PROTECTING and ("network-shield", "protections") in PROTECTING
    assert ("network-shield", "allow") in ALLOW


@pytest.mark.parametrize(("shield_id", "option"), PROTECTING)
@pytest.mark.parametrize("values", [[], ["kept.example"]], ids=["emptied", "replaced"])
def test_a_protecting_list_written_while_its_state_is_unreadable_waits(shield_id, option, values):
    assert not _applies_at_once(UNREAD, shield_id, option, values), f"{shield_id} {option} saved unjudged"
    direction_unread = weakening.Current(settings={"mode": "block"}, shields={}, allow_lists={})
    assert not _applies_at_once(direction_unread, shield_id, option, values)
    if not values:   # an emptied list is always valid: it is HELD, never merely refused
        assert _reasons(UNREAD, shield_id, option, values)


@pytest.mark.parametrize(("shield_id", "option"), ALLOW)
def test_an_allow_list_while_unreadable_still_asks_to_grow_and_never_to_empty(shield_id, option):
    entry = "192.0.2.7" if option == "ssh_allow" else "more.example"   # a value the list takes (an SSH source is an IP)
    assert _reasons(UNREAD, shield_id, option, [entry])
    assert _reasons(UNREAD, shield_id, option, []) == []


def test_the_dashboards_save_holds_emptying_the_block_list_when_the_state_can_not_be_read(tmp_path, monkeypatch):
    v1 = build_v1(tmp_path, monkeypatch)
    entry = load_blackbox("shields")
    saved = load_blackbox("kernel.settings")
    monkeypatch.setattr(entry, "settings_view", lambda: (_ for _ in ()).throw(OSError("the config is unreadable")))
    answer = v1.client.post("/api/settings", json={"shields": {"network-shield": {"block": []}}},
                            headers={"X-Blackbox-Token": v1.token})
    assert answer.status_code == 428, answer.text
    assert "block" not in ((saved.read_settings().get("shields") or {}).get("network-shield") or {})   # nothing saved


def test_one_shield_whose_own_state_fails_to_read_holds_its_protecting_lists(tmp_path, monkeypatch):
    """The security review's AJ1: the whole view read, but ONE shield's own mode raised (read as off, with no lists)."""
    import dataclasses
    v1 = build_v1(tmp_path, monkeypatch)
    entry = load_blackbox("shields")
    saved = load_blackbox("kernel.settings")
    real = entry.all_shields()

    def broken():
        raise OSError("this shield's settings are unreadable")
    patched = tuple(dataclasses.replace(shield, mode=broken) if shield.id == "network-shield" else shield
                    for shield in real)
    monkeypatch.setattr(entry, "all_shields", lambda: patched)
    for option in ("block", "protections", "lists"):
        answer = v1.client.post("/api/settings", json={"shields": {"network-shield": {option: []}}},
                                headers={"X-Blackbox-Token": v1.token})
        assert answer.status_code == 428, (option, answer.text)
    assert not ((saved.read_settings().get("shields") or {}).get("network-shield") or {})   # nothing saved
