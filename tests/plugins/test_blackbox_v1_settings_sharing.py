"""Community sharing in v1's settings: read only (engine SDK; the companion app's Settings screen; DEC-275).

The Settings screen shows whether sharing is on from ``GET /api/settings``'s ``report`` (the switch AND a consent in
force, ``community_routes.effective_sharing``) and turns it on with the dashboard's own Save, which records the
person's consent. DEC-275 keeps the consent out of v1. Contracts:
- ``settings.get`` says ``sharing_on`` exactly as the dashboard's read says ``report``: off by default, on only while
  the switch is on and a consent is in force, off again once the consent is withdrawn;
- an engine whose app wired no sharing reader says it could not tell (``None``), never "off";
- a ``settings.update`` that names any sharing field is refused (400 ``invalid_request``, ``param`` the field, in
  the words of DEC-275: only the person turns sharing on or off) and changes nothing: no switch, no consent record.
Red on the commit before this one: the read had no ``sharing_on``.
"""

from __future__ import annotations

import sys
import types

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1


@pytest.fixture()
def v1(tmp_path, monkeypatch, real_consent):
    """The real app, with the REAL consent gate on every loaded copy of the plugin (the suite stubs it in force; the
    app runs the ``hermes_plugins.blackbox`` copy, so the real function is bound to each copy's own record)."""
    built = build_v1(tmp_path, monkeypatch)
    real = real_consent.in_force
    for name in ("plugins.blackbox.community.consent", "hermes_plugins.blackbox.community.consent"):
        module = sys.modules.get(name)
        if module is not None:   # the real function, reading its own copy's record
            monkeypatch.setattr(module, "in_force", types.FunctionType(real.__code__, module.__dict__))
    return built


def _owner(v1):
    as_plain_program(v1)
    return {"X-Blackbox-Token": v1.bearer}


def _sharing(v1):
    v1_view = v1.client.get("/api/v1/settings", headers=_owner(v1))
    assert v1_view.status_code == 200, v1_view.text
    dashboard = v1.client.get("/api/settings", headers={"X-Blackbox-Token": v1.token}).json()   # the page's read
    return v1_view.json()["sharing_on"], dashboard["report"]


def test_sharing_on_reads_as_the_dashboards_toggle_reads_it(v1):
    consent = load_blackbox("community").consent
    assert _sharing(v1) == (False, False)
    assert consent.save_settings({"report": True})["ok"]          # the person's own opt-in, as the dashboard records it
    assert _sharing(v1) == (True, True)
    assert consent.withdraw()                                      # `blackbox report --withdraw-consent`: the switch stays
    assert _sharing(v1) == (False, False)


def test_an_engine_with_no_sharing_reader_says_it_can_not_tell():
    engine = load_blackbox("engine")
    assert engine.Wiring().sharing_on() is None


@pytest.mark.parametrize("field", ["report", "sharing", "sharing_on", "sharing_consent", "consent"])
def test_a_change_that_names_a_sharing_field_is_refused_by_name_and_changes_nothing(v1, field):
    consent = load_blackbox("community").consent
    answer = v1.client.post("/api/v1/settings", headers=_owner(v1), json={field: True, "mode": "block"})
    assert answer.status_code == 400, answer.text
    error = answer.json()["error"]
    assert (error["code"], error["param"]) == ("invalid_request", field)
    assert "only by the person" in error["message"]
    assert consent.current() is None and _sharing(v1) == (False, False)
    assert load_blackbox("kernel.settings").read_settings()["report"] is False
