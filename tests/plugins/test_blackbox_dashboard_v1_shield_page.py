"""A v1 shield names its own page, as the dashboard's card does (engine SDK, the shield cards' move onto v1; DEC-298).

The shared shield cards link "Learn more" and "What is <shield>?" to the shield's own page; the old card adds
``page`` (``/shields/<id>``, dashboard/shields_routes card()) and v1's ShieldStatus had none. Contracts:
- every shield in ``GET /api/v1/shields`` and ``GET /api/v1/shields/{id}`` carries ``page`` = ``/shields/<its id>``;
- a page that would not be a plain path on this dashboard is never served (``kernel.display_safety.local_url``).
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    app = build_v1(tmp_path, monkeypatch)
    as_plain_program(app)
    return app


def test_every_shield_names_its_own_page(v1):
    items = v1.client.get("/api/v1/shields", headers={"X-Blackbox-Token": v1.bearer}).json()["items"]
    assert items and all(item["page"] == f"/shields/{item['id']}" for item in items)
    one = v1.client.get("/api/v1/shields/file-shield", headers={"X-Blackbox-Token": v1.bearer}).json()
    assert one["page"] == "/shields/file-shield"


def test_a_page_that_is_not_a_plain_local_path_is_never_served():
    readings = load_blackbox("engine.readings")
    mode = SimpleNamespace(options={}, personal=(), enabled=True, problems=())
    status = SimpleNamespace(shield_id="evil//x.example?a=b", mode=mode, blocking=False, sections=())
    assert readings.shield_record(status, "Evil").page == ""
