"""Network Shield's latest refused names (v1 ``shields.network.blocks``, the SDK's ``shields.network.blocked``) are a page
a client can follow, and its limit is one the route serves.

The SDK's page gaps (the tracker of every call, 2026-12-25): ``blocked(limit=1)`` with three blocks gave one name and
a page that read as the whole list (no cursor, no total), so nothing told the caller more were there; ``limit=0`` gave
an empty page and a limit over the cap was cut silently. Contracts, on the real dashboard app with the shield's read
faked (it honours its own limit, as the shield's does):
- a page of ``limit`` names, newest first, with a ``next_cursor`` while more remain and none on the last;
- the cursor a page gave reads the next names, never one twice and none skipped;
- a limit of 0, one over the cap (:data:`MAX_BLOCKS`) or a cursor that is not ASCII digits is a 400 naming it.
"""

from __future__ import annotations

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program
from _v1_network import network_v1

BASE = "/api/v1/shields/network-shield/"
#: Three refused names, newest first, as the shield keeps them.
RECENT = [{"domain": f"bad{n}.example", "list": "verified", "count": 1, "ts": 50.0 - n} for n in range(3)]


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    asked: list = []

    def blocks(_context, params):
        asked.append(dict(params))
        return {"recent": RECENT[:int(params.get("limit") or 100)], "top": []}

    app = network_v1(tmp_path, monkeypatch, reads={"blocks": blocks})
    api = load_blackbox("shields.network.api").API
    monkeypatch.setitem(api.reads, "blocks", blocks)   # a read with its own limit, not the fixture's fixed answer
    app.asked = asked
    return app


def _get(v1, query):
    as_plain_program(v1)
    return v1.client.get(BASE + "blocks" + query, headers={"X-Blackbox-Token": v1.bearer})


def test_a_page_of_one_says_more_remain_and_its_cursor_reads_each_next_name_once(v1):
    seen, cursor = [], None
    for _ in range(4):
        answer = _get(v1, "?limit=1" + (f"&cursor={cursor}" if cursor else ""))
        assert answer.status_code == 200, answer.text
        page = answer.json()
        seen += [item["domain"] for item in page["items"]]
        cursor = page["next_cursor"]
        if cursor is None:
            break
    assert seen == [item["domain"] for item in RECENT], "a name skipped, read twice, or a page that hid the rest"


def test_a_page_that_holds_the_rest_has_no_cursor(v1):
    page = _get(v1, "?limit=3").json()
    assert len(page["items"]) == 3 and page["next_cursor"] is None


@pytest.mark.parametrize("query", ["?limit=0", f"?limit={300 + 1}", "?limit=1&cursor=-1", "?limit=1&cursor=²"])
def test_a_limit_or_cursor_the_route_does_not_serve_is_a_400_naming_it(v1, query):
    answer = _get(v1, query)
    assert answer.status_code == 400, (query, answer.status_code, answer.text)
    assert answer.json()["error"]["param"] in ("limit", "cursor")


def test_the_contract_names_the_cursor_and_the_cap():
    routes = {route.operation: route for route in load_blackbox("engine.contract").ROUTES}
    params = {param.name: param for param in routes["shields.network.blocks"].params}
    assert "cursor" in params and "300" in params["limit"].description


@pytest.mark.integration
@pytest.mark.parametrize("limit", [0, 300 + 1])
def test_the_real_engine_refuses_a_blocked_limit_it_does_not_serve(tmp_path, request, limit):
    """On the real engine, through the Python client: a limit of 0 or over the cap is the engine's own refusal."""
    from _real_engine import real_engine
    import blackbox
    from blackbox import errors
    with real_engine(tmp_path, request) as home:
        with pytest.raises(errors.InvalidRequest):
            blackbox.connect(home=home).shields.network.blocked(limit=limit)
