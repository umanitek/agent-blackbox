"""The read-only view's key opens only the old routes it is listed on, reduced, and never from an agent (security review
AS1, Medium; BB-137, DEC-332).

The viewer key (``engine.viewer_token``, ``$BLACKBOX_HOME/dashboard-viewer.key``) was taken by the browser boundary on
EVERY old (non-``/api/v1``) GET, answered as the owner reads it: the audit trail, the local activity, the settings, the
approvals, the agents' folders, all of it, to a proxy that shows the dashboard to people who are not the person.
Contracts:
- with the viewer key, an old GET answers only when its route is listed (``dashboard.v1_routes.VIEWER_OLD_READS``: the
  page's static files and the few reads the read-only page still calls); every other old GET answers 403
  ``read_only_view``;
- a listed read that can hold anything the view must not see answers through ``engine.viewer``'s reductions; the
  owner's answer is unchanged;
- the viewer key from an agent's process is refused (403) and S1's HIGH finding recorded, as on v1; from a process
  whose parents can not be read it is refused too;
- the change token reads every old GET as before.
"""

from __future__ import annotations

import re

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, as_plain_program, build_v1

from tests.waiting import wait_until

#: The old GETs the read-only view may read (the reviewed list; widening it is a reviewed change to this test).
LISTED = {
    # the page's static files: the shell, its scripts, brand assets, fonts, the vendored graph bundle, help pages
    "/", "/assets/{name}", "/fonts/{name}", "/vendor/{name}", "/browser-pair.js", "/v1-client.js", "/v1-loader.js", "/sdk/core/{name:path}",
    "/docs/errors/{code}", "/shields.js", "/playground.js", "/model-connect.js", "/agent-coverage.js",
    "/agent-instances.js", "/agent-pages.js", "/agent-profiles.js", "/approvals.js", "/notifications.js",
    "/notify-allow.js", "/protection.js", "/security.js", "/permission-card.js", "/permission-card-v1.js",
    "/docs", "/docs/assets/{name}", "/notifications", "/protection", "/security",
    # the shield pages' own files (each shipped with its shield) and their permanent aliases
    "/shields/{shield_id}", "/shields/{shield_id}/", "/shields/{shield_id}/content.json",
    "/shields/{shield_id}/graph.json", "/shields/{shield_id}/attacks.json",
    "/shields/{shield_id}/packs/{pack_id}/logo.svg", "/trader-shield", "/trader-shield/attacks.json",
    "/trader-shield/graph.json",
    # the reads the read-only page still calls, each answered through engine.viewer
    "/api/shields", "/api/graph-status", "/api/verified-sync", "/api/health", "/api/community-statements",
}
MARK = "MARKER-old-view-3c9e"


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _viewer_key(v1) -> str:
    return load_blackbox("engine").viewer_token(v1.token)


def _old_gets(app) -> list[str]:
    """Every GET route the app registers outside ``/api/v1``, as its template."""
    return sorted({route.path for route in app.routes
                   if "GET" in (getattr(route, "methods", None) or set()) and not route.path.startswith("/api/v1/")})


def _filled(template: str) -> str:
    return re.sub(r"\{[^}]+\}", "x", template)


def test_the_listed_old_reads_are_one_reviewed_definition():
    listed = load_blackbox("dashboard.v1_routes").VIEWER_OLD_READS
    assert {entry.template for entry in listed} == LISTED


@pytest.mark.browser_pairing   # the real paired-browser check: this client is no paired browser
def test_every_old_get_answers_the_viewer_key_only_where_it_is_listed(v1):
    headers = {"X-Blackbox-Token": _viewer_key(v1)}
    as_plain_program(v1)
    v1.client.cookies.clear()
    templates = _old_gets(v1.app)
    assert set(LISTED) <= set(templates), sorted(set(LISTED) - set(templates))   # the list names real routes
    wrong = []
    for template in templates:
        answer = v1.client.get(_filled(template), headers=headers, follow_redirects=False)
        if template in LISTED:
            if answer.status_code in (401, 403):
                wrong.append((template, answer.status_code, answer.text[:120]))
        elif answer.status_code != 403 or answer.json().get("error") != "read_only_view":
            wrong.append((template, answer.status_code, answer.text[:120]))
    assert not wrong, wrong


@pytest.mark.browser_pairing
def test_the_view_loads_the_sdk_core_and_the_files_it_imports_from_generated(v1):
    """The shared core imports its generated records from ``/sdk/core/generated/``: the view reads them too, and
    still only the names the core's route lists."""
    headers = {"X-Blackbox-Token": _viewer_key(v1)}
    as_plain_program(v1)
    v1.client.cookies.clear()
    for path in ("/sdk/core/core.js", "/sdk/core/generated/models.js", "/sdk/core/generated/decode.js"):
        assert v1.client.get(path, headers=headers).status_code == 200, path
    assert v1.client.get("/sdk/core/generated/../client.js", headers=headers).status_code == 404


@pytest.mark.browser_pairing
def test_the_change_token_still_reads_every_old_get_as_before(v1):
    headers = {"X-Blackbox-Token": v1.token}
    as_plain_program(v1)
    v1.client.cookies.clear()
    refused = []
    for template in _old_gets(v1.app):
        answer = v1.client.get(_filled(template), headers=headers, follow_redirects=False)
        body = answer.json() if "json" in answer.headers.get("content-type", "") else None
        error = body.get("error") if isinstance(body, dict) else None
        if answer.status_code == 401 or error in ("read_only_view", "scope_refused", "missing or invalid session token"):
            refused.append((template, answer.status_code, error))
    assert not refused, refused


@pytest.mark.browser_pairing
def test_shield_cards_reach_the_view_without_their_options_or_protected_places(v1, monkeypatch):
    contract = load_blackbox("shields.contract")
    status = contract.ShieldStatus(
        shield_id="file-shield", blocking=True,
        mode=contract.ShieldMode(enabled=True, options={"protected": (f"~/{MARK}",), "packs": (MARK,)}),
        sections=(contract.StatusSection("Protected here", "", (contract.StatusRow("lock", "ok", f"~/{MARK}/keys",
                                                                                   sub=f"/Users/me/{MARK}"),
                                                                 contract.StatusRow("eye", "ok", "Always watching"))),))
    monkeypatch.setattr(load_blackbox("shields"), "statuses", lambda: [status])
    owner = {"X-Blackbox-Token": v1.token}
    wait_until(lambda: MARK in v1.client.get("/api/shields", headers=owner).text, what="the owner's card holds the mark")
    as_plain_program(v1)
    v1.client.cookies.clear()
    viewed = v1.client.get("/api/shields", headers={"X-Blackbox-Token": _viewer_key(v1)})
    assert viewed.status_code == 200 and MARK not in viewed.text, viewed.text[:400]
    card, = viewed.json()
    assert card["shield_id"] == "file-shield" and card["mode"]["enabled"] is True and card["blocking"] is True
    rows = card["sections"][0]["rows"]
    assert rows[1]["text"] == "Always watching"   # what names no place stays
    assert MARK in v1.client.get("/api/shields", headers=owner).text   # the owner's answer is unchanged


@pytest.mark.browser_pairing
def test_the_graph_status_reaches_the_view_without_the_places_it_names(v1, monkeypatch):
    payload = {"dkg_home": f"/Users/me/{MARK}", "dkg_bin": f"~/{MARK}/dkg", "curated": 12,
               "sync_progress": {"public": {"label": "Synced", "count": 12}, "authoritative": {"error": f"/x/{MARK}"}}}
    monkeypatch.setattr(load_blackbox("dashboard.graph_status"), "status_payload", lambda *_args: payload)
    assert MARK in v1.client.get("/api/graph-status", headers={"X-Blackbox-Token": v1.token}).text
    as_plain_program(v1)
    v1.client.cookies.clear()
    viewed = v1.client.get("/api/graph-status", headers={"X-Blackbox-Token": _viewer_key(v1)})
    assert viewed.status_code == 200 and MARK not in viewed.text, viewed.text
    assert viewed.json()["curated"] == 12 and viewed.json()["sync_progress"]["public"]["label"] == "Synced"


@pytest.mark.browser_pairing
def test_the_viewer_key_from_an_agents_process_is_refused_on_the_old_routes_and_recorded(v1, monkeypatch):
    recorded = []
    monkeypatch.setattr(load_blackbox("audit"), "record_for", lambda framework, **kwargs: recorded.append(kwargs))   # S1's rows name their agent
    headers = {"X-Blackbox-Token": _viewer_key(v1)}
    v1.client.cookies.clear()
    as_agent(v1)
    for path in ("/api/verified-sync", "/"):
        answer = v1.client.get(path, headers=headers)
        assert answer.status_code == 403, (path, answer.status_code, answer.text[:200])
    # both refused; ONE row, since one process's HIGH is merged per minute (the security review, a Low), its repeat
    # counted on the next row written for it
    assert [row["event"] for row in recorded] == ["sdk.owner_key_from_agent"]
    assert recorded[0]["detail"] == {"agent": "claude-code", "pid": 4242}
    recorded.clear()
    v1.caller["asker"] = v1.asker(pid=4244, program="/usr/bin/python3", signer="", agent="", read=False)
    assert v1.client.get("/api/verified-sync", headers=headers).status_code == 403   # parents unread: refused
    assert recorded == []
