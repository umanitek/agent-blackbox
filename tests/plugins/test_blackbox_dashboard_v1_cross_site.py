"""``/api/v1`` refuses a browser request from another site (the industry benchmark's ask: a cross-site browser
refusal test), walked over every route of the contract so a new route is held to it at once. A web page of another
site can reach 127.0.0.1, so each way it could ask is refused:

* with a foreign ``Origin`` (another site, another port of this machine, or ``null`` — a sandboxed frame or a local
  file): 403 at the browser boundary, even with the owner's bearer, before any route runs;
* through DNS rebinding (a ``Host`` that is not this engine's name): 403;
* with no ``Origin`` (a cross-site navigation or an ``<img>``/``<script>`` GET): such a request can carry neither the
  owner's header (a custom header needs a preflight, and v1 enables no CORS) nor the paired browser's cookie
  (``SameSite=Strict``), so an owner-only route never answers it with a 2xx. That rests on the cookie's
  attributes, which a test client can not enforce as a browser does: the last test holds the cookie the dashboard
  really sets to them (the session-gate tests pin the pairing flow itself).
"""

from __future__ import annotations

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1

FOREIGN_ORIGINS = ("https://evil.example", "http://127.0.0.1:9701", "null")


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    app = build_v1(tmp_path, monkeypatch)
    job = load_blackbox("engine").models.Job(id="job_fake", kind="fake")
    monkeypatch.setattr(app.app.state.engine, "start_sync", lambda: job)   # never a real sync or attach (LES-120)
    monkeypatch.setattr(app.app.state.engine, "start_rescan", lambda: job)
    as_plain_program(app)
    return app


def _routes():
    return load_blackbox("engine").contract.ROUTES


def _ask(v1, route, headers):
    path = route.path.replace("{id}", "x")
    return v1.client.request(route.method, path, headers=headers, json={} if route.method == "POST" else None)


def test_a_foreign_origin_is_refused_on_every_route_even_with_the_owners_bearer(v1):
    seen = 0
    for route in _routes():
        for origin in FOREIGN_ORIGINS:
            answer = _ask(v1, route, {"X-Blackbox-Token": v1.bearer, "Origin": origin})
            assert answer.status_code == 403 and answer.json() == {"error": "forbidden origin"}, (route.operation, origin)
            seen += 1
    assert seen == len(FOREIGN_ORIGINS) * len(_routes())


def test_a_rebound_host_is_refused_on_every_route(v1):
    for route in _routes():
        answer = _ask(v1, route, {"X-Blackbox-Token": v1.bearer, "Host": "evil.example"})
        assert answer.status_code == 403 and answer.json() == {"error": "forbidden host"}, route.operation


def test_a_cross_site_request_without_origin_reads_and_changes_nothing_of_the_owners(v1):
    browser = {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "no-cors"}   # no bearer, no cookie: it can send none
    owner_only = [route for route in _routes() if route.scopes == ("owner",)]
    assert owner_only, "the contract has owner-only routes"
    for route in owner_only:
        answer = _ask(v1, route, browser)
        assert not 200 <= answer.status_code < 300 and answer.status_code != 428, (route.operation, answer.status_code)


def test_the_cookie_a_cross_site_request_can_not_carry_is_http_only_and_same_site_strict():
    """The premise of the no-Origin test: the paired browser's cookie is what makes a request the dashboard page, so
    a browser must never attach it to a request another site starts (SameSite=Strict), nor let a page's script read
    it (HttpOnly)."""
    from starlette.responses import Response
    gate = load_blackbox("dashboard.session_gate")
    cookie = gate._with_cookie(Response(), "a-secret").headers["set-cookie"]
    assert cookie.startswith(gate.BROWSER_COOKIE + "=") and "httponly" in cookie.lower()
    assert "samesite=strict" in cookie.lower()
