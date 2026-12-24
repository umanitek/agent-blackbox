"""The callers of the dashboard's reads still read once every ``/api`` read asks for the session token.

FIX-0919, rebuilt for W1 (a sandboxed agent read the findings, the audit trail and the sessions with a plain
GET): the link Hermes Desktop uses (``desktop/dashboard_link``) sent the token only on POST, so every forwarded
GET would get 403 — proven here against the REAL app, its requests routed into ``create_app()`` in process. The
link reads the token from Blackbox's own key file (``kernel.session_token``), as the CLI does.
"""

from __future__ import annotations

import importlib
import io
import urllib.error

import pytest

# The module, not the package's ``dashboard_link`` function of the same name.
dashboard_link = importlib.import_module("plugins.blackbox.desktop.dashboard_link")


@pytest.fixture
def real_app(tmp_path, monkeypatch):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from contextlib import contextmanager
    from _blackbox_loader import load_blackbox

    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bbhome"))
    app = load_blackbox("dashboard.server").create_app()
    load_blackbox("dashboard.v1_routes").publish(app, 9700)   # the key file, written once the port is bound (G2)
    client = TestClient(app, base_url="http://127.0.0.1:9700")

    class _Answer:
        def __init__(self, status, body):
            self.status, self._body = status, body

        def read(self, _limit=None):
            return self._body

    @contextmanager
    def open_direct(request, timeout=None):
        path = request.full_url.split("127.0.0.1:9700", 1)[1]
        answer = client.request(request.get_method(), path, headers=dict(request.header_items()), content=request.data)
        if answer.status_code >= 400:
            raise urllib.error.HTTPError(request.full_url, answer.status_code, "refused", {}, io.BytesIO(answer.content))
        yield _Answer(answer.status_code, answer.content)

    monkeypatch.setattr(dashboard_link.local_http, "open_direct", open_direct)
    return client


@pytest.mark.parametrize("path", ["api/agents", "api/settings"])   # never the activity (X1, below)
def test_the_hermes_desktop_link_reads_through_the_token_gate(real_app, path):
    answer = dashboard_link.DashboardLink(9700).forward("GET", path)
    assert answer.status == 200, f"GET {path} through the Hermes Desktop link: {answer.status} {answer.body}"


# X1 (Medium; review of the W1 read gate): Hermes's web server mounts Blackbox's plugin route at
# /api/plugins/blackbox/, and its /dash/<path> forwards through this link, which since W1 sends Blackbox's token
# on reads. Hermes puts its own session token in its page at `/`, which any local program can fetch, so Hermes's
# token reopened the findings, the audit trail and the sessions. The forwarded reads never include them, and the
# route refuses a caller an agent started.
@pytest.mark.parametrize("path", ["api/findings", "api/audit", "api/local-activity", "api/findings/", "api/audit/x"])
def test_the_hermes_desktop_link_never_forwards_the_activity(real_app, path):
    answer = dashboard_link.DashboardLink(9700).forward("GET", path)
    assert answer.status == 404, f"GET {path} was forwarded: {answer.status}"


def _plugin_route(monkeypatch, asker):
    """Blackbox's plugin route as Hermes mounts it, with the asking process faked (a test has no other process)
    and a link that records what it was asked to forward."""
    import importlib.util
    import sys
    import types
    from pathlib import Path

    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from plugins.blackbox import agent_hooks
    name = "hermes_dashboard_plugin_blackbox_x1"
    spec = importlib.util.spec_from_file_location(
        name, Path(dashboard_link.__file__).resolve().parents[1] / "dashboard" / "plugin_api.py")
    api = importlib.util.module_from_spec(spec)
    sys.modules[name] = api
    spec.loader.exec_module(api)
    forwarded: list[str] = []

    class Link:
        def forward(self, method, path, query="", body=None):
            forwarded.append(path)
            return dashboard_link.LinkAnswer(200, {"ok": True})

    monkeypatch.setattr(api, "_desktop_module", lambda: types.SimpleNamespace(dashboard_link=Link))
    monkeypatch.setattr(api, "_asker_of", lambda _request: agent_hooks.Asker(*asker), raising=False)
    app = FastAPI()
    app.include_router(api.router, prefix="/api/plugins/blackbox")
    return TestClient(app, base_url="http://127.0.0.1:9119"), forwarded


@pytest.mark.parametrize("asker", [
    (4410, "/usr/bin/curl", "", "claude-code"),        # a program an agent started
    (4410, "/usr/bin/python3", "", ""),                 # with no agent found, but its parents unreadable
    (0, "", "", ""),                                    # Blackbox could not tell which program asked
], ids=["agent-started", "ancestry unreadable", "unknown"])
def test_the_plugin_route_refuses_a_caller_an_agent_may_have_started(monkeypatch, asker):
    read = asker[1] != "/usr/bin/python3"
    client, forwarded = _plugin_route(monkeypatch, (*asker, read))
    for path in ("/api/plugins/blackbox/dash/api/graph-status", "/api/plugins/blackbox/dash/api/settings"):
        assert client.get(path).status_code == 403
    assert client.post("/api/plugins/blackbox/dash/api/settings", json={"mode": "audit"}).status_code == 403
    assert forwarded == []


def test_the_plugin_route_forwards_for_a_caller_no_agent_started(monkeypatch):
    client, forwarded = _plugin_route(monkeypatch, (5120, "/Applications/Hermes.app/Contents/MacOS/Hermes", "", "", True))
    assert client.get("/api/plugins/blackbox/dash/api/graph-status").status_code == 200
    assert forwarded == ["api/graph-status"]
