"""The real dashboard app with its v1 routes, on a temp Blackbox home, for the ``/api/v1`` tests: ``build_v1`` (each test file's ``v1``
fixture returns it) and who the next request comes from (``as_agent``, ``as_plain_program``)."""

from __future__ import annotations

import sys
from pathlib import Path

from _blackbox_loader import load_blackbox

REPO = Path(__file__).resolve().parents[2]
if str(REPO / "plugins" / "blackbox" / "sdk" / "python") not in sys.path:
    sys.path.insert(0, str(REPO / "plugins" / "blackbox" / "sdk" / "python"))

from blackbox import proof

BOUND_PORT = 9712


def build_v1(tmp_path, monkeypatch):
    """The real app on a temp Blackbox home, its port 'bound' (the post-bind step run by hand), and a switch for
    which process the next request comes from."""
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    (tmp_path / "bb").mkdir()
    server = load_blackbox("dashboard.server")
    v1_routes = load_blackbox("dashboard.v1_routes")
    monkeypatch.setattr(v1_routes.scope, "_last_written", {})   # each app's HIGH findings merge on their own (a Low)
    asker = load_blackbox("agent_hooks").Asker
    caller = {"asker": asker(pid=0, program="", signer="", agent="", read=False)}
    monkeypatch.setattr(v1_routes.scope, "asker_of", lambda _request: caller["asker"])
    app = server.create_app()
    from fastapi.testclient import TestClient
    client = TestClient(app, base_url=f"http://127.0.0.1:{BOUND_PORT}")   # never `with`: its start-up loops would run a real sync (LES-PENDING-c7e5f0)
    ns = type("V1", (), {})()
    ns.app, ns.client, ns.home, ns.routes, ns.caller, ns.asker = app, client, tmp_path / "bb", v1_routes, caller, asker
    ns.token = app.state.change_token
    ns.bearer = proof.bearer(ns.token)
    return ns


def as_agent(v1, agent="claude-code"):
    v1.caller["asker"] = v1.asker(pid=4242, program="/usr/bin/x", signer="", agent=agent, read=True)


def as_plain_program(v1):
    v1.caller["asker"] = v1.asker(pid=4243, program="/usr/bin/python3", signer="", agent="", read=True)
