"""``/api/v1`` never enables CORS (security review S4 for DEC-290, design §16.7): no answer of any v1 route — the
conversation-text read included, refused or not — carries an ``Access-Control-Allow-*`` header, to a caller of the
same origin, of a foreign origin, or a browser's preflight. A web page of another site can then never read an engine
answer, whatever the switch says. Every route of the contract is walked, so a new one is held to it at once.
"""

from __future__ import annotations

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1

ORIGINS = ("http://127.0.0.1:9700", "https://evil.example")


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    app = build_v1(tmp_path, monkeypatch)
    engine = load_blackbox("engine")
    job = engine.models.Job(id="job_fake", kind="fake")
    monkeypatch.setattr(app.app.state.engine, "start_sync", lambda: job)   # never a real sync or attach (LES-120)
    monkeypatch.setattr(app.app.state.engine, "start_rescan", lambda: job)
    return app


def _cors(answer) -> list[str]:
    return [name for name in answer.headers if name.lower().startswith("access-control-allow")]


def test_no_v1_answer_enables_cors_for_any_origin_or_preflight(v1):
    contract = load_blackbox("engine").contract
    as_plain_program(v1)
    seen = 0
    for route in contract.ROUTES:
        path = route.path.replace("{id}", "x")
        for origin in ORIGINS:
            headers = {"X-Blackbox-Token": v1.bearer, "Origin": origin}
            answer = v1.client.request(route.method, path, headers=headers, json={} if route.method == "POST" else None)
            assert _cors(answer) == [], (route.operation, origin, _cors(answer))
            preflight = v1.client.options(path, headers={"Origin": origin, "Access-Control-Request-Method": route.method,
                                                         "Access-Control-Request-Headers": "x-blackbox-token"})
            assert _cors(preflight) == [], (route.operation, origin, "preflight", _cors(preflight))
            seen += 1
    assert seen == 2 * len(contract.ROUTES)
    conversation = "/api/v1/findings/occurrences/" + "0" * 32 + "?include=conversation"
    for origin in ORIGINS:
        assert _cors(v1.client.get(conversation, headers={"X-Blackbox-Token": v1.bearer, "Origin": origin})) == []
