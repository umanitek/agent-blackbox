"""The dashboard's cache warm-up: every call it makes at start runs (engine SDK I3 regression).

The warm-up (``lifecycle.run_in_background`` "cache warm") fills the node-read cache before the first poll: the
node's liveness, the graph status, the verified graph page, the community reports and the agents. A call that
raises ENDS the whole warm-up with one WARNING, so the dashboard keeps working (fail-open) and every first read is
slow — nothing else shows it. 4e97907b5b moved the graph-status route out of create_app and left the warm-up
calling the name ``graph_status``, now the package: a TypeError, and none of the calls after it ran.

Contract: each call create_app hands the warm-up runs without raising, against a node that does not answer.
"""

from __future__ import annotations

import pytest


@pytest.fixture
def warm_calls(tmp_path, monkeypatch):
    pytest.importorskip("fastapi")
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bbhome"))
    monkeypatch.setenv("BLACKBOX_DKG_URL", "http://127.0.0.1:9")   # the discard port: refused at once, never a node
    from plugins.blackbox.dashboard import lifecycle, server

    captured: dict[str, list] = {}
    real = lifecycle.run_in_background

    def capture(app, calls, *, name, **kwargs):
        captured[name] = list(calls)
        if name != "cache warm":
            return real(app, calls, name=name, **kwargs)
        return None

    monkeypatch.setattr(lifecycle, "run_in_background", capture)
    server.create_app()   # not started: nothing runs until the test calls it
    return captured["cache warm"]


def test_every_warm_up_call_runs(warm_calls):
    assert len(warm_calls) >= 5
    for index, call in enumerate(warm_calls):
        try:
            call()
        except Exception as exc:   # the warm-up would stop here, silently
            pytest.fail(f"warm-up call {index} raised {type(exc).__name__}: {exc}")
