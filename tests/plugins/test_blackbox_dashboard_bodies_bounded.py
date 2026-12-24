"""Every dashboard route that reads a POST body stops reading at its cap: a huge body is refused without being held
(the security re-check of DASH3).

``request.body()`` reads the whole body into memory before the route can look at its size. The v1 routes and the
approval gate already read through ``dashboard.request_body.read_bounded``; three readers still did not:

* the hook event (``/api/agent-hooks/event``, and ``/api/v1/hooks/event``, which every caller may send);
* the shield API's writes (``/api/shields/<id>/api/<name>``, and the root helper's v1 rows that delegate to it);
* the old guard verdict (``/api/guard/verdict``).

Each is streamed four times its cap: it answers as it did for a body too large (the hook event 400 "request too large",
which the hook runner reads; the others 413), and no more than the cap and two chunks is pulled from the client.
"""

from __future__ import annotations

import asyncio

import httpx
import pytest
from _v1_app import BOUND_PORT, as_plain_program, build_v1

CHUNK = 64 * 1024
#: The cap each route is given here, so the test streams megabytes, not the real caps' tens of them.
CAP = 256 * 1024


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    app = build_v1(tmp_path, monkeypatch)
    as_plain_program(app)
    return app


def _streamed(v1, path: str, headers: dict[str, str]) -> tuple[int, int]:
    """(status, bytes the client had to send) for a POST to *path* streaming four times :data:`CAP`."""
    sent = {"bytes": 0}

    async def body():
        for _ in range(4 * CAP // CHUNK):
            sent["bytes"] += CHUNK
            yield b"x" * CHUNK

    async def run() -> int:
        transport = httpx.ASGITransport(app=v1.app)
        async with httpx.AsyncClient(transport=transport, base_url=f"http://127.0.0.1:{BOUND_PORT}") as client:
            return (await client.post(path, content=body(), headers=headers)).status_code

    return asyncio.run(run()), sent["bytes"]


def _held_at_most_the_cap(answered: tuple[int, int], status: int = 413) -> None:
    got, read = answered
    assert got == status
    assert read <= CAP + 2 * CHUNK, f"{read} bytes pulled for a cap of {CAP}"


@pytest.mark.parametrize("path", ["/api/agent-hooks/event", "/api/v1/hooks/event"])
def test_a_huge_hook_event_is_refused_without_being_held(v1, monkeypatch, path):
    from _blackbox_loader import load_blackbox
    monkeypatch.setattr(load_blackbox("dashboard.agent_hooks_routes"), "event_limit_bytes", lambda: CAP)
    _held_at_most_the_cap(_streamed(v1, path, {}), 400)


def test_a_huge_shield_api_write_is_refused_without_being_held(v1, monkeypatch):
    from _blackbox_loader import load_blackbox
    monkeypatch.setattr(load_blackbox("shields"), "API_MAX_WRITE_BYTES", CAP)
    _held_at_most_the_cap(_streamed(v1, "/api/shields/network/api/settings", {"X-Blackbox-Token": v1.token}))


def test_a_huge_guard_verdict_ask_is_refused_without_being_held(v1, monkeypatch):
    from _blackbox_loader import load_blackbox
    monkeypatch.setattr(load_blackbox("dashboard.guard_routes"), "MAX_BODY_BYTES", CAP)
    _held_at_most_the_cap(_streamed(v1, "/api/guard/verdict", {}))
