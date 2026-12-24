"""A v1 POST body is read under its route's cap, and only once the caller is admitted (the review of the v1 routes,
finding B).

Every v1 POST used to be read whole with ``request.body()`` — no limit — before the caller was even resolved; the
16 MiB cap was applied later, by the check handler alone. Contracts:

* a body over its route's cap answers 413 ``too_large`` in the v1 envelope, and the handler never sees it;
  ``check.run`` reads up to ``handlers.MAX_BODY_BYTES`` (a tool call's arguments can be a file being written), every
  other route up to ``MAX_CHANGE_BODY_BYTES``;
* reading stops at the cap: a client streaming more is not read to its end;
* a caller the route refuses has none of its body read.
"""

from __future__ import annotations

import asyncio

import httpx
import pytest
from _v1_app import BOUND_PORT, as_plain_program, build_v1

CHUNK = 64 * 1024
#: Every v1 route's cap but the check's: above every inner cap a change has (the shield API's and the approval
#: gate's 256 KiB), so no change that was read before is refused now.
CHANGE_CAP = 1024 * 1024


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


@pytest.fixture()
def seen(v1, monkeypatch):
    """The body length each faked handler was called with (no real rescan, no real check)."""
    lengths: dict[str, list[int]] = {"agents.rescan": [], "check.run": []}
    answers = v1.routes.answers
    for operation, got in lengths.items():
        monkeypatch.setitem(v1.routes.HANDLERS, operation,
                            lambda call, got=got: (got.append(len(call.body)), answers.ok({"ok": True}))[1])
    return lengths


def _post(v1, path, body: bytes):
    as_plain_program(v1)
    return v1.client.post(path, content=body, headers={"X-Blackbox-Token": v1.bearer})


def test_the_change_cap_is_the_one_the_routes_read(v1):
    assert v1.routes.MAX_CHANGE_BODY_BYTES == CHANGE_CAP


def test_a_change_over_its_cap_is_refused_413_in_the_envelope_and_never_handled(v1, seen):
    answer = _post(v1, "/api/v1/agents/rescan", b"x" * (CHANGE_CAP + 1))
    assert answer.status_code == 413
    assert answer.json()["error"]["code"] == "too_large"
    assert seen["agents.rescan"] == []


def test_a_change_at_its_cap_reaches_its_handler_whole(v1, seen):
    assert _post(v1, "/api/v1/agents/rescan", b"x" * CHANGE_CAP).status_code == 200
    assert seen["agents.rescan"] == [CHANGE_CAP]


def test_a_check_reads_up_to_the_engines_own_cap(v1, seen):
    cap = v1.routes.handlers.MAX_BODY_BYTES
    assert _post(v1, "/api/v1/check", b"x" * (CHANGE_CAP * 2)).status_code == 200
    answer = _post(v1, "/api/v1/check", b"x" * (cap + 1))
    assert (answer.status_code, answer.json()["error"]["code"]) == (413, "too_large")
    assert seen["check.run"] == [CHANGE_CAP * 2]


def _streamed(v1, *, owner: bool, chunks: int) -> tuple[int, int]:
    """POST *chunks* chunks of :data:`CHUNK` bytes to a change route on one event loop; (status, bytes the app read)."""
    sent = {"bytes": 0}

    async def body():
        for _ in range(chunks):
            sent["bytes"] += CHUNK
            yield b"x" * CHUNK

    async def run() -> int:
        transport = httpx.ASGITransport(app=v1.app)
        async with httpx.AsyncClient(transport=transport, base_url=f"http://127.0.0.1:{BOUND_PORT}") as client:
            headers = {"X-Blackbox-Token": v1.bearer} if owner else {}
            return (await client.post("/api/v1/agents/rescan", content=body(), headers=headers)).status_code

    if owner:
        as_plain_program(v1)
    return asyncio.run(run()), sent["bytes"]


def test_reading_stops_at_the_cap_when_a_client_streams_more(v1, seen):
    chunks = 4 * CHANGE_CAP // CHUNK
    status, read = _streamed(v1, owner=True, chunks=chunks)
    assert status == 413
    assert read <= CHANGE_CAP + 2 * CHUNK
    assert seen["agents.rescan"] == []


def test_a_refused_caller_has_none_of_its_body_read(v1, seen):
    status, read = _streamed(v1, owner=False, chunks=64)
    assert status == 401
    assert read <= CHUNK   # ASGI may have the first chunk in hand; never the rest
    assert seen["agents.rescan"] == []
