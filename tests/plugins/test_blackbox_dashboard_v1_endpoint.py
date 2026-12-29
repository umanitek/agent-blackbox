"""How the v1 endpoint runs a request (the review of the v1 routes, findings C and D).

* C — the process lookup (``scope.resolve`` → ``asker_of``: the process table, on Linux every ``/proc/*/fd``) runs on a
  worker thread, never on the event loop: one slow lookup does not stop another request from being answered.
* D — a handler that raises answers 500 ``internal`` in the v1 error envelope (the clients parse every answer as JSON),
  never Starlette's plain-text 500; a change sent with an Idempotency-Key that raised is never kept, so the same key
  applies it again.
"""

from __future__ import annotations

import asyncio
import threading

import httpx
import pytest
from _v1_app import BOUND_PORT, as_plain_program, build_v1

#: How long a blocked lookup may hold before the test gives up on it (an upper bound, never waited on a pass).
HOLD_SECONDS = 10


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def test_a_slow_process_lookup_does_not_stop_another_request(v1, monkeypatch):
    as_plain_program(v1)
    plain = v1.caller["asker"]
    entered, released, order = threading.Event(), threading.Event(), []

    def asker_of(request):
        if request.headers.get("X-Slow"):
            entered.set()
            released.wait(HOLD_SECONDS)
            order.append("slow")
        return plain

    monkeypatch.setattr(v1.routes.scope, "asker_of", asker_of)
    headers = {"X-Blackbox-Token": v1.bearer}

    async def run() -> list[int]:
        transport = httpx.ASGITransport(app=v1.app)
        async with httpx.AsyncClient(transport=transport, base_url=f"http://127.0.0.1:{BOUND_PORT}") as client:
            slow = asyncio.ensure_future(client.get("/api/v1/health", headers={**headers, "X-Slow": "1"}))
            await asyncio.to_thread(entered.wait, HOLD_SECONDS)
            quick = await client.get("/api/v1/health", headers=headers)
            order.append("quick")
            released.set()
            return [quick.status_code, (await slow).status_code]

    assert asyncio.run(run()) == [200, 200]
    assert order == ["quick", "slow"]


def _raises(call):
    raise RuntimeError("a handler that broke")


def test_a_handler_that_raises_answers_500_internal_in_the_envelope(v1, monkeypatch):
    monkeypatch.setitem(v1.routes.HANDLERS, "overview.get", _raises)
    as_plain_program(v1)
    answer = v1.client.get("/api/v1/overview", headers={"X-Blackbox-Token": v1.bearer})
    assert answer.status_code == 500
    assert answer.headers["content-type"].startswith("application/json")
    error = answer.json()["error"]
    assert error["code"] == "internal" and "a handler that broke" not in error["message"]


def test_a_change_that_raised_answers_the_envelope_and_its_key_applies_again(v1, monkeypatch):
    calls = []

    def flaky(call):
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("first try broke")
        return v1.routes.answers.ok({"ok": True})

    monkeypatch.setitem(v1.routes.HANDLERS, "agents.rescan", flaky)
    as_plain_program(v1)
    headers = {"X-Blackbox-Token": v1.bearer, "Idempotency-Key": "key-0001-retry"}
    first = v1.client.post("/api/v1/agents/rescan", content=b"{}", headers=headers)
    assert (first.status_code, first.json()["error"]["code"]) == (500, "internal")
    second = v1.client.post("/api/v1/agents/rescan", content=b"{}", headers=headers)
    assert second.status_code == 200 and "Idempotent-Replayed" not in second.headers
    assert len(calls) == 2


# -- the lookup's own bound (the security review, a Low on finding C): a flood of slow lookups must not fill the
# -- worker pool every handler shares, and a lookup that does not answer is could-not-tell, never a scope (LES-159)

def _slow_lookups(v1, monkeypatch, *, seconds: float, at_once: int):
    as_plain_program(v1)
    plain = v1.caller["asker"]
    released, inside, most = threading.Event(), [0], [0]
    lock = threading.Lock()

    def asker_of(request):
        with lock:
            inside[0] += 1
            most[0] = max(most[0], inside[0])
        try:
            released.wait(HOLD_SECONDS)
        finally:
            with lock:
                inside[0] -= 1
        return plain

    monkeypatch.setattr(v1.routes.scope, "asker_of", asker_of)
    monkeypatch.setattr(v1.routes, "LOOKUP_SECONDS", seconds, raising=False)
    monkeypatch.setattr(v1.routes, "LOOKUPS_AT_ONCE", at_once, raising=False)
    return released, most


def test_a_lookup_that_does_not_answer_in_time_is_an_unidentified_caller(v1, monkeypatch):
    released, _ = _slow_lookups(v1, monkeypatch, seconds=0.3, at_once=4)

    async def run() -> int:
        transport = httpx.ASGITransport(app=v1.app)
        async with httpx.AsyncClient(transport=transport, base_url=f"http://127.0.0.1:{BOUND_PORT}") as client:
            answer = await asyncio.wait_for(client.get("/api/v1/findings", headers={"X-Blackbox-Token": v1.bearer}),
                                            HOLD_SECONDS / 2)
            released.set()
            return answer.status_code

    try:
        assert asyncio.run(run()) == 401   # the owner's key, but nobody could tell who holds it
    finally:
        released.set()


def test_a_flood_of_slow_lookups_holds_no_more_than_its_own_share_of_threads(v1, monkeypatch):
    """The flood is bounded by the limiter the product's ``_caller`` builds (``LOOKUPS_AT_ONCE``, patched to 3): what
    is counted is its permits held at once, read from inside each lookup (BB-148: counting the threads that entered
    ``asker_of`` also counted calls from outside the limiter, and failed once in two sets)."""
    released, _threads = _slow_lookups(v1, monkeypatch, seconds=0.3, at_once=3)
    most, real_asker = [0], v1.routes.scope.asker_of

    def asker_counting_permits(request):
        most[0] = max(most[0], v1.app.state.v1_lookups.borrowed_tokens)   # the product's own limiter, read inside it
        return real_asker(request)
    monkeypatch.setattr(v1.routes.scope, "asker_of", asker_counting_permits)

    async def run() -> list[int]:
        transport = httpx.ASGITransport(app=v1.app)
        async with httpx.AsyncClient(transport=transport, base_url=f"http://127.0.0.1:{BOUND_PORT}") as client:
            answers = await asyncio.wait_for(asyncio.gather(*(client.get("/api/v1/health") for _ in range(12))),
                                             HOLD_SECONDS / 2)
            released.set()
            return [answer.status_code for answer in answers]

    try:
        assert all(code == 200 for code in asyncio.run(run()))   # health answers every caller, unidentified too
        assert 1 <= most[0] <= 3, most[0]   # the lookups ran under that limiter, never more than its permits
    finally:
        released.set()
