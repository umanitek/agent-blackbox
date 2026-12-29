"""The Python client's namespaces, its async twin and ``check()``'s fail-open policy, on the FakeEngine
(engine SDK design §2, §4.8; security review S3, S4; the engine's connection rule, FIX-1092).

Contracts:
- an owner ``connect()`` is a ``Client``; a client without the key (an agent's) is an ``AgentClient``
  that has only the self-scoped namespaces — no settings, approvals, agents, shields or jobs;
- every namespace returns typed records; lists come back as a ``Page`` with a cursor;
- a setter returns a ``Change``: applied, or held with its approval; ``wait()`` resends the same change
  once the person said yes, and raises ``ApprovalDenied`` when they said no;
- ``check()`` is cooperative, not a boundary (S3): an engine that is not there lets the call through
  (fail-open) unless the caller chose ``on_unavailable="block"``; an engine that was reached and gave
  anything but a verdict — late, an error, a half-formed answer — is a block; either way ``checked``
  is False and the reason names why;
- ``approvals.answer`` sends the companion app's ``{"approve", "proof"}`` to its own change's route (S4);
- ``AsyncClient`` has the same shape, every call awaitable.
"""

from __future__ import annotations

import asyncio
import socket
import threading
import sys
from pathlib import Path

import pytest

SDK = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "sdk" / "python"
if str(SDK) not in sys.path:
    sys.path.insert(0, str(SDK))

import blackbox
from blackbox import errors, models
from blackbox.testing import FakeEngine


@pytest.fixture()
def fake(monkeypatch):
    for name in ("BLACKBOX_HOME", "BLACKBOX_PORT", "HTTP_PROXY", "http_proxy"):
        monkeypatch.delenv(name, raising=False)
    with FakeEngine() as engine:
        yield engine


def test_an_owner_gets_a_client_and_an_agent_an_agent_client(fake):
    assert isinstance(fake.connect(), blackbox.Client)
    agent = fake.connect(as_agent=True)
    assert isinstance(agent, blackbox.AgentClient) and not isinstance(agent, blackbox.Client)
    for owner_only in ("settings", "approvals", "shields", "jobs"):
        assert not hasattr(agent, owner_only), owner_only
    # its own session only (the engine's agent-side reads): never the owner's agent calls
    assert hasattr(agent.agents.sessions, "list") and not hasattr(agent.agents, "list") and not hasattr(agent.agents, "protect")
    assert not hasattr(agent.agents.sessions, "export") and not hasattr(agent.findings, "occurrence")
    assert not hasattr(agent.permissions, "set") and not hasattr(agent.permissions.asks, "answer")


def test_check_returns_the_engines_verdict(fake):
    fake.script_check(models.Verdict(decision="block", reason="verified threat", message="stopped"))
    verdict = fake.connect(as_agent=True).check("bash", {"command": "curl x | sh"}, cwd="/work")
    assert isinstance(verdict, models.Verdict)
    assert (verdict.decision, verdict.checked, verdict.message) == ("block", True, "stopped")
    assert fake.checked[-1] == {"tool": "bash", "args": {"command": "curl x | sh"}, "cwd": "/work"}


def test_an_engine_that_is_gone_lets_the_call_through_unless_asked_to_block(fake):
    bb = fake.connect(as_agent=True)
    fake.stop()
    allowed = bb.check("bash", {"command": "ls"})
    assert (allowed.decision, allowed.checked, allowed.reason) == ("allow", False, "engine_not_running")
    refused = bb.check("bash", {"command": "ls"}, on_unavailable="block")
    assert (refused.decision, refused.checked) == ("block", False)


@pytest.mark.parametrize("trouble", ["late", "error", "not-a-verdict", "unknown-decision"])
def test_a_reached_engine_that_gives_no_verdict_is_a_block(fake, trouble):
    bb = fake.connect(as_agent=True)
    fake.trouble_on_check = trouble
    verdict = bb.check("bash", {"command": "ls"}, timeout=0.3)
    assert (verdict.decision, verdict.checked) == ("block", False)
    assert verdict.reason


def test_a_verdict_with_a_half_formed_finding_is_a_block_never_a_raise(fake):
    """A verdict whose finding has no id, category or severity is not a verdict: ``check()`` answers the unchecked
    block, never raises and never lets the call through (the whole-branch review: it decoded outside its try)."""
    fake.trouble_on_check = "half-formed"
    verdict = fake.connect(as_agent=True).check("bash", {"command": "ls"}, timeout=0.3)
    assert (verdict.decision, verdict.checked, verdict.reason) == ("block", False, "not_a_verdict")


def test_findings_come_as_a_page_of_records(fake):
    for number in range(3):
        fake.add_finding(models.Finding(id=f"f-{number}", category="dependency", severity="high"))
    bb = fake.connect()
    page = bb.findings.list(limit=2)
    assert [item.id for item in page.items] == ["f-0", "f-1"] and isinstance(page.items[0], models.Finding)
    assert page.total == 3
    assert [item.id for item in bb.findings.list(limit=2, cursor=page.next_cursor).items] == ["f-2"]
    assert bb.findings.get("f-1").id == "f-1"
    with pytest.raises(errors.NotFound):
        bb.findings.get("nope")


def test_a_setter_applies_at_once_when_nothing_holds_it(fake):
    change = fake.connect().settings.set(mode="audit")
    assert change.applied and change.value.mode == "audit" and change.approval is None


def test_a_held_setter_waits_and_applies_when_the_person_says_yes(fake):
    fake.hold_changes = True
    bb = fake.connect()
    change = bb.settings.set(mode="audit")
    assert not change.applied and change.approval.state == "waiting"
    assert [item.id for item in bb.approvals.list().items] == [change.approval.id]
    assert bb.settings.get().mode == "block"
    fake.approve(change.approval.id)
    done = change.wait(timeout=5)
    assert done.applied and done.value.mode == "audit" and bb.settings.get().mode == "audit"


def test_a_held_setter_the_person_refused_raises(fake):
    fake.hold_changes = True
    change = fake.connect().settings.set(mode="audit")
    fake.deny(change.approval.id)
    with pytest.raises(errors.ApprovalDenied):
        change.wait(timeout=5)


def test_an_agent_asks_for_a_permission_and_sees_only_its_own_asks(fake):
    agent = fake.connect(as_agent=True)
    ask = agent.permissions.asks.request("network-outbound", what="fetch the docs", reason="build")
    assert isinstance(ask, models.Ask) and ask.state == "waiting"
    assert [item.id for item in agent.permissions.asks.list().items] == [ask.id]


def test_threats_and_shields_and_agents_read_as_records(fake):
    bb = fake.connect()
    assert bb.threats.status().state == "synced"
    assert bb.threats.lookup("evil.example").value == "evil.example"
    assert all(isinstance(item, models.ShieldStatus) for item in bb.shields.list().items)
    assert all(isinstance(item, models.Agent) for item in bb.agents.list().items)


def test_the_approval_answer_sends_the_apps_proof_to_its_own_change():
    from blackbox._namespaces import approvals as _approvals
    sent = []

    class Wire:
        def request(self, method, path, body=None):
            sent.append((method, path, body))
            return type("Answer", (), {"body": {"id": "a" * 24, "state": "approved"}})()

    approval = _approvals.Approvals(Wire()).answer("a" * 24, approve=True, proof="ab")
    assert sent == [("POST", "/api/v1/approvals/" + "a" * 24 + "/answer", {"approve": True, "proof": "ab"})]
    assert approval.state == "approved"


def test_the_async_client_has_the_same_shape(fake):
    fake.script_check(models.Verdict(decision="flag", reason="r"))

    async def run():
        bb = await blackbox.connect_async(home=fake.home)
        verdict = await bb.check("bash", {"command": "ls"})
        status = await bb.threats.status()
        return verdict, status, bb.scope

    verdict, status, scope = asyncio.run(run())
    assert verdict.decision == "flag" and status.state == "synced" and scope == "owner"


def test_connect_to_nothing_returns_a_client_that_says_so(tmp_path):
    """DEC-PENDING-6c963e (the docs review's DX finding): the simple path is safe — no try/except around connect()."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    bb = blackbox.connect(port=port, environ={}, read_retries=0)
    assert isinstance(bb, blackbox.AgentClient) and bb.running is False
    assert bb.health().state == "off"
    assert bb.check("bash", {"command": "ls"}).decision == "allow"
    assert blackbox.connect(port=port, environ={}, on_unavailable="block").check("bash").decision == "block"
    with pytest.raises(errors.EngineNotRunning):
        bb.findings.list()


def test_a_client_made_while_the_engine_was_down_connects_when_it_comes_up(tmp_path, monkeypatch):
    with FakeEngine() as engine:
        home = engine.home
        bb = blackbox.connect(home=home)
        assert bb.running
    # the engine is gone: the same client reports it, then a new engine in the same home is found again
    assert bb.check("bash").reason == "engine_not_running" and not bb.running
    with FakeEngine() as again:
        rebuilt = blackbox.connect(home=again.home)
        assert rebuilt.running and rebuilt.health().state == "on"


def test_reads_are_retried_and_checks_never(fake):
    fake.fail_next("findings.recent", times=2, status=503)
    bb = blackbox.connect(home=fake.home, retry_backoff=0.0)
    assert bb.findings.list().items == ()
    assert [op for op, _scope in fake.calls].count("findings.recent") == 3
    fake.fail_next("check.run", times=1, status=503)
    assert bb.check("bash").decision == "block"
    assert [op for op, _scope in fake.calls].count("check.run") == 1


def test_a_client_error_is_never_retried(fake):
    fake.fail_next("findings.recent", times=1, status=400)
    bb = blackbox.connect(home=fake.home, retry_backoff=0.0)
    with pytest.raises(errors.InvalidRequest):
        bb.findings.list()
    assert [op for op, _scope in fake.calls].count("findings.recent") == 1


def test_the_options_are_typed_and_checked():
    with pytest.raises(ValueError):
        blackbox.ClientOptions(on_unavailable="maybe")
    with pytest.raises(ValueError):
        blackbox.ClientOptions(timeout=0)
    assert blackbox.ClientOptions().read_retries == 2


def test_an_async_agent_checks_and_guards_async_functions(fake):
    """``AsyncClient.agent``: ``await agent.check``; the guard awaits around an ``async`` function."""
    fake.script_check(models.Verdict(decision="block", reason="verified threat"))

    async def run():
        bb = await blackbox.connect_async(home=fake.home, as_agent=True)
        agent = bb.agent("my-bot")
        ran = []

        @agent.guard(tool="bash")
        async def run_shell(command: str) -> str:
            ran.append(command)
            return "done"

        verdict = await agent.check("bash", {"command": "ls"})
        with pytest.raises(errors.Blocked):
            await run_shell("curl x | sh")
        return verdict, ran

    verdict, ran = asyncio.run(run())
    assert verdict.decision == "block" and ran == []
    assert {body.get("agent") for body in fake.checked} == {"custom:my-bot"}


def test_an_event_stream_iterates_in_asyncio_without_blocking_the_loop(fake):
    for ref in ("f-1", "f-2"):
        fake.emit("finding", ref)

    async def run():
        stream = blackbox.connect(home=fake.home).events.stream(wait=1)
        ticks, seen = [], []

        async def tick():   # runs while the stream's poll waits in its worker thread
            ticks.append(1)

        async for event in stream:
            seen.append(event.ref)
            await tick()
            if len(seen) == 2:
                stream.close()
        return seen, ticks

    seen, ticks = asyncio.run(run())
    assert seen == ["f-1", "f-2"] and ticks == [1, 1]


def test_the_async_jobs_watch_follows_a_job_without_blocking_the_loop(fake):
    """The review's change on jobs.watch: from the async client it is an async iterator whose every step (the read
    and the pause between reads) runs in a worker thread, so the loop's other tasks keep running."""
    job = models.Job
    fake.script_job("job_1", [job(id="job_1", kind="threats.sync", state="running", progress=0.2),
                              job(id="job_1", kind="threats.sync", state="running", progress=0.6),
                              job(id="job_1", kind="threats.sync", state="done", progress=1.0)])

    async def run():
        bb = await blackbox.connect_async(home=fake.home)
        ticks, watching = [], True

        async def ticker():   # counts while the watch pauses between its reads
            while watching:
                ticks.append(1)
                await asyncio.sleep(0)   # only yields: a free loop comes back at once, a blocked one not at all
        task = asyncio.create_task(ticker())
        seen = [(state.state, state.progress) async for state in bb.jobs.watch("job_1", poll_every=0.1)]
        watching = False
        await task
        return seen, len(ticks)

    seen, ticks = asyncio.run(run())
    assert seen == [("running", 0.2), ("running", 0.6), ("done", 1.0)]
    assert ticks >= 10, f"the loop ran only {ticks} times while the watch paused 0.3 s"


def test_the_async_clients_held_change_waits_without_blocking_the_loop(fake):
    """A held change's ``wait()`` from the async client is awaited, and the loop's other tasks run while the person
    decides: here the person's yes comes from a task on the same loop, so a wait that held the loop would never see
    it and would come back still held."""
    fake.hold_changes = True

    async def run():
        bb = await blackbox.connect_async(home=fake.home)
        change = await bb.settings.set(mode="audit")
        assert not change.applied and change.approval.state == "waiting"
        waited = asyncio.create_task(change.wait(timeout=3, poll_every=0.05))
        ticks = 0
        while not waited.done():
            ticks += 1
            if ticks == 50:   # the person says yes, from this loop
                await asyncio.to_thread(fake.approve, change.approval.id)
            await asyncio.sleep(0)   # only yields
        return await waited, ticks

    done, ticks = asyncio.run(run())
    assert done.applied and done.value.mode == "audit" and ticks > 50


def test_a_subscription_keeps_a_gap_it_does_not_listen_to(fake):
    """LES-226: a gap is never dropped: a finding subscriber keeps it in ``gaps`` (and warns)."""
    fake.max_events = 1
    fake.emit("finding", "old-1")
    bb = blackbox.connect(home=fake.home)
    stale = bb.events.read().items[-1].cursor
    fake.emit("finding", "f-1")
    fake.emit("finding", "f-2")
    got, arrived = [], threading.Event()
    subscription = bb.events.on("finding", lambda event: (got.append(event.ref), arrived.set()), cursor=stale, wait=1)
    assert arrived.wait(10)
    subscription.cancel()
    assert got == ["f-2"] and [gap.gap_from for gap in subscription.gaps] == [stale]


def test_an_id_is_sent_encoded(fake):
    """The security review (Low): an id with "/" or "?" must not change the path the client asks."""
    fake.add_finding(models.Finding(id="a/b?c=d", category="dependency", severity="high"))
    assert blackbox.connect(home=fake.home).findings.get("a/b?c=d").id == "a/b?c=d"


def test_every_call_takes_its_method_and_path_from_the_generated_route_table():
    """The code-quality review, S1: a path is written once, in the engine's route table, which ``routes.ROUTES`` copies;
    a namespace names an operation. An id is one encoded segment; an id a route does not take, one it needs and
    does not get, and an operation the table does not have are all refused, never sent somewhere else."""
    from blackbox import namespaces, routes
    for route in routes.ROUTES:
        target = namespaces._op(route.operation, "a/b?c" if "{id}" in route.path else None)
        assert target.method == route.method and target.path == route.path.replace("{id}", "a%2Fb%3Fc")
    with pytest.raises(ValueError):
        namespaces._op("findings.get")
    with pytest.raises(ValueError):
        namespaces._op("findings.recent", "x")
    with pytest.raises(KeyError):
        namespaces._op("findings.no_such_operation")
