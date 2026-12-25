"""Every engine SDK call, made on the FakeEngine, as the program that uses it would (the founder's tracker of SDK test
gaps, 2026-12-24: of 122 calls, 8 had no test and 45 only engine-side ones). Driven from the one table of the calls'
places (``plugins/blackbox/sdk/placement.json``), so a call added there is held here too. The Python client here; the
TypeScript client's twin is ``test_blackbox_sdk_every_call_ts``. Bad inputs need the engine's own checks:
``test_blackbox_sdk_every_call_real`` (the real engine, ``-m integration``).

Held for every call:

- it reaches its v1 operation, its answer decodes into the record the route table names (a page of them for a list;
  a change's applied value), and a change sends only fields of its request record;
- an owner-only call is refused to an agent: the engine refuses the agent's raw request (403), and the person's client
  without the owner key refuses the call itself, before sending anything;
- a change the engine may hold comes back held (``applied`` False, its approval) and, once the person said yes,
  ``wait()`` resends it and it applies;
- an engine that is starting, gone, or too slow gives the call its typed error, never a hang or a raw one;
- a list, a mapping or a switch the client builds the request from refuses the wrong type itself (``TypeError`` naming
  the parameter, nothing sent): a word is never split into letters, ``bool("yes")`` never turns it on, and a word given
  for a mapping or a record never ends in an ``AttributeError``.

One FakeEngine serves the module (each one takes half a second to stop); each test undoes what it changes on it.
"""

from __future__ import annotations

import inspect
import json
import shutil
import socket
import threading
import time
import uuid

import pytest

from tests.plugins._blackbox_every_call import AGENT_CALLS, CALLS, NOT_MADE, ROUTE, arguments, kind_of, make, record_of, target

import blackbox
from blackbox import discovery, errors, models, namespaces
from blackbox.pages import Change, Page
from blackbox.testing import FakeEngine

MADE = sorted(set(CALLS) - NOT_MADE)
NOT_SERVED = FakeEngine.NOT_SERVED
#: The calls the fake can not answer as the engine does (it does not serve their operation, each with its reason).
SERVED = [path for path in MADE if CALLS[path]["op"] not in NOT_SERVED]
OWNER_ONLY = [path for path in MADE if path not in AGENT_CALLS]
HOLDABLE = [path for path in SERVED if ROUTE[CALLS[path]["op"]].may_hold]
#: An event stream rides out an engine that is away or late and goes on from its cursor (events' own tests hold it):
#: it never raises, so the engine-away and engine-late tests make every other call.
RESUMES = {"events.stream"}
SESSION = "claude-code:0000000000000001"   # the session the fake is seeded with
#: Calls whose id must be one the fake holds (it answers 404 for any other, as the engine does).
IDS = {"findings.get": ["f-1"], "agents.sessions.get": [SESSION], "agents.sessions.actions": [SESSION],
       "jobs.get": ["job-1"], "jobs.watch": ["job-1"], "jobs.wait": ["job-1"], "agents.process": [4242]}


@pytest.fixture(scope="module")
def fake():
    with FakeEngine() as engine:
        engine.add_finding(models.Finding(id="f-1", title="a finding"))
        engine.script_job("job-1", [models.Job(id="job-1", kind="sync", state="done")])
        yield engine


def _entry(path: str, fake: FakeEngine) -> dict:
    entry = dict(CALLS[path])
    if path in IDS:
        entry["args"] = IDS[path] + list(entry.get("args", []))[len(IDS[path]):]
    if path == "approvals.get":   # a change the fake holds: its approval (a change no test sent before, so the fake
        fake.hold_changes = True  # has no yes for it already)
        try:
            held = fake.connect().shields.files.remove(f"~/Private/{uuid.uuid4().hex[:8]}")
        finally:
            fake.hold_changes = False
        entry["args"] = [held.approval.id]
    return entry


def _agent_only(path: str) -> bool:
    return "owner" not in ROUTE[CALLS[path]["op"]].scopes


def _client(fake: FakeEngine, path: str):
    """The client a call is made on: an agent's for a route only agents may use, the person's for every other."""
    return fake.connect(as_agent=True) if _agent_only(path) else fake.connect()


def _request_fields(operation: str) -> set[str] | None:
    """The field names of *operation*'s request record (the engine's contract), or None when it takes none."""
    from _blackbox_loader import load_blackbox
    engine = load_blackbox("engine")
    route = next(each for each in engine.contract.ROUTES if each.operation == operation)
    if not route.request or route.request not in engine.models.MODELS:
        return None
    return {fact.name for fact in engine.models.fields_of(engine.models.MODELS[route.request])}


def _keyless(fake: FakeEngine, home) -> blackbox.Client:
    """The person's client on *fake* with no owner key it may use (a home holding the engine's record only)."""
    home.mkdir()
    (home / discovery.RECORD_FILE).write_text((fake.home / discovery.RECORD_FILE).read_text(encoding="utf-8"),
                                              encoding="utf-8")
    return blackbox.connect(home=home)


@pytest.mark.parametrize("path", SERVED)
def test_each_call_reaches_its_operation_and_decodes_its_answer(path, fake):
    entry, record, route = _entry(path, fake), record_of(CALLS[path]["op"]), ROUTE[CALLS[path]["op"]]
    if path == "events.stream":
        fake.emit("finding", "f-1", "a finding")   # a stream's first item is an event
    calls, changes = len(fake.calls), len(fake.changes)
    answer = make(_client(fake, path), path, entry)
    assert entry["op"] in [operation for operation, _scope in fake.calls[calls:]], (path, fake.calls[calls:])
    value = answer.value if isinstance(answer, Change) else answer
    if isinstance(answer, Change):
        assert answer.applied, path
    if route.many and not isinstance(value, record):   # a page (a stream's or a job watch's first item is one record)
        assert isinstance(value, Page) and all(isinstance(item, record) for item in value.items), (path, value)
    else:
        assert isinstance(value, record), (path, type(value))
    fields = _request_fields(entry["op"]) or set()
    for operation, body in fake.changes[changes:]:
        assert operation != entry["op"] or set(body) <= fields, (path, set(body) - fields)


@pytest.mark.parametrize("path", [path for path in MADE if CALLS[path]["op"] in NOT_SERVED])
def test_a_call_the_fake_does_not_serve_reaches_its_operation_and_gets_the_typed_error(path, fake):
    calls = len(fake.calls)
    with pytest.raises(errors.BlackboxError) as raised:
        make(fake.connect(), path, CALLS[path])
    assert CALLS[path]["op"] in [operation for operation, _scope in fake.calls[calls:]]
    assert raised.value.code == "internal"


@pytest.mark.parametrize("path", OWNER_ONLY)
def test_an_owner_only_call_is_refused_to_an_agent_by_the_engine_and_by_the_client(path, fake, tmp_path):
    op = CALLS[path]["op"]
    route = ROUTE[op]
    target = namespaces._op(op, "x" if "{id}" in route.path else None)
    with pytest.raises((errors.ScopeRefused, errors.NotAuthorized)):
        fake.connect(as_agent=True).request(target.method, target.path, body={} if route.method == "POST" else None)
    keyless = _keyless(fake, tmp_path / "home")
    assert keyless.scope == "agent"
    calls = len(fake.calls)
    with pytest.raises(errors.NotAuthorized):
        make(keyless, path, _entry(path, fake))
    assert [operation for operation, _scope in fake.calls[calls:] if operation == op] == [], "sent without the key"


@pytest.mark.parametrize("path", HOLDABLE)
def test_a_change_the_engine_holds_waits_for_the_person_and_then_applies(path, fake):
    fake.hold_changes = True
    try:
        held = make(fake.connect(), path, _entry(path, fake))
    finally:
        fake.hold_changes = False
    assert isinstance(held, Change) and held.applied is False and held.approval is not None, path
    fake.approve(held.approval.id)
    done = held.wait(timeout=5, poll_every=0.05)
    assert done.applied is True, path
    assert isinstance(done.value, (record_of(CALLS[path]["op"]), Page)), path


@pytest.mark.parametrize("path", MADE)
def test_an_engine_still_starting_gives_each_call_its_typed_error(path, fake):
    op = CALLS[path]["op"]
    bb = blackbox.connect(home=fake.home, read_retries=0, as_agent=_agent_only(path))
    entry = _entry(path, fake)   # before the engine turns to starting: it may make a change of its own (approvals.get)
    fake.fail_next(op, status=503, code="engine_starting")
    try:
        with pytest.raises(errors.EngineStarting):
            make(bb, path, entry)
    finally:
        fake._failures.pop(op, None)   # a call that did not send it leaves no failure for the next test


def _gone(fake, home):
    """*home* holding the fake's record and key, the record naming a port nothing listens on: the engine is gone."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    record = json.loads((fake.home / discovery.RECORD_FILE).read_text(encoding="utf-8"))
    (home / discovery.RECORD_FILE).write_text(json.dumps({**record, "port": port}), encoding="utf-8")
    shutil.copy2(fake.home / discovery.KEY_FILE, home / discovery.KEY_FILE)   # the owner's key: gone, not keyless
    return home


@pytest.mark.parametrize("path", sorted(set(MADE) - RESUMES))
def test_an_engine_that_is_gone_gives_each_call_engine_not_running(path, fake, tmp_path):
    bb = blackbox.connect(home=_gone(fake, tmp_path), read_retries=0, as_agent=_agent_only(path))
    with pytest.raises(errors.EngineNotRunning):
        make(bb, path, _entry(path, fake))


@pytest.mark.parametrize("as_agent", [False, True], ids=["owner", "agent"])
@pytest.mark.parametrize("on_unavailable", ["allow", "block"])
def test_an_agents_check_with_the_engine_down_answers_its_unchecked_verdict_and_never_raises(
        on_unavailable, as_agent, fake, tmp_path):
    """Agent.check is fail-open by default: no engine is "not there", and the work goes on (on_unavailable="block"
    stops it instead). Either way the verdict says it was not checked and why, and nothing raises."""
    bb = blackbox.connect(home=_gone(fake, tmp_path), read_retries=0, as_agent=as_agent)
    verdict = bb.agent("my-bot", on_unavailable=on_unavailable).check("exec", {"command": "ls"})
    assert (verdict.decision, verdict.checked, verdict.reason) == (on_unavailable, False, "engine_not_running")


@pytest.mark.parametrize("path", sorted(set(MADE) - RESUMES))
def test_an_engine_too_slow_to_answer_gives_each_call_engine_timeout_in_time(path, fake, monkeypatch):
    bb = blackbox.connect(home=fake.home, read_retries=0, timeout=0.3, as_agent=_agent_only(path))
    entry = _entry(path, fake)   # before the engine turns slow: it may make a change of its own (approvals.get)
    answer, released = fake._answer, threading.Event()

    def slow(method, raw, token, body):   # every answer but the connection's own health read, late
        if not raw.startswith("/api/v1/health"):
            released.wait(1.5)
        return answer(method, raw, token, body)
    monkeypatch.setattr(fake, "_answer", slow)
    started = time.monotonic()
    try:
        with pytest.raises(errors.EngineTimeout):
            make(bb, path, entry)
        assert time.monotonic() - started < 1.4, "the call waited for the engine past its own timeout"
    finally:
        released.set()


#: The switches the client turns into the body itself (every other switch goes as given and the engine judges it).
SWITCHES = {("protection.set", "stopped"), ("approvals.answer", "approve"), ("shields.network.posture.set_tamper_guard", "on")}


def _typed_parameters() -> list:
    """(call, parameter, wrong value) for every list or mapping parameter of every call, and each of :data:`SWITCHES`."""
    owner = blackbox.Client(None)
    found = []
    for path in MADE:
        for parameter in inspect.signature(target(owner, path)).parameters.values():
            kind = kind_of(parameter.annotation)
            if kind == "list":
                found += [(path, parameter.name, "a-word"), (path, parameter.name, [None])]
            elif kind == "map":
                found += [(path, parameter.name, "a-word"), (path, parameter.name, ["a", "list"])]
            elif (path, parameter.name) in SWITCHES:
                found.append((path, parameter.name, "yes"))
    return [pytest.param(*each, id=f"{each[0]}-{each[1]}-{n}") for n, each in enumerate(found)]


@pytest.mark.parametrize("path, parameter, wrong", _typed_parameters())
def test_a_list_mapping_or_switch_of_the_wrong_type_is_refused_before_anything_is_sent(path, parameter, wrong, fake):
    op = CALLS[path]["op"]
    bb = fake.connect(as_agent=True) if _agent_only(path) else fake.connect()
    method = target(bb, path)
    args, kwargs = arguments(path, _entry(path, fake), method)
    names = [p.name for p in inspect.signature(method).parameters.values()
             if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)]
    if parameter in names and names.index(parameter) < len(args):
        args[names.index(parameter)] = wrong
    else:
        kwargs[parameter] = wrong
    calls = len(fake.calls)
    with pytest.raises(TypeError, match=parameter):
        method(*args, **kwargs)
    assert [operation for operation, _scope in fake.calls[calls:] if operation == op] == [], "it was sent"
