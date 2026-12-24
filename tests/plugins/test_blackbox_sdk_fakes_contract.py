"""Both FakeEngines (Python ``blackbox.testing``, TypeScript ``testing.ts``) answer every public v1 operation, or name
why not, so an SDK user can test any call against them (DEC-348).

Contracts:

* ``SERVED`` and ``NOT_SERVED`` (operation -> reason) together are exactly the public contract (the client's route
  table), apart, every reason said; the TypeScript fake's two are the Python fake's;
* an operation the fake has no behaviour of its own for answers the spec's example (every field there), which the
  client reads as the route's record, or what the test scripted for it (``answer(operation, record)``);
* a change is recorded (``changes``: the operation and its body) and, with ``hold_changes``, one that may wait for the
  person answers 428 until it is approved, as the fake's own held changes do.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
TS = REPO / "plugins" / "blackbox" / "sdk" / "typescript"
TSX = REPO / "node_modules" / ".bin" / "tsx"
if str(REPO / "plugins" / "blackbox" / "sdk" / "python") not in sys.path:
    sys.path.insert(0, str(REPO / "plugins" / "blackbox" / "sdk" / "python"))

from blackbox import models
from blackbox.routes import ROUTES
from blackbox.testing import FakeEngine

HAS_NODE = TSX.exists() and shutil.which("node") is not None
PUBLIC = {route.operation for route in ROUTES}
BY_OP = {route.operation: route for route in ROUTES}


def test_the_fake_serves_every_public_operation_or_says_why_not():
    served, not_served = set(FakeEngine.SERVED), dict(getattr(FakeEngine, "NOT_SERVED", {}))
    assert served | set(not_served) == PUBLIC, sorted(PUBLIC - served - set(not_served))
    assert not served & set(not_served)
    assert all(isinstance(reason, str) and len(reason.split()) >= 4 for reason in not_served.values())


@pytest.mark.skipif(not HAS_NODE, reason="tsx/node not installed")
def test_the_typescript_fake_serves_and_leaves_out_what_the_python_fake_does():
    printed = subprocess.run(
        [str(TSX), "-e", 'import { SERVED, NOT_SERVED } from "./src/testing.ts";'
                         "console.log(JSON.stringify({ served: [...SERVED], notServed: NOT_SERVED }));"],
        cwd=TS, capture_output=True, text=True, timeout=60, check=True).stdout
    found = json.loads(printed)
    assert sorted(found["served"]) == sorted(FakeEngine.SERVED)
    assert found.get("notServed") == dict(getattr(FakeEngine, "NOT_SERVED", {}))


def _path(route) -> str:
    return route.path.replace("{id}", "x")


def _default_ops(method: str) -> list[str]:
    """The public operations of *method* the fake answers by default: not one it has a behaviour of its own for
    (``OWN``), nor one it does not serve."""
    own, left_out = set(getattr(FakeEngine, "OWN", ())), set(getattr(FakeEngine, "NOT_SERVED", {}))
    return sorted(op for op in PUBLIC - own - left_out if BY_OP[op].method == method)


@pytest.mark.parametrize("operation", _default_ops("GET"))
def test_every_read_without_a_behaviour_of_its_own_answers_its_record(operation):
    route = BY_OP[operation]
    with FakeEngine() as fake:
        answer = fake.connect().request("GET", _path(route))
    assert answer.status == 200
    model = getattr(models, route.response)
    items = answer.body["items"] if route.many else [answer.body]
    for item in items:
        assert isinstance(model.from_json(item), model)


@pytest.mark.parametrize("operation", _default_ops("POST"))
def test_every_post_without_a_behaviour_of_its_own_answers_and_a_change_is_recorded_and_held_when_asked(operation):
    route = BY_OP[operation]
    with FakeEngine() as fake:
        bb = fake.connect()
        done = bb.request("POST", _path(route), body={"marker": operation})
        assert done.status == 200
        # a POST that changes nothing (a hook event is judged, like a check) is answered, never recorded as a change
        assert fake.changes == ([(operation, {"marker": operation})] if route.changes else [])
        if route.may_hold:
            fake.hold_changes = True
            held = bb.request("POST", _path(route), body={"marker": "again"})
            assert held.status == 428 and held.body["approval"]["state"] == "waiting"


def test_a_scripted_answer_is_what_the_fake_answers():
    route = next(BY_OP[op] for op in _default_ops("GET") if not BY_OP[op].many)
    model = getattr(models, route.response)
    with FakeEngine() as fake:
        scripted = model.from_json(fake.example(route.operation))
        fake.answer(route.operation, scripted)
        assert model.from_json(fake.connect().request("GET", _path(route)).body) == scripted


def test_both_fakes_answer_the_examples_the_contract_generates():
    from _blackbox_loader import load_blackbox
    contract = load_blackbox("engine.contract")
    for path, text in ((contract.PYTHON_EXAMPLES_FILE, contract.python_examples_text()),
                       (contract.TYPESCRIPT_EXAMPLES_FILE, contract.typescript_examples_text())):
        assert path.read_text(encoding="utf-8") == text, "run: python -m plugins.blackbox.engine.contract"
