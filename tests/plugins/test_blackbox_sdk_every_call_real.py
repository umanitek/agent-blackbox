"""Every engine SDK call, given bad input, on the REAL engine (``-m integration``: it serves Blackbox's own app, so the
test VM only). The FakeEngine does not judge what it is sent, so this is where a call's bad input meets the engine's
own checks. Driven from ``plugins/blackbox/sdk/placement.json`` (``test_blackbox_sdk_every_call`` holds the rest).

For each parameter of each call (the Python client's signature; a TypeScript twin follows the same table), the call is
made with each of:

- a value of the wrong type (a word for a number, a switch, a list or a mapping);
- a negative number, and a huge one;
- odd strings: empty, a NUL, a path that climbs (``../../etc/passwd``), 20,000 characters, an emoji.

Held: a wrong type and a negative number are refused (by the client before sending: ``TypeError`` / ``ValueError``, or
by the engine: ``InvalidRequest``, 400), or, for an id, not found (404). Whatever the value, the engine never fails
(no 500), never goes away (a timeout, a lost connection, not running: its own outcome, "engine-away", never a
refusal), and still answers its health after the case; the client never raises anything but its typed errors.
WHY the health read after each case: the engine is the module's, so an input that hangs or ends it would otherwise
read as refused for every case after it, and the case to blame would go unnamed.
"""

from __future__ import annotations

import inspect

import pytest

from tests.plugins._blackbox_every_call import (CALLS, ENGINE_GAPS, NOT_HERE, QUICK, ROUTE, arguments, bad_inputs, first,
                                               kind_of, target)

import blackbox
from blackbox import errors

pytestmark = pytest.mark.integration
REFUSED = (TypeError, ValueError, errors.InvalidRequest, errors.TooLarge)


def _cases() -> list[tuple[str, str, str, object]]:
    """(call, parameter, why, value) for every parameter of every call."""
    import blackbox.client as client_module
    cases = []
    owner = client_module.Client(None)
    for path in sorted(set(CALLS) - NOT_HERE):
        method = target(owner, path)
        for parameter in list(inspect.signature(method).parameters.values()):
            if parameter.kind in (parameter.VAR_KEYWORD, parameter.VAR_POSITIONAL) or parameter.name in QUICK.get(path, {}):
                continue
            cases += [(path, parameter.name, why, value) for why, value in bad_inputs(kind_of(parameter.annotation))]
    marks = {gap: [pytest.mark.xfail(strict=True, reason=why)] for gap, why in ENGINE_GAPS.items()}
    return [pytest.param(*case, id=f"{case[0]}-{case[1]}-{case[2]}-{n}", marks=marks.get(case[:3], []))
            for n, case in enumerate(cases)]


CASES = _cases()


@pytest.fixture(scope="module")
def engine(tmp_path_factory, request):
    from _real_engine import real_engine
    with real_engine(tmp_path_factory.mktemp("real"), request) as home:
        yield home


def _outcome(call) -> tuple[str, str]:
    try:
        first(call())   # a generator's first step is the call
    except REFUSED as refused:
        return "refused", getattr(refused, "param", "") or type(refused).__name__
    except errors.NotFound:
        return "not-found", ""
    except errors.EngineUnavailable as away:   # a timeout, a lost connection, not running, starting: never a refusal
        return "engine-away", f"{type(away).__name__}: {away}"
    except errors.EngineError as failed:
        return ("server-error" if (failed.status or 500) >= 500 else "refused"), failed.message
    except errors.BlackboxError as other:
        return "refused", type(other).__name__   # another typed refusal of the engine's: a scope, a conflict …
    except Exception as crashed:  # health: allow BLE001 -- WHY: what the test looks for is any raw error
        return "crash", f"{type(crashed).__name__}: {crashed}"
    return "answered", ""


@pytest.mark.parametrize("path, parameter, why, value", CASES)
def test_a_call_given_bad_input_is_refused_and_never_fails(path, parameter, why, value, engine):
    bb = blackbox.connect(home=engine, read_retries=0, timeout=40,
                          as_agent="owner" not in ROUTE[CALLS[path]["op"]].scopes)
    method = target(bb, path)
    args, kwargs = arguments(path, CALLS[path], method)
    names = [p.name for p in inspect.signature(method).parameters.values()
             if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)]
    if parameter in names and names.index(parameter) < len(args):
        args[names.index(parameter)] = value
    else:
        kwargs[parameter] = value
    outcome, detail = _outcome(lambda: method(*args, **kwargs))
    assert outcome not in ("server-error", "crash", "engine-away"), (path, parameter, why, outcome, detail)
    health = blackbox.connect(home=engine, read_retries=0, timeout=10).health()
    assert health.state not in ("off", "starting"), ("the engine is away after", path, parameter, why, health.state)
    if why in ("wrong type", "negative"):
        assert outcome in ("refused", "not-found"), (path, parameter, why, outcome, detail)
