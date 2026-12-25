"""``bb.agent(name)``: protect your own agent or bot with the same judgement every coding agent gets.

Usage::

    bb = blackbox.connect(as_agent=True)
    agent = bb.agent("my-trading-bot")               # fail-open; on_unavailable="block" fails closed

    @agent.guard(tool="bash")                         # every call is checked before it runs
    def run_shell(command: str) -> str: ...

    verdict = agent.check("http", {"url": url})       # or ask yourself

The guard checks every argument the function runs with: defaults included, ``**kwargs`` at the top level, no
``self``. It runs the call on allow and flag, refuses it with :class:`errors.Blocked` on block, and on ask
waits up to ``ask_timeout`` seconds for the person (no answer is no; ``0``: never wait). It works on plain
and ``async`` functions. COOPERATIVE, NOT A BOUNDARY (S3): it guards what goes through it; Blackbox's hooks
and sandbox guard the rest.

Each check carries the label ``custom:<name>``: a developer's agent can never name a catalogue agent (and
borrow its rules). The engine binds the label to the calling program on first use (design P7, server side).
"""

from __future__ import annotations

import asyncio
import functools
import inspect
import re
import threading
import time
from typing import Any, Callable, Mapping, Optional, TypeVar

from . import errors
from .models import Verdict

#: A plain lowercase name: letters, digits and dashes, at most 48, starting with a letter or digit.
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,47}")
PREFIX = "custom:"
#: How often a guard asks whether the person answered an ask.
POLL_SECONDS = 0.5
Function = TypeVar("Function", bound=Callable[..., Any])


def _plain_value(value: object) -> object:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, (list, tuple)):
        return [_plain_value(item) for item in value]
    if isinstance(value, Mapping):
        return {str(key): _plain_value(item) for key, item in value.items()}
    return repr(value)


#: The names a method's or a classmethod's first parameter has: the object itself, never one of the call's arguments.
_OWN_OBJECT = ("self", "cls")


def _checked_arguments(signature: inspect.Signature, args: tuple, kwargs: Mapping[str, Any]) -> dict[str, object]:
    """What a guarded call is checked with: every argument the function runs with, by its parameter's name.

    WHY each step (a check judges only what it is sent): defaults are applied, so ``def run(command="rm -rf ~")``
    called as ``run()`` is checked with that command; ``**kwargs`` are flattened to the top level, where the engine's
    readers look (``{"command": ...}``, never ``{"kwargs": {"command": ...}}``); a method's ``self`` or a classmethod's
    ``cls`` is left out (it is the object, not an argument). ``*args`` stay a list under their own name. A keyword
    argument named like one of the function's own parameters (``run(command, /, **options)`` called with
    ``command=``) is refused with :class:`errors.Blocked`: flattened, it would stand over what really runs."""
    bound = signature.bind(*args, **kwargs)
    bound.apply_defaults()
    parameters = signature.parameters
    first = next(iter(parameters), None)
    checked: dict[str, object] = {}
    for name, value in bound.arguments.items():
        if name == first and name in _OWN_OBJECT:
            continue
        if parameters[name].kind is inspect.Parameter.VAR_KEYWORD:
            shadowing = sorted(str(key) for key in value if str(key) in parameters)
            if shadowing:
                raise errors.Blocked(f"a keyword argument named like the function's own parameter ({', '.join(shadowing)}) "
                                     "would hide what runs: not checked, not run")
            checked.update({str(key): _plain_value(item) for key, item in value.items()})
        else:
            checked[name] = _plain_value(value)
    return checked


class Agent:
    """One of your own agents, as Blackbox sees it. Build it with ``bb.agent(name)``."""

    def __init__(self, client, name: str, *, on_unavailable: str = "allow", ask_timeout: float = 0.0):
        if not isinstance(name, str) or not NAME.fullmatch(name):
            raise ValueError("an agent's name is lowercase letters, digits and dashes (at most 48), e.g. 'my-bot'")
        if on_unavailable not in ("allow", "block"):
            raise ValueError("on_unavailable is 'allow' or 'block'")
        self._client, self.name, self.label = client, name, PREFIX + name
        self.on_unavailable, self.ask_timeout = on_unavailable, float(ask_timeout)

    def __repr__(self) -> str:
        return f"<blackbox.Agent {self.label}>"

    def check(self, tool: str, args: Optional[Mapping[str, object]] = None, *, cwd: str = "",
              timeout: Optional[float] = None) -> Verdict:
        """Blackbox's verdict on one action of this agent (``AgentClient.check``'s fail-open policy)."""
        return self._client.check(tool, args, cwd=cwd, timeout=timeout, on_unavailable=self.on_unavailable,
                                  agent=self.label)

    def guard(self, function: Optional[Function] = None, *, tool: Optional[str] = None):
        """Check every call of *function* before it runs (a decorator, with or without ``tool=``)."""
        def wrap(target: Function) -> Function:
            name, signature = tool or target.__name__, inspect.signature(target)

            def judged(args: tuple, kwargs: dict) -> None:
                self._admit(self.check(name, _checked_arguments(signature, args, kwargs)))

            if inspect.iscoroutinefunction(target):
                @functools.wraps(target)
                async def guarded_async(*args: Any, **kwargs: Any) -> Any:
                    await asyncio.to_thread(judged, args, kwargs)
                    return await target(*args, **kwargs)
                return guarded_async  # type: ignore[return-value]

            @functools.wraps(target)
            def guarded(*args: Any, **kwargs: Any) -> Any:
                judged(args, kwargs)
                return target(*args, **kwargs)
            return guarded  # type: ignore[return-value]

        return wrap(function) if function is not None else wrap

    def _admit(self, verdict: Verdict) -> None:
        """Return when the call may run; raise :class:`errors.Blocked` when it may not."""
        if verdict.decision in ("allow", "flag"):
            return
        if verdict.decision == "ask" and verdict.ask_id and self._answered_yes(verdict.ask_id):
            return
        raise errors.Blocked(verdict.message or verdict.reason or "Blackbox refused this call", verdict=verdict,
                             base_url=getattr(self._client, "_engine_url", ""))

    def _answered_yes(self, ask_id: str) -> bool:
        """Wait up to ``ask_timeout`` for the person's answer to *ask_id*; only "allowed" is yes."""
        deadline, pause = time.monotonic() + self.ask_timeout, threading.Event()
        while True:
            state = next((ask.state for ask in self._client.permissions.asks.list().items if ask.id == ask_id), "")
            if state in ("allowed", "denied", "expired") or time.monotonic() >= deadline:
                return state == "allowed"
            pause.wait(POLL_SECONDS)


__all__ = ["NAME", "PREFIX", "Agent"]
