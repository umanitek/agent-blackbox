"""``AsyncClient``: the same client, every call awaitable (design §2: sync and async have one shape).

Usage::

    bb = await blackbox.connect_async()
    verdict = await bb.check("bash", {"command": "ls"})
    page = await bb.findings.recent(limit=20)
    async for job in bb.jobs.watch(job_id):   # an iterator of the sync client is an async iterator here
        print(job.state, job.progress)
    bb.scope                                  # plain attributes stay plain

WHY a wrapper and not a second client: one implementation of the connection rule, the proof and the
fail-open policy. Each call runs the synchronous client in a worker thread (``asyncio.to_thread``), so an
event loop never waits on the engine; namespaces are wrapped the same way, all the way down. A method that yields
(``jobs.watch``) becomes an async iterator whose every step — the read and the pause before it — runs in a worker
thread too: awaiting the call alone would hand back the sync generator, and iterating that would block the loop.
Editors and type checkers read the generated stub beside this file (``aio.pyi``, by ``build_async_stub.py``): every
awaitable with its real types, the agent client (``AsyncAgentClient``) apart from the owner's.
"""

from __future__ import annotations

import asyncio
import functools
import inspect
from typing import Any, AsyncIterator, Generic, Iterator, TypeVar

from . import client
from .namespaces import _Namespace
from .pages import POLL_SECONDS, Change

#: Attributes passed through as they are (values, not calls). ``idempotency_key`` is a context manager: its key is a
#: context variable, and ``asyncio.to_thread`` copies the context, so a change awaited inside carries it.
_PLAIN = frozenset({"home", "scope", "idempotency_key"})


class _Awaitable:
    """Wraps an object so its methods return coroutines and its namespaces are wrapped too. Any other attribute (a
    property's value: ``running``, ``options``, ``owner_unavailable``) is returned as it is. WHY only namespaces: a
    wrapped value is always truthy, so ``if bb.running`` read true with no engine at all."""

    PLAIN: frozenset[str] = _PLAIN

    def __init__(self, wrapped: Any):
        self._wrapped = wrapped

    def __getattr__(self, name: str) -> Any:
        value = getattr(self._wrapped, name)
        if name in self.PLAIN or name.startswith("_"):
            return value
        if inspect.isgeneratorfunction(value):
            @functools.wraps(value)
            def steps(*args: Any, **kwargs: Any) -> AsyncIterator[Any]:
                return _off_the_loop(value(*args, **kwargs))   # nothing runs until the first step is awaited
            return steps
        if callable(value):
            @functools.wraps(value)
            async def call(*args: Any, **kwargs: Any) -> Any:
                answer = await asyncio.to_thread(value, *args, **kwargs)
                return AsyncChange(answer) if isinstance(answer, Change) else answer
            return call
        return _Awaitable(value) if isinstance(value, _Namespace) else value

    def __repr__(self) -> str:
        return f"<async {self._wrapped!r}>"


async def _off_the_loop(steps: Iterator[Any]) -> AsyncIterator[Any]:
    """*steps*, each ``next`` in a worker thread (as ``Page.aiter_all``)."""
    done = object()
    while (item := await asyncio.to_thread(next, steps, done)) is not done:
        yield item


#: The record a change answers with (the stub types ``AsyncChange[models.Agent]`` and the like).
_Record = TypeVar("_Record")


class AsyncChange(Generic[_Record]):
    """A change's result from the async client: ``applied``, ``value`` and ``approval`` as :class:`~pages.Change`'s,
    and ``await change.wait()``. WHY its own wait and not the sync one in a thread: a person can take minutes, and a
    worker thread held for each waiting change starves the loop's thread pool; here each ask runs in a thread and the
    pause between asks is the loop's own (``asyncio.sleep``), so nothing is held while the person decides."""

    def __init__(self, change: Change):
        self._change = change

    @property
    def applied(self) -> bool:
        return self._change.applied

    @property
    def value(self) -> Any:
        return self._change.value

    @property
    def approval(self) -> Any:
        return self._change.approval

    @property
    def replayed(self) -> bool:
        """True when the engine answered with the first outcome of a change sent before with the same key."""
        return self._change.replayed

    async def wait(self, *, timeout: float = 120.0, poll_every: float = POLL_SECONDS) -> AsyncChange:
        """:meth:`pages.Change.wait`, awaited: the change resent and applied once the person said yes; ApprovalDenied /
        ApprovalExpired when they said no or it ran out; this held change again when *timeout* passes first."""
        if not self._change.waits:
            return self
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while True:
            done = await asyncio.to_thread(self._change._next)
            if done is not None:
                return AsyncChange(done)
            if loop.time() >= deadline:
                return self
            await asyncio.sleep(poll_every)

    def __repr__(self) -> str:
        return f"<async {self._change!r}>"


class AsyncAgent(_Awaitable):
    """An awaitable :class:`~agent.Agent`: ``await agent.check(...)``; ``guard`` stays as it is (it already
    awaits around ``async`` functions)."""

    PLAIN = frozenset({"name", "label", "guard", "on_unavailable", "ask_timeout"})


class AsyncClient(_Awaitable):
    """An awaitable :class:`~client.Client` or :class:`~client.AgentClient`."""

    def agent(self, name: str, **options: Any) -> AsyncAgent:
        """``bb.agent(name)``, awaitable (no I/O happens here, so it is not a coroutine)."""
        return AsyncAgent(self._wrapped.agent(name, **options))


#: The agent client's async name, as the type stub (``aio.pyi``) types it apart from the owner's. WHY the same class at
#: runtime: one wrapper serves both, as one synchronous client class (``Client`` extends ``AgentClient``) does.
AsyncAgentClient = AsyncClient


async def connect_async(**kwargs: Any) -> AsyncClient:
    """:func:`client.connect` without blocking the event loop."""
    return AsyncClient(await asyncio.to_thread(functools.partial(client.connect, **kwargs)))


__all__ = ["AsyncAgent", "AsyncAgentClient", "AsyncChange", "AsyncClient", "connect_async"]
