"""``connect()`` and the clients: the one connection rule.

Usage::

    import blackbox
    bb = blackbox.connect()                 # never raises because the engine is down
    bb.running                                  # False while no engine answers; it connects on the next call
    bb.check("bash", {"command": "ls"})         # a Verdict, never an exception (fail-open policy: check's doc)
    bb = blackbox.connect(as_agent=True)    # code an agent runs: never reads the key, agent scope
    bb = blackbox.connect(timeout=2.0, read_retries=1, on_unavailable="block")   # typed options (ClientOptions)

How a connection is made, in order:

1. **Home.** ``home=``, else ``BLACKBOX_HOME``; else the engine on ``port=`` / ``BLACKBOX_PORT`` / 9700 is
   asked (``GET /api/v1/health``) and the home it names is believed only when that home's record names
   the same port — and, for an owner client, only when it is the expected home ``<HERMES_HOME>/blackbox``, a
   profile's ``<root>/profiles/<name>`` folded to its root (:func:`discovery.expected_homes`; J14: any program can
   set up a home and a key of its own).
2. **Record.** ``<home>/engine.json`` gives the port and the instance.
3. **Proof, then credential — on every connection.** An owner client reads ``<home>/dashboard-change.key``.
   Every request it makes opens a connection, asks the engine to sign a fresh nonce for the recorded port
   and instance ON that connection, and only then sends the bearer derived from the key (never the key
   itself) on it (``transport``, J13). A key it may not use (missing, refused by an agent's sandbox,
   readable by others) gives agent scope — still a :class:`Client`, whose owner calls raise ``NotAuthorized`` saying
   why: no secret is sent at all.
4. **Version.** An engine older than :data:`MIN_ENGINE_VERSION` is :class:`EngineTooOld`.

When no engine answers (nothing listens, only an ordinary site, or not in time), or it is starting, ``connect()`` returns a
client: ``running`` is False, ``why_not_running`` says why, ``check()`` follows ``on_unavailable``, and any other call
connects again or raises :class:`errors.EngineNotRunning`. An engine that answers but can not prove itself, or is too
old, IS an error at ``connect()``: it is wrong, not down. Pass ``home=`` (or ``BLACKBOX_HOME``) for an owner client
while the engine is down; asked by port, a down engine names no home.

A 401, or a connection that can not prove itself with the key held, re-reads the record and the key once (the engine
restarted with a new key), proves again, and retries once. Reads (GET) are retried up to ``read_retries`` times when the
engine is restarting, late, busy or failing in a retryable way; a change and a ``check()`` never are. Each retry waits
what the engine asked for (``Retry-After``), else a jittered backoff; a wait past ``retry_budget`` raises at once. The
token lives in memory only and is never shown.
"""

from __future__ import annotations

import contextlib
import logging
import os
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Iterator, Literal, Mapping, Optional, overload

from . import discovery, errors, events, namespaces
from ._engine_floor import API, HEALTH_PATH, MIN_ENGINE_VERSION
from ._link import Link
from .errors import MAX_BACKOFF
from .models import Health, Verdict
from .transport import _CHANGE_KEY, IDEMPOTENCY_KEY_HEADER, Answer, new_idempotency_key

if TYPE_CHECKING:
    from .agent import Agent

CHECK_PATH = namespaces._op("check.run").path   # the route table (S1)
ALLOW, BLOCK = "allow", "block"
#: The decisions a verdict may carry; anything else is not a verdict.
DECISIONS = frozenset({"allow", "flag", "ask", "block"})
OWNER, AGENT = "owner", "agent"
log = logging.getLogger("blackbox")


@dataclass(frozen=True)
class ClientOptions:
    """How a client talks to the engine. ``timeout``: seconds per request. ``read_retries``: how many times a
    read is asked again after a retryable failure (never a change, never a check). ``retry_backoff``: the
    first pause in seconds, doubled each time, capped at :data:`MAX_BACKOFF` and jittered (a random wait up to
    it). ``retry_budget``: the most seconds one read waits in all; an engine asking for a longer wait (its
    ``Retry-After``) is answered with the error at once, its ``retry_after`` set. ``on_unavailable``: what
    ``check()`` does when no engine is there ("allow" — fail-open — or "block")."""

    timeout: float = 5.0
    read_retries: int = 2
    retry_backoff: float = 0.25
    retry_budget: float = 10.0
    on_unavailable: str = ALLOW

    def __post_init__(self) -> None:
        if self.on_unavailable not in (ALLOW, BLOCK):
            raise ValueError("on_unavailable is 'allow' or 'block'")
        if self.timeout <= 0 or self.read_retries < 0 or self.retry_backoff < 0 or self.retry_budget < 0:
            raise ValueError("timeout must be positive; read_retries, retry_backoff and retry_budget not negative")


class AgentClient:
    """A client with no secret: what code an agent runs may use (the engine's connection rule). The engine names
    the caller from its connection and answers only about itself. Namespaces: ``check``, ``findings`` (its
    own), ``events`` (its own), ``agents`` (its own sessions: ``agents.sessions``), ``permissions`` (its own, and its
    asks: ``permissions.asks``), ``threats`` (status, lookup), ``agent()``."""

    def __init__(self, link: Link):
        self._link = link
        self.findings = self._findings()
        self.events = events.Events(self)
        self.agents = namespaces.OwnAgents(self)   # its own session (the person's client: every one)
        self.permissions = self._permissions()
        self.threats = self._threats()

    def _findings(self) -> namespaces.AgentFindings:
        return namespaces.AgentFindings(self)

    def _permissions(self) -> namespaces.AgentPermissions:
        return namespaces.AgentPermissions(self)

    def _threats(self) -> namespaces.Threats:
        return namespaces.Threats(self)

    @property
    def home(self) -> Optional[Path]:
        return self._link.home

    @property
    def options(self) -> ClientOptions:
        return self._link.options

    @property
    def owner_unavailable(self) -> str:
        """Why this client is not an owner although it was not asked to be an agent ("" when nothing stops it)."""
        return self._link.owner_unavailable

    @property
    def _engine_url(self) -> str:
        """The proven engine's address ("" before it answered): the help link of an error raised on its verdict."""
        return self._link.transport.base_url if self._link.transport is not None else ""

    @property
    def running(self) -> bool:
        """True once the engine answered and proved itself (and until a call finds it gone)."""
        return self._link.transport is not None

    @property
    def why_not_running(self) -> str:
        """"" while connected, else why not (``errors.NOT_CONNECTED_WHY``): read it instead of asking the engine again."""
        return "" if self.running else self._link.why_not_running

    @property
    def scope(self) -> str:
        """"owner" while this client holds the owner key (or, not connected yet, one waits for it), else "agent"."""
        link = self._link
        return OWNER if link.token or (link.transport is None and link.owner_expected) else AGENT

    def __repr__(self) -> str:
        state = f"port={self._link.record.port}" if self._link.record else "not running"
        return f"<blackbox.{type(self).__name__} {self.scope} {state} home={str(self.home)!r}>"

    __str__ = __repr__

    def health(self) -> Health:
        """The engine's coarse health; ``state`` "off" when no engine answers (nothing listens, not in time, or the
        connection ended without an answer), "starting" in its start window. Never raises for either."""
        try:   # asked once, not retried: "off" is an answer, and it should come at once
            return Health.from_json(self._send_once("GET", HEALTH_PATH, None, None, None).body)
        except tuple(errors.NOT_CONNECTED_WHY) as failure:
            state = "starting" if isinstance(failure, errors.EngineStarting) else "off"
            return Health(state=state, api=API, home=str(self.home or ""))

    def agent(self, name: str, *, on_unavailable: Optional[str] = None, ask_timeout: float = 0.0) -> Agent:
        """Protect your own agent or bot: ``agent.check`` and ``@agent.guard`` (see
        :class:`~blackbox.agent.Agent`). Fail-open unless this client's or this call's ``on_unavailable``
        says "block"."""
        from .agent import Agent
        return Agent(self, name, on_unavailable=on_unavailable or self.options.on_unavailable, ask_timeout=ask_timeout)

    def check(self, tool: str, args: Optional[Mapping[str, object]] = None, *, cwd: str = "", timeout: Optional[float] = None,
              on_unavailable: Optional[str] = None, agent: Optional[str] = None) -> Verdict:
        """Blackbox's verdict on one action before it runs. Never raises for the engine's sake, and is never
        retried (a verdict that came late is not one to ask for again).

        COOPERATIVE, NOT A BOUNDARY (security review S3): it protects a program that calls it and obeys it; a
        program that skips it is protected only by Blackbox's hooks and sandbox. When it can not get a
        verdict, ``checked`` is False and ``reason`` says why:

        * nothing listens (or no record), an ordinary site answers instead of an engine, or the engine is still
          starting: *on_unavailable* (default: the client's
          ``options.on_unavailable``, "allow" — fail-open: Blackbox broken never stops the work);
        * the engine was reached and gave anything but a verdict, connecting or checking (late, an error, a
          half-formed answer, a connection that ended without one, an engine that can not prove itself): ``block``.

        ``checked`` True means Blackbox judged the call, not that the threat graph was asked: do not read it as clean
        (:class:`Verdict` says what can pass while the graph does not answer, and how to tell).
        """
        fallback = on_unavailable or self.options.on_unavailable
        if fallback not in (ALLOW, BLOCK):
            raise ValueError("on_unavailable is 'allow' or 'block'")
        body: dict[str, object] = {"tool": tool, "args": dict(args or {}), "cwd": cwd}
        if agent:
            body["agent"] = agent
        try:   # WHY connect first: nothing listening or still starting is "not there"; reached and quiet is a block
            if not self.running:
                self._link.reconnect()
        except (errors.EngineNotRunning, errors.EngineStarting) as failure:
            return _unchecked(fallback, failure.code)
        except errors.BlackboxError as failure:   # timed out, cut, unproven or too old: reached, and no verdict
            return _unchecked(BLOCK, failure.code)
        try:
            answer = self.request("POST", CHECK_PATH, body=body, timeout=timeout)
        except (errors.EngineNotRunning, errors.EngineStarting) as failure:   # gone, or answered "not ready yet"
            return _unchecked(fallback, failure.code)
        except errors.BlackboxError as failure:
            return _unchecked(BLOCK, failure.code, why=_NAME_REFUSED.format(name=agent, bare=(agent or "").partition(":")[2])
                              if failure.code == "agent_not_trusted" else "")
        try:   # WHY: a verdict that is not the contract (a finding without its id) is a block, never a raise
            verdict = Verdict.from_json(answer.body)
        except (errors.EngineError, TypeError, ValueError):
            return _unchecked(BLOCK, "not_a_verdict")
        if (answer.status != 200 or not isinstance(verdict.decision, str) or verdict.decision not in DECISIONS
                or not isinstance(verdict.findings, tuple)):
            return _unchecked(BLOCK, "not_a_verdict")
        return verdict

    @contextlib.contextmanager
    def idempotency_key(self, key: Optional[str] = None) -> Iterator[str]:
        """Every change sent inside carries *key* (a new one when None): sent again inside, the SAME change is applied
        once and answers its first outcome (``Change.replayed``). Use it to retry a change whose answer was lost::

            with bb.idempotency_key() as key:
                try:
                    bb.settings.set(mode="block")
                except blackbox.errors.EngineConnectionLost:
                    bb.settings.set(mode="block")   # applied once, whether or not the first reached the engine

        Changes are still never retried for you. A key names one change: another change under it is refused
        (``IdempotencyKeyReused``). The engine keeps a key's answer 10 minutes, in memory."""
        token = _CHANGE_KEY.set(key or new_idempotency_key())
        try:
            yield _CHANGE_KEY.get() or ""
        finally:
            _CHANGE_KEY.reset(token)

    def request(self, method: str, path: str, *, query: Optional[Mapping[str, str]] = None, body: object = None,
                timeout: Optional[float] = None) -> Answer:
        """Send one v1 request with this client's credential, connecting first when needed. A 428 (held for
        the person) is returned; every other failure raises its typed error. Reads are retried
        (``options.read_retries``); changes never. Every POST but a check carries an Idempotency-Key (the one of
        ``idempotency_key()``, else its own), and an error it raises names it (``idempotency_key``). The namespaces
        are built on this."""
        if method == "POST" and path != CHECK_PATH:
            key = _CHANGE_KEY.get() or new_idempotency_key()
            try:
                return self._send_once(method, path, query, body, timeout, {IDEMPOTENCY_KEY_HEADER: key})
            except errors.BlackboxError as failure:
                failure.idempotency_key = key   # send the change again inside idempotency_key(this) to apply it once
                raise
        attempts = 1 + (self.options.read_retries if method == "GET" else 0)
        pause, waited = threading.Event(), 0.0
        for attempt in range(attempts):
            try:
                return self._send_once(method, path, query, body, timeout)
            except errors.BlackboxError as failure:
                if attempt + 1 >= attempts or not errors.retryable(failure):
                    raise
                wait = errors.pause_before_retry(failure, attempt, self.options.retry_backoff)
                if waited + wait > self.options.retry_budget:   # the engine asks for longer than this read may wait
                    raise
            pause.wait(wait)
            waited += wait
        raise AssertionError("unreachable")   # the loop returns or raises

    def _admit(self, method: str, path: str) -> None:
        """Refuse here what this client may not send (nothing: the engine answers an agent client for itself)."""

    def _send_once(self, method: str, path: str, query, body, timeout, extra=None) -> Answer:
        link = self._link
        if link.transport is None:
            link.reconnect()
        self._admit(method, path)
        try:
            return link.transport.send(method, path, query=query, body=body, owner=link.owner(), timeout=timeout,
                                       extra=extra)
        except errors.EngineNotRunning:
            link.drop()
            raise
        except (errors.NotAuthorized, errors.EngineIdentityUnproven):
            if not link.token:
                raise
            link.drop()
            link.reconnect()   # once: the engine may have restarted with a new key and record (proven again)
            if not link.token:
                raise errors.NotAuthorized("the engine no longer accepts this program's key") from None
            return link.transport.send(method, path, query=query, body=body, owner=link.owner(), timeout=timeout,
                                       extra=extra)


class Client(AgentClient):
    """The person's own program: every namespace. Build it with :func:`connect`. Without an owner key it may use
    (a sandbox refused the key file, Windows, a key others can read, none) its ``scope`` is "agent": an agent's calls
    still go, and an owner call raises :class:`errors.NotAuthorized` saying why (``owner_unavailable``)."""

    def __init__(self, link: Link):
        super().__init__(link)
        self.settings = namespaces.Settings(self)
        self.approvals = namespaces.Approvals(self)
        self.agents = namespaces.Agents(self)
        self.shields = namespaces.Shields(self)
        self.jobs = namespaces.Jobs(self)
        self.protection = namespaces.Protection(self)
        self.notifications = namespaces.Notifications(self)
        self.activity = namespaces.Activity(self)
        self.overview = namespaces.Overview(self)

    def _admit(self, method: str, path: str) -> None:
        if not self._link.token and namespaces._owner_only(method, path):
            why = self.owner_unavailable or f"no owner key this program may use in {self.home}"
            raise errors.NotAuthorized(f"{method} {path} needs Blackbox's owner key: {why}", base_url=self._engine_url)

    def _findings(self) -> namespaces.Findings:
        return namespaces.Findings(self)

    def _permissions(self) -> namespaces.Permissions:
        return namespaces.Permissions(self)

    def _threats(self) -> namespaces.OwnerThreats:
        return namespaces.OwnerThreats(self)


#: What a refused agent name means and what to do. WHY the client's own words and not the engine's message: an
#: agent client holds no key, so the program that answered is not proven to be Blackbox.
_NAME_REFUSED = (". The agent name {name} is not registered for this program. Register it first: run this program once with "
                 "the owner's client, blackbox.connect() without as_agent=True, and make one check under the name. If "
                 "another program already has the name, free it with `blackbox forget-agent {bare}`")


def _unchecked(decision: str, reason: str, *, why: str = "") -> Verdict:
    return Verdict(decision=decision, checked=False, reason=reason,
                   message="Blackbox could not judge this call" + (": refused" if decision == BLOCK else "") + why)


# WHY overloads: the owner's calls (``bb.settings``, ``bb.approvals``) must type-check from the plain ``connect()``
# the docs show, and they do at run time too: it always answers a Client (agent scope without a usable key, its owner
# calls NotAuthorized). ``as_agent=True`` is typed as the agent client it always is, and a plain bool as either.
@overload
def connect(*, home: Optional[os.PathLike] = None, port: Optional[int] = None, as_agent: Literal[True],
            timeout: float = ..., read_retries: int = ..., retry_backoff: float = ..., on_unavailable: str = ...,
            retry_budget: float = ..., environ: Mapping[str, str] = ...) -> AgentClient: ...
@overload
def connect(*, home: Optional[os.PathLike] = None, port: Optional[int] = None, as_agent: Literal[False] = False,
            timeout: float = ..., read_retries: int = ..., retry_backoff: float = ..., on_unavailable: str = ...,
            retry_budget: float = ..., environ: Mapping[str, str] = ...) -> Client: ...
@overload
def connect(*, home: Optional[os.PathLike] = None, port: Optional[int] = None, as_agent: bool = False,
            timeout: float = ..., read_retries: int = ..., retry_backoff: float = ..., on_unavailable: str = ...,
            retry_budget: float = ..., environ: Mapping[str, str] = ...) -> Client | AgentClient: ...
def connect(*, home: Optional[os.PathLike] = None, port: Optional[int] = None, as_agent: bool = False,
            timeout: float = ClientOptions.timeout, read_retries: int = ClientOptions.read_retries,
            retry_backoff: float = ClientOptions.retry_backoff, on_unavailable: str = ClientOptions.on_unavailable,
            retry_budget: float = ClientOptions.retry_budget, environ: Mapping[str, str] = os.environ) -> AgentClient:
    """Connect to the local engine (module doc): a :class:`Client` (``scope`` "owner" when this program holds the
    owner key), or with ``as_agent`` an :class:`AgentClient` that never reads it. Never raises because no engine
    answers."""
    options = ClientOptions(timeout=timeout, read_retries=read_retries, retry_backoff=retry_backoff,
                            retry_budget=retry_budget, on_unavailable=on_unavailable)
    link = Link(discovery.home_from(home, environ), discovery.port_from(port, environ), as_agent=as_agent,
                 options=options, environ=environ)
    try:
        link.reconnect()
    # Down, not answering, or still starting (its start window): a client anyway, which connects on its next call.
    except tuple(errors.NOT_CONNECTED_WHY):   # the reason is recorded by reconnect()
        link.owner_expected = not as_agent and link.home is not None and bool(discovery.read_owner_key(link.home))
    return AgentClient(link) if as_agent else Client(link)


__all__ = ["API", "MAX_BACKOFF", "MIN_ENGINE_VERSION", "AgentClient", "Client", "ClientOptions", "connect",
           "new_idempotency_key"]
