"""``FakeEngine``: a test engine for the SDK's own tests and for developers' tests — no Blackbox install.

Usage::

    from blackbox.testing import FakeEngine
    from blackbox.models import Verdict

    with FakeEngine() as fake:
        fake.script_check(Verdict(decision="block", reason="verified threat"))
        bb = fake.connect()                     # owner: the fake writes its own home, record and key
        agent = fake.connect(as_agent=True)     # agent scope: may check, never change
        fake.hold_changes = True                # every holdable change answers 428 until fake.approve(id)
        ...

It serves the v1 contract on a free loopback port: the connection proof, a scripted ``check``, findings
you add, held changes you approve or deny, and the settings. It enforces each route's scopes from the
generated route table exactly as the engine does — an agent may never change state (403
``agent_cannot_change``), an unidentified caller (``fake.callers_are_unidentified = True``) reads nothing
but health, check and the threat status (401) — and answers every failure with the error envelope. Every
other public operation answers what the test scripted (``fake.answer(operation, record)``), else the spec's
example (a shape, never data: :mod:`.defaults`); a change is recorded in ``fake.changes`` and held with
``hold_changes``. The few it can not stand in for (``NOT_SERVED``, each with its reason) answer 501 with code
``internal``, never a made-up success. The contract suite runs the same tests against this fake and the real
engine, so the two can not drift.
"""

from __future__ import annotations

import dataclasses
import json
import os
import re
import secrets
import shutil
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Literal, Optional, overload
from urllib.parse import parse_qs, unquote, urlsplit

from .. import client, discovery, errors, models, proof
from ..routes import ROUTES, Route
from . import agents, defaults, jobs
from .event_log import EventLog
from .impostor import start_impostor
from .serving import Dropped as _Dropped
from .serving import HeldChange as _HeldChange
from .serving import Keys
from .serving import Refused as _Refused
from .serving import handler_class
from .serving import plain as _plain

#: The operation families another module of this package serves, by their first word.
_FAMILIES = {"agents": agents.serve, "jobs": jobs.serve}
_ROUTES = [(route, re.compile("^" + re.escape(route.path).replace(r"\{id\}", "([^/]+)") + "$")) for route in ROUTES]


class FakeEngine:
    """A local test engine (module doc). Use it as a context manager; it removes its home on exit."""

    #: The operations it has a behaviour of its own for; every other one it serves answers by :mod:`.defaults`.
    OWN = ("health.get", "check.run", "events.read", "findings.recent", "findings.get", "approvals.waiting", "approvals.get",
              "settings.get", "settings.update", "threats.status", "threats.lookup", "permissions.request",
              "permissions.requests", "shields.list", "agents.list", "agents.instances", "agents.instance", "agents.coverage",
              "agents.instance_actions", "agents.profiles", "agents.process", "jobs.get")
    #: The public operations it does not serve, each with why (they answer 501); it serves every other one.
    NOT_SERVED = defaults.NOT_SERVED
    SERVED = defaults.served(route.operation for route in ROUTES)
    #: What ``trouble_on_check`` can make a check answer: no verdict in time, an error, or a body that
    #: is not a verdict (the client must block on each, security review S3).
    TROUBLES = ("late", "error", "not-a-verdict", "unknown-decision", "dropped", "cut", "malformed", "garbage",
                "half-formed")

    def __init__(self, *, engine_version: str = client.MIN_ENGINE_VERSION):
        self.engine_version = engine_version
        self.instance_id = "fake-" + secrets.token_hex(4)
        self.key = secrets.token_urlsafe(32)
        self.callers_are_unidentified = False
        self.hold_changes = False
        #: Answer every held change at once ("approved" or "denied"), as if the person did: for tests
        #: that can not step in while the client waits (another process, another language).
        self.answer_held: Optional[str] = None
        #: Answer every ask a check raises at once ("allowed" or "denied"); None leaves it waiting.
        self.answer_asks: Optional[str] = None
        self.calls: list[tuple[str, str]] = []   # (operation, scope)
        self.checked: list[dict] = []            # every check's body, in order
        self.changes: list[tuple[str, dict]] = []   # (operation, body) of each change answered by default, in order
        self._answers: dict[str, object] = {}        # operation -> what the test scripted it to answer
        self.clients: list[str] = []             # every request's Blackbox-Client header ("" none), in order
        self.keys = Keys()                       # the Idempotency-Keys it has seen (as the engine's router)
        self.scripted_jobs: dict[str, list[models.Job]] = {}   # job id -> the states jobs.get answers in turn
        self.tokens_seen: list[str] = []         # every credential a request carried, in order
        self.impostor_tokens: list[str] = []     # what an impostor on the port was sent (swap_in_impostor)
        self._impostor: Optional[ThreadingHTTPServer] = None
        self.trouble_on_check: Optional[str] = None
        self.shields = [models.ShieldStatus(id="file-shield", name="File Shield", enabled=True, blocking=True)]
        self.agents = [models.Agent(id="claude-code", name="Claude Code", installed=True, protected=True)]
        self.instances, self.coverage = agents.seeded()
        self.actions, self.profiles = agents.seeded_details()
        self._asks: list[models.Ask] = []
        self._released = threading.Event()
        self._failures: dict[str, list[tuple[int, Optional[int], Optional[str]]]] = {}   # operation -> (status, retry_after, code)
        self._log = EventLog(self._released)
        self._verdict = models.Verdict(decision="allow", checked=True)
        self._findings: list[models.Finding] = []
        self._settings = models.Settings(mode="block")
        self._held: dict[str, tuple[models.Approval, str]] = {}   # id -> (approval, the held body's key)
        self._resendable: set[str] = set()                       # approved bodies not yet sent again
        self._lock = threading.Lock()
        self.home = Path(tempfile.mkdtemp(prefix="blackbox-fake-"))
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), handler_class(self))
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, name="blackbox-fake-engine", daemon=True)   # health: allow HX012 -- the client imports nothing of Hermes; a test server's thread carries no profile scope

    # -- the test's controls -------------------------------------------------------------------------------
    @overload
    def connect(self, *, as_agent: Literal[True]) -> client.AgentClient: ...
    @overload
    def connect(self, *, as_agent: Literal[False] = False) -> client.Client: ...
    @overload
    def connect(self, *, as_agent: bool = False) -> client.Client | client.AgentClient: ...
    def connect(self, *, as_agent: bool = False) -> client.AgentClient:
        """A client connected to this fake (owner unless *as_agent*), typed as :func:`blackbox.connect` is."""
        return client.connect(home=self.home, as_agent=as_agent)

    def script_check(self, verdict: models.Verdict) -> None:
        """Every check answers *verdict* from now on."""
        self._verdict = verdict

    def add_finding(self, finding: models.Finding) -> None:
        with self._lock:
            self._findings.append(finding)
        self.emit("finding", finding.id, finding.title)

    @property
    def max_events(self) -> int:
        """The most events kept; older ones are gone (a reader behind them gets a gap)."""
        return self._log.max_events

    @max_events.setter
    def max_events(self, value: int) -> None:
        self._log.max_events = int(value)

    def emit(self, kind: str, ref: str = "", summary: str = "", outcome: str = "") -> models.Event:
        """Append one event to the log and wake long-polls (``EventLog.emit``); *outcome*: how a closing one closed."""
        return self._log.emit(kind, ref, summary, outcome)

    def reset_events(self) -> None:
        """The log is lost (as after an engine reinstall): a new epoch. Cursors from before get a gap."""
        self._log.reset()

    def fail_next(self, operation: str, *, times: int = 1, status: int = 503,
                  retry_after: Optional[int] = None, code: Optional[str] = None) -> None:
        """The next *times* calls of *operation* answer *status* (a 5xx or a 429 is marked retryable), with a
        ``Retry-After`` of *retry_after* seconds when given, then it serves again: for testing a client's retries.
        *code* is the error code the answer carries (default: the status's, as ``errors.BY_STATUS``); for example
        ``fail_next("health.get", code="engine_starting")`` answers as an engine still starting does."""
        with self._lock:
            self._failures.setdefault(operation, []).extend([(status, retry_after, code)] * times)

    def answer(self, operation: str, record: object) -> None:
        """What *operation* answers from now on (a record or a dict; for a list operation, a list of them), in
        place of its example. Only for an operation without a behaviour of its own (``OWN`` has its own scripts)."""
        if operation in self.OWN or operation not in self.SERVED:
            raise ValueError(f"{operation} is scripted another way (OWN) or not served (NOT_SERVED)")
        self._answers[operation] = record

    def example(self, operation: str) -> object:
        """*operation*'s example answer (the spec's), what it answers until the test scripts another."""
        return defaults.example(operation)

    def script_job(self, job_id: str, states: list[models.Job]) -> None:
        """``jobs.get`` of *job_id* answers *states* one per read, then the last one again: for testing a wait."""
        self.scripted_jobs[job_id] = list(states)

    def approve(self, approval_id: str) -> None:
        """The person said yes: the same change, sent again, applies (as the engine's approvals do)."""
        self._close(approval_id, "approved")

    def deny(self, approval_id: str) -> None:
        self._close(approval_id, "denied")

    def __enter__(self) -> FakeEngine:
        # WHY this process's pid and the time now, as an engine records itself: a listener proof holds the fake to them.
        record = {"api": client.API, "engine_version": self.engine_version, "port": self.port, "pid": os.getpid(),
                  "started_at": int(time.time()), "instance_id": self.instance_id}
        (self.home / discovery.RECORD_FILE).write_text(json.dumps(record), encoding="utf-8")
        key_file = self.home / discovery.KEY_FILE
        key_file.write_text(self.key + "\n", encoding="utf-8")
        key_file.chmod(0o600)
        self._thread.start()
        return self

    def swap_in_impostor(self) -> None:
        """Stop, and let another program take the port (``impostor.start_impostor``): it keeps every credential
        it is sent in ``impostor_tokens``. Tests that a client never sends one to an unproven listener (J13)."""
        port = self.port
        self.stop()
        self._impostor = start_impostor(port, self)

    def stop(self) -> None:
        """Stop answering, as an engine that went away (its port closes)."""
        self._released.set()
        self._log.wake()
        self._server.shutdown()
        self._server.server_close()

    def __exit__(self, *_exc) -> None:
        if self._impostor is not None:
            self._impostor.shutdown()
            self._impostor.server_close()
        self._released.set()
        self._log.wake()
        self._server.shutdown()
        self._server.server_close()
        shutil.rmtree(self.home, ignore_errors=True)

    # -- serving ---------------------------------------------------------------------------------------------
    def _close(self, approval_id: str, state: str) -> None:
        with self._lock:
            approval, body_key = self._held[approval_id]
            self._held[approval_id] = (dataclasses.replace(approval, state=state), body_key)
            if state == "approved":
                self._resendable.add(body_key)
        self.emit("approval.done", approval_id, state, state)

    def _scope(self, token: str) -> str:
        if token:
            self.tokens_seen.append(token)
        if token and proof.same(proof.bearer(self.key), token):
            return "owner"
        return "unidentified" if self.callers_are_unidentified else "agent"

    def _admit(self, route: Route, scope: str) -> None:
        if scope in route.scopes:
            return
        if scope == "unidentified":
            raise _Refused(401, "not_authorized", "this route needs a credential")
        if scope == "agent" and route.changes:
            raise _Refused(403, "agent_cannot_change", "an agent can not change this")
        raise _Refused(403, "scope_refused", "this caller's scope can not use this route")

    def _held_until_approved(self, summary: str, operation: str, body: dict) -> None:
        """Raise the 428 unless the person approved exactly this change before (then it applies once)."""
        body_key = operation + json.dumps(body, sort_keys=True)
        with self._lock:
            if body_key in self._resendable:
                self._resendable.discard(body_key)
                return
            approval = models.Approval(id="a-" + secrets.token_hex(4), summary=summary, state="waiting",
                                       expires_at=time.time() + 120)
            self._held[approval.id] = (approval, body_key)
        self.emit("approval.waiting", approval.id, summary)
        if self.answer_held in ("approved", "denied"):
            self._close(approval.id, self.answer_held)
        raise _HeldChange(approval)

    def _serve(self, route: Route, ident: str, query: dict, body: dict) -> object:
        op = route.operation
        if op == "health.get":
            nonce = query.get("nonce", "")
            return models.Health(state="on", api=client.API, engine_version=self.engine_version, home=str(self.home),
                                 instance_id=self.instance_id,
                                 proof=proof.sign(self.key, nonce, self.port, self.instance_id) if nonce else None)
        if op == "check.run":
            return self._check(body)
        if op == "events.read":
            page = self._log.after(query.get("cursor", ""), query.get("kinds", ""), float(query.get("wait") or 0))
            return {"items": _plain(page["items"]), "next_cursor": page["next_cursor"]}
        if op == "findings.recent":
            limit, offset = int(query.get("limit") or 20), int(query.get("cursor") or 0)
            items = self._findings[offset:offset + limit]
            more = len(self._findings) > offset + limit
            return {"items": _plain(items), "next_cursor": str(offset + limit) if more else None,
                    "total": len(self._findings)}   # as the engine answers the owner (an exact count)
        if op == "findings.get":
            return next((item for item in self._findings if item.id == ident), None) or _missing()
        if op == "approvals.waiting":
            return {"items": _plain([a for a, _ in self._held.values() if a.state == "waiting"]), "next_cursor": None}
        if op == "approvals.get":
            return (self._held.get(ident) or (None,))[0] or _missing()
        if op == "settings.get":
            return self._settings
        if op == "settings.update":
            return self._update_settings(body)
        if op == "threats.status":
            return models.ThreatStatus(state="synced")
        if op == "threats.lookup":
            return models.ThreatMatch(value=query.get("value", ""), found=False)
        if op == "permissions.request":
            ask = models.Ask(id="ask-" + secrets.token_hex(4), agent="fake-agent", capability=str(body.get("capability")),
                             what=str(body.get("what") or ""), state="waiting", asked_at=time.time())
            self._asks.append(ask)
            return ask
        if op == "permissions.requests":
            return {"items": _plain(self._asks), "next_cursor": None}
        if op == "shields.list":
            return {"items": _plain(self.shields), "next_cursor": None}
        family = _FAMILIES.get(op.split(".", 1)[0])   # the operations another module of this package serves
        if family is not None and op in self.OWN:
            return family(self, op, ident, query, plain=_plain, missing=_missing)
        if op not in self.SERVED:
            raise _Refused(501, "internal", f"the fake engine does not serve {op}: {self.NOT_SERVED.get(op, '')}")
        return self._by_default(route, body)

    def _by_default(self, route: Route, body: dict) -> object:
        """An operation without a behaviour of its own (:mod:`.defaults`): held when asked, recorded, answered."""
        if route.changes and self.hold_changes and route.may_hold:
            self._held_until_approved(f"{route.operation} (a change the fake engine holds)", route.operation, body)
        if route.changes:
            self.changes.append((route.operation, body))
        if route.operation in self._answers:
            return defaults.scripted(self._answers[route.operation], route.many)
        return defaults.example(route.operation)

    def _check(self, body: dict) -> object:
        self.checked.append(body)
        trouble = self.trouble_on_check
        if trouble == "late":
            self._released.wait(5.0)   # answers only when the test is over: the client must not wait for it
        if trouble == "error":
            raise _Refused(500, "internal", "the fake engine failed on purpose")
        if trouble == "dropped":
            raise _Dropped()
        if trouble == "cut":
            raise _Dropped(partial=True)
        if trouble == "garbage":
            raise _Dropped(garbage=True)
        if trouble == "malformed":   # JSON, shaped almost like a verdict
            return {"decision": ["allow"], "checked": True, "findings": "none"}
        if trouble == "not-a-verdict":
            return {"hello": "this is not a verdict"}
        if trouble == "unknown-decision":
            return {**_plain(self._verdict), "decision": "maybe"}
        if trouble == "half-formed":   # an allow whose finding has no id, category or severity
            return {**_plain(self._verdict), "decision": "allow", "findings": [{"title": "a finding without an id"}]}
        if self._verdict.decision == "ask":
            ask = models.Ask(id="ask-" + secrets.token_hex(4), agent=str(body.get("agent") or "fake-agent"),
                             capability=str(body.get("tool") or ""), state=self.answer_asks or "waiting",
                             asked_at=time.time())
            self._asks.append(ask)
            return dataclasses.replace(self._verdict, ask_id=ask.id)
        return self._verdict

    def _update_settings(self, body: dict) -> models.Settings:
        change = {name: body[name] for name in ("mode", "block_severity") if body.get(name) is not None}
        if self.hold_changes:
            self._held_until_approved("change protection settings", "settings.update", body)
        self._settings = dataclasses.replace(self._settings, **change)
        return self._settings

    def _answer(self, method: str, raw_path: str, token: str, body: dict) -> tuple[int, object]:
        url = urlsplit(raw_path)
        query = {name: values[0] for name, values in parse_qs(url.query).items()}
        for route, pattern in _ROUTES:
            found = pattern.match(url.path)
            if found and route.method == method:
                scope = self._scope(token)
                self.calls.append((route.operation, scope))
                self._admit(route, scope)
                with self._lock:
                    queued = self._failures.get(route.operation)
                    status, wait, code = queued.pop(0) if queued else (0, None, None)
                if status:
                    raise _Refused(status, code or errors.BY_STATUS.get(status, "internal" if status >= 500 else "invalid_request"),
                                   f"the fake engine answered {status} on purpose",
                                   retryable=status >= 500 or status == 429, retry_after=wait)
                return 200, _plain(self._serve(route, unquote(found.group(1)) if found.groups() else "", query, body))
        raise _Refused(404, "not_found", f"no v1 route {method} {url.path}")


def _missing() -> Optional[object]:
    raise _Refused(404, "not_found", "no such item")


__all__ = ["FakeEngine"]
