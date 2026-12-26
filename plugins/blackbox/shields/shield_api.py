"""A shield's own API: named endpoints beyond the card and the events report.

Most shields need only ``status`` and ``events``. A shield that has live data of its own
(Network Shield: the connections on this machine right now, its system status) publishes it
as a :class:`ShieldApi` — named **reads** and **writes** — served by the dashboard at
``GET`` / ``POST /api/shields/<shield id>/api/<name>``. The core still never names a shield:
it looks the endpoint up through the registry.

Shields may not import the ruleset or the dashboard (one-way dependencies). What a shield's
API needs from them is handed in per call as a :class:`ShieldContext` (dependency injection):
the dashboard builds it from its own modules.

Usage::

    API = ShieldApi(reads={"connections": monitor.read_connections},
                    writes={"report": reports.record})
    # a read:  handler(context, params)  -> JsonValue
    # a write: handler(context, body)    -> JsonValue
    # either may raise ShieldApiError(status, "message") for a refusal the caller should see
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Optional, Sequence

from .json_records import JsonValue

#: The largest write body a shield endpoint receives (the dashboard caps it before parsing).
MAX_WRITE_BYTES = 256 * 1024
#: An endpoint name: lower-case words joined by hyphens (it is part of a URL path).
NAME_PATTERN = r"[a-z][a-z0-9-]{0,47}"


class ShieldApiError(Exception):
    """A refusal a shield endpoint answers on purpose: *status* is the HTTP status, the
    message is shown to the caller as given (write it for a person)."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


@dataclass(frozen=True)
class AssistantAnswer:
    """One answer of Blackbox's assistant: *ok*, the *answer* text, or the *error* and whether
    the reason is that no AI model is connected yet (*needs_model*)."""

    ok: bool
    answer: str = ""
    error: str = ""
    needs_model: bool = False


@dataclass(frozen=True)
class InstanceRef:
    """The agent instance a record belongs to: *agent* (an agent id), *instance* (its session's
    key), *sub_agent* (the sub-agent's key under it, "" when not known)."""

    agent: str
    instance: str
    sub_agent: str = ""
    #: The project folder's name ("" when not known).
    folder: str = ""


@dataclass(frozen=True)
class Peer:
    """The HTTP connection one endpoint call came in on, as the server saw it: the client's *host*
    and *port* and the server's own *server_port*. A broker finds the process that asked from it
    (the one process holding that client socket), never from what the request says about itself."""

    host: str
    port: int
    server_port: int


@dataclass(frozen=True)
class RunningAgent:
    """A live agent instance inside Blackbox's sandbox: *agent*, *instance* key, agent process *pid*
    (0 when not known) and the *profile* its launcher chose (``<file>#<digest>``, as its own hook
    reported it — untrusted)."""

    agent: str
    instance: str
    pid: int
    profile: str


#: ``finding_owners() -> owner_of(row) -> InstanceRef | None`` — built once per listing.
FindingOwners = Callable[[], Callable[[Mapping[str, Any]], Optional[InstanceRef]]]


@dataclass(frozen=True)
class GraphReading:
    """One reading of the threat graph for the helper's plan: the verified network *lists* (``ruleset.NetworkIndicators``;
    None before any was read) and whether this node was known to be done downloading the graph (*synced*)."""

    lists: Optional[Any]
    synced: bool


@dataclass(frozen=True)
class ShieldContext:
    """What the dashboard hands a shield endpoint for one call.

    * ``network_indicators()`` — the verified graph's malicious domains and IPs
      (``ruleset.network_indicators``), or None before any could be read — it may wait for a
      build; ``network_indicators_now()`` never waits for one (a page); ``plan_graph()`` is the last
      :class:`GraphReading`, answered at once whatever the graph is doing (the root helper's plan, BB-373);
    * ``ask_assistant(message)`` — one turn of Blackbox's assistant (the one runner,
      ``dashboard/assistant/runner.py``);
    * ``lookup_hashes(sha256s)`` — which file fingerprints (SHA-256) the verified graph lists;
    * ``blocking`` — True when Blackbox is in Block mode;
    * ``request_body`` / ``request_headers`` — a write's exact body bytes and the request's
      headers (lower-case names), for an endpoint that checks a signature over the bytes;
    * ``finding_owners()`` — a resolver naming the agent instance of an audit finding row.
    """

    network_indicators: Callable[[], Optional[Any]]
    ask_assistant: Callable[[str], AssistantAnswer]
    blocking: bool = False
    network_indicators_now: Optional[Callable[[], Optional[Any]]] = None
    plan_graph: Optional[Callable[[], GraphReading]] = None
    #: ``lookup_hashes(sha256s) -> (the ones the verified graph lists, every one could be asked)``
    #: — a shield's file verdicts; None where the graph cannot be asked.
    lookup_hashes: Optional[Callable[[Sequence[str]], tuple[frozenset[str], bool]]] = None
    #: ``graph_reachable() -> True/False/None`` — whether the threat graph can be read NOW (the lists
    #: above may be kept from before it went down); None where it cannot be asked.
    graph_reachable: Optional[Callable[[], Optional[bool]]] = None
    #: ``graph_sync_state() -> "synced" | "syncing" | "unknown" | "unavailable"`` — whether this node
    #: still downloads the verified graph (the dashboard's sync meter); None where it cannot be asked.
    graph_sync_state: Optional[Callable[[], str]] = None
    #: ``(pid, agent) -> folder``: the working folder of the *agent* process the asking *pid* belongs to — where the
    #: agent was started ("" when not found). A broker judges a request there (security review B2).
    launch_folder_of_pid: Optional[Callable[[int, str], str]] = None
    request_body: bytes = b""
    request_headers: Mapping[str, str] = field(default_factory=dict)
    #: ``finding_owners()`` — which agent instance each audit finding row belongs to (the agent
    #: tracker's answer, KI-588); None where it cannot be asked.
    finding_owners: Optional[FindingOwners] = None
    #: ``tool_call_verdict(tool, args, agent="") -> {"decision", "findings", …}`` — the guard's one
    #: judgement of an action as *agent* asked it (File Shield's install brokers ask it for each
    #: package, naming the agent the job is for: a watch rule's hit counts for that agent, FIX-0609);
    #: None where it can not be asked.
    tool_call_verdict: Optional[Callable[..., Mapping[str, Any]]] = None
    #: ``owner_of_pid(pid) -> InstanceRef | None`` — the live agent instance a process belongs to
    #: by its ancestry (the agent tracker's ``owners.of_pid``, never guessed); None where it can not be asked.
    owner_of_pid: Optional[Callable[[int], Optional[InstanceRef]]] = None
    #: ``sandboxed_runs() -> [RunningAgent]`` — the live agents inside the sandbox with the profile
    #: each started in (the agent tracker's answer); None where it can not be asked.
    sandboxed_runs: Optional[Callable[[], list[RunningAgent]]] = None
    #: The connection this call came in on (the dashboard's request peer); None where not known —
    #: a broker then names no asking agent (it never takes the request's word for it).
    peer: Optional[Peer] = None

    def indicators_now(self) -> Optional[Any]:
        """The verified network lists known now, never waiting for a build."""
        return (self.network_indicators_now or self.network_indicators)()

    def graph_for_plan(self) -> GraphReading:
        """What the helper's plan knows of the graph: ``plan_graph``'s reading, else (a context without one) read here."""
        if self.plan_graph is not None:
            return self.plan_graph()
        lists = self.indicators_now()
        return GraphReading(lists=lists, synced=self.graph_sync_state is None or self.graph_sync_state() == "synced")


@dataclass(frozen=True)
class RawAnswer:
    """An endpoint's answer sent byte-for-byte, with extra headers — for an answer whose exact
    bytes are signed (the system protection helper's plan: ``X-Blackbox-Signature``). The
    dashboard sends *body* as ``application/json`` unchanged."""

    body: bytes
    headers: Mapping[str, str] = field(default_factory=dict)


ReadHandler = Callable[[ShieldContext, Mapping[str, str]], JsonValue]
WriteHandler = Callable[[ShieldContext, Mapping[str, Any]], JsonValue]
#: ``judge(body) -> [reasons]``: why a write would turn protection DOWN (empty: it would not).
#: The shield judges its own writes against its own current state; a non-empty answer holds
#: the write for the person's approval (the core's ``approvals`` gate).
WeakeningJudge = Callable[[Mapping[str, Any]], list[str]]


@dataclass(frozen=True)
class ShieldApi:
    """A shield's named endpoints: *reads* answer GET, *writes* answer POST. *weakening* names
    the writes that can turn protection down and how to tell (:data:`WeakeningJudge`); a write
    without a judge never weakens anything. *unbound* names, per write, the body fields a held
    approval never binds or keeps (a release code): the change still reaches the shield whole."""

    reads: Mapping[str, ReadHandler] = field(default_factory=dict)
    writes: Mapping[str, WriteHandler] = field(default_factory=dict)
    weakening: Mapping[str, WeakeningJudge] = field(default_factory=dict)
    #: WHY: the approvals store keeps a plain SHA-256 of what an approval binds, and a short secret
    #: is guessed back from it; the shield checks the secret itself when the change applies.
    unbound: Mapping[str, frozenset[str]] = field(default_factory=dict)
