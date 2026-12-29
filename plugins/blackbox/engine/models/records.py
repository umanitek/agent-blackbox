"""The public records of the engine SDK: what every ``/api/v1`` answer and request holds (design §5.2).

Each is a frozen dataclass of plain types — ``str``, ``int``, ``float``, ``bool``, ``Optional[...]``,
``tuple[X, ...]`` of a plain type or another record, and ``Mapping[str, str]``. A field with a fixed set of
values names them with :func:`one_of`; the spec and the client's models are generated from these
(``engine.contract``), so this file is the ONE place a public field is defined. Inside v1 a record only
gains optional fields; a client keeps what it does not know in ``.extra``.

What each is built from in today's engine (the services in ``engine`` do the mapping):

* ``Finding``  — ``detection.Finding`` (``source`` "public" is the tier "verified"; no ``evidence`` or
  ``fields``: the SDK carries what a person or program decides on, never matched text it need not see);
* ``Verdict``  — ``guard.ToolCallVerdict``, with "ask" as a decision of its own;
* ``Ask``      — a sandbox ``PermissionRequest`` (an agent wanted a permission it does not have);
* ``Approval`` — a change held by the approvals gate for the person;
* ``ShieldStatus`` — the dashboard's read (``Agent`` is in ``agent_records``, ``ThreatStatus`` in
  ``threat_records``, ``Settings`` in ``settings_records``, ``Permission`` and ``PermissionChange`` in
  ``permission_records``).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping, Optional

from ...kernel.event_log import KINDS as EVENT_KINDS, OUTCOMES as EVENT_OUTCOMES
from .choices import one_of
from .notification_records import NotificationPolicy
from .shield_records import (
    FreezeStatus, ShieldOption, ShieldRow, ShieldSection, ShieldStatus, SshAccessStatus, SshApproval, SshControl, SshKey, SshLogin,
    SshNote, SshOrganisation, SshUnreadable,
)

SEVERITIES = ("info", "low", "medium", "high", "critical")   # kernel.constants.SEVERITY_ORDER
TIERS = ("verified", "community", "heuristic", "custom", "local")
#: A finding's rule source, the detector's own word (``Finding.source``).
SOURCES = ("public", "community", "heuristic", "custom", "llm", "secret", "engine", "helper")
MODES = ("audit", "block")
#: Every code a v1 answer may carry (design §5.3), ``ErrorBody.code``'s known values; ``engine.errors.CODES`` is this.
#: Adding one: add it here, in both clients' tables, and a help page.
ERROR_CODES = ("engine_unavailable", "engine_starting", "engine_identity_unproven", "engine_too_old", "not_authorized", "scope_refused",
               "agent_cannot_change", "read_only_view", "caller_unverified", "agent_not_trusted", "approval_denied",
               "approval_expired", "not_found", "invalid_request", "query_limit", "too_large", "rate_limited",
               "graph_unavailable", "internal", "conversation_text_off", "idempotency_key_reused",
               "addon_unavailable")


@dataclass(frozen=True)
class Health:
    """The engine's coarse health, readable by any local program: on, degraded or off, what it serves and
    where its home is. ``proof`` answers a ``nonce`` (the client's check that it is the recorded engine). A client
    answers ``off`` itself when no engine answers, and ``starting`` while the engine is in its start window."""

    state: str = one_of("on", "degraded", "off", "starting")
    api: str = ""
    engine_version: str = ""
    home: str = ""
    instance_id: str = ""
    proof: Optional[str] = None


@dataclass(frozen=True)
class Finding:
    """One thing Blackbox found in an action: what kind, how severe, which rule tier, and what to do."""

    id: str
    category: str
    severity: str = one_of(*SEVERITIES)
    title: str = ""
    tier: str = one_of(*TIERS, default="custom")
    confirmed: bool = False
    tool: str = ""
    kind: Optional[str] = None
    rule: str = ""
    advice: str = ""
    #: When it was found (unix seconds), and the agent and project folder of the call that made it.
    at: Optional[float] = None
    agent: str = ""
    project: str = ""
    #: The exact indicator that matched, the evidence line and the detector's small extras — each redacted and
    #: size-capped as the audit log writes them (``audit.sanitize_text``).
    matched: str = ""
    evidence: str = ""
    fields: Mapping[str, str] = field(default_factory=dict)
    #: The key the dashboard de-duplicates by: one threat, however many detector rows (``audit.finding_display``).
    key: str = ""
    #: In a Verdict: this finding is why the call is blocked.
    blocking: bool = False
    #: Which of the rows sharing a ``key`` stands for the threat on screen (the highest wins; ``audit.finding_display``).
    rank: int = 0
    #: What happened, as the audit log recorded it: the hook event, what the hook decided (``block`` / ``flag``; ""
    #: for older rows), where an injection was met (a closed word), the agent's session, the folder the agent works
    #: in, and whether an install that already landed set it off. The conversation snapshot (``context``) is never
    #: here (DEC-290 makes it an owner-only capability of its own). But a finding met IN the person's prompt
    #: (``found_in == "in-user-prompt"``) holds up to 200 characters of their words in ``evidence`` and ``matched``:
    #: only the owner sees those — every other caller gets ``verdicts.agent_view`` (the privacy review, item 5).
    event: str = ""
    decision: str = ""
    found_in: str = ""
    session: str = ""
    folder: str = ""
    after_install: bool = False
    #: This time it was met: 128 random bits, hex, one per finding row (DEC-290). ``id`` names the threat, so two
    #: sessions' rows share it; the conversation around ONE of them is read by this. "" in a row written before it.
    occurrence: str = ""
    #: Where the rule came from in the detector's own word (finer than ``tier``, which folds the built-in ones into
    #: "local"): public, community, heuristic, custom, llm (the AI reviewer), secret, engine or helper. "" for any
    #: caller but the owner: it would tell an agent which detector caught it (S6, as the rule id).
    source: str = one_of(*SOURCES, "", default="heuristic")
    #: The agent inside its host that met it (an OpenClaw agent's name; ``agent`` is the host), "" when none is named.
    host_agent: str = ""
    #: The one tool call it was met in (the activity trail's ``ActivityEntry.tool_call_id``), "" when the row names none.
    tool_call_id: str = ""


@dataclass(frozen=True)
class Verdict:
    """Blackbox's judgement of one action. ``checked`` is False when the engine could not judge it (the
    client then applies its fail-open policy). True means Blackbox judged the call, not that the threat graph was
    asked, so do not read it as clean: while the graph does not answer, a listed address, file hash or wallet can pass
    without a finding, and a package gets a finding that says it was not checked. The owner's ``threats.status`` tells
    (``lookups.state`` is ``live`` when the last lookup was answered). A later version will make this meaning stricter.
    ``ask_id`` names the question put to the person."""

    decision: str = one_of("allow", "flag", "ask", "block")
    checked: bool = True
    reason: str = ""
    message: str = ""
    findings: tuple[Finding, ...] = ()
    overridden: bool = False
    ask_id: Optional[str] = None
    doc_url: str = ""


@dataclass(frozen=True)
class CheckRequest:
    """An action to judge: the tool and its arguments as the agent would run it. ``args`` is the one
    free-form object in the contract, because every tool has its own arguments. ``agent`` is the label a
    developer's own agent gives itself (always ``custom:<name>``; the engine binds it to the calling program
    on first use and never lets it name a catalogue agent)."""

    tool: str
    args: Mapping[str, object] = field(default_factory=dict)
    cwd: str = ""
    agent: Optional[str] = None


@dataclass(frozen=True)
class AskChoice:
    """One answer a person is offered for an ask, in the words every client shows: ``once``, ``agent`` (this agent type),
    ``all`` (every agent) or ``deny``."""

    choice: str = one_of("once", "agent", "all", "deny")
    label: str = ""


@dataclass(frozen=True)
class Ask:
    """An agent asked for a permission it does not have; the person answers it. ``answers`` are the ones to offer,
    ``default`` the one to suggest, and ``project_choice`` the project a lasting allow (``agent``, ``all``) may be kept
    to ("" when none). The OWNER's alone ("" for an agent reading or opening its own ask): the permission's ``name``
    and what allowing it can ``cost``, the asker's product name (``agent_name``), the ``project`` it asked in, File
    Shield's sentence for the person (``text``: "Codex in ~/shop wants to use Docker.", the host or item asked for
    quoted and capped) and ``detail``, the text the person must read before answering."""

    id: str
    agent: str
    capability: str
    what: str = ""
    state: str = one_of("waiting", "allowed", "denied", "expired", default="waiting")
    asked_at: float = 0.0
    detail: str = ""
    answers: tuple[AskChoice, ...] = ()
    default: str = ""
    project_choice: str = ""
    name: str = ""
    cost: str = ""
    agent_name: str = ""
    project: str = ""
    text: str = ""


@dataclass(frozen=True)
class AskRequest:
    """What an agent asks for: one capability, what it is for, and why."""

    capability: str
    what: str = ""
    reason: str = ""


@dataclass(frozen=True)
class AskAnswer:
    """The person's answer to an ask: allow this ``once``, for this ``agent`` type, for ``all`` agents, ``always`` (this
    agent in this project: an older client's answer), or ``deny``. ``project``: keep an ``agent`` or ``all`` allow to
    the ask's project (``Ask.project_choice``). Every allow waits for the person; deny applies at once."""

    answer: str = one_of("once", "agent", "all", "always", "deny")
    project: bool = False


@dataclass(frozen=True)
class Approval:
    """A change held for the person's confirmation (a weakening change). It applies only once they say
    yes, and only as it was asked."""

    id: str
    summary: str = ""
    state: str = one_of("waiting", "approved", "denied", "expired", default="waiting")
    expires_at: float = 0.0
    #: Each reason the change turns protection down, as the person is shown them (``summary`` joins them).
    reasons: tuple[str, ...] = ()
    #: The change it holds: the route it was sent to ("" once it is no longer held).
    route: str = ""
    #: The SHA-256 (hex) of the exact body held: with ``id`` and ``route``, what a companion app's answer signs
    #: (``<approve|deny>:<id>:<route>:<body_sha256>``, HMAC-SHA256 with its paired key).
    body_sha256: str = ""


@dataclass(frozen=True)
class ApprovalChallenge:
    """``blackbox approve``'s one-time challenge for one held change: the person confirms it from their own
    terminal when root writes *nonce* into *folder* (the root-owned folder the engine checks)."""

    nonce: str
    folder: str


@dataclass(frozen=True)
class ApprovalAnswer:
    """A companion app's signed answer to a held change (the proof is made with its paired key)."""

    approve: bool
    proof: str


@dataclass(frozen=True)
class Pairing:
    """Whether a companion app's key is paired, and where the person can confirm a held change: in the system's own
    dialog (``confirm_here``) or with ``blackbox approve`` in a terminal (``confirm_in_terminal``)."""

    paired: bool
    confirm_here: bool = False
    confirm_in_terminal: bool = False


@dataclass(frozen=True)
class PairingRequest:
    """A companion app's key to pair (64 hex characters: 32 bytes), with ``proof``, the key in force's signature of
    the new key (``HMAC-SHA256(current, "pair:<new key hex>")``), when one is paired; without it a key is held for
    the person."""

    key: str
    proof: str = ""


@dataclass(frozen=True)
class ProtectionState:
    """Whether the person stopped Blackbox (every agent's hooks then pass everything and record nothing) and since
    when (``blackbox stop`` / ``start``; the dashboard's Stop)."""

    stopped: bool = False
    since: Optional[float] = None


@dataclass(frozen=True)
class ProtectionChange:
    """Stop protection (``true``: waits for the person) or turn it back on (``false``: at once)."""

    stopped: bool


@dataclass(frozen=True)
class ListingAccepted:
    """The person accepted that verified threat records the DKG node listed before are gone: how many were accepted,
    and how many the node still lists (those stay checked)."""

    accepted: int = 0
    still_listed: int = 0


@dataclass(frozen=True)
class Event:
    """One thing that happened, in order. ``cursor`` resumes after it; ``ref`` names what it is about
    (a finding, an ask, an approval, a shield). A ``gap`` event says events from ``gap_from`` to
    ``gap_to`` can no longer be read — never a silent skip."""

    cursor: str
    kind: str = one_of(*EVENT_KINDS, "gap")   # exactly what the engine sends, and the reader's gap (BB-142)
    at: float = 0.0
    ref: str = ""
    summary: str = ""
    gap_from: Optional[str] = None
    gap_to: Optional[str] = None
    #: How an ``ask.answered`` or ``approval.done`` closed ("" on every other kind): answered or expired; approved,
    #: denied, expired or dropped.
    outcome: str = one_of("", *sorted({name for names in EVENT_OUTCOMES.values() for name in names}), default="")


@dataclass(frozen=True)
class Job:
    """A long call (a sync, a rescan) running in the engine; ask it again by ``id`` until it is done. *progress*: how
    far it is, 0 to 1 (None while it can not tell); *message*: what it is doing now, in words ("" none)."""

    id: str
    kind: str = ""
    state: str = one_of("running", "done", "failed", default="running")
    started_at: float = 0.0
    finished_at: Optional[float] = None
    error_code: Optional[str] = None
    progress: Optional[float] = None
    message: str = ""


@dataclass(frozen=True)
class HookAnswer:
    """The engine's answer to one agent hook event (the hook runner's ``hooks.event``): ``decision`` is ``block``
    for an action stopped (``message`` says why, for the agent), ``flag`` or ``allow`` otherwise (empty when the
    event decides nothing); ``note`` is what an agent is told after a tool ran; ``recorded`` whether the event was
    recorded as that agent's (only an event from its own hook runner is)."""

    decision: str = ""
    message: str = ""
    note: str = ""
    recorded: bool = False


@dataclass(frozen=True)
class ErrorBody:
    """Why a request failed: a stable ``code``, words for people, a help page and the request's id. ``param``: the
    request field refused, for ``invalid_request`` ("scope.folder", "rules[2]"; "" when no one field is)."""

    code: str = one_of(*ERROR_CODES)
    message: str = ""
    doc_url: str = ""
    request_id: str = ""
    retryable: bool = False
    details: Mapping[str, str] = field(default_factory=dict)
    param: str = ""


#: Every public record, by name, in the order the spec and the client list them.
MODELS: dict[str, type] = {model.__name__: model for model in (
    Health, Finding, Verdict, CheckRequest, AskChoice, Ask, AskRequest, AskAnswer, Approval, ApprovalAnswer, ApprovalChallenge, Pairing, PairingRequest,
    ShieldRow, ShieldSection, ShieldOption, ShieldStatus,
    SshKey, SshLogin, SshUnreadable, SshNote, SshControl, SshOrganisation, SshApproval, FreezeStatus, SshAccessStatus, ProtectionState, ProtectionChange, ListingAccepted,
    NotificationPolicy, Event, Job, HookAnswer, ErrorBody,
)}
