"""The engine SDK's records, as the client receives them.

GENERATED from the engine's public records (``plugins/blackbox/engine/models``) by
``python -m plugins.blackbox.engine.contract``. Do not edit: change the records and regenerate.

Usage::

    verdict = Verdict.from_json(answer.body)
    verdict.decision, verdict.findings[0].severity, verdict.extra
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Literal, Mapping, Optional

from ._models.addition import AdditionChange, ShieldAddition, ShieldAdditionInfo
from ._models.agent import (
    Agent, AgentAction, AgentAttachCoverage, AgentCoverage, AgentFacet,
    AgentHistoryFacets, AgentHooksChanged, AgentHookSession, AgentInstance,
    AgentInstructionFile, AgentMcpServer, AgentProblem, AgentProcess, AgentProfile,
    AgentProfileDetail, AgentProtectAll, AgentProtection, AgentScopeSettings,
    AgentUnprotectedRun, AttachedAgent, ConnectedAgent, ExportedInstance,
)
from ._models.agent_map import (
    AgentMap, AgentMapCoverage, AgentMapEntry, AgentMapEvent, AgentMapInstalled,
    AgentMapLaunch, AgentMapProfiles, AgentMapScope, AgentMapSource, AgentMapTerm,
)
from ._models.conversation import (
    ConversationTurn, KeptPrompt, PromptTextState, WatchSuggestion,
)
from ._models.file import (
    FileChange, FileRefusal, OpenInSandbox, ProtectedItem, ProtectRequest, SandboxAgent,
    SandboxApp, SandboxLaunch, SandboxLayer, SandboxOpened, SandboxStatus,
)
from ._models.local_graph import LocalEvent, LocalGraph, LocalSession, LocalThreat
from ._models.network.exposure import (
    ExposedListener, ExposureView, PostureCheck, PostureFix, PostureFixes,
    PostureRefreshRequested, PostureView, ProgramSignature, StartupItem,
    TamperGuardChange, TamperGuardState, TamperStatus,
)
from ._models.network.network import (
    AddressBlock, AddressUnblock, AutoBlock, BlockedAddress, BlockedName, BruteForce,
    EnforcerStatus, FailedLogin, Freeze, GraphState, ListSizeAcceptance, NetworkAlert,
    NetworkOverview, PublicList, RemoteAccess, RemoteAlert, RemoteLock, RemoteProcess,
    RemoteService, RemoteSession, RemoteSettingsChange, RemoteTool, RemoteWho,
    SessionEnd, SessionEndRequested, SshKeyApproval, SshKeyChoice, SshKeyRemoval,
    SshKeyRemovalRequested, SshSettingsChange, Unfreeze,
)
from ._models.network.traffic import (
    AddressInfo, AppConnection, AppTraffic, Battery, DiskUse, MemoryUse,
    NetworkInterface, NetworkTraffic, SystemStatus,
)
from ._models.notification import (
    DeliveredCursor, DeliveredMark, LeaseRequest, Notice, NotificationDelivery,
    NotificationFeed, NotificationLease, NotificationPolicy, NotificationPolicyChange,
    NotificationTest, NotifierState,
)
from ._models.overview.activity import ActivityEntry, ActivityFinding
from ._models.overview.overview import Overview, OverviewEnforcer, OverviewHealthItem
from ._models.permission import (
    AgentStop, AskHeldBack, CataloguePermission, FolderClear, FolderRule, FolderSet,
    NamedRule, OpenPlace, OpenPlaceChange, Permission, PermissionCatalogue,
    PermissionChange, PermissionClear, PermissionRule, RestartNeeded, ScopeAgent,
    UnreadRule,
)
from ._models.settings import (
    CategoryChange, CategorySetting, PromptTextDeleted, Settings, SettingsChange,
)
from ._models.shield import (
    FreezeStatus, ShieldEvent, ShieldEventFact, ShieldEventSession, ShieldEventStep,
    ShieldOption, ShieldRow, ShieldSection, ShieldStatus, SshAccessStatus, SshApproval,
    SshControl, SshKey, SshLogin, SshNote, SshOrganisation, SshUnreadable,
)
from ._models.shield_settings import (
    ShieldSettingField, ShieldSettingOption, ShieldSettingsChange, ShieldSettingsForm,
    ShieldSettingUnread, ShieldSettingValues,
)
from ._models.threat import (
    CommunityStanding, CommunityStats, GraphCount, GraphPage, GraphRow,
    GraphSyncProgress, LookupSource, ThreatMatch, ThreatRule, ThreatStatus,
    TierProgress,
)
from ._record import _Record


@dataclass(frozen=True)
class Health(_Record):
    """The engine's coarse health, readable by any local program: on, degraded or off, what it serves and where its home is. ``proof`` answers a ``nonce`` (the client's check that it is the recorded engine). A client answers ``off`` itself when no engine answers, and ``starting`` while the engine is in its start window."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"state"})

    state: Literal["on", "degraded", "off", "starting"] | str = ""
    api: str = ''
    engine_version: str = ''
    home: str = ''
    instance_id: str = ''
    proof: Optional[str] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Finding(_Record):
    """One thing Blackbox found in an action: what kind, how severe, which rule tier, and what to do."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"id", "category", "severity"})

    id: str = ""
    category: str = ""
    severity: Literal["info", "low", "medium", "high", "critical"] | str = ""
    title: str = ''
    tier: Literal["verified", "community", "heuristic", "custom", "local"] | str = 'custom'
    confirmed: bool = False
    tool: str = ''
    kind: Optional[str] = None
    rule: str = ''
    advice: str = ''
    at: Optional[float] = None
    agent: str = ''
    project: str = ''
    matched: str = ''
    evidence: str = ''
    fields: Mapping[str, str] = field(default_factory=dict)
    key: str = ''
    blocking: bool = False
    rank: int = 0
    event: str = ''
    decision: str = ''
    found_in: str = ''
    session: str = ''
    folder: str = ''
    after_install: bool = False
    occurrence: str = ''
    source: Literal["public", "community", "heuristic", "custom", "llm", "secret", "engine", "helper", ""] | str = 'heuristic'
    host_agent: str = ''
    tool_call_id: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Verdict(_Record):
    """Blackbox's judgement of one action. ``checked`` is False when the engine could not judge it (the client then applies its fail-open policy). True means Blackbox judged the call, not that the threat graph was asked, so do not read it as clean: while the graph does not answer, a listed address, file hash or wallet can pass without a finding, and a package gets a finding that says it was not checked. The owner's ``threats.status`` tells (``lookups.state`` is ``live`` when the last lookup was answered). A later version will make this meaning stricter. ``ask_id`` names the question put to the person."""

    _NESTED: ClassVar[dict[str, type]] = {"findings": Finding}

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"decision"})

    decision: Literal["allow", "flag", "ask", "block"] | str = ""
    checked: bool = True
    reason: str = ''
    message: str = ''
    findings: tuple[Finding, ...] = ()
    overridden: bool = False
    ask_id: Optional[str] = None
    doc_url: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class CheckRequest(_Record):
    """An action to judge: the tool and its arguments as the agent would run it. ``args`` is the one free-form object in the contract, because every tool has its own arguments. ``agent`` is the label a developer's own agent gives itself (always ``custom:<name>``; the engine binds it to the calling program on first use and never lets it name a catalogue agent)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"tool"})

    tool: str = ""
    args: Mapping[str, object] = field(default_factory=dict)
    cwd: str = ''
    agent: Optional[str] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AskChoice(_Record):
    """One answer a person is offered for an ask, in the words every client shows: ``once``, ``agent`` (this agent type), ``all`` (every agent) or ``deny``."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"choice"})

    choice: Literal["once", "agent", "all", "deny"] | str = ""
    label: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Ask(_Record):
    """An agent asked for a permission it does not have; the person answers it. ``answers`` are the ones to offer, ``default`` the one to suggest, and ``project_choice`` the project a lasting allow (``agent``, ``all``) may be kept to ("" when none). The OWNER's alone ("" for an agent reading or opening its own ask): the permission's ``name`` and what allowing it can ``cost``, the asker's product name (``agent_name``), the ``project`` it asked in, File Shield's sentence for the person (``text``: "Codex in ~/shop wants to use Docker.", the host or item asked for quoted and capped) and ``detail``, the text the person must read before answering."""

    _NESTED: ClassVar[dict[str, type]] = {"answers": AskChoice}

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"id", "agent", "capability"})

    id: str = ""
    agent: str = ""
    capability: str = ""
    what: str = ''
    state: Literal["waiting", "allowed", "denied", "expired"] | str = 'waiting'
    asked_at: float = 0.0
    detail: str = ''
    answers: tuple[AskChoice, ...] = ()
    default: str = ''
    project_choice: str = ''
    name: str = ''
    cost: str = ''
    agent_name: str = ''
    project: str = ''
    text: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AskRequest(_Record):
    """What an agent asks for: one capability, what it is for, and why."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"capability"})

    capability: str = ""
    what: str = ''
    reason: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AskAnswer(_Record):
    """The person's answer to an ask: allow this ``once``, for this ``agent`` type, for ``all`` agents, ``always`` (this agent in this project: an older client's answer), or ``deny``. ``project``: keep an ``agent`` or ``all`` allow to the ask's project (``Ask.project_choice``). Every allow waits for the person; deny applies at once."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"answer"})

    answer: Literal["once", "agent", "all", "always", "deny"] | str = ""
    project: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Approval(_Record):
    """A change held for the person's confirmation (a weakening change). It applies only once they say yes, and only as it was asked."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"id"})

    id: str = ""
    summary: str = ''
    state: Literal["waiting", "approved", "denied", "expired"] | str = 'waiting'
    expires_at: float = 0.0
    reasons: tuple[str, ...] = ()
    route: str = ''
    body_sha256: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ApprovalAnswer(_Record):
    """A companion app's signed answer to a held change (the proof is made with its paired key)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"approve", "proof"})

    approve: bool = False
    proof: str = ""
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ApprovalChallenge(_Record):
    """``blackbox approve``'s one-time challenge for one held change: the person confirms it from their own terminal when root writes *nonce* into *folder* (the root-owned folder the engine checks)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"nonce", "folder"})

    nonce: str = ""
    folder: str = ""
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Pairing(_Record):
    """Whether a companion app's key is paired, and where the person can confirm a held change: in the system's own dialog (``confirm_here``) or with ``blackbox approve`` in a terminal (``confirm_in_terminal``)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"paired"})

    paired: bool = False
    confirm_here: bool = False
    confirm_in_terminal: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class PairingRequest(_Record):
    """A companion app's key to pair (64 hex characters: 32 bytes), with ``proof``, the key in force's signature of the new key (``HMAC-SHA256(current, "pair:<new key hex>")``), when one is paired; without it a key is held for the person."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"key"})

    key: str = ""
    proof: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ProtectionState(_Record):
    """Whether the person stopped Blackbox (every agent's hooks then pass everything and record nothing) and since when (``blackbox stop`` / ``start``; the dashboard's Stop)."""

    stopped: bool = False
    since: Optional[float] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ProtectionChange(_Record):
    """Stop protection (``true``: waits for the person) or turn it back on (``false``: at once)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"stopped"})

    stopped: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ListingAccepted(_Record):
    """The person accepted that verified threat records the DKG node listed before are gone: how many were accepted, and how many the node still lists (those stay checked)."""

    accepted: int = 0
    still_listed: int = 0
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Event(_Record):
    """One thing that happened, in order. ``cursor`` resumes after it; ``ref`` names what it is about (a finding, an ask, an approval, a shield). A ``gap`` event says events from ``gap_from`` to ``gap_to`` can no longer be read — never a silent skip."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"cursor", "kind"})

    cursor: str = ""
    kind: Literal["finding", "ask.waiting", "ask.answered", "approval.waiting", "approval.done", "gap"] | str = ""
    at: float = 0.0
    ref: str = ''
    summary: str = ''
    gap_from: Optional[str] = None
    gap_to: Optional[str] = None
    outcome: Literal["", "answered", "approved", "denied", "dropped", "expired"] | str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Job(_Record):
    """A long call (a sync, a rescan) running in the engine; ask it again by ``id`` until it is done. *progress*: how far it is, 0 to 1 (None while it can not tell); *message*: what it is doing now, in words ("" none)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"id"})

    id: str = ""
    kind: str = ''
    state: Literal["running", "done", "failed"] | str = 'running'
    started_at: float = 0.0
    finished_at: Optional[float] = None
    error_code: Optional[str] = None
    progress: Optional[float] = None
    message: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class HookAnswer(_Record):
    """The engine's answer to one agent hook event (the hook runner's ``hooks.event``): ``decision`` is ``block`` for an action stopped (``message`` says why, for the agent), ``flag`` or ``allow`` otherwise (empty when the event decides nothing); ``note`` is what an agent is told after a tool ran; ``recorded`` whether the event was recorded as that agent's (only an event from its own hook runner is)."""

    decision: str = ''
    message: str = ''
    note: str = ''
    recorded: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ErrorBody(_Record):
    """Why a request failed: a stable ``code``, words for people, a help page and the request's id. ``param``: the request field refused, for ``invalid_request`` ("scope.folder", "rules[2]"; "" when no one field is)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"code"})

    code: Literal["engine_unavailable", "engine_starting", "engine_identity_unproven", "engine_too_old", "not_authorized", "scope_refused", "agent_cannot_change", "read_only_view", "caller_unverified", "agent_not_trusted", "approval_denied", "approval_expired", "not_found", "invalid_request", "query_limit", "too_large", "rate_limited", "graph_unavailable", "internal", "conversation_text_off", "idempotency_key_reused", "addon_unavailable"] | str = ""
    message: str = ''
    doc_url: str = ''
    request_id: str = ''
    retryable: bool = False
    details: Mapping[str, str] = field(default_factory=dict)
    param: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class FindingConversation(_Record):
    """One finding occurrence. ``conversation``, ``tool_input`` and ``tool_result`` (what the tool answered) are filled only when asked for (``include=conversation``) and allowed; ``included`` says which it was, and ``truncated`` that the kept text was cut short when it was recorded."""

    _NESTED: ClassVar[dict[str, type]] = {"finding": Finding, "conversation": ConversationTurn}

    finding: Finding = field(default_factory=Finding)
    included: bool = False
    conversation: tuple[ConversationTurn, ...] = ()
    tool_input: str = ''
    tool_result: str = ''
    truncated: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["ActivityEntry", "ActivityFinding", "AdditionChange", "AddressBlock", "AddressInfo", "AddressUnblock", "Agent", "AgentAction", "AgentAttachCoverage", "AgentCoverage", "AgentFacet", "AgentHistoryFacets", "AgentHookSession", "AgentHooksChanged", "AgentInstance", "AgentInstructionFile", "AgentMap", "AgentMapCoverage", "AgentMapEntry", "AgentMapEvent", "AgentMapInstalled", "AgentMapLaunch", "AgentMapProfiles", "AgentMapScope", "AgentMapSource", "AgentMapTerm", "AgentMcpServer", "AgentProblem", "AgentProcess", "AgentProfile", "AgentProfileDetail", "AgentProtectAll", "AgentProtection", "AgentScopeSettings", "AgentStop", "AgentUnprotectedRun", "AppConnection", "AppTraffic", "Approval", "ApprovalAnswer", "ApprovalChallenge", "Ask", "AskAnswer", "AskChoice", "AskHeldBack", "AskRequest", "AttachedAgent", "AutoBlock", "Battery", "BlockedAddress", "BlockedName", "BruteForce", "CataloguePermission", "CategoryChange", "CategorySetting", "CheckRequest", "CommunityStanding", "CommunityStats", "ConnectedAgent", "ConversationTurn", "DeliveredCursor", "DeliveredMark", "DiskUse", "EnforcerStatus", "ErrorBody", "Event", "ExportedInstance", "ExposedListener", "ExposureView", "FailedLogin", "FileChange", "FileRefusal", "Finding", "FindingConversation", "FolderClear", "FolderRule", "FolderSet", "Freeze", "FreezeStatus", "GraphCount", "GraphPage", "GraphRow", "GraphState", "GraphSyncProgress", "Health", "HookAnswer", "Job", "KeptPrompt", "LeaseRequest", "ListSizeAcceptance", "ListingAccepted", "LocalEvent", "LocalGraph", "LocalSession", "LocalThreat", "LookupSource", "MemoryUse", "NamedRule", "NetworkAlert", "NetworkInterface", "NetworkOverview", "NetworkTraffic", "Notice", "NotificationDelivery", "NotificationFeed", "NotificationLease", "NotificationPolicy", "NotificationPolicyChange", "NotificationTest", "NotifierState", "OpenInSandbox", "OpenPlace", "OpenPlaceChange", "Overview", "OverviewEnforcer", "OverviewHealthItem", "Pairing", "PairingRequest", "Permission", "PermissionCatalogue", "PermissionChange", "PermissionClear", "PermissionRule", "PostureCheck", "PostureFix", "PostureFixes", "PostureRefreshRequested", "PostureView", "ProgramSignature", "PromptTextDeleted", "PromptTextState", "ProtectRequest", "ProtectedItem", "ProtectionChange", "ProtectionState", "PublicList", "RemoteAccess", "RemoteAlert", "RemoteLock", "RemoteProcess", "RemoteService", "RemoteSession", "RemoteSettingsChange", "RemoteTool", "RemoteWho", "RestartNeeded", "SandboxAgent", "SandboxApp", "SandboxLaunch", "SandboxLayer", "SandboxOpened", "SandboxStatus", "ScopeAgent", "SessionEnd", "SessionEndRequested", "Settings", "SettingsChange", "ShieldAddition", "ShieldAdditionInfo", "ShieldEvent", "ShieldEventFact", "ShieldEventSession", "ShieldEventStep", "ShieldOption", "ShieldRow", "ShieldSection", "ShieldSettingField", "ShieldSettingOption", "ShieldSettingUnread", "ShieldSettingValues", "ShieldSettingsChange", "ShieldSettingsForm", "ShieldStatus", "SshAccessStatus", "SshApproval", "SshControl", "SshKey", "SshKeyApproval", "SshKeyChoice", "SshKeyRemoval", "SshKeyRemovalRequested", "SshLogin", "SshNote", "SshOrganisation", "SshSettingsChange", "SshUnreadable", "StartupItem", "SystemStatus", "TamperGuardChange", "TamperGuardState", "TamperStatus", "ThreatMatch", "ThreatRule", "ThreatStatus", "TierProgress", "Unfreeze", "UnreadRule", "Verdict", "WatchSuggestion"]
