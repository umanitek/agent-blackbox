"""The engine SDK's public records (``records``) and the facts the generators read from them (``schema``).

Usage::

    from plugins.blackbox.engine import models
    models.Verdict(decision="block", reason="verified threat")
    models.MODELS["Finding"]; models.json_schema(models.Finding)

Standard library only: the hot path never imports this, and the records have no behaviour of their
own. Changing a field means regenerating the spec and the client (``python -m
plugins.blackbox.engine.contract``); the drift test fails until both are committed.
"""

from __future__ import annotations

from .agent_records import (Agent, AgentAction, AgentAttachCoverage, AgentCoverage, AgentFacet, AgentHistoryFacets,
                            AgentHookSession, AgentHooksChanged, AgentInstance, AgentInstructionFile, AgentMcpServer,
                            AgentProblem, AgentProcess, AgentProfile, AgentProfileDetail, AgentProtectAll,
                            AgentProtection, AgentScopeSettings, AgentUnprotectedRun, AttachedAgent, ConnectedAgent, ExportedInstance)
from .overview.activity_records import ActivityEntry, ActivityFinding
from .addition_records import AdditionChange, ShieldAddition, ShieldAdditionInfo
from .agent_map_records import (AgentMap, AgentMapCoverage, AgentMapEntry, AgentMapEvent, AgentMapInstalled,
                                AgentMapLaunch, AgentMapProfiles, AgentMapScope, AgentMapSource, AgentMapTerm)
from .conversation_records import (ConversationTurn, FindingConversation, KeptPrompt, PromptTextState, WatchSuggestion)
from .local_graph_records import EVENT_KINDS, SESSION_STATUSES, LocalEvent, LocalGraph, LocalSession, LocalThreat
from .network.exposure_records import (PostureCheck, PostureFix, PostureFixes, PostureRefreshRequested, PostureView,
                               TamperGuardChange, TamperGuardState, RISKS, ExposedListener, ExposureView,
                               ProgramSignature, StartupItem, TamperStatus)
from .file_records import (FileChange, FileRefusal, OpenInSandbox, ProtectedItem, ProtectRequest, SandboxAgent,
                           SandboxApp, SandboxLaunch, SandboxLayer, SandboxOpened, SandboxStatus)
from .network.network_records import (AddressBlock, AddressUnblock, AutoBlock, BlockedAddress, BlockedName, BruteForce,
                              EnforcerStatus, FailedLogin, Freeze, GraphState, ListSizeAcceptance, NetworkAlert,
                              NetworkOverview, PublicList, RemoteAccess, RemoteAlert, RemoteLock, RemoteProcess,
                              RemoteService, RemoteSession, RemoteSettingsChange, RemoteTool, RemoteWho, SessionEnd,
                              SessionEndRequested, SshKeyApproval, SshKeyChoice, SshKeyRemoval,
                              SshKeyRemovalRequested, SshSettingsChange, Unfreeze)
from .notification_records import (DeliveredCursor, DeliveredMark, LeaseRequest, Notice, NotificationDelivery,
                                   NotificationFeed, NotificationLease, NotificationPolicyChange, NotificationTest,
                                   NotifierState)
from .overview.overview_records import Overview, OverviewEnforcer, OverviewHealthItem
from .permission_records import (AgentStop, AskHeldBack, CataloguePermission, FolderClear, FolderRule, FolderSet,
                                 NamedRule, OpenPlace, OpenPlaceChange, Permission, PermissionCatalogue, PermissionChange,
                                 PermissionClear, PermissionRule, RestartNeeded, ScopeAgent, UnreadRule)
from .fields import BadRecord, read_record
from .records import (ERROR_CODES, MODELS, Approval, ApprovalAnswer, ApprovalChallenge, Ask, AskAnswer, AskChoice,
                      AskRequest, CheckRequest, ErrorBody, Event, Finding, FreezeStatus, Health, HookAnswer, Job,
                      ListingAccepted, NotificationPolicy, Pairing, PairingRequest, ProtectionChange,
                      ProtectionState, ShieldOption, ShieldRow, ShieldSection, ShieldStatus, SshAccessStatus, Verdict)
from .fields import FieldFact, choices, fields_of, json_schema
from .settings_records import CategoryChange, CategorySetting, PromptTextDeleted, Settings, SettingsChange
from .shield_records import (ShieldEvent, ShieldEventFact, ShieldEventSession, ShieldEventStep, SshApproval,
                             SshControl, SshKey, SshLogin, SshNote, SshOrganisation, SshUnreadable)
from .shield_settings_records import (ShieldSettingField, ShieldSettingOption, ShieldSettingsChange,
                                      ShieldSettingsForm, ShieldSettingUnread, ShieldSettingValues)
from .threat_records import LOOKUP_STATES, CommunityStanding, CommunityStats, GraphCount, GraphPage, GraphRow, GraphSyncProgress, LookupSource, ThreatMatch, ThreatRule, ThreatStatus, TierProgress
from .network.traffic_records import (AddressInfo, AppConnection, AppTraffic, Battery, DiskUse, MemoryUse,
                              NetworkInterface, NetworkTraffic, SystemStatus)

MODELS.update({model.__name__: model for model in (NotificationPolicy, CategorySetting, CategoryChange, Settings, SettingsChange, PromptTextDeleted)})   # the protection settings
MODELS.update({model.__name__: model for model in (Agent, AgentProtection, AgentAction, AgentInstance, AgentHookSession, AgentCoverage, AgentHooksChanged, AgentProblem, AgentProfile,
                                                    AgentProcess, AgentFacet, AgentHistoryFacets, AgentInstructionFile,
                                                    AgentScopeSettings, AgentMcpServer, AgentProfileDetail, AttachedAgent,
                                                    AgentAttachCoverage, AgentProtectAll, ConnectedAgent, AgentUnprotectedRun, ExportedInstance)})   # a nested record before its user   # the agents screen's records (A3)
MODELS.update({model.__name__: model for model in (   # the agents map behind "What Blackbox protects" (DEC-298)
    AgentMapTerm, AgentMapSource, AgentMapProfiles, AgentMapScope, AgentMapLaunch, AgentMapEvent, AgentMapCoverage,
    AgentMapInstalled, AgentMapEntry, AgentMap)})
MODELS.update({model.__name__: model for model in (ConversationTurn, FindingConversation, KeptPrompt, PromptTextState, WatchSuggestion)})   # DEC-290
MODELS.update({model.__name__: model for model in (   # threats.status, .lookup (nested records first)
    TierProgress, GraphSyncProgress, LookupSource, ThreatStatus, ThreatMatch, CommunityStats, GraphCount, GraphRow, GraphPage)})
# CommunityStanding first: a generated client defines a nested record before the one that names it.
MODELS.update({CommunityStanding.__name__: CommunityStanding,   # the Graph page's community facts (DEC-298)
               ThreatRule.__name__: ThreatRule})   # the findings screen's rule read (DEC-324)
MODELS.update({model.__name__: model for model in (ShieldAddition, ShieldAdditionInfo, AdditionChange)})   # an add-on's additions (DEC-346)
MODELS.update({model.__name__: model for model in (ActivityFinding, ActivityEntry)})   # the activity trail (activity.recent)
MODELS.update({model.__name__: model for model in (OverviewEnforcer, OverviewHealthItem, Overview)})   # the overview (overview.get)
MODELS.update({model.__name__: model for model in (LocalThreat, LocalEvent, LocalSession, LocalGraph)})   # the Local graph tab (findings.local_graph)
MODELS.update({model.__name__: model for model in (   # the shields screen's events (§18)
    ShieldEventFact, ShieldEventStep, ShieldEventSession, ShieldEvent)})
MODELS.update({model.__name__: model for model in (   # the File Shield page's records (A2)
    ProtectedItem, FileRefusal, FileChange, SandboxLayer, SandboxLaunch, SandboxAgent, SandboxApp, SandboxStatus,
    ProtectRequest, OpenInSandbox, SandboxOpened)})
MODELS.update({model.__name__: model for model in (   # the permissions card's records (A2 F2)
    Permission, PermissionChange, AskHeldBack,
    CataloguePermission, PermissionRule, FolderRule, UnreadRule, OpenPlace, RestartNeeded, NamedRule, ScopeAgent,
    PermissionCatalogue, PermissionClear, FolderSet, FolderClear, OpenPlaceChange, AgentStop)})
MODELS.update({model.__name__: model for model in (   # the Network Shield page's records (A4, §20)
    AddressInfo, DiskUse, MemoryUse, NetworkInterface, Battery, SystemStatus, AppConnection, AppTraffic, NetworkTraffic, PublicList, BruteForce, AutoBlock, BlockedAddress, FailedLogin, ProgramSignature, ExposedListener, StartupItem, TamperStatus, ExposureView, PostureCheck, PostureView, PostureFix, PostureFixes, PostureRefreshRequested, TamperGuardChange, TamperGuardState, EnforcerStatus, GraphState, BlockedName, NetworkAlert, NetworkOverview, RemoteWho, RemoteProcess, RemoteSession, RemoteAlert, RemoteService, RemoteTool, RemoteAccess, RemoteLock, SessionEnd, SessionEndRequested, AddressBlock, SshSettingsChange, SshKeyApproval, SshKeyChoice, SshKeyRemoval, SshKeyRemovalRequested, ListSizeAcceptance, RemoteSettingsChange, AddressUnblock, Freeze, Unfreeze)})
MODELS.update({model.__name__: model for model in (   # a shield's settings form (the companion-app gaps)
    ShieldSettingOption, ShieldSettingField, ShieldSettingValues, ShieldSettingUnread, ShieldSettingsForm,
    ShieldSettingsChange)})
MODELS.update({model.__name__: model for model in (   # notifications (a companion app's move onto v1, DEC-298)
    NotificationPolicyChange, Notice, NotificationFeed, LeaseRequest, NotificationLease, DeliveredMark, DeliveredCursor,
    NotifierState, NotificationDelivery, NotificationTest)})

__all__ = [
                            "ERROR_CODES",
                            "EVENT_KINDS",
                            "LOOKUP_STATES",
                            "MODELS",
                            "RISKS",
                            "SESSION_STATUSES",
                            "ActivityEntry",
                            "ActivityFinding",
                            "AdditionChange",
                            "AddressBlock",
                            "AddressInfo",
                            "AddressUnblock",
                            "Agent",
                            "AgentAction",
                            "AgentAttachCoverage",
                            "AgentCoverage",
                            "AgentFacet",
                            "AgentHistoryFacets",
                            "AgentHookSession",
                            "AgentHooksChanged",
                            "AgentInstance",
                            "AgentInstructionFile",
                            "AgentMap",
                            "AgentMapCoverage",
                            "AgentMapEntry",
                            "AgentMapEvent",
                            "AgentMapInstalled",
                            "AgentMapLaunch",
                            "AgentMapProfiles",
                            "AgentMapScope",
                            "AgentMapSource",
                            "AgentMapTerm",
                            "AgentMcpServer",
                            "AgentProblem",
                            "AgentProcess",
                            "AgentProfile",
                            "AgentProfileDetail",
                            "AgentProtectAll",
                            "AgentProtection",
                            "AgentScopeSettings",
                            "AgentStop",
                            "AgentUnprotectedRun",
                            "AppConnection",
                            "AppTraffic",
                            "Approval",
                            "ApprovalAnswer",
                            "ApprovalChallenge",
                            "Ask",
                            "AskAnswer",
                            "AskChoice",
                            "AskHeldBack",
                            "AskRequest",
                            "AttachedAgent",
                            "AutoBlock",
                            "BadRecord",
                            "Battery",
                            "BlockedAddress",
                            "BlockedName",
                            "BruteForce",
                            "CataloguePermission",
                            "CategoryChange",
                            "CategorySetting",
                            "CheckRequest",
                            "CommunityStanding",
                            "CommunityStats",
                            "ConnectedAgent",
                            "ConversationTurn",
                            "DeliveredCursor",
                            "DeliveredMark",
                            "DiskUse",
                            "EnforcerStatus",
                            "ErrorBody",
                            "Event",
                            "ExportedInstance",
                            "ExposedListener",
                            "ExposureView",
                            "FailedLogin",
                            "FieldFact",
                            "FileChange",
                            "FileRefusal",
                            "Finding",
                            "FindingConversation",
                            "FolderClear",
                            "FolderRule",
                            "FolderSet",
                            "Freeze",
                            "FreezeStatus",
                            "GraphCount",
                            "GraphPage",
                            "GraphRow",
                            "GraphState",
                            "GraphSyncProgress",
                            "Health",
                            "HookAnswer",
                            "Job",
                            "KeptPrompt",
                            "LeaseRequest",
                            "ListSizeAcceptance",
                            "ListingAccepted",
                            "LocalEvent",
                            "LocalGraph",
                            "LocalSession",
                            "LocalThreat",
                            "LookupSource",
                            "MemoryUse",
                            "NamedRule",
                            "NetworkAlert",
                            "NetworkInterface",
                            "NetworkOverview",
                            "NetworkTraffic",
                            "Notice",
                            "NotificationDelivery",
                            "NotificationFeed",
                            "NotificationLease",
                            "NotificationPolicy",
                            "NotificationPolicyChange",
                            "NotificationTest",
                            "NotifierState",
                            "OpenInSandbox",
                            "OpenPlace",
                            "OpenPlaceChange",
                            "Overview",
                            "OverviewEnforcer",
                            "OverviewHealthItem",
                            "Pairing",
                            "PairingRequest",
                            "Permission",
                            "PermissionCatalogue",
                            "PermissionChange",
                            "PermissionClear",
                            "PermissionRule",
                            "PostureCheck",
                            "PostureFix",
                            "PostureFixes",
                            "PostureRefreshRequested",
                            "PostureView",
                            "ProgramSignature",
                            "PromptTextDeleted",
                            "PromptTextState",
                            "ProtectRequest",
                            "ProtectedItem",
                            "ProtectionChange",
                            "ProtectionState",
                            "PublicList",
                            "RemoteAccess",
                            "RemoteAlert",
                            "RemoteLock",
                            "RemoteProcess",
                            "RemoteService",
                            "RemoteSession",
                            "RemoteSettingsChange",
                            "RemoteTool",
                            "RemoteWho",
                            "RestartNeeded",
                            "SandboxAgent",
                            "SandboxApp",
                            "SandboxLaunch",
                            "SandboxLayer",
                            "SandboxOpened",
                            "SandboxStatus",
                            "ScopeAgent",
                            "SessionEnd",
                            "SessionEndRequested",
                            "Settings",
                            "SettingsChange",
                            "ShieldAddition",
                            "ShieldAdditionInfo",
                            "ShieldEvent",
                            "ShieldEventFact",
                            "ShieldEventSession",
                            "ShieldEventStep",
                            "ShieldOption",
                            "ShieldRow",
                            "ShieldSection",
                            "ShieldSettingField",
                            "ShieldSettingOption",
                            "ShieldSettingUnread",
                            "ShieldSettingValues",
                            "ShieldSettingsChange",
                            "ShieldSettingsForm",
                            "ShieldStatus",
                            "SshAccessStatus",
                            "SshApproval",
                            "SshControl",
                            "SshKey",
                            "SshKeyApproval",
                            "SshKeyChoice",
                            "SshKeyRemoval",
                            "SshKeyRemovalRequested",
                            "SshLogin",
                            "SshNote",
                            "SshOrganisation",
                            "SshSettingsChange",
                            "SshUnreadable",
                            "StartupItem",
                            "SystemStatus",
                            "TamperGuardChange",
                            "TamperGuardState",
                            "TamperStatus",
                            "ThreatMatch",
                            "ThreatRule",
                            "ThreatStatus",
                            "TierProgress",
                            "Unfreeze",
                            "UnreadRule",
                            "Verdict",
                            "WatchSuggestion",
                            "choices",
                            "fields_of",
                            "json_schema",
                            "read_record",
]
