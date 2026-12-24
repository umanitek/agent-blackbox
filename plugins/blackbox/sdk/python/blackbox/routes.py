"""The v1 routes as the client knows them: each operation's method, path, scopes and whether it changes
state or may be held for the person.

GENERATED from the engine's route table (``plugins/blackbox/engine/contract/routes.py``) by
``python -m plugins.blackbox.engine.contract``. Do not edit: change the table and regenerate.
The test engine (``blackbox.testing``) enforces these scopes as the engine does.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Route:
    """One v1 operation."""

    method: str
    path: str
    operation: str
    scopes: tuple[str, ...]
    response: str
    many: bool = False
    changes: bool = False
    may_hold: bool = False


ROUTES: tuple[Route, ...] = (
    Route('GET', '/api/v1/health', 'health.get', ('owner', 'agent', 'unidentified', 'viewer'), 'Health', many=False, changes=False, may_hold=False),
    Route('POST', '/api/v1/check', 'check.run', ('owner', 'agent', 'unidentified'), 'Verdict', many=False, changes=False, may_hold=False),
    Route('GET', '/api/v1/findings', 'findings.recent', ('owner', 'agent', 'viewer'), 'Finding', many=True, changes=False, may_hold=False),
    Route('GET', '/api/v1/findings/{id}', 'findings.get', ('owner', 'agent', 'viewer'), 'Finding', many=False, changes=False, may_hold=False),
    Route('GET', '/api/v1/findings/occurrences/{id}', 'findings.occurrence', ('owner',), 'FindingConversation', many=False, changes=False, may_hold=False),
    Route('GET', '/api/v1/local-graph', 'findings.local_graph', ('owner',), 'LocalGraph', many=False, changes=False, may_hold=False),
    Route('GET', '/api/v1/findings/occurrences/{id}/watch', 'findings.watch', ('owner',), 'WatchSuggestion', many=False, changes=False, may_hold=False),
    Route('GET', '/api/v1/activity', 'activity.recent', ('owner',), 'ActivityEntry', many=True, changes=False, may_hold=False),
    Route('GET', '/api/v1/overview', 'overview.get', ('owner',), 'Overview', many=False, changes=False, may_hold=False),
    Route('GET', '/api/v1/events', 'events.read', ('owner', 'agent'), 'Event', many=True, changes=False, may_hold=False),
    Route('GET', '/api/v1/approvals', 'approvals.waiting', ('owner',), 'Approval', many=True, changes=False, may_hold=False),
    Route('GET', '/api/v1/approvals/{id}', 'approvals.get', ('owner',), 'Approval', many=False, changes=False, may_hold=False),
    Route('POST', '/api/v1/approvals/{id}/answer', 'approvals.answer', ('owner',), 'Approval', many=False, changes=True, may_hold=False),
    Route('POST', '/api/v1/approvals/{id}/challenge', 'approvals.challenge', ('owner',), 'ApprovalChallenge', many=False, changes=True, may_hold=False),
    Route('POST', '/api/v1/approvals/{id}/confirm', 'approvals.confirm', ('owner',), 'Approval', many=False, changes=True, may_hold=False),
    Route('GET', '/api/v1/pairing', 'approvals.pairing', ('owner',), 'Pairing', many=False, changes=False, may_hold=False),
    Route('POST', '/api/v1/pairing', 'approvals.pair', ('owner',), 'Pairing', many=False, changes=True, may_hold=True),
    Route('GET', '/api/v1/permissions', 'permissions.list', ('owner', 'agent'), 'Permission', many=True, changes=False, may_hold=False),
    Route('POST', '/api/v1/permissions', 'permissions.set', ('owner',), 'Permission', many=True, changes=True, may_hold=True),
    Route('GET', '/api/v1/permissions/catalogue', 'permissions.catalogue', ('owner',), 'PermissionCatalogue', many=False, changes=False, may_hold=False),
    Route('POST', '/api/v1/permissions/clear', 'permissions.clear', ('owner',), 'PermissionCatalogue', many=False, changes=True, may_hold=True),
    Route('POST', '/api/v1/permissions/folders', 'permissions.folders_set', ('owner',), 'PermissionCatalogue', many=False, changes=True, may_hold=True),
    Route('POST', '/api/v1/permissions/folders/clear', 'permissions.folders_clear', ('owner',), 'PermissionCatalogue', many=False, changes=True, may_hold=True),
    Route('POST', '/api/v1/permissions/open-places', 'permissions.open_place_accept', ('owner',), 'PermissionCatalogue', many=False, changes=True, may_hold=True),
    Route('POST', '/api/v1/permissions/open-places/clear', 'permissions.open_place_clear', ('owner',), 'PermissionCatalogue', many=False, changes=True, may_hold=True),
    Route('POST', '/api/v1/permissions/restart-needed/stop', 'permissions.stop_for_restart', ('owner',), 'PermissionCatalogue', many=False, changes=True, may_hold=True),
    Route('GET', '/api/v1/asks/held-back', 'permissions.held_back', ('owner',), 'AskHeldBack', many=True, changes=False, may_hold=False),
    Route('GET', '/api/v1/asks', 'permissions.requests', ('owner', 'agent'), 'Ask', many=True, changes=False, may_hold=False),
    Route('POST', '/api/v1/asks', 'permissions.request', ('agent',), 'Ask', many=False, changes=True, may_hold=False),
    Route('POST', '/api/v1/asks/{id}/answer', 'permissions.answer', ('owner',), 'Ask', many=False, changes=True, may_hold=True),
    Route('GET', '/api/v1/agents', 'agents.list', ('owner', 'viewer'), 'Agent', many=True, changes=False, may_hold=False),
    Route('GET', '/api/v1/agents/instances', 'agents.instances', ('owner', 'agent', 'viewer'), 'AgentInstance', many=True, changes=False, may_hold=False),
    Route('GET', '/api/v1/agents/history/facets', 'agents.history_facets', ('owner',), 'AgentHistoryFacets', many=False, changes=False, may_hold=False),
    Route('GET', '/api/v1/agents/instances/{id}', 'agents.instance', ('owner', 'agent'), 'AgentInstance', many=False, changes=False, may_hold=False),
    Route('GET', '/api/v1/agents/instances/{id}/prompts', 'agents.kept_prompt', ('owner',), 'KeptPrompt', many=False, changes=False, may_hold=False),
    Route('GET', '/api/v1/agents/instances/{id}/kept-prompts', 'agents.kept_prompts', ('owner',), 'KeptPrompt', many=True, changes=False, may_hold=False),
    Route('GET', '/api/v1/agents/prompt-text', 'agents.prompt_text', ('owner',), 'PromptTextState', many=False, changes=False, may_hold=False),
    Route('GET', '/api/v1/agents/instances/{id}/actions', 'agents.instance_actions', ('owner', 'agent'), 'AgentAction', many=True, changes=False, may_hold=False),
    Route('GET', '/api/v1/agents/profiles', 'agents.profiles', ('owner',), 'AgentProfile', many=True, changes=False, may_hold=False),
    Route('GET', '/api/v1/agents/profiles/detail', 'agents.profile', ('owner',), 'AgentProfileDetail', many=False, changes=False, may_hold=False),
    Route('GET', '/api/v1/agents/processes/{id}', 'agents.process', ('owner',), 'AgentProcess', many=False, changes=False, may_hold=False),
    Route('GET', '/api/v1/agents/coverage', 'agents.coverage', ('owner', 'viewer'), 'AgentCoverage', many=True, changes=False, may_hold=False),
    Route('POST', '/api/v1/agents/coverage/{id}/hooks', 'agents.set_hooks', ('owner',), 'AgentHooksChanged', many=False, changes=True, may_hold=True),
    Route('GET', '/api/v1/agents/unprotected', 'agents.unprotected', ('owner', 'viewer'), 'AgentUnprotectedRun', many=True, changes=False, may_hold=False),
    Route('POST', '/api/v1/agents/{id}/protection', 'agents.protect', ('owner',), 'Agent', many=False, changes=True, may_hold=True),
    Route('POST', '/api/v1/agents/{id}/forget', 'agents.forget', ('owner',), 'Agent', many=False, changes=True, may_hold=True),
    Route('GET', '/api/v1/agents/map', 'agents.map', ('owner',), 'AgentMap', many=False, changes=False, may_hold=False),
    Route('GET', '/api/v1/agents/connected', 'agents.connected', ('owner', 'viewer'), 'ConnectedAgent', many=True, changes=False, may_hold=False),
    Route('GET', '/api/v1/agents/attach-coverage', 'agents.attach_coverage', ('owner', 'viewer'), 'AgentAttachCoverage', many=False, changes=False, may_hold=False),
    Route('POST', '/api/v1/agents/protect-all', 'agents.protect_all', ('owner',), 'AgentProtectAll', many=False, changes=True, may_hold=False),
    Route('POST', '/api/v1/agents/rescan', 'agents.rescan', ('owner',), 'Job', many=False, changes=True, may_hold=False),
    Route('GET', '/api/v1/shields', 'shields.list', ('owner', 'viewer'), 'ShieldStatus', many=True, changes=False, may_hold=False),
    Route('GET', '/api/v1/shields/{id}', 'shields.get', ('owner', 'viewer'), 'ShieldStatus', many=False, changes=False, may_hold=False),
    Route('GET', '/api/v1/shields/{id}/events', 'shields.events', ('owner', 'viewer'), 'ShieldEvent', many=True, changes=False, may_hold=False),
    Route('GET', '/api/v1/shields/{id}/event', 'shields.event', ('owner',), 'ShieldEvent', many=False, changes=False, may_hold=False),
    Route('GET', '/api/v1/shields/{id}/additions', 'shields.additions', ('owner', 'viewer'), 'ShieldAdditionInfo', many=True, changes=False, may_hold=False),
    Route('GET', '/api/v1/shields/{id}/addition', 'shields.addition', ('owner', 'viewer'), 'ShieldAddition', many=False, changes=False, may_hold=False),
    Route('POST', '/api/v1/shields/{id}/addition', 'shields.change_addition', ('owner',), 'ShieldAddition', many=False, changes=True, may_hold=True),
    Route('GET', '/api/v1/shields/network-shield/ssh', 'shields.network.ssh', ('owner',), 'SshAccessStatus', many=False, changes=False, may_hold=False),
    Route('GET', '/api/v1/shields/network-shield/freeze', 'shields.network.freeze', ('owner', 'viewer'), 'FreezeStatus', many=False, changes=False, may_hold=False),
    Route('GET', '/api/v1/shields/network-shield/system', 'shields.network.system', ('owner',), 'SystemStatus', many=False, changes=False, may_hold=False),
    Route('GET', '/api/v1/shields/network-shield/traffic', 'shields.network.traffic', ('owner',), 'NetworkTraffic', many=False, changes=False, may_hold=False),
    Route('POST', '/api/v1/shields/network-shield/ssh/settings', 'shields.network.ssh_settings', ('owner',), 'SshAccessStatus', many=False, changes=True, may_hold=True),
    Route('POST', '/api/v1/shields/network-shield/ssh/keys/approve', 'shields.network.approve_key', ('owner',), 'SshAccessStatus', many=False, changes=True, may_hold=True),
    Route('POST', '/api/v1/shields/network-shield/ssh/keys/unapprove', 'shields.network.unapprove_key', ('owner',), 'SshAccessStatus', many=False, changes=True, may_hold=False),
    Route('POST', '/api/v1/shields/network-shield/ssh/keys/remove', 'shields.network.remove_key', ('owner',), 'SshKeyRemovalRequested', many=False, changes=True, may_hold=False),
    Route('POST', '/api/v1/shields/network-shield/freeze', 'shields.network.freeze_machine', ('owner',), 'FreezeStatus', many=False, changes=True, may_hold=False),
    Route('POST', '/api/v1/shields/network-shield/freeze/lift', 'shields.network.unfreeze', ('owner',), 'FreezeStatus', many=False, changes=True, may_hold=True),
    Route('GET', '/api/v1/shields/network-shield/lists', 'shields.network.lists', ('owner', 'viewer'), 'PublicList', many=True, changes=False, may_hold=False),
    Route('POST', '/api/v1/shields/network-shield/lists/accept-size', 'shields.network.accept_list_size', ('owner',), 'PublicList', many=True, changes=True, may_hold=True),
    Route('GET', '/api/v1/shields/network-shield/remote', 'shields.network.remote', ('owner',), 'RemoteAccess', many=False, changes=False, may_hold=False),
    Route('POST', '/api/v1/shields/network-shield/remote/settings', 'shields.network.remote_settings', ('owner',), 'RemoteLock', many=False, changes=True, may_hold=True),
    Route('GET', '/api/v1/shields/network-shield/overview', 'shields.network.overview', ('owner',), 'NetworkOverview', many=False, changes=False, may_hold=False),
    Route('GET', '/api/v1/shields/network-shield/exposure', 'shields.network.exposure', ('owner',), 'ExposureView', many=False, changes=False, may_hold=False),
    Route('GET', '/api/v1/shields/network-shield/posture', 'shields.network.posture', ('owner',), 'PostureView', many=False, changes=False, may_hold=False),
    Route('POST', '/api/v1/shields/network-shield/posture/fix', 'shields.network.posture_fix', ('owner',), 'PostureFixes', many=False, changes=True, may_hold=True),
    Route('POST', '/api/v1/shields/network-shield/posture/refresh', 'shields.network.posture_refresh', ('owner',), 'PostureRefreshRequested', many=False, changes=True, may_hold=False),
    Route('POST', '/api/v1/shields/network-shield/tamper-guard', 'shields.network.tamper_guard', ('owner',), 'TamperGuardState', many=False, changes=True, may_hold=True),
    Route('GET', '/api/v1/shields/network-shield/address', 'shields.network.address', ('owner',), 'AddressInfo', many=False, changes=False, may_hold=False),
    Route('GET', '/api/v1/shields/network-shield/blocks', 'shields.network.blocks', ('owner',), 'BlockedName', many=True, changes=False, may_hold=False),
    Route('POST', '/api/v1/shields/network-shield/remote/sessions/end', 'shields.network.end_session', ('owner',), 'SessionEndRequested', many=False, changes=True, may_hold=False),
    Route('POST', '/api/v1/shields/network-shield/remote/block', 'shields.network.block_address', ('owner',), 'RemoteLock', many=False, changes=True, may_hold=False),
    Route('POST', '/api/v1/shields/network-shield/remote/unblock', 'shields.network.unblock', ('owner',), 'RemoteLock', many=False, changes=True, may_hold=True),
    Route('GET', '/api/v1/shields/file-shield/protected', 'shields.files.protected', ('owner',), 'ProtectedItem', many=True, changes=False, may_hold=False),
    Route('POST', '/api/v1/shields/file-shield/protected', 'shields.files.protect', ('owner',), 'ProtectedItem', many=True, changes=True, may_hold=False),
    Route('POST', '/api/v1/shields/file-shield/protected/remove', 'shields.files.unprotect', ('owner',), 'ProtectedItem', many=True, changes=True, may_hold=True),
    Route('GET', '/api/v1/shields/file-shield/refusals', 'shields.files.refusals', ('owner',), 'FileRefusal', many=True, changes=False, may_hold=False),
    Route('GET', '/api/v1/shields/file-shield/changes', 'shields.files.changes', ('owner',), 'FileChange', many=True, changes=False, may_hold=False),
    Route('GET', '/api/v1/shields/file-shield/sandbox', 'shields.files.sandbox', ('owner',), 'SandboxStatus', many=False, changes=False, may_hold=False),
    Route('POST', '/api/v1/shields/file-shield/sandbox/open', 'shields.files.open', ('owner',), 'SandboxOpened', many=False, changes=True, may_hold=False),
    Route('GET', '/api/v1/threats', 'threats.status', ('owner', 'agent', 'unidentified', 'viewer'), 'ThreatStatus', many=False, changes=False, may_hold=False),
    Route('GET', '/api/v1/threats/lookup', 'threats.lookup', ('owner', 'agent'), 'ThreatMatch', many=False, changes=False, may_hold=False),
    Route('GET', '/api/v1/threats/rules/{id}', 'threats.rule', ('owner',), 'ThreatRule', many=False, changes=False, may_hold=False),
    Route('GET', '/api/v1/threats/browse', 'threats.browse', ('owner',), 'GraphPage', many=False, changes=False, may_hold=False),
    Route('GET', '/api/v1/threats/community', 'threats.community', ('owner',), 'CommunityStats', many=False, changes=False, may_hold=False),
    Route('POST', '/api/v1/threats/sync', 'threats.sync', ('owner',), 'Job', many=False, changes=True, may_hold=False),
    Route('GET', '/api/v1/jobs/{id}', 'jobs.get', ('owner',), 'Job', many=False, changes=False, may_hold=False),
    Route('POST', '/api/v1/hooks/event', 'hooks.event', ('owner', 'agent', 'unidentified'), 'HookAnswer', many=False, changes=False, may_hold=False),
    Route('GET', '/api/v1/protection', 'protection.get', ('owner', 'viewer'), 'ProtectionState', many=False, changes=False, may_hold=False),
    Route('POST', '/api/v1/protection', 'protection.set', ('owner',), 'ProtectionState', many=False, changes=True, may_hold=True),
    Route('POST', '/api/v1/threats/accept-listing', 'threats.accept_listing', ('owner',), 'ListingAccepted', many=False, changes=True, may_hold=True),
    Route('GET', '/api/v1/settings', 'settings.get', ('owner',), 'Settings', many=False, changes=False, may_hold=False),
    Route('GET', '/api/v1/shields/{id}/settings', 'shields.settings', ('owner',), 'ShieldSettingsForm', many=False, changes=False, may_hold=False),
    Route('POST', '/api/v1/shields/{id}/settings', 'shields.update_settings', ('owner',), 'ShieldSettingsForm', many=False, changes=True, may_hold=True),
    Route('POST', '/api/v1/settings', 'settings.update', ('owner',), 'Settings', many=False, changes=True, may_hold=True),
    Route('POST', '/api/v1/settings/prompt-text/delete', 'settings.delete_prompt_text', ('owner',), 'PromptTextDeleted', many=False, changes=True, may_hold=False),
    Route('GET', '/api/v1/settings/history/export', 'settings.export_history', ('owner',), 'ExportedInstance', many=True, changes=False, may_hold=False),
    Route('GET', '/api/v1/notifications/feed', 'notifications.feed', ('owner',), 'NotificationFeed', many=False, changes=False, may_hold=False),
    Route('POST', '/api/v1/notifications/lease', 'notifications.lease', ('owner',), 'NotificationLease', many=False, changes=True, may_hold=True),
    Route('POST', '/api/v1/notifications/delivered', 'notifications.delivered', ('owner',), 'DeliveredCursor', many=False, changes=True, may_hold=True),
    Route('GET', '/api/v1/notifications/notifier', 'notifications.notifier', ('owner',), 'NotifierState', many=False, changes=False, may_hold=False),
    Route('POST', '/api/v1/notifications/test', 'notifications.test', ('owner',), 'NotificationTest', many=False, changes=True, may_hold=False),
    Route('POST', '/api/v1/notifications/allow', 'notifications.allow', ('owner',), 'NotifierState', many=False, changes=True, may_hold=False),
)

__all__ = ["ROUTES", "Route"]
