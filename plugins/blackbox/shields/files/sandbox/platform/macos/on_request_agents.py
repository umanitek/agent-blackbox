"""Per-user launch agents that start work on request: refused to every sandboxed agent (DOM-007 N2.12;
LOOP-PENDING-c12654 cycle 1; the red test 0ebd79e407).

The agent attack: a launch agent of the person's session runs OUTSIDE any Seatbelt profile, and launchd
starts it on the first lookup of one of its Mach services. When that service installs, launches or
pipes to a program for its caller, a sandboxed agent that looks it up has code run outside its
sandbox, the same class as the AppleEvents and launchd rows. Xcode's previews daemon is the measured
case: ``installservice`` installs and launches a preview build, the pipe services talk to what it runs.

:data:`ON_REQUEST_AGENTS` is the ONE list (LES-137): each launch agent by its plist label, the prefix
prefixes of its Mach services and why. Every service it registers is refused by prefix, so a service
added in a later macOS is covered too; the drift test proves the prefixes cover every Mach service the
plist on this Mac declares. None of them serves command-line work: previews, Folder Actions, Shortcuts,
Siri, App Intents, installers and the App Store belong to the person's apps, not an agent's shell.
Every other stock agent is listed as reviewed (:func:`reviewed`); the input-method launcher stays open
on purpose (a GUI editor in the sandbox needs the person's input methods).

Usage::

    on_request_lines()   # the profile's refusals, rendered with the never-list
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import NamedTuple

from .sbpl import quote, tagged

KIND = "launch-agents"
#: Where macOS keeps the per-user launch agents' plists (read by the drift test).
LAUNCH_AGENTS = "/System/Library/LaunchAgents"


class OnRequestAgent(NamedTuple):
    """One launch agent: its plist label, the names that cover every one of its Mach services (one ending
    in ``.`` is a family prefix, any other an exact name: a bare prefix like ``com.apple.siri`` would
    also refuse other agents' services), and why it is refused."""

    label: str
    prefixes: tuple[str, ...]
    why: str


ON_REQUEST_AGENTS = (
    OnRequestAgent("com.apple.dt.previewsd", ("com.apple.dt.previewsd.",),
                   "Xcode previews: installs and launches a preview build and pipes to what it runs"),
    OnRequestAgent("com.apple.previewshellapp", ("com.apple.preview-shell.",),
                   "PreviewShell.app: hosts and pipes to the preview builds previewsd runs"),
    OnRequestAgent("com.apple.dt.previewsviewservice", ("com.apple.preview-shell-mac.",),
                   "PreviewShellMac.app: the same for Mac previews"),
    OnRequestAgent("com.apple.FolderActionsDispatcher", ("com.apple.FolderActionsDispatcher.",),
                   "runs the AppleScripts attached to a folder"),
    OnRequestAgent("com.apple.siriactionsd", ("com.apple.shortcuts.", "com.apple.siri.VoiceShortcuts.", "com.apple.siriactionsd.",
                                              "com.apple.aps.siriactionsd", "com.apple.private.alloy.shortcuts-idswake",
                                              "com.apple.usernotifications.delegate.com.apple.shortcuts"),
                   "runs Shortcuts for its caller, a Run Shell Script action included (only /usr/bin/shortcuts was refused)"),
    OnRequestAgent("com.apple.assistant_service", ("com.apple.siri.execution_service", "com.apple.siri.encore_xpc_service",
                                                   "com.apple.siri.flowtools_xpc_service", "com.apple.siri.shared_flow_plugin_service",
                                                   "com.apple.assistant_service"),
                   "Siri's execution service: carries out requests (open apps, run intents) for its caller"),
    OnRequestAgent("com.apple.linkd", ("com.apple.linkd.",),
                   "App Intents: runs other apps' intents (actions) and auto-shortcuts for its caller"),
    OnRequestAgent("com.apple.siriappintentsd", ("com.apple.private.siriappintentsd.",),
                   "runs App Intents for Siri: other apps' actions, as App Intents' linkd does"),
    OnRequestAgent("com.apple.installd.user", ("com.apple.installd.user",), "installs packages in the person's session"),
    OnRequestAgent("com.apple.dt.CommandLineTools.installondemand", ("com.apple.dt.CommandLineTools.installondemand",),
                   "downloads and installs the developer tools, showing the person a dialog"),
    OnRequestAgent("com.apple.installerauthagent", ("com.apple.installerauthagent",),
                   "asks the person for an administrator's rights on an installer's behalf (a password dialog)"),
    OnRequestAgent("com.apple.appstoreagent", ("com.apple.ondemandd.", "com.apple.appstored.", "com.apple.appstoreagent", "com.apple.appstoreagent.",
                                               "com.apple.storekitservice", "com.apple.aps.appstoreagent",
                                               "com.apple.usernotifications.delegate.com.apple.AppStore"),
                   "installs and launches apps and on-demand resources from the App Store"),
    OnRequestAgent("com.apple.SafariLaunchAgent", ("com.apple.SafariLaunchAgent", "com.apple.SafariLaunchAgent."), "starts Safari for its caller"),
    # BB-073 (the live round M3, G4.1): started on demand by a sandboxed caller; re-reviewed: each acts for it.
    OnRequestAgent("com.apple.nsurlsessiond", ("com.apple.nsurlsessiond", "com.apple.nsurlsessiond-launchondemand"),
                   "background downloads and uploads for its caller, made by this agent outside the sandbox and its internet limit"),
    OnRequestAgent("com.apple.neagent", ("com.apple.neagent", "com.apple.neagent.lsproxy"),
                   "network extensions' agent, with a LaunchServices proxy (lsproxy) that opens apps for its caller"),
    OnRequestAgent("com.apple.usernotificationsd", (*(f"com.apple.usernotifications.{name}" for name in (   # exact: other agents register
                       "alert-coordination", "coreservice", "event-service.launching", "listener", "settings-vendor",   # .delegate.<app>
                       "subscriber-service.launching", "subscriber-service.non-launching", "tool")),
                                                    "com.apple.usernotificationsvendor.listener",
                                                    "com.apple.bulletinboard.settingspersistenceconnection",
                                                    "com.apple.private.alloy.bulletinboard-idswake",
                                                    "com.apple.private.alloy.continuity.notifications-idswake",
                                                    "com.apple.private.appintents.delegate.com.apple.usernotificationsd"),
                   "posts notifications in the caller's name (an agent could show the person a notice that looks like another app's) "
                   "and changes notification settings"),
    OnRequestAgent("com.apple.AuthenticationServicesCore.AuthenticationServicesAgent",
                   (*(f"com.apple.AuthenticationServices.{name}" for name in (
                       "AuthenticationServicesAgent.AutomaticSecurityUpgrade", "AuthenticationServicesAgent.CredentialUpdate",
                       "AuthenticationServicesAgent.FileVaultRecoveryKeys", "AuthenticationServicesAgent.VerificationCodes", "AutoFill",
                       "CredentialSharingGroups")), "com.apple.AuthenticationServicesCore.AuthenticationServicesAgent",
                    "com.apple.AuthenticationServicesCore.AuthenticationServicesAgent.CredentialExchange"),
                   "passkeys, password AutoFill, verification codes, credential exchange and FileVault recovery keys for its caller"),
    OnRequestAgent("com.apple.accessibility.LiveTranscriptionAgent", ("com.apple.accessibility.LiveTranscriptionAgent",),
                   "Live Captions: transcribes what the Mac plays and hears"),
    OnRequestAgent("com.apple.intelligenceflowd", (*(f"com.apple.intelligenceflow.{name}" for name in (   # exact: intelligencecontextd shares the family
                       "activation.prewarm", "imageretrieval", "internal", "orchestrator", "querydecoration", "snippet-streaming",
                       "toolbox", "transcript-entity-querying")), "com.apple.siri.orchestration.prescribedaction"),
                   "Apple Intelligence's orchestrator and toolbox: carries out actions and tools for its caller"),
    OnRequestAgent("com.apple.itunescloudd", (*(f"com.apple.itunescloud.{name}" for name in ("in-app-message-service", "library-auth-token-provider",
                       "music-subscription-status-service", "remote-request-execution-service")),
                    "com.apple.itunescloudd.playactivity", "com.apple.itunescloudd.tcchelper", "com.apple.itunescloudd.xpc",
                    "com.apple.aps.itunescloudd",
                                              "com.apple.private.alloy.itunescloudd-idswake"),
                   "the person's Apple media account: a remote-request execution service, library sign-in tokens, play activity"),
    OnRequestAgent("com.apple.speech.speechdatainstallerd", ("com.apple.speech.speechdatainstallerd",),
                   "downloads and installs speech data for its caller, outside the sandbox's internet limit"),
    OnRequestAgent("com.apple.videosubscriptionsd", ("com.apple.VideoSubscriberAccount.videosubscriptionsd",),
                   "the person's TV provider sign-in"),
    OnRequestAgent("com.apple.synapse.contentlinkingd", (*(f"com.apple.synapse.{name}" for name in (   # exact: LinkedNotesUIService shares the family
                       "DocumentWorkflowsService", "add-link-context-service", "backlink-indicator-usage", "backlink-service",
                       "link-context-service", "notes-activation-service")),),
                   "Notes' links and document workflows: opens notes and acts on documents for its caller"),
    OnRequestAgent("com.apple.UserNotificationCenterAgent", ("com.apple.UNCUserNotificationAgent",),
                   "CFUserNotificationDisplayAlert's dialogs in the caller's name, a PASSWORD field included: an agent could show "
                   "a fake system password prompt the person cannot tell from a real one"),
    OnRequestAgent("com.apple.UserNotificationCenterAgent-LoginWindow", ("com.apple.UNCUserNotificationAgent",),
                   "the same dialogs at the login window"),
    OnRequestAgent("com.apple.stickersd", (*(f"com.apple.stickers.{name}" for name in ("StarmojiIndexerService", "api", "aps", "launch-state-manager", "recency")),
                    "com.apple.corespotlight.daemon.stickers"),
                   "the person's stickers library and its index, changed for its caller"),
)
#: The same class as XPC services bundled in Apple's frameworks: launchd starts one for whatever process
#: looks it up by its XPC service name (not a global name, so the refusals above do not reach it). Prefix ->
#: why (review of 32a95efdf5; measured on macOS 27.2.1 from each framework's XPCServices bundle ids).
ON_REQUEST_XPC_SERVICES = (
    ("com.apple.WorkflowKit.", "Shortcuts' own runners: BackgroundShortcutRunner, MacHelper, ShortcutsFileAccessHelper run a shortcut, "
                               "a Run Shell Script action included"),
    ("com.apple.AppStoreDaemon.", "the App Store daemon's services, privileged ones among them (StorePrivilegedTaskService, "
                                  "StorePrivilegedODRService): install and launch for their caller"),
    ("com.apple.automator.xpc.", "Automator's workflowServiceRunner: runs a workflow, a Run Shell Script action included"),
)
#: Bundled XPC services whose names say shortcut or workflow and are reviewed as NOT running work for a
#: caller (bundle id -> why): the drift test needs every such name refused or here.
REVIEWED_XPC_SERVICES = {
    "com.apple.WorkflowUI.FocusConfigurationXPCServiceMac": "the Focus filter configuration screen; runs nothing for its caller",
}
#: Every other stock per-user launch agent with Mach services, reviewed as NOT starting work for a caller
#: (label -> why), in :data:`REVIEWED_FILE`. The drift test reads this Mac's plists and fails on an agent
#: in neither list (LES-207: the scope is /System/Library/LaunchAgents, named), so a new macOS's agent must
#: be classified before it passes.
REVIEWED_FILE = "on_request_reviewed.json"


def reviewed() -> dict[str, str]:
    """The reviewed-not-on-request agents (label -> why), from :data:`REVIEWED_FILE` beside this module."""
    return json.loads((Path(__file__).with_name(REVIEWED_FILE)).read_text(encoding="utf-8-sig"))["agents"]


def on_request_lines() -> list[str]:
    """The refusals, tagged :data:`KIND`: every name in :data:`ON_REQUEST_AGENTS` (global names) and every prefix in
    :data:`ON_REQUEST_XPC_SERVICES` (XPC service names)."""
    prefixes = " ".join(f"(global-name-prefix {quote(name)})" if name.endswith(".") else f"(global-name {quote(name)})"
                        for agent in ON_REQUEST_AGENTS for name in agent.prefixes)
    xpc = " ".join(f"(xpc-service-name-prefix {quote(prefix)})" for prefix, _ in ON_REQUEST_XPC_SERVICES)
    return tagged([f"(deny mach-lookup {prefixes})", f"(deny mach-lookup {xpc})"], KIND)


__all__ = ["KIND", "LAUNCH_AGENTS", "ON_REQUEST_AGENTS", "ON_REQUEST_XPC_SERVICES", "REVIEWED_FILE", "REVIEWED_XPC_SERVICES", "OnRequestAgent", "on_request_lines", "reviewed"]
