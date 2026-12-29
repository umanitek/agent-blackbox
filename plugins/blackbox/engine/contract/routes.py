"""The v1 routes: every operation an application may call, who may call it, and what it takes and gives.

Each :class:`Route` is one row of the engine SDK design's §2 table: a caller exists for it today and
engine code already does its work. The scopes are decided by the engine per request (design §4):

* ``owner`` — the person's own programs (they hold the owner key) and paired browsers;
* ``agent`` — a process the engine ties to an agent instance; it never changes state, except asking
  for a permission (``permissions.request``), which the person answers;
* ``unidentified`` — any other local program: health, a rate-limited check, the threat status;
* ``viewer`` — the dashboard's read-only view (a proxy that shows the dashboard to people who are not the person),
  presenting the viewer key (``engine.viewer_token``) from a process that is no agent's: it reads only the routes
  that list it, each answer reduced (``engine.viewer``), and changes nothing (DEC-332). Every row listing it is a GET.

``changes`` marks a route that changes state; ``may_hold`` one whose change can wait for the person
(answered 428 with an :class:`Approval`). The dashboard mounts its v1 handlers from this table (P4), so
a route can not exist without its row.

``internal`` marks a row that is part of the contract but not of the public clients: the root helper's plan reads and
reports (design §14), whose bodies are the shields' own formats (a signed plan, a report), never a public record. The
spec lists such a row (``x-internal``), the generated Python and TypeScript clients have no method or route for it.
"""

from __future__ import annotations

from ...approvals import (ACCEPT_LISTING_ROUTE, AGENTS_ROUTE, CUSTOM_FORGET_ROUTE, HOOKS_ROUTE, SETTINGS_ROUTE, STOP_ROUTE,
                          shield_route)
from .route_groups import NETWORK_ROUTES, NOTIFICATION_ROUTES
from .route_shape import (AGENT, IDEMPOTENCY_KEY, IDEMPOTENCY_KEY_FORM, OWNER, RAW, UNIDENTIFIED, VIEWER, Param, Route,
                          _ANYONE, _ANYONE_VIEWER, _CURSOR, _FILE_SHIELD, _LIMIT, _OWNER, _OWNER_AGENT,
                          _OWNER_AGENT_VIEWER, _OWNER_VIEWER, _helper)

ROUTES: tuple[Route, ...] = (
    Route("GET", "/api/v1/health", "health.get", "health",
          "Whether the engine is on, what it serves and where its home is.", _ANYONE_VIEWER, "Health",
          params=(Param("nonce", "A fresh challenge; the answer's proof signs it with the owner key."),)),
    Route("POST", "/api/v1/check", "check.run", "check",
          "Judge one action before it runs: allow, flag, ask or block.", _ANYONE, "Verdict", "CheckRequest"),
    Route("GET", "/api/v1/findings", "findings.recent", "findings",
          "What Blackbox found, newest first (an agent sees only its own).", _OWNER_AGENT_VIEWER, "Finding",
          many=True, params=(_LIMIT, _CURSOR)),
    Route("GET", "/api/v1/findings/{id}", "findings.get", "findings", "One finding.", _OWNER_AGENT_VIEWER, "Finding"),
    Route("GET", "/api/v1/findings/occurrences/{id}", "findings.occurrence", "findings",
          "One finding occurrence; with include=conversation, the conversation around it, while the person's "
          "conversation-text switch allows this caller (owner only, every read audited first, never cached).",
          _OWNER, "FindingConversation", params=(Param("include", "conversation: the conversation text too.", choices=("conversation",)),)),
    Route("GET", "/api/v1/local-graph", "findings.local_graph", "findings",
          "This machine's agent sessions for the Local graph tab, newest first: each one's events (model requests, tool "
          "calls, file accesses, package installs) and the threats each met, with no conversation text whatever the "
          "conversation-text switch says (each threat's occurrence is the id findings.occurrence reads it by); in "
          "sandbox mode the Playground's tests too, marked sandbox and never counted (owner only).", _OWNER,
          "LocalGraph", params=(Param("sessions", "How many sessions, 1 to 200 (60 when not given).", kind="integer"),)),
    Route("GET", "/api/v1/findings/occurrences/{id}/watch", "findings.watch", "findings",
          "A watch rule pre-filled from one stored finding (the host or package it names), computed by the engine "
          "from what it stored: the page never sends the finding back.", _OWNER, "WatchSuggestion"),
    Route("GET", "/api/v1/activity", "activity.recent", "activity",
          "The activity trail, newest first, with its total: each hook event's time, agent, tool and call id, the "
          "hook's decision and its findings' titles — never a prompt, a tool's input or output, or a command (owner "
          "only).", _OWNER, "ActivityEntry", many=True, params=(_LIMIT, _CURSOR)),
    Route("GET", "/api/v1/overview", "overview.get", "overview",
          "Is this machine protected right now, and what Blackbox did today: the agent actions checked in the last 24 "
          "hours, Network Shield's enforcer (running only while its helper reports now; what it stopped), the health "
          "items `blackbox status` prints and how old the threat ruleset is (owner only). The threat graph's sync meter is "
          "not here: read it from threats.status.", _OWNER, "Overview"),
    Route("GET", "/api/v1/events", "events.read", "events",
          "Events after a cursor, in order; a gap event when some can no longer be read.", _OWNER_AGENT, "Event",
          many=True, params=(_CURSOR, Param("kinds", "Comma-separated kinds to keep."),
                             Param("wait", "Seconds to wait for the next event (at most 25).", kind="number"))),
    Route("GET", "/api/v1/approvals", "approvals.waiting", "approvals",
          "Changes waiting for the person's confirmation.", _OWNER, "Approval", many=True),
    Route("GET", "/api/v1/approvals/{id}", "approvals.get", "approvals", "One held change.", _OWNER, "Approval"),
    Route("POST", "/api/v1/approvals/{id}/answer", "approvals.answer", "approvals",
          "A companion app's signed answer to a held change: its paired key's proof, sent by the app the person paired.",
          _OWNER, "Approval",
          "ApprovalAnswer", changes=True),
    Route("POST", "/api/v1/approvals/{id}/challenge", "approvals.challenge", "approvals",
          "blackbox approve's first step: a one-time challenge for one held change, proved by root from the "
          "person's own terminal.", _OWNER, "ApprovalChallenge", changes=True),
    Route("POST", "/api/v1/approvals/{id}/confirm", "approvals.confirm", "approvals",
          "Its second step: the held change is approved only when root wrote the challenge.", _OWNER, "Approval",
          changes=True),
    Route("GET", "/api/v1/pairing", "approvals.pairing", "approvals",
          "Whether a companion app's key is paired, and where the person can confirm a held change.", _OWNER, "Pairing"),
    Route("POST", "/api/v1/pairing", "approvals.pair", "approvals",
          "A companion app pairs its key: proved with the key in force it pairs at once; a first or fresh key is held "
          "for the person. Sent by the app the person paired, checked as an answer is.", _OWNER, "Pairing",
          "PairingRequest", changes=True, may_hold=True),
    Route("GET", "/api/v1/permissions", "permissions.list", "permissions",
          "Each capability's setting for an agent (an agent may read its own).", _OWNER_AGENT, "Permission",
          many=True, params=(Param("agent", "Only this agent's settings."),)),
    Route("POST", "/api/v1/permissions", "permissions.set", "permissions",
          "Set a capability for some agents: tightening applies, loosening waits for the person.", _OWNER,
          "Permission", "PermissionChange", many=True, changes=True, judged_as=shield_route(_FILE_SHIELD, "permission-set"), may_hold=True),
    # -- the permissions card (A2 F2, DEC-302): everything the card draws and the changes it makes, the owner's ------
    Route("GET", "/api/v1/permissions/catalogue", "permissions.catalogue", "permissions",
          "The permissions card: each permission explained where it is set, the exceptions, the agents waiting for a "
          "restart and the lists no setting relaxes — for every agent, or one agent and/or one project.", _OWNER,
          "PermissionCatalogue", params=(Param("agent", "Only this agent's view."),
                                         Param("project", "Only this project folder's view."))),
    Route("POST", "/api/v1/permissions/clear", "permissions.clear", "permissions",
          "Remove one rule (removing a block or an ask waits for the person); answers the card.", _OWNER,
          "PermissionCatalogue", "PermissionClear", changes=True, judged_as=shield_route(_FILE_SHIELD, "permission-clear"), may_hold=True),
    Route("POST", "/api/v1/permissions/folders", "permissions.folders_set", "permissions",
          "Keep a folder from agents (no access, or read only) for an agent and/or a project: a new rule or a narrowing "
          "applies at once, a widening waits for the person; answers the card.", _OWNER, "PermissionCatalogue",
          "FolderSet", changes=True, judged_as=shield_route(_FILE_SHIELD, "folder-set"), may_hold=True),
    Route("POST", "/api/v1/permissions/folders/clear", "permissions.folders_clear", "permissions",
          "Remove one folder rule (that waits for the person); answers the card.", _OWNER, "PermissionCatalogue",
          "FolderClear", changes=True, judged_as=shield_route(_FILE_SHIELD, "folder-clear"), may_hold=True),
    Route("POST", "/api/v1/permissions/open-places", "permissions.open_place_accept", "permissions",
          "Accept a place this machine could not close to agents as open; that waits for the person.", _OWNER,
          "PermissionCatalogue", "OpenPlaceChange", changes=True, judged_as=shield_route(_FILE_SHIELD, "open-place-accept"), may_hold=True),
    Route("POST", "/api/v1/permissions/open-places/clear", "permissions.open_place_clear", "permissions",
          "Stop accepting a place as open; answers the card.", _OWNER, "PermissionCatalogue", "OpenPlaceChange",
          changes=True, judged_as=shield_route(_FILE_SHIELD, "open-place-clear"), may_hold=True),
    Route("POST", "/api/v1/permissions/restart-needed/stop", "permissions.stop_for_restart", "permissions",
          "Stop a running agent that still has its old permissions, so it restarts with the new ones (the person "
          "confirms it).", _OWNER, "PermissionCatalogue", "AgentStop", changes=True, judged_as=shield_route(_FILE_SHIELD, "stop-agent"), may_hold=True),
    Route("GET", "/api/v1/asks/held-back", "permissions.held_back", "permissions",
          "The permissions Blackbox stopped asking an agent about after several denials (it refuses them meanwhile).",
          _OWNER, "AskHeldBack", many=True),
    Route("GET", "/api/v1/asks", "permissions.requests", "permissions",
          "Permissions agents asked for (an agent sees only its own).", _OWNER_AGENT, "Ask", many=True),
    Route("POST", "/api/v1/asks", "permissions.request", "permissions",
          "An agent asks for a permission it does not have; the person answers.", (AGENT,), "Ask", "AskRequest",
          changes=True),
    Route("POST", "/api/v1/asks/{id}/answer", "permissions.answer", "permissions",
          "Answer an agent's ask: once, always or deny (allowing may wait for the person).", _OWNER, "Ask",
          "AskAnswer", changes=True, judged_as=shield_route(_FILE_SHIELD, "permission-answer"), may_hold=True),
    Route("GET", "/api/v1/agents", "agents.list", "agents",
          "The agents on this machine and whether each is protected.", _OWNER_VIEWER, "Agent", many=True),
    Route("GET", "/api/v1/agents/instances", "agents.instances", "agents",
          "The agent sessions running now (state=live, the default) or ended (state=ended, newest first, a page at a "
          "time); an agent sees only its own instance.", _OWNER_AGENT_VIEWER, "AgentInstance", many=True,
          params=(Param("state", "live (running now, or ended in the last minute) or ended (the history).",
                        choices=("live", "ended")), _LIMIT,
                  _CURSOR,
                  Param("wait", "live only: up to this many seconds (at most 25) for the next change after cursor, the "
                                "cursor a live page answered with.", kind="number"),
                  Param("agent", "ended only: one agent's sessions."), Param("project", "ended only: one project's."),
                  Param("since", "ended only: ended at or after this time (unix seconds).", kind="number"),
                  Param("until", "ended only: ended before this time (unix seconds).", kind="number"),
                  Param("outcome", "ended only: refused (Blackbox stopped an action), too-late, or stopped (either).",
                        choices=("refused", "too-late", "stopped")),
                  Param("kind", "ended only: session (the default), sub-agent, or all (each session followed by its "
                                "sub-agents).", choices=("session", "sub-agent", "all")))),
    Route("GET", "/api/v1/agents/history/facets", "agents.history_facets", "agents",
          "The agents and project folders a history view of one kind offers to narrow by.", _OWNER,
          "AgentHistoryFacets", params=(Param("kind", "session (the default) or sub-agent.", choices=("session", "sub-agent")),)),
    Route("GET", "/api/v1/agents/instances/{id}", "agents.instance", "agents",
          "One agent session or sub-agent (an agent: only its own instance).", _OWNER_AGENT, "AgentInstance"),
    Route("GET", "/api/v1/agents/instances/{id}/prompts", "agents.kept_prompt", "agents",
          "A prompt the person chose to keep, as one entry of the instance's timeline (entry: its entry_id), while the "
          "person's conversation-text switch allows this caller and prompt-text recording is on (owner only, every "
          "read audited first, never cached).", _OWNER, "KeptPrompt",
          params=(Param("entry", "The timeline entry's entry_id.", required=True),)),
    Route("GET", "/api/v1/agents/instances/{id}/kept-prompts", "agents.kept_prompts", "agents",
          "Several kept prompts of one instance in one read (entries: up to 500 timeline entry_ids, comma-separated; "
          "each that holds kept text, in the order asked), under the one-entry read's rules and one audit row.", _OWNER,
          "KeptPrompt", many=True,
          params=(Param("entries", "The timeline entries' entry_ids, comma-separated.", required=True),)),
    Route("GET", "/api/v1/agents/prompt-text", "agents.prompt_text", "agents",
          "Whether the text of the person's prompts is kept, for how long, since when and how many entries still hold "
          "some (never a prompt's text; the switch is in the settings).", _OWNER, "PromptTextState"),
    Route("GET", "/api/v1/agents/instances/{id}/actions", "agents.instance_actions", "agents",
          "An instance's timeline, oldest first, a page at a time: what it did and Blackbox's verdict, never a "
          "prompt's text (an agent: only its own instance).", _OWNER_AGENT, "AgentAction", many=True,
          params=(_LIMIT, _CURSOR)),
    Route("GET", "/api/v1/agents/profiles", "agents.profiles", "agents",
          "Every config home of every agent: whether Blackbox's hooks are in it and what keeps them from running.",
          _OWNER, "AgentProfile", many=True),
    Route("GET", "/api/v1/agents/profiles/detail", "agents.profile", "agents",
          "What one agent profile runs under, read from the real files: its program and signer, instruction files "
          "(redacted), settings, MCP servers, definitions and the risks they make. Only a config home Blackbox knows.",
          _OWNER, "AgentProfileDetail",
          params=(Param("agent", "The agent (claude-code, codex, ...).", required=True),
                  Param("home", "The config home, as agents.profiles lists it.", required=True),
                  Param("project", "A project folder one of its sessions ran in (its project-level files too)."))),
    Route("GET", "/api/v1/agents/processes/{id}", "agents.process", "agents",
          "One process by its id: whose agent session it belongs to, its program, its code signer and its sandbox.",
          _OWNER, "AgentProcess"),
    Route("GET", "/api/v1/agents/coverage", "agents.coverage", "agents",
          "Each coding agent kind: whether Blackbox's hooks are in it, and its processes running with no Blackbox "
          "session now, its hook config, recent sessions and trust step.", _OWNER_VIEWER, "AgentCoverage", many=True),
    Route("POST", "/api/v1/agents/coverage/{id}/hooks", "agents.set_hooks", "agents",
          "Install a coding agent's hooks (at once), or remove them (that waits for the person).", _OWNER,
          "AgentHooksChanged", "AgentProtection", changes=True, judged_as=HOOKS_ROUTE, may_hold=True),
    Route("GET", "/api/v1/agents/unprotected", "agents.unprotected", "agents",
          "Each agent process running now with no Blackbox session: its agent, how it was started, its folder and why.",
          _OWNER_VIEWER, "AgentUnprotectedRun", many=True),
    Route("POST", "/api/v1/agents/{id}/protection", "agents.protect", "agents",
          "Protect an agent, or stop protecting it (that waits for the person).", _OWNER, "Agent",
          "AgentProtection", changes=True, judged_as=AGENTS_ROUTE, may_hold=True),
    Route("POST", "/api/v1/agents/{id}/forget", "agents.forget", "agents",
          "Re-trust a developer's own agent (custom:<name>): forget which program its name is bound to, so the next "
          "use from the person's own program binds it again (that waits for the person).", _OWNER, "Agent",
          changes=True, judged_as=CUSTOM_FORGET_ROUTE, may_hold=True),
    Route("GET", "/api/v1/agents/map", "agents.map", "agents",
          "What Blackbox protects, per coding agent: the platform map and test registry, what is installed here and "
          "the newer-than-tested notice.", _OWNER, "AgentMap"),
    Route("GET", "/api/v1/agents/connected", "agents.connected", "agents",
          "The Connected agents strip: one card per protected agent — whether it is active, its findings, whether it is "
          "the Hermes home Blackbox runs in.", _OWNER_VIEWER, "ConnectedAgent", many=True),
    Route("GET", "/api/v1/agents/attach-coverage", "agents.attach_coverage", "agents",
          "Whether new agents are protected automatically, each agent Blackbox does not protect (never one the person "
          "switched off) and the recent automatic protections.", _OWNER_VIEWER, "AgentAttachCoverage"),
    Route("POST", "/api/v1/agents/protect-all", "agents.protect_all", "agents",
          "Protect every agent, now and later: protect new agents automatically from now on, and every agent found now "
          "except one the person switched off. Answers how many it protected and every error.", _OWNER,
          "AgentProtectAll", changes=True),
    Route("POST", "/api/v1/agents/rescan", "agents.rescan", "agents",
          "Look for agents again.", _OWNER, "Job", changes=True),
    Route("GET", "/api/v1/shields", "shields.list", "shields", "Every shield and whether it is on.", _OWNER_VIEWER,
          "ShieldStatus", many=True),
    Route("GET", "/api/v1/shields/{id}", "shields.get", "shields", "One shield.", _OWNER_VIEWER, "ShieldStatus"),
    Route("GET", "/api/v1/shields/{id}/events", "shields.events", "shields",
          "A shield's local events report, newest first: what happened, what to do, the facts and the session's steps "
          "(never the person's request in a list); while sandbox mode is on, the Playground's tests too, merged by time, "
          "each marked sandbox (the owner only).", _OWNER_VIEWER, "ShieldEvent", many=True),
    Route("GET", "/api/v1/shields/{id}/event", "shields.event", "shields",
          "One event of a shield's report by its event_id, WHOLE: the person's request (asked) and its story (which "
          "never quotes the request), while the person's conversation-text switch allows this caller (owner only, every read audited "
          "first, never cached); while sandbox mode is on, a Playground test's too, marked sandbox.", _OWNER, "ShieldEvent",
          params=(Param("event", "The event's event_id.", required=True),)),
    # -- what installed add-ons serve on a shield (DEC-346, engine.additions): owner only; the view through a reduction
    Route("GET", "/api/v1/shields/{id}/additions", "shields.additions", "shields", "What add-ons serve on this shield, each "
          "with its query names and data schema.", _OWNER_VIEWER, "ShieldAdditionInfo", many=True),
    Route("GET", "/api/v1/shields/{id}/addition", "shields.addition", "shields", "Read an add-on's addition (it only "
          "reads); other query names are its own.", _OWNER_VIEWER, "ShieldAddition", params=(Param("name", "Which.", True),)),
    Route("POST", "/api/v1/shields/{id}/addition", "shields.change_addition", "shields", "Change through an add-on's "
          "addition (held when it weakens).", _OWNER, "ShieldAddition", request="AdditionChange", changes=True, may_hold=True),
    Route("GET", "/api/v1/shields/network-shield/ssh", "shields.network.ssh", "shields",
          "SSH access as Network Shield sees it.", _OWNER, "SshAccessStatus"),
    Route("GET", "/api/v1/shields/network-shield/freeze", "shields.network.freeze", "shields",
          "Whether this machine is frozen.", _OWNER_VIEWER, "FreezeStatus"),
    # -- the Network Shield page (A4, §20): every one the owner's (users, keys, addresses and programs are the person's)
    *NETWORK_ROUTES,
    # -- the File Shield page (A2, §19): every one the owner's (the protected list maps what the person values most)
    Route("GET", "/api/v1/shields/file-shield/protected", "shields.files.protected", "shields",
          "The files and folders protected from agents: the person's own, then the built-in ones.", _OWNER,
          "ProtectedItem", many=True),
    Route("POST", "/api/v1/shields/file-shield/protected", "shields.files.protect", "shields",
          "Protect one more file or folder (at once); answers the protected list.", _OWNER, "ProtectedItem",
          "ProtectRequest", many=True, changes=True, judged_as=shield_route(_FILE_SHIELD, "protect")),
    Route("POST", "/api/v1/shields/file-shield/protected/remove", "shields.files.unprotect", "shields",
          "Stop protecting a file or folder (that waits for the person); answers the protected list.", _OWNER,
          "ProtectedItem", "ProtectRequest", many=True, changes=True, judged_as=shield_route(_FILE_SHIELD, "unprotect"), may_hold=True),
    Route("GET", "/api/v1/shields/file-shield/refusals", "shields.files.refusals", "shields",
          "The newest times an agent was refused a protected item, newest first.", _OWNER, "FileRefusal", many=True,
          params=(Param("limit", "How many (at most 200; 50 when not given).", kind="integer"),)),
    Route("GET", "/api/v1/shields/file-shield/changes", "shields.files.changes", "shields",
          "Real-time changes inside protected items and watched folders after a cursor, in order; next_cursor is "
          "where to read on.", _OWNER, "FileChange", many=True, params=(_CURSOR,)),
    Route("GET", "/api/v1/shields/file-shield/sandbox", "shields.files.sandbox", "shields",
          "The OS sandbox agents run in: its layers, agents, launchers and editors.", _OWNER, "SandboxStatus"),
    Route("POST", "/api/v1/shields/file-shield/sandbox/open", "shields.files.open", "shields",
          "Relaunch a GUI editor (cursor or windsurf) inside the sandbox.", _OWNER, "SandboxOpened", "OpenInSandbox",
          changes=True, judged_as=shield_route(_FILE_SHIELD, "open-protected")),
    Route("GET", "/api/v1/threats", "threats.status", "threats",
          "How current the local threat graph is.", _ANYONE_VIEWER, "ThreatStatus"),
    Route("GET", "/api/v1/threats/lookup", "threats.lookup", "threats",
          "What the threat graph says about one exact value.", _OWNER_AGENT, "ThreatMatch",
          params=(Param("value", "A domain, an address or a package, exactly.", required=True),)),
    Route("GET", "/api/v1/threats/rules/{id}", "threats.rule", "threats",
          "What the verified threat graph says about one rule, by its identifier (a finding's rule id). The owner's "
          "only: a rule id would let an agent map the rules to probe them.", _OWNER, "ThreatRule"),
    Route("GET", "/api/v1/threats/browse", "threats.browse", "threats",
          "One page of a threat-graph tier: its threats after the filters, the totals of the whole filtered result, "
          "and whether the public tier's live part answered. The owner's only: a rule list would let an agent map the "
          "rules to probe them.", _OWNER, "GraphPage",
          params=(Param("tier", "public or community (public when not given)."),
                  Param("limit", "How many rows (1 to 500; 100 when not given).", kind="integer"),
                  Param("offset", "Where the page starts in the filtered result (0 when not given)."),
                  Param("category", "Only this kind of rule (dependency, injection, escalation, fileaccess, skill, secret, ioc)."),
                  Param("ecosystem", "Only packages of this ecosystem (npm, pypi, …)."),
                  Param("search", "Only rows whose identifier, name, category or severity holds this text."))),
    Route("GET", "/api/v1/threats/community", "threats.community", "threats",
          "The community tier as this node holds it: its threats, those 2 or more reporters corroborate, the new "
          "ones of the last day, how many machines contribute, this node's standing with the graph and whether it "
          "shares. The owner's only.", _OWNER, "CommunityStats"),
    Route("POST", "/api/v1/threats/sync", "threats.sync", "threats",
          "Bring the local threat graph up to date.", _OWNER, "Job", changes=True),
    Route("GET", "/api/v1/jobs/{id}", "jobs.get", "jobs", "How a long call is going.", _OWNER, "Job"),
    Route("POST", "/api/v1/hooks/event", "hooks.event", "hooks",
          "An agent hook's event, from the hook runner: judged, and recorded as that agent's when its own runner "
          "sent it (the runner proves the engine, and judges the call itself when the engine does not answer in time).",
          _ANYONE, "HookAnswer"),
    # -- the root helper (design §14, M6): its plans and reports, internal (the bodies are the shields' own) ------------
    _helper("GET", "plan", "network", "Network Shield's DNS, firewall, cut and SSH plan, signed for the helper's nonce."),
    _helper("GET", "plan", "files", "File Shield's places to watch and the sandboxed agents' rules, signed likewise."),
    _helper("GET", "plan", "system", "The posture and exposure plan, signed likewise."),
    _helper("POST", "report", "network", "What the enforcer applied and has in effect (a v2-signed report)."),
    _helper("POST", "report", "files", "The file events the helper saw (a v2-signed report)."),
    _helper("POST", "report", "system", "The posture and exposure findings (a v2-signed report)."),
    _helper("POST", "report", "incident", "An incident collection (a v2-signed report)."),
    Route("GET", "/api/v1/protection", "protection.get", "protection",
          "Whether the person stopped Blackbox, and since when.", _OWNER_VIEWER, "ProtectionState"),
    Route("POST", "/api/v1/protection", "protection.set", "protection",
          "Stop Blackbox (that waits for the person) or turn protection back on (at once).", _OWNER,
          "ProtectionState", "ProtectionChange", changes=True, judged_as=STOP_ROUTE, may_hold=True),
    Route("POST", "/api/v1/threats/accept-listing", "threats.accept_listing", "threats",
          "Accept that verified records the DKG node listed before are gone (that waits for the person).", _OWNER,
          "ListingAccepted", changes=True, judged_as=ACCEPT_LISTING_ROUTE, may_hold=True),
    Route("GET", "/api/v1/settings", "settings.get", "settings", "The protection settings.", _OWNER, "Settings"),
    Route("GET", "/api/v1/shields/{id}/settings", "shields.settings", "shields",
          "One shield's settings form, as Settings draws it, and its saved values.", _OWNER, "ShieldSettingsForm"),
    Route("POST", "/api/v1/shields/{id}/settings", "shields.update_settings", "shields",
          "Switch a shield on or off and change its settings (turning protection down waits for the person).",
          _OWNER, "ShieldSettingsForm", "ShieldSettingsChange", changes=True, judged_as=SETTINGS_ROUTE, may_hold=True),
    Route("POST", "/api/v1/settings", "settings.update", "settings",
          "Change protection settings (lowering protection waits for the person).", _OWNER, "Settings",
          "SettingsChange", changes=True, judged_as=SETTINGS_ROUTE, may_hold=True),
    Route("POST", "/api/v1/settings/prompt-text/delete", "settings.delete_prompt_text", "settings",
          "Delete every kept prompt text now (it can not be undone; the timeline entries, the findings and the audit "
          "trail stay, and the delete writes one audit row: how many entries, by whom, when, never any text). The person's own data: it applies at once, as on the dashboard. The answer says only how many "
          "entries lost their text; the state after is read with agents.prompt_text.", _OWNER, "PromptTextDeleted",
          changes=True),
    Route("GET", "/api/v1/settings/history/export", "settings.export_history", "settings",
          "The person's agent history to keep, a page at a time (at most 10 instances, oldest first, with total): each "
          "instance and its timeline, as the dashboard's export holds them, never a prompt's text (a kept prompt is "
          "read by its entry_id, agents.kept_prompt).", _OWNER, "ExportedInstance", many=True,
          params=(_LIMIT, _CURSOR)),
    *NOTIFICATION_ROUTES,
)

__all__ = ["AGENT", "IDEMPOTENCY_KEY", "IDEMPOTENCY_KEY_FORM", "OWNER", "RAW", "ROUTES", "UNIDENTIFIED", "VIEWER", "Param", "Route"]
