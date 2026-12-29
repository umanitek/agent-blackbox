<!-- Generated from plugins/blackbox/sdk/openapi.json by build.py: do not edit by hand. -->

# Records

Every record the API sends or takes. A client keeps any field it does not know yet, so an older client still works with a newer engine.

Back to [the reference](README.md).

## ActivityEntry

One entry of the activity trail. ``at`` is when (unix seconds; 0 when the row has no time), ``event`` the hook event (``pre_tool_call``, ``session_start``, ``flagged`` for a finding's own row, …), ``agent`` the agent that recorded it (``hermes``, ``claude-code``, …), ``tool`` and ``tool_call_id`` the tool call it is about ("" when none), ``decision`` what the hook decided ("" when it recorded none), ``finding_count`` how many findings the row holds and ``findings`` each one's title (at most ``engine.activity.MAX_FINDINGS``).

| Field | Type | Always there |
|---|---|---|
| `agent` | text | no |
| `at` | number | no |
| `decision` | text | no |
| `event` | text | no |
| `finding_count` | whole number | no |
| `findings` | list of [ActivityFinding](records.md#activityfinding) | no |
| `tool` | text | no |
| `tool_call_id` | text | no |

## ActivityFinding

One finding of an activity entry: its title (secrets removed).

| Field | Type | Always there |
|---|---|---|
| `title` | text | no |

## AdditionChange

A change sent to addition ``name`` of a shield: ``body`` is the add-on's own (its JSON object, as it takes it).

| Field | Type | Always there |
|---|---|---|
| `body` | object | yes |
| `name` | text | yes |

## AddressBlock

Refuse an address inbound for *minutes* (5 to 10080; 60 when not given): applies at once (it only protects more). Never this machine's own address.

| Field | Type | Always there |
|---|---|---|
| `ip` | text | yes |
| `minutes` | whole number | no |

## AddressInfo

What this machine knows of one address it talks to: the name DNS Shield saw it looked up as (``domain``, "" when no lookup named it), when (``seen_at``, None when never), where that came from (``source``: "dns-shield" or ""), and its ``country`` and ``network``: always "unknown" (no source, and asking an outside service would tell it which addresses this machine talks to).

| Field | Type | Always there |
|---|---|---|
| `country` | text | no |
| `domain` | text | no |
| `ip` | text | yes |
| `network` | text | no |
| `seen_at` | number or null | no |
| `source` | text | no |

## AddressUnblock

Unblock one address (that waits for the person).

| Field | Type | Always there |
|---|---|---|
| `ip` | text | yes |

## Agent

An agent on this machine: whether it is installed and whether Blackbox protects it.

| Field | Type | Always there |
|---|---|---|
| `custom` | true or false | no |
| `folder` | text | no |
| `id` | text | yes |
| `installed` | true or false | no |
| `kind` | text | no |
| `name` | text | no |
| `protected` | true or false | no |
| `reason` | text | no |

## AgentAction

One thing an instance did, as its timeline shows it: when, the hook event's ``kind``, the ``tool`` and a short redacted summary of ``what`` it did, Blackbox's ``verdict`` and, for a stop, the ``reason`` the agent was told. ``late``: it arrived after its instance had ended. ``entry_id``: the entry's one id. Never a prompt's text: a prompt the person chose to keep is read by its ``entry_id`` (``agents.kept_prompt``), behind the person's own switch.

| Field | Type | Always there |
|---|---|---|
| `at` | number | yes |
| `entry_id` | text | no |
| `kind` | text | no |
| `late` | true or false | no |
| `reason` | text | no |
| `tool` | text | no |
| `verdict` | `` \| `allow` \| `flag` \| `block` \| `too-late` | no |
| `what` | text | no |

## AgentAttachCoverage

The coverage bar (the owner's): whether new agents are protected automatically (``auto_attach``; None while the settings are not read yet, never "off"), each agent Blackbox does not protect that the person did not switch off, and the recent automatic protections, newest last.

| Field | Type | Always there |
|---|---|---|
| `auto_attach` | true or false or null | no |
| `recent` | list of [AttachedAgent](records.md#attachedagent) | no |
| `unprotected` | list of [AttachedAgent](records.md#attachedagent) | no |

## AgentCoverage

One coding agent kind (``agent``, its ``name``): whether Blackbox's hooks are in its config (``state``, said in ``detail``), its last hook event and how many it sent, and how many of its processes run now with no Blackbox session (``unprotected_runs``). ``config`` is its hook config file, ``sessions`` its recent sessions (newest first, at most 20), ``trust_note`` the step the agent asks its person for before hooks run ("" when none), and ``sandboxed`` whether File Shield's sandbox still starts it (a switch of its own, beside the hooks).

| Field | Type | Always there |
|---|---|---|
| `agent` | text | yes |
| `config` | text | no |
| `detail` | text | no |
| `events` | whole number | no |
| `last_event` | number or null | no |
| `name` | text | no |
| `sandboxed` | true or false | no |
| `sessions` | list of [AgentHookSession](records.md#agenthooksession) | no |
| `state` | text | no |
| `trust_note` | text | no |
| `unprotected_runs` | whole number | no |

## AgentFacet

One agent a history view can be narrowed to: its id and its display name.

| Field | Type | Always there |
|---|---|---|
| `id` | text | yes |
| `name` | text | no |

## AgentHistoryFacets

What a history view offers to narrow by (``agents.history_facets``): the agents and the project folder names among every ended instance of one kind.

| Field | Type | Always there |
|---|---|---|
| `agents` | list of [AgentFacet](records.md#agentfacet) | no |
| `projects` | list of text | no |

## AgentHookSession

One recent session of a coding agent, as its hooks reported it (``agent_hooks.AgentRow.sessions``): its hashed ``id``, when it was ``first`` and ``last`` seen, its hook ``events``, ``tools`` judged, ``blocked`` and ``too_late`` actions, its project ``folder``'s name, whether it ``ended``, and whether it ran in File Shield's sandbox.

| Field | Type | Always there |
|---|---|---|
| `blocked` | whole number | no |
| `ended` | true or false | no |
| `events` | whole number | no |
| `first` | number | no |
| `folder` | text | no |
| `id` | text | yes |
| `last` | number | no |
| `sandboxed` | true or false | no |
| `too_late` | whole number | no |
| `tools` | whole number | no |

## AgentHooksChanged

What turning a coding agent's hooks on or off did (``agents.set_hooks``): the ``agent``, whether its hooks are now ``enabled``, the config file written (``target``), a ``note`` (an install's words, or the trust step the agent still asks for) and whether that trust step is still needed (``trust_required``: hooks written are not hooks run).

| Field | Type | Always there |
|---|---|---|
| `agent` | text | yes |
| `enabled` | true or false | no |
| `note` | text | no |
| `target` | text | no |
| `trust_required` | true or false | no |

## AgentInstance

One agent session (``kind`` "session") or a sub-agent it started ("sub-agent", its session in ``parent``). ``status`` is live, waiting (for its person: ``waiting_for`` says for what) or ended (``ended``, ``end_reason``). ``protection`` is how it runs: in the OS sandbox, only its shells sandboxed, or with Blackbox's hooks only, said in words in ``protection_label``. The counts are its tool calls Blackbox judged, stopped, flagged, and decided to stop too late (they ran). ``root_note`` says when a program it started runs as root. ``type`` is a sub-agent's type (Explore, …) or an agent's --agent name; ``prompts`` how many prompts it was given; ``latest_action`` its newest timeline entry (``last_action`` the same as one summary line). ``cwd`` (its working folder) and ``profile`` (the config home it ran with, "" = the default) are the owner's only: "" for any other caller; so is ``pid``, its agent process (0 when it could not be found, and for any other caller). ``root``: a program it started runs as root now (false once it ended); ``events`` its hook events so far; ``waiting`` what it waits for (``idle``: the person's next message, ``permission``: an answer, ``attention``; "" once it ended), said in words in ``waiting_for``.

| Field | Type | Always there |
|---|---|---|
| `agent` | text | yes |
| `agent_name` | text | no |
| `checked` | whole number | no |
| `cwd` | text | no |
| `end_reason` | text | no |
| `ended` | number or null | no |
| `events` | whole number | no |
| `flagged` | whole number | no |
| `id` | text | yes |
| `kind` | `session` \| `sub-agent` | yes |
| `last` | number | no |
| `last_action` | text | no |
| `latest_action` | [AgentAction](records.md#agentaction) or null | no |
| `launch` | text | no |
| `model` | text | no |
| `parent` | text | no |
| `pid` | whole number | no |
| `profile` | text | no |
| `project` | text | no |
| `prompts` | whole number | no |
| `protection` | `sandboxed` \| `shells` \| `hooks` | no |
| `protection_label` | text | no |
| `refused` | whole number | no |
| `root` | true or false | no |
| `root_note` | text | no |
| `started` | number | no |
| `status` | `live` \| `waiting` \| `ended` | yes |
| `sub_agents` | list of text | no |
| `task` | text | no |
| `too_late` | whole number | no |
| `type` | text | no |
| `waiting` | `` \| `idle` \| `permission` \| `attention` | no |
| `waiting_for` | text | no |

## AgentInstructionFile

One instruction file in effect for a profile (CLAUDE.md, AGENTS.md, a rules file): where (``scope``: user, project, above the project, rules), how big, when changed, and its ``text`` through Blackbox's redactor ("" when larger than the reader's bound or unreadable; ``truncated`` then says so).

| Field | Type | Always there |
|---|---|---|
| `modified` | number | no |
| `path` | text | yes |
| `scope` | text | no |
| `size` | whole number | no |
| `text` | text | no |
| `truncated` | true or false | no |

## AgentMap

The agents map (module doc): the registry's ``schema``, when its last test was recorded (``updated``) and with which Blackbox (``blackbox``), the engine running here (``engine_version``), the prompt-text statement, the layers' and statuses' words, and every agent in the registry's order.

| Field | Type | Always there |
|---|---|---|
| `agents` | list of [AgentMapEntry](records.md#agentmapentry) | no |
| `blackbox` | text | no |
| `engine_version` | text | no |
| `layers` | list of [AgentMapTerm](records.md#agentmapterm) | no |
| `prompt_text` | text | no |
| `schema` | whole number | no |
| `statuses` | list of [AgentMapTerm](records.md#agentmapterm) | no |
| `updated` | text | no |

## AgentMapCoverage

One OS × launch mode × protection layer: its ``status`` (in ``status_label`` the words the page shows), and for a tested row the run's ``result``, the agent's and the OS's versions, the date, the Blackbox it ran with and how; ``why`` says why a row is not covered.

| Field | Type | Always there |
|---|---|---|
| `agent_version` | text | no |
| `blackbox` | text | no |
| `date` | text | no |
| `how` | text | no |
| `launch` | text | yes |
| `layer` | `hooks` \| `sandbox` \| `os` | yes |
| `os` | text | yes |
| `os_version` | text | no |
| `result` | `` \| `pass` \| `partial` \| `fail` | no |
| `status` | `tested` \| `covered-untested` \| `not-covered` | yes |
| `status_label` | text | no |
| `why` | text | no |

## AgentMapEntry

One coding agent of the map: its id and name, how it starts processes, the environment variable that moves its home, its profiles, how its sub-agents are tracked, what is not covered, its sources, scopes, launch modes, hook events and coverage rows, what is installed here (None: not found) and the "newer than tested" notice.

| Field | Type | Always there |
|---|---|---|
| `coverage` | list of [AgentMapCoverage](records.md#agentmapcoverage) | no |
| `events` | list of [AgentMapEvent](records.md#agentmapevent) | no |
| `home_env` | text | no |
| `id` | text | yes |
| `installed` | [AgentMapInstalled](records.md#agentmapinstalled) or null | no |
| `launch_modes` | list of [AgentMapLaunch](records.md#agentmaplaunch) | no |
| `name` | text | no |
| `not_covered` | list of text | no |
| `processes` | text | no |
| `profiles` | [AgentMapProfiles](records.md#agentmapprofiles) | no |
| `scopes` | list of [AgentMapScope](records.md#agentmapscope) | no |
| `sources` | list of [AgentMapSource](records.md#agentmapsource) | no |
| `sub_agents` | text | no |
| `version_notice` | text | no |

## AgentMapEvent

One hook event of the agent: the Blackbox event ``kind`` it maps to ("" none), whether it is hooked and why not.

| Field | Type | Always there |
|---|---|---|
| `event` | text | yes |
| `hooked` | true or false | no |
| `kind` | text | no |
| `why` | text | no |

## AgentMapInstalled

The agent's program found on this machine and its version ("" when it gave none).

| Field | Type | Always there |
|---|---|---|
| `path` | text | yes |
| `version` | text | no |

## AgentMapLaunch

One way the agent is started (interactive, headless, sdk…): how, whether hooks run there, a note.

| Field | Type | Always there |
|---|---|---|
| `hooks_run` | true or false | no |
| `how` | text | no |
| `mode` | text | yes |
| `note` | text | no |

## AgentMapProfiles

Where the agent's profiles live on each operating system.

| Field | Type | Always there |
|---|---|---|
| `linux` | text | no |
| `macos` | text | no |
| `windows` | text | no |

## AgentMapScope

One config scope of the agent (user, project, managed…): where it is, whether Blackbox's hooks go there, a note.

| Field | Type | Always there |
|---|---|---|
| `hooked` | true or false | no |
| `note` | text | no |
| `scope` | text | yes |
| `where` | text | no |

## AgentMapSource

A vendor page the agent's row was written from, and when it was read (YYYY-MM-DD).

| Field | Type | Always there |
|---|---|---|
| `read` | text | no |
| `url` | text | yes |

## AgentMapTerm

One protection layer (hooks, sandbox, os) or coverage status (tested, covered-untested, not-covered) and the words that explain it.

| Field | Type | Always there |
|---|---|---|
| `id` | text | yes |
| `words` | text | no |

## AgentMcpServer

One MCP server a profile configures: its name, the file that configures it and how it starts (its command line or URL, redacted).

| Field | Type | Always there |
|---|---|---|
| `launch` | text | no |
| `name` | text | yes |
| `source` | text | no |

## AgentProblem

What keeps Blackbox's hooks from running in one agent home: its ``kind`` (hooks-off, managed-only, hooks-missing, hook-invalid, unreadable), the ``file`` it is in, in words (``detail``), and whether Blackbox can fix it.

| Field | Type | Always there |
|---|---|---|
| `detail` | text | no |
| `file` | text | no |
| `fixable` | true or false | no |
| `kind` | text | yes |

## AgentProcess

One process (the owner's): whether it is running now (``exists``) and whether an agent's session owns its pid (``owned``; ``found`` is either, kept for callers written against it); whose it is — the ``agent``, its ``instance`` and ``sub_agent``, the agent process ``agent_pid`` and its project ``folder`` — and what it is: its program ``path``, its code signer (``signer_kind``, ``signer``, ``team``; ``verified`` None when it could not be checked; ``notarised``), whether the kernel runs it in a sandbox and whether its program asks for App Sandbox (None: could not tell). A pid a session still names after its process ended is ``owned`` and not ``exists``.

| Field | Type | Always there |
|---|---|---|
| `agent` | text | no |
| `agent_pid` | whole number | no |
| `app_sandbox` | true or false or null | no |
| `exists` | true or false | no |
| `folder` | text | no |
| `found` | true or false | no |
| `instance` | text | no |
| `notarised` | true or false | no |
| `owned` | true or false | no |
| `path` | text | no |
| `pid` | whole number | yes |
| `sandboxed` | true or false or null | no |
| `signer` | text | no |
| `signer_kind` | text | no |
| `sub_agent` | text | no |
| `team` | text | no |
| `verified` | true or false or null | no |

## AgentProfile

One config home of one agent (the owner's: it names folders): its hook config, whether it is the agent's default home, whether Blackbox's hooks are in it, and what keeps them from running there.

| Field | Type | Always there |
|---|---|---|
| `agent` | text | yes |
| `config` | text | no |
| `default` | true or false | no |
| `home` | text | yes |
| `hooked` | true or false | no |
| `problems` | list of [AgentProblem](records.md#agentproblem) | no |

## AgentProfileDetail

What one agent profile (an ``agent`` and its config ``home``, optionally for a ``project`` one of its sessions ran in) actually runs under, read from the real files (the owner's): the ``program``, its ``version`` and code signer (``signature`` in a sentence; ``signer_kind``, ``signer``, ``team``, ``verified`` — None: could not check — and ``notarised``; ``signature_pending``: being checked, ask again), where its sessions are kept (the path only), the flags of its running processes that skip prompts, its instruction files, settings, MCP servers, sub-agent and skill definitions, and the risks those facts make, in sentences.

| Field | Type | Always there |
|---|---|---|
| `agent` | text | yes |
| `definitions` | list of text | no |
| `home` | text | no |
| `instructions` | list of [AgentInstructionFile](records.md#agentinstructionfile) | no |
| `mcp_servers` | list of [AgentMcpServer](records.md#agentmcpserver) | no |
| `name` | text | no |
| `notarised` | true or false | no |
| `program` | text | no |
| `project` | text | no |
| `risks` | list of text | no |
| `running_flags` | list of text | no |
| `sessions_exist` | true or false | no |
| `sessions_path` | text | no |
| `settings` | list of [AgentScopeSettings](records.md#agentscopesettings) | no |
| `signature` | text | no |
| `signature_pending` | true or false | no |
| `signer` | text | no |
| `signer_kind` | text | no |
| `team` | text | no |
| `verified` | true or false or null | no |
| `version` | text | no |

## AgentProtectAll

What "protect every agent, now and later" did: how many agents it protected, and every error (empty: all done).

| Field | Type | Always there |
|---|---|---|
| `errors` | list of text | no |
| `protected` | whole number | no |

## AgentProtection

Turn protection for one agent on or off (off waits for the person).

| Field | Type | Always there |
|---|---|---|
| `on` | true or false | yes |

## AgentScopeSettings

One settings file of a profile (``scope`` user or project): its permission mode, allowed and denied tools, the NAMES of its environment overrides, its model, the hooks in it (Blackbox's and others; ``hooks_off``: all hooks switched off), the settings that skip the person's permission prompts and why Blackbox's hooks would not run as written (``unloadable``).

| Field | Type | Always there |
|---|---|---|
| `allowed` | list of text | no |
| `blackbox_hooks` | whole number | no |
| `denied` | list of text | no |
| `env_names` | list of text | no |
| `hooks_off` | true or false | no |
| `model` | text | no |
| `other_hooks` | whole number | no |
| `path` | text | yes |
| `permission_mode` | text | no |
| `scope` | text | no |
| `skips_prompts` | list of text | no |
| `unloadable` | list of text | no |

## AgentStop

A running agent instance to stop so it restarts with its new permissions (the person confirms it).

| Field | Type | Always there |
|---|---|---|
| `instance` | text | yes |

## AgentUnprotectedRun

One agent process running now with no Blackbox session (the owner's): its ``pid``, ``agent`` and product ``name``, how it was started (``launch``), its config home (``profile``), when it ``started``, its working ``folder``, and why it counts as unprotected (``reason``, plain words).

| Field | Type | Always there |
|---|---|---|
| `agent` | text | yes |
| `folder` | text | no |
| `launch` | text | no |
| `name` | text | no |
| `pid` | whole number | yes |
| `profile` | text | no |
| `reason` | text | no |
| `started` | number | no |

## AppConnection

One open connection of a program: ``local`` for this machine talking to itself (127.0.0.0/8,::1); the remote address and port; ``in`` when the remote side opened it; ``threat`` names the verified graph's listing of the remote address ("" none); its protocol, bytes and bytes per second; whether the Threat Firewall drops it (``dropped``) and whether the helper cut it in the last ten minutes (``cut``).

| Field | Type | Always there |
|---|---|---|
| `bytes_in` | whole number | no |
| `bytes_out` | whole number | no |
| `cut` | true or false | no |
| `direction` | `out` \| `in` | no |
| `dropped` | true or false | no |
| `local` | true or false | no |
| `protocol` | text | no |
| `rate_in` | whole number | no |
| `rate_out` | whole number | no |
| `remote_ip` | text | yes |
| `remote_port` | whole number | no |
| `threat` | text | no |

## AppTraffic

One program with open connections: its name, the AI agent it belongs to ("" none), its process, whether it is Blackbox's own, its bytes and bytes per second (internet; loopback apart), and its connections.

| Field | Type | Always there |
|---|---|---|
| `agent` | text | no |
| `blackbox` | true or false | no |
| `bytes_in` | whole number | no |
| `bytes_out` | whole number | no |
| `connections` | list of [AppConnection](records.md#appconnection) | no |
| `local_rate_in` | whole number | no |
| `local_rate_out` | whole number | no |
| `name` | text | yes |
| `pid` | whole number | no |
| `rate_in` | whole number | no |
| `rate_out` | whole number | no |

## Approval

A change held for the person's confirmation (a weakening change). It applies only once they say yes, and only as it was asked.

| Field | Type | Always there |
|---|---|---|
| `body_sha256` | text | no |
| `expires_at` | number | no |
| `id` | text | yes |
| `reasons` | list of text | no |
| `route` | text | no |
| `state` | `waiting` \| `approved` \| `denied` \| `expired` | no |
| `summary` | text | no |

## ApprovalAnswer

A companion app's signed answer to a held change (the proof is made with its paired key).

| Field | Type | Always there |
|---|---|---|
| `approve` | true or false | yes |
| `proof` | text | yes |

## ApprovalChallenge

``blackbox approve``'s one-time challenge for one held change: the person confirms it from their own terminal when root writes *nonce* into *folder* (the root-owned folder the engine checks).

| Field | Type | Always there |
|---|---|---|
| `folder` | text | yes |
| `nonce` | text | yes |

## Ask

An agent asked for a permission it does not have; the person answers it. ``answers`` are the ones to offer, ``default`` the one to suggest, and ``project_choice`` the project a lasting allow (``agent``, ``all``) may be kept to ("" when none). The OWNER's alone ("" for an agent reading or opening its own ask): the permission's ``name`` and what allowing it can ``cost``, the asker's product name (``agent_name``), the ``project`` it asked in, File Shield's sentence for the person (``text``: "Codex in ~/shop wants to use Docker.", the host or item asked for quoted and capped) and ``detail``, the text the person must read before answering.

| Field | Type | Always there |
|---|---|---|
| `agent` | text | yes |
| `agent_name` | text | no |
| `answers` | list of [AskChoice](records.md#askchoice) | no |
| `asked_at` | number | no |
| `capability` | text | yes |
| `cost` | text | no |
| `default` | text | no |
| `detail` | text | no |
| `id` | text | yes |
| `name` | text | no |
| `project` | text | no |
| `project_choice` | text | no |
| `state` | `waiting` \| `allowed` \| `denied` \| `expired` | no |
| `text` | text | no |
| `what` | text | no |

## AskAnswer

The person's answer to an ask: allow this ``once``, for this ``agent`` type, for ``all`` agents, ``always`` (this agent in this project: an older client's answer), or ``deny``. ``project``: keep an ``agent`` or ``all`` allow to the ask's project (``Ask.project_choice``). Every allow waits for the person; deny applies at once.

| Field | Type | Always there |
|---|---|---|
| `answer` | `once` \| `agent` \| `all` \| `always` \| `deny` | yes |
| `project` | true or false | no |

## AskChoice

One answer a person is offered for an ask, in the words every client shows: ``once``, ``agent`` (this agent type), ``all`` (every agent) or ``deny``.

| Field | Type | Always there |
|---|---|---|
| `choice` | `once` \| `agent` \| `all` \| `deny` | yes |
| `label` | text | no |

## AskHeldBack

A permission Blackbox stopped asking an agent instance about after several denials (it refuses them until ``until``): one line for the person, never another question.

| Field | Type | Always there |
|---|---|---|
| `agent` | text | no |
| `asked` | whole number | no |
| `capability` | text | no |
| `instance` | text | no |
| `text` | text | no |
| `until` | number | no |

## AskRequest

What an agent asks for: one capability, what it is for, and why.

| Field | Type | Always there |
|---|---|---|
| `capability` | text | yes |
| `reason` | text | no |
| `what` | text | no |

## AttachedAgent

One Hermes or OpenClaw agent as the coverage bar names it: its ``kind``, its folder (``target``) and a ``label`` for people ("Hermes · coder", "OpenClaw"); ``seq`` and ``at``: for one the sweep protected by itself, its place in that list (rising by one each time) and when (0 otherwise).

| Field | Type | Always there |
|---|---|---|
| `at` | number | no |
| `kind` | text | yes |
| `label` | text | no |
| `seq` | whole number | no |
| `target` | text | no |

## AutoBlock

Whether the automatic block is in force now, and ``because`` of what (``ssh-access``: SSH access's level puts it in force, so it can not be switched off here).

| Field | Type | Always there |
|---|---|---|
| `because` | text | no |
| `in_force` | true or false | no |

## Battery

The battery: how full (percent), whether it is plugged in, and the seconds left (None when it can not tell).

| Field | Type | Always there |
|---|---|---|
| `percent` | number | no |
| `plugged` | true or false | no |
| `seconds_left` | whole number or null | no |

## BlockedAddress

One address blocked from logging in: which, why, and until when (seconds since the epoch: every block has an end).

| Field | Type | Always there |
|---|---|---|
| `ip` | text | yes |
| `reason` | text | no |
| `until` | number | no |

## BlockedName

A name the helper refused: the name, which list refused it (``verified``, the public ``lists``, the person's ``block``), how many times, and when (the latest).

| Field | Type | Always there |
|---|---|---|
| `at` | number | no |
| `count` | whole number | no |
| `domain` | text | yes |
| `list` | text | no |

## BruteForce

The automatic block of addresses that fail to log in: on or off, after how many failures within how many minutes, for how many minutes.

| Field | Type | Always there |
|---|---|---|
| `block_minutes` | whole number | no |
| `enabled` | true or false | no |
| `failures` | whole number | no |
| `window_minutes` | whole number | no |

## CataloguePermission

One permission as the card sets it: what it unlocks, what the agent meets while it is blocked, what relaxing it can cost, its strict ``default``, the ``modes`` it may take and the ``mode`` in force for the scope; ``set_here`` when a rule for exactly that scope decides it (the card then offers the wider setting). ``applies`` "now" or "after restart", said in words in ``applies_line``. A permission that is not ``controllable`` yet says why in ``note``. ``ports``: it takes a list of ports (``local-ports``: the localhost ports still reachable while it is blocked, set with ``PermissionChange.ports``).

| Field | Type | Always there |
|---|---|---|
| `applies` | `now` \| `after restart` | no |
| `applies_line` | text | no |
| `controllable` | true or false | no |
| `cost` | text | no |
| `default` | `block` \| `ask` \| `allow` | no |
| `id` | text | yes |
| `mode` | `block` \| `ask` \| `allow` | no |
| `modes` | list of text | no |
| `name` | text | yes |
| `note` | text | no |
| `ports` | true or false | no |
| `set_here` | true or false | no |
| `unlocks` | text | no |
| `when_blocked` | text | no |

## CategoryChange

One detection category to change, by its ``key``; a field left out stays as it is. Turning a category off, or raising the severity it flags from, waits for the person.

| Field | Type | Always there |
|---|---|---|
| `enabled` | true or false or null | no |
| `key` | text | yes |
| `min_severity` | text or null | no |

## CategorySetting

One detection category's policy: its ``key`` (``injection``, ``escalation``, … — its name on the screen is in ``Settings.category_labels``), whether it is ``enabled`` and the lowest severity it flags (``min_severity``).

| Field | Type | Always there |
|---|---|---|
| `enabled` | true or false | no |
| `key` | text | yes |
| `min_severity` | `info` \| `low` \| `medium` \| `high` \| `critical` | no |

## CheckRequest

An action to judge: the tool and its arguments as the agent would run it. ``args`` is the one free-form object in the contract, because every tool has its own arguments. ``agent`` is the label a developer's own agent gives itself (always ``custom:<name>``; the engine binds it to the calling program on first use and never lets it name a catalogue agent).

| Field | Type | Always there |
|---|---|---|
| `agent` | text or null | no |
| `args` | object | no |
| `cwd` | text | no |
| `tool` | text | yes |

## CommunityStanding

What the community tier says of one identifier: its ``stage`` (Blackbox's closed word: how far the reports went) and ``stage_reason``, its ``enforcement`` (community rules only flag), how many ``reporters`` it has, and when THIS node first and last saw a report (``first_seen``, ``last_seen``: epoch seconds; None when unknown). The words come from reports other people sent: control characters are stripped and each is capped.

| Field | Type | Always there |
|---|---|---|
| `enforcement` | text | no |
| `first_seen` | number or null | no |
| `last_seen` | number or null | no |
| `reporters` | whole number | no |
| `stage` | text | no |
| `stage_reason` | text | no |

## CommunityStats

The community tier as this node holds it: its threats (``community_threats``), those 2 or more reporters corroborate (``corroborated_2plus``), the ones first and last seen in the last day (``new_today``, from this node's own observations, never a reporter's clock), how many machines contribute (``contributing_agents``, distinct verified signers; None with no graph set), this node's standing with the graph as a sentence (``join_text``, ``admission_text``; None with no graph set) and whether it shares its own reports (``sharing_enabled``: read only here; only the person turns sharing on).

| Field | Type | Always there |
|---|---|---|
| `admission_text` | text or null | no |
| `community_threats` | whole number | no |
| `contributing_agents` | whole number or null | no |
| `corroborated_2plus` | whole number | no |
| `join_text` | text or null | no |
| `new_today` | whole number | no |
| `sharing_enabled` | true or false | no |

## ConnectedAgent

One card of the agents screen's Connected agents strip (the owner's): the agent's ``kind``, its ``folder`` and a ``label`` ("" for a local agent with no protected folder), whether it is ``active`` now, how many ``findings`` it has, whether it is ``local``, and whether it is the Hermes home Blackbox runs in (``blackbox_host``) or the one the dashboard manages. Never the node's wallet address or community counts.

| Field | Type | Always there |
|---|---|---|
| `active` | true or false | no |
| `blackbox_host` | true or false | no |
| `dashboard_managed` | true or false | no |
| `findings` | whole number | no |
| `folder` | text | no |
| `kind` | text | yes |
| `label` | text | no |
| `local` | true or false | no |

## ConversationTurn

One turn of the conversation around a finding.

| Field | Type | Always there |
|---|---|---|
| `role` | `user` \| `assistant` \| `system` \| `tool` | no |
| `text` | text | no |

## DeliveredCursor

Where the delivered cursor is now: it moves forward only, and never past the feed's top.

| Field | Type | Always there |
|---|---|---|
| `delivered` | whole number | no |

## DeliveredMark

The feed is shown up to *seq*.

| Field | Type | Always there |
|---|---|---|
| `seq` | whole number | yes |

## DiskUse

One mounted disk: where it is mounted, how full it is (percent), and its size, used and free space (bytes).

| Field | Type | Always there |
|---|---|---|
| `free` | whole number | no |
| `mount` | text | yes |
| `percent` | number | no |
| `total` | whole number | no |
| `used` | whole number | no |

## EnforcerStatus

The system protection helper as it last reported (each protection ``*_active`` only while the person's settings want it AND a fresh report says it is in effect, never a saved flag): installed, running, DNS Shield, the firewall, the cut, SSH lockdown and the remote lock in force; why a protection is not applied (``errors``: protection -> the helper's words); whether pf is really enabled and the resolver answers (None: the helper did not say); connections cut in all; when it reported (None: never); and its counts: DNS queries, firewall drops and names refused in all.

| Field | Type | Always there |
|---|---|---|
| `blocked_total` | whole number | no |
| `cut_active` | true or false | no |
| `cut_total` | whole number | no |
| `dns_active` | true or false | no |
| `errors` | map of text to text | no |
| `firewall_active` | true or false | no |
| `firewall_dropped` | whole number | no |
| `installed` | true or false | no |
| `pf_enabled` | true or false or null | no |
| `queries` | whole number | no |
| `remote_lock_active` | true or false | no |
| `reported_at` | number or null | no |
| `resolver_ok` | true or false or null | no |
| `running` | true or false | no |
| `ssh_lockdown_active` | true or false | no |

## ErrorBody

Why a request failed: a stable ``code``, words for people, a help page and the request's id. ``param``: the request field refused, for ``invalid_request`` ("scope.folder", "rules[2]"; "" when no one field is).

| Field | Type | Always there |
|---|---|---|
| `code` | `engine_unavailable` \| `engine_starting` \| `engine_identity_unproven` \| `engine_too_old` \| `not_authorized` \| `scope_refused` \| `agent_cannot_change` \| `read_only_view` \| `caller_unverified` \| `agent_not_trusted` \| `approval_denied` \| `approval_expired` \| `not_found` \| `invalid_request` \| `query_limit` \| `too_large` \| `rate_limited` \| `graph_unavailable` \| `internal` \| `conversation_text_off` \| `idempotency_key_reused` \| `addon_unavailable` | yes |
| `details` | map of text to text | no |
| `doc_url` | text | no |
| `message` | text | no |
| `param` | text | no |
| `request_id` | text | no |
| `retryable` | true or false | no |

## Event

One thing that happened, in order. ``cursor`` resumes after it; ``ref`` names what it is about (a finding, an ask, an approval, a shield). A ``gap`` event says events from ``gap_from`` to ``gap_to`` can no longer be read — never a silent skip.

| Field | Type | Always there |
|---|---|---|
| `at` | number | no |
| `cursor` | text | yes |
| `gap_from` | text or null | no |
| `gap_to` | text or null | no |
| `kind` | `finding` \| `ask.waiting` \| `ask.answered` \| `approval.waiting` \| `approval.done` \| `gap` | yes |
| `outcome` | `` \| `answered` \| `approved` \| `denied` \| `dropped` \| `expired` | no |
| `ref` | text | no |
| `summary` | text | no |

## ExportedInstance

One instance of the person's agent history export (``settings.export_history``): the instance as the owner sees it and its timeline, oldest first (at most 500 entries, as the dashboard's export holds). Never a prompt's text: a kept prompt is read by its entry's ``entry_id`` (``agents.kept_prompt``), behind the person's own switch.

| Field | Type | Always there |
|---|---|---|
| `actions` | list of [AgentAction](records.md#agentaction) | no |
| `instance` | [AgentInstance](records.md#agentinstance) | yes |

## ExposedListener

A program listening for connections: protocol, address and port, the program and its process, the service the port is known as ("" none), how risky and why, who signed it (None: not read or none), since when (None: not known), whether it is Blackbox's own, and whether it claims to be Blackbox's without being it.

| Field | Type | Always there |
|---|---|---|
| `address` | text | no |
| `claims_own` | true or false | no |
| `first_seen` | number or null | no |
| `own` | true or false | no |
| `pid` | whole number | no |
| `port` | whole number | no |
| `program` | text | no |
| `protocol` | text | no |
| `risk` | `critical` \| `high` \| `medium` \| `checking` \| `low` | no |
| `service` | text | no |
| `signature` | [ProgramSignature](records.md#programsignature) or null | no |
| `why` | text | no |

## ExposureView

What is exposed on this machine, from the helper's latest system report: ``watching`` False when there is none (then nothing else is filled), when it was taken, the listeners, the startup items and the tamper look.

| Field | Type | Always there |
|---|---|---|
| `listeners` | list of [ExposedListener](records.md#exposedlistener) | no |
| `startup` | list of [StartupItem](records.md#startupitem) | no |
| `tamper` | [TamperStatus](records.md#tamperstatus) or null | no |
| `updated_at` | number or null | no |
| `watching` | true or false | no |

## FailedLogin

One address that failed to log in lately: how many times, as which users, and when last.

| Field | Type | Always there |
|---|---|---|
| `count` | whole number | no |
| `ip` | text | yes |
| `last` | number | no |
| `users` | list of text | no |

## FileChange

One change the system protection helper saw: a file ``created``, ``modified``, ``removed``, ``renamed`` or ``changed``, or an access the OS sandbox ``denied``; under which protected ``item`` or watched folder (``scope``). ``cursor`` orders changes: read on from the last one. ``program`` is "" when the OS can not say.

| Field | Type | Always there |
|---|---|---|
| `at` | number | yes |
| `cursor` | text | yes |
| `item` | text | yes |
| `kind` | `created` \| `modified` \| `removed` \| `renamed` \| `changed` \| `denied` | yes |
| `path` | text | yes |
| `program` | text | no |
| `scope` | `protected` \| `watched` | yes |

## FileRefusal

One refusal: when, what kind, the protected ``item`` and the ``path`` asked for, the ``route`` it was reached by, the agent, its tool and the decision, and the agent ``instance`` (and ``sub_agent``) it belongs to ("" unknown).

| Field | Type | Always there |
|---|---|---|
| `agent` | text | no |
| `at` | number | yes |
| `decision` | text | no |
| `instance` | text | no |
| `item` | text | yes |
| `kind` | text | yes |
| `path` | text | yes |
| `route` | text | no |
| `sub_agent` | text | no |
| `tool` | text | no |

## Finding

One thing Blackbox found in an action: what kind, how severe, which rule tier, and what to do.

| Field | Type | Always there |
|---|---|---|
| `advice` | text | no |
| `after_install` | true or false | no |
| `agent` | text | no |
| `at` | number or null | no |
| `blocking` | true or false | no |
| `category` | text | yes |
| `confirmed` | true or false | no |
| `decision` | text | no |
| `event` | text | no |
| `evidence` | text | no |
| `fields` | map of text to text | no |
| `folder` | text | no |
| `found_in` | text | no |
| `host_agent` | text | no |
| `id` | text | yes |
| `key` | text | no |
| `kind` | text or null | no |
| `matched` | text | no |
| `occurrence` | text | no |
| `project` | text | no |
| `rank` | whole number | no |
| `rule` | text | no |
| `session` | text | no |
| `severity` | `info` \| `low` \| `medium` \| `high` \| `critical` | yes |
| `source` | `public` \| `community` \| `heuristic` \| `custom` \| `llm` \| `secret` \| `engine` \| `helper` \| `` | no |
| `tier` | `verified` \| `community` \| `heuristic` \| `custom` \| `local` | no |
| `title` | text | no |
| `tool` | text | no |
| `tool_call_id` | text | no |

## FindingConversation

One finding occurrence. ``conversation``, ``tool_input`` and ``tool_result`` (what the tool answered) are filled only when asked for (``include=conversation``) and allowed; ``included`` says which it was, and ``truncated`` that the kept text was cut short when it was recorded.

| Field | Type | Always there |
|---|---|---|
| `conversation` | list of [ConversationTurn](records.md#conversationturn) | no |
| `finding` | [Finding](records.md#finding) | no |
| `included` | true or false | no |
| `tool_input` | text | no |
| `tool_result` | text | no |
| `truncated` | true or false | no |

## FolderClear

Remove one folder rule — by its path and scope, or a stored row that can not be read by its ``row`` id.

| Field | Type | Always there |
|---|---|---|
| `agent` | text | no |
| `path` | text | no |
| `project` | text | no |
| `row` | text | no |

## FolderRule

A folder kept from agents in one scope: ``none`` (no read, no write) or ``read`` (read only).

| Field | Type | Always there |
|---|---|---|
| `access` | `none` \| `read` | yes |
| `agent` | text | no |
| `path` | text | yes |
| `path_shown` | text | no |
| `project` | text | no |
| `project_shown` | text | no |

## FolderSet

Keep a folder from agents in one scope (``agent`` and/or ``project``; "" = every one): ``none`` (no read, no write) or ``read`` (read only). A new rule and a narrowing (read -> none) apply at once; a widening (none -> read) waits for the person.

| Field | Type | Always there |
|---|---|---|
| `access` | `none` \| `read` | yes |
| `agent` | text | no |
| `path` | text | yes |
| `project` | text | no |

## Freeze

Freeze this machine now, at the trusted level: only approved SSH keys and the organisation's addresses stay reachable, and the person can lift it themselves (``shields.network.unfreeze``, which waits for them). *reason* is shown with the freeze ("" says it was frozen by the person); *auto_release_seconds* lifts it by itself after that long (0 never). A full freeze, which only the organisation can lift, is never a client's.

| Field | Type | Always there |
|---|---|---|
| `auto_release_seconds` | whole number | no |
| `reason` | text | no |

## FreezeStatus

Whether this machine is frozen, since when and why; at which ``level`` (``trusted``: only approved keys and the organisation's addresses), by which ``organisation`` ("" the person's own), and when it lifts by itself (``auto_release_at``, unix seconds; None when it does not). What it does now, part by part: ``agents_paused`` (every AI agent's action is refused); ``in_effect`` (the network is closed, as measured) and why in ``network``: ``in_effect``, ``not_supported`` (Blackbox can not close the network on this system yet), ``waiting`` (not closed yet), ``unconfirmed`` (nothing reports on it), ``failed``, or "" when not frozen. ``detail`` says the same in plain words. A change that was applied means it was asked: read these. The owner freezes at the trusted level (``shields.network.freeze_machine``) and lifts a freeze (``shields.network.unfreeze``).

| Field | Type | Always there |
|---|---|---|
| `agents_paused` | true or false | no |
| `auto_release_at` | number or null | no |
| `detail` | text | no |
| `frozen` | true or false | no |
| `in_effect` | true or false | no |
| `level` | text | no |
| `network` | text | no |
| `organisation` | text | no |
| `reason` | text | no |
| `since` | number or null | no |

## GraphCount

How many rows of a graph page's whole filtered result have one ``name`` (a category or an ecosystem).

| Field | Type | Always there |
|---|---|---|
| `count` | whole number | no |
| `name` | text | yes |

## GraphPage

One page of a threat-graph tier (``public`` or ``community``): its ``rows`` from ``offset`` (at most ``limit``), the ``total`` of the whole filtered result, whether more follow (``partial``), and that result's ``category_totals`` and ``ecosystem_totals``. ``live_unavailable`` says why the public tier's live part (its dependency and indicator tiers, read from the node's store) is missing ("" when it answered), and ``total_capped`` that a search stopped counting at its cap (read the total as "this many or more").

| Field | Type | Always there |
|---|---|---|
| `category_totals` | list of [GraphCount](records.md#graphcount) | no |
| `ecosystem_totals` | list of [GraphCount](records.md#graphcount) | no |
| `limit` | whole number | no |
| `live_unavailable` | text | no |
| `offset` | whole number | no |
| `partial` | true or false | no |
| `rows` | list of [GraphRow](records.md#graphrow) | no |
| `tier` | `public` \| `community` | no |
| `total` | whole number | no |
| `total_capped` | true or false | no |

## GraphRow

One threat of a graph page: its ``identifier``, ``category`` (always from the identifier), ``severity`` and ``name``; a community row also its ``stage`` and ``stage_reason``, its ``enforcement`` and how many reporters (``reporter_count``). Community text is other people's: sanitised and capped. Never a rule's pattern.

| Field | Type | Always there |
|---|---|---|
| `category` | text | no |
| `enforcement` | text | no |
| `identifier` | text | yes |
| `name` | text | no |
| `reporter_count` | whole number | no |
| `severity` | text | no |
| `stage` | text | no |
| `stage_reason` | text | no |

## GraphState

The threat graph as Network Shield uses it: ``ready`` (lists in hand and the graph answering), ``reachable`` (None: not asked yet), ``loading`` (no lists yet), ``keeping_last_lists`` (the graph does not answer, so the lists last applied stay), ``syncing``, ``complete`` (the whole graph read), and how many domains and addresses it lists.

| Field | Type | Always there |
|---|---|---|
| `complete` | true or false | no |
| `domains` | whole number | no |
| `ips` | whole number | no |
| `keeping_last_lists` | true or false | no |
| `loading` | true or false | no |
| `reachable` | true or false or null | no |
| `ready` | true or false | no |
| `syncing` | true or false | no |

## GraphSyncProgress

Each tier's sync progress: the verified graph (``public``) and the community's reports (``community``, live on its own: a pulse can change it with no verified sync at all).

| Field | Type | Always there |
|---|---|---|
| `community` | [TierProgress](records.md#tierprogress) or null | no |
| `public` | [TierProgress](records.md#tierprogress) or null | no |

## Health

The engine's coarse health, readable by any local program: on, degraded or off, what it serves and where its home is. ``proof`` answers a ``nonce`` (the client's check that it is the recorded engine). A client answers ``off`` itself when no engine answers, and ``starting`` while the engine is in its start window.

| Field | Type | Always there |
|---|---|---|
| `api` | text | no |
| `engine_version` | text | no |
| `home` | text | no |
| `instance_id` | text | no |
| `proof` | text or null | no |
| `state` | `on` \| `degraded` \| `off` \| `starting` | yes |

## HookAnswer

The engine's answer to one agent hook event (the hook runner's ``hooks.event``): ``decision`` is ``block`` for an action stopped (``message`` says why, for the agent), ``flag`` or ``allow`` otherwise (empty when the event decides nothing); ``note`` is what an agent is told after a tool ran; ``recorded`` whether the event was recorded as that agent's (only an event from its own hook runner is).

| Field | Type | Always there |
|---|---|---|
| `decision` | text | no |
| `message` | text | no |
| `note` | text | no |
| `recorded` | true or false | no |

## Job

A long call (a sync, a rescan) running in the engine; ask it again by ``id`` until it is done. *progress*: how far it is, 0 to 1 (None while it can not tell); *message*: what it is doing now, in words ("" none).

| Field | Type | Always there |
|---|---|---|
| `error_code` | text or null | no |
| `finished_at` | number or null | no |
| `id` | text | yes |
| `kind` | text | no |
| `message` | text | no |
| `progress` | number or null | no |
| `started_at` | number | no |
| `state` | `running` \| `done` \| `failed` | no |

## KeptPrompt

A prompt the person chose to keep (``agent_activity.record_prompt_text``), as one entry of an agent instance's timeline: which instance and entry (``AgentAction.entry_id``), when, and its text (secrets removed when kept).

| Field | Type | Always there |
|---|---|---|
| `at` | number | no |
| `entry` | text | yes |
| `instance` | text | yes |
| `text` | text | no |

## LeaseRequest

*holder* (the app's name, at most 40 characters) shows the notifications for the next *seconds* (at most 120; renew before it runs out; 0 gives the lease up). The plugin's own notifier is silent meanwhile.

| Field | Type | Always there |
|---|---|---|
| `holder` | text | yes |
| `seconds` | number | no |

## ListSizeAcceptance

Accept a public list's new size (that waits for the person); answers every list.

| Field | Type | Always there |
|---|---|---|
| `list` | text | yes |

## ListingAccepted

The person accepted that verified threat records the DKG node listed before are gone: how many were accepted, and how many the node still lists (those stay checked).

| Field | Type | Always there |
|---|---|---|
| `accepted` | whole number | no |
| `still_listed` | whole number | no |

## LocalEvent

One thing a session did, at ``at``. ``kind`` says which fields it fills: ``api`` its ``model`` and ``provider``; ``tool`` its ``tool``, ``tool_call_id``, ``result_status`` and ``duration_ms`` (0: not known); ``file`` its ``path``, ``mode`` and ``tool``; ``dependency`` its ``ecosystem``, ``package``, ``version`` and ``tool``; ``threat`` a threat met outside a tool call. ``threats`` are the threats this event met. Never the tool's command or input.

| Field | Type | Always there |
|---|---|---|
| `at` | number | no |
| `duration_ms` | whole number | no |
| `ecosystem` | text | no |
| `kind` | `api` \| `tool` \| `file` \| `dependency` \| `threat` | no |
| `mode` | text | no |
| `model` | text | no |
| `package` | text | no |
| `path` | text | no |
| `provider` | text | no |
| `result_status` | text | no |
| `threats` | list of [LocalThreat](records.md#localthreat) | no |
| `tool` | text | no |
| `tool_call_id` | text | no |
| `version` | text | no |

## LocalGraph

This machine's sessions, newest first (at most the number asked for, of each kind). ``session_count`` and ``threat_count`` are the REAL totals, never a Playground test; ``sandbox`` says the Playground's tests are among the sessions (the owner's read while sandbox mode is on).

| Field | Type | Always there |
|---|---|---|
| `sandbox` | true or false | no |
| `session_count` | whole number | no |
| `sessions` | list of [LocalSession](records.md#localsession) | no |
| `threat_count` | whole number | no |

## LocalSession

One agent session on this machine. ``id`` is the session's own id ("unattributed" for rows that name none), ``short_id`` its last six characters ("local" for none); ``start`` / ``end`` its first and last event (0: none), ``duration_ms`` between them; ``threat_count`` / ``max_severity`` / ``tool_count`` over its events, which are in time order. ``sandbox``: the Playground's tests (served only to the owner while sandbox mode is on).

| Field | Type | Always there |
|---|---|---|
| `agent` | text | no |
| `duration_ms` | whole number | no |
| `end` | number | no |
| `ended` | true or false | no |
| `events` | list of [LocalEvent](records.md#localevent) | no |
| `id` | text | no |
| `max_severity` | text | no |
| `model` | text | no |
| `sandbox` | true or false | no |
| `short_id` | text | no |
| `start` | number | no |
| `status` | `active` \| `completed` \| `interrupted` \| `ended` | no |
| `threat_count` | whole number | no |
| `tool_count` | whole number | no |

## LocalThreat

One threat a session met. ``identifier`` names the threat (two sessions' rows share it), ``occurrence`` this one meeting (32 hex digits; "" for a row written before occurrences existed, and for a Playground test, which the gated read does not read). ``found_in`` is where an injection was met (a closed word), ``decision`` what the hook decided (``block`` / ``flag``, "" for older rows), ``at`` when (seconds since the epoch). ``sandbox``: a Playground test, served only to the owner while sandbox mode is on.

| Field | Type | Always there |
|---|---|---|
| `at` | number | no |
| `category` | text | no |
| `confirmed` | true or false | no |
| `decision` | text | no |
| `found_in` | text | no |
| `identifier` | text | no |
| `occurrence` | text | no |
| `sandbox` | true or false | no |
| `severity` | text | no |
| `source` | text | no |
| `title` | text | no |
| `tool` | text | no |

## LookupSource

Where a verified check's answer comes from right now (the dashboard's verified-sync meter): ``state`` — ``live`` (the store answers), ``loading`` (it answers, but its first download is not complete), ``partial`` (it answers, but some verified assets are not believed: checks flag, clear nothing), ``fallback`` (the store is down and the opt-in local index answers), ``paused`` (the store is down and nothing answers), ``not-live`` (no store yet) or ``unknown`` (the node is not answering); ``label`` the few words beside the mark, ``text`` the sentence.

| Field | Type | Always there |
|---|---|---|
| `label` | text | no |
| `state` | `live` \| `loading` \| `partial` \| `fallback` \| `paused` \| `not-live` \| `unknown` | no |
| `text` | text | no |

## MemoryUse

Memory in detail (bytes): all of it, what is available, used, wired, active, inactive and free (0 where this system does not say), and swap: its size, what is used and that in percent.

| Field | Type | Always there |
|---|---|---|
| `active` | whole number | no |
| `available` | whole number | no |
| `free` | whole number | no |
| `inactive` | whole number | no |
| `swap_percent` | number | no |
| `swap_total` | whole number | no |
| `swap_used` | whole number | no |
| `total` | whole number | no |
| `used` | whole number | no |
| `wired` | whole number | no |

## NamedRule

One entry of a list no setting relaxes (always on, never allowed, not controllable, refused in every mode); ``permission``: the permission that lets an agent outside the sandbox through, when there is one.

| Field | Type | Always there |
|---|---|---|
| `name` | text | yes |
| `permission` | text | no |
| `why` | text | no |

## NetworkAlert

One of the shield's alerts (SSH and login files, remote access, the system watch): its kind, when, how serious, one sentence, and a title ("" none).

| Field | Type | Always there |
|---|---|---|
| `at` | number | no |
| `kind` | text | yes |
| `severity` | `info` \| `low` \| `medium` \| `high` \| `critical` | no |
| `text` | text | no |
| `title` | text | no |

## NetworkInterface

One network interface: its name, whether it is up, its speed (Mb/s, 0 unknown), whether it is the loopback, its bytes and packets in and out since boot, errors and drops, and its bytes per second now.

| Field | Type | Always there |
|---|---|---|
| `bytes_in` | whole number | no |
| `bytes_out` | whole number | no |
| `drops` | whole number | no |
| `errors` | whole number | no |
| `loopback` | true or false | no |
| `name` | text | yes |
| `packets_in` | whole number | no |
| `packets_out` | whole number | no |
| `rate_in` | whole number | no |
| `rate_out` | whole number | no |
| `speed_mbps` | whole number | no |
| `up` | true or false | no |

## NetworkOverview

The Network Shield page's top: the protections in force, whether it blocks, whether the system protection helper is installed and an add-on is registered, the enforcer, the threat graph's state, the busiest refused names and the latest alerts. The shield's settings are ``shields.settings``'s.

| Field | Type | Always there |
|---|---|---|
| `addons` | true or false | no |
| `alerts` | list of [NetworkAlert](records.md#networkalert) | no |
| `blocking` | true or false | no |
| `enforcer` | [EnforcerStatus](records.md#enforcerstatus) | no |
| `graph` | [GraphState](records.md#graphstate) | no |
| `helper` | true or false | no |
| `protections` | list of text | no |
| `top_blocked` | list of [BlockedName](records.md#blockedname) | no |

## NetworkTraffic

Which programs talk to the internet now: bytes per second in and out (internet, then loopback), each program, and how many connections reach a listed address (``threats``). ``available`` False with ``reason`` when the system can not be read (then nothing else is filled).

| Field | Type | Always there |
|---|---|---|
| `apps` | list of [AppTraffic](records.md#apptraffic) | no |
| `available` | true or false | no |
| `local_rate_in` | whole number | no |
| `local_rate_out` | whole number | no |
| `rate_in` | whole number | no |
| `rate_out` | whole number | no |
| `reason` | text | no |
| `taken_at` | number | no |
| `threats` | whole number | no |

## Notice

One notification, as Blackbox words it. ``title`` and ``body`` are lock-screen safe (which agent, what it did, Blackbox's verdict — never a path, a command, a prompt or an address); ``detail`` is the finding's own redacted title, for inside an app or when the person turned details on. ``at``: when it happened (unix seconds). ``category``: security, lifecycle, digest or watched; ``level``: info, warning or critical. ``deliver`` is false when the policy holds it back from the screen, ``held`` says why (quiet-hours, muted, rate; "" when it is shown); ``delivery`` is what the plugin's own notifier made of it (delivered, fallback, not-shown; "" when it did not take it).

| Field | Type | Always there |
|---|---|---|
| `agent` | text | no |
| `agent_name` | text | no |
| `at` | number | no |
| `body` | text | no |
| `category` | text | no |
| `deliver` | true or false | no |
| `delivery` | text | no |
| `detail` | text | no |
| `held` | text | no |
| `id` | text | yes |
| `instance` | text | no |
| `kind` | text | no |
| `level` | text | no |
| `project` | text | no |
| `seq` | whole number | no |
| `title` | text | no |

## NotificationDelivery

What became of one notification: ``outcome`` delivered (the system's notification centre took it), fallback (through the system's script notifier) or not-shown; ``detail`` says it in one plain sentence.

| Field | Type | Always there |
|---|---|---|
| `detail` | text | no |
| `outcome` | text | no |

## NotificationFeed

The feed after a cursor, oldest first: ``top`` is the newest notice's ``seq``, ``delivered`` the cursor up to which a deliverer showed it, ``holder`` who holds the delivery lease ("" when the plugin's own notifier delivers).

| Field | Type | Always there |
|---|---|---|
| `delivered` | whole number | no |
| `holder` | text | no |
| `notices` | list of [Notice](records.md#notice) | no |
| `top` | whole number | no |

## NotificationLease

The lease after a claim: who holds it ("" when given up), the seconds granted, when it runs out (unix seconds; none when given up) and the feed's delivered cursor, where the holder starts showing.

| Field | Type | Always there |
|---|---|---|
| `delivered` | whole number | no |
| `holder` | text | no |
| `seconds` | number | no |
| `until` | number or null | no |

## NotificationPolicy

The notification policy, whole: all notices, security (on by default), an agent starting and ending, a session summary (also every ``digest_minutes`` while it runs), a new file in a watched folder, the finding's own title (``details``), quiet hours ("HH:MM-HH:MM": only critical security notices), the most a minute from each source, the agents never shown. Set by ``NotificationPolicyChange``: notices off or an agent muted waits for the person.

| Field | Type | Always there |
|---|---|---|
| `details` | true or false | no |
| `digest` | true or false | no |
| `digest_minutes` | whole number | no |
| `enabled` | true or false | no |
| `lifecycle` | true or false | no |
| `muted_agents` | list of text | no |
| `per_minute` | whole number | no |
| `quiet_hours` | text | no |
| `security` | true or false | no |
| `watched` | true or false | no |

## NotificationPolicyChange

A change of the notification policy: each field left out stays as it is. Turning ``enabled`` or ``security`` off, or muting an agent, tells the person less about threats: that waits for the person. ``muted_agents`` is the whole list of agent ids never shown; ``quiet_hours`` "HH:MM-HH:MM" (local time, "" none: only critical security notices are shown then); ``per_minute`` 1 to 60 from each source; ``digest_minutes`` 0 to 720.

| Field | Type | Always there |
|---|---|---|
| `details` | true or false or null | no |
| `digest` | true or false or null | no |
| `digest_minutes` | whole number or null | no |
| `enabled` | true or false or null | no |
| `lifecycle` | true or false or null | no |
| `muted_agents` | list of text or null | no |
| `per_minute` | whole number or null | no |
| `quiet_hours` | text or null | no |
| `security` | true or false or null | no |
| `watched` | true or false or null | no |

## NotificationTest

One harmless notification handed to the system now: ``sent`` only when the system took it, what became of it and the notifier's state after.

| Field | Type | Always there |
|---|---|---|
| `delivery` | [NotificationDelivery](records.md#notificationdelivery) | no |
| `notifier` | [NotifierState](records.md#notifierstate) | no |
| `sent` | true or false | no |

## NotifierState

The plugin's own notifier on this machine. ``kind``: app (Blackbox's notifier app), fallback (the system's script notifier) or none; ``available``: a notice reaches the screen from it; ``permission``: authorized, denied, not-determined or unknown; ``detail``: one plain sentence for the person. ``settings`` / ``settings_label``: the link that opens the system's notification settings for Blackbox and its button's words ("" when there is nothing to change there). ``can_ask``: the system has not asked the person yet and Blackbox may ask now (``allow``, from the person's click). ``screen_hidden``: the screen is shared or mirrored, so a notification waits in the notification centre.

| Field | Type | Always there |
|---|---|---|
| `available` | true or false | no |
| `can_ask` | true or false | no |
| `detail` | text | no |
| `kind` | text | no |
| `permission` | text | no |
| `screen_hidden` | true or false | no |
| `settings` | text | no |
| `settings_label` | text | no |

## OpenInSandbox

A GUI editor to relaunch inside the sandbox: ``cursor`` or ``windsurf``.

| Field | Type | Always there |
|---|---|---|
| `app` | text | yes |

## OpenPlace

A place this machine can not close to agents (Linux): accepted open, or lately not closed (``refused``: the agent was then not started).

| Field | Type | Always there |
|---|---|---|
| `path` | text | yes |
| `path_shown` | text | no |
| `refused` | true or false | no |

## OpenPlaceChange

A place to accept open (agents may start with it although this machine could not close it), or to stop accepting; ``row`` names a stored row that can not be read.

| Field | Type | Always there |
|---|---|---|
| `path` | text | no |
| `row` | text | no |

## Overview

The overview. ``today_checked`` is how many agent actions Blackbox checked in the last 24 hours (a rolling window, counted exactly from the activity trail: a finding's own entry is not an action); ``enforcer`` is Network Shield's enforcer; ``items`` the health items, red ones first; ``ruleset_age`` the seconds since the threat ruleset was last synced (null when it never was).

| Field | Type | Always there |
|---|---|---|
| `enforcer` | [OverviewEnforcer](records.md#overviewenforcer) | no |
| `items` | list of [OverviewHealthItem](records.md#overviewhealthitem) | no |
| `ruleset_age` | number or null | no |
| `today_checked` | whole number | no |

## OverviewEnforcer

Network Shield's enforcer (the system protection helper). ``running`` is true only while the helper is installed and its last report is fresh — measured from the report's age, never a saved flag; ``blocked_total`` is how many lookups it refused and ``firewall_dropped`` how many connections its firewall dropped, since it last started.

| Field | Type | Always there |
|---|---|---|
| `blocked_total` | whole number | no |
| `firewall_dropped` | whole number | no |
| `running` | true or false | no |

## OverviewHealthItem

One health item: what is wrong (``message``) and what to do about it (``what_to_do``). ``kind`` is its class: ``action`` (the person should act), ``security`` or ``info`` (nothing to do, protection unchanged); ``red`` says whether a screen may show it red — never for ``info``.

| Field | Type | Always there |
|---|---|---|
| `kind` | `action` \| `security` \| `info` | no |
| `message` | text | no |
| `red` | true or false | no |
| `what_to_do` | text | no |

## Pairing

Whether a companion app's key is paired, and where the person can confirm a held change: in the system's own dialog (``confirm_here``) or with ``blackbox approve`` in a terminal (``confirm_in_terminal``).

| Field | Type | Always there |
|---|---|---|
| `confirm_here` | true or false | no |
| `confirm_in_terminal` | true or false | no |
| `paired` | true or false | yes |

## PairingRequest

A companion app's key to pair (64 hex characters: 32 bytes), with ``proof``, the key in force's signature of the new key (``HMAC-SHA256(current, "pair:<new key hex>")``), when one is paired; without it a key is held for the person.

| Field | Type | Always there |
|---|---|---|
| `key` | text | yes |
| `proof` | text | no |

## Permission

One capability's setting for an agent (or every agent) and a project (or every project).

| Field | Type | Always there |
|---|---|---|
| `agent` | text or null | no |
| `capability` | text | yes |
| `mode` | `allow` \| `ask` \| `block` | yes |
| `project` | text or null | no |

## PermissionCatalogue

The permissions card for one scope (``scope_words``: "every agent", or the agent and/or project it shows). ``hooks_only_note``: what applies to an agent outside the sandbox (only its hooks), as File Shield words it.

| Field | Type | Always there |
|---|---|---|
| `always_blocked` | list of [NamedRule](records.md#namedrule) | no |
| `always_on` | list of [NamedRule](records.md#namedrule) | no |
| `folders` | list of [FolderRule](records.md#folderrule) | no |
| `hooks_only_note` | text | no |
| `loosening_note` | text | no |
| `never` | list of [NamedRule](records.md#namedrule) | no |
| `not_closed` | list of [OpenPlace](records.md#openplace) | no |
| `not_controllable` | list of [NamedRule](records.md#namedrule) | no |
| `open_places` | list of [OpenPlace](records.md#openplace) | no |
| `permissions` | list of [CataloguePermission](records.md#cataloguepermission) | no |
| `restart_needed` | list of [RestartNeeded](records.md#restartneeded) | no |
| `rules` | list of [PermissionRule](records.md#permissionrule) | no |
| `sandbox_unavailable` | text | no |
| `scope_agent` | text | no |
| `scope_agents` | list of [ScopeAgent](records.md#scopeagent) | no |
| `scope_project` | text | no |
| `scope_words` | text | no |
| `unread` | list of [UnreadRule](records.md#unreadrule) | no |

## PermissionChange

Set one capability for some agents: tightening applies at once, loosening waits for the person. ``ports`` (``local-ports`` only, 1-65535, at most 32): the localhost ports still reachable while it is blocked; a port added is a loosening.

| Field | Type | Always there |
|---|---|---|
| `agents` | list of text | no |
| `capability` | text | yes |
| `mode` | `allow` \| `ask` \| `block` | yes |
| `ports` | list of whole number | no |
| `project` | text or null | no |

## PermissionClear

Remove one rule — named by its words, or a stored row that can not be read by its ``row`` id. Removing a rule that blocks or asks is a loosening: it waits for the person.

| Field | Type | Always there |
|---|---|---|
| `agent` | text | no |
| `permission` | text | no |
| `project` | text | no |
| `row` | text | no |
| `target` | text | no |

## PermissionRule

One rule for an agent and/or a project ("" = every one); ``target`` and ``ports`` narrow some permissions.

| Field | Type | Always there |
|---|---|---|
| `agent` | text | no |
| `mode` | `block` \| `ask` \| `allow` | yes |
| `permission` | text | yes |
| `ports` | list of whole number | no |
| `project` | text | no |
| `project_shown` | text | no |
| `target` | text | no |

## PostureCheck

One posture check: its id and title, its status, why, the one-click fix that would set it right ("" none), the System Settings link where the person sets it, more detail, and its weight in the score.

| Field | Type | Always there |
|---|---|---|
| `detail` | text | no |
| `fix` | text | no |
| `id` | text | yes |
| `settings` | text | no |
| `status` | `ok` \| `warn` \| `bad` \| `unknown` | no |
| `title` | text | no |
| `weight` | whole number | no |
| `why` | text | no |

## PostureFix

Ask for a one-click fix (``apply`` true: at once) or its undo (false: undoing a fix the person wanted waits for the person); the system protection helper applies it.

| Field | Type | Always there |
|---|---|---|
| `apply` | true or false | no |
| `fix` | text | yes |

## PostureFixes

The fixes the person wants now.

| Field | Type | Always there |
|---|---|---|
| `wanted` | list of text | no |

## PostureRefreshRequested

The helper was asked for a fresh posture look (``refresh``: the request's counter).

| Field | Type | Always there |
|---|---|---|
| `refresh` | whole number | no |

## PostureView

How well this machine is set up, from the helper's latest system report: whether it is watched and checked, when, the score out of 100 (None when no check is known), each check, the fixes the person wants and those the helper applied.

| Field | Type | Always there |
|---|---|---|
| `applied` | list of text | no |
| `checked` | true or false | no |
| `checks` | list of [PostureCheck](records.md#posturecheck) | no |
| `score` | whole number or null | no |
| `updated_at` | number or null | no |
| `wanted` | list of text | no |
| `watching` | true or false | no |

## ProgramSignature

Who signed a program: how (``apple``, ``app_store``, ``developer_id``, ``development``, ``invalid``, ``unsigned`` …), the signer and team, whether Apple notarised it, and its bundle id, app name and version.

| Field | Type | Always there |
|---|---|---|
| `app_name` | text | no |
| `bundle_id` | text | no |
| `kind` | text | yes |
| `notarised` | true or false | no |
| `signer` | text | no |
| `team` | text | no |
| `version` | text | no |

## PromptTextDeleted

What deleting the kept prompt text did, and only that: how many timeline entries lost their text (``deleted``). The entries themselves stay, and so do the findings and the audit trail. The state after (how many still hold text, the recording switch) is read with ``agents.prompt_text``, never carried here.

| Field | Type | Always there |
|---|---|---|
| `deleted` | whole number | no |

## PromptTextState

Whether the text of the person's prompts is kept (``agent_hooks.prompt_text.status``): ``recording`` (their switch, ``agent_activity.record_prompt_text``), ``days`` (how long history, and so kept text, is kept), ``stored`` (timeline entries that hold text now), ``since`` (when the switch last changed; 0 = never) and the state in one plain ``statement``. Never a prompt's text.

| Field | Type | Always there |
|---|---|---|
| `days` | whole number | no |
| `recording` | true or false | no |
| `since` | number | no |
| `statement` | text | no |
| `stored` | whole number | no |

## ProtectRequest

One file or folder, written from ``~/`` or ``/`` (never the whole disk, the home folder or a system folder).

| Field | Type | Always there |
|---|---|---|
| `path` | text | yes |

## ProtectedItem

One protected item as the person wrote it: a file, a folder or (built in only) a pattern; whether it exists and how many times an agent was refused it lately. ``built_in``: protected from install by the engine's own list (not removable here); ``enforced``: refused, not only flagged, in Audit mode — the person's own items while File Shield is on (with it off they read false and "Not protected while File Shield is off"), a built-in one flagged there and enforced from install whatever the switch; ``enforcement``: the words it is enforced by, as File Shield's card shows them.

| Field | Type | Always there |
|---|---|---|
| `built_in` | true or false | no |
| `enforced` | true or false | no |
| `enforcement` | text | no |
| `exists` | true or false | no |
| `hits` | whole number | no |
| `item` | text | yes |
| `kind` | `file` \| `folder` \| `pattern` | yes |

## ProtectionChange

Stop protection (``true``: waits for the person) or turn it back on (``false``: at once).

| Field | Type | Always there |
|---|---|---|
| `stopped` | true or false | yes |

## ProtectionState

Whether the person stopped Blackbox (every agent's hooks then pass everything and record nothing) and since when (``blackbox stop`` / ``start``; the dashboard's Stop).

| Field | Type | Always there |
|---|---|---|
| `since` | number or null | no |
| `stopped` | true or false | no |

## PublicList

One public blocklist: its id and name, how many names it holds, its ``problem`` ("" none), ``refused``: why its newest download was not taken, beside the copy in use ("" none; a new size the person may accept), and the date of the copy in use.

| Field | Type | Always there |
|---|---|---|
| `copy_date` | text | no |
| `id` | text | yes |
| `name` | text | no |
| `names` | whole number | no |
| `problem` | text | no |
| `refused` | text | no |

## RemoteAccess

Remote access to this machine: whether the helper reports it (``watching``), whether remote access is locked (``lock``, the saved setting) and whether that lock is in force now (``lock_active``, as the helper measured it), why a saved lock can not be in force (``lock_error``; "" while the helper has only not taken it yet), the automatic block (its settings and whether it is in force), the addresses it blocked and the failed logins; the live sessions, the recent alerts, the failed logins per minute over the last half hour (oldest first), the remote services, and the remote-control apps and tunnels running. ``listed_kinds`` are the kinds of session (``how``) the helper lists on this system: any other may be open and not shown. ``endable_kinds`` are those ``end_session`` can end here (none on Linux: block the address instead).

| Field | Type | Always there |
|---|---|---|
| `apps` | list of [RemoteTool](records.md#remotetool) | no |
| `auto_block` | [AutoBlock](records.md#autoblock) | no |
| `blocked` | list of [BlockedAddress](records.md#blockedaddress) | no |
| `brute_force` | [BruteForce](records.md#bruteforce) | no |
| `endable_kinds` | list of text | no |
| `failed_logins` | list of [FailedLogin](records.md#failedlogin) | no |
| `failed_timeline` | list of whole number | no |
| `listed_kinds` | list of text | no |
| `lock` | true or false | no |
| `lock_active` | true or false | no |
| `lock_error` | text | no |
| `recent` | list of [RemoteAlert](records.md#remotealert) | no |
| `services` | list of [RemoteService](records.md#remoteservice) | no |
| `sessions` | list of [RemoteSession](records.md#remotesession) | no |
| `tunnels` | list of [RemoteTool](records.md#remotetool) | no |
| `watching` | true or false | no |

## RemoteAlert

One recent remote-access event: its kind, when, how serious, one sentence, and the address it names ("" none).

| Field | Type | Always there |
|---|---|---|
| `at` | number | no |
| `kind` | text | yes |
| `remote_ip` | text | no |
| `severity` | `info` \| `low` \| `medium` \| `high` \| `critical` | no |
| `text` | text | no |

## RemoteLock

What a remote write answers: the lock, the automatic block's settings and the blocked addresses.

| Field | Type | Always there |
|---|---|---|
| `blocked` | list of [BlockedAddress](records.md#blockedaddress) | no |
| `brute_force` | [BruteForce](records.md#bruteforce) | no |
| `lock` | true or false | no |

## RemoteProcess

A process running in a remote session: its process id, its name and its executable's path (never its arguments).

| Field | Type | Always there |
|---|---|---|
| `name` | text | no |
| `path` | text | no |
| `pid` | whole number | yes |

## RemoteService

One way into this machine the system can switch on (Remote Login, Screen Sharing …): its id, its name, on or off.

| Field | Type | Always there |
|---|---|---|
| `id` | text | yes |
| `label` | text | no |
| `on` | true or false | no |

## RemoteSession

One remote session into this machine now: its id (what ``end_session`` names), how it came in (``how``: ssh, tailscale-ssh, screen-sharing, remote-desktop, smb, remote-apple-events) and that in words, how it logged in, the key it used, the user, the remote address and port, this machine's port, the session's process, when it started (unix seconds), how long it has run (seconds), who it is, and the processes in it.

| Field | Type | Always there |
|---|---|---|
| `duration` | whole number | no |
| `fingerprint` | text | no |
| `how` | text | no |
| `how_label` | text | no |
| `id` | text | yes |
| `local_port` | whole number | no |
| `method` | text | no |
| `pid` | whole number | no |
| `processes` | list of [RemoteProcess](records.md#remoteprocess) | no |
| `remote_ip` | text | no |
| `remote_port` | whole number | no |
| `started` | number | no |
| `user` | text | no |
| `who` | [RemoteWho](records.md#remotewho) or null | no |

## RemoteSettingsChange

Lock or unlock remote access, switch the automatic block on or off, and/or set its rules: how many failed logins (``brute_force_failures``, 3 to 50) within how many minutes (``brute_force_window_minutes``, 1 to 120) block an address for how long (``brute_force_block_minutes``, 5 to 10080). Unlocking, switching it off and any looser rule (more failures, a shorter window, a shorter block) wait for the person; the rest apply at once.

| Field | Type | Always there |
|---|---|---|
| `brute_force_block_minutes` | whole number or null | no |
| `brute_force_enabled` | true or false or null | no |
| `brute_force_failures` | whole number or null | no |
| `brute_force_window_minutes` | whole number or null | no |
| `lock` | true or false or null | no |

## RemoteTool

A remote-control app (TeamViewer, AnyDesk …) or a tunnel (ngrok, an SSH port forward …) found running: its id and name, which it is, its processes, whether it holds a connection or listens now, and the local ports it listens on (a forward's).

| Field | Type | Always there |
|---|---|---|
| `active` | true or false | no |
| `id` | text | yes |
| `kind` | `app` \| `tunnel` | no |
| `name` | text | no |
| `pids` | list of whole number | no |
| `ports` | list of whole number | no |

## RemoteWho

Who a remote session comes from: its address, and the names this machine knows for it (its Tailscale name, its host name; "" when none).

| Field | Type | Always there |
|---|---|---|
| `host` | text | no |
| `ip` | text | yes |
| `tailscale_name` | text | no |

## RestartNeeded

A running agent that still has its old sandbox permissions: stopping it lets it restart with the new ones. ``pid``: its process, when the agent tracker knows it (None when not).

| Field | Type | Always there |
|---|---|---|
| `agent` | text | no |
| `instance` | text | yes |
| `name` | text | no |
| `note` | text | no |
| `pid` | whole number or null | no |

## SandboxAgent

One coding agent: its commands, whether it is picked for the sandbox and its launchers are in place, and how it is protected: ``protection`` is the level (in the sandbox, only its shells, or hooks only) a program branches on, ``protection_label`` its words as a page shows them, and ``protection_note`` says why.

| Field | Type | Always there |
|---|---|---|
| `commands` | list of text | no |
| `id` | text | yes |
| `launcher` | true or false | no |
| `name` | text | yes |
| `protection` | `sandboxed` \| `shells` \| `hooks` | no |
| `protection_label` | text | no |
| `protection_note` | text | no |
| `sandboxed` | true or false | no |

## SandboxApp

One GUI editor Blackbox can open inside the sandbox, and whether it is installed.

| Field | Type | Always there |
|---|---|---|
| `id` | text | yes |
| `installed` | true or false | no |
| `name` | text | yes |
| `note` | text | no |

## SandboxLaunch

One way of starting an agent, and whether the sandbox's launchers reach it (``how``: the startup file, or why not).

| Field | Type | Always there |
|---|---|---|
| `covered` | true or false | no |
| `how` | text | no |
| `launch` | text | yes |

## SandboxLayer

One layer of the OS sandbox (Linux has several; macOS's one is not listed apart): enforced "yes" or "no", why.

| Field | Type | Always there |
|---|---|---|
| `enforced` | `yes` \| `no` | yes |
| `layer` | text | yes |
| `note` | text | no |

## SandboxOpened

What File Shield says about the editor it opened.

| Field | Type | Always there |
|---|---|---|
| `message` | text | no |

## SandboxStatus

The OS sandbox: ``unavailable`` says why it can not run here ("" when it can); its layers, its profile's place, whether its launchers are first on PATH, the restart note, the agents, which ways of starting one it reaches, and the editors it can open.

| Field | Type | Always there |
|---|---|---|
| `agents` | list of [SandboxAgent](records.md#sandboxagent) | no |
| `apps` | list of [SandboxApp](records.md#sandboxapp) | no |
| `coverage` | list of [SandboxLaunch](records.md#sandboxlaunch) | no |
| `layers` | list of [SandboxLayer](records.md#sandboxlayer) | no |
| `on_path` | true or false | no |
| `profile` | text | no |
| `restart_note` | text | no |
| `unavailable` | text | no |

## ScopeAgent

An agent a rule may name, and whether it runs in the sandbox.

| Field | Type | Always there |
|---|---|---|
| `id` | text | yes |
| `name` | text | no |
| `sandboxed` | true or false | no |

## SessionEnd

End a live remote session (its ``RemoteSession.id``); the system protection helper ends it.

| Field | Type | Always there |
|---|---|---|
| `session_id` | text | yes |

## SessionEndRequested

The helper was asked to end this session.

| Field | Type | Always there |
|---|---|---|
| `requested` | true or false | no |
| `session_id` | text | no |

## Settings

The protection settings a client may read and set (sharing consent is not one: only the person gives it, never a client).

| Field | Type | Always there |
|---|---|---|
| `auto_attach` | true or false or null | no |
| `block_severity` | `info` \| `low` \| `medium` \| `high` \| `critical` | no |
| `categories` | list of [CategorySetting](records.md#categorysetting) | no |
| `category_labels` | map of text to text | no |
| `community_sandbox` | true or false | no |
| `conversation_text` | `off` \| `this-dashboard` \| `on` | no |
| `conversation_text_until` | number or null | no |
| `default_protected_paths` | list of text | no |
| `discover` | true or false | no |
| `history_days` | whole number | no |
| `mode` | `audit` \| `block` | yes |
| `notifications` | [NotificationPolicy](records.md#notificationpolicy) | no |
| `osv_lookup` | true or false | no |
| `protected_paths` | list of text | no |
| `record_prompt_text` | true or false | no |
| `report_min_severity` | `info` \| `low` \| `medium` \| `high` \| `critical` | no |
| `sharing_on` | true or false or null | no |

## SettingsChange

The settings to change; a field left out stays as it is. Lowering protection waits for the person.

| Field | Type | Always there |
|---|---|---|
| `auto_attach` | true or false or null | no |
| `block_severity` | text or null | no |
| `categories` | list of [CategoryChange](records.md#categorychange) | no |
| `community_sandbox` | true or false or null | no |
| `conversation_text` | text or null | no |
| `discover` | true or false or null | no |
| `history_days` | whole number or null | no |
| `mode` | text or null | no |
| `notifications` | [NotificationPolicyChange](records.md#notificationpolicychange) or null | no |
| `osv_lookup` | true or false or null | no |
| `protected_paths` | list of text or null | no |
| `record_prompt_text` | true or false or null | no |
| `report_min_severity` | text or null | no |

## ShieldAddition

What an installed add-on serves on a shield: ``shield`` and ``name`` say which, ``provider`` is the add-on's package, ``data`` its record as JSON (the listing's ``schema`` describes it).

| Field | Type | Always there |
|---|---|---|
| `data` | object | yes |
| `name` | text | yes |
| `provider` | text | yes |
| `shield` | text | yes |

## ShieldAdditionInfo

One addition a shield serves: ``method`` GET (it only reads) or POST (it changes); ``params``, the query names a GET reads; ``schema``, the JSON Schema of its ``data``; ``judged``, a POST that may wait for the person (428).

| Field | Type | Always there |
|---|---|---|
| `judged` | true or false | no |
| `method` | text | yes |
| `name` | text | yes |
| `params` | list of text | yes |
| `provider` | text | yes |
| `schema` | object | yes |

## ShieldEvent

One event of a shield's local report (the shields screen's events): what happened, what to do, its facts and the session's steps. ``story`` is HTML-safe text with a few bold spans. A LIST never serves the person's request: ``asked`` is always "", and ``story`` is "" for an event whose story would hold the request (Trader Shield's, until its prose is built without it). ``event_id``: the event's one id (``shields.event_id``: derived from the event, never its place); the one-event read takes it. ``sandbox``: a Playground test, read from the sandbox's own logs (the old page's ``"sandbox": true``, its SANDBOX tag) — only to the owner while sandbox mode is on (the list, and the one-event read by the id the list gave); never a real event.

| Field | Type | Always there |
|---|---|---|
| `asked` | text | no |
| `at` | number | yes |
| `command` | text | no |
| `event_id` | text | no |
| `facts` | list of [ShieldEventFact](records.md#shieldeventfact) | no |
| `identifier` | text | yes |
| `logo` | text | no |
| `outcome` | text | no |
| `sandbox` | true or false | no |
| `session` | [ShieldEventSession](records.md#shieldeventsession) | no |
| `severity` | text | no |
| `story` | text | no |
| `timeline` | list of [ShieldEventStep](records.md#shieldeventstep) | no |
| `title` | text | no |
| `tool` | text | no |
| `what_to_do` | list of text | no |

## ShieldEventFact

One labelled fact of a shield event; ``mono``: shown in a fixed-width font.

| Field | Type | Always there |
|---|---|---|
| `label` | text | yes |
| `mono` | true or false | no |
| `value` | text | no |

## ShieldEventSession

The agent session a shield event happened in.

| Field | Type | Always there |
|---|---|---|
| `agent` | text | no |
| `end` | text | no |
| `id` | text | no |
| `model` | text | no |
| `start` | text | no |
| `status` | text | no |
| `steps` | whole number | no |

## ShieldEventStep

One step of the session around a shield event (a model call, a tool call, a file read …): the agent's own action, never the person's words; ``this``: the step the event is about.

| Field | Type | Always there |
|---|---|---|
| `at` | number | no |
| `label` | text | no |
| `result` | text | no |
| `this` | true or false | no |
| `threat_titles` | list of text | no |
| `threats` | list of text | no |
| `tool` | text | no |
| `type` | text | yes |

## ShieldOption

One of a shield's chosen options and its values (a personal option — the person's own wallet addresses — never).

| Field | Type | Always there |
|---|---|---|
| `name` | text | yes |
| `values` | list of text | no |

## ShieldRow

One row of a shield's card: an icon and a state (``ok``, ``warn``, ``off`` …), its words, a second line, a logo (a path on this engine, "" when none).

| Field | Type | Always there |
|---|---|---|
| `icon` | text | no |
| `logo` | text | no |
| `state` | text | no |
| `sub` | text | no |
| `text` | text | no |

## ShieldSection

A titled group of rows on a shield's card ("Found on this machine", "Always watching").

| Field | Type | Always there |
|---|---|---|
| `help` | text | no |
| `rows` | list of [ShieldRow](records.md#shieldrow) | no |
| `title` | text | no |

## ShieldSettingField

One field of a shield's form. *kind*: ``toggle`` (the engage switch, ``ShieldSettingsForm.enabled``), ``multi-pick`` (ids from *options*) or ``lines`` (text typed one per line; each must match *pattern* in full when it has one — the shield still decides). *guards_key_places*: each picked option guards that choice's own key places (a wallet's).

| Field | Type | Always there |
|---|---|---|
| `guards_key_places` | true or false | no |
| `help` | text | no |
| `key` | text | yes |
| `kind` | `toggle` \| `multi-pick` \| `lines` | yes |
| `label` | text | no |
| `options` | list of [ShieldSettingOption](records.md#shieldsettingoption) | no |
| `pattern` | text | no |

## ShieldSettingOption

One choice of a multi-pick field: its id, its name, its ``status`` (``supported`` or why it is not, such as ``needs-helper``), a ``logo`` path on this engine ("" none) and ``note``, the sentence that says why when it is not plainly supported.

| Field | Type | Always there |
|---|---|---|
| `id` | text | yes |
| `logo` | text | no |
| `name` | text | no |
| `note` | text | no |
| `status` | text | no |

## ShieldSettingUnread

A stored entry the shield keeps out of force (it can not be read, or it is past the list's limit): its option, its text as stored (what a removal names), how Settings shows it, and why.

| Field | Type | Always there |
|---|---|---|
| `option` | text | yes |
| `shown` | text | no |
| `text` | text | no |
| `why` | text | no |

## ShieldSettingValues

One option's values: a multi-pick field's chosen ids, or a lines field's lines (by the field's *key*).

| Field | Type | Always there |
|---|---|---|
| `key` | text | yes |
| `values` | list of text | no |

## ShieldSettingsChange

Switch the shield on or off (*enabled*), replace the *values* of some of its fields, and/or remove stored entries not in force (*remove_unreadable*, by their option and text). Anything not named is kept. Switching it off, picking less, allowing more or listing fewer protected entries waits for the person.

| Field | Type | Always there |
|---|---|---|
| `enabled` | true or false or null | no |
| `remove_unreadable` | list of [ShieldSettingValues](records.md#shieldsettingvalues) | no |
| `values` | list of [ShieldSettingValues](records.md#shieldsettingvalues) | no |

## ShieldSettingsForm

One shield's settings as Settings draws them: its *fields* in order, whether it is *enabled*, the saved *values* of its other fields, the *problems* of the saved settings and the stored entries not in force.

| Field | Type | Always there |
|---|---|---|
| `enabled` | true or false | no |
| `fields` | list of [ShieldSettingField](records.md#shieldsettingfield) | no |
| `id` | text | yes |
| `problems` | list of text | no |
| `unreadable` | list of [ShieldSettingUnread](records.md#shieldsettingunread) | no |
| `values` | list of [ShieldSettingValues](records.md#shieldsettingvalues) | no |

## ShieldStatus

One shield: whether it is on, and whether Blackbox stops what it finds (block) or records it — and the card the person sees: its tagline, whether it is in beta, the identifier patterns of the findings it claims (its mark on a finding), its chosen options, what is wrong with its settings, and its card's sections.

| Field | Type | Always there |
|---|---|---|
| `beta` | true or false | no |
| `blocking` | true or false | no |
| `claims` | list of text | no |
| `enabled` | true or false | no |
| `id` | text | yes |
| `name` | text | no |
| `options` | list of [ShieldOption](records.md#shieldoption) | no |
| `page` | text | no |
| `problems` | list of text | no |
| `sections` | list of [ShieldSection](records.md#shieldsection) | no |
| `tagline` | text | no |

## SshAccessStatus

SSH access as Network Shield sees it. *enabled*: the helper reports SSH control in effect now; *sessions*: live sessions into this machine; *keys_waiting*: keys that can log in and are not approved. The Network Shield page's whole view: the stored and effective level and every level there is, the organisation that manages it, why the level would lock everyone out (``refused``, "" when it would not), the helper's control, the keys that can log in (``keys_complete`` False with ``keys_reason`` when they could not all be read), the fingerprints the person approved here (``own_approvals``), stored approvals not in force, the sessions now, recent events and the freeze.

| Field | Type | Always there |
|---|---|---|
| `approved` | list of [SshApproval](records.md#sshapproval) | no |
| `control` | [SshControl](records.md#sshcontrol) | no |
| `effective_level` | text | no |
| `enabled` | true or false | no |
| `freeze` | [FreezeStatus](records.md#freezestatus) or null | no |
| `keys` | list of [SshKey](records.md#sshkey) | no |
| `keys_complete` | true or false | no |
| `keys_read_at` | number or null | no |
| `keys_reason` | text | no |
| `keys_waiting` | whole number | no |
| `level` | text | no |
| `levels` | list of text | no |
| `logins` | list of [SshLogin](records.md#sshlogin) | no |
| `organisation` | [SshOrganisation](records.md#sshorganisation) or null | no |
| `own_approvals` | list of text | no |
| `recent` | list of [SshNote](records.md#sshnote) | no |
| `refused` | text | no |
| `sessions` | whole number | no |
| `unreadable` | list of [SshUnreadable](records.md#sshunreadable) | no |

## SshApproval

One approval in force: the SHA256 fingerprint it lets in, whether it is a ``key`` or a certificate ``authority``, the users it may log in as (none: any), its label, and who gave it (``origin``: ``local``, the person here, or ``organisation``, which the person can not remove). Never the key's public text.

| Field | Type | Always there |
|---|---|---|
| `fingerprint` | text | yes |
| `kind` | `key` \| `authority` | no |
| `label` | text | no |
| `origin` | `local` \| `organisation` | no |
| `users` | list of text | no |

## SshControl

Whether the system protection helper enforces SSH access here: ``supported`` on this system, its ``error`` ("" none), whether the setting is ``in_effect`` (None until the helper says), and ``fresh``: the helper reported lately.

| Field | Type | Always there |
|---|---|---|
| `error` | text | no |
| `fresh` | true or false | no |
| `in_effect` | true or false or null | no |
| `supported` | true or false | no |

## SshKey

One key that can log in to this machine: whose authorized-keys file it is in (``file``: that file's path, for the owner's screens), its comment and type, its SHA256 fingerprint, whether it is approved, and whether it is a certificate authority (approved by its public key). Never the key's public text.

| Field | Type | Always there |
|---|---|---|
| `approved` | true or false | no |
| `cert_authority` | true or false | no |
| `comment` | text | no |
| `file` | text | no |
| `fingerprint` | text | yes |
| `key_type` | text | no |
| `user` | text | yes |

## SshKeyApproval

Approve the key with this fingerprint for these users, with a label the person gives it (that waits for the person; "" lets the shield label it with the key's comment).

| Field | Type | Always there |
|---|---|---|
| `fingerprint` | text | yes |
| `label` | text | no |
| `users` | list of text | no |

## SshKeyChoice

One key, by its SHA256 fingerprint (an unapproval applies at once).

| Field | Type | Always there |
|---|---|---|
| `fingerprint` | text | yes |

## SshKeyRemoval

Remove this key from this user's authorized-keys file (the helper does it).

| Field | Type | Always there |
|---|---|---|
| `fingerprint` | text | yes |
| `user` | text | yes |

## SshKeyRemovalRequested

A removal was handed to the system protection helper (read SSH access again to see it gone).

| Field | Type | Always there |
|---|---|---|
| `requested` | true or false | no |

## SshLogin

One SSH session now: ``in`` to this machine or ``out`` from it, the remote address and port, this machine's port, the user, the program and its process (``pid``), when it started (unix seconds), how it logged in, the key it used (its SHA256 fingerprint, "" when none or not known), and whether that key is approved (None when it can not be told).

| Field | Type | Always there |
|---|---|---|
| `approved` | true or false or null | no |
| `direction` | text | no |
| `fingerprint` | text | no |
| `local_port` | whole number | no |
| `method` | text | no |
| `pid` | whole number | no |
| `program` | text | no |
| `remote_ip` | text | no |
| `remote_port` | whole number | no |
| `started` | number | no |
| `user` | text | no |

## SshNote

One recent SSH access event: when, what (one line), and its kind.

| Field | Type | Always there |
|---|---|---|
| `at` | number | yes |
| `kind` | text | no |
| `text` | text | no |

## SshOrganisation

The organisation that manages this machine's SSH access, the level it sets (None: it sets none), and whether it lets the person add approvals of their own (``local_entries_allowed``).

| Field | Type | Always there |
|---|---|---|
| `level` | text or null | no |
| `local_entries_allowed` | true or false | no |
| `name` | text | yes |

## SshSettingsChange

Set SSH access's ``level`` (lowering it waits for the person) and/or remove stored approvals that are not in force, by their ``text`` (at once).

| Field | Type | Always there |
|---|---|---|
| `level` | text or null | no |
| `remove_unreadable` | list of text | no |

## SshUnreadable

One stored approval that is not in force (it can not be read): how it is shown, why, and its stored ``text`` — what a removal names.

| Field | Type | Always there |
|---|---|---|
| `shown` | text | yes |
| `text` | text | no |
| `why` | text | no |

## StartupItem

Something that starts by itself (a launch agent or daemon, a login item, a profile, a kernel extension …): its kind and that in words, its id and label, the program it runs, how risky and why, who signed it, when it was added (None: not known), whether it is Blackbox's own, and whether it claims to be without being it.

| Field | Type | Always there |
|---|---|---|
| `added_at` | number or null | no |
| `claims_own` | true or false | no |
| `id` | text | no |
| `kind` | text | no |
| `kind_name` | text | no |
| `label` | text | no |
| `own` | true or false | no |
| `program` | text | no |
| `risk` | `critical` \| `high` \| `medium` \| `checking` \| `low` | no |
| `signature` | [ProgramSignature](records.md#programsignature) or null | no |
| `why` | text | no |

## SystemStatus

The machine now: CPU use (percent; per core, the load averages, logical and physical cores), memory use (percent, and in detail), its disks, the disks' read and write bytes per second, the network interfaces, how many processes run, the battery (None without one), and how long it has been up (seconds).

| Field | Type | Always there |
|---|---|---|
| `battery` | [Battery](records.md#battery) or null | no |
| `cpu_cores` | list of number | no |
| `cpu_load` | list of number | no |
| `cpu_logical` | whole number | no |
| `cpu_percent` | number | no |
| `cpu_physical` | whole number | no |
| `disk_read_rate` | whole number | no |
| `disk_write_rate` | whole number | no |
| `disks` | list of [DiskUse](records.md#diskuse) | no |
| `interfaces` | list of [NetworkInterface](records.md#networkinterface) | no |
| `memory` | [MemoryUse](records.md#memoryuse) | no |
| `memory_percent` | number | no |
| `processes` | whole number | no |
| `taken_at` | number | no |
| `uptime_seconds` | number | no |

## TamperGuardChange

Switch the tamper guard on (at once) or off (while it is on, that waits for the person).

| Field | Type | Always there |
|---|---|---|
| `on` | true or false | yes |

## TamperGuardState

Whether the tamper guard is on.

| Field | Type | Always there |
|---|---|---|
| `on` | true or false | no |

## TamperStatus

The tamper look: whether it was checked; with DNS Shield on, whether the system still asks Blackbox's resolver (``dns_ok``; None unchecked); the DNS servers in use, proxies set, VPNs up, the firewall's state, and whether the tamper guard is on (None unchecked).

| Field | Type | Always there |
|---|---|---|
| `checked` | true or false | no |
| `dns_ok` | true or false or null | no |
| `dns_servers` | list of text | no |
| `dns_shield` | true or false or null | no |
| `firewall` | text | no |
| `guard` | true or false or null | no |
| `proxy` | list of text | no |
| `vpn_count` | whole number | no |

## ThreatMatch

What the threat graph says about one value (a domain, an address, a package). ``checked`` names every check made ("npm package", "pypi package", "domain", …: a bare name is checked as a package in every ecosystem the graph holds, and as a domain too only when it could be one), ``matches`` every identifier that matched, and ``hint`` asks for ``ecosystem:name@version`` when the check was not that exact one ("" when it was).

| Field | Type | Always there |
|---|---|---|
| `category` | text or null | no |
| `checked` | list of text | no |
| `found` | true or false | no |
| `hint` | text | no |
| `matches` | list of text | no |
| `severity` | text or null | no |
| `tier` | text or null | no |
| `title` | text or null | no |
| `value` | text | yes |

## ThreatRule

One rule of the threat graph, by its ``identifier``: a ``verified`` rule, or a ``community`` one when only the community tier lists it. ``name`` and ``severity`` are the graph's; ``advisory_id`` an advisory it names. ``community`` is what the community tier says of the same identifier (None when it does not list it). ``category`` is the identifier's kind of rule (dependency, injection, escalation, fileaccess, skill, secret, ioc, other); ``kind`` what the graph calls the threat (malware, phishing, vulnerability, …). A package rule names its ``ecosystem``, ``package``, ``version`` and ``fixed_version``; an injection its ``owasp`` category; an escalation its ``tool`` and ``arg_shape``; a file access its ``tool`` and ``file_category``; an indicator its ``ioc_type`` and the feed it came from (``source_id``); a skill its ``skill``, ``skill_version`` and ``danger_shape``. ``references`` are advisories and links (text: a client checks a link before it opens one), ``sources`` the graph's sources, ``modified`` when the graph last changed the rule. A field the graph does not fill is "".

| Field | Type | Always there |
|---|---|---|
| `advisory_id` | text | no |
| `arg_shape` | text | no |
| `category` | text | no |
| `community` | [CommunityStanding](records.md#communitystanding) or null | no |
| `contributor` | text | no |
| `danger_shape` | text | no |
| `description` | text | no |
| `ecosystem` | text | no |
| `file_category` | text | no |
| `fixed_version` | text | no |
| `identifier` | text | yes |
| `ioc_type` | text | no |
| `kind` | text | no |
| `modified` | text | no |
| `name` | text | no |
| `owasp` | text | no |
| `package` | text | no |
| `references` | list of text | no |
| `severity` | text | no |
| `skill` | text | no |
| `skill_version` | text | no |
| `source_id` | text | no |
| `sources` | list of text | no |
| `tier` | `verified` \| `community` | no |
| `tool` | text | no |
| `version` | text | no |

## ThreatStatus

The local copy of the threat graph: how current it is and how many rules it holds. The owner also reads the verified-sync meter (null for anyone else: it says what this machine holds): assets the node downloaded (``downloaded_assets``, with ``downloaded_triples``), turned into rules (``compiled_assets``), the graph's size (``graph_assets``: None while the node has not said it), ``percent_downloaded``, the sync's step as a sentence (``phase_text``, "" when there is nothing to say) and where verified answers come from (``lookups``), each tier's progress (``sync_progress``) and ``community_version`` (it moves when the community tier changes: a page reloads its community view on it). A number nobody could read is None, never 0.

| Field | Type | Always there |
|---|---|---|
| `community_rules` | whole number | no |
| `community_version` | text or null | no |
| `compiled_assets` | whole number or null | no |
| `downloaded_assets` | whole number or null | no |
| `downloaded_triples` | whole number or null | no |
| `graph_assets` | whole number or null | no |
| `last_sync` | number or null | no |
| `lookups` | [LookupSource](records.md#lookupsource) or null | no |
| `percent_downloaded` | number or null | no |
| `phase_text` | text or null | no |
| `state` | `synced` \| `syncing` \| `behind` \| `unavailable` \| `unknown` | yes |
| `sync_progress` | [GraphSyncProgress](records.md#graphsyncprogress) or null | no |
| `verified_rules` | whole number | no |

## TierProgress

One tier's sync progress: how many rules it holds (``count``), its ``state`` (Blackbox's word, such as ``ready``, ``syncing``, ``empty``, ``unreachable``, ``not-subscribed``, ``paused``) and the ``label`` a page shows for it.

| Field | Type | Always there |
|---|---|---|
| `count` | whole number | no |
| `label` | text | no |
| `state` | text | no |

## Unfreeze

Lift this machine's freeze: ``local`` (the person's own yes), ``code`` with the organisation's ``release_code``, or ``organisation`` with its signed release (``signature_hex``, an ed25519 signature, and the ``command_id``, ``expires_at`` and ``machine_id`` it is bound to). Lifting a freeze in force waits for the person; the held approval never keeps the release code.

| Field | Type | Always there |
|---|---|---|
| `by` | `local` \| `code` \| `organisation` | no |
| `command_id` | text | no |
| `expires_at` | whole number | no |
| `machine_id` | text | no |
| `release_code` | text | no |
| `signature_hex` | text | no |

## UnreadRule

A stored row that can not be read now, so it is not in force; ``id`` takes it out (``list`` says which).

| Field | Type | Always there |
|---|---|---|
| `id` | text | yes |
| `list` | `permissions` \| `folders` \| `open_places` | yes |
| `text` | text | no |
| `why` | text | no |

## Verdict

Blackbox's judgement of one action. ``checked`` is False when the engine could not judge it (the client then applies its fail-open policy). True means Blackbox judged the call, not that the threat graph was asked, so do not read it as clean: while the graph does not answer, a listed address, file hash or wallet can pass without a finding, and a package gets a finding that says it was not checked. The owner's ``threats.status`` tells (``lookups.state`` is ``live`` when the last lookup was answered). A later version will make this meaning stricter. ``ask_id`` names the question put to the person.

| Field | Type | Always there |
|---|---|---|
| `ask_id` | text or null | no |
| `checked` | true or false | no |
| `decision` | `allow` \| `flag` \| `ask` \| `block` | yes |
| `doc_url` | text | no |
| `findings` | list of [Finding](records.md#finding) | no |
| `message` | text | no |
| `overridden` | true or false | no |
| `reason` | text | no |

## WatchSuggestion

A watch rule pre-filled from one stored finding (``watch``: a host or a package to watch before blocking): ``suggested`` False when the finding names neither, or is a watch rule's own finding; else its ``kind`` ("host" or "package"), the normalised ``value`` and a ``note`` naming the finding.

| Field | Type | Always there |
|---|---|---|
| `kind` | text | no |
| `note` | text | no |
| `suggested` | true or false | no |
| `value` | text | no |
