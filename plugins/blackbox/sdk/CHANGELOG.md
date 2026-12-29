# Blackbox engine SDK: changelog

Every change to the engine API contract (`openapi.json`) and to the clients (`python/`, `typescript/`), newest
first. Versioning:

- **The API** carries its major version in the path, `/api/v1`. Inside v1, changes are additive only: new
  routes, new optional fields, new event kinds a client ignores when it does not know them. A breaking change
  is `/api/v2`, and v1 stays for at least two engine minor releases.
- **The clients** use semantic versioning. Each release names the oldest engine it works with, and
  `connect()` checks it and says so in plain words.
- **Deprecation** is marked in the spec (`deprecated: true`), as a client warning that names the
  replacement, and here, at least one minor release before anything is removed.

Both packages are not yet published to PyPI or npm.

## 0.1.0 (unreleased)

Needs Blackbox 1.10.0 or newer (API v1): the version of the Blackbox tree it ships in, raised with it at
each release.

- **The Python client installs with macOS's own `pip3`.** It said "Successfully installed UNKNOWN-0.0.0" and `import blackbox`
  failed: Apple's older setuptools does not read a package's details in `pyproject.toml`. They are in `setup.cfg` now. If you
  have that empty package, remove it with `python3 -m pip uninstall UNKNOWN`.
- **`bb.shields.network.remote.get()` says what this system can list and end:** `listed_kinds` and `endable_kinds`, the
  kinds of remote session the helper lists here and those `end_session` can end. On Linux it ends none yet, so
  `end_session` is refused there (409) with the reason; it answered `requested: true` and nothing ended. Block the
  address instead (`remote.block`).
- **`bb.shields.network.remote.get()` says why a saved lock is not in force:** `lock_error` ("" when nothing failed).
  `lock_active` is now false when the helper stopped reporting; it kept the last answer.
- **`threats.lookup` refuses a value no check covers** (an email address, a package form it does not read, a stray
  character): 400 `invalid_request` on `value`, `InvalidRequest` in both clients, with the reason. It answered
  `found: false`. A graph that can not answer is still 503 `graph_unavailable`, an `EngineError`.
- **Breaking: the namespaces' layout for 1.10** (one subject per place, up to about 15 calls a place, every shield under
  `bb.shields`; both clients alike, the TypeScript names camel-cased). The v1 routes and operation ids do not change;
  no old name is kept. `plugins/blackbox/sdk/placement.json` holds every call's place and the operation it reaches.
  - `bb.agents.sessions`: `list` (was `agents.instances`), `get` (`agents.instance`), `actions` (`agents.actions`),
    `facets` (`agents.history_facets`), `graph` (`findings.local_graph`; its `sessions` is now `limit`), `export`
    (`settings.export_history`), `stop_for_restart` (`permissions.stop_for_restart`), `kept_prompt`, `kept_prompts`,
    `prompt_text` (from `agents`), `delete_prompt_text` (`settings.delete_prompt_text`). An agent's client has
    `list`, `get` and `actions`.
  - `bb.agents.auto_protection` (was `attach_coverage`).
  - `bb.permissions.asks`: `list` (was `permissions.requests`), `request`, `answer`, `held_back`.
  - `bb.shields.network`: `blocked` (was `blocks`); its parts `ssh` (`get`, `set` was `ssh_settings`, `approve`,
    `unapprove`, `remove` were `*_key`), `freeze` (`get`, `start` was `freeze_machine`, `lift` was `unfreeze`,
    `lift_signed` was `unfreeze_signed`), `remote` (`get`, `set` was `remote_settings`, `end_session`, `block` was
    `block_address`, `unblock`) and `posture` (`get`, `fix`, `refresh` were `posture_*`, `exposure`,
    `set_tamper_guard` was `tamper_guard`).
  - `bb.shields.files`: `list`, `add`, `remove` (were `protected`, `protect`, `unprotect`); its part `sandbox`
    (`get`, `open` was `open_in_sandbox`).
  - `findings.list`, `approvals.list` and `activity.list` (were `recent`, `waiting`, `recent`); `settings.set` and
    `shields.set_settings` (were `update`, `update_settings`).
  - An agent's client no longer has the owner-only `findings.occurrence` and `watch_suggestion`.
  - TypeScript: every optional argument is in the one options object (`agents.protect(id, { on })`,
    `protection.set({ stopped })`, `shields.network.freeze.lift({ releaseCode })`, …); `settings.set` takes camelCase
    options (`{ conversationText }`), not the wire record; `acceptOpenPlace` takes `{ path, row }` only.
- `FreezeStatus` says what a freeze does part by part: `agents_paused`, `network` (`in_effect`, `not_supported`,
  `waiting`, `unconfirmed`, `failed`, or empty when not frozen) and `detail` in plain words. `applied` on
  `freeze.start` and `freeze.lift` still means the change was not held for the person; read these for its effect.
- TypeScript: `proveListenerInTime(port, timeoutMs)` proves the listener without blocking the event loop, and answers
  `timed-out` when the lookup did not answer in time. `proveListener` is unchanged: a lookup over 2 seconds is
  `could-not-tell` there.
- On Linux the listener proof (`prove_listener` / `proveListener`) proves the dashboard by its listening sockets'
  kernel marks when its record carries them (`agent-hooks/dashboard.json`, `listeners`: inode and cookie). It is
  proven when every recorded socket is there with its cookie and this user's uid, and the host this program connects to
  (`host`, a new argument; by default the client's own 127.0.0.1) is a recorded address, or the loopback of a recorded
  every-address socket. A record whose sockets allow SO_REUSEPORT, or one without addresses, needs exactly the recorded
  sockets on the port, all this user's. The dashboard
  makes itself undumpable, so the proof by its process's descriptors could never name it, and the answer was
  "could-not-tell" for every real dashboard. Python reads the kernel's socket table itself. TypeScript asks the hook
  runner's own Linux lookup (`dashboard_lookup.py --marks <port>`), run as on macOS. A record without marks keeps the
  proof by process.
- Both clients load only this machine's OS code for the listener proof: an install copies only its own OS's
  files, and the clients imported Linux's and macOS's at load time, so `import blackbox` (and every Blackbox command
  that uses the bundled client) failed on an installed Linux, macOS or Windows copy. Python picks the module in
  `blackbox.platform.for_platform`; TypeScript loads it in `loadPlatformCode`, now exported. `connect()` awaits it,
  and a `proveListener` call before it is loaded answers "could-not-tell". It is never awaited at the module's top
  level, so a host can load the client with a synchronous require. A proof as an OS whose code the install does not
  hold is "could-not-tell" in both clients. `prove_listener`'s `root` is now optional (Linux's /proc when left out).
- `bb.shields.network.address(ip)` (both clients; `GET /api/v1/shields/network-shield/address`, owner only): what
  this machine knows of an address, the name DNS Shield saw it looked up as and when, in the shape the old
  `address?ip=` read gave.
- **Breaking:** `SandboxAgent.protection` (`bb.shields.files.sandbox()`) is the level its contract names, `sandboxed`,
  `shells` or `hooks`, where it carried the words ("sandboxed (kernel-enforced)", …). The words are now
  `protection_label`: show those, and branch on `protection`.
- **Breaking (v1 only):** `ProtectedItem.enforced` now says what its contract says, refused and not only flagged in Audit
  mode: True for the person's own items, False for the built-in ones. It was the other way round, a bool made from
  the built-in rows' words. Each row carries those words as `enforcement` ("Refused in Block mode, flagged in Audit
  mode", or "Refused in Audit and Block mode, …"): show them, rather than words of your own beside the bool. The old
  read (`/api/shields/file-shield/api/protected`) keeps its shape, for companion apps already installed.
- `AgentProcess` (`bb.agents.process(pid)`) says apart whether the process is running now (`exists`) and whether an
  agent's session owns its pid (`owned`). `found` keeps its meaning, either of the two, so a pid a session still
  names after its process ended no longer reads like a live one only through `found`.
- **Breaking:** `PublicList.refused` is now a string, the reason the list's newest download was not taken ("" when
  none), where it was a bool that the engine filled with the shield's text turned to `true`. Code that tested it as a
  bool still works for "refused or not", but a check of `refused is True` (Python) or `=== true` (TypeScript) is
  never true now: test it for being non-empty.
- `@agent.guard` (Python) checks a call with every argument the function runs with: a parameter left out is checked
  with its default (`def run(command="rm -rf ~")` called as `run()`), `**kwargs` arrive at the top level of the
  check's arguments, and a method's `self` (a classmethod's `cls`) is never sent. A keyword argument named like one
  of the function's own parameters (`run(command, /, **options)` called with `command=`, or `*args` beside `args=`)
  is refused with `Blocked` before any check and before the call, since it would stand over what really runs.
- `Change.wait` and the async `AsyncChange.wait` take `timeout` and `poll_every` by keyword only, as every optional
  namespace parameter now is.
- The Python client refuses an answer that is not the contract, as the TypeScript client does: a record, a
  nested record or a list item that is not an object, or one without a required field, raises `EngineError` (never a
  record of defaults such as `Approval(id="")`); a field the engine may leave out still takes its default. `check()`
  never raises for it: in both clients a half-formed verdict is the unchecked block (`reason="not_a_verdict"`).
- The Python client's namespace methods take every optional or boolean parameter by keyword only, after
  the required identifiers: `bb.agents.protect(agent_id, on=False)`, `bb.events.read(cursor="now")`,
  `bb.shields.network.freeze_machine(reason=..., auto_release_seconds=...)`. A call that passed one by position raises
  `TypeError`, so adding or reordering a parameter later never changes what an existing call means.
- Both clients send `ports` with `permissions.set` (the ports a local-ports permission opens) and can accept an
  open place by its unreadable stored `row` (`accept_open_place(row=...)`, `acceptOpenPlace({ row })`). The Python
  client's `settings.update` sends `auto_attach`, `record_prompt_text` and `history_days`. A read that waits (a
  long-poll: `agents.instances` and `notifications.feed` with a wait) now gets that wait on top of the client's own
  request timeout, as the event stream already did: callers no longer add it themselves.
- Both test engines (`FakeEngine`) serve every operation of the API. One without a behaviour of its own answers the
  spec's example until a test scripts it (`answer(operation, record)`, `example(operation)`); a change is recorded
  in `changes` and held with `hold_changes`. `NOT_SERVED` names, with its reason, each operation a test engine does
  not stand in for (answering an approval: use `approve(id)` / `deny(id)`).
- Every client error says whether the engine's answer carried the v1 error envelope (`enveloped`, Python and
  TypeScript; false when no engine answered). A program that falls back for an engine older than v1 keys on it: the
  1.9 engines refuse every `/api/v1` path with a bare 403, while a current engine's refusal is enveloped.
- `GET /api/v1/agents/map` (`agents.map` -> `AgentMap`): Python `bb.agents.map()`, TypeScript `bb.agents.map()` —
  "What Blackbox protects", per coding agent, as the dashboard's Docs page reads it: every agent's sources,
  profiles, scopes, launch modes, hook events and coverage rows (each OS, launch mode and layer, its status and the
  words the page shows), what is not covered, what is installed here and the newer-than-tested notice, the
  layers' and statuses' words, the engine's version and the prompt-text statement. Owner only.
- The history of sessions and their sub-agents in one list: `agents.instances` with `state=ended` takes
  `kind=all` — the ended sessions page by page as `kind=session` (the same cursor, filters and 200-a-page bound),
  each followed by its sub-agents as full records, oldest first, as the dashboard's history nests them.
- `GET /api/v1/agents/instances/{id}/kept-prompts?entries=<id>,<id>` (`agents.kept_prompts`, a page of
  `KeptPrompt`): Python `bb.agents.kept_prompts(id, entries)`, TypeScript `bb.agents.keptPrompts(id, entries)` —
  several kept prompts of one instance in one read, up to 500 entry ids (the old with-text timeline read's bound),
  each that holds kept text in the order asked; the one-entry read's rules (owner only, the conversation-text
  switch, recording on) and one audit row before any text.
- `GET /api/v1/agents/prompt-text` (`agents.prompt_text` -> `PromptTextState {recording, days, stored, since,
  statement}`): Python `bb.agents.prompt_text()`, TypeScript `bb.agents.promptText()` — whether the person's prompt
  text is kept, for how long, since when and how many timeline entries still hold some, as the dashboard's
  prompt-text read answers; never a prompt's text. Owner only.
- `AgentInstance` carries `pid` (its agent process, the owner's only: 0 for an agent reading its own instance),
  `root` (a program it started runs as root now), `events` (its hook events) and `waiting` (idle, permission or
  attention), as the dashboard's instance answer does; `root` and `waiting` stay false and "" once it ended.
- The agents screen's coverage list and hooks switch: `AgentCoverage` carries each coding agent's hook `config`
  file, its recent `sessions` (`AgentHookSession`: hashed id, first and last seen, events, tools, blocked, too
  late, folder, ended, sandboxed), its `trust_note` and whether File Shield's sandbox still starts it
  (`sandboxed`), as the dashboard's coverage answer does. `POST /api/v1/agents/coverage/{agent}/hooks`
  (`agents.set_hooks`, `{on}` -> `AgentHooksChanged`): Python `bb.agents.set_hooks(agent, on=)`, TypeScript
  `bb.agents.setHooks(agent, on)`; installing applies at once, removing waits for the person. Owner only.
- What installed add-ons serve on a shield, typed by the add-on: `shields.additions` (each addition's
  method, query names and its data's JSON Schema), `shields.addition` (a read; it only reads) and
  `shields.change_addition` (a `Change`, held when it may turn protection down). Python `bb.shields.additions(id)`,
  `bb.shields.addition(id, name, **params)`, `bb.shields.change_addition(id, name, body)`; TypeScript
  `additions(id)`, `addition(id, name, params)`, `changeAddition(id, name, body)`. Owner only; the read-only view
  reads only the additions the add-on reduced for it, with places emptied. New error code `addon_unavailable`
  (`EngineError`): the add-on failed, answered too much or too late.
- Both clients set a folder's sandbox access (`permissions.folders_set`): Python
  `bb.permissions.set_folder(path, access, agent=..., project=...)`, TypeScript
  `bb.permissions.setFolder(path, access, { agent, project })`. A `Change` like every permissions write: a new rule or
  a narrowing applies at once and answers the card; a widening is held for the person.
- `ShieldEvent.sandbox`: the owner's `shields.events` list, while sandbox mode is on, also holds the Playground's
  tests (the shield's report read from the sandbox's own logs), merged by time, each marked `sandbox: true` as the
  old page marks them; every real event is `false`. Owner only: no other reader gets a test event. The
  one-event read (`shields.event`) finds a test event by the id the list gave it, for the owner while sandbox
  mode is on, whole and marked; sandbox mode off, or any other reader, its id is 404.
- The sandbox permissions' last fields and write: `POST /api/v1/permissions/folders` (`permissions.folders_set`,
  a `FolderSet` {path, access none|read, agent, project}: a new rule or a narrowing applies at once, a widening
  waits for the person; answers the card); `PermissionChange.ports` (local-ports: the ports still reachable while
  it is blocked; one added is a loosening); `CataloguePermission.ports` (whether it takes ports),
  `PermissionCatalogue.hooks_only_note`, `RestartNeeded.pid`; and on `Ask` the owner's `name`, `cost`,
  `agent_name`, `project` and `text` ("" for an agent's own ask). Every one the owner's.
- Notifications for a companion app that shows them: `bb.notifications.feed(since=, limit=, wait=)` (the notices
  nobody has shown yet, each with its time as `at`), `lease(holder, seconds)` (this app shows them for up to 120 s; the
  plugin's own notifier is silent meanwhile; 0 gives it up), `mark_delivered(seq)` (the cursor only moves forward),
  each a `Change`: the first claim of a program other than the paired companion app, and a mark past notices nobody has
  shown, wait for the person,
  `notifier()`, `test()` and `allow()` — camel-cased in TypeScript (`markDelivered`, `feed({ wait })`), every
  one the owner's. `Settings.notifications` is the whole policy now (`watched`, `details`, `quiet_hours`,
  `per_minute`, `muted_agents`, `digest_minutes` added), and `SettingsChange.notifications` is a
  `NotificationPolicyChange` that names only the fields it changes; muting an agent waits for the person.
- Network Shield, for the companion app's screens: `FreezeStatus.auto_release_at` (when a freeze lifts by itself),
  `RemoteAccess.lock_active` (the remote lock in force now, as the helper measured it), and the automatic block's
  rules in `remote_settings` / `remoteSettings` (`failures`, `window_minutes`, `block_minutes`; a looser rule waits
  for the person). SSH access: the approvals in force (`SshAccessStatus.approved`: `SshApproval` fingerprint, kind,
  users, label, origin), when the keys were read (`keys_read_at`), `SshOrganisation.local_entries_allowed`,
  `SshKey.file`, each session's `remote_port`, `local_port`, `pid`, `started` and `fingerprint`, and a label when
  approving a key (`approve_key(..., label=)` / `approveKey(..., label)`). Remote access: the live `sessions`
  (`RemoteSession`: who, how, the key, the ports, since when, the processes in them), `recent` alerts, the
  per-minute `failed_timeline`, the remote `services` (`RemoteService`: id, label, on), the remote-control `apps`
  and `tunnels` (`RemoteTool`); and two owner changes that apply at once: `end_session(id)` / `endSession(id)` and
  `block_address(ip, minutes)` / `blockAddress(ip, minutes)`. The machine and its traffic: `SystemStatus` gains the
  CPU per core, load and core counts, `memory` (`MemoryUse`, swap included), each disk's sizes, the disks' read and
  write rates, `interfaces` (`NetworkInterface`), the process count and `battery` (`Battery`, null without one);
  `AppTraffic` gains `pid`, `blackbox`, bytes and rates; `AppConnection` gains `protocol`, bytes and rates,
  `dropped` and `cut`; `NetworkTraffic.threats`. The page's top: `overview()` (`NetworkOverview`: the protections in
  force, `blocking`, `helper`, `addons`, `enforcer` as `EnforcerStatus`, `graph` as `GraphState`, `top_blocked` and
  `alerts`) and `blocks(limit)` (the latest refused names, `BlockedName`). Exposure: `exposure()` (`ExposureView`:
  `ExposedListener` and `StartupItem` rows with their risk, why and `ProgramSignature`, and `TamperStatus`). Posture:
  `posture()` (`PostureView`: score, `PostureCheck` rows, fixes wanted and applied), `posture_fix(fix, apply)` /
  `postureFix` (undoing a wanted fix waits for the person), `posture_refresh()` / `postureRefresh`, and
  `tamper_guard(on)` / `tamperGuard` (off waits for the person).
- The history export (owner only): `GET /api/v1/settings/history/export` (`settings.export_history`;
  `bb.settings.export_history(limit=, cursor=)` / `bb.settings.exportHistory({ limit, cursor })`) answers a page of
  `ExportedInstance` (at most 10, oldest first, with its `total`): each `instance` (an `AgentInstance`) and its
  `actions` (`AgentAction`, at most 500), as the dashboard's export holds them. It never carries a prompt's text: a
  kept prompt is read by its entry's `entry_id` with `agents.kept_prompt`, behind the person's switch.
- Deleting the kept prompt text (owner only): `POST /api/v1/settings/prompt-text/delete`
  (`settings.delete_prompt_text`; `bb.settings.delete_prompt_text()` / `deletePromptText()`) deletes every kept
  prompt text at once, answering a `PromptTextDeleted` with only `deleted` (how many entries lost their text); the
  state after is read with `agents.prompt_text`. It can not be undone; the timeline entries, the findings and the
  audit trail stay, and the delete writes one audit row there (how many entries, by whom, when; never any text).
- Whether community sharing is on, read only: `Settings.sharing_on` (the switch AND the person's consent in force,
  as the dashboard's Settings toggle reads it; null when the engine could not tell). Sharing is turned on or off only
  by the person: a `settings.update` naming `report`, `sharing`, `sharing_on`, `sharing_consent` or
  `consent` is refused (`invalid_request`, `param` the field) and changes nothing.
- The lookups and community sharing's own options in the settings (owner only): `Settings.discover`,
  `Settings.osv_lookup`, `Settings.community_sandbox` and `Settings.report_min_severity`, each also in
  `settings.update`. Switching `discover` or `osv_lookup` off waits for the person, and so does raising
  `report_min_severity` (it is also the floor built-in heuristic findings are flagged from, so a higher one flags
  less); lowering it applies at once, and sandbox mode applies at once either way (sharing itself stays the person's).
- The protected file paths in the settings (owner only): `Settings.protected_paths` and
  `Settings.default_protected_paths` (what a reset restores; read only). `settings.update` takes `protected_paths`, the
  WHOLE list (at most 100), which replaces the saved one: a list that only adds applies at once, one that drops any
  entry (an empty list included) waits for the person. `bb.settings.update(protected_paths=[...])` in Python.
- The detection categories in the settings (owner only): `Settings.categories` (each a `CategorySetting`: `key`,
  `enabled`, `min_severity`) and `Settings.category_labels` (each category's name on the screen, by key);
  `settings.update` takes `categories` (each a `CategoryChange`: `key` and the fields to change). Turning a category
  off, or raising the severity it flags from, waits for the person; a category there is none of is refused naming
  the field (`categories[0].key`). `bb.settings.update(categories=[...])` in Python; the TypeScript `update` takes it
  as it takes every field.
- `Finding.tool_call_id`: the one tool call a finding was met in ("" when its row names none), the same id
  an `ActivityEntry` names, so a finding can be tied to the entry of the call that set it off.
- An engine that is still starting says so: `engine_starting` (503, retryable, with a `Retry-After`), raised by
  both clients as `EngineStarting`, a kind of `EngineUnavailable`. The engine answers it while its saved settings
  are still being read (`settings.get`, `settings.update`) and when a health check asks for a signed proof before
  the engine has taken its port (for at most a minute after the start); `engine_unavailable` now means only that
  the engine could not do what was asked — a config file that can not be read or parsed, or a port never taken,
  answers it with the problem named.
- The overview (owner only): `GET /api/v1/overview` (`overview.get`; `bb.overview.get()` in both clients) answers an
  `Overview`: `today_checked` (the agent actions checked in the last 24 hours, counted exactly from the activity
  trail), `enforcer` (an `OverviewEnforcer`: `running` only while Network Shield's helper reports now, and its
  `blocked_total` and `firewall_dropped`), `items` (each an `OverviewHealthItem` with `message`, `what_to_do`, `red`
  and `kind`: the health items `blackbox status` prints) and `ruleset_age` (seconds since the threat ruleset was last
  synced; null when it never was).
- The activity trail (owner only): `GET /api/v1/activity` (`activity.recent`; `bb.activity.recent(limit=, cursor=)` /
  `bb.activity.recent({ limit, cursor })`) answers a page of `ActivityEntry`, newest first, with its `total`: `at`,
  `event`, `agent`, `tool`, `tool_call_id`, `decision`, `finding_count` and `findings` (each an `ActivityFinding`
  with its `title`). It reads the same trail as the dashboard's own activity list; texts are redacted on the way
  out, and an entry never holds a prompt, a tool's input or output, a command or a file's contents.
- Jobs say how they are going and can be waited for: `Job.progress` (0 to 1, null when it can not tell) and
  `Job.message`; the engine's threats sync and agent rescan report what they are doing. `bb.jobs.wait(id,
  timeout=, poll_every=, max_poll=, on_progress=)` / `bb.jobs.wait(id, { timeoutMs, pollMs, maxPollMs, onProgress })`
  follows a job with a backoff (doubled up to 5 s), returns it done, raises its typed error when it failed, and returns
  it still running when the time passes; `bb.jobs.watch(...)` yields each new state (an async iterator in
  TypeScript, and from Python's `connect_async()`, each step off the event loop). Both test engines serve scripted jobs (`script_job` / `scriptJob`).
- Idempotency keys on changes: every change (every POST but a check) carries an `Idempotency-Key`, the one set by
  `with bb.idempotency_key(key):` / `bb.withIdempotencyKey(run, key)` or a fresh one. The engine answers a change
  sent again with its key with its FIRST outcome (`Idempotent-Replayed: true`, `Change.replayed`), applying it once.
  It refuses the key with another change (new code `idempotency_key_reused`, `IdempotencyKeyReused`, a kind of
  `InvalidRequest`), and keeps answers 10 minutes in memory: never a held 428, a 429 or a 5xx. An error from a change
  names its key (`idempotency_key` / `idempotencyKey`). Changes are still never retried for you. The spec declares the
  optional header on every change route. Both test engines keep keys the same way.
- Every request names its client: `Blackbox-Client: python/<version>` (`ts/<version>`) and a matching `User-Agent`,
  the connection proof's request included. The engine reads only that exact form and writes it into its audit of a
  conversation read and of an owner key used from an agent's process. The version is in `blackbox.transport` /
  `src/version.ts` (`VERSION`, still exported where it was).
- Reads wait as the engine asks: a retried read waits exactly the engine's `Retry-After`, and one that would wait
  past the new `retry_budget` / `retryBudgetMs` option (10 s) raises at once, with the wait in the error's
  `retry_after` / `retryAfter`. Without a named wait, each pause is a random wait up to the doubled backoff, capped
  at 4 s (full jitter). A `Retry-After` is read strictly: ASCII seconds up to a day, or an HTTP date; anything
  else is ignored, never an error. Both test engines' `fail_next` / `failNext` can send a `Retry-After`.
- The async client's held change is awaited: a change answered by `connect_async()`'s client is an `AsyncChange`
  (`applied`, `value`, `approval` as a `Change`'s), and `await change.wait()` asks in a worker thread and pauses on
  the event loop, so the loop runs on while the person decides. The synchronous `Change.wait()` is unchanged.
- The async client is typed: `blackbox/aio.pyi`, generated from the synchronous client
  (`build_async_stub.py`, checked by a test), types every awaitable with its real answer, each namespace as its own
  class (`AsyncFindings`, `AsyncShields` …), and `connect_async`'s overloads as `connect`'s:
  `as_agent=True` gives an `AsyncAgentClient` (also importable at runtime), the rest an `AsyncClient`.
- The listener proof in Python too: `blackbox.prove_listener(port, home=None)` answers as the TypeScript
  `proveListener` ("proven", "not-ours", "could-not-tell", "unchecked"), from `/proc` on Linux and the hook runner's
  lookup on macOS. Both clients now answer "could-not-tell" on a Mac whose home has no lookup installed, never
  "unchecked" (which callers took as no reason to refuse); "unchecked" is only an OS with no lookup at all. Both
  test engines record their own pid and start time, as a real engine does.

- The agents screen's instances and coverage (A3): `bb.agents.instances()` — the sessions running now, each followed
  by its sub-agents, or `state="ended"` for the history, newest first —, `bb.agents.instance(id)` and
  `bb.agents.coverage()` (owner only: each coding agent kind and whether Blackbox's hooks are in it). New records
  `AgentInstance` and `AgentCoverage`; neither carries a prompt's text, a process id, a full path or a sandbox
  profile. An agent's own client reads its own session the same way (`bb.agents.instances()`, `instance(id)`,
  `actions(id)`): Blackbox answers it only about its own instance and the sub-agents it started. Both test engines serve them.
- The agents screen's details: `bb.agents.instances()` takes the history's filters (`agent`, `project`, `since`,
  `until`, `outcome`) and, for the live view, `wait` with the page's `next_cursor` (a long-poll, at most 25 s);
  `bb.agents.actions(id)` is an instance's timeline (never a prompt's text), `bb.agents.profiles()` every agent home and
  what keeps the hooks from running there, `bb.agents.process(pid)` whose session a process is, its signer and its
  sandbox (the last two owner only). New records `AgentAction`, `AgentProfile` / `AgentProblem`, `AgentProcess`.

- Imported as `blackbox`: `import blackbox; bb = blackbox.connect()` in Python,
  `import * as blackbox from "@umanitek/blackbox"` in TypeScript. Install names `agent-blackbox` (PyPI) and
  `@umanitek/blackbox` (npm).

- `connect()` is the one connection rule. It finds the engine's home and, for every owner request, proves the
  connection with a signed challenge before anything secret goes on it; what goes is a bearer derived from the
  owner key, never the key itself. It talks to 127.0.0.1 only, and gives an owner `Client` or an `AgentClient` that holds no
  secret. It never raises because no engine is running: the client reports `running`, and its next call
  connects.
- Namespaces: `check`, `findings`, `settings`, `permissions` (with an agent's own asks), `approvals`
  (waiting, get), `agents`, `shields` (read only, with Network Shield's SSH and freeze views), `threats`,
  `jobs`. A change returns a `Change`, applied or held for the person, with `wait()`.
- `check()` follows the fail-open policy: an engine that is not there allows (or blocks, by choice); an
  engine that was reached and gave no verdict blocks — late, an error, a half-formed answer, or a connection
  that ended without one (`EngineConnectionLost`). It is cooperative, not a boundary.
- `bb.agent(name)`: checks labelled `custom:<name>` and a `guard` for plain and async calls.
- Typed client options (timeout, read retries, backoff, `on_unavailable`). Reads are retried, changes and
  checks never.
- Typed records generated from the engine (Python `models`, TypeScript `models.ts`) and the committed
  OpenAPI spec.
- One error hierarchy with stable codes, `doc_url` and `request_id`.
- A test engine in each language (`blackbox.testing.FakeEngine`, `@umanitek/blackbox/testing`),
  held to one conformance suite with both clients.
- `bb.events`: `read`, `stream` (iterable, resumable by `cursor`, `async for` in Python) and `on(kind, handler)`.
  A trimmed or reset log gives one `gap` event first, never a silent loss. Blackbox and both test engines
  serve `/api/v1/events`.
- Python `AsyncClient`. Packages: `sdk/python/setup.cfg` and the built `sdk/typescript/dist/`.
