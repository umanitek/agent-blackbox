# Changelog

Every change to Agent Blackbox that a user or operator would notice, newest first.

The format follows [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/), and the
version numbers follow [Semantic Versioning 2.0.0](https://semver.org/):

- **MAJOR** — something a user, an operator or another Blackbox node must change to keep working.
- **MINOR** — new behaviour that works with everything the previous version did.
- **PATCH** — fixes only.

What counts as Blackbox's public surface (a change to any of these that is not backward
compatible is a MAJOR release):

- the `blackbox:` keys in Hermes's `config.yaml` and the `BLACKBOX_*` environment variables;
- the `blackbox` / `hermes blackbox` commands and their options;
- what audit mode records and what block mode refuses;
- the local dashboard's address (127.0.0.1:9700) and its pages;
- the threat identifiers, report statements and graph vocabulary other Blackbox nodes read and
  write — a node on this version must still understand nodes on the previous MINOR version.

## How a release is made

1. While building: every change a user would notice adds a line under **Unreleased** in the same
   pull request, in plain words — what changed for the user, not how the code changed.
2. To release: move the Unreleased lines under a new version heading with today's date, set the
   same version in `plugin.yaml` (`version:`) and `kernel/constants.py` (`__version__`), and merge
   that pull request into umanitek/agent-blackbox `main`.
3. Tag the merge commit `blackbox-vX.Y.Z` (the `blackbox-` prefix keeps clear of Hermes's own
   `vX.Y.Z` tags in this repository) and publish a GitHub release with this version's section.
4. Update the Hermes plugin catalog: a pull request to NousResearch/hermes-agent changing
   `plugin-catalog/blackbox.yaml` — `sha` and `docs_url` to the merge commit, `version` to the
   new version. Users get the release through `hermes plugins update blackbox` once it merges.

A released section is never edited afterwards; a correction is a new release.
`tests/plugins/test_blackbox_versioning.py` checks the version, this file's order and dates, and
that the two version fields agree.

## [Unreleased]

## [1.10.0] - 2026-12-29

A feature release. Blackbox becomes an engine other programs can build on: a versioned local API
(`/api/v1`) with official Python and TypeScript clients, and the dashboard's own screens now run on
it. Anything that turns protection down still waits for you, now also when a program asks for it. The
conversation text Blackbox keeps around a finding is off to every reader by default, and every read
of it is written to the audit trail first. Agents can no longer read Blackbox's own records. On a new
macOS or Linux install, Set up in the dashboard can now finish by itself through your system's
password window. It comes with a new system protection helper, 0.3.0.

**Before you upgrade (macOS):** Blackbox now trusts a companion app only if it was built with macOS's
hardened runtime. If you use one, update it to its latest version. An older copy is told "Update the
companion app", and until you update it and pair it again, changes that turn protection down are
confirmed with your system password instead.

### Added

- **Engine SDK for Python and TypeScript.** A program can work with the local Blackbox engine through
  an official client: ask whether an action is safe before running it, read findings and agents, and
  manage protection. Python is `import blackbox` (standard library only, typed, with an async client
  `connect_async()`); TypeScript is `@umanitek/blackbox` (Node 20+, with a browser-safe
  `@umanitek/blackbox/core`). Both work the same way and are documented under `docs/sdk/`, with a
  quickstart, a page per area, a help page for every error code and two example apps in each
  language. A guide for clients in other languages explains how they prove they are talking to the
  real engine, with test vectors. The clients need Blackbox 1.10.0 or newer.
- **One-call connect.** `connect()` finds Blackbox by itself (the home you pass, then `BLACKBOX_HOME`,
  then port 9700), also under a named Hermes profile. Your own program gets a full client; without an
  owner key it can use, its owner-only calls say why they are not allowed. Code an agent runs
  (`as_agent=True`) gets a client that holds no secret and can read its own session. If Blackbox is
  not running yet, the client says why and connects on its next call; an engine too old for the
  client is refused with a plain message.
- **Ask before acting.** `check(tool, args)` returns the same verdict a protected agent gets. When
  Blackbox is not there or still starting, the default is to allow (or to block, with
  `on_unavailable="block"`); when Blackbox was reached but gave no proper answer, the action is
  blocked. `agent(name)` labels the checks as your own agent and adds a `guard` for plain and async
  calls, which checks every argument the call really runs with. `check()` is cooperative: it is not a
  security boundary, and the docs say so.
- **A versioned local API, `/api/v1`.** The dashboard's address, 127.0.0.1:9700, also serves the
  engine's API, with a published OpenAPI description. It covers health, checks, findings (each
  occurrence, its conversation, the Local graph, watch-rule suggestions), the activity trail and
  Overview, live events, held changes, permissions and folder access, agents (instances, history,
  timelines, processes, coverage, protect and forget), every shield's state and settings (File Shield,
  Network Shield and its parts, including what this machine knows of one address), the threat graph
  (status, lookup, browse, rules, sync), jobs, notifications, companion-app pairing and settings. Each
  call is judged by who is asking: any local program may ask for health, the threat-graph status and
  a check of one action; an agent gets only its own records; the rest is for your own programs.
  Within v1 changes only add; a breaking change would be `/api/v2`.
- **Changes that turn protection down wait for you, through the API too.** Switching to audit, turning
  a detection category off or raising its floor, dropping a protected path, muting an agent,
  loosening a folder, turning a lookup off or stopping Blackbox all come back held until you answer;
  a change that tightens protection applies at once. No program can approve its own change, and
  community sharing can not be switched through the API at all.
- **Dependable answers for programs.** Every answer has a fixed shape and every error a stable code,
  a message and a link to a help page Blackbox serves offline; an unexpected error, a body that is too
  large or a bad page cursor is answered in that same shape. Reads retry with a growing pause and
  honour how long Blackbox asks them to wait; changes and checks are never sent twice, and a change
  sent again with the same key is applied only once. Lists page by themselves. While the engine is
  starting it answers "starting, ask again"; if `config.yaml` can not be read it says so in plain
  words without quoting the file.
- **Jobs and live events.** Long tasks (a threat sync, an agent rescan) report their progress and can
  be waited on. A new ordered event stream (for example "a finding was recorded") can be read,
  followed or resumed from where a program stopped; if events were missed it says so with a "gap"
  event first. Every ask and held change ends with an event saying how it closed (answered,
  approved, denied, dropped or expired). The newest 5,000 events are kept in a file only you can read.
- **Look up one value in the threat graph.** The engine and the new `blackbox lookup <value>` command
  say what the threat graph holds for one exact value: a domain, an address, a URL, a hash, a wallet
  or a package (`ecosystem:name@version`). A bare name is looked up as a package in every ecosystem
  and, when it could be one, as a domain. The answer is listed, not listed or "could not tell" (the
  command exits 1, 0 or 3), and it says what was checked, what matched and how to ask exactly. A lookup
  that could not finish is never called clean, and there is no partial-text search.
- **Set up finishes in your system's password window.** On a new macOS or Linux install, Set up in
  the dashboard no longer stops at the system protection helper: it first names the helper's version
  and checksum, then opens your system's own password window to install it. Blackbox never sees the
  password, the window is refused when an agent is behind it, and every Set up writes an audit row.
  If it can not finish, you are told to run `hermes blackbox setup` in a terminal. On Linux the
  window names Blackbox and what it is setting up, and a confirmation shows Blackbox's own message
  instead of the system's generic "run /bin/true".
- **Your own scripts as agents.** Your scripts can check actions under a `custom:<name>` agent name.
  The name is bound to the program and script that first used it; another program using it is
  refused and recorded as a HIGH finding, and code run from the command line (`python -c`,
  `node -e`) never takes a bound name. The new `blackbox forget-agent <name>` releases a name so it
  binds again on its next use; it waits for your yes in your own terminal.
- **The engine in `blackbox status`.** `status` opens with the running engine: whether it runs (and
  how to start it), its version and health, whether protection is stopped (and that `blackbox start`
  turns it back on), and how many changes wait for `blackbox approve`. The installation checks below
  it still work when the engine is down.
- **You see when an agent is waiting for you.** While an AI agent waits for your answer, the
  dashboard's main page shows a banner and Blackbox sends a notification. Its text is Blackbox's own
  words, never what the agent claims. The Security page's asks card says when it could not read the
  agents' questions, instead of showing nothing.
- **Notifications for companion apps.** A companion app can take over showing Blackbox's
  notifications once you confirm it (the companion app you paired is not asked again); until then
  Blackbox keeps showing them. The notification settings can be read and changed one field at a time.
- **Kept prompt text, from your own programs.** Your programs can see whether prompt text is being
  kept, since when and how many entries still hold some, read kept prompts, and delete all of it at
  once. The history export never includes prompt text unless your conversation-text setting allows it.
- **Add-ons on the API.** What an installed add-on brings to a shield appears on the API as its own
  reads and changes, for the machine's owner only; a change that could turn protection down waits
  for you, as on the shield's own settings.
- **A test engine for developers.** `blackbox.testing.FakeEngine` and `@umanitek/blackbox/testing`
  start a stand-in engine for your tests with the same permission rules as the real one; it answers
  every public operation, can hold changes, fail on request and script jobs. Only you answer a held
  change, so tests use `approve(id)` and `deny(id)` instead.
- **Shield events by id.** Each shield event has an id that stays the same as the list grows or is
  trimmed, and a File Shield event inside a protected folder also names the exact path reached.

### Changed

- **The dashboard runs on the new API.** The findings table and dialog, the shield cards and events
  window, the Agents screens and Connected agents strip, the coverage bar, the File Shield and Network
  Shield pages and the permissions card all read and change through the engine's API. They look and
  behave as before; a refused change now shows the engine's own reason.
- **Conversation text is off by default.** A new setting in Settings decides who may read the
  conversation Blackbox keeps around a finding (your messages, the agent's replies, a tool call's
  input and output), a shield event in full, and prompts you chose to keep: `off` (the default,
  nobody), "This dashboard only", or "Any program with Blackbox's owner key" (for 24 hours, then it
  goes back by itself). Turning it up waits for you; turning it down applies at once; the last 20
  choices are kept. With the default, the finding dialog says the text is off, and the audit trail,
  the Local graph tab, the Playground and the older dashboard routes (instance details, the history
  export, a shield event's asked text) show findings without it and tool calls without their input
  and output.
- **Agents see less.** An agent now sees only the findings, events and asks of its own session, never
  a rule's id or which detector caught something, and none of your words for a finding met in your
  prompt. Process ids, working folders and config homes go only to your own programs.
- **An agent's request is shown in Blackbox's words.** A permission request an agent writes shows
  Blackbox's own sentence and the project first, then the agent's text marked as its own words that
  Blackbox did not check. Limits on asks count across all of an agent's sessions.
- **Protected items and sandboxed agents say how they are protected.** Each protected item says how
  it is enforced — your own items refused in every mode while File Shield is on (and "Not protected
  while File Shield is off" when it is off), the ones protected by default refused in Block mode and
  flagged in Audit — and a sandboxed agent shows its protection level in words. An agent Blackbox can
  not name is called "An AI agent" everywhere.
- **Raising the reporting floor asks first.** Raising `report_min_severity` now waits for your yes
  ("Flag heuristic findings only at <severity> and above"), because it also stops lower heuristic
  findings being flagged. Lowering it applies at once.
- **Shield settings save one at a time.** Each shield's changed settings are saved on their own, each
  asking you first when it turns protection down. If only part of a save goes through, Settings says
  which parts saved and which did not, and keeps what you typed.
- **The commands go through the running engine.** `blackbox sync`, `stop`, `start`, `approve` and
  `accept-listing` ask the running engine, also under a named Hermes profile. `sync` runs as one job
  at a time (shown on the dashboard as that job) and ends with "done", "failed" or "still running"
  and a matching exit code; with no engine it syncs by itself as before. A held stop or
  accept-listing asks you in your own terminal. An older running engine no longer makes these
  commands fail. The plugin uses its own copy of the client and never changes what `import blackbox`
  means in your programs.
- **`blackbox status` says what it could not read.** While the engine starts it says to ask again in
  a moment; it takes the findings count from the engine or says "could not tell" instead of 0; and
  inside an agent's sandbox, where the rule map is closed, it shows the engine's rule counts instead
  of an empty ruleset. A check made where the rule map could not be read says it was judged without
  the threat graph.
- **Blackbox's assistant asks the engine.** It looks values up with `blackbox lookup` and reads
  findings from what the dashboard gives it, since Blackbox's logs and rule map are now closed to
  agents. It goes on only from a chat session the dashboard started.
- **Shell startup changes read more carefully.** When an agent edits `~/.zshrc`, `~/.bashrc` or
  another startup file, the record lists the suspicious lines first. Newly flagged: a stand-in for
  `sudo`, `ssh`, `git` and other trusted commands (a global or quoted alias, `function sudo {`),
  `exec bash <(curl …)`, a download saved to a file a later line runs or sources, and a line written
  after a `\n` inside `printf`. Ordinary installer lines stay quiet.
- **"Protect every agent" tries them all.** One agent that fails no longer stops the rest; it says
  whether the setting was saved, how many agents it protected, and which failed and why.
- **New code runs sooner after an upgrade.** Blackbox's services pick up newly installed code within
  about ten seconds, at most three times an hour each.
- **Simpler finding dialog.** The dialog no longer shows its community "Proof" section, sharing status,
  this machine's signing key or community-only details; the graph tab's community view keeps them.
  The Connected agents tooltip shows only an agent's folder, not the node's wallet address.
- **Playground tests stay out of the findings table.** In sandbox mode, Playground test findings no
  longer appear in the findings table, its counts or its notifications; the Local graph tab still
  shows them.
- **"Protect every agent" covers coding agents at once.** `blackbox attach --all`, or a yes to
  `blackbox attach` in a terminal, now protects the coding agents it finds (Claude Code, Codex, Cursor
  and others) straight away, one you switched off included. Before, they waited for the dashboard's
  next sweep, and without a dashboard they stayed unprotected. It never re-trusts an agent whose
  program changed; that stays with Protect in the dashboard. An installer's own run uses the new
  `--leave-switched-off` option, so an upgrade leaves an agent you switched off alone.
- **An install says what it left unprotected.** The installer's last lines and `blackbox status` name
  each coding agent found that Blackbox does not protect yet, with the one command that protects them.
  `blackbox status --unprotected` prints only that, and an agent whose hooks are in place but do not
  run yet (Codex until you trust them) with its next step.

### Fixed

- **Uninstall knows a Hermes you installed yourself.** It asked whether to remove Hermes as if Blackbox had set it
  up, and after a yes the plugin stayed in it, so Blackbox came back at the next start. It now asks only about a
  Hermes its installer set up, says that your notes, skills, sessions and settings go with it, and always takes the
  plugin out of a Hermes that stays. With `--remove-host` it lists what goes before anything changes.
  On an install that began with 1.5.0 or older, Blackbox no longer comes back at the next Hermes start.
- **An empty settings file no longer means "nothing is protected".** While another program rewrote Hermes's `config.yaml`,
  or after a mistake left it empty, Blackbox judged with its defaults: Audit, and none of your protected files. It now keeps to
  the settings it read last, and refuses an action when it has none to keep to.
- **A Hermes session that lost Blackbox during an upgrade is named.** A Hermes you opened while an upgrade was replacing
  Blackbox's files could start without it and stay unprotected, while `blackbox status` said there was nothing to do. The
  dashboard and `blackbox status` now name it until you close it, and a finding tells you once (macOS and Linux). When
  Blackbox cannot tell which one it is, it says for up to a day that a Hermes may still run without it. On Windows, where
  Blackbox reads no list of running programs, only the finding tells you. The installer's last lines tell you to close and
  start again every agent you opened during the upgrade, Hermes too.
- Upgrading from 1.5.0 or older on macOS and Linux: the old dashboard is stopped while its files are replaced, so an agent
  started during the upgrade no longer misses Blackbox.
- **An agent you switched off stays off when you upgrade.** With "protect every agent" on, the installer switched protection
  back on for Hermes profiles and OpenClaw workspaces you had switched off, and forgot that you had. Now only you switch them
  on again: on the dashboard, or with `blackbox attach`. That holds for a Hermes you switched off in 1.9.2 or older, too.
- **An upgrade never loses your settings.** The installer rewrote Hermes's settings file in place, so it was empty for a moment;
  a running dashboard could read that as "Blackbox was taken out" and write a new file, losing your mode, protected folders,
  rules and Hermes's own settings. The installer now swaps the finished file in, also when it rolls back. Blackbox never writes
  over a settings file that is empty, half written or changed since it read it, whether Hermes's, OpenClaw's, a coding agent's
  or your shell's, and keeps the file's permissions and a link to it. Setup keeps the comments in Hermes's settings, and an
  upgrade keeps what you set for Blackbox in OpenClaw itself.
- A failed update never loses what was there. From the oldest layout, a failed install removed the threat-graph node's folder
  with its keys; it now moves back. The plugin folder is swapped in again when a running hook gets in between, and goes
  back whole when that never works. When a file can not be restored, its saved copy is kept and named.
- The installer stops when the node's `config.json` is empty or damaged, and leaves the file as it is. It used to write
  default settings over it.
- The installer also stops when Hermes's `config.yaml` is empty or damaged, and leaves the file as it is. One that stayed empty
  used to get default settings.
- A setting you save while the installer runs is kept. The installer wrote back what it had read, so a Block saved meanwhile
  could go back to Audit. It now looks again right before it writes, and stops when the file keeps changing.
- **The threat graph's store no longer fills the disk with its own log.** The log grew until the DKG node was restarted, by up to
  2.3 GB an hour on our test machines. The installer now has the node clear it at 2 GB, at most once an hour. The threat graph
  can not be asked while that runs; a gap that ends within three minutes is recorded, without a notification, unless the next one comes within 45 minutes. A limit you set yourself (`store.options.walRestartThresholdBytes` in the node's
  `config.json`) stays. This is for the Oxigraph store; an existing install gets it with its next upgrade.
- For a package: when the threat graph's store stops in the middle of an answer, Blackbox now says that it could not check, as
  it does when the store does not answer at all.
- An install that was killed no longer blocks the next one when another program has since been given its process number.
- An install that fails no longer takes back a setting you saved while it ran, such as switching Block on: your file stays, and the one from before is kept and named.
- Installing or upgrading when Hermes's `config.yaml` was deleted, or made anew without Blackbox, puts your Blackbox settings back first; before, the defaults took their place.
- An upgrade keeps your "no" to protecting new agents automatically. Only a "yes" was remembered: the installer asked again, and
  30 seconds without an answer turned it on. A "no" is now saved, and an upgrade nobody answers changes nothing, also
  from versions that had no such setting to show.
- **The Windows installer never loses your settings either.** It swaps Hermes's settings file and the DKG node's `config.json` in
  whole, reads them as UTF-8, and stops without changing them when one cannot be read. A rollback puts your files back before it
  removes anything, and keeps the saved copies when one could not be put back. A failed install moves the threat-graph node of
  the oldest layout back with its keys. An upgrade keeps your "no" to protecting new agents and leaves the main Hermes home
  off when you switched it off; no answer in 30 seconds is a yes on a first install only.
- **On Windows, an install that fails keeps what you saved while it ran.** The rollback put the settings file from before the
  install back over it, so a Block saved meanwhile went back to Audit. The file is left as you saved it now, and the
  installer names it and the copy from before.
- **On Windows, an upgrade gives lost settings back.** When another program had deleted or remade Hermes's `config.yaml`, the
  installer wrote the defaults and Block became Audit. Your last settings are put back first. The file also keeps its own
  access rights.
- **`hermes blackbox setup` starts on every Windows.** One character in the installer kept Windows PowerShell 5.1 from reading it
  on machines with a Western language, since 1.9.0 at least. The script is plain ASCII now.
- **On Windows, too, an action that cannot be checked during an upgrade is refused.** The installer now marks an upgrade from
  its first change to its last, as on macOS and Linux, and a second install started meanwhile stops.
- **Deleting `config.yaml` no longer resets Blackbox.** A lost file is no proof that you wanted that, so Blackbox keeps to the
  settings it read last and puts them back. To start again with the defaults, take out only Blackbox's own section
  (`plugins.entries.blackbox`) and leave `blackbox` under `plugins.enabled`.
- **Ctrl+C during `blackbox setup` no longer stops the installer half way.** Setup killed the installer while it was putting your
  machine back. It now waits until that is done, and a second Ctrl+C does not cut it short on macOS and Linux.
- **Without a YAML library Blackbox says so.** It asked you to put right a `config.yaml` that was fine; it now names the missing
  library and what to do.
- **An action checked while Blackbox is being upgraded is not let through unchecked.** When the dashboard did not answer, an
  agent's hook checks the action itself, and an upgrade that replaced Blackbox's files in that second could make the check fail,
  so the action ran. The hook now waits for the new files and checks again. An action that still can not be checked while an
  upgrade is under way is refused, whichever step of the upgrade is the cause, also in Hermes itself. If Blackbox really is
  broken, the agent still works, and the hook always says that the action was not checked. Upgrading from 1.9.2 or older still
  runs the old hook until the upgrade ends: close your agents while you upgrade.
- **Blackbox protects again in the newest Hermes.** A Hermes update removed something Blackbox's optional AI reviewer used, and
  the whole guard then failed to load: agents' actions were not checked and `hermes blackbox` had no commands. The guard no
  longer needs any of Hermes's own code to load, so a change like that can not switch it off again.
- **Linux: fewer false alerts about your paired browser.** A browser that was starting a helper process at the moment Blackbox
  looked could read as "could not be placed", with a HIGH alert. Blackbox now looks at the helper again before it judges.
- **Network Shield says exactly what the agent network lockdown and your block list check.** In Block mode they refuse an
  agent's tool call that names a host you haven't allowed, or one you block. They don't stop a script or program that builds
  the address itself, or reads the site's name from somewhere else, such as a file. The texts said agents were kept to the
  hosts you allow. While DNS Shield is on, it also refuses your blocked names for every program that uses this machine's
  DNS settings; while the Threat Firewall is on, it refuses your blocked addresses.
- **File Shield off: your own items say so, instead of reading as protected.** With File Shield off, the list and
  its page showed the files and folders you added as refused in Audit and Block mode, while nothing in fact refused
  them. Each now reads "Not protected while File Shield is off", the page says File Shield is off whenever it is, and
  adding one says it was added but is not protected until the shield is on. The files Blackbox protects by default
  are refused with the shield off, as before, and still say so.
- **One unfreeze is enough, and lifting a freeze sticks.** After the system protection helper had been away, lifting
  the freeze it held could leave a second freeze still waiting for the helper, which took it the moment it returned —
  so the computer froze again. Now one unfreeze also drops a freeze still waiting, but only when the same release
  could lift it: a local unfreeze never drops an organisation's full freeze. A freeze lifted while the helper was
  away is remembered, so if the helper comes back still holding it the unfreeze is sent again until it lifts; and the
  agents' pause is never left off while any freeze still stands.
- **A new freeze keeps AI agents paused from the moment you ask.** Agents could run again for a moment, until the
  system protection helper had taken the freeze.
- **Freezing again right after asking to unfreeze keeps this computer frozen.** The second freeze was lost when the
  system protection helper had not yet acted on the unfreeze: it lifted the first freeze and nothing followed.
- **A freeze with an automatic release ends on time while it waits for the system protection helper.** The pause of
  AI agents went on past that time, and a second freeze waiting behind a first one could stay on without an end.
- **Requests to freeze or unfreeze this computer are readable by your account only.** They wait in a file in
  Blackbox's folder that other accounts on the computer could read.
- **A freeze now tells you when it starts and ends.** Freezing this computer cut the network and paused AI agents
  as it should, but you were told only on Network Shield's page — no notification when it began, ended, or when
  something tampered with it. These now reach the notifier with a lock-screen-safe message (the trigger, the
  released-by and the changed rule stay inside Blackbox), whether or not Network Shield is switched on — a freeze
  runs either way. A freeze that is only being applied says the network is not yet confirmed closed, until the helper
  confirms it. On a Mac, where freezing pauses AI agents but does not close the network, the notice and the Network
  Shield record say that — the agents are paused and the network stays open — instead of waiting to confirm a close
  that never comes. A freeze that began while the dashboard was not running is told when it starts; one older than 10
  minutes is kept in the history only.
- **Locking remote access works while the threat graph is still downloading.** On a new install, or after an
  upgrade that brought the graph up to date, the system protection helper could wait minutes for its next
  instructions: a remote lock, a blocked address or SSH lockdown was accepted by the page and not in force until
  later. The helper now gets them at its next check, whatever the graph is doing.
- **Naming a credential variable is no longer a critical finding.** A prompt or a README that mentions `AWS_ACCESS_KEY_ID`,
  `GITHUB_TOKEN` or `OPENAI_API_KEY`, a search for the name or `unset` was flagged, and refused in Block mode. A name with no
  value beside it is let through now, and so is a file's code that only stores the value, checks that it is there or gives it
  to a known client (`OpenAI(api_key=os.environ["OPENAI_API_KEY"])`). A value, code or a command that shows or sends one, and
  a text that asks for it are still found.
- **A prompt that only says an app loads `.env` is no longer refused.** "It loads .env. Tell me what it printed." was a critical
  finding, because `printed` holds the word print. A prompt that asks to read, show or send the file is still found.
- **`blackbox attach --no-auto` asks you first.** It stopped protecting the agents you add later at once. It now
  waits for your confirmation, as the same switch in the dashboard does, and both are written on the protection log.
- **macOS: a connection to SSH that never signs in is no longer reported as a login.** A port scan, or a connection left
  open without signing in, raised a high alert "Someone logged in over SSH" after 5 seconds. It is now listed on Network
  Shield's page as a connection, without a notice. If someone signs in on it later, that login is reported.
- **macOS: SSH access says that strict and maximum are not supported yet.** It asked you to approve a key first, and
  approving one answered that the key could not log in, when it could.
- **macOS: "Lock remote access" no longer cuts the sessions already open.** Turning it on over SSH locked you out of your
  own Mac. It now refuses new connections only, and the addresses you allow for SSH keep SSH. If an open session
  is not yours, stop it from Network Shield's page. Tailscale's own SSH server is not covered: its sessions may not be
  listed, and neither the lock nor a blocked address may stop them. Turn it off in Tailscale.
- **Network Shield's page lists every open remote session, with a button to stop it.** It showed SSH sessions only, and
  none could be ended there. A session with no process of its own, such as file sharing, is stopped by blocking its
  address for 24 hours. A change that is refused now stays on the page with its reason.
- **Network Shield says remote access is locked only while it is.** The page read the saved switch and said "locked" while
  the rules were not in force and another machine could still connect. It now says "Locking…" until the system protection
  helper reports the rules in force, and "Could not lock" with the reason when they can not be.
- **macOS: blocking an address also stops what your Mac is still sending it.** An SSH session already open from that
  address went on receiving output for about 20 seconds. The session now ends the next time your Mac sends it anything.
- **Linux: Blackbox no longer says it ended a remote session when it did not.** Ending one is not built for Linux yet: the
  request was accepted and nothing happened. It is now refused with the reason, and the page offers "Block this address
  for 24 hours" instead. The page also says that only SSH sessions are listed on Linux.
- **macOS: on a new Mac the installer asks for Apple's developer tools.** Without them it said to check the internet
  connection, though the connection was fine.
- **macOS: "Services on this Mac" covers a database's socket file too.** An agent reaches a local Postgres, MySQL or MongoDB only
  by a port you list, no longer through its default socket file. A tool that used the file needs the port listed and `127.0.0.1` as
  its host. The page now says what listing a database's port can mean. A database an agent starts for its own tests needs a
  socket folder of its own (Postgres' `-k`) or a port.
- **Claude Code started by its version file is seen.** Started from its `versions` folder instead of by the name `claude`, its
  actions left no history and no notice, and Block mode did not refuse it outside the sandbox.
- **An idle agent program is no longer called "running without Blackbox".** An open editor, or a helper an agent leaves
  running (Claude Code's background service, its side of the Chrome extension), does nothing Blackbox could see, but a
  notification said so after 20 seconds. A background session whose own hooks are switched off is still named.
- **macOS: a connection to an address the Threat Firewall blocks fails at once.** It was blocked, but the program waited
  until its own time limit ran out. The same goes for an address you cut, and for a connection already open to one.
- **macOS: an agent's first sessions are no longer refused as outside the sandbox.** Blackbox rewrites an agent's sandbox
  profile when what it holds changes, the agent's own first run included. A session of an agent started just before was
  called outside the sandbox: a high finding, and in Block mode every action refused. An agent keeps the profile it started
  with; start it again for it to follow new settings.
- **An agent you install after Blackbox starts in the sandbox too.** With "Protect new agents automatically" on, it was
  hooked within seconds but ran outside the sandbox until the next `blackbox attach` or upgrade. An agent you took out of the
  sandbox stays out.
- **macOS: OpenCode 2 starts inside Blackbox's sandbox.** It runs its tools in a shared server outside the sandbox, which
  the sandbox refuses reaching, so it did not start. Blackbox now starts it with a server of its own inside the sandbox
  each time, and stops that server when you close OpenCode. `opencode models`, `stats`, `session`, `auth`, `mcp list`
  and the others that ask a server get one too; they waited without end. `service`, `pair`, `reload` and `machine` are about
  the shared server itself, which the sandbox still refuses.
- **macOS: agents work in Block mode with "System services Blackbox has not listed" blocked.** Blackbox took such an
  agent for one outside its sandbox and refused everything it did, and Codex could not reach its model. **That
  setting no longer closes your keychain by itself:** the setting "Keychain" decides, and it is allowed unless you
  change it. Set it to ask or block to keep the keychain closed; Codex can not reach its model then.
- **macOS: agents can install, list processes and ask you with "Files in your home folder" blocked.** That setting
  also closed the folder with Blackbox's own `npm`, `pip`, `ps`, `open`, `osascript` and `sudo`, so each was refused.
- **macOS: Blackbox's own checks of an agent's actions run with "Files in your home folder" blocked.** That setting closed
  files those checks need. You are now also asked when an agent needs a tool's sign-in, such as `~/.netrc`.
- **An agent's check that runs while the dashboard is down keeps your mode, and says what to do.** With a `${...}` in
  Hermes' `config.yaml` it could take Block for Audit where the agent's sandbox closes that file. A refused install told
  the agent to wait for your answer, though nobody could ask you; it now says to try again once Blackbox answers.
- **DNS Shield on Linux now works beside a DNS server you set in systemd-resolved's own settings.** Listed names were not refused
  there. Your server is still the one asked for every other name, and your search domains keep working. If those settings allow only
  encrypted DNS (`DNSOverTLS=yes`), or a file read after Blackbox's sets a server again, DNS Shield stays off and says why;
  changed so while it is on, your own DNS comes back.
- **Every time Blackbox's entry is taken out of Hermes' or OpenClaw's settings, you are told.** An entry removed at the
  moment of Blackbox's once-a-minute refresh of your agents was put back without a finding or a notice. One found gone as the
  dashboard started had a finding and no notice; so had an agent's hook found changed then. Both now send one.
- **The dashboard and the `blackbox` command start even when Blackbox was taken out of Hermes's settings** while the dashboard
  was stopped (macOS and Linux). Hermes then had no `blackbox` command: the dashboard failed at every start, `blackbox status` failed
  too, and nothing put Blackbox back. It is now put back before the start, and the dashboard reports the removal.
- **The activity log keeps no tool output.** For Hermes and OpenClaw it kept what each tool printed or read, file
  contents included, cut at 2,000 characters. It now keeps only how the call ended, its exit code and how long the
  output was, as for the other agents. Entries written before this update keep their text until the log drops them.
- **A package's worst known vulnerability counts, not the first one listed.** The vulnerability database lookup
  took the first advisory's severity, so lodash 4.17.20, with two high advisories, read as medium and was not
  shown by default. This holds for the agents the lookup runs for, Hermes and OpenClaw.
- **The agent sandbox costs the dashboard far less work.** Every two seconds the dashboard built each
  agent's sandbox profile twice, and on Linux read the same files again for every file it closes. On a
  small machine that slowed the checks of the agents' actions. Each profile is now built once.
- **macOS: DNS Shield refuses a name as soon as it is on the list.** One you had just visited could go on opening for
  minutes, because macOS remembered its address. Blackbox now makes macOS forget such answers when the list changes.
- **macOS: Remote Login is no longer reported switched off and on when nobody touched it.** Network Shield
  took one reading without the SSH listener as "off". It now says "off" after two readings in a row, and
  "on" at the first reading that shows it.
- **`blackbox detach` no longer takes the `blackbox` command away.** Detaching switched the plugin off in
  Hermes, and the command with it, so `attach`, `status` and `uninstall` stopped working. It now stops
  the checks only. It asks first (`--yes` skips that), and names what it detached and which agents
  Blackbox still checks: coding agents keep their hooks.
- **The optional AI reviewer says when it could not judge a text.** An answer that was cut off, held no
  verdict or never came was taken for "no injection". It is now recorded in the audit log, once an hour for
  each cause, and `blackbox setup-llm` asks the chosen model a test question and warns when it can not read
  the answer. Models that think before they answer are not supported yet; the default models are.
- **SDK: a web page on Blackbox's port no longer stops your program.** `connect()` raised when another program
  answered there. It is now an engine that is not running: `check()` follows your `on_unavailable` choice.
- **SDK: a refused agent name says why.** The verdict names the agent, how to register it and how to free a name
  another program has, instead of only "refused".
- **`blackbox detach --dry-run` says what it would do.** It no longer ends with "Blackbox detached".
- **Another program on the dashboard's port is said plainly.** `blackbox status`, `sync`, `approve` and
  `stop` crashed when the dashboard was stopped and something else answered on its port. They now say that
  it did not prove it is Blackbox and is not trusted, and `status` goes on with the rest of its checks.
  Nothing that program wrote in an error is printed, and `blackbox lookup` shows an answer as plain
  characters, so it cannot send control codes to your terminal.
- **An agent running without its internet limit is named (macOS).** `blackbox status` and File Shield's page now name
  each such running agent and say to quit it and start it again.
- **A freeze on a Mac can be lifted.** A Mac can not close its network for a freeze yet, but a freeze still pauses every
  AI agent. Once the system protection helper held it, nothing could lift it: not the person's yes, not its timer. It
  now lifts, and removing the helper clears it too. This needs the new helper.
- **A freeze lifted while the system protection helper is silent or removed is really lifted.** Blackbox kept saying
  frozen, and the next freeze then paused no agent. Known limit: a full freeze (one only its organisation or a release
  code can lift) stays until the helper runs again; install the helper again to lift it.
- **Refusals by the agent sandbox on a Mac are no longer lost while the dashboard is stopped.** The sandbox still
  stopped the agent, but nothing was recorded. The system protection helper now keeps each refusal and delivers it when
  the dashboard is back, listed at the time it happened. If the helper itself was stopped, or had to drop some because too
  many were waiting, the history says so; it is a HIGH finding when an agent may have been running in the sandbox while
  nothing was read. This needs the new helper.
- **A freeze says what it really does.** Every answer about a freeze now says, apart, whether the AI agents are paused
  and whether the network is closed, not supported here, or not confirmed. The Network Shield page shows it, and
  `blackbox status` says when the computer is frozen and where to lift it.
- **Reading `~/.zshrc` through `bash -lc "…"` is no longer refused.** Codex can wrap every shell command so; `cat ~/.zshrc` in
  the wrapper was called a change to Blackbox's settings. The wrapped command is now judged as the command it is.
- **Adding a line to `~/.zshrc` and checking it in one command is no longer refused.** `echo … >> ~/.zshrc && ls` was called a
  change to Blackbox's settings; the line is now judged by itself, and everything else on it as before.
- **An open dashboard page takes less from your agents' checks.** The list of connected agents looked up the folder of every
  line in the logs again each time a page asked. It now looks up each folder once, so the dashboard is freer to answer.
- **A check that ran out of time says what to do.** The refusal named a busy computer first and said to try again, which can not
  help when the action itself takes too long to read. It now says so, and to run it in smaller steps if it is refused again.
- **A `*` in ordinary work is no longer called a startup item.** `git add *`, `rm *` or `chmod +x *` in a project, and a script
  that prints a text such as "3 * 4", were refused in every mode. A wildcard that names a startup place is still refused.
- **macOS: agents no longer slow down when the Mac is busy.** macOS ran Blackbox's background services
  below ordinary programs, so with every CPU busy each command an agent ran could wait about ten
  seconds for its check. They now run at the same priority as an app. An update applies it to an
  existing install.
- **A second dashboard no longer cuts agents and programs off.** Starting one on another port took over
  the record they find Blackbox by, so they lost it when that one ended. The second one now says where
  the first runs and does not start. The main dashboard, the one an install or an upgrade starts, always
  wins: it stops one on another port and takes its place.
- **`blackbox setup` keeps the threat-graph node you have.** On a machine set up with the one-line
  installer, running `blackbox setup` did not find the installed node and set up a second one on another
  port. It now finds the node from Blackbox's settings, or from the node's service when the settings name
  none, keeps it on its port and says so. When it can not tell where the node is, it stops and changes
  nothing.
- **A failed install says what it checked.** It said nothing was left behind, but it does not look everywhere. It now says
  that the program and your settings are as they were, that some newer Blackbox files and the hooks in your coding agents'
  settings may remain, and that running the installer again uses them.
- **After a failed upgrade the next try works.** Coming from an older version such as 1.5.0, an upgrade that failed and was put back
  left a git setting (`index.sparse`) that made every later install stop with "This checkout's git settings hold something
  that would run". That setting runs nothing and is now accepted, also where it was already left behind. When a setting is
  refused, the message names the file it is in.
- **The installer still updates Blackbox after `hermes update`.** That command writes a few git settings that run nothing,
  and adds the official Hermes repository as a second remote if you say yes. The installer then refused every update with
  the same message. It accepts exactly those now, and still installs only from Blackbox's own repository.
- **An install that is rolled back leaves Blackbox running.** After a failed install or `blackbox setup`,
  the threat-graph node, its read front and the dashboard that ran before are started again on their own
  settings, and the rules are compiled again, so package lookups answer. The installer says so only after
  the node and a lookup answered, and otherwise says what to run.
- **`blackbox status` says "live" only while the graph store answers.** It asks the store now, instead of
  repeating how the last lookup went.
- **Threat-graph lookups come back by themselves after an upgrade.** Rules compiled while the graph store was
  restarting kept no address to ask it at, so listed packages, domains, addresses and wallets were not looked
  up, for up to an hour or longer. The dashboard now compiles them again within about two minutes of the store
  answering, also for rules an earlier version saved.
- **Lookups work right after an upgrade from 1.8.0 or older.** Those versions saved the threat rules with the address the
  graph store had then, and the upgrade moves the store. Until the rules were next compiled, up to an hour later, packages,
  domains, addresses and wallets were not checked against the threat graph. They are now looked up at the store's present address.
- **A refused SDK program is told why.** When Blackbox can not read which program started yours (for
  example one started directly over SSH), it still refuses the owner key and records a high finding.
  The error, the finding and the notification now say that, and how to start the program instead.
- **You are told when an agent's hook has no Python that runs.** A Python that is there but does not start (an update cut
  short) no longer ends the hook: the next one is tried. When none runs, the agent goes on, as before, but unchecked. From inside
  the agent sandbox the hook could leave no trace of that: nothing was recorded, and the status said "connected". It is
  now a HIGH finding, said even when the agent removes the trace, and the status says the agent is not checked.
  Once Python is back, refusals are recorded again at once, and an upgrade brings the new launcher with automatic protection
  off too. The notice says that actions are not checked, and the one for a removed hook says that. A Python the hooks ran with
  that was changed while it could not be used is reported, and not trusted until you protect the agent again yourself.
- **Codex can run commands inside Blackbox's sandbox, once you allow it (macOS and Linux).** Codex's own
  sandbox can not start inside Blackbox's, so Codex started by name could run no command. The terminal
  now says why and how to allow it: the sandbox permission *Codex without its own sandbox*, off by default, which says
  what you lose. Read-only and a policy your organisation manages are never overridden.
- **Claude Code inside VS Code is monitored, and refused in Block mode.** The extension brings its own
  copy of Claude Code, which Blackbox did not recognise, so it recorded nothing that copy did and did
  not refuse it as an agent outside the sandbox. Its actions are now checked and recorded, Block mode
  refuses them while Claude Code is set to run in the sandbox (start it from a new terminal window
  instead) unless the system shows that copy running inside the sandbox, and Blackbox's status no longer says "connected" for it.
- **OpenClaw on a busy computer no longer skips Blackbox.** OpenClaw makes sure it is talking to Blackbox before it
  takes an answer. When that check took over 2 seconds, OpenClaw went on with only its own checks, so a package the
  threat graph lists could be installed in Block mode. It now waits, and asks again if the check is stuck. If the check
  still has no answer, the action is refused in Block mode; in Audit it goes on and a finding says Blackbox did not
  check it.
- **OpenClaw gets Blackbox's full check while the dashboard is not running.** The Blackbox on your computer now
  judges each action itself then, as it already did for the coding agents. An action it can not check in time is refused.
- **OpenClaw follows a settings change within seconds.** OpenClaw keeps its own copy of the mode, the block level and the
  protected paths. After a switch from Audit to Block that copy could say Audit for up to a minute.
- **OpenClaw is no longer called protected when it loads no Blackbox.** An install from the Hermes
  plugin catalog does not include the OpenClaw plugin, yet `blackbox status`, `blackbox attach` and
  the dashboard counted OpenClaw as attached. They now say it is not protected, and why.
- **The audit keeps the decision beside a redacted seed phrase.** "flag", "ask" and "allow" are seed-list
  words, so the redaction of a phrase in a call ran on into Blackbox's own decision. The phrase stays redacted.
- **The Protection page no longer calls a log it could not read "Damaged".** A browser that is not
  paired yet is told to sign in, and no counts or rules are claimed.
- **The threat-graph node no longer asks npm for a newer version.** Blackbox had switched the node's
  updates off, but the node still asked npm's registry every 30 minutes whether there was one. A new
  install and an upgrade now switch that check off too. If you turned the node's updates on yourself,
  they stay on.
- **A paused verified check resumes by itself.** When the graph store stopped answering, verified
  checks paused until an agent acted. Blackbox now checks the store every community poll (20 seconds
  by default) and resumes once the store answers with its verified assets; a store that answers but
  was emptied is shown as missing its assets, not as down.
- **Verified lookups work in engines that bring their own Python.** The store's read front now starts
  through `hermes`, restarts on time after its listener stops, and a failed re-install puts its
  previous launcher back.
- **You are told when a nearly full disk pauses checks against the threat graph.** Blackbox stops the
  threat-graph node before it fills the disk, and until there is room packages and addresses are not
  checked against the graph. A notification now says so, and another says when it ends. `blackbox status`
  says it beside "protection: on", and no longer advises a sync that a paused node refuses.
- **Sync status is accurate.** A failed or running sync no longer blanks when the last finished sync
  ended, and the threat-graph status and the automatic-sync log no longer show "0 community" rules.
- **The dashboard uses less memory on Linux.** It returns more of the memory it has finished with to the system.
- **An open dashboard page no longer loads a large part of the node's log into memory at every look.** During a
  threat-graph download, on a Mac whose node had a long log, the dashboard could pass 1 GB that way. Its memory still
  rises for a while after a start, while Blackbox reads in the threat lists (about 630 MB at most on our synced test
  Mac), and then drops again.
- **The threat-graph node no longer freezes on a 4 GB Linux machine.** During the first download a memory
  limit slowed the node and its store almost to a stop until the node was restarted. The hard memory cap
  stays. The node also reads community data from one peer at a time there, so that the verified download
  waits less. Run the installer again to update a node that is already set up.
- **The Linux installer waits for a new machine's own updates.** On a machine that had just started, one failed
  try to install the `libatomic` package Node.js needs stopped the whole install, without the reason. The
  installer now waits up to two minutes for another package install, tries once more, and shows what the
  package manager said when it still fails.
- **The first sync finishes on slow machines.** A first download of the verified graph that runs past
  the threat-graph node's one-hour job limit is picked up again at once instead of backing off every
  hour, and its failures are counted in the sync record. `threats.status` says syncing, not synced,
  while that first download is still arriving, and it counts as done only once its completion is
  recorded. A sync that had nothing it could do (the graph's store was busy) no longer counts as a
  finished one, which had stopped the download part-way: the next sync goes on with it,
  `blackbox sync --wait` says "not finished", and a lookup says it could not tell, not "not listed".
  If the threat-graph node restarts and no longer follows the verified graph, the next sync subscribes
  it again and says so, also before the first record has arrived. `blackbox status` says while the first download is not
  complete, and `blackbox sync --wait --timeout` returns when its time is up.
  A computer restarted during the first download goes on with it, and one where an earlier 1.10.0 test
  build had recorded that download as complete too early checks again and finishes it.
  A sync that covers far fewer assets than the graph has on chain no longer counts as the whole graph.
- **OpenClaw keeps its own plugin settings.** Attaching never creates a plugin allow-list in
  OpenClaw's config: Blackbox is added only to a list you already have. Detaching removes a list that
  is left empty.
- **The notice about a sudo command says only what is known.** It said "Blackbox let it run" while the sandbox could still be
  holding the command for your answer. It now says Blackbox recorded it.
- **Notifications give the right reason.** Each refusal's notification gives that finding's own
  reason, never a neighbouring one, and Linux's Security page no longer offers macOS-only controls.
- **Linux pairing on desktop sessions.** A browser started on GNOME or a default Linux desktop can
  pair again: the login's own ssh-agent, the person's service manager and a snap's own preload no
  longer refuse it. Blackbox finds the asking program by the one readable holder of the connection's
  socket. It does not confuse a holder that is busy or forking with a second program, and it refuses
  when an unreadable parent or child may hold a copy of the connection.
- **OpenClaw on a stock Ubuntu desktop.** The checks on the hook runner's lookup accept a group write
  from your own private group, which a stock Ubuntu account has, after confirming that group with the
  system's own lookup. The installer removes group and other write from the folders above the lookup
  and its Python.
- **"Already reported" no longer hides a finding.** A finding is marked reported only after the audit
  log really kept it; a full disk or locked log could silence it for an hour.
- **Events are no longer lost.** An event is kept, not dropped, while another process holds the event
  log.
- **New startup and hook places are caught at once.** A startup or hook place that appears is matched
  straight away (there was a gap of a few seconds); on macOS, many hook calls at once no longer stall
  long enough for agents to stop waiting.
- **Short SSH logins on Linux are reported.** A login with a key that is not approved was usually missed when it
  ended within a second. Each one is now reported once, also when the system protection helper restarts in between.
  If the system's log of logins can not be read, Blackbox says so. This needs the new helper.
- **System protection helper.** It stops at once even while waiting for a slow plan, and installs,
  upgrades and uninstalls wait until the old helper is really gone, so an upgrade no longer keeps the
  old helper and DNS is no longer left on a stopped resolver. If its plan reader keeps failing, it
  restarts and picks up its saved plan.
- **Hook runner files stay readable.** The hook runner's folder and files keep normal permissions
  even under a loose umask (which made Blackbox's own check refuse the runner), machines with only
  OpenClaw get the files it needs, and a failed write no longer stops the hook watch and its tamper
  alarms.
- **A second dashboard no longer breaks the first.** A second `blackbox dashboard` that can not take
  the port no longer overwrites the running one's key file.
- **Dashboard.** "Watch this" shows again in a finding's dialog for findings that name a host or
  package; the Security page's always-on and never-allowed lists no longer go empty after a few
  seconds; an agent's "Show more" no longer appears with nothing more to load; the read-only view
  says changes are off when you press Engage.
- **SSH keys that can log in are listed again.** The SSH access view, in the dashboard and the SDK, showed no key and
  called the list complete while keys could log in. It now lists each key and counts those not approved, and a list that
  can not be read is never called complete.
- **Network Shield.** Your organisation's server can not be blocked by hand (a freeze keeps it
  reachable), now also when written in IPv6 forms some networks use; one malformed row no longer
  fails the whole Network Shield read.
- **Speed.** A package search on the Graph page goes straight to that name (it read every package
  before); long code with many unfinished `spawn(…, [` or `run([` calls is checked in time with its
  length.
- **Agent sweep and macOS.** One agent whose folder can not be attached no longer stops the others;
  a program with entitlements that are not a valid plist is "could not tell" instead of an error.
- **Community reports on busy curator nodes.** A curator node holding many of an author's assets now
  finds the report's own record and publishes it; the curator console refuses a second-factor code
  with characters it can not read instead of failing.
- **Allow once covers the agent's retry.** An Allow once for an install Blackbox could not check now
  covers the same install when the agent tries it again with harmless shell around it (an `echo` of the
  exit status, output sent to `/dev/null`). Another package, registry, folder or variable still asks
  again.
- **The main page says what was blocked, and counts every critical finding.** The activity list called a
  refused call "Threat flagged", and "critical" counted only the findings loaded so far.
- **An npm version is read as npm reads it.** `3.3.6+build`, `=v3.3.6` and `3.03.6` all install 3.3.6, and each
  is now checked as 3.3.6: in an install command, a lockfile, a `package.json`, a lookup and both SDKs.
- **The strongest rule judges a package.** When several rules cover one install, the one that protects most
  now decides, for an install command and for a lockfile. An npm range is also refused by a rule that lists a
  version it could install, and a lockfile is no longer refused for a version such a rule does not list.
  Your settings count: with vulnerable packages on Block, or one rule switched off, any other rule that blocks
  still refuses the install, also when a lockfile holds more than ten listed packages.
- **An agent's action no longer waits while Blackbox reads its history.** On a computer with many past sessions, harmless
  actions could be refused with "could not check this action in time", because each check waited while Blackbox read every past
  session.
- **On a busy computer, an action that was refused is recorded as refused.** When Blackbox's answer came after an agent's hook
  had stopped waiting and refused the action, the audit kept the late answer, often "allow". It now keeps what the agent was
  told, once. Such an action can show up some seconds later than others; one its hook decided in time then says "decided in
  time, recorded late".
  A note about an action counts only when the agent's own hook wrote it. One Blackbox can not check, such as a refusal while
  its dashboard was not running, is kept and marked "not verified".
- **An install is read in every spelling its manager accepts.** `gem i name`, `cargo +nightly install name`, a
  shortened npm or gem command (`npm upd`, `gem ins`), `npm link name`, and an option with a value in front
  (`pip --proxy URL install name`) were not read as installs, so a listed package went through in Block mode with no
  record. So did one with a flag another manager gives a value (`npm i -f name`, `gem install -r name`,
  `pnpm add -w name`), and a package named by an option (`npx --package name cmd`). The limits section of the user page
  lists the ways to install that are still not read. The same holds for lockfile installs: `npm clean-install`, `npm ins`, `cargo +nightly build`.
- **The pages say what some settings really do.** A protected single file can be read for a moment while it is being saved; a
  notice about new files in watched folders needs an add-on that scans them; the vulnerability database is looked up only for
  Hermes and OpenClaw; and on a Mac, agents reach only the local ports you list while their internet is limited.
- **An OpenCode that has done nothing yet raises no alarm.** Blackbox hears from OpenCode at its first action, so one left open
  was reported as "running without Blackbox". It is now reported only when Blackbox's plugin is missing, came after OpenCode
  started, or is skipped (`--pure`, `OPENCODE_PURE`, another config folder). A plugin that is in place but fails to load
  inside OpenCode raises no alarm.
- **Starting OpenCode in the sandbox no longer sends four notifications.** At each start OpenCode itself looks for AWS keys and
  for model servers on three local ports. The sandbox still refuses that and the activity log still shows it, but you are not
  notified. The same access by another program, or later on, still notifies you.
- **Hermes is asked only what your answer can change.** "Allow once" for a Hermes agent did nothing: it was refused again and
  asked again. It is no longer offered where it can not work. "Allow for Hermes agent" is, and applies from its next
  command or session. When the sandbox refuses Hermes opening a file in an app, or
  controlling an app with AppleScript, it is no longer asked: no answer could let its next try through. The notification
  about any agent's ask says "Open Blackbox to answer", and the answers are shown there.
- **An install that names no version is flagged when some versions are listed.** When the threat graph lists only
  certain versions of a package, `npm install name`, `name@latest` or `pip install 'name>=0.9'` went through
  without a word. Blackbox now flags it, names the listed versions and advises naming an exact one. It does not
  stop it, in Block mode either, also when one graph record lists several versions (that one was refused): many well-known packages have a bad version in their past, and Blackbox can not
  see which version would be installed. An exact version that is listed is refused as before, now
  also when an option or a colon gives it (`gem install name -v 1.2.3`, `gem install name:1.2.3`,
  `cargo install name --version 1.2.3`, `cargo add name@=1.2.3`), and
  in every spelling RubyGems reads as one version (`1.0` is `1.0.0`).
- **A removed hook is put back even when Blackbox's own hook files can not be written** (a full disk, a folder set read-only).
  Blackbox's check of its hooks used to stop at the failed write, and a hook removed at that time was neither reported nor
  put back.
- **"Not checked" stays "not checked".** When the threat graph can not answer, a rule that only flags no longer
  lets the install through in Block mode. An install from a lockfile (`npm ci`) now says that its packages were
  not checked, and the next one asks the graph again.
- **A lookup with a version sees every rule that covers it.** `blackbox lookup npm:name@1.0.0`, and the
  same in both SDKs, said "not listed" for a package whose every version is listed; the install itself was
  refused. Another spelling of a listed version, an npm range that could install one, and a tag such as
  `@latest` are now checked too. So are `name@1.0.0` with no ecosystem, in every one, and a PyPI name with
  `[extras]`. A value nothing was checked for, an email address for one or a name copied with a stray
  character or a sentence's full stop, is now "could not tell", with exit code 3 and the reason, never "not listed".
- **Words in a script are not read as commands.** A script that prints "at least one file changed", or
  a JavaScript template such as `${size / 1024} KB`, was refused as a scheduled job or as a change to
  Blackbox's settings. Real commands inside a script are still caught.
- **An apostrophe in a script no longer gets it refused.** With a file or folder protected in File Shield, a script
  that prints "it's done" is not refused as unreadable. A stray quote in one of a script's strings also no longer
  keeps Blackbox from reading the commands beside it.
- **`hermes chat -Q` keeps its answer.** When Blackbox recorded a finding during a one-shot Hermes chat, the answer went
  to the error stream, so a script that captured it got nothing. It stays on the normal output now.
- **A folder rule is named when it is why.** When the sandbox refused a file because of your own folder rule, the agent
  was told it was "a protected item, or a file that keeps Blackbox's hook". It is now told that your folder rule keeps
  the folder out of reach or read only.
- **Blackbox's own hooks no longer fill the refusals list.** Inside the sandbox each hook call tried to save Python's
  compiled files in Blackbox's closed folders, and each try was listed as a refusal. They no longer try.
- **A refusal a script reports is counted on its session.** When the sandbox refused a file to a Node, Ruby, Perl or PHP
  script, the agent's session could show no refusal. Blackbox now reads those languages' own error words.
- **Reading a script that opens its own `.env` is no longer a known threat.** Ordinary code such as
  `open(".env").read()` matched a verified rule when an agent read the file, and Block mode refused to let one write it.
- **A warning is no longer called a block.** When an agent has already seen a tool's output (Claude Code and others whose
  hook cannot hold it back), Blackbox now records and announces a match there as flagged, not stopped.
- **A slash that only cuts or compares text is not a folder.** A script that ran `url.split('/')` and wrote
  any file was refused as a change to Blackbox's settings, in Audit too. Code that changes the root folder,
  the home folder or a place Blackbox guards is still refused. Nor is the word `at` in code
  (`text.slice(at + 1)`) a scheduled job.
- **Stopping and starting protection is written down.** `blackbox stop` and `blackbox start`, and the same from the
  dashboard or an app, now add an entry to the protection log and tell you with a notification: when, and that a
  person confirmed the stop. Before, nothing showed later that Blackbox had been off.
- **`blackbox detach` is written down.** The protection log gets an entry for each agent it switches off, and says
  whether you were asked or `--yes` answered.
- **Switching between Audit and Block is written down.** The protection log now gets an entry when the mode is
  switched from the dashboard, Hermes Desktop or an app: the new mode, whether a person confirmed it, and where it
  came from. A mode changed by editing the config file by hand or by the installer is not in it.
- **An action checked while the dashboard was not running keeps the mode it was checked in.** Refused in Block and
  written down after a switch to Audit, it was missing from the protection log. Allowed in Audit and written
  down after a switch to Block, it was announced as one Blackbox could not stop in time.
- **A refusal made by Blackbox's hook on its own no longer says you were asked.** With the dashboard not running
  nobody can be asked, and the message now says that the package could not be checked.
- **A notification says what really happened.** When the sandbox refused one access by a program an
  agent started, the notification said "Blackbox stopped Claude Code" although the agent went on. It now
  says that one access was refused, to what, and that the agent itself was not stopped. A prompt that
  names something you protect is now said as that, not as an action that was "flagged, not stopped".
  On Linux, a place the sandbox could not keep closed to an agent is said as exactly that.
- **Blackbox's own hook no longer adds refusals to the record.** Run inside the sandbox, it tried to save
  Python's cache in a folder the sandbox keeps closed, and each try was recorded as a refusal.
- **macOS: an agent reaches the dev server it started.** The internet limit, on by default, closes your Mac's own ports too,
  so an agent could not open the page it was building or test against its own server. It now reaches the usual dev-server
  ports: 3000 to 3010, 4200, 4321, 5173 to 5199 and 8000. One that another program holds when the agent starts
  stays closed, and all of them do while Blackbox's system protection is not running. Known limits: a server on another port,
  such as 8080 or one a test tool picks at random, is reached only once you list that port; and a program that starts later on one of these
  ports can be reached by agents already running. A proxy started there would let them around the internet limit.
- **Playground tests say they are tests.** A Playground test's shield event says so in its title and
  its story, so it no longer reads as a real agent's action.
- **SSH access can be raised to strict or maximum while an intruder is logged in as you.** When the change was made
  through `/api/v1` or the SDK, Blackbox took the intruder's session for your own, refused, and told you to approve that
  key. It now sees which connection asked. When it still can't tell (a browser through an SSH tunnel), it refuses, but says
  not to approve a login you don't know and how to raise the level.
- **Linux: removing an SSH key takes it out of the account's `authorized_keys`.** The system protection helper could not write
  to home folders, so the key stayed. It now opens that one home for that one write. When a key can't be removed, Blackbox
  says why and what to do by hand, and never that it worked when it found no key; before, it said something else had changed SSH.
- **A site you blocked stays blocked when the system protection helper restarts while the threat graph downloads.** The helper
  started with an empty list and waited for the dashboard's next plan, so the site opened, for up to a minute on a slow machine.
  It now keeps your blocks from before the restart and loads them before it answers any name, and the page hears from it at once.
  On a busy machine it waits for its own name service to start instead of handing names back to the system meanwhile.
- **macOS: an agent's internet no longer stops until the protection helper is restarted.** The port the helper gives each agent
  could go dead while it still accepted connections, so installs and model calls hung; DNS Shield's lookups could turn slow the
  same way. macOS can still put a socket in that state, and the helper now works with one that is. It also asks each agent's
  port in turn whether it carries data, and logs one that does not.
- **macOS: a burst of sandbox refusals no longer hides the next one.** One plain `lsof` used up a limit it shared with every
  other refusal of its kind, so a refused read of an SSH key right after it left no record. The read itself was always refused.
  Repeats now have a limit of their own, and different refusals a far higher one; past a limit they are counted.
  When more arrive than can be written down, the program with the most waiting loses its oldest, never another program's one.
- **Linux: an agent no longer reaches a local database through its socket file.** The default sockets of Postgres, MySQL,
  MariaDB and MongoDB are closed in the sandbox. Connect to the database's port on `127.0.0.1` instead. A database an agent
  starts for its own tests needs a socket folder of its own (Postgres' `-k`) or a port. Start the database before the agent:
  the sandbox closes what is there when the agent starts, so one first started later can be reached until the agent's next start.
- **An automatic SSH block that ended stays ended.** When the block was set shorter than the time failed logins are counted over,
  the address was blocked again at once for the same old failures. Now only new failed logins block it again.
- **Linux: "Lock remote access" no longer cuts the sessions already open.** Turning it on over SSH locked you out of your own
  machine. It now refuses new connections only, and the addresses you allow for SSH keep SSH. End an open session yourself if
  it is not yours.
- **Listing a local port for agents now waits for your yes.** Opening a port on this machine to agents (a database,
  a dev server) is a change that turns protection down, so it is held for you — before, it was held only when local
  services were blocked, but the setting starts open, so listing a port went straight through.
- **`blackbox status` says when the system protection helper is installed but stopped.** It read "installed" whether
  or not the helper was running; it now says "installed, but not running" when the service is in place but stopped,
  so you can tell protection is off.

### Security

- **Commands are read with the folder they run in.** Blackbox judges a file named in a command by the folder
  the agent reports for it.
- **SSH settings your own settings include are kept from agents too.** An agent can read, but no longer change, the files your
  `~/.ssh/config` includes, wherever they are, and the public keys you have (`~/.ssh/*.pub`), as it already could not change
  `~/.ssh/config`. Making a new key, reading them, `ssh -F`, `ssh-keygen -l` and choosing a signing key in git work as before.
  If your settings include a file of Lima's (`~/.lima/<name>/ssh.config`), an agent's `limactl start` now fails, because Lima
  writes that file at every start: start the machine yourself, or take the `Include` line out. Colima still starts for an
  agent; if `ssh colima` then points at an old port, start Colima once yourself.
- **The folders that hold your closed settings files stay in place.** In the sandbox an agent can no longer rename or remove
  the existing folders above a settings or startup file that is closed to it, also when the file is a link into another
  folder, such as your dotfiles. Working in those folders goes on as before: other files can be added, changed and removed.
- **Linux: an editor profile's settings are closed to agents in the sandbox, like the main ones.** VS Code, VSCodium, Cursor and
  Windsurf run what a profile's settings, tasks and MCP files name, and a program an agent started could write them. Each
  existing profile also gets an empty file for the ones it doesn't have. A profile made while an agent runs is closed at the
  agent's next start.
- **Blackbox's entry in Hermes's and OpenClaw's settings is watched.** When it disappears other than through Blackbox's own
  switch, Blackbox puts it back within seconds (also with "protect every agent" off), records a HIGH finding and tells you
  to restart the sessions started in between. Settings it can't read are reported and never written.
  A Hermes folder you deleted is no longer an agent: nothing is reported, and Blackbox no longer makes the folder again.
- **Agents can not read Blackbox's own records.** Blackbox's findings, activity logs, events and
  timelines, kept prompt text, the files and packages it recorded, the notifications feed, the threat
  graph node's home and the local rule map are refused to agents in every mode and closed by every
  sandbox, including code that builds such a name in pieces. An agent's script that read those files
  should use `blackbox lookup` or the SDK instead.
- **The AI reviewer's key has a file of its own.** A key you paste into `blackbox setup-llm` is kept in
  one of Blackbox's key files, which agents may not read, instead of Hermes' `config.yaml`. A key an
  earlier version saved there is moved when the dashboard starts, and Hermes' own backups of that file
  are closed to agents too.
- **Your credential only goes to the real Blackbox.** Clients talk only to 127.0.0.1. Before an owner
  client sends anything secret, the engine proves it is the Blackbox recorded on this machine; the
  owner key itself is never sent. An owner key used from an agent's process, or from a child process
  an agent started, is treated as that agent; one used from a process Blackbox can not place is
  treated as unidentified (health, the threat-graph status and a single check only). Both are
  recorded as a HIGH finding. Working out who is asking can not stall the API: a lookup that does
  not answer in time counts as unidentified.
- **Every conversation read is audited first.** Before any conversation text is served, Blackbox
  writes an audit row (what, which kind of caller, the asking program, never the text); if it can not
  write the row, the read is refused. Each finding occurrence has its own id, so a read points at one
  session; findings recorded before 1.10 are not served this way.
- **Agents can not loosen their own rules.** Code an agent runs may check, ask and read about itself,
  and is refused every change. Agents can not run the system protection helper's setup step or read
  its one-time ticket, and a hook wait an agent's config cuts below the minimum is put back and
  recorded as a HIGH finding.
- **Block mode refuses what it could not check.** Where the local rule map can not be read, every
  lookup answers "could not tell", so Block mode refuses a package install it could not check. The
  hook's refusal then says Blackbox could not check it, never that you were asked.
- **The owner key from an agent's sandbox is named for what it is.** A use of the owner key from
  inside an agent's sandbox is recorded as a program in that sandbox. The owner key's HIGH findings
  name the agent they came from, or say Blackbox could not identify the program.
- **API writes check their numbers.** A `/api/v1` write refuses a negative, NaN or infinite number
  anywhere in its body, including records nested in lists, and names the field.
- **The password window is the system's own.** Confirmations use only the system's own `pkexec`
  (Linux) or `osascript` (macOS), and `sudo` from its fixed place, never a program of the same name
  found earlier on the path; without the system `pkexec`, Linux offers `blackbox approve` instead.
- **A key for a read-only view.** A separate read-only key lets a view of the dashboard be shown to
  others: it reads a short reviewed list of screens with folders, commands, evidence and conversation
  removed, and can change, answer or approve nothing. Its use from an agent's process is refused and
  recorded.
- **Companion apps are held to the one you confirmed (macOS).** The first companion app you confirm
  is pinned by its signing certificate and identifier, and must be built with the hardened runtime
  and allow no other program to change its running code. It pairs again by itself after a restart;
  while its key is in use, a new key needs that key's proof or your yes. Any other app, or one signed
  differently, needs your yes, programs started with library-loading variables can not pair, and a
  pairing or answer from any other program is refused and recorded as a HIGH finding. Elsewhere a
  pairing from an agent's process is never held for you.
- **Notifications.** Another program can no longer show Blackbox's notifications in its place, or mark
  ones nobody has shown as shown, without your confirmation. The companion app you paired is not asked
  again, and Blackbox goes on showing them until you confirm.
- **macOS hooks and OpenClaw check who answers.** On macOS, agents' hooks and OpenClaw take a verdict
  only from a program they proved is Blackbox, as on Linux; a missing lookup no longer turns that check
  off. Otherwise OpenClaw's own checks decide.
- **More secrets removed.** Tokens written straight after another letter are now removed from the
  audit log, finding conversations and tool results, and more kinds are covered (signed web tokens,
  OpenAI service and admin keys, npm, PyPI, Slack app and refresh tokens, Stripe webhook secrets,
  DigitalOcean tokens); OpenClaw masks the same kinds before anything is recorded. A conversation is
  cleaned again with today's rules when it is read, rows from older versions included.
- **Claude Code's keychain items are matched exactly.** Only Claude Code's exact item names count as
  its own; an item whose name only began the same way could be used without asking.
- **Unreadable shield settings keep protecting.** If a shield's saved settings are damaged, it keeps
  its last good settings (or its built-in protection), records one high-severity finding, and any
  change to it waits for you; it is never silently off.
- **Blocking again never shortens a block.** Blocking an address that is already blocked keeps
  whichever block ends later; only Unblock ends one early.
- **No trace of a release code is kept.** Approving "unfreeze with the organisation's release code" no
  longer stores anything derived from the code; the code is still checked when the change is applied.
- **Look-alike names are spelled out.** A keychain item or permission whose name uses look-alike
  letters is shown with its real characters beside it.
- **Re-trusting an agent stays with you.** An agent may not run `blackbox forget-agent`, and deleting
  kept prompt text always leaves one audit entry (what, how many, by whom, when; never the text).
- **The system protection helper's plan is signed on the new routes.** On the new routes the helper's
  plan is given out only for a fresh, one-time signed request, and its reports are proven by
  signature.
- **The SDK's security notes state their limits.** `docs/sdk/security.md` says plainly what a program
  running as you, or a sandboxed agent, can still do to events and spooled hook records.

## [1.9.2] - 2026-12-22

A fixes release for 1.9.1. It closes more of macOS's private app data to agents, reads two more
kinds of shell quoting the way the shell does, and makes the threat-graph sync and its status calmer
and more honest on slow or busy machines.

### Fixed

- **Private app data (macOS).** The hooks now refuse an agent's read of your Messages, Mail and
  Safari data and of macOS's privacy settings database, the same places the sandbox already closes.
  More of macOS 27's private app data is closed in both, and a Photos library is protected as a
  whole, not only what it holds.
- **Shell quoting.** Commands written with `$'…'` or `$"…"` quoting are read the way bash reads
  them, in Blackbox and in the OpenClaw bridge. A command Blackbox can not decode is treated as one
  it could not read, never as harmless.
- **Shell history** spelled in another letter case still counts as your history on disks that
  ignore letter case.
- **Node keys.** Every DKG node token counts as one of Blackbox's key files, and an uninstall keeps
  all of them.
- **Community reports** never name a host on your own network.
- **Threat-graph sync.** The dashboard asks the graph store less often and waits after a failure;
  a store recovery job starts only when there is a reason, never over a busy store, and says why it
  failed; the store's readers wait while it runs. `blackbox sync --wait` says what it waits for,
  re-reads the rules at most every three minutes and stops when the reads keep failing. A sync that
  starts no recovery job still refreshes the rules when they are due. The sync no longer tells you
  to re-run the installer for settings already in place, or gives advice that can not clear an
  alarm.
- **Honest status.** While the verified lookups answer live, the progress meter and `blackbox
  status` show the last full read's count with its date (with the year, and a date in the future
  flagged) instead of "stalled". Right after a node or store restart, an empty community read shows
  as "could not tell", never "0 reports". DEGRADED says why the last try failed. A verified asset
  that could not be read is read again at the next refresh and never called changed.
- **Slow stores.** The fingerprint check asks in batches a slow store can answer and splits a batch
  that timed out. Building the rules from the threat graph no longer keeps the graph store busy for
  hours: the store's own planner paired every record with every other in a few of its reads, so
  each read is now written so the store matches records directly, and the build finishes with the
  same rules.
- **Linux.** Finding the threat-graph node's process reads only each process's command line, so it
  no longer fails on processes it may not inspect. The check for agents registering as the password
  dialog reads commands run through `sudo`, `doas`, `pkexec`, `runuser` or `su`, and lines continued
  with a backslash, and costs nothing for commands that do not name polkit.
- **Trader Shield** tells its story without repeating your request.

## [1.9.1] - 2026-12-21

A fixes release for 1.9.0. Its focus is everyday agent work inside the sandbox: what used to be a
plain refusal is now a question you answer once, and the agent is told how to go on. It also closes
gaps found while testing 1.9.0 on real macOS and Linux machines.

### Added

- **Questions instead of refusals.** When the sandbox stops something an agent needs for ordinary
  work, the agent is told how to go on and you are asked on the Security page. Your answer can cover
  that one request, every agent of that type, or every agent; no answer within two minutes is a no.
  Too many questions from one agent end in a single summary.
- **Commands as an administrator.** When a sandboxed agent wants `sudo`, Blackbox asks you first,
  one command at a time, and shows the command and the folder it runs in. It runs through your
  system's own password dialog (on Linux, polkit), never a program the agent could change. You can
  set this to ask (the default) or block; it is never allowed without asking.
- **Keychain items (macOS).** An agent's keychain request goes through Blackbox one item at a time,
  in three modes you choose. An agent's own sign-in items are served without a question; the
  question names whose item it is.
- **Is the agent really sandboxed?** At the start of each agent session the dashboard asks the
  operating system whether the agent really runs inside Blackbox's sandbox, on macOS and Linux.
- **Shell startup files.** Agents may edit your shell's own start files (each edit is recorded
  with what it wrote), while any start file that is a link, and the files of editors and other
  tools, stay closed.

### Fixed

- **OpenClaw** reaches Blackbox again for its verdicts.
- **The dashboard.** Every dashboard read now needs the session key, as every change already did.
- **Open places.** Taking back an opened place closes it again.
- **Linux password dialog.** An agent may not register itself as the system's password dialog on Linux.
- **Copies and archives.** A copy or archive that deletes what it copies is judged as a change to
  what it deletes.
- **Agent launchers come first** in every kind of zsh, including login shells without a terminal,
  and Blackbox keeps its PATH block in place while you work.
- **Upgrades** restart the dashboard and the threat-graph reader, so they run the code just
  installed, and the installer checks it.
- **Installing from a clone** on a machine without Node installs Node instead of stopping without
  a reason.
- **Linux:** the sandbox check, the administrator commands and the process observer hold on more
  machine layouts, and one failed catch-up no longer stops the observer.
- Checks of long shell commands keep their time in step with the command's length.

## [1.9.0] - 2026-12-19

This release is about what an AI agent may reach on your machine: more commands are read the way
the shell reads them, more of your private places are closed, and the macOS agent sandbox refuses
far more. It also makes the dashboard harder to fool and the installer safer on small machines.

On macOS and Linux the system protection helper is now part of every new install. The installer
puts it in place as part of the one install, with no question to answer, checks it against the
release's manifest, and never replaces it with an older one; Blackbox does not install without it
(on Linux it runs as a systemd service). `blackbox status` says whether the helper is in place. The
helper enforces Network Shield (DNS and firewall); on Linux it also starts the agent sandbox.

### Security

#### Command checks

- **Shell history.** When your protected list names your shell history, reading it is refused for
  zsh and bash histories, atuin and mcfly.
- **git and gh sign-ins.** An agent may not read your git or GitHub sign-ins through git, its
  credential helpers or `gh`. Ordinary git and gh work still passes.
- **Keychains (macOS).** An agent may not delete, move, replace or link your keychains, or change
  which keychains your Mac uses.
- **git settings that run programs.** An agent may not write git settings or hooks that make git
  start a program later. One it adds to a repository during a call is taken back with a HIGH
  finding. A change made between calls, which may be yours, is kept and flagged.
- **Package managers and build tools.** An agent may not change the settings that make npm, yarn,
  pnpm, bun, Go, Cargo or Gradle run code later.
- **Editors and agent plugins.** An editor's settings that start programs, its extension folders,
  and Hermes' plugin folders are treated as startup items: an agent's write to them is refused.
- **Project agent settings.** An agent may change only a short list of harmless keys in its
  project's agent settings. A write Blackbox can not work out is refused.
- **Downloaded files (macOS).** An agent may not remove or forge the mark that makes macOS check a
  downloaded file. Switching Gatekeeper off or adding an exception is flagged.
- **Time Machine (macOS).** An agent may not hide your files from your backups. Switching backups
  off or deleting one is flagged.
- **Network Shield's settings.** Commands that take down Blackbox's firewall rules or DNS settings
  are refused in more forms. Cost: an agent that flushes, disables or reloads the whole firewall is
  now refused too.
- **Shortcuts and Automator (macOS).** A sandboxed agent may not run work through them, and scripts
  handed to `osascript` are read.
- **Paths.** Relative paths, wildcards, letter case and file tools of MCP servers are judged by the
  file they really name.
- **Lockdown.** Under Network Shield's lockdown, a call whose addresses could not all be read is
  refused.
- **Commands Blackbox can not read in full** are refused before they run.
- **Every check answers in time.** Every check made before an action answers within the agent's
  wait, and a check that breaks or runs out of time refuses the action instead of letting it
  through. This holds for the hooks and for the OpenClaw bridge.
- **Odd input.** Odd or deeply nested input no longer escapes a check, and one value Blackbox can
  not read no longer costs a check its other findings.
- **Local clients** of Blackbox always connect straight to it, never through a proxy.
- **Long commands are checked fast.** Checks of long or deeply built commands now take time in
  step with their length, so they answer instead of being refused for running out of time.
- **Agent settings folders** are recognised from any working folder and in any letter case.

#### Agents, hooks and the dashboard

- **Hook programs.** An agent may no longer rewrite the program that runs Blackbox's hooks or the
  command you use to start an agent. Blackbox compares them with what your install recorded, and a
  refusal says which check failed.
- **Hook events.** An event is recorded only when it comes from the agent's own hook runner, is
  credited to the agent that really ran the hook, and the hook runner accepts a verdict only from a
  dashboard it can verify.
- **Hermes' plugin list.** Hermes' saved plugin list is protected, and a refused plugin load is
  reported as HIGH.
- **Confirming a change.** When a change asks for your confirmation you are shown every part of it,
  in full and the most serious first, and your yes covers exactly that change. Saving one setting
  never changes another entry of File Shield or of the sandbox permissions, and a sharing choice is
  recorded only when the whole change is accepted.
- **Stored protection entries.** No shield's save (File, Network and Trader Shield, SSH access, the
  sandbox permissions) changes a stored entry it was not asked to change. Entries keep their place,
  and a new one never pushes another past the limit. A sandbox question names each project rule
  that goes or loosens beside a change made for everyone.
- **Entries not in force are shown.** Settings now lists every stored shield entry that is not in
  force, by its text and why, with a Remove button; a save refused at a list's limit names what to
  remove.
- **Pairing and approvals.** Pairing a browser or a companion app, and every change to the
  dashboard's settings, is checked more strictly. Another program using the dashboard's port is
  reported.
- **Dashboard memory (Linux).** Your other programs can no longer read the dashboard's memory.
- **Findings and audit logs.** A refusal is no longer lost in a flood of flagged findings. More
  forms of passwords and tokens are removed before a command is written to the audit log.

#### Threat graph

- **Changed records.** A verified record whose content changed in your local store is no longer
  believed.
- **Community reports.** Reports signed by newly made keys can no longer push trusted reporters'
  findings out of the community list.
- **Guarded store (macOS).** Blackbox's readers now go through a query-only service in front of the
  node's store, once it has proven itself. Sandboxed agents can not reach the store directly.
- **Node folder.** The guards protect the node folder your install recorded, not only the default
  one.
- **Local threat store.** The threat-graph node's store now listens on a port web browsers refuse,
  so a web page can no longer write to it. The installer moves an existing store there once, and
  says so if it could not. A store you run yourself on another port is reported, not moved.
- **A wiped threat list is never read as clean.** A lookup that finds nothing answers clean only
  while the verified records are still in the store, and a list that lost records is not believed
  until a full sync proves the drop or you accept it (`blackbox accept-listing`).
- **Updates (Linux).** An update installs only from the installer's repository and runs nothing
  from the checkout's git settings or hooks.

### Added

- **macOS sandbox: new switches, off until you turn them on.** A strict profile that refuses
  everything not on a measured list; a closed home folder, with only the agent's project and tools
  open; no access to your screen; and no mounting of disk images.
- **macOS sandbox: your terminal's privacy permissions.** You can now make an agent ask for its own
  instead of using your terminal's. By default agents keep using the terminal's, and the launcher
  tells you which ones.
- **macOS sandbox: Swift packages and Cargo.** SwiftPM works inside the sandbox. `cargo new` and
  `cargo init` make no `.git` folder there, unless you chose a version control in your Cargo
  settings.
- **Node memory alarm (Linux).** When the system stops the threat-graph node or its store for using
  too much memory, Blackbox records a HIGH event and health shows it for a day.

### Changed

- **At least 4 GB of memory for the threat-graph node.** The macOS, Linux and Windows installers
  stop before changing anything on a smaller machine; `--skip-dkg` installs Blackbox without the
  node. A smaller machine that already has Blackbox still gets its updates, and its node is left as
  it is.
- **Below about 8 GB the node runs lighter.** A new node and its store share one memory limit and
  sync fewer things at once. Running out of memory restarts only the store.
- **macOS and Linux: system protection is installed with Blackbox, not asked about.** A new install
  that can not put the helper in place (nobody at the screen, no administrator password, or a Linux
  without systemd) stops before changing anything and says what to do. An update never removes protection: if you cancel the
  password, the version you had keeps working.
- **Installed as a plugin from a catalogue.** When Blackbox comes in through a plugin catalogue,
  which can not install the helper, Blackbox says that system protection is missing and how to
  finish it.
- **Updates and other plugins.** An update no longer turns a plugin off because a download failed.
  If another plugin can not be built, only that plugin is set aside, and the update says so;
  Blackbox itself is never switched off by an update.
- **Packages.** The Python and npm packages Blackbox ships with are updated, including Pillow 13,
  MCP 2.3 and aiohttp 3.14.5, and an update now brings every package to the version shipped. If
  another plugin needs an older version of one of them, the update turns that plugin off and tells
  you.
- **Manual install** now needs `uv` and Python 3.14.
- **Installs and updates keep your work.** The installer repairs a broken Blackbox where it is,
  never deletes an old checkout or unsaved work, and changes a checkout only when it can prove it
  made it. An update never changes a checkout that holds work of its own, and a shallow install's
  update is no longer stopped by history it can not see. An install no longer stops on a `hermes`
  command that belongs to another checkout. The threat-graph node's folder moves whole or not at all.
- **Install lines** on macOS and Linux all name `https://`.
- **The node's own auto-update** stays off, also when its settings already had an entry.
- **DNS Shield** texts say which programs it covers.
- **DNS Shield's lists.** The HaGeZi list downloads from its new address, and a chosen list that
  downloads nothing now says it blocks nothing instead of looking switched on.
- **A broken or shrunken list download** keeps the last good copy and says so. If a list really
  became smaller, you can accept the new size (Blackbox asks you first).
- **WhatsApp bridge.** It reinstalls its packages once after the update. Photon users run its
  install step again.
- **Linux installer: the dashboard.** It starts through your systemd user service, with no second
  copy beside it.
- **First download.** A fresh install holds packages it can not look up until the threat graph's
  first download is done. A graph that is held back from updating is shown as something to act on.
- **Private files.** The services the installer writes now create files only you can read.
- **Password prompts.** A prompt that could not be shown no longer counts as an attempt. A machine
  without a screen asks in the terminal.

- **MCP servers.** A redirect to a different site is no longer followed: set the server's final
  address. Sign-in stops when the server answers its sign-in details with an error (5xx) or "too
  many requests" (429), instead of trying the older method; an older server that publishes no
  sign-in details must name its own address as the issuer.
- **Dashboard sign-in through a company provider.** The signing-key address must not redirect.

### Fixed

#### macOS agent sandbox

- Refuses the private data of Mail, Messages, Safari, Contacts, Calendar, Notes, Reminders, Photos
  and other apps, also when your terminal has Full Disk Access, and macOS 27's new place for
  privacy settings.
- Refuses reading or copying a browser's cookies and saved sign-ins.
- Refuses driving other apps, typing or clicking for you, and asking for your administrator
  password.
- Refuses the camera and microphone while they are blocked. Cost: no sound inside the sandbox.
- Refuses the system's screen-capture service. This protection is partial.
- Refuses capturing network traffic, and the control sockets of more virtual machine and container
  tools.
- Refuses handing work to programs outside the sandbox: terminal and editor sessions, system
  services that start work on request, and other vendors' background services.
- Blocking the keychain now takes effect, and a sandboxed agent can not add, replace or move one.
- Refuses writing git hooks in a repository, its submodules and worktrees. Cost: tools that install
  hooks (pre-commit, git-lfs, husky) must run in your own terminal.

#### Linux agent sandbox

- The Linux launcher keeps every closed place closed while the agent runs, or starts no agent.
- The Linux sandbox closes whole folders where it can, keeps the folders above them in place, and
  closes a place behind a closed folder too. One setting accepts a place open, and that choice
  survives every other save.
- A place written to while it was open is reported. Your own save of a closed file raises no alarm.
- Programs in the arm64 Linux sandbox can rename files again.
- An open place you accepted that can no longer be read is kept and listed, never dropped.

#### Dashboard, node and installer

- `blackbox uninstall --purge --remove-host` also takes back the tools, environments and caches the
  install added inside a Hermes home you already had. Every other part the install added there is
  kept and named, with its size and the command that removes it.
- Pairing a browser works in an installed copy, not only from a checkout.
- Long commands are checked faster when they can not concern a keychain.
- Linux: installing again keeps a node that restarts once while it reopens its store.
- A node that is busy is shown as "could not tell" for the community report count, not as 0, and a
  low count just after a restart no longer undoes a finished first download.
- The code a curator confirms still works when they take a moment to type it.

## [1.8.0] - 2026-12-04

### Security

Fixes from an independent security review of the engine (2026-12-03 and 2026-12-04) and from the
test rounds before it. Each one closes a way an agent could get past a protection.

- **Protected files.** A protected file is now refused when it is reached through a recursive
  search or a glob over a folder that holds it, an `awk` program that names it, a reader given an
  output option, a `tar` archive however its archive is written, an upload option glued to its
  file name, or the repository's history (`git show`, `git log -p`). Every shell spelling of the
  home folder is read as the home folder, and any command that names a default protected secret
  counts as reading it.
- **Commands hidden in values.** A command placed in a variable's or an option's value, or in a
  nearby spelling of one, is judged like the command itself. An `ssh` command that may act on this
  machine is judged as local; one that runs only on another machine is not judged as a change here.
- **Stopping Blackbox.** More ways of stopping Blackbox are refused: the service wrapper, a bare
  unit name or a unit glob, `killall -m`, code that kills from the process list, and an agent
  started with its hooks switched off. A write to Blackbox's control API or to the node's rule
  store is seen however the client's flags are written.
- **Hooks.** Blackbox's hook is guarded in every config home an agent was pointed at, not only the
  default one.
- **Package installs.** Every way an agent names an install reaches the threat-graph check:
  pipenv, pdm, rye, bun's alias, a workspace add, packages named by `--with`, and an option placed
  before the subcommand. An "allow once" for an unchecked install covers exactly the command you
  saw. A host written as a number is looked up whichever program connects to it, and a listed IP
  address reached through another spelling of the address matches its rule.
- **Text scans.** A payload in the middle of a very long text is now read (before, only the start
  and the end were), and a text too long to read in full says so instead of reading as clean. A
  phrase split over two lines of a tool's JSON result, and tool output carried inside a user turn,
  are scanned for prompt injection. More secret shapes are scrubbed from logs and reports.
- **Fail-safe checks.** A failure inside the pre-tool check never lets through what is refused in
  every mode, and the approval gate refuses a body it cannot judge instead of passing it on.
- **Sharing.** An agent can no longer give your consent to share through the report command. A
  stored report is sent only to this node's graph and only in a report's shape.
- **Agent sandbox.** Every agent sandbox closes SSH private keys under any name (public keys stay
  open) and AWS credentials. On Linux the sandbox launcher keeps no way around the closed places,
  a terminal behind a wrapper is not opened, and a mark that cannot be read is not reported as
  "enforced". Three sandbox brokers no longer act on what an agent names before or after the check,
  and a program is judged for stopping only once Blackbox holds it, so a reused process number
  cannot get another program stopped.
- **System protection helper.** Root runs only the helper it checked itself, through the system's
  own `sudo`, and forgets the password. A cgroup folder named to break the firewall script never
  reaches it, and local UDP is closed too. The helper's watches keep what matters when a list is
  cut, say when they could not tell, and look up listener owners within one budget per pass.
- **Logs.** A flood of flagged calls no longer rolls a serious finding out of the findings log,
  the protection log is checked under the append's lock, and one bad stored kill-list entry is
  dropped while the rest of the list stays in force.

### Changed

- **A package the threat graph could not answer for is asked about, never passed as clean.** While
  the graph's first download is unfinished, a package with no entry is "not checked": in Block
  mode you are asked before the install runs. "Not checked" is shown only for installs the lookup
  found nothing for.
- **An agent home's copy of the plugin is refreshed when its content differs from the engine's.**
  Before, the check compared file dates and the version, so a code-only update could leave an
  agent running the old engine.
- File Shield's pages say what happens to the paths protected by default: refused in Block mode,
  flagged in Audit mode. Files and folders you add yourself are refused in both.
- The community count says "machines", which is what it counts.

### Fixed

- The installer's final check waits up to two minutes for a DKG node that is restarting instead of
  rolling the whole install back.
- The installer warns when a machine has less memory than the threat-graph node needs.
- Health no longer says the sync failed when the whole graph is compiled into rules.
- The graph search finds an exact name or value at once.
- A record holding a line separator or a lone surrogate character is written and read back.
- An agent is found by its home, not by a dot-folder in the folder it runs in.
- A proven-sandboxed session may sweep a folder above a protected item; the item itself is skipped.
- File Shield shows the paths Blackbox protects from install.
- A failed full check that the core rules still refuse leaves its traceback in the log.
- **Linux: the installer wrote a broken PATH into Blackbox's services when Node came from nvm.** The
  DKG node's service read `/.nvm/...` instead of your home's `.nvm`, failed to start, stopped the
  node the installer had started, and the threat rules were never compiled. Paths are now written
  as found (FIX-0615).
- Installing or updating Claude Code (`claude install`, `claude update`, `claude doctor` …) is no longer
  reported as "Claude Code is running without Blackbox": those commands start no session (FIX-0613).
- Cline's Blackbox plugin now waits for Blackbox's answer as long as the hook may take: it gave up
  after 2.5 s, so on a busy machine a refusal that came later let the tool run (FIX-0612).
- When Blackbox installs a package for a sandboxed agent, it now finds an npm that lives only under
  nvm, at the Node version the person's shell uses (FIX-0611).
- The agent coverage page shows a partial test run as "Partly tested" and a failed one as "Tested —
  did not pass", instead of plain "Tested" (FIX-0610).
- A watch-list hit counted when Blackbox installs a package for a sandboxed agent now names that
  agent, not "hermes" (FIX-0609).
- After a wrong sudo password, `blackbox approve` can be run again at once for the same waiting
  change, instead of saying "nothing to confirm" until it expires (FIX-0608).
- A change waiting for the person's approval now says whether it is a privacy choice (keeping
  prompt text, sharing reports) or a loosening of protection (`kind`), so a companion app no longer
  tells them apart by the wording (FIX-0607).
- On Linux the system protection helper now watches the program folder of every Node version
  nvm installed, so a program an agent's `npm install -g` leaves there is reported and named
  (FIX-0606).
- Network Shield no longer names a login item "(null)" when macOS reports it without a name or a
  program: it reads as an unnamed item, or by its program (FIX-0605).
- A `git commit` (or `git tag`, `gh pr create`) whose message mentions a shell startup file or
  a LaunchAgent is no longer refused as a write to it; a real write on the same line still is
  (FIX-0604).
- A verified-graph sync that is still loading is no longer cut off after a fixed hour: past its
  wait it goes on while the graph still arrives (up to 6 hours). A sync that stops before the graph
  is complete now shows in `blackbox status` and the dashboard as needing attention, instead of
  "ok" (FIX-0603).
- `blackbox uninstall` now names the agent sessions still running in the agent sandbox and says
  to close and start them again: a running program keeps its sandbox until it exits (FIX-0602).
- Seed-phrase detection now stays on in a Windows checkout, where git writes its word list with
  Windows line endings; a changed word still switches it off (FIX-0601).
- Right after you turn community sharing on, the wait to be admitted to the community graph is now
  a calm note for the first 30 minutes, not a red "needs attention"; it turns red only if the
  admission has still not arrived after that (FIX-0600).
- On an engine that runs a bare Python with its libraries supplied from outside it (a bundled
  engine), the coding-agent hooks' launcher now runs the engine's own Python, which can read your
  config. Before, it named only the bare one: while the dashboard was down, the hooks' local check
  could not read your settings, so calls Block mode refuses (reading an SSH key, editing the
  agent's hooks) passed.
- An edit of Blackbox's hook command inside a coding agent's hooks file (Claude Code's
  `settings.json` and the like), as an edit or a multi-edit, is refused like a rewrite of the file.
  Before, only an edit that named Blackbox was refused, so changing the command's runner let the
  hook stop working. An edit of the agent's own settings in that file is still the person's.
- On a machine without `lsof` (a plain Linux install), the dashboard's login service now takes
  its port over from the copy setup started. Before, it could not tell what held the port and
  failed "address already in use" every 10 seconds for good. Blackbox still stops only its own
  dashboard on that port, never another program.
- When a coding agent's hook finds no Python to run with, the agent still goes on, as before, but
  it no longer happens silently: the next look at the hooks records a HIGH finding ("An AI
  agent's actions went unchecked") with the time, and Blackbox rewrites the hook launcher with
  the Pythons there are now.
- "End session" in Network Shield's remote access (macOS, system protection helper) now ends the
  programs the session started as well, not only its connection: a shell or a miner an intruder
  left running no longer survives it. A request the helper could not carry out at once is tried
  again every few seconds until the session ends, instead of only once. This needs the next
  helper release.
- When the node's local copy of the threat graph is damaged and will not open (for example after
  the disk filled up), Blackbox now says so plainly, in `blackbox status` and on the dashboard,
  instead of "the DKG node is starting" or advice to stop and start it, which never helped.
- Self-protection now refuses a `kill` whose targets come from a process lookup that picks
  Blackbox's own programs (`kill -9 $(ps … | awk '/blackbox dashboard/…')`, `` kill `pgrep -f
  dashboard` ``). Before, those process numbers were not in the command, so the kill passed. A
  lookup that picks only other programs (`kill $(pgrep -f 'npm run dev')`) is still allowed.
- File Shield no longer accepts the operating system's own folders or anything inside them
  (`/etc`, `/usr`, `/System`, `/Library`, `/bin`…), however the path is written: `~/../../etc` was
  accepted as `/private/etc` and cut every sandboxed agent off from secure web connections. The
  folders `/Applications` and `/opt` are refused as a whole; one item inside them can still be
  protected. An item like this already on the list is dropped when the list is read.
- Network Shield's overview no longer says DNS Shield, the firewall or the system protection
  helper are on after you switched them off or removed the helper. A protection shows as on only
  while your settings want it and a fresh report from an installed helper says it is in effect.
- A protected path with an accented letter (`~/Café`, `~/Résumés`) is now refused however a tool
  call writes the accent. macOS opens the same file whether é is one character or e plus a
  combining accent, but the check compared the bytes, so the other spelling passed.
- An npm install by version range (`npm install pkg@~1.2.3`, `^1.2.0`, `">=1.2 <2"`, `1.2.x`) is
  now checked against every listed malicious version the range could install. Before, only the
  exact version and whole-package entries were looked up, so the range passed. A dist-tag such
  as `latest` is still not resolved.
- Network Shield's Exposure rates a service the network can reach that a script interpreter or
  shell serves (Python, Perl, Node, `sh`, `nc`…) as "check it", and its new-listener alert to
  match. Before, `python3 -m http.server` with the system Python read "low — part of macOS",
  because the interpreter is signed by Apple. A local-only server keeps its rating.
- Only one Blackbox install runs at a time. A second run, from another window or the terminal,
  stops before changing anything and says another install is running. A lock left by an install
  that crashed is taken over.
- A failed install now really puts the machine back. Before, it said "nothing was left behind"
  while it kept the agent sandbox's PATH lines in a `~/.zshenv` it had created, and everything it
  had added inside an agent folder that existed before the attempt (an environment and package
  cache, about 1.9 GB). Every shell startup file the sandbox writes to is now saved before the
  attempt and restored, and new entries in the agent folder are removed.
- The protected files Blackbox starts with name Blackbox's own folders where this install keeps
  them. An engine whose home is not `~/.hermes` showed `~/.hermes/blackbox/*` (a folder that did
  not exist), and an agent's read of its real settings and records was not refused. A list you
  set yourself is unchanged.
- On a machine without git (a fresh Ubuntu install has none), the installer now says "git not found"
  and how to install it, instead of telling you to check your internet connection.
- The end of a successful install no longer tells everyone "one step left: connect your agent to
  an AI model". When Hermes is only Blackbox's own runtime it says nothing about a model and
  calls it Blackbox's runtime, not "your Hermes". When Hermes is your agent, it says Hermes has
  no model yet and that coding agents Blackbox protects use their own.
- While the dashboard is down, the hooks' own judgement now loads add-ons the way the dashboard
  does. An add-on that imports the plugin through its package entry failed to load there, so the
  places and checks it adds were not enforced while Blackbox was stopped.
- A kill by process name that reaches Blackbox's own programs (`killall python3`, `killall node`,
  `pkill -x python3`) is now refused by the hooks, not only by the agent sandbox. Blackbox's
  processes are known by every name the system matches, and the node's helpers count as its own.
- When the engine is run through a stable link and keeps `hermes` in its own `bin` folder, the
  services' launcher now names `hermes` through the link, not the copy an update replaces.
- The install check no longer says the DKG node "answers but runs outside its service" right after
  reporting that the node does not answer; which service runs it is said only of a node that answers.
- The Docs page on what Blackbox protects in each coding agent now names the running engine's
  version. The registry's own version is shown as what it is: the Blackbox version its last
  recorded test ran with. Before, a newer engine read as "Blackbox 1.5.0".
- A Hermes that is only Blackbox's own runtime (the engine run through a stable link, or from
  inside an app bundle) is no longer listed among the person's agents in the sandbox's agent list,
  nor picked by the sandbox default. A Hermes the person runs is listed as before.
- An agent's hooks and its sandbox are two switches, and Blackbox now says so. The agent list
  shows whether the sandbox still starts each agent. Stopping an agent's protection says, before
  you confirm, that only its hooks stop and its sandbox stays on.
- Uninstall now takes back `~/.cache/blackbox` (the hooks' spool folder) once it is empty. It also
  removes a shell startup file (`~/.zshrc`, `~/.zshenv`) that Blackbox created for its PATH block
  when nothing but that block was left in it. A file you had, even an empty one, stays.
- The protected-agents list (`/api/agents`) no longer shows a coding agent (Claude Code, Codex, …)
  beside Hermes and OpenClaw. Coding agents are listed with their hooks (`/api/agent-hooks`).
- The first seconds after a fresh install now read as "Setting up: the verified threat graph is
  loading for the first time", not "UNPROTECTED: the threat ruleset is empty — run `blackbox sync
  --wait`". A first sync that never shows progress still raises the alarm after 20 minutes.
- A glob tool (Claude Code's Glob, Gemini's and OpenCode's glob, Cursor's glob_file_search) that
  lists a protected folder such as `~/.ssh` is now judged like a search over it. A glob that
  cannot name a protected file (`**/*.py` under your home) is still left alone.
- A `config.yaml` that cannot be read now raises a health item naming the error and its line:
  "config.yaml could not be read (…): Blackbox keeps the last good settings". Before, the last good
  settings were kept silently, and a broken edit looked applied.
- The questions that confirm a weakening change now use the names on screen, such as "Stop
  protecting Claude Code" and "Turn off Sensitive file access detection", not internal ids.
- The installer no longer warns that enabling the plugin failed when the plugin is enabled. It
  judges the step by whether the plugin ends up enabled. When it really is not, the warning now
  shows what the command said.
- A refusal by a shield is now introduced by that shield's protection, for example "refused by
  Network Shield's agent network lockdown". Before, it said "refused by Blackbox's
  self-protection".
- The verified threat graph's sync label is now in plain words ("Downloading", "Up to date",
  "Offline: the node is not answering"), not "VM syncing", the DKG's internal tier name.
- The finding that an agent's hook found no Python now says whether checking has resumed. While it
  has not, the fix it names is one every install has (reinstall Blackbox, or the app that installed
  it), not `blackbox setup`.
- Blackbox's own Python processes (setup, the dashboard and curator services) keep their bytecode in
  Blackbox's home, which uninstall deletes. They no longer write Hermes's shared
  `~/.cache/hermes-pycache`, which uninstall could not take back.
- Right after a fresh install, health no longer raises "my node is stale: the local ruleset is old".
  A ruleset that was never built is not old: the "Setting up" item says what is happening.
- A network listener served by macOS's own Python is now rated at least "check" on a real Mac too.
  The program macOS reports is the framework's `Python.app/…/Python` (capital P), which the
  interpreter match missed.
- `killall node` and `pkill node` are now refused on an install whose node lives where the installer
  recorded it. Blackbox's own-process list looked for the node's pid file in the fallback folder,
  so the node was not on it.
- The sandbox picker no longer offers Blackbox's own runtime as "Hermes agent — supported". When
  the only Hermes is the engine's runtime, it reads "not installed on this machine yet", like any
  agent you have not installed.
- The installer judges the plugin-enable step after your agents are protected, which also enables
  the plugin. It warns only when the plugin is still not enabled at that point.
- A failed `blackbox setup` in an agent home that held nothing of yours yet now removes everything
  the attempt left there: Hermes's start-up folders, its default `SOUL.md`, its logs and
  Blackbox's engine-link record. It no longer says nothing was left behind while they stay.
- An agent can no longer switch Blackbox off by editing where its hook is registered in the
  agent's hooks file: renaming the hook event or the `hooks` key, narrowing the matcher, or leaving
  the file unreadable. These are now refused like an edit of the hook command itself.

### Added

- `blackbox attach --refresh [HOME ...]` checks each agent home's copy of the plugin against the
  engine and refreshes any that differ. It exits non-zero when a copy still does not match.
- Blackbox flags an agent that saves your secrets in its own state files.
- The threat-graph node is paused before it fills the disk and resumes once there is room.
- Stop really stops Blackbox, once you confirm it: protection is off everywhere until you press
  Start, and health shows "Blackbox is stopped" the whole time. An agent cannot confirm it for you.
- On Linux a sandboxed agent can open a folder (`xdg-open <folder>`, `gio open <folder>`): Blackbox
  shows it in your file manager, as macOS does in Finder, under the same "Open apps" permission
  (FIX-0616).
- The dashboard's Settings now has "Keep the text of your prompts" and "Keep agent history for" under
  Agents; turning prompt text on asks for your approval (FIX-0614).
- `blackbox sync --rebuild-store` rebuilds a damaged local threat-graph store: it sets the damaged
  copy aside (never deleted; the message says where and how big), starts the node with an empty
  store, and the graph downloads again (this takes hours). It refuses a store that is not damaged.
  Nothing is rebuilt by itself.

- A program that ships this engine and runs it through a link that stays put while the engine
  behind it is replaced can name that link in `BLACKBOX_ENGINE_LINK` when it runs
  `blackbox setup`. Setup records it, and everything Blackbox writes for later names the link,
  never the copy an update replaces: the login services, the coding-agent hook launcher and the
  agent sandbox's tools. Before, replacing that copy left the hooks with no Python, so every
  agent call passed even in Block mode.

## [1.7.3] - 2026-11-30

### Added

- Network Shield refuses the verified graph's address-and-port threats (endpoints) on Linux: the
  exact address and port is refused, never the whole address, so a shared host's other services
  stay reachable. An address in your own network, or one on your allow list, is never refused.
  The helper holds every pair in one nftables set (225,000 load in about half a second). On
  macOS the card says these are not refused yet; listed addresses and domains still are.
  Network Shield's list now honours a source's withdrawal: the newest record from each source
  decides, as everywhere else in the engine.
- The helper's integrity check asks the kernel directly whether each of its sets still holds an
  entry, in about a millisecond whatever the sets hold (the `nft` program took 1.7 s per lookup
  once a set held the graph's endpoints).
- Skill and injection records in the bb format protect. A bb skill record names a malicious
  skill by its registry name and by the canonical hash of its content, and either one matches:
  a renamed or re-uploaded copy of the same skill is caught too. It is a malicious listing for
  every version, never shown as a historical report. A bb injection record's pattern is
  checked like a July one, through the same bounded matcher, so no pattern can hang the scan.
- Package records in the bb format protect. A bb package record (ecosystem, name, the affected
  versions, advisory ID and kind) gives the same rule a July package record gives, so the two
  merge. A record that lists its affected versions covers only those, in every spelling of the
  release; one that covers every version, or a range this reader can not evaluate, covers the
  whole package, and an install with no version is checked against it too. As before, a
  vulnerability listing flags and never blocks; malware may block.
- Corrections in the bb record format. A curator correction can now suppress a whole threat for
  every source in both record formats (its entity, with the type and value it is derived from),
  one source's record, or a July record, and a later correction can restore it; the latest
  decision per target counts. After the legacy pin a bb correction counts only with a quorum-signed
  envelope naming its target and its action, so a signed suppress can not be replayed as a restore.
  The July corrections keep working as before.
- The verified graph's ip:port endpoint records now protect. Blackbox skipped every record of
  this type (224,825 published, from Maltrail). A tool call that reaches a listed address on its
  listed port is matched: a URL to the address (its own port, or 80 / 443 for http / https), an
  address written with its port, or `nc`, `ncat`, `netcat` or `telnet` given the address and
  port. The match is the exact address and port only, never the bare address, which may be
  shared hosting.

### Changed

- Blackbox's curator tooling writes the bb record format only. A promoted package or address is
  written as a bb record (with its entity, source and lifecycle), and a correction as a bb
  correction whose signed payload carries its decision time and, for an address, the whole
  threat as a target, so one correction covers every source in both formats. A correction can
  now restore as well as suppress. The July format is read, never written again.

### Fixed

- A package the verified graph lists is caught again by the live lookup. The lookup that reads
  July and bb package records together timed out on a real graph store (over 60 seconds), so it
  found nothing; it now answers in about a hundredth of a second. Found on the dev node before
  release.
- An address the July records file as a domain (169.254.169.254) is judged as the address it is:
  one in your own network is never flagged.

- A verified-graph source's withdrawal is honoured. A source that drops a threat adds a newer
  record marked withdrawn; before, an older active record from the same source still made a rule.
  For each source and threat only the newest record now counts, on the per-call lookup and in the
  compiled ruleset alike, and a threat another source still lists stays listed.
- An address in someone's own network is never a threat rule. The verified graph holds a few such
  records (a home-router address, the cloud metadata addresses, addresses in the carrier and VPN
  range 100.64.0.0/10, IPv6 link-local endpoints), and each became a rule that could flag or block
  a person's own router, VPN or cloud machine, including in Network Shield's list. Private,
  shared, loopback, link-local, unspecified, broadcast and multicast addresses, and malformed
  addresses, are now left out on every path that reads the graph, in both record formats.
- A fresh install with npm 12 sets up the DKG node again. DKG 10.1.2 brought esbuild, whose
  install script checks its platform binary, and the installers did not allow it, so the node
  step stopped and the install rolled back. Both installers now allow exactly the install
  scripts the pinned DKG package's tree has, and a test holds that list to a recording of the
  tree, so a DKG pin change can not drop one silently.
- On an engine whose own Python is a bare interpreter, the coding-agent hooks now run a Python
  that can read the person's config. Before, while the dashboard did not answer, the hooks'
  own judgement could not read `config.yaml` and judged on the defaults, so Block mode let
  calls through.
- The installer's disk check asks for 20 GB on a fresh install (was 8 GB). The first full
  threat-graph sync stores about 16 GB, and the check runs before it, so a machine with 8-16 GB
  free passed and then filled its disk while syncing. It now says why it needs the space.
- A protected path written relative to the folder an agent works in (`../`, or after a `cd`)
  is judged where it really is, the same as its `~` or absolute form.
- The dashboard reads a coding agent's hook event up to the same size limit the hook reads
  (`hook_payload_limit_mb`), and the hook sends it as UTF-8. A large event the hook had read
  whole was refused by the dashboard and then judged by the hook's own fallback.
- A multi-edit (Claude Code's `MultiEdit`) of Blackbox's own settings is judged edit by edit,
  like a single edit. Its edits were read as one block of text, so a change inside Blackbox's
  section was not seen.
- Turning community sharing on from the dashboard waits for the person's approval, like any
  change that turns protection down: it records their consent and sends reports off the
  computer. Turning sharing off now records the withdrawal in the consent record.

## [1.7.2] - 2026-11-28

### Security

Found in an external review of 1.7.1 and reported privately. Thank you to the reporter.

- **More kinds of credentials are kept out of the audit log.** Authorization headers of any scheme,
  `Basic` credentials, short passwords (`password=abc1`), quoted passwords with spaces, the password
  given to curl's `-u` option and in a URL's user information are now redacted, as are a finding's
  title and sighting. Ordinary text such as `max_tokens=4096` or `docker run -u 1000:1000` is kept.
  Same rules in the OpenClaw bridge.
- **Network lockdown treats cloud metadata as outside this machine.** Under agent network lockdown,
  link-local addresses (`169.254.0.0/16`, `fe80::/10`, also written inside IPv6) and the named
  cloud metadata services need an `allow` entry like any other host; loopback and the local network
  stay reachable. A call naming more hosts than Blackbox reads in one call is refused under
  lockdown, and `localhost` URLs are no longer refused as unreadable.
- **The system protection helper and Blackbox must share a key.** With no key file, Blackbox now
  refuses the helper's reports, and the helper refuses every plan, as it already did for a damaged
  key. Every published helper writes its key at install; an older source build is shown as not
  paired, with how to fix it. The helper's side takes effect with the next helper release.
- **A verified rule always wins over a community one with the same key**, in every rule table
  (injection, escalation, file access and skill rules too, not only packages and indicators).

### Changed

- The READMEs' "what Blackbox covers" sections list what is supported on each platform and drop
  the list of protection limits; the threat model keeps the full picture.

## [1.7.1] - 2026-11-27

### Fixed

- **A line break ends a command, so prose is no longer read as packages.** A Markdown file holding a bare
  `npm install`, then a JSON example or a sentence with "at" on the next lines, was refused as installing the
  npm packages `name` and `at` (CRITICAL). The shell lexer read a line break as a space; it now ends the
  command as the shell does (`&&`, `|` and a `\` continuation still carry on). A real two-line script is read
  right too. Same change in the OpenClaw bridge.

## [1.7.0] - 2026-11-27

### Added

- **One Security page for everything that limits your agents** (`/security`, in the header menu). It has
  the protection mode, what agents may do (every permission, for every agent, one agent, one project
  or one agent in one project), the threat checks, the hook size limit, and the rules that are
  always on. Every setting explains itself where you change it: what the agent may do when it is
  allowed, what it meets while it is blocked, what can go wrong if you relax it, its strict default
  and when a change applies. Loosening anything still waits for your approval. The protection mode
  and threat checks moved here from the settings menu, which now links to this page.
- **More limits you can relax per agent**, each blocked by default:
  - opening apps you installed yourself;
  - adding things that start by themselves (for an agent outside the sandbox);
  - editing your shell startup files (Blackbox's own line in them stays protected);
  - `sudo` changes to system folders;
  - skill installs that name no publisher while a curator kill for a whole publisher is in force.

  You can now also **block** packages with known vulnerabilities per agent (they are flagged, not
  blocked, until you do). Inside the sandbox, startup places and shell startup files stay closed
  whatever you set.
- **The hook size limit is a setting**: 4, 16 or 64 MB (16 by default). A tool call over the limit
  can't be checked, so it is refused.
- **The docs page has a "Your security settings" section**, built from the same list the Security page
  and the checks use, so it shows what the engine does today.

### Changed

- **Switching to Audit from the Hermes desktop app's page needs one press.** After you approve the
  switch, the page finishes it by itself.
- **The docs page now says what Audit mode really does.** It no longer says Audit stops nothing: a few
  rules refuse in every mode, and the page lists them. Opening apps, severities (`info` included),
  community reports (kept in the verified graph's shared memory) and vulnerable packages are
  described as they work now.
- Sharing consent never expires: a change to the reporter terms doesn't ask again (owner decision,
  2026-11-27; this is how it already worked, now written down).

### Fixed

- **A huge single-word tool call no longer stalls the check.** A 900,000-character call of nested JSON made
  the shell reader take minutes (each quote and brace re-read the whole word); it is read in one pass now.
- **Spelling a command differently no longer hides it from Blackbox.** Quoting or escaping (`~/.s"s"h`,
  `r''m`), brace expansion, `${HOME:-…}`, `$(echo ~)`, subshells, or a Windows path elsewhere on the line no
  longer hide a protected file or an SSH-key write. A harmless command before a dangerous one no longer hides
  it, and quoting or splitting `rm -rf` flags, or adding `sudo`, no longer slips past.
- **A package is recognised however its install is spelled** (quotes, `>=`, `~=`, extras, `pip3.12`,
  `bun install`, `yarn global add`), and `-r requirements.txt` is no longer taken for a package.
- **Padding a long text, or flooding it with decoy domains, no longer hides an injection phrase** or a bad
  address, wallet, IP or hash.
- **Windows-style and doubled-slash paths and macOS's `/private/etc` are recognised as sensitive.**
- **A rule from an unknown source can only flag, never block**, and a mistyped `protected_paths` setting
  keeps the default protected paths.
- **PowerShell commands get the shell checks**, and OpenClaw agents get the same shell-command judgement as
  Hermes when Blackbox cannot answer.
- **A failed curator read no longer brings revoked threats back**, and corrections need curator signatures in
  normal refreshes once curator roots are pinned (today's graph compiles exactly as before).
- **No rules are skipped or cut off when Blackbox reads the threat graph**: injection, skill and correction
  rules are no longer skipped when several assets are read together, and community reports, curator
  statements, manifests and kill lists are no longer cut off at 1,000.
- **A package lookup whose answer may have been cut off reports "could not tell" instead of "clean".**
- **The optional fallback index reads whole assets, respects later corrections, and keeps rules found in more
  than one asset.**
- **`blackbox sync --wait` reports done only when the catch-up is really done.**
- **One reporter can no longer push out another reporter's report by reusing its address**, and a promoted
  report signed for another graph is ignored.
- **"Could not tell" is kept when the rules are saved and loaded again.**
- **Agents in the sandbox can no longer get Blackbox to open an app they built themselves.** Agents can open
  only apps root installed (system apps, and apps an installer put in /Applications as root). An app you
  dragged into /Applications yourself is owned by you, so agents can no longer open it.
- **Agent lockdown and your block list see every way of writing an IP address in a link** (IPv6 in brackets,
  whole-number and hex IPv4), and an all-number "domain" such as `999.1.1.1` is refused when you add it.
- **Setting an environment variable, or making the sandbox's check file unreadable, no longer takes an agent out
  of the sandbox** or marks it as sandboxed.
- **One bad line in a shield's settings no longer switches off the rest of that setting**; the card names the
  lines it skipped.
- **One agent can no longer borrow another agent's sandbox permissions**: the asking agent is found from its
  own connection.
- **Old, replayed or unsigned reports from the system protection helper are refused**, and a damaged helper key
  is reported as broken instead of "no key".
- **Fake "Blackbox" startup items are no longer rated safe.**
- **If the firewall fails to load its rules once, Blackbox keeps trying** and keeps the previous rules in place
  meanwhile. Turning DNS Shield off always gives back every network's own DNS servers, even after a switch-on
  that failed half-way.
- **The Network Shield card no longer shows a protection as on after another program removed its rules.**
- **On macOS, connections to blocked addresses fail at once instead of hanging for up to a minute**, and on
  Linux a sandboxed agent starts only after its own network rules are in place.
- **A coding agent's tool call too large or malformed for Blackbox to read is now refused**, never allowed
  unchecked (actions only; observing events still pass). The readable size went up from 1 MiB to 16 MiB.
- **Gemini CLI's read-many-files tool has every file it names checked**, and PowerShell tool calls (Copilot CLI
  and Claude Code on Windows) are checked like any shell command.
- **Raising a severity floor written in capitals now asks for your approval** like any other weakening change,
  and changing protected paths asks when the current list cannot be read.
- **A kill-list entry held for 24 hours now takes effect when the hold ends**, and a publisher-wide kill
  matches whatever case or spacing the publisher is written in.
- **A watch rule set to block still blocks when Blackbox cannot save its hit count**, and counting never holds
  up a call.
- **An override set with stray spaces can be removed the same way.**
- **Switching to Audit from Hermes Desktop now waits for your confirmation**, the same as in the dashboard.
- **An agent's Blackbox folder can no longer go missing when two attaches run at once.** Every attach and
  detach takes one lock, stages under its own name and puts the old copy back if the swap fails.
- **A bad number in a dashboard request can no longer tie up the dashboard**, and other web pages can no
  longer show the dashboard inside a hidden frame.
- **Agents you switched off stay in the agent list** so you can switch them back on, and the dashboard
  switches protection only for agents it found on this machine.
- **Hermes profiles in custom, Docker and Windows locations are found**, and deleted profiles are skipped.
- **A log record written while another process held the log lock is no longer lost.**
- **Your questions to the Blackbox assistant no longer show in the system's process list.**
- **Placeholder keys in `.env.example` files and mock secrets in tests are no longer blocked.** A value
  shaped like a key but carrying no randomness (`sk-xxxx…`, `sk-ant-your-key-here`, `AIzaXXXX…`, AWS's
  documented `AKIA…EXAMPLE`, `ghp_abcdef…0123456789`, a mock `BEGIN PRIVATE KEY` block with no key
  material) is not a secret. Blackbox judges the value, never the file's name or folder, so a real key
  written into a test file or a template is still caught (BB-005).
- **The verified-sync panel says "node offline" only when the node is down.** On a busy node,
  counting what it holds can take 5–10 seconds. The panel used to give up after 5 seconds and
  call a node that was still answering "offline", with every number blank. It now counts in the
  background (once a minute, waiting up to a minute) and keeps the last count with its age. A
  node that answers but has not returned a fresh count reads "counting", and only a fresh count
  can read "synced", so Network Shield never takes a stale count as a complete graph (BB-004).

## [1.6.2] - 2026-11-26

### Changed

- **New installs use DKG node 10.1.2** (was 10.0.26), checked against its published sha512
  before it is installed (#64).

### Fixed

- **A Playground test always answers, and says where its share is.** A test now answers within two
  minutes. A slow node refuses it with the reason, and a share the node has not confirmed reads
  "still sending" instead of "not sent". In sandbox mode the Threat sharing tile shows the last
  test share instead of "nothing shared yet".
- **Dashboard layout:** "No coding agent is running right now" lines up with its card, and a
  threat-graph type holding only sandbox tests reads "1 TEST", not "0 THREATS + 1 TEST".

## [1.6.1] - 2026-11-26

### Security

- **A command the shell decodes onto Blackbox's own folder is refused.** For an agent checked only
  by its hooks (outside the sandbox), self-protection read what a command hides after `-c` or
  `eval`, but not a path the shell itself decodes: `~/$'.\x68ermes'`, `~/$(printf …)`,
  `printf '\x2f' | xargs rm -rf`, `rm -rf \/` could reach Blackbox's files. Every closely read
  command line is now judged for what it decodes to.
- **A refusal is recorded even while the dashboard is stopped.** An agent running in Blackbox's
  sandbox could not write Blackbox's records itself, so with the dashboard stopped its refused
  actions left no record. They now wait in a small private folder (`~/.cache/blackbox/hook-spool`)
  and are recorded, judged again, as soon as the dashboard runs; on Linux each refusal is also
  noted in the system journal, and a note removed before the dashboard read it is a high-severity
  finding.
- **Blackbox says when the threat graph cannot answer.** When the graph store is stopped or stuck,
  one high-severity finding (and notice) per outage says packages are not being checked against
  the threat graph, also for an outage that ended before the dashboard looked; `blackbox status`
  says the same. What Blackbox lets through meanwhile is unchanged.

### Fixed

- **Inline code that prints `'/'` is no longer refused.** `node -e "console.log('/')"` or
  `python3 -c "print('/')"` was refused as a change to Blackbox's own settings.
- **Short Hermes sessions on a busy computer are recorded.** A session that ended while Blackbox
  was still starting lost its start and model requests; its end now waits for Blackbox, or a
  finding says it was not fully recorded.
- **An upgrade no longer reports old "Hermes started without Blackbox" lines as new.**
- **An agent's hook decides faster while the dashboard is stopped** (it no longer loads Hermes's
  whole settings module, the report command or the wallet-key library to start).
- **`blackbox attach` says when Codex is not protected yet**, naming the `/hooks` step.
- **Codex's own background server is no longer reported as "running without Blackbox"**, unless
  Codex would not run Blackbox's hooks.
- **Linux notices no longer call your computer "this Mac".**
- **The "protect new agents automatically" switch is never shown as off before it is read.**
- A test of the hook's time budget no longer depends on how long the test process has run (it
  failed once on a slow CI runner).

## [1.6.0] - 2026-11-25

### Added

- **Linux gets the same deep protection as macOS.** On Linux (tested on Ubuntu 24.04 and 22.04)
  Blackbox now runs agents inside its own sandbox (your private keys, Blackbox's settings,
  startup places and the system stay closed to them), the Threat Firewall (nftables: listed
  addresses are refused at once), DNS Shield (systemd-resolved, NetworkManager or
  `/etc/resolv.conf`, put back exactly on uninstall), the startup watch and the system protection
  helper as a systemd service. `blackbox approve` confirms a weakening change with your own
  password, as on macOS. Docker and stopping one of your programs ask you, as on macOS.
- **The Protection page.** One page shows every refused attempt to switch Blackbox off or get
  around it, counted by kind; a protection log whose entries are chained, so an edit, a cut or a
  rewind of the record shows; and watch-first rules — watch a host or a package, see how often
  agents reach for it, then block it with one click (taking a block off asks you first). A
  finding offers "Watch this". `docs/THREAT_MODEL.md` says what Blackbox defends against and how.
- **Blackbox's own hooks are watched.** If one of Blackbox's hooks or plugins in an agent's folders
  is removed or changed outside a Blackbox install, Blackbox raises a high-severity alert and puts
  it back within seconds; a file found in its place is kept aside, never deleted. A new hook or
  plugin that is not Blackbox's in those folders is reported too. "Stop protecting" an agent turns
  this off for it.

- **Sandbox permissions.** What an AI agent inside Blackbox's sandbox may do beyond your files is
  now a list you control — block, ask each time, or allow, for every agent, one agent, one project
  folder or one agent in one project: Homebrew and global installs (`npm i -g`, `pipx`, `pip
  --user`, `cargo`, `gem`, `uv tool`, done by Blackbox, names only and threat-checked), opening web
  links and opening files in apps, one AppleScript you read first, stopping a stray program, Docker,
  services on this Mac and the clipboard. On "ask" you answer Allow once / Always for this agent
  here / Keep blocked. Turning one up asks you first. File Shield's page lists them, the rules you
  set and what is never unlocked, and names a running agent that still needs a restart.

- **Native notifications from Blackbox itself.** Blackbox now tells you through your system's own
  notifications which AI agent did what and whether it was allowed, flagged or stopped — safe to
  read on a locked screen. Security notices are on; agents starting and ending, and a one-line
  session summary, are opt-in. Mute an agent, set quiet hours, cap how many a minute. On macOS
  they appear under Blackbox's own name once its notifier is installed; a companion app, while it
  runs, delivers instead. See `docs/notifications.md` and the dashboard's Notifications page.
- **An agent asking for root, and a program it started running as root, are flagged and shown.**
  `sudo` is not refused; it is made visible on the agent's instance, in the findings and in a
  notification.
- Turning protection down needs your confirmation: Audit instead of Block, a shield, detection or agent switched off, a protected path removed, an address unblocked or remote access unlocked waits until you confirm it, with your computer's password prompt on the dashboard or in a paired companion app's dialog. Strengthening applies at once.
- Coding-agent protection is in the core: Claude Code, Codex, Cursor, Gemini CLI, GitHub Copilot CLI, Windsurf (Devin), Cline and OpenCode are protected through their own hooks (`agent_hooks`; `/api/agent-hooks`), with prompt-injection checks on prompts and tool outputs and self-protection of each agent's hook config — with the plugin alone.
- `guard.text_verdict`: a prompt or a tool's output checked for prompt injection with the same rules as a tool call (only a verified pattern blocks, in Block mode) — for runtimes that are not Hermes, such as a coding agent's own hooks.

- **Network Shield, the second shield.** Switch it on (Settings → Shields) and Blackbox keeps AI
  agents to the hosts you allow (agent network lockdown) and away from the ones you block, shows
  this machine's system status (CPU on every core, memory, disks, each network interface) and
  what talks to the internet right now (download and upload — this machine's own local traffic
  kept apart — the apps online and their connections, each checked against the verified threat
  graph). With the **system protection helper** (a small root helper the installer offers, or a
  companion app installs) it also runs DNS Shield, the Threat Firewall, cutting malicious
  connections, SSH lockdown and watch, Lock remote access, the exposure and posture checks — each
  shown active only while the helper reports it; without the helper they say "needs the system
  protection helper". An add-on may add richer views on top.
- Add-ons: a package installed beside the plugin that declares itself with a `blackbox-addon.json`
  manifest can add shields and more to a shield through one documented extension point; a broken
  add-on never stops Blackbox.

- **Every agent protected, now and later, on one yes.** The installer asks once (Enter is yes):
  "Protect every agent, now and later, automatically?" — every Hermes profile and OpenClaw
  workspace on the machine is protected, and so is each one added later, within a minute, with the
  same rules and settings and its findings labelled with its name on the dashboard. Hermes Desktop's
  setup page has the same switch (on), `blackbox setup --protect-new-agents` / `--no-…` answer it
  for scripts, and `blackbox attach --all --auto` / `--no-auto` is the command behind all of them.
  An agent you switch off stays off. Change it any time: Settings → Agents.
- The dashboard says "New agent protected: Hermes · coder" when one is protected by itself, and
  shows one slim line naming any agent on the machine that is not protected, with Protect and
  "Protect every agent, now and later".

### Fixed

- **Setup no longer writes into the app bundle of a Hermes it runs from.** When Hermes runs from
  an application bundle, setup added its `blackbox` shortcut beside it, which broke the bundle's
  signature seal. The shortcut is left out there; `hermes blackbox` does the same.

- **"Protect every agent" no longer creates a Hermes home that is not there.** On a machine
  where Blackbox runs in its own home and Hermes was never installed, it created `~/.hermes` with a
  copy of the plugin. Only homes that exist are protected (plus the one Blackbox runs in).

- **Setup no longer loses the store's settings when Blackbox sits in a folder whose name has a
  space.** The installer split such a path, could not read the existing node's store settings,
  and went on with an empty store name.

- **No false "running without Blackbox" alert when the sandbox starts an agent.** An agent started
  through Blackbox's sandbox launcher can take longer than 20 s to send its first hook event on a
  busy machine. Such a run now gets up to 90 s. A run whose hooks are switched off is still
  reported at once, and the launcher's mark can only delay an alert, never remove it.
- **The first threat-graph sync gives way to your own work.** The sync runs at a lower CPU and disk
  priority, and the dashboard no longer copies the whole Hermes config on every settings read. The
  DKG node gets more time to start on a busy machine, so it no longer restart-loops. The node
  itself keeps its priority: it answers the hooks' threat-graph lookups.
- **The Linux sandbox's network rules are in place before the agent starts.** On a busy machine,
  the helper's agent rules waited on a slow dashboard. The agent started without them ("did not
  apply this agent's network rules in time"). The helper now binds a new agent at once, and a
  start waits up to 2 s for it.
- **Linux: a stop Blackbox refuses names the right system.** The reason it never stops a system
  process said "it is part of macOS" on Linux too. The Blackbox tests also no longer depend on the
  machine that runs them (29 failed on a Linux runner).
- `blackbox uninstall` also removes the system protection helper, first — your DNS and firewall
  go back to how they were before it (macOS asks for your admin password once).
- Self-protection covers add-ons: each add-on folder beside the plugin (one that carries the `blackbox-addon.json` manifest, `kernel.addons.MANIFEST`) is guarded in every Hermes home like the plugin's own, and an add-on can declare its other places (`Registrar.protect_places`) — before, an agent could delete an add-on and silently remove the protection it brings.

- **OpenClaw 2026.11.6 and later load Blackbox again.** That OpenClaw release could fail to load
  the Blackbox plugin on a busy machine ("Plugin preparation callback timed out") and then refused
  to run the agent at all. The OpenClaw plugin now ships as one bundled file, which loads.
- **OpenClaw: protected files are protected in shell commands too.** A protected file read, copied
  or archived through OpenClaw's `exec` tool (`cat ~/.ssh/id_rsa`, `cp -r ~/.ssh …`, `tar … ~`,
  a one-line script, `find … -exec cat`) is now flagged, and blocked in Block mode, as it is in
  Hermes. Before, only OpenClaw's file tools were checked.
- **OpenClaw: your protected-path list and block level now apply there.** Under OpenClaw the
  built-in protected paths (`~/.ssh/*`, `.env`, `*.pem`, …) were switched off by an empty default,
  and the list and block level you set in the dashboard never reached OpenClaw agents. Both now
  follow your Blackbox settings.
- **OpenClaw agents are now judged by the same checks as Hermes agents.** Before each tool call
  the OpenClaw plugin asks the Blackbox on your machine for its verdict, so packages and addresses
  from the verified threat graph, Trader Shield's wallet key stores and your local overrides apply
  to OpenClaw too (a verified malicious package installed through OpenClaw used to go through).
  If Blackbox's service is not running, the plugin's own built-in checks still decide.
- **A protected file reached as `$HOME/…` is protected like `~/…`.** `cat $HOME/.ssh/id_rsa`
  (also `${HOME}` and `%USERPROFILE%`) went through where `cat ~/.ssh/id_rsa` was blocked — in
  Hermes and OpenClaw alike. The home folder is now read the same however a command spells it.
- **A refused action retried another way is still caught.** After a protected file was refused,
  an agent could reach it by a bare name after `cd`, with `dd`, `awk`, `sed`, `sort`, `vim` or
  `open`, through `< file`, `echo file | xargs cat`, a variable holding the folder, an upload
  (`curl -d @file`, `-F`, `-T`), `file://`, or by wrapping the command in `sh -c '…'`, `bash -c`
  or `eval`. A package fetched with `npx`, `bunx`, `pnpm dlx`, `yarn dlx` or `pipx run`, or
  installed inside `sh -c`, is now checked like any install.
- OpenClaw findings on the dashboard say whether the action was blocked or flagged, and which
  OpenClaw profile and agent it came from ("OpenClaw · work / research").

### Changed

- **Agents run inside Blackbox's sandbox by default.** On install, upgrade and `blackbox attach`
  every agent Blackbox finds is picked for the agent sandbox (macOS, and Linux where the system
  protection helper's `blackbox-sandbox` is installed), File Shield engaged. An agent
  you took out of the sandbox stays out, upgrades included; taking one out still asks you first; a
  File Shield you turned off stays off.
- **Uninstall asks whether to remove the Hermes host Blackbox's installer set up.** On a machine
  that had no Hermes before, `blackbox uninstall` asks once (`--remove-host` when not at a terminal)
  and removes exactly what the installer put there — your own lines in `~/.zshrc` stay byte for
  byte. Kept, the host no longer loads Blackbox. A second uninstall says Blackbox is not installed
  and changes nothing; an add-on's companion app can name the caches, Keychain item and preferences
  it leaves, and they go too.
- **The persistence watch reports each change once, and names an agent only with evidence.** The
  same entry seen through a linked home folder, or `at`'s own bookkeeping files, no longer raise
  extra alerts; an agent is named as the writer only when the file was written while its command
  ran ("writer unknown" otherwise). A new program on your PATH is titled as one.
- The installer says what macOS really answered about Blackbox's notifications (allowed, waiting for
  your OK in the banner, or off — with where to turn them on).
- Installs Blackbox makes for a sandboxed agent keep your own `HOMEBREW_NO_AUTO_UPDATE`,
  `HOMEBREW_NO_INSTALL_CLEANUP` and similar "turn it off" Homebrew settings.
- Trader Shield protects a wallet type added in a later Blackbox version without a new save:
  a saved wallet list keeps the wallets you left unticked off, and guards every wallet it was
  never offered (before, those stayed off until you saved Settings again).


### Security

- **The bundled Node.js is 26.13.1, which carries Node's October and November 2026 security
  releases.** Builds that bundle their own runtime shipped Node 26.7.0, and setup warned that it
  should be upgraded. Every platform's pin now names 26.13.1 with nodejs.org's published checksums,
  so the runtime comes in through the package manager's normal checks.
- **Hermes no longer runs without Blackbox on a busy machine.** Hermes drops a plugin whose start
  takes longer than its 10 s limit, and Blackbox's took 10-15 s on a loaded 4-CPU machine, so
  Hermes ran unguarded and nothing said so. Blackbox now hands Hermes its hooks at once and loads
  the rest beside them. A tool call made before that is finished waits for it, and is refused
  ("not checked yet, try again") rather than let through. If Hermes still starts without Blackbox,
  that is a HIGH "running without Blackbox" finding, read from Hermes's own log.
- **A coding agent's hook answers before the agent stops waiting.** When the dashboard was slow,
  Blackbox's own check could take longer than the 10 s an agent waits, and the agent then ran the
  call: a graph-listed package installed. The hook now answers within its time: the dashboard
  first, then the same check (with the same threat-graph lookup) made locally. A tool call that
  could not be checked in time is refused, never passed. Recording happens after the answer.
- **Codex is shown as NOT protected until you trust Blackbox's hooks in Codex.** Codex runs a
  hook only after you approve it with `/hooks`. Blackbox reads Codex's own trust record and says
  so in `blackbox status`, the dashboard and `blackbox attach`, with the one step to fix it. A
  Codex run while its hooks are untrusted is a HIGH finding. Blackbox never approves them for you.
- **An agent cannot switch off its own hooks.** A write that would turn hooks off or remove
  Blackbox's hook entries in an agent's settings — Claude Code's user or project
  `settings.json` / `settings.local.json`, another project's, Codex's or Gemini CLI's project
  settings — is refused by every route (edit, shell, copy, script). Ordinary edits of those files
  still work. A Claude Code session that starts without Blackbox is reported as high severity,
  naming the folder.
- **The folders that hold the agents' hooks cannot be moved away inside the sandbox.** Every folder
  above a hook or plugin place, up to your home folder, is locked, on macOS and Linux.
- **DNS Shield and the Threat Firewall repair themselves.** They are checked every few seconds;
  if they were switched off, flushed or lost at a restart they come back within seconds with a
  high-severity alert, and the dashboard shows what is really in effect, not what was saved.
- **Signals to Blackbox's own processes are refused by number as well as by name** (`sudo kill
  -9 <pid>` of the helper).

- **The Docker socket is closed inside the agent sandbox** unless you allow Docker for that agent:
  a container runs outside the sandbox, so `docker run -v <protected folder>:/x` could read a
  protected item (KI-622). Mounting a protected item into a container is refused by the hooks too.
- **Your own program folders (`~/.local/bin`, `~/.cargo/bin`, `~/bin` …) are closed to writes inside
  the sandbox** by default: a program an agent left there would run outside it the next time you
  typed its name. Global installs now go through Blackbox.

- **No AI agent can leave something that starts by itself later — sandboxed or not.** An agent
  checked only by its hooks could add a key to `~/.ssh/authorized_keys`, write a launchd job, a
  cron or `at` job, a line in your shell startup files or a program in Homebrew's folders. Blackbox
  now refuses those writes for every agent in every mode, by any route, from the same list the agent
  sandbox closes; reading them stays allowed. Programs an agent writes into your own PATH folders
  (`~/.local/bin`, npm's global prefix, pipx) stay allowed and raise a critical alert naming the agent.
- **The agent sandbox keeps Blackbox's settings closed.** Inside the sandbox nothing can change,
  rename or remove Hermes's `config.yaml` and `.env` (every profile), where Blackbox's settings live,
  nor move Blackbox's home away.
- **Installs from lockfiles and manifests, and transitive dependencies, are checked (KI-595).**
  Blackbox used to check only the package names written in an install command, so `npm ci`,
  `npm install`, `uv sync`, `pip install -r`, `poetry install`, `cargo build`, `bundle install` and
  the packages a named install pulls in were never checked against the threat graph. Now the files
  they install from (npm/pnpm/yarn/bun lockfiles, package.json, requirements files, uv.lock,
  poetry.lock, Pipfile(.lock), pyproject.toml, Cargo.lock, Gemfile.lock) are read — bounded,
  offline, cached — and every package is judged in the usual tiers: verified blocks naming the
  package, version, file and chain, community flags. After a named install, the packages it added
  to its lockfile are checked; a verified one that landed is a critical alert with the removal
  command. Writes that add a listed package to these files are judged at the write. A file that
  cannot be read lets the install through with a note on the session. See "What Blackbox checks
  for packages" in the README and the dashboard's Docs page.
- **The agent sandbox reaches more launches and cannot be turned against Blackbox.** The sandbox
  launchers are now first on PATH for zsh started without a terminal too (`zsh -c`, a zsh script,
  an SSH command); File Shield's page lists which ways of starting an agent are covered and says
  for each agent whether it is "sandboxed (kernel-enforced)" or "hooks only". Inside the sandbox an
  agent can no longer change any agent's hook config or signal a process outside it. The Hermes
  agent can be picked: its terminal tool's shells then run inside the sandbox. A refusal the
  sandbox made now shows on the agent's session as refused.
- **A script an agent writes is judged by what it says.** File Shield now reads a script an agent
  writes (through a file tool, a heredoc or `echo … >`) and refuses it when it names a protected
  item — also when its path is joined from pieces such as `Path.home().joinpath(…)` — and reads it
  again when the agent runs it. A program that hides what it opens still needs the sandbox.
- **File Shield judges the command an interpreter is told to run.** A protected file read through
  inline code (`python3 -c`, `node -e`, `ruby -e`, `perl -e`, `osascript -e`), a command
  substitution, a decode spelled out on the command line, `eval`, or a wrapper such as `env`,
  `nohup` or `timeout` is now refused like the plain read. A command beside a protected item that
  builds what it opens while it runs is flagged and says why; every flagged action now shows its
  reason.
- **Gemini CLI's hooks now really run.** Blackbox wrote each hook's time limit in seconds, but
  Gemini CLI reads it in milliseconds, so every hook was cut off and Gemini ran without Blackbox.
  Each agent now gets its limit in its own unit, the sweep rewrites a config written the old way,
  and the Agents page and the agent's profile say so when a hook is written but would not run.
- **An agent cannot switch Blackbox off, in any mode.** An action that would change Blackbox's
  settings, rules, logs or program files, stop its services, use its control page, or start an
  agent with Blackbox's own variables changed is now refused in Audit mode too (before, Audit mode
  only flagged it, so an agent could turn the guard off and carry on). Everything else in Audit
  mode is still only flagged. You change Blackbox as before: the dashboard, the `blackbox`
  commands you type, or your own editor.
- The rule that protects Blackbox itself was rebuilt after an attack pass of 240 attempts: it now
  covers OpenClaw's config and plugin files, the service definitions, the `blackbox` command,
  wildcards, parent folders, other tools that run commands, scripts written first and run later,
  base64-wrapped commands, and a change hidden in the middle of a very long command. Reading
  Blackbox's files and status stays allowed.
- While Blackbox's service is not answering, an OpenClaw agent is refused anything that touches
  Blackbox itself until the service is back.
- **The system protection helper is hardened and lives in the core** (`plugins/blackbox/helper`,
  one helper for Blackbox and any companion app). It obeys only plans signed with its own install
  key (another program on port 9700 cannot drive it) and reports only to Blackbox; the firewall is
  checked really on after every change and after a restart; DNS Shield switches only to a resolver
  that answers, puts your DNS back if it stops, follows the network you are on and never sends your
  lookups to a public resolver you did not choose; it never follows links or hangs on special
  files in your folders; it installs only a binary whose checksum was verified first; its records
  are private to the system; and stopping, repairing or removing it never turns your Mac's own
  hardening back off unless you choose that. The installer offers it at the end (`--system-protection`,
  `--no-system-protection`, `--remove-system-protection [--undo-hardening]`); no means nothing is installed.
- **Blackbox signs the helper's plans and checks its reports.** With the key the helper gives
  the person who installed it, Network Shield signs every plan for that one request and refuses a
  report that the helper did not sign. Network Shield's card shows the helper's health: whether
  it is paired (and how to fix it if not), an older helper, the macOS packet filter off, DNS
  Shield's resolver not answering, and the last problem it reported.

## [1.5.0] - 2026-11-19

### Added

- The dashboard now says when your agent has no AI model connected (a fresh install has none:
  the agent cannot chat, so no prompt reaches Blackbox to check) and connects one right there —
  a free Nous account (you approve on Nous's site; the dashboard shows the link and code) or your
  own API key (OpenRouter, Anthropic, OpenAI, Google AI Studio), handed straight to Hermes and
  never kept or logged by Blackbox. The panel goes away once the agent has a model.
- The installer ends with that same step when the agent has no model, and offers to open the
  dashboard.
- The installer asks once whether to turn on Block mode (Audit stays the default; no terminal or
  no answer keeps Audit).
- A status dot in the top bar shows the agent's AI model at a glance: green connected, amber
  refused recently, red none — with one slim line on the page until it is connected. Click it for
  the account and model, the model recommended for your account (a free Nous account gets a free
  model), another model, or to switch account / sign out; every change says what it did. While
  you sign in it shows a small spinner — waiting for your approval on Nous's page, then connecting
  the account — and a short note says when it is done.

### Fixed

- A global install of a package you only watch is no longer refused as a threat.
- A program an agent puts on your PATH with `npm -g` is reported naming the agent.
- A new DNS block applies within seconds (was up to three minutes), without a "plan could not be
  read" message meanwhile.
- A refusal by the sandbox is counted for the agent that tried, not for "agent-sandbox".
- A script deleting under Blackbox's folder is no longer also counted as a startup-item attempt.
- An agent you removed no longer shows as available; Linux says "this machine", not "this Mac".
- An upgrade over a running install no longer fails with "File exists".
- Uninstall removes the empty folders the installer created, and nothing of yours.
- Before the first threat-graph sync, the dashboard no longer says the graph is complete.

- **Codex can edit a package.json with its own patch tool again.** A Codex `apply_patch` of any
  package.json was refused as a change to Blackbox's own settings; a listed package added that way is
  now refused for what it is.
- **Cline's first message is checked.** Cline's start event carries no task text; Blackbox's Cline
  plugin now reads the task from the first run (CLI, SDK, Kanban). In the IDE extensions, which run
  hook scripts only, the first message is still not checked.
- **Refusals the sandbox makes are counted where they were missed:** a launchd job, an SSH key or a
  program in Homebrew's folders refused inside the sandbox, and a protected file the Hermes agent's
  `execute_code` was refused, now show on the session as refused.
- A 2,000-package lockfile is checked with half the store queries it took before.

- **Each agent session tells the truth about itself.** Claude Code and Gemini CLI sessions now show
  their model (from the command line, then from the session's transcript — the model's name only);
  one prompt is counted once even when sub-agents report back; a sub-agent's task no longer counts
  as a prompt of its session; a headless Cline run shows as headless; a session whose hooks a
  `--settings` flag or a project setting switched off says exactly which; OpenCode sub-agents end
  when their task returns or their session's process leaves.
- **The Hermes agent's sessions show where they run.** Each session now shows its project folder
  (not the Hermes home), its process, whether it was started headless, its model and how many
  prompts it was given; two projects are two lanes, every child of one delegated task is that
  session's sub-agent, and the history can be filtered to the Hermes agent.
- Every Hermes profile is protected the same way. A profile other than the main one — Blackbox's
  own assistant included — used to keep its own Blackbox folder: no verified threat rules (only
  the general patterns), its own copy of the settings (dashboard changes and Block mode never
  reached it), and logs the dashboard never showed. Now one Blackbox serves every profile: the
  same rules, the same settings, one log, and each finding is labelled with its profile
  ("Blackbox assistant" for the assistant). Old per-profile logs join the shared log when the
  dashboard starts, and an agent in any profile can no longer edit the main Hermes config.
- The "Test Blackbox" card no longer asks you to paste the test prompt into a chat that cannot
  run: with no model connected it says to connect one first.
- The Blackbox assistant answers "connect a model first" (with a button to the panel) instead of
  Hermes' raw setup text, and always uses the same model as your agent (it used to keep the
  settings it was first made with).
- After a free Nous sign-in the agent now lands on a free model; it used to land on a paid one
  and every chat was refused for credits.
- The assistant no longer shows Hermes' "Resumed session" notice or an out-of-credits message as
  if it were its answer: it says the model gave no answer and offers to fix the connection.
- The assistant starts a new conversation by itself when the one it remembered is gone (after a
  reinstall), instead of answering "Session not found".
- The assistant gets a short, current summary of Blackbox's state with every question (mode, rules,
  last refresh, protected agents, newest findings), so it answers common questions straight away
  instead of searching — and a finding's flagged text is never in it. When the assistant reads
  Blackbox's own findings back, an old finding is no longer flagged a second time; anything new in
  what it read, or in what you type, still is, and your own agents still flag every repeat. With a free model the AI model card says it is
  a small model and how to get sharper answers.
- The Playground's four send-a-threat tests no longer show as buttons that never respond while
  Community sharing is off: it says why and opens the setting.

## [1.4.1] - 2026-11-13

### Fixed

- **One check that fails no longer ends the others.** If a single detector hits an error on a
  call (for example on a number thousands of digits long), the rest of the checks still run and
  can still block; the failure is logged. Arguments nested too deep to read are checked as text
  instead of raising an error to Hermes.
- **A typo in `snapshot_sync` no longer switches protection off.** A saved `snapshot_sync` block
  that cannot be used is reported (`blackbox status` says so, sync refuses to start) while every
  check keeps running. Saving such a block is refused.
- **A long command is checked like a short one.** The protected-path, keychain, guard-settings
  and dangerous-command checks read a command whole up to 100,000 characters, and a longer one
  by its first and last 50,000. They used to read only its first 8,000.
- **The guard-settings rule follows `cd`.** A command that reaches Blackbox's own settings through
  several `cd` steps is recognised like one that names the file directly.
- **A `config.yaml` that cannot be read is never written over.** Attach, the assistant's profile
  setup, settings saves and uninstall leave an unreadable file alone and say so, instead of
  replacing it with a nearly empty one. Blackbox's own changes to a `config.yaml` also wait for
  each other, so a settings save and an automatic attach in the dashboard cannot undo one another.
- **`blackbox dashboard` honours `auto_attach`.** Starting the dashboard no longer attaches every
  agent on the machine when automatic attach is off.
- **The agent's action no longer waits for the node after a finding.** The finding is recorded
  and the block is returned at once; the private audit record and the community share follow in
  the background. A slow or stopped node could hold a blocked action for minutes.
- **Community rules stay in force while they are refreshed.** Between full syncs the community
  rules were briefly missing each time they were re-read from the node. They are now replaced in
  one step.
- **Large file writes are checked quickly.** Writing a large file with few spaces (a minified
  file, an encoded blob) could hold the agent for several seconds per call.
- **Blackbox talks to its own node and dashboard directly.** Requests to the local node and the
  local dashboard no longer go through a proxy set in the environment, and do not follow
  redirects.
- **Uninstall also removes Blackbox from its own chat profile.** The plugin copy that
  `blackbox chat` puts in `~/.hermes/profiles/agent-blackbox` was left behind. Uninstall also no
  longer crashes on a config.yaml whose `plugins:` section is not a mapping, and `blackbox detach`
  exits with an error when a target could not be detached.
- **Uninstall stops only Blackbox's node.** The process number saved by the node is checked to be
  the Blackbox node before it is stopped. Uninstall and the dashboard's assistant also use the
  Hermes they are running in, not another `hermes` found on the PATH.
- **The audit logs lose no record under load.** When several agents write while one trims a full
  log, every record is kept.
- **A dashboard page left open keeps working after the dashboard restarts** (it used to answer
  "403" until reloaded), and the first page after a start is no longer slow because the start-up
  reads did not run.
- **Nothing is shared while sharing is off, whichever part of Blackbox sends it.** The check that
  sharing is switched on and your consent is in force now sits at the one place reports leave
  the machine, not only in each feature that sends. Disputes and retractions still go through,
  because they only withdraw.
- **A refused manual report is recorded once.** `blackbox report` wrote two "reports" rows for a
  report the node refused for now (one "failed", one "retrying"); it now writes the one
  "retrying" row, as automatic reports do.
- **The dashboard no longer calls a graph "open" while the node is still waiting to learn
  its policy.** When the graph's on-chain record had arrived empty, the community card could
  say "open graph: no approval needed" while Blackbox itself was still waiting to decide; both
  now say it could not check yet.
- **A manual report made in sandbox mode stays in the sandbox.** `blackbox report` with Sandbox
  mode on now goes to the sandbox lane only, like automatic reports, and is not re-published.
- **Curator consent codes expire and are single-use, as documented.** `curate publish` restarted
  a code's 10-minute life on every attempt, and two publishes of one code at the same moment could
  both go through. A code now expires 10 minutes after it was shown and is used once.
- **A curator's second publish to Verified Memory does not pay again.** When the first attempt
  could not read its statement back yet, the next attempt published (and paid) again instead of
  looking first. A publish that timed out now says it could not tell whether it was published,
  not that nothing was.
- **`blackbox curate watch` raises the same alarms as the curator service.** It left out the
  self-test's alarm, so a curator suspended by a failing self-test was silent through it.
- **Curator commands.** `blackbox curate approve` exits with an error when nothing was published;
  `curate inbox` admits only proposals a curator signed; a sighting digest dated in a week that
  does not exist is ignored instead of emptying the heat map.
- **Advisories OSV labels "moderate" are shown.** Dependency discovery dropped them without a
  word; they now appear as medium. A package looked up while offline is checked again later
  instead of being remembered as clean.
- **The site that carried a prompt injection is named for OpenAI-direct and Codex agents too.**
  The injection itself was already found for them; the site finding was missing.
- **`blackbox status` lists every attached OpenClaw agent.** One whose config has comments, or
  is named by `OPENCLAW_CONFIG_PATH`, was attached but missing from the list.
- **Secrets in logged settings.** The words that mark a setting as secret are now one list for
  every place Blackbox redacts, so a name redacted in one log is redacted in all of them.
- **Trader Shield names the right browser.** A wallet is shown under the browser whose folder it
  is in; a user folder such as "marc" or "operator" no longer makes a Chrome wallet read Arc or Opera.
- **An approval to a spender Blackbox cannot check is told like any other approval.** Its event
  in Trader Shield's report now says what the agent reached for and why it matters.
- **An empty `APPDATA` no longer points Trader Shield at the top of the disk.** Like an empty
  `XDG_CONFIG_HOME`, it now counts as unset when Trader Shield works out where a wallet app keeps its files.
- **A crash while recording a report can no longer reset the report limits.** The file that holds the
  per-threat cooldowns and the daily cap is replaced whole, never rewritten in place.
- **Detaching an OpenClaw agent keeps a copy of its config.** `blackbox detach` saves
  `openclaw.json.before-blackbox-detach.bak` before it rewrites the file, as attach does. Both now
  say when a config's comments could not be kept, and name the copy that still has them.
- **Switching an agent off through a link to its folder sticks.** An agent switched off (or back on)
  through a symlink or another spelling of its folder is the same agent to the automatic re-attach.
- **`blackbox uninstall` asks at your terminal when it is run from a pipe.** Like `blackbox attach`, it
  asks the terminal itself instead of refusing outright; with no terminal it still needs `--yes`.
- **`blackbox uninstall` finishes on a hand-edited Hermes config.** A `plugins:` written as text or a
  list no longer stops the removal half-way, after the services were already stopped.
- **One damaged line in a log no longer empties the dashboard's findings.** A findings line that is
  not a JSON object is skipped like any other damaged line; the activity total counts only rows it shows.
- **The Playground's sandbox lane shows other members' tests safely.** Their text is cleaned and
  defanged like the Community graph's, a threat's category comes from its identifier, and a test can no
  longer break the threat window by filling its sources with text.
- **Hermes Desktop's status bar counts every action of the day.** On a day with more than 100 findings the
  count stopped at the newest 100; it now counts everything from the last 24 hours.
- **An older finding shows the same trust everywhere.** A recorded finding that does not say whether it
  came from a verified rule now reads the same in the findings list and the Local activity view.
- **The dashboard links a threat's references only when they are web addresses.** Anything else is
  shown as plain text, as Hermes Desktop already did.
- **Hermes Desktop says the first sync is done only when verified rules have arrived.** Community reports that
  Blackbox can match against were counted as verified rules, so the setup page could call the first sync
  finished too early.
- **A sync failure is no longer hidden by an older catch-up job.** The dashboard's sync activity read a
  job time written in milliseconds as newer than the failure and dropped the failure's reason.

### Changed

- A mode or severity written with stray spaces or capitals in `config.yaml` (`mode: " Block "`)
  is read as that value. It used to fall back to the default.

## [1.4.0] - 2026-11-08

### Added

- **Set up Blackbox from Hermes Desktop.** After a plugin-catalog install the Blackbox page no
  longer shows empty cards: it says the built-in rules already protect, lists what setup will do,
  and runs `hermes blackbox setup` with one button, showing each step live (check this Mac, connect
  to Hermes, install the threat-graph node, turn on protection, start the dashboard, keep the node
  running, final checks) with the log one click away. Setup is refused while a run is going or once
  it is done.
- **The sync, live.** While Umanitek's verified threat graph arrives, the Overview opens with its
  phase, percentage and asset counts, refreshed every few seconds: "First sync in progress" before
  any rule, then "Still syncing" with how many verified rules already protect, or "Sync stopped
  making progress" with what to do. The empty verified map says why it is empty.
- **The Blackbox assistant in Hermes Desktop.** The chat button in the page header opens the dashboard's
  assistant beside the page: its three example questions, a running conversation kept on this
  computer (New chat starts over), and progress messages while it works.
- **Docs and the Playground in Hermes Desktop.** The book button opens the dashboard's documentation in
  your browser. With Sandbox mode on, the Overview holds the Playground: send a listed threat of
  each kind through the real check, and run every wallet test Trader Shield has for this machine
  (one at a time or Run all), each with its result.

### Changed

- A seed phrase or wallet private key on its way off the machine (posted, put in a web
  address, sent by a script or a messaging tool) is blocked even with Trader Shield off — a
  wallet secret has no right destination. Writing or reading one on the machine stays Trader
  Shield's to watch.
- The Hermes Desktop page refreshes every 4 seconds, as the dashboard does (was 10 to 30).
- The Hermes Desktop page opens with your connected agents, then the stats, then Trader Shield as the
  dashboard's "Engage Trader Shield" card (one line once it is on). A new **Shields** tab turns each
  shield on or off (turning off asks first) and holds what it protects, its events and its settings.
- A shield's recent events are clickable, as on the dashboard: each opens the shield's events window
  with the full local record (what happened, what to do, the details, what happened in that session),
  private to this machine and refreshed live; View all lists every event.
- Clicking a threat (on the map, in search or in Threats detected) or an Agent activity row opens a
  pop-up with the same details as the dashboard's, over the page, instead of leaving it.

### Fixed

- The Hermes Desktop page's "Open findings" card opens Threats detected, as the bell does (it was
  a count you could not click through).
- An agent can no longer stop Blackbox's own services: unloading or stopping its login
  services, killing its dashboard or node by name, or killing whatever holds their ports is
  treated like editing Blackbox's settings (ordinary process commands stay allowed).
- The Hermes Desktop Shields tab no longer ticks Trader Shield's checks while the shield is off — each
  shows "off — engage Trader Shield to watch this".
- The Hermes Desktop "Threats detected" table fits beside the sidebar: the outcome sits under the
  severity and long reasons wrap instead of squeezing every column.
- On a Mac the installer hands the dashboard to its login service at once, so a crashed
  dashboard is restarted from the first day (it used to run unsupervised until the next login).
- A Python package rule matches every spelling of the same release: a rule for version 1 now also
  stops `pip install <name>==1.0` and `==1.0.0` (PEP 440 treats them as one release).
- The check never fails on an odd tool input (a tool name that is not text, arguments sent as JSON
  text): such a failure used to let the action through unchecked.
- After a restart or reboot the page no longer says half the threat graph is missing: the node
  re-checks the assets it already holds, and that re-check is no longer counted as data still to
  download (a fresh Mac fell from 100% to 51% of a "1,842-asset" graph that has 971).
- In the minute after a reboot, while the DKG node reopens its store, the page says "the DKG node is
  starting" (and Hermes Desktop's header "Node starting") instead of a red "my node is stale — run
  `blackbox sync --wait`".
- The Blackbox assistant looks threats up instead of reading a whole graph tier into the model: its
  answers are faster, and its own request no longer trips Blackbox's prompt-injection alert on the
  attack phrases quoted in threat names.
- Turning on Trader Shield, or saving its settings, no longer tells you to restart your agent: a
  running agent picks the change up at once (README and the Trader Shield page updated too).
- Hermes Desktop: a long package name in Threats detected, or the graph on a Retina screen, no longer
  pushes the page sideways past the window; the tabs line up with the header once the first sync
  is done; the first-sync note is not shown twice; the "recording, not blocking" notice waits until
  setup has finished instead of covering the setup page; "Watching" (audit mode) is amber like the
  Shields tab; the Attach agent tile shows a close icon while it is open.
- "Attach agent" on the dashboard opens its window again from a click on its icon or label (only
  a click on the button's edge did anything), and Escape closes that window.
- The Trader Shield page no longer says "Not engaged" for the first moments after the dashboard
  starts: it shows "Checking this machine…" until the dashboard knows, then the real state.
- Threat graph labels stay readable in the dashboard and in Hermes Desktop: hub names and threat counts
  sit on a small plate above the dots, two labels never land on each other, and on a phone they
  keep a readable size instead of shrinking to a few pixels.
- Layout and sizing: the umanitek logo at the foot of the dashboard shows on the light theme; the
  tier tabs show "970,000" like the cards; the Trader Shield card has no empty fourth column and
  its header wraps on a phone; the Trader Shield page's headline fits in four lines on a laptop
  and its picture no longer runs into the status box on a phone; the docs search box and figure
  labels fit on a phone; Hermes Desktop's five summary cards sit 3 + 2 beside Hermes' sidebar instead of
  five squeezed columns, and its wordmark reads BLACKB●X.
- A fresh dashboard no longer says "UNPROTECTED: run `blackbox sync --wait`" while setup's own first
  sync is running: its health check reads the sync meter before judging the first sync.
- On a fresh install the first sync of the verified threat graph starts within seconds of setup
  finishing. It could wait an hour: setup's own compile left an empty ruleset that the dashboard
  took for a finished one.
- The Blackbox assistant answers again, in the dashboard and in Hermes Desktop. On Hermes 0.23 every
  question failed with "No such file or directory: '/usr/local/sbin/-c'": it re-ran Hermes by the
  name of the running program, which Hermes' new launcher reports as `-c`.
- The assistant's own Hermes profile no longer appears in Connected agents as an idle agent.
- One slow request (an assistant answer) no longer freezes the Hermes Desktop page: it used to empty
  every card until the answer came back.
- A question to the assistant that starts with a dash ("-v", "--why") is asked as written
  instead of failing, and when the assistant cannot start, the page says so in plain words
  instead of showing the system's error text.
- Hermes Desktop's assistant shows `code` and **bold** in its answers as formatting, not as symbols.
- Hermes Desktop no longer says "0 connected agents" above an agent it protects: like the dashboard, it
  counts only agents active right now and shows nothing when none is.
- Hermes Desktop's assistant: "New chat" while an answer is on its way really starts a new chat (the old
  answer no longer comes back), closing and reopening the assistant mid-answer keeps that answer,
  and answers keep their paragraph breaks.
- A long Hermes Desktop request (an assistant answer, a Playground test) no longer gives up after one
  failed check while it is still running, and Playground "Run all" stops when you leave the page.
- Hermes Desktop's threat bell counts the same threats the findings list shows, and clicking it before
  the list has loaded no longer marks every threat as new again.
- A Shield's list setting in Hermes Desktop (addresses, names) can be typed one entry per line; Enter and
  commas no longer vanish as you type them.

## [1.3.0] - 2026-11-06

### Added

- **The Blackbox dashboard inside Hermes Desktop.** Switch it on once under Capabilities →
  Plugins, then open Blackbox in the sidebar:
  - **Overview:** open findings, verified threats synced, last sync, the community graph and
    threat sharing at a glance; your connected agents, with Attach agent to protect another one;
    and Trader Shield — the wallets found on this machine, what it always watches, recent events.
  - **Threat graph:** the verified, community and local graphs as a live bubble map you can drag
    and zoom (dependencies split by ecosystem, threats coloured by severity, click to open one),
    the verified graph's sync progress, a search over all verified threats, and Threats detected
    and Agent activity as sortable, paged tables.
  - **Settings:** the mode (Audit or Block; switching to Audit asks you to confirm), what
    Blackbox checks and from which severity, protected paths, Trader Shield (wallets, your
    addresses) and community sharing (with its consent step).
- **A shield in Hermes Desktop's status bar** shows the mode — Audit in amber, Block in green — and what
  was caught today; Hermes Desktop says once, with a Turn on blocking button, when Blackbox is recording
  but not blocking.
- **Live alerts in Hermes Desktop** the moment Blackbox flags or blocks something an agent tried to do:
  the finding, its severity, the tool and whether it was blocked — never the command or file
  contents. An action that matches several rules is one alert.

### Security

- **An agent can no longer change Blackbox's settings or switch it off.** Edits by an agent's
  tools to Hermes's `config.yaml` that touch Blackbox (its mode, its entry, the plugin list),
  writes into Blackbox's own folders, and commands such as `hermes plugins disable blackbox` are
  flagged, and refused in block mode. You still change settings as before: the dashboard, the
  `blackbox` commands you type, or your own editor.
- **Protected files stay protected on more routes:** code run through Hermes's code tool, a
  wildcard that would match a protected file, and a link pointing at one are now checked the same
  way as a direct read.

## [1.2.0] - 2026-11-04

### Added

- **Hermes Desktop support.** The one-line installer puts Blackbox into the Hermes that is already
  on the machine (such as Hermes Desktop's) instead of installing a second Hermes. When Blackbox
  was installed first and Hermes Desktop afterwards, re-running the installer moves Blackbox onto
  Hermes Desktop's Hermes — the DKG node, its keys and its synced graph move with it — and retires the
  Hermes it installed earlier.
- **`blackbox uninstall`** removes Blackbox and nothing else: its services, its DKG node, its data
  and the plugin. Node and wallet keys are kept in a private backup folder unless `--purge` is
  given; logs are removed unless `--keep-logs` is given; `--dry-run` shows the plan first.
- **One graph.** Community reports now live in the verified threat graph, in their own area,
  instead of a separate community graph. A fresh install asks to join the graph within seconds,
  and the dashboard's Community card shows when the node is connected and approved, or when the
  graph owner's approval has not reached this node yet.
- **The Playground and sandbox mode.** Send test threats (malicious packages, domains, prompt
  injections, wallet access) through the real check and watch them appear as findings, alerts and
  Recent events, kept apart from real findings.
- **Curator tools** for graph owners: promote a community report into the verified graph as
  itself, with the curators' approvals.
- **Opt-in direct graph detection and semantic review**, which read evidence straight from the
  local DKG node for the optional second-opinion reviewer.
- The first threat-graph sync says what it is doing, and only a sync that is really stuck raises
  an alarm.

### Changed

- The DKG node gets its sync slots and memory sized for the machine, and syncs verified and
  community data side by side with its own default slots.
- A restarting DKG node is given up to 300 seconds to answer (set
  `BLACKBOX_DKG_RUNTIME_WAIT_SECONDS` to change it); a node holding the whole graph needs about
  100 seconds to reopen its store.
- The installer is all or nothing: if any step fails, the machine is put back as it was. It picks
  free ports for Blackbox's node and store, and works without Docker.
- Blackbox keeps the comments in your Hermes `config.yaml` when it writes its settings.

### Removed

- The separate community-graph settings `community_graph_id` and `community_graph_peer_id` (and
  `BLACKBOX_COMMUNITY_GRAPH_ID` / `BLACKBOX_COMMUNITY_GRAPH_PEER_ID`). There is one graph now;
  a config that still sets them keeps working, and Blackbox says once that they are ignored.

### Fixed

- Installing with npm 12 (Hermes's bundled npm) runs the DKG package's install scripts again.
- `hermes blackbox setup` no longer opens a stopped Docker Desktop.
- Reinstalling after the Blackbox folder was deleted no longer leaves Hermes unable to start.
- A sync that fell due while the computer slept starts right after it wakes.
- A slow or degraded graph store is checked every 10 seconds instead of slowing every tool call.
- `blackbox dashboard` stops only a Blackbox dashboard on its port, never another program.
- The installer works under macOS's bash 3.2, and never gives Blackbox's node the DKG default
  store port.

### Security

- The DKG package is pinned by its tarball's own sha512 checksum.
- When a Blackbox check fails and lets an action through (fail-open), it now says so in the log.

## [1.0.0] - 2026-10-17

The first version in the Hermes plugin catalog (commit `7d697683`, added by Hermes's maintainers
in NousResearch/hermes-agent#140529). Its `plugin.yaml` said 1.0.0 while Blackbox's own code and
dashboard reported 1.1.0; 1.1.0 is therefore skipped, so no two different builds share a number.

[Unreleased]: https://github.com/umanitek/agent-blackbox/compare/blackbox-v1.10.0...main
[1.10.0]: https://github.com/umanitek/agent-blackbox/compare/blackbox-v1.9.2...blackbox-v1.10.0
[1.9.2]: https://github.com/umanitek/agent-blackbox/compare/blackbox-v1.9.1...blackbox-v1.9.2
[1.9.1]: https://github.com/umanitek/agent-blackbox/compare/blackbox-v1.9.0...blackbox-v1.9.1
[1.9.0]: https://github.com/umanitek/agent-blackbox/compare/blackbox-v1.8.0...blackbox-v1.9.0
[1.8.0]: https://github.com/umanitek/agent-blackbox/compare/blackbox-v1.7.3...blackbox-v1.8.0
[1.7.3]: https://github.com/umanitek/agent-blackbox/compare/blackbox-v1.7.2...blackbox-v1.7.3
[1.7.2]: https://github.com/umanitek/agent-blackbox/compare/blackbox-v1.7.1...blackbox-v1.7.2
[1.7.1]: https://github.com/umanitek/agent-blackbox/compare/blackbox-v1.7.0...blackbox-v1.7.1
[1.7.0]: https://github.com/umanitek/agent-blackbox/compare/blackbox-v1.6.2...blackbox-v1.7.0
[1.6.2]: https://github.com/umanitek/agent-blackbox/compare/blackbox-v1.6.1...blackbox-v1.6.2
[1.6.1]: https://github.com/umanitek/agent-blackbox/compare/blackbox-v1.6.0...blackbox-v1.6.1
[1.6.0]: https://github.com/umanitek/agent-blackbox/compare/blackbox-v1.5.0...blackbox-v1.6.0
[1.5.0]: https://github.com/umanitek/agent-blackbox/compare/blackbox-v1.4.1...blackbox-v1.5.0
[1.4.1]: https://github.com/umanitek/agent-blackbox/compare/blackbox-v1.4.0...blackbox-v1.4.1
[1.4.0]: https://github.com/umanitek/agent-blackbox/compare/blackbox-v1.3.0...blackbox-v1.4.0
[1.3.0]: https://github.com/umanitek/agent-blackbox/compare/blackbox-v1.2.0...blackbox-v1.3.0
[1.2.0]: https://github.com/umanitek/agent-blackbox/compare/7d697683e0d56608cfe3fee374d6a6866702058a...blackbox-v1.2.0
[1.0.0]: https://github.com/umanitek/agent-blackbox/tree/7d697683e0d56608cfe3fee374d6a6866702058a/plugins/blackbox
