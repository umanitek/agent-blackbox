# File Shield — keeping AI agents away from what you protect

File Shield is Blackbox's third shield. You choose files and folders; no AI agent may touch them.
It is switched on in Settings (or from a companion app), like Trader Shield and Network Shield.

## What it does

* **Protected files and folders.** You add a file or a folder (from `~/` or `/`). A folder protects
  everything inside it. Adding one applies at once. Removing one turns protection down, so Blackbox
  asks you first (the same approval as every other weakening change).
* **Every agent.** Hermes, Blackbox's own assistant, Claude Code, Codex, Cursor, Gemini CLI, GitHub
  Copilot CLI, Windsurf, Cline, OpenCode, OpenClaw and their MCP tools. Every one of their tool calls
  passes Blackbox's guard, and the guard asks File Shield.
* **Every route a tool call names.** Opening, copying, archiving, listing, changing, moving or
  deleting the item; a `cd` into it; a command over a folder that holds it (deleting `~/Documents`
  when `~/Documents/Taxes` is protected); code that opens it; an MCP tool's path. Every spelling is
  judged as the real place it names: `~`, `$HOME`, `..` and links all resolve first.
* **Every mode.** Audit mode too. It is your own explicit rule, like Blackbox's self-protection.
* **Prompts.** A prompt that names a protected item is flagged. The tool call it leads to is what is
  refused. The finding does not carry the prompt, and the prompt is never in a community report.
  Separately, when Blackbox flags something in a Hermes session, it keeps the conversation around
  it (up to 12 messages, with known secrets removed) in its logs on this machine.
* **Shown to you.** Every refusal is a local finding (`files:file-hit`, `files:folder-hit`) on the
  File Shield page, in the dashboard and in any companion app. These findings never leave your
  machine and never carry a file's contents.
* **Real time.** With the system protection helper installed, the helper watches every protected
  item and every watched folder with the operating system's own file events (FSEvents on macOS) and
  reports each change within about a second, signed with the helper's key.

## How far it reaches — plainly

This is **Layer 1**: Blackbox's guard, which sees every tool call an agent makes. It reads text; it
does not run anything. Within that, it judges:

- every path a command or a code tool names, as the shell or the language would join it
  (`'Doc''uments'`, `'Doc' + 'uments'`, the home folder asked for as `process.env.HOME`,
  `os.homedir()`, `Dir.home`, `ENV['HOME']`, `Path.home()` or `os.path.expanduser('~')`);
- a script an agent writes (through its file tool, a heredoc, `echo`/`printf … >` or `… | tee`), by
  its text, when it is written;
- any script file a command runs (`python3 r.py`, `node x.js`, `bash x.sh`, `./x`), read from disk
  when it is run (up to 256 KiB) with the arguments the command hands it (`sys.argv`,
  `process.argv`, `ARGV`, `$1`), in the folder the agent works in — also when it is handed to
  another shell (`bash -lc '…'`, `/bin/zsh -lc '…'`). It is judged for the items on File Shield's own
  list, the startup places and Blackbox's own files, not for your folder rules or Blackbox's built-in
  list of secrets (SSH keys, AWS credentials, `.env` files, key files), which the hooks check only in
  what the tool call itself says. The sandbox (Layer 2) closes your SSH keys and AWS credentials to
  everything the agent starts; a project's own `.env` and key files stay readable to the programs it
  runs, so add the ones that matter to File Shield's list;
- a script written AND run in the same command (`cat > r.py <<EOF … EOF && python3 r.py`,
  `printf … > x.sh; sh x.sh`, `… | tee x.py; python3 x.py`): the text it writes is the text judged,
  because the file does not exist yet when the hook looks (security round 6);
- a script fed to its interpreter instead of named (security round 7): on stdin
  (`python3 - a b <<'EOF' … EOF`, `python3 - <<< "…"`, `python3 - < x.py`, `cat x.py | python3 -`,
  `printf … | node -`, `bash -s < job.sh`) or as a file's text (`python3 -c "$(cat k.py)"`), with
  its arguments; and a script run from a copy the hook can not read yet (`cp k.py k2.py && python3
  k2.py`, `mv`, `cat a > b`, or a copy an earlier call of the session made) is judged by its source;
- the same script reading for the startup places: a script the agent runs whose text writes an SSH
  login file, a launchd job, a login item or a cron table is refused like the write itself.
- Linux's `/proc` spellings of a path (`/proc/self/root$HOME/…`, `/proc/<pid>/root/…`,
  `/proc/self/cwd/…`) as the path they spell (Linux round L1).

**When Blackbox's dashboard is down.** The hooks ask the dashboard for each verdict (it holds the
compiled rules in memory). If it does not answer — stopped, killed, hung or restarting — the hook
runner judges the call itself with the installed plugin's own judgement, locally and offline, so
stopping the dashboard does not switch protection off (Linux round L1: an agent killed it, then
read a protected file). An agent may not signal Blackbox's running programs (`kill` of their pid,
`kill -1`, their process group, a `pkill` / `killall` pattern that matches them, `systemctl --user
stop|restart|exit|isolate`, `loginctl terminate-user`), and the dashboard's service restarts
whatever way it ends (`Restart=always`, launchd `KeepAlive`). Only genuine breakage — the plugin
itself missing or broken — lets an agent go on unchecked (fail-open).

What only the sandbox (Layer 2, below) stops, because no text says which file will be opened:

- a path a program builds while it runs from anything else — input it reads, a file or the network,
  environment variables other than the home folder, values it computes;
- a compiled program, or a script fetched and run in one go;
- a script whose behaviour is only known at run time: it writes or fetches the code it then runs,
  decodes or decrypts it, picks a path by a condition, a loop or a value it computes, or is changed
  between the hook's look and the run (another process, a second command racing it);
- a script run by a program the hook does not know as a runner (an interpreter under another name,
  a build tool, a test runner, `make`, a package's own install script);
- a script larger than 256 KiB (flagged, not judged).

**Hooks only can never be a guarantee.** Layer 1 judges what a call SAYS; a script can always be
written so that what it does is decided only when it runs. For an agent on hooks only — one you
took out of the sandbox, one started another way, an IDE that starts its own agent, OpenClaw, or any
agent while File Shield is off — what the hooks can read, as listed above, is all there is. The sandbox (Layer 2) is
the guarantee: the kernel refuses the open, the write or the job whatever the script computes.
- Hermes's `execute_code` tool beyond what its code text says. When the Hermes agent is picked for
  the sandbox, Blackbox sets Hermes's interpreter-launcher hook point
  (`HERMES_EXECUTE_CODE_LAUNCHER`) to its sandbox launcher, so that Python runs inside the sandbox
  too and the agent shows as "sandboxed (kernel-enforced)". When the launcher is missing, or the
  Hermes has no such hook point, execute_code still runs, outside the sandbox, and the agent shows
  as "terminal tool sandboxed; execute_code hooks only", with the reason.

When a script that reads its paths at run time is run beside a protected item, or is too large to
read, File Shield flags it and says why, rather than showing a plain "allowed".

Only the operating system can see every file a process opens. That is **Layer 2**, the agent
sandbox, for the coding agents you pick (macOS today):

> Agents run inside Blackbox's sandbox: they can't use sudo, change their own hook settings, or
> reach protected items. Turn off per agent if a tool you need
> doesn't work.

**On by default.** Until the operating system's own file checks (Layer 3) exist, every agent
Blackbox finds runs inside the sandbox by default: on install, upgrade and `blackbox attach` each
detected agent is picked, unless you took it out of the sandbox before — your choice is kept
(`sandbox_declined`) and never overridden, upgrades included. Taking an agent out asks you first
(the companion app's dialog, or your password). A File Shield you turned off stays off
(`SANDBOX_DEFAULT = "on"` in `shields/files/sandbox/defaults.py`, since security round 5 proved the
sandbox with real agents).

- Blackbox writes a launcher for each agent you pick (`claude`, `codex`, `cursor-agent`, `gemini`,
  `copilot`, `cline`, `opencode`) and puts its folder first on your PATH (one marked block at the
  end of `~/.zshrc`, and `~/.bashrc` / `~/.bash_profile` when you have them). Starting the agent
  from a terminal then starts it inside macOS's own sandbox, built from your protected list.
- Blackbox keeps that block in place: its hooks refuse an agent's edit of the block (your own lines
  stay editable), and if something removes or changes the block anyway, File Shield puts it back
  within seconds and tells you. The shell startup files themselves (`~/.zshrc`, `~/.zprofile`,
  `~/.zlogin`, `~/.bashrc` …) are open to agents by default, inside the sandbox too, because
  installers write them. Set the permission "Editing your shell startup files" to ask or block and
  the sandbox closes them to writes.
- Inside it, nothing the agent starts — a script, a program it compiled, Python, a shell — can
  open, copy, list, change, move, link or delete a protected item, or rename a folder above one
  (the same for the existing folders above a settings or startup file it keeps closed),
  or change Blackbox itself. The kernel refuses it; no hook is needed and none can be skipped.
  Each refusal is shown with the program's name and counts as a File Shield hit.
- **Virtual machine tools and your ssh settings.** Lima writes `~/.lima/<name>/ssh.config` at every start and stops when it
  can not. If your `~/.ssh/config` includes that file, it is closed to agents, so an agent's `limactl start` fails with
  Lima's own error: start the machine yourself, or take the `Include` line out. Colima only notes that it could not write
  `~/.colima/ssh_config` and starts; `ssh colima` can point at an old port until you start Colima yourself.
- **Nothing is left to start by itself later — for every agent, sandboxed or not.** The places
  something starts from on its own or that you run later — launchd jobs (`~/Library/LaunchAgents`
  and the system's), login and background items, cron and `at`, OpenSSH's login files
  (`~/.ssh/authorized_keys`, `authorized_keys2`, `rc`, `environment`), ssh's settings with every file they
  include, the public keys in `~/.ssh` (a new one can be made) and Homebrew's own folders — are
  ONE list (`kernel/persistence_places`). Your shell startup files are on it too, but open by default:
  an agent's edit the hooks see is recorded and flagged in both modes, and refused once you set their
  permission to block, or to ask (until you allow it). The rest of this point is about the other places. The sandbox's profile closes
  them to writes, and Blackbox's hooks refuse an agent's write to them in every mode, by any route
  (`>>`, `tee`, `cp`, a script it writes or runs, Python, a file tool, Codex's `apply_patch`), plus
  the commands that schedule a job without naming a file (`crontab -`, `at`, `launchctl
  bootstrap|load|submit`, `sfltool add-item`, `defaults write com.apple.loginwindow …`), also handed
  to another shell, run through a wrapper (`script -q /dev/null crontab f`, `nohup`, `arch`, `flock`,
  `env`) or started from an argv list in code whose name is joined from literals or the script's own
  arguments (`subprocess.run(['cron' + 'tab', f])`, a script's `["def" + "aults", "write",
  sys.argv[1] + sys.argv[2], …]`), and a plist editor writing the login window's or a launchd job's
  file (`plutil -insert`, `PlistBuddy -c Add …`; `PlistBuddy -c Print` and `plutil -p` only read). A
  name glued at run time any other way (`''.join(reversed(…))`, `chr()`, a value read from a file)
  can not be judged by text: that is the sandbox's job. On hooks only this is as far as a hook can read (above); in the sandbox the
  kernel refuses a write to those files and folders whatever the script computes (the login
  window's preference files included: a direct `cp` or `plutil` of them is refused). A preference written through macOS's
  preferences service (`defaults write`, `CFPreferences` from code) is written BY that service
  (cfprefsd), so file rules alone do not see it (measured on macOS 27; security round 7 found the
  real login-window and login-items domains written from inside the sandbox that way). The sandbox
  therefore closes cfprefsd to agents (`CLOSE_PREFERENCES_THROUGH_CFPREFSD`, on since fix wave 10):
  preferences are written directly by the agent's own process, so the file rules hold — the login
  window's and login items' preferences stay unchanged (a refused write there is silent: `defaults`
  still answers 0), while every other preference, git, npm and brew keep working. One cost: a
  preference a sandboxed program writes reaches an app that is already running only when that app
  restarts. Reading them, and
  running a program from Homebrew's folders, stays allowed. If you meant it, add the job, key or
  line yourself in your own terminal.
- **Your editors' settings, tasks and MCP files are on that list too**, in the main folder and in every profile (VS Code,
  VSCodium, Cursor, Windsurf). On Linux a file an existing profile doesn't have gets an empty one, so an agent can't add it.
  Not covered there: a profile made while an agent runs, until that agent starts again.
- **Your own program folders are closed to writes** (`~/.local/bin`, `~/.cargo/bin`, `~/go/bin`,
  `~/bin`, `~/.npm-global`, `~/Library/Python/*/bin` and every PATH folder inside your home that you
  own): a program an agent left there would run outside the sandbox the next time you type its
  name. Global installs go through Blackbox instead (below). The sandbox permission `tool-folders`
  opens them again. Network Shield's persistence watch still raises a **critical** alert for every
  new program an agent writes into a folder on your PATH.
- Cursor and Windsurf can be opened inside the sandbox from File Shield's page ("Open protected";
  quit the editor first). Blackbox says it is running only once it still runs a few seconds later.
  These editors sandbox their own web pages, and two sandboxes can not nest, so inside Blackbox's
  sandbox the editor runs with its own one off: Blackbox's sandbox then covers the whole editor and
  your protected items, but its web pages lose that extra isolation. Apps from the App Store can not
  be opened inside at all.
- The dashboard shows, per agent session, whether it ran inside the sandbox — proven by a file
  only a sandboxed process can not read, so it can not be faked.

What Layer 2 can not do, plainly:

- An agent started another way (a full path, an IDE that starts it itself) is not inside — it keeps
  Layer 1.
- **sudo and other setuid tools.** macOS does not start a setuid program inside any sandbox, and no
  rule can allow it. `sudo`, `su`, `top`, `crontab -l` (and `at`, `login`, `quota`) answer with
  "Blackbox's sandbox refused this (top): macOS doesn't allow setuid programs inside the agent
  sandbox; run it in your own terminal". `ps` works: the sandbox gets its own copy without the
  setuid bit (first on the sandboxed PATH only; an absolute `/bin/ps` still fails). Use
  `ps -Ao pid,pcpu,comm -r` instead of `top`.
- **Homebrew installs: Blackbox installs for the agent.** Homebrew runs each install inside its own
  sandbox, and macOS will not start a second sandbox inside one (`sandbox_apply: Operation not
  permitted`). So inside the sandbox `brew` is Blackbox's shim: `brew install|upgrade|reinstall|
  uninstall <names>` (and `--cask`) is sent to Blackbox, which accepts package names from
  Homebrew's official taps only (no other tap, URL, file, `--HEAD`, `--build-from-source` / `-s` or
  other flags beyond `--cask`, `--formula`, `--quiet`, `--verbose`), refuses a package a threat rule
  lists, and runs a fixed `/opt/homebrew/bin/brew install <names>` as you, with a clean
  environment, streaming the output back. Each run is recorded and you are notified. Other `brew`
  commands (`list`, `info`, `search`, `outdated`, `deps`) run inside the sandbox as they are.
  It is decided by the sandbox permission `homebrew` (below): `allow` (default: allow and notify),
  `ask` (you answer Allow once / Always for this agent here / Keep blocked) or `block`; the older
  setting `agent_packages.installs` is read until you set the permission. If Blackbox can't be
  reached, nothing is installed and the agent is told to run `brew` in
  your own terminal. **Security cost:** Homebrew's own install scripts run outside the sandbox,
  with your rights, exactly as when you run `brew` yourself. Other tools that sandbox themselves
  (SwiftPM manifest builds, an agent's own sandbox mode) still can't run inside.
- **Opening or driving other apps** goes through Blackbox, never straight from inside: the
  sandbox keeps LaunchServices (`open`) and `osascript` / `automator` / `shortcuts` closed, because
  the other app would do the work outside the sandbox. Blackbox opens a web link, a folder, or a
  file in a named app for the agent, and runs one AppleScript you have read, each under its
  sandbox permission (below). Not covered: a program the agent compiles itself that sends
  AppleEvents through macOS's own frameworks. The only rule that stops that inside a sandbox makes
  every app launch from the agent hang, so it is not used; the OS's own file checks (Layer 3) close it.
- **A folder that holds a protected item** is not swept whole, sandboxed or not: `grep -r … ~` or
  `zip -r b.zip ~/Documents` is refused when `~/Documents` holds a protected folder, with "~/Documents
  contains a protected folder; exclude it or work on a subfolder" — name the subfolders or files you
  need (an exclude option alone is not enough).
- When the sandbox refuses something, the agent is told "Blackbox's sandbox refused this (…)" beside
  the error, and the refusal counts on the session (every kind, not only files).
- A running agent keeps the protection it started with; restart it after you change the list or a
  permission. File Shield's page names each running agent that still has its old permissions and
  offers to stop it (you confirm).
- Linux: the sandbox is ported (`blackbox-sandbox`: namespaces, seccomp, Landlock; hooks only where the kernel lacks them). Windows: not yet (Layer 1 only there). See `THREAT_MODEL.md` U3 and U4.

## Sandbox permissions

The sandbox is on by default and closes more than an agent sometimes needs. Each ability below is a
**permission** you set to block, ask (you are asked each time: Allow once / Always for this agent
in this project / Keep blocked) or allow — for every agent, one agent, one project folder, or one
agent in one project; the most specific rule wins, in both directions. Turning one up asks you
first (your password or the companion app). A permission enforced by **the profile** reaches an
agent at its next start (the Hermes agent: its next command); one done by **Blackbox** (outside the
sandbox, checked and recorded) applies at once, and so does one judged by **the hooks** (every
agent's tool calls, sandboxed or not). Every permission is also on the dashboard's Security page
(`/security`), where each one shows what it allows, what the agent meets while it is blocked, and
what can go wrong if you relax it.

| Permission | What it unlocks | Done by | Default | Cost of allowing it |
|---|---|---|---|---|
| Homebrew installs | `brew install/upgrade/reinstall/uninstall` | Blackbox | allow | install scripts run outside, with your rights |
| Global installs | `npm i -g`, `pipx install`, `pip install --user`, `cargo install`, `gem install`, `uv tool install` — names only, threat-checked; run with YOUR package manager (the one your shell finds in Homebrew's `bin`, `/usr/local/bin`, Volta, `~/.cargo/bin`, `~/.local/bin`; never a Homebrew keg's), and npm with Homebrew's prefix unless your `~/.npmrc` sets one | Blackbox | allow | install scripts run outside; the program lands on your PATH |
| Writing to your tool folders | direct writes to `~/.local/bin` and the other folders above | profile | ask | a program left there runs outside the sandbox later |
| Opening web links | `open https://…` (sign-ins) — threat-checked, http/https only | Blackbox | allow | the page loads outside; a link can carry data out |
| Opening files in apps | `open -a App file`, a folder in Finder — never Terminal or another app that runs commands, never a protected file | Blackbox | ask | the app works on the file outside |
| AppleScript | one `osascript` script at a time, shown to you in full | Blackbox | block (ask: once only, never always) | a full escape for that run |
| Stopping your programs | stopping a stray dev server or a port holder the agent may not signal itself — never Blackbox, macOS, another user's or another agent's process | Blackbox | ask | a wrong process would stop a program you use |
| Docker | the container engine's socket (Docker Desktop, colima, OrbStack, Lima, Podman, Rancher's `~/.rd`) and ports 2375/2376 | profile | ask | a container runs outside and can mount any folder |
| Services on this Mac | connecting to programs listening on this Mac; when blocked, listed ports (and Blackbox's dashboard) stay reachable, and listing a port lets agents reach whatever runs there: a database can run programs and open files outside the sandbox. On a Mac the default socket file of a database (Postgres, MySQL, MongoDB) is always closed: list its port and connect to `127.0.0.1` | profile | allow | on a Mac, while the agent's internet is limited (the default), only the listed ports, Blackbox's dashboard and the usual ports of dev servers (3000 to 3010, 4200, 4321, 5173 to 5199 and 8000) that no other program holds when the agent starts. A program that starts later on one of those ports can be reached, and a proxy there would get around the internet limit. Without that limit, and on Linux, other programs listening here too |
| Clipboard | `pbpaste` and reading what you copied (blocking it also stops copy and paste in an editor opened in the sandbox) | profile | allow | what you copied may be a password |
| Keychain | `security`, git's keychain helper, agent sign-ins kept in the keychain (macOS; on Linux the keyring is blocked for now). On ask, only the agent's own sign-in, and any other item one at a time. **On ask or block Codex can not reach its model on macOS** and blames the network: allow it for Codex | profile | allow | the agent can use keychain items that trust the tool it runs |
| System services Blackbox has not listed (macOS) | every system service beyond the few that common tools need; blocked, the agent runs in the strict sandbox. **It does not close your keychain by itself:** set *Keychain* to ask or block for that. Codex can not reach its model then | profile | allow | the agent can reach any system service Blackbox does not refuse by name |
| Camera and microphone | recording; while blocked no camera or audio device is visible, so no sound plays inside either | profile | block | the agent could record you |
| Codex without its own sandbox (Codex only) | Codex running commands inside Blackbox's sandbox. Its own sandbox can not start there, on macOS or Linux, so while this is blocked Codex started by name can run no command, and says so when it starts | profile | block | you lose what Codex's own sandbox adds: Codex can write outside the project, in your other folders too, and its commands reach the internet through Blackbox's check |
| Opening apps you installed | `open -a` for an app you put in `/Applications` or `~/Applications` yourself (owned by you, writable by nobody else, never an app driver); also needs *Opening files in apps* | Blackbox | ask | any program running as you can replace such an app |
| Adding things that start by themselves | launchd jobs, login items, cron and `at`, systemd units, SSH login files, git's settings — for an agent outside the sandbox; refused in every mode while blocked | hooks | block | it runs later by itself, outside Blackbox's checks |
| Editing your shell startup files | `~/.zshrc`, `~/.bashrc`, `~/.profile` and the like — Blackbox's own line in them stays protected; recorded and flagged while allowed; refused in every mode while blocked, and on ask until you allow it | hooks and profile | allow | what it adds runs in your next terminal, outside the sandbox |
| sudo changes to system folders | `sudo` writes into `/etc`, `/usr`, `/boot` and the machine's other own folders (refused in Block mode while blocked) | hooks | block | the agent can change how the whole machine works |
| Installs that name no publisher | a skill install naming no publisher while a curator kill for a whole publisher is in force | hooks | block | the killed publisher's package can come in unnamed |
| Packages with known vulnerabilities | installing a version with a published vulnerability (always flagged; in Block mode, while this is blocked, a version the threat graph lists is refused). The vulnerability database (OSV.dev) is looked up only for Hermes and OpenClaw, and only flags | hooks | allow | the vulnerable version stays until someone upgrades it |

**Codex without its own sandbox** is decided again at every start. Blackbox adds
`--sandbox danger-full-access` to that one start only when its own sandbox applies, the internet limit
is on and Codex runs Blackbox's hooks. It never overrides read-only (a flag, your settings, a profile, or
Codex's default in a folder you have not told it to trust) or a policy your organisation manages. It
never changes Codex's approval setting or its files. When it can't tell, it leaves Codex as it is and
says why. A resumed session needs `--sandbox workspace-write` with it, because Codex may have kept a
stricter choice made in that session. To keep Codex's writes to the project as well, on macOS block
*Your whole home folder* for Codex; on Linux use folder rules. On Linux, allowing *Sandboxes of the
agent's own* does not make Codex's sandbox work.

**Moving files with `git mv` (Linux).** Inside the sandbox, `git mv` into or out of a folder Blackbox keeps in place (one
above a protected item or a closed settings file) fails with "Invalid cross-device link"; within the folder it works. Plain
`mv` works both ways, followed by `git add -A`; so do `git checkout`, `git commit` and `git stash`.

**Databases on this computer (Linux).** An agent reaches a local Postgres, MySQL, MariaDB or MongoDB by its port, never by
its default socket file, whatever the permissions say: connect to `127.0.0.1` (`psql -h 127.0.0.1`). A
database first started while the agent runs can be reached by its socket file until the agent is started again: start the
database before the agent. The reason: the sandbox closes the folders that are there when the agent starts, and some
databases' folder is there only while they run (Ubuntu's MySQL). One that restarts while the agent runs stays closed. A
database set up to keep its socket somewhere else is not covered.

**Folder rules** keep a folder out of reach (`none`: no read, no write) or read-only (`read`) for
every agent, one agent or one project — they only ever tighten. Mounting a protected item (or a
folder holding one) into a container is refused by the hooks too (`docker run -v …`).

A hooks permission does not open the sandbox: inside it, the startup places stay closed whatever you
set. The one exception is the shell startup files, which are open inside it while their permission is
on allow (the default).

**Never unlocked**, whatever you set: Blackbox's own files, Hermes' `config.yaml` and `.env`, every
agent's hook settings, the places something starts from by itself from inside the sandbox, your protected items, ssh into this Mac (Seatbelt's `localhost` covers every address of this Mac),
signals to programs outside the sandbox, sudo / setuid programs, blocking Blackbox's dashboard, and
writing a repository's git hooks (`.git/hooks`, a submodule's `.git/modules/…/hooks`) on macOS: a hook
runs at your next `git`, outside the sandbox. The cost: tools that install hooks — `pre-commit
install`, `git lfs install`, husky v4 — fail inside the sandbox; run them in your own terminal.
Not controllable at all: setuid tools. Screen capture is partly closed on macOS: the sandbox refuses
ScreenCaptureKit and the `screencapture` tool, while the older CoreGraphics capture calls stay open;
both need the Screen Recording permission macOS gives the terminal app itself.

```yaml
plugins:
  entries:
    blackbox:
      agent_sandbox:
        permissions:   # at most 200; a permission not named keeps its default
          - {permission: docker, mode: allow, agent: claude-code, project: "~/work/shop"}
          - {permission: global-installs, mode: ask}
          - {permission: local-ports, mode: block, ports: [5432, 3000]}
        folders:       # at most 100
          - {path: "~/clients", access: none}
          - {path: "~/work/shop/secrets", access: read, agent: codex}
```

Agents on hooks only (not in the sandbox) get the folder rules (in what a tool call itself says, not
inside a script file it runs: see the end of this paragraph), the startup places and the hooks
permissions through their hooks; the other permissions need the sandbox. The hook reads the same folder rules the profile is
built from, for the agent and the folder it works in: a folder kept out refuses any touch (reading,
listing, a `cd`, writing, a whole-tree command on a folder above it); a read-only folder refuses
writes, redirects, deletes, moves, new files and permission changes there, and stays readable. Like
every hook check, it judges what a call names: a program that builds a path while it runs is stopped
only by the sandbox. The hooks do not check a script file the agent runs for folder rules. They do
check it for the items on File Shield's own list, so for an agent on hooks only, add a folder that must
stay closed to that list too.

## Setting

```yaml
plugins:
  entries:
    blackbox:
      shields:
        file-shield:
          enabled: true
          protected: ["~/Documents/Taxes", "~/.config/my-app/token.json"]
          folders: ["~/Downloads"]
          sandboxed: ["claude-code", "codex"]   # Layer 2 — taking one off asks you first
```

The whole disk, your whole home folder and the folders that hold every user (`/Users`) cannot be
protected: that would stop every agent from working at all.

## Endpoints

`/api/shields/file-shield/api/<name>` — reads `protected`, `hits`, `changes`, `sandbox` (which agents
are sandboxed, their launchers, the editors that can be opened inside), `watch-plan` (signed, for
the helper), `permissions` (the permissions, your rules, the never-list, `restart_needed`),
`permission-requests`, `brew-job`, `install-job`; writes `protect`, `unprotect` (held for your
approval), `open-protected` (`{"app": "cursor"}`), `file-report` (the helper's, signed — including
the sandbox's refusals), `permission-set` / `permission-clear` / `folder-set` / `folder-clear`
(one `agent`, several `agents`, or neither for every agent; revoking an allow or blocking applies at once, turning up is held for your approval), `permission-answer` (`{"id", "choice", "project"}`: `once`, `agent` for this agent type, `all` for every agent, `always` for this agent in this project, or `keep-blocked`; `project: true` keeps an allow to the request's project; a request nobody answers is a deny), `stop-agent`
(held for your approval), and the brokers `brew`, `install`, `open-link`, `open-app`, `applescript`.
