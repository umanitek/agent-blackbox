"""The catalogue of sandbox permissions: every ability the person can unlock or lock per agent and
per project, what each costs, how it is enforced, and the list nothing unlocks.

Founder decisions (2026-11-23, F1–F9 as recommended): global installs allowed through Blackbox's
broker (F1); the agent tool folders blocked now that the global-installs broker ships (F2); "Always" means this agent
in this project (F3); Docker asks, per project (F4); AppleScript only ever asks once (F5); the
most specific scope wins both ways, the never-list above all (F6); ssh to this Mac never (F7);
keychain and clipboard allowed, camera and microphone blocked once the OS check is proven (F8);
hooks-only agents get folder rules and the persistence places only (F9).

``controllable`` is False where Blackbox can not yet prove the OS enforces it (probed on macOS
27.2, 2026-11-23): such a permission is listed as "not controllable yet" and no rule for it is
accepted, so the page never promises what the kernel does not do. It is per OS: the camera and
microphone are controllable on both (Linux hides their devices and sound servers inside the sandbox;
macOS refuses Seatbelt's camera and microphone operations and the camera and audio services, proven
2026-12-12); the keychain is controllable on macOS (the keychain daemon and the person's keychain files are
refused while it is blocked, proven 2026-12-12), and on Linux it is blocked whatever the rule (the session bus that reaches the keyring
is hidden in phase 1, founder decision F4). The sentences name the machine as a person does on it
(``kernel.os_layout.machine_words``: "this Mac", "this computer").

Usage::

    BY_ID["docker"].default     # Mode.ASK
    NEVER                       # what no permission unlocks
"""

from __future__ import annotations

import sys

from .....kernel import constants, persistence_places, protected_defaults
from .....kernel.os_layout import machine_words
from . import dev_ports
from .model import TARGET_HOST, TARGET_ITEM, Mode, Never, Permission, Route

LINUX = sys.platform.startswith("linux")
MACOS = sys.platform == "darwin"
#: Why ``internet`` is not controllable here: the internet limit is the helper's proxy (DEC-142)
#: plus each OS's own refusal of everything else — macOS's Seatbelt profile, Linux's agent guard
#: (LOOP-003 N3: shipped with the helper that reads the policy's ``egress-port``). Other systems
#: have neither.
INTERNET_ELSEWHERE = "this system limits each agent's network its own way"
#: "this Mac" / "this computer".
THIS_MACHINE = machine_words()
#: What a listed port can mean, said wherever a port is listed: a database works with its own rights, not the agent's.
DATABASE_REACH = "a database can run programs and open files outside the sandbox"
#: What an agent reaches while local services are allowed. WHY per OS: macOS's internet limit, on by default, closes every
#: local port but the listed ones and a few dev-server ports too (``platform/macos/egress_profile``); the Linux limit leaves them open (BB-341).
LOCAL_SERVICES_COST = ("while the agent's internet is limited (the default) it reaches only the ports you list, Blackbox's "
                       f"dashboard and the usual ports of dev servers ({dev_ports.words()}). A dev-server port that another program holds "
                       "when the agent starts stays closed; a program that starts there later can be reached, "
                       "and a proxy there gets around the internet limit. Without that limit the agent can reach other programs "
                       "listening on this Mac too. Listing a port lets agents reach "
                       f"whatever runs there: {DATABASE_REACH}" if MACOS else f"the agent can talk to anything listening on {THIS_MACHINE}: {DATABASE_REACH}")

BLOCK_ASK_ALLOW = (Mode.BLOCK, Mode.ASK, Mode.ALLOW)
BLOCK_ALLOW = (Mode.BLOCK, Mode.ALLOW)
#: Why a permission is "not controllable yet": its OS check is not proven on a real service.
UNPROVEN = (f"not controllable yet: Blackbox has not yet proven that {'Linux' if LINUX else 'macOS'} enforces it, so it is "
            "not offered")
#: Rules for one ssh host or one keychain item (DEC-257) are read by what enforces them: Blackbox's internet proxy (the
#: helper) for a host, and the ``security`` stand-in on the sandboxed PATH for an item. Until both read them, the
#: permissions are not offered: a rule that nothing enforces would read "on" while the old behaviour still holds.
SSH_HOSTS_PENDING = "arrives with the next release: Blackbox's internet proxy reads a host rule from then"
KEYCHAIN_ITEMS_PENDING = "arrives with the next release, with the sandbox's security stand-in"
#: Linux, phase 1 (F4): the keyring is reached over the session bus, which the sandbox hides.
KEYCHAIN_BLOCKED = ("blocked inside the sandbox on Linux for now: the session bus that reaches your keyring is hidden "
                    "there (gh and git fall back to their own token files)")
#: The refusal kinds (``agent_hooks`` sandbox errors) that mean an agent wanted a permission.
KIND_DOCKER, KIND_LOCAL_PORT, KIND_TOOL_FOLDER = "docker", "local-port", "tool-folder"
KIND_OPEN_APP, KIND_APP_DRIVER, KIND_SIGNAL = "open-app", "app-driver", "signal"
#: Linux: the display server refused (the clipboard is the display there).
KIND_DISPLAY = "display"
#: A tool sign-in in the home folder refused under strict home (``kernel.protected_defaults.HOME_SIGN_INS``).
KIND_SIGN_IN = "tool-sign-in"

#: What the nested-sandboxes permission can not do on Linux (BB-LINUX-096, decided: say so): rootless
#: Podman needs the setuid newuidmap, and no process in Blackbox's sandbox may gain privileges
#: (no_new_privs), so allowing it does not make Podman work; bubblewrap and a browser's sandbox do.
NESTED_PODMAN_NOTE = ("rootless Podman does not run inside even when this is allowed: it needs the setuid newuidmap, "
                      "and nothing in Blackbox's sandbox may gain privileges")

#: How an agent opens a file in an installed app on this system, in its own words (BB-160: Linux was told "open -a").
OPEN_APPS_HOW = "open -a App file" if MACOS else "xdg-open file" if LINUX else "opening a file in an app"
OPEN_APPS_UNLOCKS = f"{OPEN_APPS_HOW}, for an installed app that is not an app driver"

PERMISSIONS: tuple[Permission, ...] = (
    Permission("homebrew", "Homebrew installs", "brew install, upgrade, reinstall and uninstall, done by Blackbox for the agent",
               "Homebrew's install scripts run outside the sandbox with your rights", Route.BROKER, Mode.ALLOW, BLOCK_ASK_ALLOW,
               when_blocked="brew install and the other Homebrew commands are refused; the agent tells you to run them yourself"),
    Permission("global-installs", "Global installs", "npm i -g, pipx install, pip install --user, cargo install, gem install, "
               "uv tool install — done by Blackbox for the agent, names only, each checked against the threat rules",
               "the package's install scripts run outside the sandbox, and its program lands on your PATH",
               Route.BROKER, Mode.ALLOW, BLOCK_ASK_ALLOW,
               when_blocked="npm i -g, pipx install and the like are refused; installs into the project (npm i, pip in a venv) still work"),
    Permission("tool-folders", "Writing to your tool folders", "direct writes to ~/.local/bin, ~/.cargo/bin, ~/go/bin, ~/bin "
               "and the other program folders on your PATH that you own",
               "a program the agent leaves there runs outside the sandbox the next time you type its name",
               Route.PROFILE, Mode.ASK, BLOCK_ASK_ALLOW, refusal_kinds=(KIND_TOOL_FOLDER,),
               # F2 made this blocked once the broker shipped; DEC-257 makes every block approachable: asked, never open unasked.
               when_blocked="the agent can not drop a program into ~/.local/bin or the other folders on your PATH"),
    Permission("open-links", "Opening web links", "open https://… in your browser (sign-ins such as gh auth login --web)",
               "the page loads outside the sandbox, and a link can carry data out", Route.BROKER, Mode.ALLOW, BLOCK_ASK_ALLOW,
               refusal_kinds=(KIND_OPEN_APP,),
               when_blocked="the agent can not open a page in your browser; sign-ins that need a browser (gh auth login --web) stop"),
    Permission("open-apps", "Opening files in apps", OPEN_APPS_UNLOCKS,
               "the app works on the file outside the sandbox, with your rights", Route.BROKER, Mode.ASK, BLOCK_ASK_ALLOW,
               refusal_kinds=(KIND_OPEN_APP,),
               when_blocked=f"{OPEN_APPS_HOW} is refused; the agent can still read and write the file itself"),
    Permission("applescript", "AppleScript", "one osascript script at a time, shown to you in full before it runs",
               "the script drives other apps outside the sandbox — a full escape for that run",
               Route.BROKER, Mode.BLOCK, (Mode.BLOCK, Mode.ASK), refusal_kinds=(KIND_APP_DRIVER,),
               controllable=MACOS, note="" if MACOS else "macOS only",   # AppleScript is macOS's (BB-160)
               when_blocked="osascript is refused; nothing drives your other apps"),
    Permission("stop-processes", "Stopping your programs", "stop a stray dev server or a program holding a port",
               "a wrong process id would stop a program you are using", Route.BROKER, Mode.ASK, BLOCK_ASK_ALLOW,
               refusal_kinds=(KIND_SIGNAL,), acts_on_answer=True,
               when_blocked="the agent can not stop a program outside the sandbox; you stop it yourself"),
    Permission("docker", "Docker",
               "docker, podman, colima, lima, tart and the other container and VM tools: their control sockets",
               "a container or VM runs outside the sandbox and can mount any folder, protected ones too",
               Route.PROFILE, Mode.ASK, BLOCK_ASK_ALLOW, refusal_kinds=(KIND_DOCKER,),
               when_blocked="docker, podman, colima, lima and tart commands fail: their control sockets are closed"),
    # DEC-165 (DN-0272): a sandbox the agent makes for itself — Claude Code's bubblewrap, Chromium's
    # own sandbox, rootless Podman — needs new user and network namespaces and the mount calls, which
    # the Linux launcher's seccomp filter refuses unless this is allowed for that agent.
    Permission("nested-sandboxes", "Sandboxes of the agent's own", "making its own sandbox inside Blackbox's: Claude Code's "
               "bubblewrap, a browser's sandbox (new namespaces and mounts)",
               "the kernel code those calls reach is a frequent way out of a sandbox, and the kernel's machine-wide /proc files "
               "(its keyrings, timers and kernel addresses) are no longer hidden from that agent: its own sandbox could not mount "
               "/proc over them. Even allowed, Blackbox's netlink limits hold inside it: nft and conntrack in the agent's own "
               "network fail, and hot-plug listeners (udevadm monitor) hear nothing. A protected file that another program saves while "
               "that agent runs may stay open to it: its own sandbox can keep Blackbox from closing the new file",
               Route.PROFILE, Mode.BLOCK, BLOCK_ALLOW,
               controllable=LINUX, note=NESTED_PODMAN_NOTE if LINUX else "Linux only",
               when_blocked="the agent's own sandboxing fails inside: run a browser with --no-sandbox, or allow this for the agent"),
    # BB-216, BB-224: Codex's own sandbox can not start inside Blackbox's, so every command it ran failed. Off only after the person's
    # yes, told what is lost, and only for a start that passes every check (agent_hooks/codex_launch).
    Permission("codex-own-sandbox", "Codex without its own sandbox", "Codex runs commands inside Blackbox's sandbox: its own "
               "can not start there, so Blackbox starts Codex with its own switched off, one start at a time",
               "you lose what Codex's own sandbox adds: Codex can write outside the project, in your other folders too, and its "
               "commands reach the internet through Blackbox's check. Blackbox's sandbox still holds; " + ("block Your whole home "
               "folder for Codex to keep its writes to the project" if MACOS else "a folder rule keeps a folder out of Codex's reach"), Route.PROFILE, Mode.BLOCK, BLOCK_ALLOW,
               controllable=MACOS or LINUX, note="Codex only" if MACOS or LINUX else "macOS and Linux only", cost_told=True,
               when_blocked="Codex started by name can not run commands; Blackbox says so when it starts. Read-only and a managed "
                            "policy are never overridden"),
    Permission("local-ports", f"Services on {THIS_MACHINE}", f"connecting to programs listening on {THIS_MACHINE} (databases, dev servers)",
               LOCAL_SERVICES_COST, Route.PROFILE, Mode.ALLOW, BLOCK_ALLOW,
               refusal_kinds=(KIND_LOCAL_PORT,), ports=True,
               when_blocked="connections to databases and dev servers on this machine fail, except the ports you list. "
                            f"Listing a port lets agents reach whatever runs there: {DATABASE_REACH}"),
    Permission("internet", "Internet without Blackbox's check", "connecting to any address on the internet directly, "
               "not through Blackbox's proxy",
               "the agent can reach any server, known-bad ones too, and send out what it can read",
               Route.PROFILE, Mode.BLOCK, BLOCK_ALLOW, controllable=MACOS or LINUX, note="" if MACOS or LINUX else INTERNET_ELSEWHERE,
               when_blocked="the agent reaches the internet only through Blackbox's proxy. While DNS Shield is on, the proxy "
                            "refuses the domains on its lists; listed IP addresses need the Threat Firewall. Tools that "
                            "ignore proxy settings can not connect"),
    Permission("terminal-permissions", "Your terminal's privacy permissions",
               "the agent uses what you allowed your terminal app: Full Disk Access, ~/Documents, ~/Desktop, ~/Downloads, "
               "the camera and the others in Privacy & Security, without asking you again",
               "whatever your terminal may open, the agent opens too, silently",
               Route.PROFILE, Mode.ALLOW, BLOCK_ALLOW, controllable=MACOS, note="" if MACOS else "macOS only",
               when_blocked="the first time an agent program opens a protected folder or device, macOS asks you, naming "
                            "that program; your answer counts for it from then on"),
    Permission("unlisted-system-services", "System services Blackbox has not listed",
               "every macOS system service, device driver and shared-memory channel beyond the few that git, python, "
               "npm, curl, ssh and compilers need (STRICT sandbox while blocked)",
               "the agent can reach any system service on this Mac that Blackbox does not refuse by name",
               Route.PROFILE, Mode.ALLOW, BLOCK_ALLOW, controllable=MACOS, note="" if MACOS else "macOS only",
               when_blocked="the agent runs in the strict sandbox: a tool that needs an unlisted system service fails, "
                            "and the refusal names the service. This does not close your keychain: set Keychain to ask or "
                            "block for that (Codex can not reach its model then)"),
    Permission("clipboard", "Clipboard", "pbpaste and reading what you last copied",
               "what you last copied may be a password or a key (blocking it also stops copy and paste inside an editor "
               "opened in the sandbox)", Route.PROFILE, Mode.ALLOW, BLOCK_ALLOW,
               refusal_kinds=(KIND_DISPLAY,) if LINUX else (),
               when_blocked="pbpaste and reading what you copied fail (copy and paste inside a sandboxed editor stops too)"),
    # Three modes (security review G6, DEC-266): allow = open (the agent reaches the keychain itself); ask = its own
    # items only (the keychain closed in the sandbox; Blackbox's go-between serves the agent type's own sign-in and asks
    # for any other item one at a time, keychain-items); block = nothing, its own sign-in included.
    Permission("keychain", "Keychain", "security, git's keychain helper and agent sign-ins that use your keychain; on ask, "
               "only the agent's own sign-in, any other item asked one at a time",
               "the agent can use keychain items that trust the tool it runs", Route.PROFILE, Mode.ALLOW, BLOCK_ASK_ALLOW,
               controllable=not LINUX, note=KEYCHAIN_BLOCKED if LINUX else "",
               when_blocked="keychain reads fail: git's keychain helper, gh and agents that keep their sign-in in the "
                            "keychain (Claude Code) are signed out inside the sandbox; use a token in the environment "
                            "or a file instead (on ask, the agent's own sign-in still works). On ask or block Codex can not "
                            "reach its model on macOS and blames the network: allow this for Codex"),
    Permission("ssh-hosts", "ssh to other machines", "ssh, scp and git over ssh to a host you allowed, one host at a time "
               "(your ssh-agent signs; the key files stay closed)",
               "the agent can log in to that machine and run commands there, outside the sandbox", Route.BROKER, Mode.ASK,
               BLOCK_ASK_ALLOW, targets=TARGET_HOST, controllable=False, note=SSH_HOSTS_PENDING,
               when_blocked="ssh reaches only the common git hosts (github.com, gitlab.com, bitbucket.org, codeberg.org) "
                            "through Blackbox's proxy"),
    Permission("keychain-items", "Other tools' keychain items", "the security command reading or saving one keychain "
               "item by its name, done by Blackbox outside the sandbox (an agent's own sign-in needs no answer)",
               "the item may be another tool's password or token", Route.BROKER, Mode.ASK, BLOCK_ASK_ALLOW,
               targets=TARGET_ITEM, controllable=False, note=KEYCHAIN_ITEMS_PENDING,
               when_blocked="security finds no item but the agent's own sign-in; dumping or exporting the keychain is "
                            "refused in every mode"),
    Permission("admin-commands", "Commands as an administrator", "sudo <command>: one command at a time, shown whole "
               "in your system's password dialog and run once outside the sandbox (nothing is remembered)",
               "the command runs as root for the whole machine", Route.BROKER, Mode.ASK, (Mode.BLOCK, Mode.ASK),
               when_blocked="sudo is refused inside the sandbox; run the command yourself"),
    Permission("mounts", "Mounting disk images and network shares", "attaching a disk image (hdiutil attach) or mounting a "
               "network share (smb, nfs, afp) from inside the sandbox",
               "a crafted disk image puts the system's filesystem code in the agent's reach, a share can carry your stored "
               "sign-in to a server the agent names, and a mounted volume outlives the agent",
               Route.PROFILE, Mode.ALLOW, BLOCK_ALLOW, controllable=MACOS, note="" if MACOS else "macOS only",
               when_blocked="disk images can not be made, attached or mounted and network shares can not be mounted "
                            "(create-dmg and other disk-image builds fail; diskutil can not list disks)"),
    Permission("screen", "Using the screen", "opening windows and apps, and the window server every keystroke, click "
               "and screenshot goes through",
               "with your terminal's Accessibility, the agent can post keystrokes and clicks into your other apps (your "
               "Terminal runs them outside the sandbox)",
               Route.PROFILE, Mode.ALLOW, BLOCK_ALLOW, controllable=MACOS, note="" if MACOS else "macOS only",
               when_blocked="nothing the agent starts can open a window or an app (a test browser, a plot window, an editor "
                            "it launches); command-line work keeps working"),
    Permission("home-files", "Your whole home folder", "writing anywhere in your home folder and reading its hidden files "
               "(other tools' settings, sign-ins and histories, other agents' folders), not only the project, caches and "
               "the agent's own folders", "the agent can change any tool's settings in your home, write into your other "
               "projects and read other agents' and tools' files", Route.PROFILE, Mode.ALLOW, BLOCK_ALLOW,
               controllable=MACOS, note="" if MACOS else "macOS only",
               when_blocked="strict home: the agent writes only in the folder it started in, its caches and its own "
                            "folders, and reads hidden files only from a measured list (git, shells, ssh config, language "
                            "tools); gh, docker and npm sign-ins are asked for once (tool sign-ins)"),
    Permission("tool-sign-ins", "Tool sign-ins (strict home)", "reading the gh, docker, npm and .netrc sign-ins in your "
               "home folder while it is strict for this agent", "the agent can act as you on GitHub, Docker registries "
               "and npm", Route.PROFILE, Mode.ASK, BLOCK_ASK_ALLOW, controllable=MACOS, note="" if MACOS else "macOS only",
               refusal_kinds=(KIND_SIGN_IN,),
               when_blocked="with strict home on, gh, git push over https through gh, docker's contexts and registry "
                            "logins, and private npm packages fail"),
    Permission(protected_defaults.DEV_TOKENS, "Developer tokens",
               "the token files git, gh and the package tools read: ~/.git-credentials, gh's hosts.yml, ~/.pypirc, "
               "cargo's and RubyGems' credentials, ~/.vault-token, Terraform Cloud's",
               "the agent can push code, publish a package or read a vault as you", Route.PROFILE, Mode.ASK, BLOCK_ASK_ALLOW,
               refusal_kinds=(protected_defaults.DEV_TOKENS,),
               when_blocked="git pushes through the store helper, twine upload, cargo publish, private registries, gem push, "
                            "vault and Terraform Cloud fail inside the sandbox (git through your keychain and gh with its "
                            "keyring still work); allowing it opens these files to that agent"),
    Permission("camera-mic", "Camera and microphone", "recording from the camera or the microphone",
               "the agent could record you", Route.PROFILE, Mode.BLOCK, BLOCK_ALLOW,
               when_blocked="the camera and microphone can not be opened (no sound plays inside the sandbox either)"),
    Permission("user-apps", "Opening apps you installed", "open an app you put in Applications yourself (Brave, Slack, an app "
               "you dragged in), not only the system's and the ones an administrator installed",
               "an app you own can be replaced by any program running as you; an agent that swapped one in could have it "
               "run outside the sandbox", Route.BROKER, Mode.ASK, BLOCK_ASK_ALLOW, refusal_kinds=(KIND_OPEN_APP,),
               when_blocked="only system apps and apps an administrator installed can be opened; the agent tells you which "
               "app it wanted"),
    Permission("startup-items", "Adding things that start by themselves", "add launchd jobs, login items, cron and at jobs, "
               "systemd units, SSH login files and git's settings, for an agent that runs outside the sandbox",
               "what it adds runs later by itself, outside Blackbox's checks, until you find and remove it", Route.HOOK,
               Mode.BLOCK, BLOCK_ALLOW, hook_findings=(persistence_places.STARTUP_ITEM,),
               when_blocked="the change is refused in every mode and the agent tells you to make it yourself; inside the "
                            "sandbox these places stay closed whatever you pick"),
    # DEC-261 (the founder, 2026-12-21): open by default — Homebrew, nvm, pyenv, rustup, bun and conda write these files.
    # Open by default only WITH DEC-265's guard (the founder's answer to the security review's D1): Blackbox's own PATH
    # block is measured and put right on a 2 s beat and at each session start, a link is never followed, every added
    # line is recorded, and the dashboard asks the OS at each session start whether the agent really runs sandboxed.
    Permission("shell-startup", "Editing your shell startup files", "edit ~/.zshrc, ~/.bashrc, ~/.profile and the other "
               "files your shell reads when it starts (installers need it); every edit is recorded with what it wrote, a "
               "suspicious line is flagged, and Blackbox's own block in them stays protected",
               "what it adds runs in your next terminal, outside the sandbox and with your rights", Route.HOOK, Mode.ALLOW,
               BLOCK_ASK_ALLOW, hook_findings=(persistence_places.SHELL_STARTUP,),
               when_blocked="the edit is refused in every mode (on ask: until you allow it); inside the sandbox these files "
                            "stay closed"),
    Permission("root-writes", "sudo changes to system folders", "sudo writes into /etc, /usr, /boot and the machine's other "
               "own folders",
               "the agent can change how the whole machine works, for every user", Route.HOOK, Mode.BLOCK, BLOCK_ALLOW,
               hook_findings=(persistence_places.ROOT_WRITE,),
               when_blocked="in Block mode the command is refused (in Audit mode it is recorded); other sudo use is only "
                            "flagged"),
    Permission("unnamed-publisher", "Installs that name no publisher", "install a package whose command names no publisher "
               "while a kill rule for a whole publisher is in force",
               "a package from the killed publisher can come in under a name that does not show it", Route.HOOK, Mode.BLOCK,
               BLOCK_ALLOW, hook_findings=(constants.UNNAMED_PUBLISHER,),
               when_blocked="while a publisher kill is in force, such installs are refused; with no publisher kill nothing "
                            "changes"),
    Permission("vulnerable-packages", "Packages with known vulnerabilities", "install a package version with a published "
               "vulnerability (it is still flagged on the dashboard)",
               "a vulnerable version stays in the project until someone upgrades it", Route.HOOK, Mode.ALLOW, BLOCK_ALLOW,
               hook_findings=(constants.KIND_VULNERABILITY,),
               when_blocked="in Block mode a version the threat graph lists is refused and the agent is told to pick a fixed one; "
                            "malware is refused either way. The vulnerability database (OSV.dev) is looked up only for Hermes "
                            "and OpenClaw, and only flags"),
    # FIX-0619: could-not-tell is never "clean" (LES-159); the person decides, once per install, in Block mode.
    Permission("unchecked-packages", "Packages Blackbox could not check", "install a package while Blackbox can not reach the "
               "verified threat graph (its rules are still loading, or its store is slow or down); it is still flagged",
               "a package the graph lists as malicious could be installed while the check is down", Route.HOOK, Mode.ASK,
               BLOCK_ASK_ALLOW, hook_findings=(constants.UNCHECKED_PACKAGE,),
               when_blocked="in Block mode the install waits until the check works again; on ask Blackbox asks you to "
                            "allow it once"),
)
BY_ID: dict[str, Permission] = {permission.id: permission for permission in PERMISSIONS}

#: What no permission unlocks (rendered last in every profile; the validator refuses rules on them).
NEVER: tuple[Never, ...] = (
    Never("blackbox", "Blackbox's own files", "its settings, keys, canary, rendered profiles and project index"),
    Never("settings", "Hermes' config.yaml and .env", "they hold every Blackbox setting"),
    Never("hooks", "Every agent's hook settings", "they are how every tool call reaches Blackbox"),
    Never("persistence", "Places something starts from by itself, from inside the sandbox",
          ("systemd units, autostart entries, cron and at, ~/.ssh login files, Homebrew's folders" if LINUX else
           "launchd jobs, login items, cron and at, ~/.ssh login files, Homebrew's folders") + ": a job left there runs outside the sandbox"),
    Never("protected", "Your protected files and folders", "File Shield's list"),
    Never("ssh-self", f"ssh into {THIS_MACHINE}", "a login runs outside the sandbox (F7); " + (
          "the system protection helper refuses it per agent, to every address of this computer" if LINUX else
          "Seatbelt's localhost filter covers every address of this Mac (probed on macOS 27.2)")),
    Never("signals", "Signals to programs outside the sandbox", "use Stopping your programs instead"),
    Never("privilege", "sudo, setuid programs and new " + ("systemd" if LINUX else "launchd") + " jobs",
          "the sandbox runs with no new privileges" if LINUX else "macOS does not run setuid programs inside a sandbox"),
    Never("dashboard", "Blocking Blackbox's dashboard port", "the sandbox's own tools talk to it"),
)
#: The rules that protect Blackbox itself, for every agent in every mode, sandboxed or not. No setting
#: relaxes them: an agent that could have one relaxed could switch Blackbox off (shown read-only,
#: with the reason, wherever the permissions are shown).
ALWAYS_ON: tuple[Never, ...] = (
    Never("own-settings", "Changing Blackbox's settings, files or keys",
          "an agent that could change them could switch its own checks off"),
    Never("hook-switches", "Switching off any agent's hooks", "the hooks are how every tool call reaches Blackbox"),
    Never("control-api", "Using Blackbox's dashboard or control API", "approvals and settings live there"),
    Never("own-processes", "Stopping or signalling Blackbox, the system or other users' programs",
          "stopping Blackbox would stop every check"),
    Never("app-drivers", "Opening apps that drive other apps (Terminal, Script Editor, Automator, Shortcuts, System Settings)",
          "they run anything outside the sandbox; AppleScript is its own permission"),
    Never("unreadable", "Tool calls too large, too deep or too broken to read",
          "a call Blackbox could not read has not been checked (see the hook size limit)"),
    Never("protected-items", "Your protected files and folders", "your own File Shield list; change the list itself instead"),
)
#: What Blackbox can not control from the sandbox at all (shown for information).
NOT_CONTROLLABLE: tuple[Never, ...] = (
    Never("screen", "Screen capture", "on X11 any program with the display can read the screen; Wayland asks you through "
          "the desktop portal" if LINUX else "PARTIAL: the sandbox refuses ScreenCaptureKit and the screencapture tool; the "
          "older CoreGraphics calls stay open. Both need the Screen Recording grant macOS gives the terminal app itself"),
    Never("setuid", "setuid tools", "they run without their privileges inside the sandbox (sudo, su, pkexec, crontab)" if LINUX
          else "macOS never runs them inside a sandbox (sudo, top, crontab)"),
)


def profile_permissions() -> tuple[Permission, ...]:
    """The controllable permissions enforced in the Seatbelt profile."""
    return tuple(each for each in PERMISSIONS if each.route is Route.PROFILE and each.controllable)


__all__ = ["ALWAYS_ON", "BLOCK_ALLOW", "BLOCK_ASK_ALLOW", "BY_ID", "INTERNET_ELSEWHERE", "KEYCHAIN_BLOCKED", "KIND_APP_DRIVER",
           "KIND_DISPLAY", "KIND_DOCKER", "KIND_LOCAL_PORT", "KIND_OPEN_APP", "KIND_SIGNAL", "KIND_SIGN_IN", "KIND_TOOL_FOLDER", "LINUX",
           "MACOS", "NEVER", "NOT_CONTROLLABLE", "PERMISSIONS", "THIS_MACHINE", "UNPROVEN", "profile_permissions"]
