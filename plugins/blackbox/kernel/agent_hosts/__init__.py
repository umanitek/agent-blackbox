"""The coding agents Blackbox can protect through their own hooks — one record each (data, not code).

A :class:`Host` says where an agent keeps its user-level hook config, how that config is written
(:attr:`Host.style`), which of its hook events Blackbox listens to and what each means
(:attr:`Host.events`: the agent's event name → ``session_start`` / ``prompt`` / ``pre_tool`` /
``post_tool`` / ``turn_end`` (the agent finished answering) / ``stop`` (the session ended) /
``subagent_start`` / ``subagent_stop`` (an instance the agent spawned inside its session) /
``config_change`` (the agent's own settings were edited) / ``attention`` (the agent is waiting
for its person: a permission question or an idle prompt)), whether the agent asks its user to
trust new hooks first, and where ELSE the agent can keep a profile (:attr:`Host.home_env`: the
environment variable that moves its config home; :attr:`Host.switches`: the settings that turn
its hooks off — ``agent_hooks.profiles`` reads both).

Styles (how :mod:`.config_edit` and :mod:`.own_files` write them):

* ``nested`` — ``{"hooks": {Event: [{"matcher"?, "hooks": [{"type": "command", "command"}]}]}}``
  inside a settings file shared with the user (Claude Code, Codex, Gemini CLI);
* ``flat`` — ``{"hooks": {event: [{"command"}]}}`` (Cursor adds ``"version": 1``; Windsurf);
* ``own-json`` — a file of Blackbox's own in the agent's hooks folder (Copilot CLI);
* ``scripts`` — one executable per event in the agent's hooks folder (Cline);
* ``plugin`` — a small JS plugin of Blackbox's own (OpenCode).

Some agents take hooks in TWO forms at once (:attr:`Host.companions`): Cline's CLI and SDK run
the hook scripts AND load SDK plugins (``~/Documents/Cline/Plugins``); OpenCode 1 loads
``plugin/blackbox.js`` while OpenCode 2 loads ``plugins/blackbox/index.js`` and runs no V1 plugin.
Blackbox writes each form; one tool call that reaches it twice is answered once
(``agent_hooks.protect.events``, by the agent's own tool-call id).

Sources (re-read 2026-11-22; the per-agent pages and ``docs/agent-compat/coverage-matrix.md``
carry the URLs): code.claude.com/docs/en/hooks + settings, developers.openai.com/codex/hooks,
cursor.com/docs/agent/hooks, geminicli.com/docs/hooks/reference + reference/configuration,
docs.github.com copilot hooks-configuration, docs.devin.ai cli/extensibility/hooks,
docs.cline.bot, opencode.ai/docs/plugins.
"""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

#: Where user tools live beyond PATH. WHY: the dashboard runs as a login service with a minimal
#: PATH, so an agent installed with npm, Homebrew, bun or its own installer is not on it (found on
#: a test VM (2026-11-20): Claude Code and Copilot CLI in ~/.npm-global/bin went undetected).
USER_BIN_DIRS = (".npm-global/bin", ".local/bin", ".bun/bin", ".claude/local", ".opencode/bin", "bin",
                 "/opt/homebrew/bin", "/usr/local/bin")

#: What every agent event is mapped to.
#: Blackbox's own host, the Hermes agent: guarded by the plugin's own Hermes hooks (never a hook
#: Blackbox installs), and shown in the instance tree beside the coding agents
#: (``agent_hooks.hermes_sessions``). Not in :data:`HOSTS`: nothing here installs or sweeps it.
HERMES_ID = "hermes"
#: Blackbox's own words for an agent a record could not name (a shield event with no framework, an ask with no agent).
UNKNOWN_AGENT = "An AI agent"
#: Written in every placeholder the Linux sandbox makes for an agent's missing hook file (an empty
#: "no hooks" form, so an agent in the sandbox can not create the file: security finding, HIGH). The
#: hook installer replaces such a file as its own, and never reads it as Blackbox's hook installed.
PLACEHOLDER_MARK = "Blackbox placeholder (no hooks)"
HERMES_NAME = "Hermes agent"


def product_name(agent: str) -> str:
    """The product's name for an agent id (the Hermes agent included); the id when unknown."""
    host = BY_ID.get(agent)
    return host.name if host is not None else HERMES_NAME if agent == HERMES_ID else agent


#: The protection levels an agent runs at, in the words every screen shows: inside File Shield's
#: OS sandbox (the kernel refuses a protected file to anything it starts); the Hermes agent picked
#: for the sandbox, whose terminal tool's shells run inside it while its ``execute_code`` Python
#: does not (its launcher is missing, or the Hermes has no launcher hook point — KI-580); or on its
#: hooks alone (a tool call is judged; a program it writes and runs is not seen).
PROTECTION_SANDBOXED = "sandboxed (kernel-enforced)"
PROTECTION_SHELLS = "terminal tool sandboxed; execute_code hooks only"
PROTECTION_HOOKS = "hooks only — a script it writes can still reach protected files"
#: Each level's name, as a program branches on it (the v1 contract's ``protection``), and its words (``protection_label``).
PROTECTION_LABELS = {"sandboxed": PROTECTION_SANDBOXED, "shells": PROTECTION_SHELLS, "hooks": PROTECTION_HOOKS}

#: The decision recorded when Blackbox decided to stop an agent's action but its answer reached
#: the agent's hook only after the hook's limit — the agent was NOT stopped (fail-open), so it is
#: never counted or announced as "stopped" (KI-PENDING-f5765e, 2026-11-22).
DECISION_TOO_LATE = "too-late"
#: The mark (audit detail, finding row) and the words on what is known only from a note no hook proved it wrote.
NOT_VERIFIED = "not_verified"
NOT_VERIFIED_SAID = "Not verified: this comes from a note left while Blackbox did not answer, and another program could have written it."
#: The mark (audit detail) on a call its hook decided in time and Blackbox recorded only later, from the hook's own note: the row
#: can stand after the call's end.
RECORDED_LATE = "recorded_late"
EVENTS = ("session_start", "prompt", "pre_tool", "post_tool", "turn_end", "stop", "subagent_start", "subagent_stop",
          "config_change", "attention")
#: The kinds a ``nested`` group's tool matcher applies to. WHY: Gemini CLI compares a lifecycle
#: event's matcher as an EXACT string ("startup"), so a tool regex there never matches — the
#: lifecycle groups carry no matcher (every agent treats a missing matcher as "every occurrence").
TOOL_KINDS = ("pre_tool", "post_tool")
#: How long an agent should wait for Blackbox's hook, in SECONDS. The runner answers within its
#: budget of 6.5 s from the hook's start, whatever happens (``agent_hooks`` ``protect.judge_here.BUDGET_SECONDS``:
#: up to 4 s for the dashboard, then its own judgement); the rest of the 10 s is the interpreter's start
#: and exit on a busy machine. The least wait that still lets the verdict arrive is the runner's to
#: say (``agent_hooks`` ``protect.config_edit.HOOK_WAIT_FLOOR_SECONDS``, handed to :meth:`HookTimeout.floor`).
HOOK_WAIT_SECONDS = 10


@dataclass(frozen=True)
class HookTimeout:
    """The field an agent reads a hook's time limit from, and the UNIT it reads it in.

    WHY a unit: the agents disagree. Claude Code and Codex read ``timeout`` in seconds, Copilot CLI
    ``timeoutSec`` in seconds, but Gemini CLI reads ``timeout`` in MILLISECONDS — Blackbox once
    wrote ``10`` there, every hook was cut off after 10 ms and Gemini ran unprotected (KI-570,
    real Gemini CLI 0.70.0, 2026-11-22). Per-event caps the agent documents (Codex holds
    SessionEnd to 3 s) go in :attr:`caps`, in the same unit.

    Usage: ``host.hook_timeout.value()`` / ``.value("SessionEnd")`` → the number to write;
    ``.seconds(raw)`` → what a written number means in seconds.
    """

    key: str
    per_second: int = 1          # 1 = seconds, 1000 = milliseconds
    caps: tuple[tuple[str, int], ...] = ()

    def value(self, event: str = "") -> int:
        wanted = HOOK_WAIT_SECONDS * self.per_second
        return min(wanted, dict(self.caps).get(event, wanted))

    def seconds(self, raw: object) -> Optional[float]:
        """*raw* (a value read from the agent's config) in seconds; None when it is not a number."""
        if isinstance(raw, bool) or not isinstance(raw, (int, float)):
            return None
        return raw / self.per_second

    def floor(self, least: float, event: str = "") -> float:
        """The least wait (seconds) that still lets Blackbox's verdict arrive for *event*: *least*
        (the runner's own floor), or the agent's documented cap for *event* when that is lower."""
        cap = dict(self.caps).get(event)
        return min(least, cap / self.per_second) if cap is not None else least


@dataclass(frozen=True)
class Host:
    """One coding agent. Paths are relative to the user's home folder."""

    id: str
    name: str
    style: str
    config: str
    events: dict[str, str]
    #: Folders or apps whose presence says the agent is installed (any one is enough).
    signs: tuple[str, ...] = ()
    #: Commands on PATH that say the agent is installed.
    commands: tuple[str, ...] = ()
    #: The matcher a ``nested`` group carries ("" = none: the agent matches every tool).
    matcher: str = ""
    #: The agent asks its user to review and trust new hooks before running them.
    trust_note: str = ""
    extra: dict[str, object] = field(default_factory=dict)
    #: The environment variable that moves this agent's config home (another PROFILE), and the
    #: config's path inside that folder ("" = no such variable is documented).
    home_env: str = ""
    home_config: str = ""
    #: Program names (argv[0] or a script's file name) that say a running process is this agent.
    programs: tuple[str, ...] = ()
    #: The package a runtime-run script of this agent belongs to (its folder under
    #: ``node_modules``): the program's IDENTITY when its file name is generic (``cli.js``) or a
    #: link names it otherwise — read from the script's real path, not from what it is called.
    packages: tuple[str, ...] = ()
    #: Settings that switch this agent's hooks off: ``(file relative to the config's folder,
    #: dotted key, the value that means OFF)``; read by ``agent_hooks.profiles``.
    switches: tuple[tuple[str, str, object], ...] = ()
    #: Per-project files (relative to a project folder) that can carry the same switches.
    project_files: tuple[str, ...] = ()
    #: Command-line options that hand the agent settings for ONE run, so they can carry the same
    #: switches: ``(option, form)`` — ``json`` (a JSON text or a settings file: Claude Code's
    #: ``--settings``) or ``key=value`` (one config key, its value in TOML: Codex's ``-c`` /
    #: ``--config``); read by ``agent_hooks.observe``.
    run_settings: tuple[tuple[str, str], ...] = ()
    #: The text the agent ITSELF puts around its person's prompt — documented here, matched
    #: exactly (``re.fullmatch``), and set aside before the prompt-injection check so the check
    #: judges the person's words: :attr:`prompt_wrapper` holds them in its one group;
    #: :attr:`prompt_additions` are whole sentences the agent appends after them.
    prompt_wrapper: str = ""
    prompt_additions: tuple[str, ...] = ()
    #: More files of Blackbox's own this agent needs beside :attr:`config`: ``(path relative to
    #: the home folder, form)`` — the form names the template ``own_files`` writes
    #: (``cline-plugin``: Cline's SDK plugin; ``opencode-v2``: OpenCode 2's plugin).
    companions: tuple[tuple[str, str], ...] = ()
    #: Folders (relative to home) whose EVERY file the agent loads and runs as its own code when it
    #: starts — a hooks folder, a plugins folder. A file an agent adds there runs later inside this
    #: agent (also one the person starts unsandboxed), so they are persistence places: the sandbox
    #: keeps them read-only and the hooks refuse writes there (``persistence_places.agent_code_folders``;
    #: KI-672, Linux round L2: ``touch ~/.config/opencode/plugin/evil.js`` worked inside).
    code_folders: tuple[str, ...] = ()
    #: The time-limit field Blackbox writes in each hook entry, in the agent's own unit (None:
    #: the agent documents no such field, so none is written and its default applies).
    hook_timeout: Optional[HookTimeout] = None

    def config_path(self, home: Path) -> Path:
        return home / self.config

    def companion_paths(self, home: Path) -> list[Path]:
        """Where each companion file goes under *home* (see :attr:`companions`)."""
        return [home / path for path, _form in self.companions]

    def installed(self, home: Path) -> bool:
        """True when the agent is on this machine (its folder, app or command)."""
        # A sign is read under *home* only. A relative sign (``.claude``) is the agent's folder there;
        # an absolute sign (a macOS app bundle) collapses ``home / sign`` to the absolute path, so it is
        # covered too. Never a bare ``Path(sign)``: a relative sign then matched the directory Blackbox
        # happened to run from, so a project's own ``.claude/`` made the agent look installed from the
        # wrong place, not from its home (local pentest 2026-12-03).
        if any((home / sign).exists() for sign in self.signs):
            return True
        folders = [str(home / folder) for folder in USER_BIN_DIRS]
        return any(_real_command(command) or any(shutil.which(command, path=folder) for folder in folders)
                   for command in self.commands)


def _real_command(command: str) -> Optional[str]:
    """Where *command* is on PATH, Blackbox's own folders (its agent launchers) left out. WHY (KI-703,
    Linux round L5): with the agent removed, Blackbox's sandbox launcher of the same name was still on
    PATH, and the agent was shown "available"."""
    from .. import constants   # late: constants reads the environment
    own = os.path.normpath(str(constants.blackbox_home()))   # as PATH spells it (no file is touched to resolve it)
    path = os.pathsep.join(folder for folder in os.environ.get("PATH", "").split(os.pathsep)
                           if folder and not (os.path.normpath(folder) + os.sep).startswith(own + os.sep))
    return shutil.which(command, path=path) if path else None


_CLAUDE_EVENTS = {"SessionStart": "session_start", "UserPromptSubmit": "prompt", "PreToolUse": "pre_tool",
                  "PostToolUse": "post_tool", "Stop": "turn_end", "SessionEnd": "stop",
                  "SubagentStart": "subagent_start", "SubagentStop": "subagent_stop"}

HOSTS: tuple[Host, ...] = (
    Host("claude-code", "Claude Code", "nested", ".claude/settings.json",
         # PostToolUseFailure: a tool call that FAILED (a non-zero exit) — where the OS sandbox's
         # refusals show (KI-599: PostToolUse never fires for them, so `open`, `osascript`, `kill`
         # stayed bare and uncounted).
         {**_CLAUDE_EVENTS, "PostToolUseFailure": "post_tool", "ConfigChange": "config_change", "Notification": "attention"},
         signs=(".claude",), commands=("claude",), matcher="*",
         home_env="CLAUDE_CONFIG_DIR", home_config="settings.json", programs=("claude",), packages=("@anthropic-ai/claude-code",),
         switches=(("settings.json", "disableAllHooks", True), ("settings.local.json", "disableAllHooks", True)),
         project_files=(".claude/settings.json", ".claude/settings.local.json"), run_settings=(("--settings", "json"),),
         hook_timeout=HookTimeout("timeout")),
    Host("codex", "Codex", "nested", ".codex/hooks.json", _CLAUDE_EVENTS,
         signs=(".codex",), commands=("codex",),
         trust_note="Codex asks you to review new hooks once: run codex, type /hooks and trust Blackbox's.",
         home_env="CODEX_HOME", home_config="hooks.json", programs=("codex",), packages=("@openai/codex",),
         switches=(("config.toml", "features.hooks", False), ("config.toml", "features.codex_hooks", False)),
         # A trusted project's own config.toml is read over the user's (developers.openai.com/codex/config):
         # its [features] switch turns hooks off there (security finding 2026-11-25, macOS round R8).
         project_files=(".codex/config.toml",),
         run_settings=(("-c", "key=value"), ("--config", "key=value")),
         hook_timeout=HookTimeout("timeout", caps=(("SessionEnd", 3),))),
    # Cursor (2026-11-22): the generic preToolUse / postToolUse fire for EVERY tool (Shell, Read,
    # Write, MCP, Task…), so they replace the shell- and MCP-only hooks; beforeReadFile stays for
    # the file's text (the injection check), and the session and sub-agent events are tracked.
    Host("cursor", "Cursor", "flat", ".cursor/hooks.json",
         {"preToolUse": "pre_tool", "beforeReadFile": "pre_tool", "postToolUse": "post_tool",
          "beforeSubmitPrompt": "prompt", "stop": "turn_end", "sessionStart": "session_start", "sessionEnd": "stop",
          "subagentStart": "subagent_start", "subagentStop": "subagent_stop"},
         signs=(".cursor", "/Applications/Cursor.app"), commands=("cursor-agent",), extra={"version": 1},
         programs=("cursor-agent", "Cursor"), project_files=(".cursor/hooks.json",),
         hook_timeout=HookTimeout("timeout")),   # its own default is not documented, and it runs a call that got no answer
    Host("gemini-cli", "Gemini CLI", "nested", ".gemini/settings.json",
         {"SessionStart": "session_start", "BeforeAgent": "prompt", "BeforeTool": "pre_tool",
          "AfterTool": "post_tool", "AfterAgent": "turn_end", "SessionEnd": "stop", "Notification": "attention"},
         signs=(".gemini",), commands=("gemini",), matcher=".*",
         home_env="GEMINI_CLI_HOME", home_config=".gemini/settings.json", programs=("gemini",), packages=("@google/gemini-cli",),
         # ``hooks.enabled``: the switch's place before it moved to ``hooksConfig`` — an older Gemini CLI
         # still reads it, and Blackbox refuses an agent writing either (security finding 2026-11-25).
         switches=(("settings.json", "hooksConfig.enabled", False), ("settings.json", "hooks.enabled", False)),
         project_files=(".gemini/settings.json",),
         hook_timeout=HookTimeout("timeout", per_second=1000)),
    Host("copilot-cli", "GitHub Copilot CLI", "own-json", ".copilot/hooks/blackbox.json",
         {"sessionStart": "session_start", "userPromptSubmitted": "prompt", "preToolUse": "pre_tool",
          "postToolUse": "post_tool", "agentStop": "turn_end", "sessionEnd": "stop",
          "subagentStart": "subagent_start", "subagentStop": "subagent_stop"},
         signs=(".copilot",), commands=("copilot",),
         home_env="COPILOT_HOME", home_config="hooks/blackbox.json", programs=("copilot",), packages=("@github/copilot",),
         hook_timeout=HookTimeout("timeoutSec")),
    # Windsurf ships as "Devin.app" since 2026-11 (docs moved to docs.devin.ai); the documented
    # user-level hooks file is unchanged.
    Host("windsurf", "Windsurf (Devin)", "flat", ".codeium/windsurf/hooks.json",
         {"pre_run_command": "pre_tool", "pre_read_code": "pre_tool", "pre_write_code": "pre_tool",
          "pre_mcp_tool_use": "pre_tool", "post_run_command": "post_tool", "pre_user_prompt": "prompt"},
         signs=(".codeium/windsurf", "/Applications/Windsurf.app", "/Applications/Devin.app"), commands=("windsurf",),
         programs=("windsurf", "Windsurf")),
    # Devin CLI / Devin Local (2026-11-22, docs.devin.ai/cli/extensibility/hooks): Claude-shaped
    # hooks under the "hooks" key of its own user config. It ALSO reads Claude Code's files by
    # default, so a Claude-config event that arrives from a Devin session is judged as Devin's and, once
    # Devin's own hooks are installed, recorded only by them (``observe.hook_program``).
    Host("devin", "Devin", "nested", ".config/devin/config.json",
         {"SessionStart": "session_start", "UserPromptSubmit": "prompt", "PreToolUse": "pre_tool",
          "PostToolUse": "post_tool", "Stop": "turn_end", "SessionEnd": "stop"},
         signs=(".config/devin",), commands=("devin",), programs=("devin",), project_files=(".devin/hooks.v1.json",),
         hook_timeout=HookTimeout("timeout")),   # as Cursor's
    # Cline (re-read 2026-11-22 against the CLI/SDK 3.0.75 itself): the hook SCRIPTS still run —
    # the SDK searches ~/Documents/Cline/Hooks and <its home>/hooks (resolveHooksConfigSearchPaths)
    # — and its payload names the instance (agent_id, parent_agent_id). The CLI, SDK and Kanban
    # also load SDK plugins from ~/Documents/Cline/Plugins, whatever CLINE_DIR says: Blackbox's
    # plugin there is the documented form (docs.cline.bot/sdk/plugins) and can REPLACE a tool's
    # output, which a script cannot. The IDE extensions run the scripts only.
    Host("cline", "Cline", "scripts", "Documents/Cline/Hooks",
         {"TaskStart": "session_start", "TaskResume": "session_start", "UserPromptSubmit": "prompt",
          "PreToolUse": "pre_tool", "PostToolUse": "post_tool", "TaskComplete": "turn_end", "TaskCancel": "turn_end",
          "SessionShutdown": "stop"},
         signs=("Documents/Cline", ".cline"), commands=("cline",), programs=("cline",), packages=("cline",),
         # Cline 3.0.75 (@cline/shared; real headless runs on the test VM, 2026-11-22): the person's
         # words in its mode tag (KI-573), and the nudge every headless run appends (KI-579). The
         # nudge's every form, word for word (KI-585): @cline/agents 3.0.75
         # getCompletionToolReminderMessage() — the only [SYSTEM] text Cline writes — ends with "If
         # the task is complete, call the appropriate terminal completion tool now." (security round
         # 3: every run's real second user message); the form without that sentence is the one round 2
         # quoted. Tool names joined by ", " (sorted). Nothing else is set aside.
         prompt_wrapper=r"<user_input\b[^>]*>(.*)</user_input>",
         prompt_additions=(r"\[SYSTEM\] This run is not complete until you call one of these terminal completion tools: "
                           r"[A-Za-z0-9_]+(?:, [A-Za-z0-9_]+)*\. Continue working if requirements are not met\."
                           r"(?: If the task is complete, call the appropriate terminal completion tool now\.)?",),
         companions=(("Documents/Cline/Plugins/blackbox.js", "cline-plugin"),),
         code_folders=("Documents/Cline/Hooks", "Documents/Cline/Plugins", ".cline/hooks")),
    # OpenCode: version 1 loads plugin/blackbox.js (a function returning hooks by name); version 2
    # runs NO V1 plugin and loads plugins/<name>/index.js (a default export with id + setup that
    # registers ctx.tool.hook). Both files are written; each version reads only its own.
    Host("opencode", "OpenCode", "plugin", ".config/opencode/plugin/blackbox.js",
         {"tool.execute.before": "pre_tool", "tool.execute.after": "post_tool"},
         signs=(".config/opencode",), commands=("opencode",), programs=("opencode",), packages=("opencode-ai",),
         companions=((".config/opencode/plugins/blackbox/index.js", "opencode-v2"),),
         code_folders=(".config/opencode/plugin", ".config/opencode/plugins")),
)

BY_ID = {host.id: host for host in HOSTS}

from . import other_homes  # an agent's other config homes
from . import hook_switches  # last: it reads HOSTS: the one list of hooks-off switch files (LES-137)
from . import installs  # the installed code that calls the hooks (LES-137)
from . import runner_record  # the interpreters that run the hooks, their hashes and install folders
from . import hermes_catalog  # the saved catalogue that decides whether Hermes loads Blackbox
from . import agent_installs  # each agent's install as Blackbox recorded it (BB-074)
from . import keychain_items  # each agent's own keychain items (BB-114)
from . import not_protected  # the words for agents found here that Blackbox does not protect yet (LES-067)
from .session_keys import instance_key, session_key  # an agent session's one key (agent_hooks records, audit's events, the engine)


def host(agent_id: str) -> Optional[Host]:
    return BY_ID.get(agent_id)


def hook_callers(home: Path, hermes_root: Path) -> tuple[str, ...]:
    """The installed code that calls the hooks (:mod:`.installs`), with every catalogued agent's npm package."""
    return installs.hook_callers(home, hermes_root, _PACKAGES, _COMMANDS) + agent_installs.places()   # + what attach recorded (BB-074)


def is_agents_program(path: str, home: Path, agent: str) -> bool:
    """*path* is *agent*'s own installed program (:func:`.installs.is_agents_program`); False for an unknown agent."""
    one = BY_ID.get(agent)
    return one is not None and (installs.is_agents_program(path, home, agent, one.programs, one.packages)
                                or agent_installs.believes(path, agent))   # its install as recorded (BB-074: a Node tarball)


_PACKAGES = tuple(package for one in HOSTS for package in one.packages)
_COMMANDS = tuple(program for one in HOSTS for program in one.programs if program.islower())


__all__ = ["BY_ID", "DECISION_TOO_LATE", "EVENTS", "HERMES_ID", "HERMES_NAME", "HOOK_WAIT_SECONDS", "HOSTS", "NOT_VERIFIED", "NOT_VERIFIED_SAID", "PLACEHOLDER_MARK", "PROTECTION_HOOKS", "PROTECTION_LABELS", "PROTECTION_SANDBOXED", "PROTECTION_SHELLS", "RECORDED_LATE", "TOOL_KINDS", "UNKNOWN_AGENT", "USER_BIN_DIRS",
           "HookTimeout", "Host", "agent_installs", "hermes_catalog", "hook_callers", "hook_switches", "host", "installs", "instance_key", "is_agents_program", "keychain_items", "not_protected", "other_homes", "product_name", "runner_record", "session_key"]
