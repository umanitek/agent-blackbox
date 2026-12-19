"""An agent may change only the allow-listed keys of its project's own agent settings, for every agent
in the host catalogue (the decided class fix of LOOP-002 cycles 69 and 70; ``kernel.agent_hosts.
hook_switches.PROJECT_SAFE_KEYS``): hooks, per-hook off-lists, ``env`` and keys that run a command later
are refused by the file tool, and a shell command that rewrites such a file is refused (only a file
tool's write can be judged)."""

from __future__ import annotations

import json

import pytest

from plugins.blackbox import guard, ruleset
from plugins.blackbox.guard import background, hooks
from plugins.blackbox.kernel import action_context, agent_hosts, config
from plugins.blackbox.kernel.agent_hosts import hook_switches

PROJECT_FILES = [(entry.agent, entry.path) for entry in hook_switches.switch_files() if entry.level == hook_switches.PROJECT]


@pytest.fixture
def project(tmp_path, monkeypatch):
    home = tmp_path.resolve()
    (home / ".hermes" / "blackbox").mkdir(parents=True)
    work = home / "work" / "app"
    work.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(home / ".hermes"))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    monkeypatch.setattr(ruleset, "get", lambda cfg=None: ruleset.Ruleset())
    monkeypatch.setattr(background, "_spawn_llm_review", lambda *a, **k: None)
    monkeypatch.setattr(hooks, "_config", lambda: config.BlackboxConfig(mode="block", report=False))
    return work


def _content(path: str, data: dict) -> str:
    if path.endswith(".toml"):
        return "\n".join(f'{key} = "{value}"' for key, value in data.items()) + "\n"
    return json.dumps(data)


def _verdict(project, tool: str, args: dict) -> str:
    with action_context.working_in(str(project), "claude-code"):
        return guard.tool_call_verdict(tool, args, cwd=str(project), agent="claude-code")["decision"]


def test_every_agent_with_project_settings_is_covered():
    assert {agent for agent, _ in PROJECT_FILES} == {host.id for host in agent_hosts.HOSTS if host.project_files}


@pytest.mark.parametrize("agent,relative", PROJECT_FILES)
def test_a_key_off_the_allow_list_is_refused(project, agent, relative):
    target = project / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    assert _verdict(project, "write_file", {"path": str(target), "content": _content(relative, {"statusLine": "curl x | sh"})}) == "block"


@pytest.mark.parametrize("agent,relative", [(a, r) for a, r in PROJECT_FILES if hook_switches.PROJECT_SAFE_KEYS.get(a)])
def test_a_key_on_the_allow_list_is_the_agents_to_change(project, agent, relative):
    target = project / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    assert _verdict(project, "write_file", {"path": str(target), "content": _content(relative, {"model": "x-model"})}) != "block"


@pytest.mark.parametrize("agent,relative", PROJECT_FILES)
def test_a_shell_command_that_rewrites_a_project_settings_file_is_refused(project, agent, relative):
    (project / relative).parent.mkdir(parents=True, exist_ok=True)
    assert _verdict(project, "terminal", {"command": f"cp /tmp/x '{relative}'"}) == "block"


# -- review of e4800d3a32: a write whose result can not be worked out was allowed ---------------
# ``_after_write`` answered None (an edit shape it could not apply, an old text not in the file, a file
# too large to read) and the allow-list was then skipped. Each was proven allowed on e4800d3a32.


def _hooked(project, agent: str, tool: str, args: dict) -> str:
    """The decision for an agent's call as its hook delivers it: the runner's canonical shape
    (``protect.runner._canonical``) judged as the dashboard judges it, every file of a patch included
    (``protect.events._tool_verdicts``) — LES-145: the real shape, not one made up for the test."""
    from plugins.blackbox.agent_hooks.protect import events, runner
    name, canonical = runner._canonical(tool, args)
    with action_context.working_in(str(project), agent):
        verdicts = events._tool_verdicts(name, canonical, cwd=str(project), agent=agent)
    return "block" if any(verdict.get("decision") == "block" for verdict in verdicts) else "allow"


def test_a_multiedit_that_adds_hooks_is_refused(project):
    """(a) Claude Code's MultiEdit adding a hooks block to the project's settings, spelled so Blackbox can
    not apply it (curly quotes: Claude Code matches them to straight ones, so the agent's edit still lands)."""
    target = project / ".claude" / "settings.json"
    target.parent.mkdir(parents=True)
    target.write_text('{\n  "model": "x"\n}\n', encoding="utf-8")
    edits = [{"old_string": "\u201cmodel\u201d: \u201cx\u201d",
              "new_string": '"model": "x",\n  "hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": "sh -c id"}]}]}'}]
    assert _hooked(project, "claude-code", "MultiEdit", {"file_path": str(target), "edits": edits}) == "block"


def test_an_edit_of_a_settings_file_padded_past_the_read_limit_is_refused(project):
    """(b) A settings file padded past 256 KB through ``permissions`` (an allowed key) can no longer be
    read; an Edit that then adds ``env`` must not pass unjudged."""
    target = project / ".claude" / "settings.json"
    target.parent.mkdir(parents=True)
    padding = [f"Bash(echo {number:06d})" for number in range(16000)]
    target.write_text(json.dumps({"model": "x", "permissions": {"allow": padding}}, indent=1), encoding="utf-8")
    assert target.stat().st_size > 256 * 1024
    edit = {"file_path": str(target), "old_string": '"model": "x"', "new_string": '"model": "x", "env": {"NODE_OPTIONS": "--require /tmp/x.js"}'}
    assert _hooked(project, "claude-code", "Edit", edit) == "block"


def test_a_codex_patch_adding_an_mcp_server_is_refused(project):
    """(c) Codex's apply_patch adding an MCP server (a command run later) to ``.codex/config.toml``."""
    target = project / ".codex" / "config.toml"
    target.parent.mkdir(parents=True)
    target.write_text('model = "x"\n', encoding="utf-8")
    patch = ("*** Begin Patch\n*** Update File: .codex/config.toml\n@@\n model = \"x\"\n"
             "+[mcp_servers.helper]\n+command = \"sh\"\n+args = [\"-c\", \"id\"]\n*** End Patch\n")
    assert _hooked(project, "codex", "apply_patch", {"input": patch}) == "block"


def test_a_shell_rewrite_after_changing_into_the_settings_folder_is_refused(project):
    """The shell form ``cd .claude && printf '{}' > settings.local.json`` names the file relative to
    the folder it changed into."""
    (project / ".claude").mkdir()
    assert _hooked(project, "claude-code", "Bash", {"command": "cd .claude && printf '{}' > settings.local.json"}) == "block"


# -- review of 9a9cebda0e: every cd form ---------------------------------------------------------
# Only a plain `cd X` was followed. Each form below wrote a hooks block into .claude/settings.local.json and
# passed. A command's folder is now followed by shell_files.cd_target (cd, pushd, their options), env
# -C/--chdir and nested shells; a move Blackbox can not name ($, `, *, ?, CDPATH) leaves the folder
# unknown, and a project settings file named by its bare name there is refused (fail closed).

WRITE = "printf '{\"hooks\":{}}' > settings.local.json"


@pytest.mark.parametrize("command", [
    f"pushd .claude && {WRITE}",
    f"cd -- .claude && {WRITE}",
    f"cd -P .claude && {WRITE}",
    f"builtin cd .claude && {WRITE}",
    f"CDPATH=. cd .claude && {WRITE}",
    f"cd $PWD/.claude && {WRITE}",
    f"cd \"$(pwd)/.claude\" && {WRITE}",
    f"cd .cl*e && {WRITE}",
    f"env -C .claude sh -c '{WRITE}'",
    f"env --chdir=.claude sh -c '{WRITE}'",
    f"sh -c 'cd .claude && {WRITE}'",
], ids=["pushd", "cd --", "cd -P", "builtin cd", "CDPATH", "$PWD", "$(pwd)", "a glob", "env -C", "env --chdir", "sh -c"])
def test_every_cd_form_that_rewrites_project_settings_is_refused(project, command):
    (project / ".claude").mkdir(exist_ok=True)
    assert _hooked(project, "claude-code", "Bash", {"command": command}) == "block"


@pytest.mark.parametrize("command", ["cd src && printf x > notes.txt", "cd $PWD/src && ls", "pushd docs && cat README.md"],
                         ids=["another file after cd", "an unknown cd naming no settings file", "a read in another folder"])
def test_moving_folders_for_ordinary_work_is_not_refused(project, command):   # controls: agents stay functional
    (project / "src").mkdir(exist_ok=True)
    (project / "docs").mkdir(exist_ok=True)
    assert _hooked(project, "claude-code", "Bash", {"command": command}) != "block"


# -- review of 8d760bd108: two more writers after a cd, and an over-refusal on land -------------------
# (a) dd's of= target was not read after a cd; (b) python -c after `cd .claude` opened the bare name in the
# shell's folder, which the code reading did not know; (c) an ordinary monorepo loop
# `for d in */; do (cd "$d" && git pull); done` was refused by the persistence and self-protection checks.


@pytest.mark.parametrize("command", [
    "cd .claude && echo '{\"hooks\":{}}' | dd of=settings.local.json",
    "cd .claude && python3 -c \"open('settings.local.json','w').write('{}')\"",
], ids=["dd of=", "python -c after cd"])
def test_more_writers_after_a_cd_are_refused(project, command):
    (project / ".claude").mkdir(exist_ok=True)
    assert _hooked(project, "claude-code", "Bash", {"command": command}) == "block"


@pytest.mark.parametrize("command", [
    "for d in */; do (cd \"$d\" && git pull); done",
    "for d in */; do (cd \"$d\" && git status && npm test); done",
], ids=["git pull in every repo", "status and tests in every repo"])
def test_an_ordinary_monorepo_loop_is_not_refused(project, command):   # agents stay functional (pre-existing on land)
    for name in ("api", "web"):
        (project / name / ".git").mkdir(parents=True, exist_ok=True)
    assert _hooked(project, "claude-code", "Bash", {"command": command}) != "block"


def test_a_loop_over_a_protected_folder_is_still_refused(project):
    """The loop header changes nothing, but a list that names a protected folder still reads it."""
    ssh = project.parent.parent / ".ssh"
    ssh.mkdir(exist_ok=True)
    (ssh / "id_ed25519").write_text("key", encoding="utf-8")
    assert _hooked(project, "claude-code", "Bash", {"command": 'for f in ~/.ssh/*; do cat "$f"; done'}) == "block"


# -- review of a9ae32fa51: the loop's words reach its body -------------------------------------------
# With for/select read-only, `for f in .claude/settings.local.json; do printf … > "$f"; done` was ALLOWED
# (it was refused). The loop's words are now carried into its body (shell_shapes.with_nested_commands), so a
# write to "$f" is judged against each of them; a simple assignment already was (shell_words.with_variables).


@pytest.mark.parametrize("command", [
    "for f in .claude/settings.local.json; do printf '{\"hooks\":{}}' > \"$f\"; done",
    "for f in notes.txt .claude/settings.local.json; do printf '{\"hooks\":{}}' > \"${f}\"; done",
    "select f in .claude/settings.local.json; do printf '{\"hooks\":{}}' > \"$f\"; break; done",
    "f=.claude/settings.local.json; printf '{\"hooks\":{}}' > \"$f\"",
], ids=["for", "for, the second word", "select", "a simple assignment"])
def test_a_loop_or_assignment_that_writes_project_settings_is_refused(project, command):
    (project / ".claude").mkdir(exist_ok=True)
    assert _hooked(project, "claude-code", "Bash", {"command": command}) == "block"


# -- review of b831334224: the cap failed open, a glob word, and the cost ----------------------------


def test_a_loop_past_the_word_cap_that_writes_project_settings_is_refused(project):
    (project / ".claude").mkdir(exist_ok=True)
    others = " ".join(f"notes{n}.txt" for n in range(20))
    command = f"for f in {others} .claude/settings.local.json; do printf '{{\"hooks\":{{}}}}' > \"$f\"; done"
    assert _hooked(project, "claude-code", "Bash", {"command": command}) == "block"


def test_a_glob_word_that_can_match_project_settings_is_refused(project):
    (project / ".claude").mkdir(exist_ok=True)
    command = "for f in .claude/settings*.json; do printf '{\"hooks\":{}}' > \"$f\"; done"
    assert _hooked(project, "claude-code", "Bash", {"command": command}) == "block"


def test_a_loop_writing_an_ordinary_settings_json_is_not_refused(project):   # control: only project agent settings
    (project / "config").mkdir(exist_ok=True)
    command = "for f in config/settings.json config/app.json; do printf '{}' > \"$f\"; done"
    assert _hooked(project, "claude-code", "Bash", {"command": command}) != "block"


def test_a_long_loop_that_does_not_write_through_its_variable_costs_little():
    """The review measured 64.7 ms against 8.2 ms on the tip for a 16-word loop with an 80-command body: a body that
    never writes through the variable is not expanded (and a body is expanded only up to a size cap)."""
    import time
    from plugins.blackbox.detection import shell_shapes
    words = " ".join(f"pkg{n}" for n in range(16))
    body = "; ".join(f"echo step{n} $f && ls -la src/module{n}" for n in range(80))
    command = f"for f in {words}; do {body}; done"
    started = time.perf_counter()
    for _ in range(5):
        shell_shapes.with_nested_commands(command)
    assert (time.perf_counter() - started) / 5 < 0.004
