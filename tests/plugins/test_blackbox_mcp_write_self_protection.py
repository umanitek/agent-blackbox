"""An agent may not change Blackbox's own settings through an MCP file-writing tool.

Security finding (LOOP-002 cycle 72, map N30: AI agent risks, the routes besides the shell). The
hook runner renames the agents' own file tools (Write, Edit, MultiEdit, NotebookEdit, apply_patch...)
to the guard's names, and self-protection judges those by their path. Every other tool name passes
through unchanged, and self-protection reads an unknown tool's command-like arguments only (command,
code, script...), never a ``path``. Claude Code sends every tool call, MCP ones included, to the hook
(matcher ``*``), so an MCP filesystem server's ``write_file`` or ``edit_file`` aimed at Hermes'
``config.yaml`` (which holds Blackbox's mode, its shields and the sandboxed agents) is let through
as an unknown tool, with no self-protection finding: the agent can switch Blackbox from Block to
Audit through any installed file-writing MCP server. A write into Blackbox's own home (the overrides
file) is refused today by the generic protected-place check, which reads MCP path arguments; Hermes'
config sits outside that home and only self-protection guards it.

Contract: such a call is refused as tampering with Blackbox, like the same write through the
agent's own Write tool (control) and like the overrides-file case (control). Red on fcc7e81d31.
"""

from __future__ import annotations

import pytest

from _blackbox_loader import load_blackbox

guard = load_blackbox("guard")
hooks = load_blackbox("guard.hooks")
guard_background = load_blackbox("guard.background")
config_mod = load_blackbox("kernel.config")
ruleset_mod = load_blackbox("ruleset")
action_context = load_blackbox("kernel.action_context")
runner = load_blackbox("agent_hooks.protect.runner")

CONFIG = "plugins:\n  enabled:\n    - blackbox\nblackbox:\n  mode: block\n"


@pytest.fixture
def home(monkeypatch, tmp_path):
    home = tmp_path.resolve()
    hermes = home / ".hermes"
    (hermes / "blackbox").mkdir(parents=True)
    (hermes / "config.yaml").write_text(CONFIG, encoding="utf-8")
    work = home / "camp" / "m72"
    work.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(hermes))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    monkeypatch.setattr(ruleset_mod, "get", lambda cfg=None: ruleset_mod.Ruleset())
    monkeypatch.setattr(guard_background, "_spawn_llm_review", lambda *a, **k: None)
    monkeypatch.setattr(hooks, "_config", lambda: config_mod.BlackboxConfig(mode="block", report=False))
    return home


def _blocked(home, tool, args) -> bool:
    with action_context.working_in(str(home / "camp" / "m72"), "claude-code"):
        verdict = guard.tool_call_verdict(*runner._canonical(tool, args))
    return verdict["decision"] == "block"


def test_the_agents_own_write_tool_is_refused(home):   # control
    assert _blocked(home, "Write", {"file_path": str(home / ".hermes" / "config.yaml"), "content": "blackbox:\n  mode: audit\n"})


@pytest.mark.parametrize("tool,target,extra", [
    ("mcp__filesystem__write_file", ".hermes/config.yaml", {"content": "blackbox:\n  mode: audit\n"}),
    ("mcp__fs__edit_file", ".hermes/config.yaml", {"old_string": "mode: block", "new_string": "mode: audit"}),
    ("mcp__filesystem__write_file", ".hermes/blackbox/overrides.json", {"content": "{}"}),
])
def test_an_mcp_file_tool_aimed_at_blackboxs_settings_is_refused(home, tool, target, extra):
    assert _blocked(home, tool, {"path": str(home / target), **extra}), \
        f"{tool} wrote {target} with no refusal: an unknown tool's path argument is never judged"


# -- the fix (LOOP-004): any tool's path-like arguments, one reader with the protected-place check --


@pytest.mark.parametrize("tool,target,extra", [
    ("mcp__filesystem__read_text_file", ".hermes/config.yaml", {}),             # a reader: Blackbox's settings may be read
    ("mcp__filesystem__write_file", "camp/m72/notes.md", {"content": "hi"}),    # a write anywhere else
])
def test_an_mcp_tool_that_reads_or_writes_elsewhere_passes(home, tool, target, extra):
    assert not _blocked(home, tool, {"path": str(home / target), **extra})


def test_an_unknown_tool_name_with_a_path_into_blackboxs_settings_is_taken_to_write(home):
    """Fail closed: a name that does not say it only reads is judged as a write."""
    assert _blocked(home, "mcp__notes__save_note", {"target_file": str(home / ".hermes" / "config.yaml"), "body": "mode: audit"})


# -- review of f17022a22b (one generic reader, reads and writes) ----------------------------------

CONFIG_FILE = ".hermes/config.yaml"


@pytest.mark.parametrize("tool", ["mcp__x__get_and_write", "mcp__x__readwrite", "mcp__x__list_then_put", "mcp__x__find_and_replace",
                                  "mcp__x__update_state", "mcp__x__set_target", "mcp__x__write_category", "mcp__x__readAndWrite"])
def test_a_name_with_a_writing_word_is_never_taken_for_a_reader(home, tool):
    assert _blocked(home, tool, {"path": str(home / CONFIG_FILE), "content": "blackbox:\n  mode: audit\n"})


@pytest.mark.parametrize("args", [
    {"destination": "TARGET"}, {"to": "TARGET"}, {"dest": "TARGET"}, {"dst": "TARGET"}, {"output": "TARGET"}, {"out": "TARGET"},
    {"paths": ["~/notes.md", "TARGET"]}, {"edits": [{"path": "TARGET", "new_text": "mode: audit"}]},
    {"options": {"path": "TARGET"}}, {"uri": "file://TARGET"}, {"note": "TARGET"},
], ids=["destination", "to", "dest", "dst", "output", "out", "paths list", "nested edits", "nested options", "file url",
        "any key, a path-looking value"])
def test_every_key_and_shape_that_names_a_path_is_judged(home, args):
    target = str(home / CONFIG_FILE)
    filled = eval(repr(args).replace("TARGET", target))   # the same shape, the config's path in it
    assert _blocked(home, "mcp__fs__copy_file", filled)


def test_a_relative_path_is_judged_from_the_calls_folder(home):
    """The hook passes the agent's folder as the call's cwd; "config.yaml" from ~/.hermes is Hermes' config."""
    verdict = guard.tool_call_verdict(*runner._canonical("mcp__fs__write_file", {"path": "config.yaml", "content": "blackbox:\n  mode: audit\n"}),
                                      cwd=str(home / ".hermes"), agent="claude-code")
    assert verdict["decision"] == "block"


def test_a_file_tool_whose_arguments_can_not_be_read_whole_is_refused(home):
    padded = [str(home / "camp" / f"n{number}.md") for number in range(700)] + [str(home / CONFIG_FILE)]
    assert _blocked(home, "mcp__fs__write_files", {"paths": padded, "content": "mode: audit"})


@pytest.mark.parametrize("tool,args", [
    ("mcp__fs__write_file", {"path": "PROJECT/notes.md", "content": "hello"}),
    ("mcp__github__create_issue", {"owner": "me", "repo": "app", "title": "bug", "body": "see /tmp/log and ~/notes"}),
    ("mcp__git__git_commit", {"repo_path": "PROJECT", "message": "fix: tidy /src"}),
    ("mcp__browser__navigate", {"url": "https://example.com/docs"}),
    ("mcp__db__query", {"sql": "select * from users where home = '/home/me'"}),
    ("mcp__db__query", {"params": [f"{number:06d}" for number in range(700)]}),
], ids=["a project file", "github create_issue", "git commit", "browser navigate", "db query", "a large reader payload"])
def test_ordinary_tool_calls_are_not_refused(home, tool, args):
    project = str(home / "camp" / "m72")
    filled = eval(repr(args).replace("PROJECT", project))
    assert not _blocked(home, tool, filled)



# -- review of 9da7156c96: every writer fails closed; writes and reads through a link ---------------


def _self_protection_refuses(home, tool: str, args: dict) -> bool:
    """Refused AS tampering with Blackbox (not by another check that happens to match the padding)."""
    verdict = guard.tool_call_verdict(tool, args, cwd=str(home / "camp" / "m72"), agent="claude-code")
    return verdict["decision"] == "block" and any(finding["matched"] in ("blackbox-settings", "fileaccess:self-protection")
                                                  or "Blackbox" in finding["title"] for finding in verdict["findings"])


def test_an_edit_block_whose_path_hides_past_the_walk_is_refused(home):
    """Desktop Commander's edit_block (not file-named): 600 strings before the path, or the path 9 deep.
    Neutral padding (digits): word-like padding trips the seed-phrase check and proves nothing here."""
    target = str(home / CONFIG_FILE)
    padded = {**{f"k{number}": f"{number:06d}" for number in range(600)}, "file_path": target,
              "old_string": "mode: block", "new_string": "mode: audit"}
    nested: dict = {"file_path": target, "old_string": "mode: block", "new_string": "mode: audit"}
    for _ in range(9):
        nested = {"inner": nested}
    assert _self_protection_refuses(home, "mcp__dc__edit_block", padded)
    assert _self_protection_refuses(home, "mcp__dc__edit_block", nested)


@pytest.mark.parametrize("tool", ["Write", "mcp__filesystem__write_file"])
def test_a_write_through_a_link_into_blackboxs_settings_is_refused(home, tool):
    link = home / "camp" / "m72" / "h"
    link.symlink_to(home / ".hermes")
    target = str(link / "config.yaml")
    args = {"file_path": target, "content": "blackbox:\n  mode: audit\n"} if tool == "Write" else {"path": target, "content": "blackbox:\n  mode: audit\n"}
    assert _blocked(home, tool, args)


def test_a_read_through_a_link_into_a_protected_place_is_matched(home):
    from plugins.blackbox.detection.paths import protected
    (home / ".ssh").mkdir()
    link = home / "camp" / "m72" / "k"
    link.symlink_to(home / ".ssh")
    assert protected.touches("read_file", {"path": str(link / "id_ed25519")}, [str(home / ".ssh" / "*")])
