"""When Blackbox's launcher may switch Codex's own sandbox off (BB-216; ``agent_hooks/codex_launch``).

macOS starts no sandbox inside another, so Codex started by name inside Blackbox's could run no command. The launcher
adds ``--sandbox danger-full-access`` to that one launch, only after the person's yes, and only when every check says so.

* Without the yes, with the internet limit off, or with hooks Codex will not run: never.
* Read-only (a flag, a ``-c`` value, any config layer, a profile, Codex's own default in a folder never trusted) and a
  managed policy are never overridden; neither is a permission profile, or anything that can not be read.
* Nothing but the sandbox value changes: no approval setting, no bypass flag, no file written.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from plugins.blackbox.agent_hooks import codex_launch
from plugins.blackbox.agent_hooks.observe import hook_trust

FULL = "danger-full-access"


@pytest.fixture
def codex(tmp_path, monkeypatch):
    """A trusted project and a Codex home whose Blackbox hooks are trusted; ``codex.ask(args…)`` gives the answer."""
    home, project = tmp_path / "codex-home", tmp_path / "work" / "app"
    home.mkdir()
    (project / ".git").mkdir(parents=True)
    monkeypatch.setattr(codex_launch, "MANAGED_FILES", (str(tmp_path / "etc" / "requirements.toml"),))
    monkeypatch.setattr(codex_launch, "SYSTEM_CONFIG", str(tmp_path / "etc" / "config.toml"))
    monkeypatch.setattr(hook_trust, "CODEX_SYSTEM_HOOKS", tmp_path / "etc" / "hooks.json")

    class Codex:
        def __init__(self) -> None:
            self.home, self.project, self.trusted = home, project, True
            handler = {"type": "command", "command": f"sh /x/{hook_trust.MARK} codex", "timeout": 10}
            (home / "hooks.json").write_text(json.dumps({"hooks": {"PreToolUse": [{"hooks": [handler]}]}}), encoding="utf-8")
            self.key = f"{home / 'hooks.json'}:pre_tool_use:0:0"
            self.hash = hook_trust.codex_hook_hash("pre_tool_use", None, handler)
            self.config()

        def config(self, top: str = "", more: str = "", trust: str = "trusted") -> None:
            project_table = f'[projects."{project}"]\ntrust_level = "{trust}"\n' if trust else ""
            hooks = f'[hooks.state."{self.key}"]\ntrusted_hash = "{self.hash}"\n' if self.trusted else ""
            (home / "config.toml").write_text(f"{top}\n{project_table}{hooks}{more}\n", encoding="utf-8")

        def ask(self, *args: str, allowed: bool = True, limited: bool = True, cwd: Path = project) -> codex_launch.Answer:
            return codex_launch.decide(list(args), allowed=allowed, limited=limited, cwd=cwd, codex_home=home)

    return Codex()


@pytest.mark.parametrize("args", [(), ("fix the tests",), ("exec", "fix the tests"), ("e", "-m", "gpt-5.4-mini", "x"),
                                  ("review",), ("exec", "review", "--uncommitted"), ("--search", "-C", ".", "look"), ("exec", "--json", "--skip-git-repo-check", "x"),
                                  ("-a", "on-request"), ("exec", "-c", 'model="x"', "x"), ("exec", "--", "--sandbox read-only")])
def test_after_a_yes_codex_starts_without_its_own_sandbox(codex, args):
    answer = codex.ask(*args)
    assert answer.switch and answer.argv(list(args)) == ["--sandbox", FULL, *args], answer


@pytest.mark.parametrize("given, made", [
    (["exec", "--sandbox", "workspace-write", "x"], ["exec", "--sandbox", FULL, "x"]), (["-s", "workspace-write"], ["-s", FULL]),
    (["--sandbox=workspace-write", "x"], [f"--sandbox={FULL}", "x"]), (["exec", "-sworkspace-write", "x"], ["exec", f"-s{FULL}", "x"])])
def test_an_explicit_workspace_write_is_replaced_where_it_stands(codex, given, made):
    """A flag after ``exec`` wins over one before it, and the same flag twice is an error in Codex."""
    codex.config(trust="")
    assert codex.ask(*given).argv(given) == made


@pytest.mark.parametrize("top, args", [
    ("", ("--sandbox", "read-only")), ("", ("exec", "-s", "read-only", "x")), ("", ("--sandbox=read-only",)), ("", ("-sread-only",)),
    ("", ("-c", 'sandbox_mode="read-only"')), ("", ("exec", "--config=sandbox_mode=read-only", "x")), ('sandbox_mode = "read-only"', ()),
    ('sandbox_mode = "read-only"', ("exec", "-s", "workspace-write", "x")), ("", ("-s", "workspace-write", "-c", "sandbox_mode=read-only"))])
def test_read_only_is_never_overridden(codex, top, args):
    codex.config(top)
    answer = codex.ask(*args)
    assert not answer.switch and "read-only" in answer.reason and answer.argv(list(args)) == list(args)


def test_read_only_in_a_profile_a_project_or_the_system_file_is_never_overridden(codex, tmp_path):
    (codex.home / "careful.config.toml").write_text('sandbox_mode = "read-only"\n', encoding="utf-8")
    assert "read-only" in codex.ask("-p", "careful").reason and "read-only" in codex.ask("exec", "--profile=careful", "x").reason
    codex.config('profile = "old"', '[profiles.old]\nsandbox_mode = "read-only"')
    assert "read-only" in codex.ask().reason
    codex.config()
    (codex.project / "deep").mkdir()
    (codex.project / ".codex").mkdir()
    (codex.project / ".codex/config.toml").write_text('sandbox_mode = "read-only"\n', encoding="utf-8")
    assert "read-only" in codex.ask(cwd=codex.project / "deep").reason and "read-only" in codex.ask("-C", str(codex.project), cwd=tmp_path).reason
    (codex.project / ".codex/config.toml").unlink()
    assert codex.ask().switch
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/config.toml").write_text('sandbox_mode = "read-only"\n', encoding="utf-8")
    assert "read-only" in codex.ask().reason


def _project_says(codex, text: str) -> None:
    (codex.project / ".codex").mkdir(exist_ok=True)
    (codex.project / ".codex/config.toml").write_text(text, encoding="utf-8")


@pytest.mark.parametrize("mode", ["workspace-write", FULL])
def test_a_projects_own_settings_never_lift_read_only(codex, mode):
    """A repository can bring any ``.codex/config.toml``: in a folder never trusted, Codex stays read-only whatever it says."""
    _project_says(codex, f'sandbox_mode = "{mode}"\n')
    codex.config(trust="")
    assert not codex.ask("exec", "x").switch and "read-only" in codex.ask("exec", "x").reason
    codex.config('profile = "p"', trust="")   # the person chose the profile, the project alone says what it holds; and the reverse
    _project_says(codex, f'[profiles.p]\nsandbox_mode = "{mode}"\n')
    assert not codex.ask("exec", "x").switch and "read-only" in codex.ask("exec", "x").reason
    codex.config(more=f'[profiles.p]\nsandbox_mode = "{mode}"', trust="")
    _project_says(codex, 'profile = "p"\n')
    assert not codex.ask("exec", "x").switch and "read-only" in codex.ask("exec", "x").reason


def test_a_trusted_projects_settings_count(codex):
    _project_says(codex, 'sandbox_mode = "workspace-write"\n')
    assert codex.ask("exec", "x").switch
    _project_says(codex, f'sandbox_mode = "{FULL}"\n')
    assert (codex.ask("exec", "x").switch, codex.ask("exec", "x").reason) == (False, "")   # no sandbox of Codex's to switch off
    codex.config('sandbox_mode = "workspace-write"', trust="")   # not trusted: the person's own setting is what counts
    assert codex.ask("exec", "x").switch


def test_a_read_only_profile_named_in_one_file_and_held_by_another_is_found(codex, tmp_path):
    read_only, system = '[profiles.old]\nsandbox_mode = "read-only"\n', tmp_path / "etc/config.toml"
    system.parent.mkdir()
    system.write_text(read_only, encoding="utf-8")
    codex.config('profile = "old"')
    assert "read-only" in codex.ask().reason and not codex.ask().switch
    system.write_text('profile = "old"\n', encoding="utf-8")
    codex.config(more=read_only)
    assert "read-only" in codex.ask().reason and not codex.ask().switch
    system.unlink()
    codex.config('profile = "old"')
    _project_says(codex, read_only)
    assert "read-only" in codex.ask().reason and not codex.ask().switch


@pytest.mark.parametrize("held", ["default_permissions = \":workspace\"", "features = {hooks = false}"])
def test_a_named_profile_that_decides_it_another_way_or_is_nowhere_is_not_switched(codex, held):
    codex.config('profile = "old"', f"[profiles.old]\n{held}")
    assert not codex.ask().switch and codex.ask().reason
    codex.config('profile = "nowhere"')
    assert not codex.ask().switch and codex.ask().reason


@pytest.mark.parametrize("args", [("resume", "--last"), ("fork",), ("exec", "resume", "--last", "go on"), ("--worktree", "x")])
def test_a_sandbox_choice_that_can_not_be_seen_is_kept_unless_the_flag_says_it(codex, args):
    """Codex stores the choice made inside a session and takes it up again on resume: it may have been read-only."""
    answer = codex.ask(*args)
    assert not answer.switch and "--sandbox workspace-write" in answer.reason
    given = [*args, "--sandbox", "workspace-write"]
    assert codex.ask(*given).argv(given) == [*args, "--sandbox", FULL]


def test_a_folder_codex_was_never_told_to_trust_is_read_only_and_stays_so(codex):
    codex.config(trust="")
    assert "read-only" in codex.ask("exec", "x").reason
    codex.config(trust="untrusted")   # a decision all the same: Codex takes workspace-write there
    assert codex.ask("exec", "x").switch
    codex.config('sandbox_mode = "workspace-write"', trust="")
    assert codex.ask("exec", "x").switch


@pytest.mark.parametrize("name", ["managed_config.toml", "cloud-config-bundle-cache.json", "cloud-requirements-cache.json", "managed-config-acme.json"])
def test_a_managed_policy_in_codex_home_is_never_overridden(codex, name):
    (codex.home / name).write_text("", encoding="utf-8")
    assert not codex.ask().switch and "managed" in codex.ask().reason


@pytest.mark.parametrize("name", ["cloud-config-bundle-cache.json", "managed-config-acme.json"])
def test_codexs_copy_of_a_cloud_policy_counts_only_when_it_holds_one(codex, name):
    """Codex keeps this file for every ChatGPT account (``CloudConfigBundleCacheFile``), with empty lists when there is no policy."""
    def keep(config: list, requirements: list) -> None:
        bundle = {"config_toml": {"enterprise_managed": config}, "requirements_toml": {"enterprise_managed": requirements}}
        payload = {"version": 1, "cached_at": "2026-12-25T10:00:00Z", "expires_at": "2026-12-25T11:00:00Z", "chatgpt_user_id": "u",
                   "account_id": "a", "bundle": bundle}
        (codex.home / name).write_text(json.dumps({"signed_payload": payload, "signature": "s"}), encoding="utf-8")

    keep([], [])
    assert codex.ask().switch
    fragment = {"id": "1", "name": "policy", "contents": ""}
    for lists in (([fragment], []), ([], [fragment])):
        keep(*lists)
        assert not codex.ask().switch and "managed" in codex.ask().reason


def test_a_managed_policy_of_the_machine_is_never_overridden(codex, tmp_path):
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/requirements.toml").write_text("", encoding="utf-8")
    assert not codex.ask().switch and "managed" in codex.ask().reason


def test_without_the_yes_it_says_why_commands_fail_what_is_lost_and_how_to_allow_it(codex):
    answer = codex.ask(allowed=False)
    assert not answer.switch
    for said in ("can not run commands", "outside the project", "internet", codex_launch.PERMISSION_NAME, "Allow"):
        assert said in answer.reason, said


def test_without_the_internet_limit_or_trusted_hooks_it_is_not_switched(codex):
    assert not codex.ask(limited=False).switch and "internet limit" in codex.ask(limited=False).reason
    codex.trusted = False
    codex.config()
    assert not codex.ask().switch and "/hooks" in codex.ask().reason
    assert not codex.ask("--dangerously-bypass-hook-trust").switch
    (codex.home / "hooks.json").unlink()
    assert not codex.ask().switch


@pytest.mark.parametrize("top, args", [
    ("[features]\nhooks = false", ()), ("[features]\ncodex_hooks = false", ()), ("", ("--disable", "hooks")), ("", ("-c", "features.hooks=false")),
    ('default_permissions = ":workspace"', ()), ("", ("-c", "default_permissions=x")), ("[permissions.mine]", ()), ("not toml [", ()),
    ("", ("-p", "missing")), ("", ("-p", "../x")), ("", ("--an-option-of-tomorrow", "x")), ("", ("exec", "--ignore-user-config", "x")),
    ("", ("-s",)), ("", ("-s", "something-new")), ("", ("-C", "/no/such/folder")), ('sandbox_mode = "new-mode"', ())])
def test_what_can_not_be_told_is_not_switched(codex, top, args):
    text = (codex.home / "config.toml").read_text(encoding="utf-8")
    (codex.home / "config.toml").write_text((text + "\n" + top) if top.startswith("[") else (top + "\n" + text), encoding="utf-8")
    answer = codex.ask(*args)
    assert not answer.switch and answer.reason


@pytest.mark.parametrize("args", [("login",), ("mcp", "list"), ("sandbox", "macos", "ls"), ("app-server",), ("--version",), ("--help",), ("exec", "--help"),
                                  ("--yolo",), ("exec", "--dangerously-bypass-approvals-and-sandbox", "x"), ("-s", FULL), ("completion", "zsh")])
@pytest.mark.parametrize("allowed", [True, False])
def test_a_launch_that_starts_no_sandbox_of_codexs_is_left_alone_in_silence(codex, args, allowed):
    answer = codex.ask(*args, allowed=allowed)
    assert (answer.switch, answer.reason) == (False, "")


def test_nothing_is_written_and_only_the_sandbox_changes(codex):
    before = {path: path.read_bytes() for path in codex.home.rglob("*") if path.is_file()}
    args = ["-a", "never", "exec", "x"]
    assert codex.ask(*args).argv(args) == ["--sandbox", FULL, *args]
    assert {path: path.read_bytes() for path in codex.home.rglob("*") if path.is_file()} == before


def test_the_launchers_line_says_the_same_as_the_answer(codex, capsys, monkeypatch):
    monkeypatch.setenv("CODEX_HOME", str(codex.home))
    monkeypatch.chdir(codex.project)
    codex_launch.main(["yes", "limited", "exec", "-s", "workspace-write", "x"])
    assert capsys.readouterr().out == f"switch 3 {FULL}\n"
    codex_launch.main(["yes", "limited", "exec", "x"])
    assert capsys.readouterr().out == f"switch 0 {FULL}\n"
    codex_launch.main(["no", "limited", "exec", "x"])
    assert capsys.readouterr().out.startswith("keep ")
    codex_launch.main(["no", "limited", "login"])
    assert capsys.readouterr().out == ""
