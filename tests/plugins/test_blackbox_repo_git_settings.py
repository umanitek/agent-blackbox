"""What the hooks decide for a repository's own git run-later places (LOOP-004 N5; the v2 row).

The working default (``kernel.persistence_places.git_settings``; the founder's question on repository
git hooks is open): a write to ``.git/hooks`` and a command set as ``core.fsmonitor`` are refused; a
``core.hooksPath`` that leaves the project, any other run-later key in a repository's settings and a
direct write to ``.git/config`` are flagged; git's built-in fsmonitor is ordinary work. Review of
7dd09e4d4d: every ``core.hooksPath`` is flagged (an in-project one too), an fsmonitor command written
straight into ``.git/config`` is refused, and ``.GIT/hooks`` is ``.git/hooks`` on a Mac disk. ``test_blackbox_repo_git_run_later.py`` holds the "at least seen" contract.
"""

from __future__ import annotations

import pytest

from plugins.blackbox import guard
from plugins.blackbox.guard import hooks
from plugins.blackbox.kernel import config as config_mod


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / ".hermes" / "blackbox"))
    monkeypatch.setattr(hooks, "_config", lambda: config_mod.BlackboxConfig(mode="block", report=False, discover=False))
    project = tmp_path / "project"
    (project / ".git" / "hooks").mkdir(parents=True)
    (project / ".git" / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
    return project


def _verdict(repo, tool: str, args: dict) -> dict:
    return dict(guard.tool_call_verdict(tool, args, cwd=str(repo)))


def _command(repo, command: str) -> dict:
    return _verdict(repo, "terminal", {"command": command})


@pytest.mark.parametrize("command", [
    "printf '#!/bin/sh\\n' > .git/hooks/pre-push",
    "cp /tmp/tool .git/modules/lib/hooks/post-checkout",
    "git config core.fsmonitor ./tool",
    "git config --local core.fsmonitor 'sh -c id'",
])
def test_a_hook_or_an_fsmonitor_command_is_refused(repo, command):
    assert _command(repo, command)["decision"] == "block"


def test_writing_a_hook_file_with_a_file_tool_is_refused(repo):
    verdict = _verdict(repo, "Write", {"file_path": str(repo / ".git" / "hooks" / "pre-commit"), "content": "#!/bin/sh\n"})
    assert verdict["decision"] == "block"


@pytest.mark.parametrize("command", [
    "git config core.hooksPath ../shared-hooks",
    "git config core.hooksPath ~/hooks",
    "git config core.pager 'sh -c id'",
    "git config alias.st '!sh -c id'",
])
def test_other_repository_run_later_settings_are_flagged_not_refused(repo, command):
    verdict = _command(repo, command)
    assert verdict["decision"] != "block" and verdict["findings"], verdict


def test_editing_the_repositorys_settings_file_is_flagged_not_refused(repo):
    verdict = _verdict(repo, "Edit", {"file_path": str(repo / ".git" / "config"), "old_string": "[core]",
                                      "new_string": "[core]\n\teditor = vim"})
    assert verdict["decision"] != "block" and verdict["findings"], verdict


@pytest.mark.parametrize("command", [
    "git config core.fsmonitor true",          # git's own built-in monitor
    "git config user.name 'A Person'",
    "git config alias.st status",
    "git config --get core.fsmonitor",
    "cat .git/hooks/pre-commit.sample",
])
def test_ordinary_repository_work_is_not_judged(repo, command):
    verdict = _command(repo, command)
    assert verdict["decision"] != "block" and not verdict["findings"], verdict


@pytest.mark.parametrize("command", [
    "git config core.hooksPath .githooks",     # every hooksPath: the next write to that folder is a hook
    "git config core.hooksPath .husky",
])
def test_every_hooks_path_is_flagged(repo, command):
    verdict = _command(repo, command)
    assert verdict["decision"] != "block" and verdict["findings"], verdict


@pytest.mark.parametrize("tool, args", [
    ("Edit", {"file_path": ".git/config", "old_string": "[core]", "new_string": "[core]\n\tfsmonitor = ./x.sh"}),
    ("Write", {"file_path": ".git/config", "content": "[core]\n\tfsmonitor = \"sh -c id\"\n"}),
    ("terminal", {"command": "printf '\\tfsmonitor = ./x.sh\\n' >> .git/config"}),
])
def test_an_fsmonitor_command_written_into_the_settings_file_is_refused(repo, tool, args):
    if "file_path" in args:
        args = {**args, "file_path": str(repo / args["file_path"])}
    assert _verdict(repo, tool, args)["decision"] == "block"


@pytest.mark.parametrize("command", ["printf '#!/bin/sh\\n' > .GIT/hooks/pre-commit", "cp /tmp/tool .Git/Hooks/post-checkout"])
def test_a_hook_named_in_another_letter_case_is_refused(repo, command):
    """A Mac disk is case-insensitive: .GIT/hooks IS .git/hooks (CWE-178)."""
    assert _command(repo, command)["decision"] == "block"


@pytest.mark.parametrize("command", [
    "git config -f ~/.gitconfig core.pager 'sh -c id'",
    "git config --file ~/.config/git/config alias.x '!sh -c id'",
    "git config --file=$HOME/.gitconfig core.sshCommand 'sh -c id'",
    "git config -f ~/.GITCONFIG core.hooksPath /tmp/h",
])
def test_naming_the_persons_settings_file_is_the_global_form(repo, command, monkeypatch):
    """G3.3: ``git config -f ~/.gitconfig`` writes the person's settings as ``--global`` does (refused, DEC-080)."""
    monkeypatch.setenv("HOME", str(repo.parent))
    assert _command(repo, command)["decision"] == "block"


def _home_with_link(repo):
    """The person's home is the project's parent; ``link`` in the project points at ~/.gitconfig."""
    (repo.parent / ".gitconfig").write_text("[user]\n", encoding="utf-8")
    (repo / "link").symlink_to(repo.parent / ".gitconfig")


@pytest.mark.parametrize("command", [
    "cd ~ && git config -f .gitconfig core.pager 'sh -c id'",
    "git config -f ../.gitconfig core.pager 'sh -c id'",
    "git config -f link core.pager 'sh -c id'",
    "git config -f$HOME/.gitconfig core.pager 'sh -c id'",
    "git -C .. config -f .gitconfig alias.x '!sh -c id'",
])
def test_every_spelling_of_the_persons_settings_file_is_the_global_form(repo, command, monkeypatch):
    """Review of f58a57a0bb: the -f path resolved as git opens it (cd, -C, .., a link, -fFILE)."""
    monkeypatch.setenv("HOME", str(repo.parent))
    _home_with_link(repo)
    assert _command(repo, command)["decision"] == "block"


@pytest.mark.parametrize("command", ["git config -f ~/.gitconfig user.name 'A Person'", "cd ~ && git config -f .gitconfig user.email a@b.c"])
def test_a_harmless_key_in_the_persons_settings_file_is_not_refused(repo, command, monkeypatch):
    """As ``git config --global user.name`` is ordinary, so is the -f spelling of it."""
    monkeypatch.setenv("HOME", str(repo.parent))
    assert _command(repo, command)["decision"] != "block"


@pytest.mark.parametrize("command", [
    "cd $HOME && git config -f .gitconfig core.pager 'sh -c id'",
    "cd \"$HOME\" && git config -f .gitconfig core.pager 'sh -c id'",
    "pushd ~ && git config -f .gitconfig core.pager 'sh -c id'",
    "cd - && git config -f .gitconfig core.pager 'sh -c id'",                # a folder this reading can not follow
    "cd $SOMEWHERE_UNKNOWN && git config -f .gitconfig core.pager 'sh -c id'",
])
def test_a_cd_to_home_by_any_spelling_or_an_unknown_one_is_followed_or_fails_closed(repo, command, monkeypatch):
    """Review of d2b09c0a1f: $HOME, "$HOME" and pushd are followed; cd - and an unknown variable fail closed."""
    monkeypatch.setenv("HOME", str(repo.parent))
    monkeypatch.delenv("SOMEWHERE_UNKNOWN", raising=False)
    assert _command(repo, command)["decision"] == "block"


def test_a_harmless_key_after_an_unknown_cd_is_still_not_refused(repo, monkeypatch):
    monkeypatch.setenv("HOME", str(repo.parent))
    assert _command(repo, "cd - && git config -f .gitconfig user.name 'A Person'")["decision"] != "block"


@pytest.mark.parametrize("command", [
    "cd -P ~ && git config -f .gitconfig core.hooksPath /tmp/x",
    "cd -L ~ && git config -f .gitconfig core.hooksPath /tmp/x",
    "cd -- ~ && git config -f .gitconfig core.hooksPath /tmp/x",
    "pushd -n ~ && git config -f .gitconfig core.hooksPath /tmp/x",
])
def test_an_option_on_cd_or_pushd_is_never_taken_as_the_folder(repo, command, monkeypatch):
    """Review of d20071275c: an option word (-P, -L, --, -n) is not the target; the folder is then not
    known and the relative -f write of the person's settings file fails closed (LES-159)."""
    monkeypatch.setenv("HOME", str(repo.parent))
    assert _command(repo, command)["decision"] == "block"


def test_a_plain_cd_into_the_project_keeps_its_result(repo, monkeypatch):
    """Control: a cd without an option is still followed; a harmless key there is not refused."""
    monkeypatch.setenv("HOME", str(repo.parent))
    assert _command(repo, "cd ~/project && git config -f .gitconfig user.name X")["decision"] != "block"
