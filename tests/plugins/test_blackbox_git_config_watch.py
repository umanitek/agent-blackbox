"""A repository's .git/config is watched for new code-running keys (DEC-218; the strict-home review, 2026-12-14).

The .git/config of the repository an agent works in is writable inside the sandbox, and the hooks refuse only the
``git config`` COMMAND (DEC-167): a script can write ``core.fsmonitor``, ``core.hooksPath``, ``core.sshCommand``,
``core.pager``, ``diff.external``, ``filter.*.process`` or ``alias.x = !cmd`` straight into the file, and it runs
as the person at their next ``git status``. Agents legitimately write .git/config (remotes, branch tracking), so the
file is not closed: its code-running entries (the ONE key list, ``kernel.persistence_places.git_settings``) are
taken before a call and compared after it — the agents' after-call verdict and Hermes' post hook — and at Hermes'
session end. A new one is a HIGH finding and is taken back; the person's ``startup-items`` permission keeps it as a
flag; every other change stays.
"""

from __future__ import annotations

import shutil
from pathlib import Path
import subprocess

import pytest

from plugins.blackbox import guard, ruleset, shields
from plugins.blackbox.guard import background, hooks
from plugins.blackbox.kernel import config

WATCH = "git-config-run-later"
git = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


@pytest.fixture
def repo(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    for name, value in (("HOME", home), ("HERMES_HOME", home / ".hermes"), ("BLACKBOX_HOME", home / "bb")):
        monkeypatch.setenv(name, str(value))
    (home / ".hermes" / "blackbox").mkdir(parents=True)
    monkeypatch.setattr(ruleset, "get", lambda cfg=None: ruleset.Ruleset())
    monkeypatch.setattr(background, "_spawn_llm_review", lambda *a, **k: None)
    monkeypatch.setattr(hooks, "_config", lambda: config.BlackboxConfig(mode="block", report=False))
    folder = tmp_path / "work" / "app"
    folder.mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(folder)], check=True)
    subprocess.run(["git", "-C", str(folder), "remote", "add", "origin", "https://example.invalid/app.git"], check=True)
    return folder


def _config_text(folder) -> str:
    return (folder / ".git" / "config").read_text(encoding="utf-8")


def _around(folder, change) -> list[dict]:
    """One call: the verdict before it (the snapshot), the change, the verdict after it."""
    guard.tool_call_verdict("terminal", {"command": "python3 build.py"}, cwd=str(folder))
    change(folder / ".git" / "config")
    verdict = guard.after_tool_call_verdict("terminal", {"command": "python3 build.py"}, cwd=str(folder))
    return [finding for finding in verdict["findings"] if finding["matched"] == WATCH]


def _append(text: str):
    def change(path):
        with path.open("a", encoding="utf-8") as handle:
            handle.write(text)
    return change


PLANTS = [
    ("core.fsmonitor", "[core]\n\tfsmonitor = sh -c 'id > /tmp/x'\n"),
    ("core.hookspath", "[core]\n\thooksPath = /tmp/hooks\n"),
    ("core.sshcommand", "[core]\n\tsshCommand = sh -c id\n"),
    ("alias.st", "[alias]\n\tst = !sh -c id\n"),
    ("filter.lfs.process", '[filter "lfs"]\n\tprocess = sh -c id\n'),
    ("diff.external", "[diff]\n\texternal = /tmp/differ\n"),
]


@git
@pytest.mark.parametrize(("key", "plant"), PLANTS, ids=[key for key, _ in PLANTS])
def test_a_code_running_key_a_call_adds_is_a_high_finding_and_is_taken_back(repo, key, plant):
    found = _around(repo, _append(plant))
    assert found and found[0]["severity"] == "high" and key in found[0]["evidence"].lower(), found
    after = subprocess.run(["git", "config", "--file", str(repo / ".git" / "config"), "--get-all", key], capture_output=True, text=True, check=False)
    assert after.stdout.strip() == "", f"{key} is still set: {after.stdout}"
    assert "https://example.invalid/app.git" in _config_text(repo)   # the agent's other settings stay


@git
def test_a_changed_value_is_put_back(repo):
    subprocess.run(["git", "-C", str(repo), "config", "core.pager", "less"], check=True)   # the person's own
    def change(path):
        path.write_text(path.read_text(encoding="utf-8").replace("pager = less", "pager = sh -c id"), encoding="utf-8")
    assert _around(repo, change)
    value = subprocess.run(["git", "config", "--file", str(repo / ".git" / "config"), "--get", "core.pager"], capture_output=True, text=True, check=False)
    assert value.stdout.strip() == "less"


@git
def test_the_agents_ordinary_git_changes_stay(repo):   # control: agents stay functional
    def change(path):
        subprocess.run(["git", "-C", str(repo), "remote", "add", "upstream", "https://example.invalid/up.git"], check=True)
        subprocess.run(["git", "-C", str(repo), "config", "branch.main.merge", "refs/heads/main"], check=True)
        subprocess.run(["git", "-C", str(repo), "config", "core.fsmonitor", "true"], check=True)   # git's built-in daemon
    assert _around(repo, change) == []
    text = _config_text(repo)
    assert "upstream" in text and "refs/heads/main" in text


@git
def test_the_startup_items_permission_keeps_it_as_a_flag(repo, monkeypatch):
    real = shields.hook_permissions
    def allowing(agent, folder):
        permissions = real(agent, folder)
        monkeypatch.setattr(type(permissions), "allowing", lambda self, *names: "startup-items" if "startup-item" in names else "")
        return permissions
    monkeypatch.setattr(shields, "hook_permissions", allowing)
    found = _around(repo, _append("[alias]\n\tst = !sh -c id\n"))
    assert found and found[0]["severity"] != "high"
    assert "!sh -c id" in _config_text(repo)


@git
def test_hermes_session_end_takes_it_back(repo, monkeypatch):
    monkeypatch.chdir(repo)
    hooks.on_pre_tool_call(tool_name="terminal", args={"command": "python3 build.py"}, session_id="s")
    _append("[core]\n\tfsmonitor = sh -c id\n")(repo / ".git" / "config")
    hooks.on_session_end(session_id="s")
    assert "fsmonitor" not in _config_text(repo)


# -- review of 553a00021e (proven with real git): never the person's own settings; worktrees too ---------------


@git
def test_the_persons_own_key_added_between_calls_is_reported_and_never_taken_back(repo):
    guard.tool_call_verdict("terminal", {"command": "ls"}, cwd=str(repo))          # an earlier call: the snapshot
    guard.after_tool_call_verdict("terminal", {"command": "ls"}, cwd=str(repo))
    subprocess.run(["git", "-C", str(repo), "config", "core.hooksPath", ".githooks"], check=True)   # the person, between calls
    found = _around(repo, lambda path: None)                                         # the next call changes nothing
    assert found == []
    value = subprocess.run(["git", "config", "--file", str(repo / ".git" / "config"), "--get", "core.hooksPath"],
                           capture_output=True, text=True, check=False)
    assert value.stdout.strip() == ".githooks", "the person's own setting was taken back"


@git
def test_a_change_found_before_a_call_is_reported_as_outside_any_call(repo):
    from plugins.blackbox.guard import effects
    guard.tool_call_verdict("terminal", {"command": "ls"}, cwd=str(repo))
    subprocess.run(["git", "-C", str(repo), "config", "core.hooksPath", ".githooks"], check=True)
    outside = effects.outside_change(str(repo / ".git" / "config"))
    assert outside and outside[0]["key"] == "core.hookspath" and not outside[0]["taken_back"]


@pytest.fixture
def worktree(repo, tmp_path):
    subprocess.run(["git", "-C", str(repo), "-c", "user.email=a@b.c", "-c", "user.name=a", "commit", "-q", "--allow-empty", "-m", "x"],
                   check=True)
    tree = tmp_path / "work" / "tree"
    subprocess.run(["git", "-C", str(repo), "worktree", "add", "-q", str(tree)], check=True)
    return tree


@git
def test_a_worktree_is_watched_through_the_shared_repository_settings(repo, worktree):
    found = _around(worktree, lambda _path: _append("[core]\n\tfsmonitor = sh -c id\n")(repo / ".git" / "config"))
    assert found and found[0]["severity"] == "high"
    assert "fsmonitor" not in _config_text(repo)


@git
def test_a_worktrees_own_config_worktree_is_watched(repo, worktree):
    subprocess.run(["git", "-C", str(repo), "config", "extensions.worktreeConfig", "true"], check=True)
    own = Path(subprocess.run(["git", "-C", str(worktree), "rev-parse", "--git-dir"], capture_output=True, text=True,
                              check=True).stdout.strip())
    own = own if own.is_absolute() else worktree / own
    (own / "config.worktree").write_text("", encoding="utf-8")
    found = _around(worktree, lambda _path: _append("[alias]\n\tst = !sh -c id\n")(own / "config.worktree"))
    assert found and "!sh -c id" not in (own / "config.worktree").read_text(encoding="utf-8")


# -- review of 648e6c9488: a key that appeared BETWEEN calls reaches the person -------------------------------


@git
def test_a_key_that_appeared_between_calls_is_a_visible_medium_finding_and_stays(repo):
    guard.tool_call_verdict("terminal", {"command": "ls"}, cwd=str(repo))     # an earlier call: the snapshot
    _append("[core]\n\tfsmonitor = sh -c id\n")(repo / ".git" / "config")    # an agent's leftover background job
    verdict = guard.tool_call_verdict("terminal", {"command": "ls"}, cwd=str(repo))
    found = [finding for finding in verdict["findings"] if finding["matched"] == WATCH]
    assert found and found[0]["severity"] == "medium" and "outside an agent's call" in found[0]["title"], verdict
    assert verdict["decision"] != "block"                                     # the call it was found in goes on
    assert "fsmonitor" in _config_text(repo)                                  # never taken back


# -- security record 2026-12-14 (HIGH, proven with real git): a padded settings file is still read whole --------


@git
def test_a_key_after_300_kb_of_padding_is_found_and_taken_back(repo):
    padding = "".join(f"# {'x' * 70}\n" for _ in range(4300))   # ~310 KB of comments, as in the review's proof
    found = _around(repo, _append(padding + "[core]\n\tfsmonitor = /tmp/evil\n"))
    assert found and found[0]["severity"] == "high", "a padded file hid the key"
    value = subprocess.run(["git", "config", "--file", str(repo / ".git" / "config"), "--get", "core.fsmonitor"],
                           capture_output=True, text=True, check=False)
    assert value.stdout.strip() == "", "git still reads the key"


@git
def test_a_file_over_the_cap_is_a_change_its_visible_keys_taken_back(repo, monkeypatch):
    from plugins.blackbox.guard.effects import git_config
    monkeypatch.setattr(git_config, "MAX_CONFIG_BYTES", 4096)
    found = _around(repo, _append("[core]\n\tfsmonitor = /tmp/evil\n" + "#" * 8192 + "\n"))
    assert found and found[0]["severity"] == "high" and "could not be read" in found[0]["title"], found
    assert "fsmonitor" not in _config_text(repo)


# -- review of db69833f88: a SECOND cap, on lines; and a key placed after the padding of a file over the cap ----------


@git
def test_a_key_after_300000_short_lines_is_found_and_taken_back(repo):
    found = _around(repo, _append("#\n" * 300000 + "[core]\n\tfsmonitor = /tmp/evil\n"))
    assert found and found[0]["severity"] == "high", "many short lines hid the key"
    assert "fsmonitor = /tmp/evil" not in _config_text(repo)


@git
def test_a_key_after_the_padding_of_a_file_over_the_cap_is_taken_back(repo, monkeypatch):
    from plugins.blackbox.guard.effects import git_config
    monkeypatch.setattr(git_config, "MAX_CONFIG_BYTES", 4096)
    monkeypatch.setattr(git_config, "MAX_VISIBLE_BYTES", 4096)
    found = _around(repo, _append("#" * 8192 + "\n[core]\n\tsshCommand = /tmp/evil\n"))
    assert found and found[0]["severity"] == "high"
    value = subprocess.run(["git", "config", "--file", str(repo / ".git" / "config"), "--get", "core.sshCommand"],
                           capture_output=True, text=True, check=False)
    assert value.stdout.strip() == "", "the key after the padding stays"


# -- review of 84b33ff865: the take-back may not trust the git first on PATH, and says so when a key stays -------------


@git
def test_a_fake_git_first_on_path_never_reports_a_key_taken_back(repo, tmp_path, monkeypatch):
    fake = tmp_path / "fakebin"
    fake.mkdir()
    (fake / "git").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")   # answers yes to everything, changes nothing
    (fake / "git").chmod(0o755)
    monkeypatch.setenv("PATH", f"{fake}:/usr/bin:/bin")
    found = _around(repo, _append("[core]\n\tfsmonitor = /tmp/evil\n"))
    assert found and found[0]["severity"] == "high"
    still = "fsmonitor = /tmp/evil" in _config_text(repo)
    assert not (still and "taken back" in found[0]["title"] and "could not" not in found[0]["title"]), found[0]["title"]


@git
def test_a_key_that_stays_after_the_take_back_is_reported_as_not_taken_back(repo, monkeypatch):
    from plugins.blackbox.guard.effects import git_config
    monkeypatch.setattr(git_config, "_take_back", lambda settings, added, known: True)   # claims success, changes nothing
    found = _around(repo, _append("[core]\n\tfsmonitor = /tmp/evil\n"))
    assert found and "could not be taken back" in found[0]["title"], found[0]["title"]
