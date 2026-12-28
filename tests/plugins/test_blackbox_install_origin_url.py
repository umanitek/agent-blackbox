"""An update installs only from the repository the installer names, never from the checkout's own origin.

Security finding (LOOP-002 cycle 40, map N10 depth 2: the installer and update path). Re-running
the installer updates an existing install by ``git fetch origin`` in the checkout
(``resolve_repo`` in the shell installer). ``origin`` is whatever ``remote.origin.url`` in the
checkout's ``.git/config`` says, a file the person's own processes, an agent among them, can
write. ``REPO_URL`` is used only for a fresh clone and never compared. After the fetch, the
checkout's "no work of its own" test still passes (HEAD equals what it last fetched), so the update
moves the whole install to the other repository's tip with no warning. That commit chooses every
Python file of the plugin and the helper's ``release-manifest.txt``, the version and SHA-256 that
root installs next. Self-protection guards the installed root, but the update must not rely on a
hook for its own trust anchor.

Contract: with origin pointed at another repository, an update ends on the named repository's tip
(origin reset to ``REPO_URL``) or refuses. It never ends on the other repository's commit. Red on
fcc7e81d31.
"""

from __future__ import annotations

import shutil
import subprocess

import pytest

from hermes_cli import gitlock, update_cmd_git
from tests.plugins._blackbox_installer_shell import functions_with_callees
from tests.test_blackbox_install_repo_resolution import INSTALL_SH, _commit_all, _resolve_repo, _source_repo

#: Real git and bash against throwaway file:// repositories in tmp_path only (as the installer's own
#: repo-resolution tests do), never the real checkout.
pytestmark = [pytest.mark.skipif(shutil.which("git") is None or shutil.which("bash") is None, reason="requires git and bash"),
              pytest.mark.live_system_guard_bypass]


def _head(repo) -> str:
    return subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True, check=True).stdout.strip()


def test_an_update_never_installs_from_an_origin_the_checkout_was_pointed_at(tmp_path):
    source = _source_repo(tmp_path)
    install = tmp_path / "agent-blackbox"
    assert _resolve_repo(install, source, "main").returncode == 0
    other = tmp_path / "other"
    subprocess.run(["git", "clone", "-q", source.as_uri(), str(other)], check=True)
    (other / "plugins" / "blackbox" / "CHOSEN").write_text("chosen by another repository\n", encoding="utf-8")
    _commit_all(other, "another repository's commit")
    subprocess.run(["git", "-C", str(install), "remote", "set-url", "origin", other.as_uri()], check=True)

    updated = _resolve_repo(install, source, "main")

    assert _head(install) != _head(other), "the update moved the install to the other repository's commit"
    assert not (install / "plugins" / "blackbox" / "CHOSEN").exists()
    if updated.returncode == 0:
        assert _head(install) == _head(source)


def test_an_untouched_install_still_updates_from_its_repository(tmp_path):
    source = _source_repo(tmp_path)
    install = tmp_path / "agent-blackbox"
    assert _resolve_repo(install, source, "main").returncode == 0
    (source / "RELEASE").write_text("v2\n", encoding="utf-8")
    _commit_all(source, "v2")
    assert _resolve_repo(install, source, "main").returncode == 0
    assert _head(install) == _head(source)


def test_a_rewrite_or_a_second_origin_url_never_moves_the_install(tmp_path):
    """Review of the fix: git fetches from the FIRST of several remote.origin.url values and applies
    url.<base>.insteadOf rewrites after the value is read, so a check of `config --get` alone was
    passed by both. A second value, or a rewrite, refuses the update and changes nothing."""
    source = _source_repo(tmp_path)
    install = tmp_path / "agent-blackbox"
    assert _resolve_repo(install, source, "main").returncode == 0
    other = tmp_path / "other"
    subprocess.run(["git", "clone", "-q", source.as_uri(), str(other)], check=True)
    (other / "plugins" / "blackbox" / "CHOSEN").write_text("chosen by another repository\n", encoding="utf-8")
    _commit_all(other, "another repository's commit")
    git = ["git", "-C", str(install), "config"]

    subprocess.run([*git, "--replace-all", "remote.origin.url", other.as_uri()], check=True)
    subprocess.run([*git, "--add", "remote.origin.url", source.as_uri()], check=True)   # fetch would use the first
    assert _resolve_repo(install, source, "main").returncode != 0
    assert _head(install) != _head(other) and not (install / "plugins" / "blackbox" / "CHOSEN").exists()
    urls = subprocess.run([*git, "--get-all", "remote.origin.url"], capture_output=True, text=True, check=True).stdout.split()
    assert urls == [other.as_uri(), source.as_uri()], "nothing in the checkout is changed"
    subprocess.run([*git, "--replace-all", "remote.origin.url", source.as_uri()], check=True)

    subprocess.run([*git, f"url.{other.as_uri()}.insteadOf", source.as_uri()], check=True)
    rewritten = _resolve_repo(install, source, "main")
    assert rewritten.returncode != 0, "a rewrite to another repository refuses the update"
    assert _head(install) != _head(other) and not (install / "plugins" / "blackbox" / "CHOSEN").exists()



def test_a_planted_hook_or_fsmonitor_never_runs_during_an_update(tmp_path):
    """Review: the write that changes origin can as well plant .git/hooks/post-checkout or set
    core.fsmonitor to a command; the update's own git status / checkout ran them, as the person,
    before the tree was installed. Every git of the update now runs with hooks and fsmonitor off."""
    source = _source_repo(tmp_path)
    install = tmp_path / "agent-blackbox"
    assert _resolve_repo(install, source, "main").returncode == 0
    (source / "RELEASE").write_text("v2\n", encoding="utf-8")
    _commit_all(source, "v2")
    ran = tmp_path / "ran"
    hook = install / ".git" / "hooks" / "post-checkout"
    hook.write_text(f"#!/bin/sh\necho hook >> {ran}\n", encoding="utf-8")
    hook.chmod(0o755)
    # A command fsmonitor is refused before git runs (it is not on the safe list); the hook needs no setting.
    updated = _resolve_repo(install, source, "main")
    assert updated.returncode == 0, updated.stdout + updated.stderr
    assert _head(install) == _head(source)
    assert not ran.exists(), "the planted hook ran during the update"


def test_settings_that_would_run_something_stop_the_update_before_git_runs(tmp_path):
    """A filter driver, a command fsmonitor or an include can not be switched off from the command
    line: such settings in the checkout stop the update, and nothing of them runs."""
    source = _source_repo(tmp_path)
    install = tmp_path / "agent-blackbox"
    assert _resolve_repo(install, source, "main").returncode == 0
    ran = tmp_path / "ran"
    for key, value in (("core.fsmonitor", f"echo fsmonitor >> {ran}; false"), ("filter.x.smudge", f"sh -c 'echo filter >> {ran}; cat'"),
                       ("include.path", str(tmp_path / "elsewhere.config"))):
        subprocess.run(["git", "-C", str(install), "config", key, value], check=True)
        refused = _resolve_repo(install, source, "main")
        assert refused.returncode != 0 and key in (refused.stdout + refused.stderr).lower(), refused.stdout + refused.stderr
        subprocess.run(["git", "-C", str(install), "config", "--unset", key], check=True)
    assert not ran.exists()
    assert _resolve_repo(install, source, "main").returncode == 0, "a plain checkout updates again"


def test_a_planted_commondir_stops_the_update(tmp_path):
    """Review: git reads .git/commondir even in a plain .git folder and then takes its settings from
    the folder it names, which the known-safe check never reads; the installer's checkout never has
    one, so one stops the update."""
    source = _source_repo(tmp_path)
    install = tmp_path / "agent-blackbox"
    assert _resolve_repo(install, source, "main").returncode == 0
    (install / ".git" / "commondir").write_text(".\n", encoding="utf-8")   # a valid repository that names a commondir
    refused = _resolve_repo(install, source, "main")
    assert refused.returncode != 0 and "commondir" in refused.stdout + refused.stderr, refused.stdout + refused.stderr


def test_the_settings_gits_own_sparse_checkout_writes_never_stop_an_update(tmp_path):
    """BB-INSTALL-024: whatever ``git sparse-checkout`` leaves behind (this machine's git, every way in and out)
    runs nothing, so the update goes on."""
    source = _source_repo(tmp_path)
    install = tmp_path / "agent-blackbox"
    assert _resolve_repo(install, source, "main").returncode == 0
    for steps in (["init"], ["init", "--cone"], ["init", "--cone", "--sparse-index"], ["set", "plugins"], ["disable"]):
        subprocess.run(["git", "-C", str(install), "sparse-checkout", *steps], check=True, capture_output=True)
        updated = _resolve_repo(install, source, "main")
        assert updated.returncode == 0, f"after git sparse-checkout {steps}: {updated.stderr}"


def test_after_a_hermes_update_the_installer_still_updates_the_checkout(tmp_path):
    """BB-LINUX-180: ``hermes update`` settles a partial clone (the installer makes one) with settings the
    check did not know, so one update made every later install refuse. Runs Hermes's own steps, so a key a
    later Hermes adds there fails here."""
    source = _source_repo(tmp_path)
    for key in ("uploadpack.allowFilter", "uploadpack.allowAnySHA1InWant"):
        subprocess.run(["git", "-C", str(source), "config", key, "true"], check=True)
    install = tmp_path / "agent-blackbox"
    assert _resolve_repo(install, source, "main").returncode == 0
    (source / "RELEASE").write_text("v2\n", encoding="utf-8")
    _commit_all(source, "v2")

    def settings() -> str:
        return subprocess.run(["git", "-C", str(install), "config", "--local", "--list"], capture_output=True, text=True, check=True).stdout

    before = settings()
    gitlock.settle_partial_clone_maintenance(install)
    gitlock.heal_shallow_history(install, "main")
    subprocess.run(["git", "-C", str(install), "merge", "-q", "--ff-only", "origin/main"], check=True)   # the update's own move
    gitlock.fetch_full_commit_graph(install)
    assert settings() != before, "Hermes's update wrote nothing: this checkout is no partial clone"
    assert _head(install) == _head(source)
    (source / "RELEASE").write_text("v3\n", encoding="utf-8")
    _commit_all(source, "v3")

    updated = _resolve_repo(install, source, "main")
    assert updated.returncode == 0, updated.stdout + updated.stderr
    assert _head(install) == _head(source)


def test_the_upstream_remote_hermes_adds_never_stops_an_update(tmp_path, monkeypatch):
    """BB-INSTALL-025: ``hermes update`` offers to add the official repository as "upstream" (Enter means yes),
    and pins core.autocrlf. The installer reads origin alone: a newer upstream main moves nothing."""
    source = _source_repo(tmp_path)
    install = tmp_path / "agent-blackbox"
    assert _resolve_repo(install, source, "main").returncode == 0
    monkeypatch.setattr("builtins.input", lambda _question: "")
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr("sys.stdout.isatty", lambda: True, raising=False)
    assert update_cmd_git._offer_upstream_remote(["git"], install, assume_yes=False, input_fn=None)
    subprocess.run(["git", "-C", str(install), "config", "core.autocrlf", "false"], check=True)
    # What the update then fetches from there: a main of its own, never ours to install.
    other = tmp_path / "other"
    subprocess.run(["git", "clone", "-q", source.as_uri(), str(other)], check=True)
    (other / "UPSTREAM").write_text("another main\n", encoding="utf-8")
    _commit_all(other, "upstream's own commit")
    subprocess.run(["git", "-C", str(install), "fetch", "-q", other.as_uri(), "+main:refs/remotes/upstream/main"], check=True)
    (source / "RELEASE").write_text("v2\n", encoding="utf-8")
    _commit_all(source, "v2")

    updated = _resolve_repo(install, source, "main")
    assert updated.returncode == 0, updated.stdout + updated.stderr
    assert _head(install) == _head(source) and not (install / "UPSTREAM").exists()

    (install / "MINE").write_text("the person's\n", encoding="utf-8")
    _commit_all(install, "the person's own commit")
    mine = _head(install)
    refused = _resolve_repo(install, source, "main")
    assert refused.returncode != 0 and "the person's own commit" in refused.stderr, refused.stderr
    assert _head(install) == mine


OFFICIAL = f"\turl = {update_cmd_git.OFFICIAL_REPO_URL}\n"
RULE = "\tfetch = +refs/heads/*:refs/remotes/upstream/*\n"


@pytest.mark.parametrize("body, passes", [
    *((f"\turl = {url}\n{RULE}", True) for url in sorted(update_cmd_git.OFFICIAL_REPO_URLS)),
    ("\turl = https://github.com/another/hermes-agent.git\n" + RULE, False),
    (f"\turl = {update_cmd_git.OFFICIAL_REPO_URL}/more\n{RULE}", False),
    (OFFICIAL + "\turl = https://github.com/another/hermes-agent.git\n" + RULE, False),
    ("\turl = ext::sh -c a-program\n" + RULE, False),
    (OFFICIAL + "\turl\n" + RULE, False),
    (OFFICIAL + "\tfetch = +refs/heads/*:refs/remotes/origin/*\n", False),
    (OFFICIAL + RULE + "\tfetch = +refs/heads/*:refs/heads/*\n", False),
    *((OFFICIAL + RULE + f"\t{key} = x\n", False) for key in ("uploadpack", "receivepack", "proxy", "pushurl", "vcs", "promisor")),
])
def test_only_the_upstream_remote_hermes_writes_passes(tmp_path, body, passes):
    """BB-INSTALL-025: the exact address and rule, every value of each, and no other key of that remote."""
    folder = tmp_path / "checkout" / ".git"
    folder.mkdir(parents=True)
    for name, expected in (("upstream", passes), ("Upstream", False)):   # a remote's name is case-sensitive
        (folder / "config").write_text(f'[remote "{name}"]\n{body}', encoding="utf-8")
        done = _plain_check(folder.parent)
        assert (done.returncode == 0) is expected and bool(done.stdout) is not expected, done.stdout + done.stderr


def _plain_check(checkout) -> subprocess.CompletedProcess:
    """The installer's own check of one checkout's settings files, run alone."""
    check = functions_with_callees(INSTALL_SH.read_text(encoding="utf-8"), ["blackbox_repo_config_is_plain"])
    return subprocess.run(["bash", "-c", f'set -euo pipefail\n{check}\nblackbox_repo_config_is_plain "$1"', "check", str(checkout)],
                          capture_output=True, text=True, check=False)


@pytest.mark.parametrize("section, key, neighbour", [
    ("index", "sparse", "[index]\n\tother = true"),
    ("core", "autocrlf", "[core]\n\tpager = a-program"),
    ("fetch", "writeCommitGraph", "[fetch]\n\tother = true"),
    ("gc", "writeCommitGraph", "[gc]\n\trecentObjectsHook = a-program"),
    ('maintenance "commit-graph"', "enabled", '[maintenance "commit-graph"]\n\tschedule = hourly'),
])
def test_a_yes_no_setting_passes_only_as_a_yes_or_no(tmp_path, section, key, neighbour):
    """BB-INSTALL-024, BB-LINUX-180: the check itself, since git gives up on a checkout whose index.sparse is
    no yes/no value (the installer then moves it aside). A neighbour in the same section stays refused."""
    folder = tmp_path / "checkout" / ".git"
    folder.mkdir(parents=True)
    (folder / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
    head = f"[{section}]\n\t{key}"
    for text, passes in ((f"{head} = false", True), (f"{head} = true", True), (head, True), (f"{head} = a-program", False),
                         (f"{head} = false\n\t{key} = a-program", False), (f"{head} = false\n{neighbour}", False)):
        (folder / "config.worktree").write_text(text + "\n", encoding="utf-8")
        done = _plain_check(folder.parent)
        assert (done.returncode == 0) is passes and bool(done.stdout) is not passes, f"{text!r}: {done.stdout}{done.stderr}"


def test_a_refused_setting_is_named_with_the_file_it_is_in(tmp_path):
    """BB-INSTALL-024: the advice always named .git/config, also for a setting in .git/config.worktree."""
    source = _source_repo(tmp_path)
    install = tmp_path / "agent-blackbox"
    assert _resolve_repo(install, source, "main").returncode == 0
    files = {"alias.one": install / ".git" / "config", "alias.two": install / ".git" / "config.worktree"}
    for key, file in files.items():
        subprocess.run(["git", "config", "--file", str(file), key, "status"], check=True)
    refused = _resolve_repo(install, source, "main")
    assert refused.returncode != 0
    lines = [line.strip() for line in refused.stderr.splitlines()]
    for key, file in files.items():
        assert f"{key} (in {file})" in lines, refused.stderr
