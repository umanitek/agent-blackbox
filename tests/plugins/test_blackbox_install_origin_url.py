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

from tests.test_blackbox_install_repo_resolution import _commit_all, _resolve_repo, _source_repo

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
