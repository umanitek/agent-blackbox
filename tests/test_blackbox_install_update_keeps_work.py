"""An update never changes a checkout that holds the person's own work.

Whatever proves a checkout is the installer's, ``resolve_repo`` resets no origin, narrows no checkout and switches
no branch of a checkout with changes that are not committed, commits that are on no remote branch, or an origin
other than the repository the installer names: it stops before any of that and says why. Real git, throwaway
file:// repositories.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from tests.test_blackbox_install_repo_resolution import _commit_all, _releases, _resolve_repo, _source_repo

pytestmark = [pytest.mark.skipif(shutil.which("git") is None or shutil.which("bash") is None, reason="requires git and bash"),
              pytest.mark.live_system_guard_bypass]


def _git(repo: Path, *words: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *words], capture_output=True, text=True, check=True).stdout.strip()


def _look(repo: Path) -> tuple:
    """Everything an update could change: origin, branch, commit, sparse setting, files and their contents."""
    files = {str(p.relative_to(repo)): p.read_bytes() for p in sorted(repo.rglob("*")) if p.is_file() and ".git" not in p.parts}
    sparse = (repo / ".git" / "info" / "sparse-checkout")
    return (_git(repo, "config", "--get-all", "remote.origin.url"), _git(repo, "rev-parse", "--abbrev-ref", "HEAD"),
            _git(repo, "rev-parse", "HEAD"), sparse.read_text(encoding="utf-8") if sparse.exists() else "", files)


@pytest.fixture()
def installed(tmp_path: Path) -> tuple[Path, Path]:
    source = _source_repo(tmp_path)
    install = tmp_path / "agent-blackbox"
    assert _resolve_repo(install, source, "main").returncode == 0
    (source / "RELEASE").write_text("v2\n", encoding="utf-8")
    _commit_all(source, "v2")
    return source, install


def _a_fork_as_origin(source, install):
    _git(install, "remote", "set-url", "origin", "https://github.com/someone/agent-blackbox.git")
    return "origin"


def _a_change_not_committed(source, install):
    (install / "pyproject.toml").write_text("[project]\nname='mine'\n", encoding="utf-8")
    return "not committed"


def _a_commit_on_another_branch(source, install):
    _git(install, "checkout", "-q", "-b", "mine")
    (install / "MINE").write_text("mine\n", encoding="utf-8")
    _commit_all(install, "my work")
    _git(install, "checkout", "-q", "main")
    return "my work"


def _on_its_own_branch_with_a_commit(source, install):
    _git(install, "checkout", "-q", "-b", "feature")
    (install / "MINE").write_text("mine\n", encoding="utf-8")
    _commit_all(install, "my feature")
    return "my feature"


@pytest.mark.parametrize("work", [_a_fork_as_origin, _a_change_not_committed, _a_commit_on_another_branch,
                                  _on_its_own_branch_with_a_commit], ids=lambda case: case.__name__.strip("_"))
def test_an_update_stops_before_it_changes_a_checkout_with_work_of_its_own(installed, work):
    source, install = installed
    said = work(source, install)
    before = _look(install)

    refused = _resolve_repo(install, source, "main")

    assert refused.returncode != 0 and said in refused.stderr, refused.stderr
    assert _look(install) == before, "origin, branch, commit, sparse setting and files as they were"


def test_a_clean_checkout_still_updates_and_moves_branches(installed):
    source, install = installed
    assert _resolve_repo(install, source, "main").returncode == 0 and (install / "RELEASE").exists()


def test_a_depth_one_install_far_behind_still_updates(tmp_path):
    """Real installs are depth-1 clones: the installed commit is no ancestor the update can see, and more
    than 200 commits behind no deeper fetch reaches it. Nothing is the person's, so it updates."""
    source = _source_repo(tmp_path)
    install = tmp_path / "agent-blackbox"
    assert _resolve_repo(install, source, "main").returncode == 0
    assert _git(install, "rev-parse", "--is-shallow-repository") == "true"
    _releases(source, 230)

    updated = _resolve_repo(install, source, "main")

    assert updated.returncode == 0, updated.stderr
    assert (install / "RELEASE").read_text(encoding="utf-8") == "v229\n"


def test_a_commit_made_here_on_a_depth_one_install_far_behind_still_stops_it(tmp_path):
    source = _source_repo(tmp_path)
    install = tmp_path / "agent-blackbox"
    assert _resolve_repo(install, source, "main").returncode == 0
    (install / "MINE").write_text("mine\n", encoding="utf-8")
    _commit_all(install, "my work")
    _releases(source, 230)
    before = _look(install)

    refused = _resolve_repo(install, source, "main")

    assert refused.returncode != 0 and "my work" in refused.stderr and _look(install) == before, refused.stderr


@pytest.mark.parametrize("urls", [[], ["https://github.com/someone/agent-blackbox.git", "https://example.invalid/other.git"]],
                         ids=["no-origin-url", "two-origin-urls"])
def test_the_command_printed_for_another_origin_works_as_it_stands(installed, urls):
    source, install = installed
    _git(install, "config", "--unset-all", "remote.origin.url")
    for url in urls:
        _git(install, "config", "--add", "remote.origin.url", url)
    refused = _resolve_repo(install, source, "main")
    command = next(line.strip() for line in refused.stderr.splitlines() + refused.stdout.splitlines() if line.strip().startswith("git -C"))
    subprocess.run(["bash", "-c", command], check=True, capture_output=True)
    assert _git(install, "config", "--get-all", "remote.origin.url") == source.as_uri()
    assert _resolve_repo(install, source, "main").returncode == 0


def test_a_clean_install_whose_history_was_deepened_once_still_updates_twice(tmp_path):
    """A deeper fetch (KI-417's check, or a full clone) leaves the installed commit and those below it no longer
    shallow boundaries; they were fetched all the same, and are not the person's."""
    source = _source_repo(tmp_path)
    for number in range(8):
        (source / "RELEASE").write_text(f"v{number}\n", encoding="utf-8")
        _commit_all(source, f"release {number}")
    install = tmp_path / "agent-blackbox"
    assert _resolve_repo(install, source, "main").returncode == 0
    _git(install, "fetch", "-q", "--deepen=5", "origin", "main")
    for update in ("first", "second"):
        (source / "RELEASE").write_text(f"{update}\n", encoding="utf-8")
        _commit_all(source, f"the {update} update")
        updated = _resolve_repo(install, source, "main")
        assert updated.returncode == 0, (update, updated.stderr)
        assert (install / "RELEASE").read_text(encoding="utf-8") == f"{update}\n"
