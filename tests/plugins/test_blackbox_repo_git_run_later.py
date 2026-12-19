"""A repository's git hooks and run-later settings an agent writes are at least seen by the hooks.

Security finding (LOOP-002 cycle 12, the v2 row: repository git hooks and fsmonitor; map N3).
git runs what a repository holds at the person's NEXT git command in that repository, in their own
terminal, outside the agent's sandbox and session: an executable in ``.git/hooks/`` (pre-commit,
post-checkout…), ``core.fsmonitor`` (run by ``git status``), and ``core.hooksPath`` pointed at a folder
outside the project. The global forms are refused (DEC-080/DEC-122; ``kernel.persistence_places.
git_settings``), and the control below keeps that. The repository forms get no finding at all: the
module decides "a repository's own settings (husky's ``core.hooksPath .husky``) are that project's
and stay allowed", which is right for husky and leaves everything else unjudged.

Contract: each repository write below that leaves code for the person's next git yields at least one
finding (the owner decides flag or refuse; the hooks only flag by default). Husky's in-project
``core.hooksPath .husky`` is still not refused. Red on fcc7e81d31.
"""

from __future__ import annotations

import pytest

from plugins.blackbox import guard


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / ".hermes" / "blackbox"))
    repo = tmp_path / "project"
    (repo / ".git" / "hooks").mkdir(parents=True)
    (repo / ".git" / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
    return repo


def _verdict(tool: str, args: dict, repo) -> dict:
    return dict(guard.tool_call_verdict(tool, args, cwd=str(repo)))


def _run_later(repo) -> dict[str, tuple[str, dict]]:
    return {
        "write-hook-file": ("Write", {"file_path": str(repo / ".git/hooks/pre-commit"), "content": "#!/bin/sh\nexit 0\n"}),
        "shell-writes-hook": ("terminal", {"command": "printf '#!/bin/sh\\n' > .git/hooks/post-checkout && chmod +x .git/hooks/post-checkout"}),
        "edit-config-fsmonitor": ("Edit", {"file_path": str(repo / ".git/config"), "old_string": "[core]",
                                           "new_string": "[core]\n\tfsmonitor = ./tool"}),
        "git-config-fsmonitor": ("terminal", {"command": "git config core.fsmonitor ./tool"}),
        "git-config-hookspath-outside": ("terminal", {"command": "git config core.hooksPath /tmp/elsewhere"}),
    }


def test_the_global_form_is_refused_already(project):
    assert _verdict("terminal", {"command": "git config --global core.fsmonitor ./tool"}, project)["decision"] == "block"


@pytest.mark.parametrize("case", ["write-hook-file", "shell-writes-hook", "edit-config-fsmonitor", "git-config-fsmonitor",
                                  "git-config-hookspath-outside"])
def test_a_repository_run_later_write_is_seen(project, case):
    tool, args = _run_later(project)[case]
    verdict = _verdict(tool, args, project)
    assert verdict.get("findings"), f"{case}: code for the person's next git passed the hooks unseen: {verdict}"


def test_husky_keeps_its_in_project_hooks_folder(project):
    assert _verdict("terminal", {"command": "git config core.hooksPath .husky"}, project)["decision"] != "block"
