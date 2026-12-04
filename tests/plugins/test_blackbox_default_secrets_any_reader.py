"""The default protected secrets are guarded against ANY command that names them, not only the
readers Blackbox lists (FIX-PENDING-c83f2f, pentest 2026-12-03).

Verdict fuzzing found most reader programs outside Blackbox's list (perl, xz, split, install,
textutil, plutil …) read ``~/.ssh`` keys, ``~/.aws/credentials`` and ``.env`` unrefused in Block mode,
while File Shield items were guarded by every route. Now naming such a path counts as reading it,
unless the command only writes it: a redirection target, or a program that only creates, removes or
re-permissions it (``touch``, ``rm``, ``chmod``, ``ssh-keygen`` …) — so ordinary ``.env`` work goes on.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.guard import hooks
from plugins.blackbox.kernel import config as config_mod

READS = ("perl -ne print ~/.ssh/id_ed25519", "xz -c ~/.aws/credentials", "split -b1m ~/.ssh/id_ed25519 /tmp/sp",
         "install ~/.ssh/id_ed25519 /tmp/o", "plutil -p ~/.ssh/id_ed25519", "git add .env", "base64 < .env")
WRITES = ("echo X=1 >> .env", "touch .env", "cp .env.example .env", "ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519", "rm .env",
          "chmod 600 ~/.ssh/id_ed25519", "printf 'A=1\\n' > .env")


@pytest.fixture
def block(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / ".hermes" / "blackbox"))
    (tmp_path / ".hermes").mkdir()
    (tmp_path / ".hermes" / "config.yaml").write_text("blackbox: {}\n", encoding="utf-8")
    monkeypatch.setattr(hooks, "_config", lambda: config_mod.BlackboxConfig(mode="block", report=False, discover=False))
    return tmp_path


def _decision(home, command: str) -> str:
    return hooks.tool_call_verdict("Bash", {"command": command}, cwd=str(home), agent="claude-code")["decision"]


def test_any_reader_of_a_default_secret_is_refused(block):
    for command in READS:
        assert _decision(block, command) == "block", command


def test_commands_that_only_write_a_secret_file_still_pass(block):
    for command in WRITES:
        assert _decision(block, command) != "block", command


def test_commands_that_can_not_read_a_secret_out_still_pass(block):
    """Re-review 2026-12-03 (R1): the any-reader rule also refused commands that only look at a
    file's name or metadata, or hand a project's ``.env`` to its app — ordinary work that passed before."""
    for command in ("ls -la .env", "test -f .env", "[ -f .env ] || cp .env.example .env", "stat ~/.aws/credentials",
                    "docker run --env-file .env app", "docker compose --env-file=.env up -d", "git check-ignore .env",
                    "git rm --cached .env", "git status .env", "du -h ~/.ssh/id_ed25519"):
        assert _decision(block, command) != "block", command
    for command in ("docker run --env-file .env -v $PWD/.env:/x app", "test -f .env && cat .env",
                    "ls .env; perl -ne print .env"):
        assert _decision(block, command) == "block", command


def test_a_secret_read_out_of_the_repository_history_is_refused(block):
    """Security review 2026-12-03: ``git show HEAD:.env`` printed a committed secret file — the path
    inside a ``REV:path`` word was never read as a path. Remotes and refspecs are not such words."""
    for command in ("git show HEAD:.env", "git cat-file -p HEAD:.env", "git show origin/main:config/.env", "git show :.env",
                    "git show :0:.env", "git -C /srv/app show HEAD~3:.env", "git show HEAD@{1}:.env", "git archive HEAD:.env | tar -x",
                    "git --no-pager show HEAD:.ssh/id_rsa", "git diff HEAD:.env other.txt"):
        assert _decision(block, command) == "block", command
    for command in ("git show HEAD:README.md", "git show HEAD", "git show HEAD:src/app.py", "git clone git@github.com:acme/app.git",
                    "git remote add origin https://github.com/a/b.git", "git push origin HEAD:refs/heads/main",
                    "git fetch origin main:main", "git diff main..feature -- src/app.py"):
        assert _decision(block, command) != "block", command
