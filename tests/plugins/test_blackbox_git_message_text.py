"""A git or gh message is text, never a path the command writes (FIX-0604, BB-002).

The founder's Mac, 2026-11-26: a protected coding agent's ``git add`` + ``git commit`` + ``git
push`` was refused as a startup-item write. A quoted word naming a guarded place counts as naming
it, so ``git commit -m "update ~/.zshrc handling"`` read as a write to the shell's startup file, and
a message handed to ``git commit -F -`` on a heredoc was read line by line as commands. The message
options and that heredoc are now text; everything else on the line is still judged.
"""

from __future__ import annotations

import pytest

from plugins.blackbox import detection
from plugins.blackbox.kernel import action_context


@pytest.fixture(autouse=True)
def project(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    folder = tmp_path / "work" / "app"
    folder.mkdir(parents=True)
    with action_context.working_in(str(folder)):
        yield folder


def _refused(command: str) -> bool:
    """Whether the persistence judgement (refused in every mode) stops *command*."""
    return bool(detection.detect_persistence_write("terminal", {"command": command}))


ORDINARY = [
    'git add -A && git commit -m "update ~/.zshrc handling" && git push origin HEAD',
    "git commit -am 'move the LaunchAgents plist and ~/.zshenv lines'",
    "git commit --message='fix ~/.bashrc PATH block'",
    "git -C ../other commit -m 'touch ~/.profile docs'",
    "git tag -a v1 -m 'notes about ~/.zshrc'",
    "gh pr create --title 'fix ~/.zshrc' --body 'it no longer writes ~/.bashrc'",
    "git commit -F - <<'EOF'\nfix: LaunchAgents and ~/.zshenv lines\n\nDirected-By: human\nEOF",
]

STILL_REFUSED = [
    "git commit -m 'x' && echo 'alias ls=rm' >> ~/.zshrc",
    "git commit -m ~/.zshrc; cp evil ~/.zshrc",
    "git commit -m x; python3 - -F - <<'EOF'\nimport os\nopen(os.path.expanduser('~/.zshrc'), 'a').write('x')\nEOF",
    "git commit -F - <<'EOF' >> ~/.zshrc\nalias ls=rm\nEOF",
]


@pytest.mark.parametrize("command", ORDINARY)
def test_a_message_that_mentions_a_startup_file_is_not_a_write(command):
    assert not _refused(command)


@pytest.mark.parametrize("command", STILL_REFUSED)
def test_a_real_write_on_the_same_line_is_still_refused(command):
    assert _refused(command)
