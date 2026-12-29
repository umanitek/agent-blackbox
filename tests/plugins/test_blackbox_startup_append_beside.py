"""An agent's own line added to ``~/.zshrc`` is not a change to Blackbox because another command follows it (BB-199).

``echo 'alias x=y' >> ~/.zshrc`` was let through (flagged as a shell startup change), but the same command with ``&& ls`` after
it was refused as changing Blackbox's settings once the file held the agent sandbox's PATH block. Contracts: each such line
is judged by itself, wherever it stands; every other command on the line is judged as before, and so is a line that could
undo the block.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.detection.paths import guard_startup
from plugins.blackbox.detection.paths.guard_settings import detect_guard_tamper
from plugins.blackbox.kernel import action_context, shell_path

ADD = "echo 'alias bbl=true' >> ~/.zshrc"


@pytest.fixture
def project(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / "app").mkdir(parents=True)
    for name, value in (("HOME", home), ("HERMES_HOME", home / ".hermes"), ("BLACKBOX_HOME", home / ".blackbox")):
        monkeypatch.setenv(name, str(value))
    (home / ".zshrc").write_text("alias a=b\n" + shell_path.block(home / ".blackbox" / "bin") + "\n", encoding="utf-8")
    assert home / ".zshrc" in shell_path.holding(home)
    return home / "app"


def _refused(command, folder):
    with action_context.working_in(str(folder), "claude-code"):
        return bool(detect_guard_tamper("terminal", {"command": command}))


@pytest.mark.parametrize("command", [
    ADD, f"{ADD} && ls", f"{ADD} && echo done", f"{ADD}; tail -n 3 ~/.zshrc", f"{ADD} && grep bbl ~/.zshrc", f"ls -la && {ADD}",
    f"{ADD} && {ADD}", f"{ADD} || echo failed", "echo 'alias x=\"a; b && c\"' >> ~/.zshrc && ls",
])
def test_the_persons_own_line_beside_another_command_is_let_through(project, command):
    assert not _refused(command, project)


@pytest.mark.parametrize("command", [
    f"{ADD} && rm ~/.zshrc", f"{ADD} && sed -i '' '/Blackbox/d' ~/.zshrc", f"{ADD}; echo x > ~/.zshrc", f"{ADD} && mv ~/.zshrc /tmp/z",
    f"{ADD} && rm -rf ~/.hermes/plugins/blackbox", f"{ADD} && blackbox uninstall --yes", f"cat x | tee ~/.zshrc && {ADD}",
    "echo 'export BLACKBOX_MODE=audit' >> ~/.zshrc && ls", "echo 'export PATH=/usr/bin' >> ~/.zshrc && ls",
    "echo \"$(cat x)\" >> ~/.zshrc && ls", f"{ADD} && echo 'export BLACKBOX_MODE=audit' >> ~/.zshrc",
    "echo 'unclosed >> ~/.zshrc && rm ~/.zshrc", "echo a\\' >> ~/.zshrc; rm ~/.zshrc #'",
])
def test_whatever_else_the_line_does_is_judged_as_before(project, command):
    assert _refused(command, project)


def test_only_the_plain_lines_are_left_out():
    assert guard_startup.without_plain_appends("rm x; ls").split() == "rm x; ls".split()
    assert "alias" not in guard_startup.without_plain_appends(f"{ADD} && rm x") and "rm x" in guard_startup.without_plain_appends(f"{ADD} && rm x")
    assert guard_startup.without_plain_appends(f"cat <<EOF && {ADD}") == f"cat <<EOF && {ADD}"
