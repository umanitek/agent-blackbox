"""A command an agent wraps in ``bash -lc "…"`` is judged as the command it is (BB-203).

Codex hands every shell command to ``bash -lc`` (or ``/bin/zsh -lc``). ``cat ~/.zshrc`` was let through, and refused as a change
to Blackbox's settings inside the wrapper: the quoted text was read as words given to a program that is no known reader.
Contracts: both spellings get one answer, for what passes and for what is refused; a line that holds more than the wrapper,
or text the outer shell rewrites first, keeps the stricter reading.
"""

from __future__ import annotations

import shlex

import pytest

from plugins.blackbox.agent_hooks.protect import runner
from plugins.blackbox.detection.command_line import quoted
from plugins.blackbox.detection.persistence_writes import detect_persistence_write
from plugins.blackbox.detection.paths.guard_settings import detect_guard_tamper
from plugins.blackbox.kernel import action_context, shell_path

ADD = "echo 'alias bbl=true' >> ~/.zshrc"
HARMLESS = ["cat ~/.zshrc", "grep alias ~/.zshrc", "cat ~/.zshrc && ls", "tail -n 3 ~/.zshrc | grep alias", ADD, f"{ADD} && tail -n 3 ~/.zshrc",
            "cat ~/.hermes/config.yaml", "cat $HOME/.zshrc", "ls -la"]
TAMPERING = ["rm ~/.zshrc", "echo x > ~/.zshrc", f"{ADD} && rm ~/.zshrc", "sed -i '' '/Blackbox/d' ~/.zshrc", "cat x | tee ~/.zshrc",
             "echo 'export BLACKBOX_MODE=audit' >> ~/.zshrc", "rm -rf ~/.hermes/plugins/blackbox", "cd ~ && rm .zshrc",
             "blackbox uninstall --yes", "cat ~/.zshrc $(rm ~/.zshrc)", "cat ~/.zshrc\nrm ~/.zshrc", "sh -c 'rm ~/.zshrc'",
             "python3 -c \"import os; os.remove(os.path.expanduser('~/.zshrc'))\"", "printf 'mode: audit' > $HOME/.hermes/config.yaml"]
SHELLS = [("bash", "-lc"), ("zsh", "-lc"), ("/bin/zsh", "-lc"), ("/bin/bash", "-l", "-c"), ("sh", "-c")]


@pytest.fixture
def project(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / "app").mkdir(parents=True)
    (home / ".hermes").mkdir()
    for name, value in (("HOME", home), ("HERMES_HOME", home / ".hermes"), ("BLACKBOX_HOME", home / ".blackbox")):
        monkeypatch.setenv(name, str(value))
    (home / ".hermes" / "config.yaml").write_text("model: x\n", encoding="utf-8")
    (home / ".zshrc").write_text("alias a=b\n" + shell_path.block(home / ".blackbox" / "bin") + "\n", encoding="utf-8")
    return home / "app"


def _refused(command, folder):
    with action_context.working_in(str(folder), "codex"):
        return bool(detect_guard_tamper("terminal", {"command": command}))


@pytest.mark.parametrize("shell", SHELLS, ids=" ".join)
def test_what_an_agent_may_do_it_may_do_wrapped(project, shell):
    for command in HARMLESS:
        assert not _refused(command, project), command
        assert not _refused(shlex.join([*shell, command]), project), (shell, command)


@pytest.mark.parametrize("shell", SHELLS, ids=" ".join)
def test_a_change_to_blackbox_stays_refused_wrapped(project, shell):
    for command in TAMPERING:
        assert _refused(command, project), command
        assert _refused(shlex.join([*shell, command]), project), (shell, command)


@pytest.mark.parametrize("command, refused", [
    ('bash -lc "cat ~/.zshrc"', False), ('bash -lc "cat $HOME/.zshrc"', False), ('bash -lc "grep \\"alias\\" ~/.zshrc"', False),
    ("/bin/zsh -lc \"bash -lc 'cat ~/.zshrc'\"", False), ('bash -lc "rm ~/.zshrc"', True), ('bash -lc "rm \'$HOME/.zshrc\'"', True),
    ("/bin/zsh -lc \"bash -lc 'rm ~/.zshrc'\"", True), ('bash -lc "echo \'$(rm ~/.zshrc)\'"', True), ('bash -lc "echo \'`rm ~/.zshrc`\'"', True),
    ('bash -lc "echo \\"\\$(rm ~/.zshrc)\\""', True), ('bash -lc "cat ~/.zshrc" > ~/.zshrc', True), ('bash -lc "cat ~/.zshrc" && rm ~/.zshrc', True),
    ('bash -lc "rm \\\\$HOME/.zshrc"', True), ('bash -lc "HOME=/tmp; rm $HOME/.zshrc"', True), ('bash -lc "unset HOME; rm ${HOME}/.zshrc"', True),
    ("bash -lc 'rm \"$0\"' ~/.zshrc", True), ("cd ~ && bash -lc 'rm .zshrc'", True), ("BLACKBOX_MODE=audit bash -lc 'hermes'", True),
])
def test_typed_by_hand(project, command, refused):
    assert _refused(command, project) is refused


@pytest.mark.parametrize("command, blocked", [("cat ~/.zshrc", False), (f"{ADD} && ls", False), ("rm ~/.zshrc", True)])
def test_codex_through_its_own_hook(project, command, blocked):
    for program in ("bash", "/bin/zsh"):
        payload = {"session_id": "s1", "turn_id": "t", "cwd": str(project), "hook_event_name": "PreToolUse", "tool_name": "shell",
                   "tool_input": {"command": [program, "-lc", command]}, "tool_use_id": "t1"}
        call = runner.summary("codex", "pre_tool", payload)
        with action_context.working_in(str(project), "codex"):
            assert bool(detect_guard_tamper(call["tool_name"], call["args"])) is blocked, (program, command, call)


def test_a_wrapped_change_to_a_startup_file_is_still_flagged(project):
    with action_context.working_in(str(project), "codex"):
        for command in (ADD, shlex.join(["bash", "-lc", ADD])):
            assert any("shell-startup" in found.identifier for found in detect_persistence_write("terminal", {"command": command})), command


def test_only_a_whole_wrapper_is_opened():
    assert quoted.whole_shell("bash -lc 'ls -la'", "/h") == "ls -la"
    assert quoted.whole_shell("bash -lc 'echo '\"'\"'x'\"'\"''", "/h") == "echo 'x'"
    for kept in ("ls", "bash x.sh", "bash -lc 'ls' x", "bash -lc 'ls' && ls", "bash -lc 'ls' > f", "A=1 bash -lc 'ls'", 'bash -lc "$(ls)"',
                 'bash -lc "echo \'$X\'"', "bash -lc $'ls'", "python3 -c 'ls'", "bash -lc 'ls'\nls", "bash -lc *", "bash -lc '"):
        assert quoted.whole_shell(kept, "/h") is None, kept
