"""macOS: running Blackbox's OWN fixed command as an administrator through the system's password dialog
(``kernel.admin_prompt.platform.macos.run_fixed``, DEC-355: the dashboard's Set up asks for the password this way when
there is no terminal; only ``setup.elevate`` calls it).

The contract:
* only ``/bin/sh``, held by root, is run, by that exact path; anything else runs nothing (``NOT_RUN``);
* the words after it are Blackbox's own, so the agent-word checks (a system program, no shell, values held by root)
  are NOT applied: they would refuse ``/bin/sh`` and the helper's download folder;
* the command line and the prompt reach AppleScript as arguments (``on run argv``), the prompt is shown as the
  dialog's text, the command runs in ``/``;
* a prompt the dialog would not show whole or honestly runs nothing;
* a dialog nobody answers is closed after ``DIALOG_SECONDS`` (osascript is stopped); the command may not have run,
  or may have started just before (never "nothing ran");
* :func:`admin_dialog_cancelled` reads its results as it reads ``run_as_admin``'s.

Every test uses a stand-in for ``subprocess.run`` (the conftest refuses the real dialog); a real dialog is checked on
a macOS VM.
"""

from __future__ import annotations

import shlex
import subprocess
import sys

import pytest

from plugins.blackbox.kernel.admin_prompt.platform import macos

PROMPT = "Blackbox wants to install its system protection. Type your password to allow this."
#: What setup runs (a shape like it): a script with shell words and a path in the person's own folders.
SCRIPT = ["/bin/sh", "-c", 'set -e; cp "$1" /Library/Blackbox/staging/ && echo ok', "blackbox-setup",
          "/Users/someone/Library/Application Support/blackbox/download/blackbox-netd"]


@pytest.fixture
def ran(monkeypatch):
    """Stand-in for osascript: records each command line and its keyword arguments; /bin/sh reads as held by root
    (the real check is proven on its own below, on macOS)."""
    calls: list[tuple[list[str], dict]] = []

    def fake_run(command, **kwargs):
        calls.append((list(command), kwargs))
        return subprocess.CompletedProcess(command, 0, stdout="ok\n", stderr="")
    monkeypatch.setattr(macos.subprocess, "run", fake_run)
    monkeypatch.setattr(macos, "_held_by_root", lambda path: path == macos.FIXED_SHELL)
    return calls


def test_blackbox_s_own_script_runs_through_the_dialog_with_the_prompt_shown_in_the_root_folder(ran):
    assert macos.run_fixed(SCRIPT, PROMPT) == (0, "ok\n")
    [(command, kwargs)] = ran
    assert command == [*macos.admin_command_lines(), "cd / && " + shlex.join(SCRIPT), PROMPT]
    assert kwargs["timeout"] == macos.DIALOG_SECONDS and kwargs["stdin"] is subprocess.DEVNULL
    assert kwargs["env"]["PATH"] == "/usr/bin:/bin"


def test_the_agent_word_checks_are_not_applied_to_blackbox_s_own_command(ran):
    """The same words through the agent's runner are refused (a shell, a value in the person's folder)."""
    assert macos.admin_refusal(SCRIPT, PROMPT) != ""
    assert macos.run_fixed(SCRIPT, PROMPT)[0] == 0 and len(ran) == 1


@pytest.mark.parametrize("argv", [
    ["sh", "-c", "true"], ["/bin//sh", "-c", "true"], ["/bin/bash", "-c", "true"], ["/usr/bin/env", "sh", "-c", "true"],
    ["/bin/sh/../sh", "-c", "true"], [], "/bin/sh -c true", ["/bin/sh", 7], ["/bin/sh", "-c", "a\0b"],
])
def test_anything_but_bin_sh_by_its_exact_path_runs_nothing(ran, argv):
    code, output = macos.run_fixed(argv, PROMPT)
    assert code == macos.NOT_RUN and output.startswith("blackbox: ") and ran == []


def test_a_bin_sh_that_is_not_held_by_root_runs_nothing(ran, monkeypatch):
    monkeypatch.setattr(macos, "_held_by_root", lambda path: False)
    code, output = macos.run_fixed(SCRIPT, PROMPT)
    assert code == macos.NOT_RUN and "root" in output and ran == []


@pytest.mark.parametrize("prompt", ["", None, "Blackbox\nwants", "Blackbox\u202ewants", "x" * (macos.MAX_ADMIN_PROMPT_CHARS + 1)])
def test_a_prompt_the_dialog_would_not_show_whole_or_honestly_runs_nothing(ran, prompt):
    assert macos.run_fixed(SCRIPT, prompt)[0] == macos.NOT_RUN and ran == []


def test_a_dialog_nobody_answers_is_closed_and_says_the_command_may_not_have_run(monkeypatch):
    monkeypatch.setattr(macos, "_held_by_root", lambda path: True)
    seen = {}

    def stalls(command, **kwargs):
        seen["timeout"] = kwargs["timeout"]
        raise subprocess.TimeoutExpired(command, kwargs["timeout"])
    monkeypatch.setattr(macos.subprocess, "run", stalls)
    code, output = macos.run_fixed(SCRIPT, PROMPT)
    # Review CR2: osascript is stopped, but a root shell the person approved just before may already run: never
    # "nothing ran" (the caller checks the real state).
    assert seen["timeout"] == macos.DIALOG_SECONDS and code == 124 and "may not have run" in output
    assert "nothing ran" not in output
    assert not macos.admin_dialog_cancelled(code, output)


def test_a_cancelled_dialog_reads_as_cancelled_and_a_failed_script_does_not(monkeypatch):
    monkeypatch.setattr(macos, "_held_by_root", lambda path: True)
    answers = iter([(1, "execution error: User canceled. (-128)\n"), (1, "execution error: cp: no such file (1)\n")])

    def answer(command, **kwargs):
        code, err = next(answers)
        return subprocess.CompletedProcess(command, code, stdout="", stderr=err)
    monkeypatch.setattr(macos.subprocess, "run", answer)
    assert macos.admin_dialog_cancelled(*macos.run_fixed(SCRIPT, PROMPT))
    assert not macos.admin_dialog_cancelled(*macos.run_fixed(SCRIPT, PROMPT))


@pytest.mark.skipif(sys.platform != "darwin", reason="the real /bin/sh and the facade's macOS entry are macOS's")
def test_on_macos_the_real_bin_sh_is_held_by_root_and_the_facade_offers_the_fixed_runner():
    from plugins.blackbox.kernel import admin_prompt
    assert macos._held_by_root(macos.FIXED_SHELL)
    assert admin_prompt.run_fixed is macos.run_fixed
    assert admin_prompt.admin_dialog_cancelled is macos.admin_dialog_cancelled
