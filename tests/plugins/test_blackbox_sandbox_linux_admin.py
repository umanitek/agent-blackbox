"""Linux's ``run_as_admin``: one command a sandboxed agent asked to run as an administrator, run through the system's
own ``pkexec`` (polkit's password dialog), once (``kernel/admin_prompt/platform/linux``; DEC-257, 1.9.1 parity).

The broker (``brokered/admin.py``) has parsed the command and asked the person; this is the platform half: what runs,
and only that. Security review of the 1.9.1 everyday sandbox (2026-12-21), each red first:

* C1: a program named through a link is resolved once, checked, and the resolved path is what pkexec runs — a link
  re-pointed while the dialog is up changes nothing; a link into the agent's own files is refused.
* C2 (the Linux half): polkit shortens the command line, so an argument with a run of spaces or a tab is refused.
* C4: what the person approves is what runs — a file or folder the agent can change named as an argument (or as an
  option's value: ``--file=./x``, ``-f./x``) is refused, so are a first word ``NAME=value`` and ``env`` / ``sudo`` /
  ``su`` / ``doas`` / ``login`` / ``pkexec`` as the program.
* C6: the dialog's wait and the command's run are timed apart; a timeout before the command starts closes the dialog
  (nothing ran) only when closing it worked, and after it started says it is still running as administrator —
  never "nothing was run" for a command that ran or runs (LES-142).
* C5: it runs in ``/``, never in a folder polkit picks; a relative word that names something in the asker's folder is
  refused (it would mean a different file in ``/``), and the folder must be one absolute folder in its own spelling.

These use the real root-owned system folders of the machine running them (``/usr/bin``); only pkexec and the run
are stand-ins.
"""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest

from plugins.blackbox.kernel.admin_prompt.platform import linux as admin

TRUE = os.path.realpath("/usr/bin/true")


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """The system's own folders as they are, a fake pkexec, an agent folder, and a recorded run."""
    return stand_in_machine(tmp_path, monkeypatch)


def stand_in_machine(tmp_path, monkeypatch) -> dict:
    """:func:`machine`'s set-up as a plain function, for another runner's tests to share (the fixed root step's)."""
    agent = Path(os.path.realpath(tmp_path)) / "project"
    agent.mkdir()
    monkeypatch.setattr(admin, "SYSTEM_PATH", "/usr/bin:/bin")
    monkeypatch.setattr(admin, "system_pkexec", lambda: "/usr/bin/pkexec")
    ran: list[dict] = []

    def start(argv, **options):
        ran.append({"argv": list(argv), **options})
        return Started(0, "done\n")
    monkeypatch.setattr(admin, "_start", start)
    monkeypatch.setattr(admin, "_comm", lambda pid: "true")
    monkeypatch.setattr(admin, "pkexec_version", lambda pkexec: 124)   # Ubuntu 24.04's polkit: --keep-cwd
    return {"agent": agent, "ran": ran}


class Started:
    """A started pkexec as the runner sees it: its output, its end, and whether stopping it works."""

    def __init__(self, code, output, *, ends=True, kill_error=None):
        import io
        self.pid, self.returncode, self.stdout = 4242, None, io.StringIO(output)
        self._code, self._ends, self._kill_error, self.killed = code, ends, kill_error, False

    def poll(self):
        return self._code if self._ends else None

    def wait(self, timeout=None):
        if self._ends:
            self.returncode = self._code
            return self._code
        raise subprocess.TimeoutExpired("pkexec", timeout)

    def kill(self):
        if self._kill_error:
            raise self._kill_error
        self.killed, self._ends, self._code = True, True, -9


def _refused(result: tuple[int, str], ran: list, words: str) -> None:
    code, output = result
    assert code == admin.REFUSED and words in output and ran == [], (code, output)


def test_the_system_pkexec_runs_the_resolved_system_program_with_its_arguments_only_in_the_root_folder(machine):
    assert admin.run_as_admin(["true", "install", "ripgrep"], "…", str(machine["agent"])) == (0, "done\n")
    [run] = machine["ran"]
    assert run["argv"] == ["/usr/bin/pkexec", "--keep-cwd", TRUE, "install", "ripgrep"]
    assert run["env"] == {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"} and run["cwd"] == "/"
    assert run["stdin"] == subprocess.DEVNULL


def test_a_link_is_resolved_once_and_the_resolved_program_runs_c1(machine):
    """C1: ``~/bin/apt -> /usr/bin/true`` passes as the system's program, and pkexec is handed /usr/bin/true itself, so
    re-pointing the link while the dialog waits changes nothing. A link to the agent's own file is refused."""
    link = machine["agent"] / "apt"
    link.symlink_to(TRUE)
    assert admin.run_as_admin([str(link), "update"], "…")[0] == 0
    assert machine["ran"][0]["argv"][2] == TRUE
    machine["ran"].clear()
    mine = machine["agent"] / "mine"
    mine.write_text("#!/bin/sh\n", encoding="utf-8")
    mine.chmod(0o755)
    link.unlink()
    link.symlink_to(mine)
    _refused(admin.run_as_admin([str(link), "update"], "…"), machine["ran"], "not a program the system installed")


@pytest.mark.parametrize("argv", [["./install.sh"], ["bin/tool", "x"], ["no-such-program"]], ids=["./x", "bin/x", "missing"])
def test_a_relative_or_missing_program_is_never_run(machine, argv):
    _refused(admin.run_as_admin(argv, "…"), machine["ran"], admin.YOURSELF)


@pytest.mark.parametrize("program", ["env", "sudo", "su", "doas", "login", "pkexec", "/usr/bin/env"])
def test_a_program_that_runs_another_or_changes_user_is_never_run_c4(machine, program):
    _refused(admin.run_as_admin([program, "true"], "…"), machine["ran"], "is not run as an administrator")


def test_a_first_word_name_value_is_never_run_c4(machine):
    _refused(admin.run_as_admin(["LD_PRELOAD=/tmp/x.so", "true"], "…"), machine["ran"], "NAME=value")


@pytest.mark.parametrize("form", ["{path}", "--file={path}", "-f{path}", "{folder}"],
                         ids=["the word", "--option=value", "-fvalue", "a folder"])
def test_a_file_or_folder_the_agent_can_change_is_never_handed_to_root_c4(machine, form):
    script = machine["agent"] / "x.sh"
    script.write_text("echo hi\n", encoding="utf-8")
    word = form.format(path=script, folder=machine["agent"])
    _refused(admin.run_as_admin(["true", word], "…"), machine["ran"], "runs a file the agent can change")


def test_a_file_root_holds_may_be_named(machine):
    held = os.path.realpath("/usr/bin/true")
    assert admin.run_as_admin(["true", held, f"--file={held}"], "…")[0] == 0


@pytest.mark.parametrize("word", ["a  b", "a\tb"], ids=["two spaces", "tab"])
def test_an_argument_polkit_would_shorten_or_pad_is_never_run_c2(machine, word):
    _refused(admin.run_as_admin(["true", word], "…"), machine["ran"], "would not show")


@pytest.mark.parametrize("word", ["a\nb", "x\x1b[2Ky", "\u202eexe.txt", "a\x00b"],
                         ids=["newline", "escape", "right-to-left mark", "NUL"])
def test_an_argument_with_a_hidden_or_control_character_is_never_run(machine, word):
    _refused(admin.run_as_admin(["true", word], "…"), machine["ran"], "would not show")


def test_a_relative_word_naming_something_in_the_askers_folder_is_never_run_c5(machine):
    """C5: it runs in /, so ``build`` would be /build, not the agent's ``build``: refused, with ``.`` and ``./x``."""
    (machine["agent"] / "build").mkdir()
    for word in ("build", ".", "./build", "../x"):
        _refused(admin.run_as_admin(["true", word], "…", str(machine["agent"])), machine["ran"], "full path")
    assert admin.run_as_admin(["true", "ripgrep"], "…", str(machine["agent"]))[0] == 0   # no such file there: a name


@pytest.mark.parametrize("folder", ["relative", "/no/such/folder", "{agent}/../project"], ids=["relative", "missing", "not its own spelling"])
def test_the_askers_folder_must_be_one_absolute_folder_in_its_own_spelling_c5(machine, folder):
    _refused(admin.run_as_admin(["true"], "…", folder.format(agent=machine["agent"])), machine["ran"], "working folder")


def test_no_system_pkexec_runs_nothing_and_says_so(machine, monkeypatch):
    monkeypatch.setattr(admin, "system_pkexec", lambda: "")
    _refused(admin.run_as_admin(["true"], "…"), machine["ran"], "pkexec")


def test_only_a_set_user_id_pkexec_root_holds_is_the_systems(tmp_path, monkeypatch):
    plain, setuid = tmp_path / "plain", tmp_path / "setuid"
    for path in (plain, setuid):
        path.write_text("", encoding="utf-8")
    plain.chmod(0o755)
    setuid.chmod(0o755 | stat.S_ISUID)
    monkeypatch.setattr(admin, "held_by_root", lambda path: True)
    monkeypatch.setattr(admin, "PKEXEC_PLACES", (str(tmp_path / "missing"), str(plain), str(setuid)))
    assert admin.system_pkexec() == str(setuid)
    monkeypatch.setattr(admin, "held_by_root", lambda path: False)   # the person's own, set-user-id or not
    assert admin.system_pkexec() == ""


def test_a_session_without_a_password_dialog_is_said_plainly(machine, monkeypatch):
    monkeypatch.setattr(admin, "_start", lambda argv, **options: Started(
        127, "Error executing command as another user: No authentication agent found.\n"))
    code, output = admin.run_as_admin(["true"], "")
    assert code == 127 and "no password dialog" in output and admin.YOURSELF in output


@pytest.mark.skipif(not __import__("sys").platform.startswith("linux"), reason="the kernel loads Linux's runner on Linux")
def test_the_admin_broker_gets_linuxs_runner():
    from plugins.blackbox.shields.files.sandbox.brokered import admin as broker
    assert broker.run_as_admin is admin.run_as_admin


def test_a_dialog_nobody_answers_is_closed_and_never_said_to_have_run_nothing_c6(machine, monkeypatch):
    """CR2 (review): the dialog is closed, but a command approved just before the close may already have started as
    root, so the answer says it may not have run, or may have started just before — never "nothing was run"."""
    dialog = Started(0, "", ends=False)
    monkeypatch.setattr(admin, "_start", lambda argv, **options: dialog)
    monkeypatch.setattr(admin, "_comm", lambda pid: "pkexec")      # still the dialog
    monkeypatch.setattr(admin, "DIALOG_SECONDS", 0)
    code, output = admin.run_as_admin(["true"], "…")
    assert dialog.killed and code == admin.TIMED_OUT and "nothing was run" not in output
    assert "may not have run, or may have started just before" in output


def test_a_dialog_that_can_not_be_closed_never_says_nothing_ran_c6(machine, monkeypatch):
    """The stop fails (the process is root's by then): the person may still answer, so the agent is told to check."""
    dialog = Started(0, "", ends=False, kill_error=PermissionError(1, "Operation not permitted"))
    monkeypatch.setattr(admin, "_start", lambda argv, **options: dialog)
    monkeypatch.setattr(admin, "_comm", lambda pid: "pkexec")
    monkeypatch.setattr(admin, "DIALOG_SECONDS", 0)
    code, output = admin.run_as_admin(["true"], "…")
    assert code == admin.TIMED_OUT and "nothing was run" not in output and "could not be closed" in output


def test_a_command_that_started_and_runs_past_its_time_is_said_to_still_run_and_never_stopped_c6(machine, monkeypatch):
    running = Started(0, "half way\n", ends=False)
    monkeypatch.setattr(admin, "_start", lambda argv, **options: running)
    monkeypatch.setattr(admin, "_comm", lambda pid: "apt")          # the dialog was answered: the program runs
    monkeypatch.setattr(admin, "RUN_SECONDS", 0)
    code, output = admin.run_as_admin(["true"], "…")
    assert code == admin.TIMED_OUT and "still running as administrator" in output and not running.killed
    assert "nothing was run" not in output and "half way" in output


def test_output_is_bounded(machine, monkeypatch):
    monkeypatch.setattr(admin, "_start", lambda argv, **options: Started(0, "x" * (admin.MAX_OUTPUT * 2)))
    assert len(admin.run_as_admin(["true"], "…")[1]) <= admin.MAX_OUTPUT + 200


def test_a_real_child_runs_in_the_root_folder_and_its_output_comes_back(tmp_path, monkeypatch):
    """The real start and output reader, with /usr/bin/env standing in for pkexec (it runs the program it is handed)."""
    monkeypatch.setattr(admin, "SYSTEM_PATH", "/usr/bin:/bin")
    monkeypatch.setattr(admin, "system_pkexec", lambda: "/usr/bin/env")
    monkeypatch.setattr(admin, "_in_root_folder", lambda pkexec: [])   # the stand-in takes no pkexec option
    assert admin.run_as_admin(["pwd"], "…", os.path.realpath(tmp_path)) == (0, "/\n")
    code, output = admin.run_as_admin(["echo", "installed"], "…")
    assert (code, output) == (0, "installed\n")


@pytest.mark.parametrize("form", ["{new}", "--output={new}", "-o{new}", "{deeper}"], ids=["the word", "--option=value", "-ovalue", "a folder not made yet"])
def test_a_path_not_made_yet_in_a_folder_the_agent_can_write_is_never_handed_to_root(machine, form):
    """The agent could create it, or a link at it, before or during the run (``tee``, ``cp``, ``-o`` would then write
    as root through the link): refused like an existing file the agent can change."""
    word = form.format(new=machine["agent"] / "new.txt", deeper=machine["agent"] / "not" / "yet" / "made")
    _refused(admin.run_as_admin(["true", word], "…"), machine["ran"], "runs a file the agent can change")


def test_a_relative_word_naming_a_place_in_root_the_agent_can_write_is_refused(machine):
    """It runs in /, so ``tmp/x`` is /tmp/x, where anyone may plant a link."""
    word = f"tmp/bb-not-made-{os.getpid()}"
    assert not os.path.lexists("/" + word) and not os.path.lexists(machine["agent"] / word)
    _refused(admin.run_as_admin(["true", word], "…", str(machine["agent"])), machine["ran"], "runs a file the agent can change")


def test_a_path_not_made_yet_in_a_root_held_folder_may_be_named(machine):
    assert admin.run_as_admin(["true", "/usr/bin/not-made-yet-by-anyone", "install", "-y"], "…")[0] == 0


@pytest.mark.parametrize("output", ["Error executing command as another user: Not authorized\n\nThis incident has been reported.\n",
                                    "Error executing command as another user: Request dismissed\n"], ids=["not authorized", "dismissed"])
def test_a_dialog_the_person_dismissed_reads_as_cancelled(output):
    """The broker's one-hour cool-down after a cancelled dialog (security review C3) reads this: pkexec's 126 with
    polkit's refusal is the person saying no."""
    assert admin.admin_dialog_cancelled(126, output) is True


@pytest.mark.parametrize(("code", "output"), [
    (0, "done\n"), (1, "E: Unable to locate package x\n"),
    (126, "Blackbox does not run this as an administrator: env is not run as an administrator for an agent; run it yourself."),
    (127, "Error executing command as another user: No authentication agent found.\n"),
    (124, "The password dialog waited 300 seconds and nobody answered: it was closed. The command may not have run, or may have started just before."),
    (126, "pkexec could not be started (Permission denied); nothing was run; run it yourself.")],
    ids=["ran", "failed", "Blackbox refused", "no dialog", "nobody answered", "not started"])
def test_only_the_persons_no_reads_as_cancelled(code, output):
    """A refusal of Blackbox's own, a session with no dialog, or a dialog nobody answered is not the person's no."""
    assert admin.admin_dialog_cancelled(code, output) is False


@pytest.mark.skipif(not __import__("sys").platform.startswith("linux"), reason="the kernel loads Linux's runner on Linux")
def test_the_admin_broker_gets_linuxs_cancel_reading():
    from plugins.blackbox.shields.files.sandbox.brokered import admin as broker
    assert broker.dialog_cancelled is admin.admin_dialog_cancelled



@pytest.mark.parametrize("argv", [["nice", "-n", "5", "sudo", "id"], ["timeout", "5", "env", "x"], ["xargs", "su"],
                                  ["command", "id"], ["eval", "id"]],
                         ids=["nice sudo", "timeout env", "xargs su", "command", "eval"])
def test_a_refused_program_behind_a_pass_through_or_a_builtin_is_never_run_k2(machine, argv):
    """K2: the runner reads the ONE kernel list (``kernel/admin_programs``), which also finds a refused program behind
    nice, timeout, xargs and the like, and the shell builtins that run their words."""
    _refused(admin.run_as_admin(argv, "…"), machine["ran"], "is not run as an administrator")



def test_an_older_pkexec_without_keep_cwd_still_runs_the_command_in_the_root_folder(machine, monkeypatch):
    """The 1.9.1 Linux round: pkexec moves to the target user's home (``sudo pwd`` printed /root on polkit 124 without
    --keep-cwd), while the dialog and Blackbox's question say "in /". polkit 121+ keeps the folder with --keep-cwd; an
    older one (Ubuntu 22.04's 0.105) gets the system's env to change to / first, which its dialog shows."""
    monkeypatch.setattr(admin, "pkexec_version", lambda pkexec: 0)
    assert admin.run_as_admin(["true", "x"], "…")[0] == 0
    assert machine["ran"][0]["argv"] == ["/usr/bin/pkexec", admin.SYSTEM_ENV, "--chdir=/", TRUE, "x"]


@pytest.mark.parametrize(("text", "version"), [("pkexec version 124\n", 124), ("pkexec version 0.105\n", 0), ("", 0), ("garbled", 0)])
def test_the_pkexec_version_is_read_from_its_own_answer(monkeypatch, text, version):
    monkeypatch.setattr(admin, "_version_text", lambda pkexec: text)
    admin.pkexec_version.cache_clear()
    assert admin.pkexec_version("/usr/bin/pkexec") == version


@pytest.mark.parametrize("code", [126, 127], ids=["126", "127 (polkit 124 when the person cancels)"])
def test_polkits_refusal_is_the_persons_no_whichever_code_pkexec_gives(code):
    """Measured on polkit 124: Ctrl-C or Ctrl-D at the password ended pkexec with 127 and polkit's "Not authorized"."""
    assert admin.admin_dialog_cancelled(code, "Error executing command as another user: Not authorizedThis incident has been reported.\n")


@pytest.mark.parametrize("argv", [["nice", "sudo", "id"], ["cp", "/etc/hostname", "{agent}/x"], ["./install.sh"], ["true", "a  b"]],
                         ids=["nice sudo", "a path in the agent's folder", "not the system's program", "padding"])
def test_the_broker_hears_every_refusal_before_anyone_is_asked_k4(machine, argv):
    """K4: the broker runs ``kernel.admin_prompt.admin_refusal`` BEFORE Blackbox's question; on Linux it is this runner's own
    refusal, so the person is never asked about a command the runner would refuse."""
    words = [word.format(agent=machine["agent"]) for word in argv]
    assert admin.admin_refusal(words, "…", str(machine["agent"])) != ""
    assert admin.admin_refusal(["id", "-u"], "…", str(machine["agent"])) == ""


@pytest.mark.skipif(not __import__("sys").platform.startswith("linux"), reason="the kernel loads Linux's runner on Linux")
def test_the_admin_broker_gets_linuxs_refusal_k4():
    from plugins.blackbox.shields.files.sandbox.brokered import admin as broker
    assert broker.platform_refusal is admin.admin_refusal
