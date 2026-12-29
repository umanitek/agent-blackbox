"""Linux's ``run_fixed``: Blackbox's OWN fixed root step (the dashboard's Set up installing the system protection
helper) run through the system's ``pkexec`` password dialog (``kernel/admin_prompt/platform/linux``; DEC-355).

Unlike ``run_as_admin`` (a command an AGENT asked for), the command here is Blackbox's own: a ``/bin/sh -c`` script
the setup builds itself. So the agent-word checks are not applied (they would refuse ``/bin/sh``, a program that runs
another); in their place, ``run_fixed`` refuses anything but the system's ``/bin/sh``, held by root, as the program.
Everything else is the agent runner's own: the system's pkexec only, run in ``/`` with a cleared environment and no
input, a dialog nobody answers closed after ``DIALOG_SECONDS``, a session with no polkit agent answering 127 plainly,
and the person's "no" read by ``admin_dialog_cancelled``.

pkexec and the run are stand-ins (the ``machine`` fixture of the agent runner's tests); ``/bin/sh`` is the real one.
"""

from __future__ import annotations

import os

import pytest

from plugins.blackbox.kernel import admin_prompt
from plugins.blackbox.kernel.admin_prompt.platform import linux as admin
from tests.plugins.test_blackbox_sandbox_linux_admin import Started, stand_in_machine


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """The agent runner's stand-ins: the system's folders as they are, a fake pkexec, a recorded run."""
    return stand_in_machine(tmp_path, monkeypatch)

SCRIPT = 'set -eu\ncp "$1" /var/lib/blackbox/staging && /var/lib/blackbox/staging/blackbox-netd install'
FIXED = ["/bin/sh", "-c", SCRIPT, "blackbox-setup", "/home/me/.cache/blackbox/blackbox-netd"]


def test_blackboxs_own_shell_script_runs_through_the_system_pkexec_unchanged(machine):
    """The agent runner would refuse this (``/bin/sh`` runs another program; the script holds a newline): Blackbox's
    own step runs, the system's shell resolved once, every argument as given, in ``/``."""
    code, output = admin.run_fixed(FIXED, "Blackbox: set up the system protection helper")
    assert (code, output) == (0, "done\n")
    [run] = machine["ran"]
    assert run["argv"][0] == "/usr/bin/pkexec"
    assert run["argv"][-4:] == FIXED[1:]
    assert run["argv"][-5] == os.path.realpath("/bin/sh")
    assert run["cwd"] == "/" and run["env"] == {"PATH": admin.SYSTEM_PATH, "LANG": "C.UTF-8"}


@pytest.mark.parametrize("argv", [["/usr/bin/true"], ["sh", "-c", "true"], ["/tmp/sh", "-c", "true"],
                                  ["/bin/bash", "-c", "true"], []],
                         ids=["another program", "a bare name", "a shell elsewhere", "another shell", "nothing"])
def test_anything_but_the_systems_bin_sh_is_never_run(machine, argv):
    code, output = admin.run_fixed(argv, "")
    assert code == admin.REFUSED and machine["ran"] == [], (code, output)


def test_a_bin_sh_root_does_not_hold_is_never_run(machine, monkeypatch):
    monkeypatch.setattr(admin, "program_of", lambda name: "")   # what program_of answers for a shell an agent could change
    code, output = admin.run_fixed(FIXED, "")
    assert code == admin.REFUSED and "/bin/sh" in output and machine["ran"] == []


def test_no_system_pkexec_runs_nothing(machine, monkeypatch):
    monkeypatch.setattr(admin, "system_pkexec", lambda: "")
    code, output = admin.run_fixed(FIXED, "")
    assert code == admin.REFUSED and "nothing was run" in output and machine["ran"] == []


def test_a_dialog_nobody_answers_is_closed_after_its_time(machine, monkeypatch):
    waiting = Started(None, "", ends=False)
    monkeypatch.setattr(admin, "_start", lambda argv, **options: waiting)
    monkeypatch.setattr(admin, "_comm", lambda pid: "pkexec")
    monkeypatch.setattr(admin, "DIALOG_SECONDS", 0)
    code, output = admin.run_fixed(FIXED, "")
    assert code == admin.TIMED_OUT and waiting.killed and "nothing was run" not in output
    assert "may not have run, or may have started just before" in output   # CR2: a root step approved just before may run


def test_a_session_with_no_polkit_agent_answers_unavailable(machine, monkeypatch):
    said = "Error executing command as another user: No authentication agent found.\n"
    monkeypatch.setattr(admin, "_start", lambda argv, **options: Started(127, said))
    code, output = admin.run_fixed(FIXED, "")
    assert code == admin.NO_DIALOG and "no password dialog" in output
    assert not admin.admin_dialog_cancelled(code, output)


def test_the_persons_no_in_the_dialog_reads_as_cancelled(machine, monkeypatch):
    said = "Error executing command as another user: Not authorized\n\nThis incident has been reported.\n"
    monkeypatch.setattr(admin, "_start", lambda argv, **options: Started(126, said))
    assert admin.admin_dialog_cancelled(*admin.run_fixed(FIXED, ""))


@pytest.mark.skipif(not os.uname().sysname == "Linux", reason="the facade hands Linux's runner only on Linux")
def test_the_facade_hands_setup_linuxs_fixed_runner():
    assert admin_prompt.run_fixed is admin.run_fixed


def test_the_output_reader_runs_in_the_callers_profile_scope(machine, monkeypatch, tmp_path):
    """The thread that reads pkexec's output runs under the caller's contextvars, so it sees the profile Hermes is
    serving (the ContextVar HERMES_HOME override), never the default profile (code-health HX012)."""
    import hermes_constants

    seen = []
    collect = admin._collect

    def recording(stream, kept):
        seen.append(hermes_constants.get_hermes_home_override())
        collect(stream, kept)

    monkeypatch.setattr(admin, "_collect", recording)
    token = hermes_constants.set_hermes_home_override(tmp_path / "profile-b")
    try:
        code, output = admin.run_fixed(FIXED, "Blackbox: set up the system protection helper")
    finally:
        hermes_constants.reset_hermes_home_override(token)
    assert (code, output) == (0, "done\n")
    assert seen == [str(tmp_path / "profile-b")]
