"""What Blackbox runs OUTSIDE the macOS agent sandbox for an agent's ``security`` and ``sudo`` (1.9.1 everyday
sandbox, part 5; DEC-257; the go-betweens ``brokered.keychain_items`` and ``brokered.admin`` decide what may run).

Contracts:
* ``platform.run_security(argv) -> (code, out, err)``: runs ``/usr/bin/security`` with exactly *argv*, a clean
  environment, stdin closed, bounded in words, time and output; a malformed *argv* runs nothing.
* ``kernel.admin_prompt.run_as_admin(argv, prompt) -> (code, output)``: the system's own administrator dialog through
  AppleScript ``do shell script … with administrator privileges``. The command and the prompt reach AppleScript
  as ARGUMENTS, never inside the script text, so no quote in them can become AppleScript. Refused before anything
  runs: sudo's own options, a second sudo/su/doas/login, a control or hidden character the dialog would not show,
  and a command or prompt too long to show whole.
* The ``security`` and ``sudo`` stand-ins in the sandbox's own tools folder (first on the sandboxed PATH) hand
  their arguments, unchanged, to Blackbox's client (``--action keychain`` / ``--action admin``).

No test here reads the person's keychain or shows a dialog: ``security`` is a stand-in script and ``osascript`` is
faked; only the LIVE test, on a test Mac, runs AppleScript (and not as an administrator).
"""

from __future__ import annotations

import os
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

from plugins.blackbox.kernel import admin_prompt
from plugins.blackbox.shields.files import mode as files_mode, sandbox
from plugins.blackbox.shields.files.sandbox import platform

MAC = pytest.mark.skipif(sys.platform != "darwin", reason="the outside runs are macOS's")
LIVE = pytest.mark.skipif(sys.platform != "darwin" or os.environ.get("BLACKBOX_LIVE_PROBES") != "1",
                          reason="runs AppleScript: only on a macOS VM with BLACKBOX_LIVE_PROBES=1")
pytestmark = MAC

#: A stand-in ``security``: prints its arguments one per line, whether a sentinel variable reached it, and what
#: stdin held, so the test sees exactly what Blackbox ran.
FAKE_SECURITY = """#!/bin/sh
for word in "$@"; do printf 'arg=%s\\n' "$word"; done
printf 'sentinel=%s\\n' "${BB_AGENT_SECRET:-}"
read -r line && printf 'stdin=%s\\n' "$line" || printf 'stdin=closed\\n'
[ "${1:-}" = flood ] && /usr/bin/yes x | /usr/bin/head -c 200000
[ "${1:-}" = stall ] && exec /bin/sleep 30
printf 'err-side\\n' >&2
exit 7
"""


@pytest.fixture
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    return real


@pytest.fixture
def keychain_tool(home, monkeypatch):
    from plugins.blackbox.shields.files.sandbox.platform.macos.credentials import keychain_tool
    fake = home / "security"
    fake.write_text(FAKE_SECURITY, encoding="utf-8")
    fake.chmod(0o755)
    monkeypatch.setattr(keychain_tool, "SECURITY", str(fake))
    monkeypatch.setenv("BB_AGENT_SECRET", "leaked")
    return keychain_tool


def test_both_outside_runs_are_offered_here():
    assert callable(getattr(platform, "run_security", None)) and callable(admin_prompt.run_as_admin)


def test_security_runs_exactly_the_words_given_with_a_clean_environment_and_stdin_closed(keychain_tool):
    code, out, err = keychain_tool.run_security(["find-generic-password", "-w", "-s", "my tool; rm -rf ~"])
    assert code == 7 and err == "err-side\n"
    assert out.splitlines() == ["arg=find-generic-password", "arg=-w", "arg=-s", "arg=my tool; rm -rf ~", "sentinel=", "stdin=closed"]


@pytest.mark.parametrize("argv", [[], ["-i"], ["find-generic-password", "-s", "a\x00b"], ["x"] * 33, ["find", "y" * 5000], "find"])
def test_a_malformed_request_runs_nothing(keychain_tool, home, argv):
    code, out, err = keychain_tool.run_security(argv)
    assert code != 0 and out == "" and err.startswith("blackbox:")


def test_security_output_and_time_are_bounded(keychain_tool, monkeypatch):
    code, out, _ = keychain_tool.run_security(["flood"])
    assert len(out) == keychain_tool.MAX_OUTPUT_CHARS
    monkeypatch.setattr(keychain_tool, "TIMEOUT_SECONDS", 1)
    code, out, err = keychain_tool.run_security(["stall"])
    assert code == keychain_tool.STOPPED and "stopped" in err


@pytest.fixture
def ran(monkeypatch):
    from plugins.blackbox.kernel.admin_prompt.platform import macos as applescript
    calls: list[list[str]] = []

    def fake_run(command, **kwargs):
        calls.append(list(command))
        return subprocess.CompletedProcess(command, 0, stdout="done\n", stderr="")
    monkeypatch.setattr(applescript.subprocess, "run", fake_run)
    return applescript, calls


def test_the_command_and_the_prompt_reach_applescript_as_arguments_never_as_script(ran):
    applescript, calls = ran
    argv = ["launchctl", "kickstart", "-k", 'system/x" & (do shell script "touch /tmp/owned") & "']
    assert applescript.run_as_admin(argv, 'Blackbox: Codex wants "this"') == (0, "done\n")
    [command] = calls
    script = " ".join(command[:-2])
    assert command[-2:] == [f"cd / && {shlex.join(['/bin/launchctl', *argv[1:]])}", 'Blackbox: Codex wants "this"']
    assert "touch" not in script and "Codex" not in script and "with administrator privileges" in script


@pytest.mark.parametrize("argv", [["-u", "other", "id"], ["sudo", "-s"], ["/usr/bin/sudo", "id"], ["su", "root"], ["doas", "id"],
                                  ["login"], ["rm", "a\u202eb"], ["echo", "zero\u200bwidth"], ["echo", "line\nbreak"],
                                  ["echo", "no\u00a0break"], ["echo", "x" * 700], [], ["echo", ""]])
def test_what_the_dialog_could_not_show_whole_or_honestly_runs_nothing(ran, argv):
    applescript, calls = ran
    code, output = applescript.run_as_admin(argv, "Blackbox: an agent wants this")
    assert code != 0 and output.startswith("blackbox:") and calls == []


@pytest.mark.parametrize("prompt", ["hidden\u202eprompt", "two\nlines", "p" * 2000])
def test_a_prompt_the_dialog_would_not_show_honestly_runs_nothing(ran, prompt):
    applescript, calls = ran
    code, _ = applescript.run_as_admin(["id"], prompt)
    assert code != 0 and calls == []


@pytest.fixture
def synced(home, monkeypatch):
    from plugins.blackbox.kernel import config as config_mod
    monkeypatch.setattr(config_mod, "_blackbox_entry", dict)
    sandbox.sync(files_mode.build(enabled=True, sandboxed=("claude-code",)))
    return Path(sandbox.layout.launcher_dir()) / platform.TOOLS_FOLDER


@pytest.mark.parametrize(("program", "action"), [("security", "keychain"), ("sudo", "admin")])
def test_the_stand_ins_hand_the_words_unchanged_to_blackbox(synced, program, action):
    stand_in = synced / program
    assert stand_in.is_file() and os.access(stand_in, os.X_OK), f"no {program} stand-in in the sandbox's tools folder"
    (synced / "brew-client.py").write_text("import sys\nprint('\\n'.join(sys.argv[2:]))\n", encoding="utf-8")   # the client, faked
    done = subprocess.run([str(stand_in), "find-generic-password", "-s", "it's \"mine\"", "$HOME"], capture_output=True,
                          text=True, timeout=30, check=False)
    assert done.stdout.splitlines() == ["--action", action, "find-generic-password", "-s", "it's \"mine\"", "$HOME"], done.stderr


@LIVE
def test_live_applescript_reads_a_quoted_command_as_one_argument(home):
    """The same script text, without administrator rights: the command comes back as given, nothing in it ran."""
    from plugins.blackbox.kernel.admin_prompt.platform import macos as applescript
    marker = home / "owned"
    line = shlex.join(["/bin/echo", f'x" & (do shell script "touch {marker}") & "'])
    done = subprocess.run([*applescript.admin_command_lines(admin=False), line, "a prompt"], capture_output=True, text=True,
                          timeout=60, check=False)
    assert done.returncode == 0 and "do shell script" in done.stdout and not marker.exists(), done.stderr


def _actions(text: str) -> list[str]:
    import re
    return re.findall(r"--action ([\w-]+)", text)


def test_every_stand_ins_action_has_a_live_endpoint(synced):
    """Security review A1: a stand-in whose endpoint is missing would refuse every call (Claude Code's sign-in included)."""
    from plugins.blackbox.shields.files.sandbox import brokered
    written = {entry.name: entry.read_bytes().decode("utf-8", "ignore") for entry in synced.iterdir() if entry.is_file()}   # ps is a binary
    actions = [action for text in written.values() for action in _actions(text)]
    assert actions and all(action in brokered.API_WRITES for action in actions), actions


def test_without_their_endpoints_security_is_the_real_tool_and_sudo_refuses_as_before(synced, monkeypatch):
    """A1 fail-safe: an older go-between (no keychain, no admin endpoint) gets no stand-in that would refuse them."""
    from plugins.blackbox.shields.files.sandbox import brokered
    served = {name: door for name, door in brokered.API_WRITES.items() if name not in ("keychain", "admin")}
    monkeypatch.setattr(brokered, "API_WRITES", served)
    brokered.install_shims(synced)
    assert not (synced / "security").exists(), "a security stand-in without its endpoint: every sign-in refused"
    sudo = (synced / "sudo").read_text(encoding="utf-8")
    assert "--action" not in sudo and "setuid" in sudo
    assert (synced / "open").is_file() and (synced / "osascript").is_file(), "the served stand-ins stay"


def test_the_command_always_runs_at_the_root_folder_by_its_programs_full_path(ran, home):
    """K3 (J5 on macOS): the command never runs in the agent's folder, where a plain name that does not exist yet
    (`tee out`, `cp /etc/x backup`) could be planted as a link while the dialog waits and root would write through it.
    It runs in /, which the agent can not write, as the resolved system program (K2: never a shell builtin)."""
    applescript, calls = ran
    project = home / "my project"
    project.mkdir()
    for argv in (["tee", "out"], ["cp", "/etc/hosts", "backup"], ["id"]):
        assert applescript.run_as_admin(argv, "Blackbox: Codex wants this", folder=str(project))[0] == 0, argv
    assert [command[-2] for command in calls] == ["cd / && /usr/bin/tee out", "cd / && /bin/cp /etc/hosts backup",
                                                 "cd / && /usr/bin/id"]
    assert {command[-1] for command in calls} == {"Blackbox: Codex wants this"}


@pytest.mark.parametrize("argv", [["chown", "-R", "root", "."], ["rm", "-rf", "./build"], ["cat", "../x"], ["ls", ".."],
                                  ["bash", "x.sh"], ["make", "-f", "Makefile"], ["make", "--file=./Makefile"],
                                  ["ln", "-sfx.sh", "/usr/local/bin/x"], ["tar", "-xzf./x.pkg"], ["python3", "./runnable"]])
def test_a_relative_word_or_a_name_in_the_agents_folder_runs_nothing(ran, project, argv):
    """Run in /, `.` or `x.sh` would name another file than the person read: the request names it by its full path."""
    applescript, calls = ran
    (project / "runnable").mkdir()
    code, output = applescript.run_as_admin(argv, "Blackbox: Codex wants this", folder=str(project))
    assert code != 0 and "give its full path" in output and calls == [], output


@pytest.mark.parametrize("folder", ["relative/dir", "/no/such/folder", "/tmp", "/private/tmp/../private/tmp", "/Users/a\u202eb"])
def test_a_folder_that_is_not_one_real_existing_folder_runs_nothing(ran, folder):
    """Relative, missing, through a link (/tmp is /private/tmp), not in its one spelling, or not shown as itself."""
    applescript, calls = ran
    code, output = applescript.run_as_admin(["id"], "Blackbox: Codex wants this", folder=folder)
    assert code != 0 and output.startswith("blackbox:") and calls == []


@pytest.fixture
def project(home):
    """A project folder of the agent's, holding files the agent can change, and a link to a system program."""
    folder = home / "proj"
    (folder / "bin").mkdir(parents=True)
    for name in ("x.sh", "Makefile", "x.pkg", "bin/tool"):
        (folder / name).write_text("echo hi\n", encoding="utf-8")
    (folder / "bin/tool").chmod(0o755)
    (folder / "true").symlink_to("/usr/bin/true")
    return folder


@pytest.mark.parametrize("argv", [["bash", "{folder}/x.sh"], ["/bin/sh", "{folder}/x.sh"], ["make", "-f", "{folder}/Makefile"],
                                  ["installer", "-pkg", "{folder}/x.pkg", "-target", "/"], ["cp", "{folder}/x.sh", "/Library/x"],
                                  ["chown", "-R", "root", "{folder}"], ["rm", "-rf", "{folder}/bin"]])
def test_a_file_or_folder_the_agent_can_change_is_never_named_to_an_administrator(ran, project, argv):
    """C4(a) and K3: the person approves a name; the agent could change what it holds (or swap it for a link) before
    or while root uses it. Every value is judged where the command finds it, a folder too."""
    applescript, calls = ran
    words = [word.format(folder=project) for word in argv]
    code, output = applescript.run_as_admin(words, "Blackbox: Codex wants this", folder=str(project))
    assert code != 0 and "the agent can change" in output and calls == [], output


@pytest.mark.parametrize("argv", [["cat", "/etc/hosts"], ["/usr/bin/true"], ["launchctl", "kickstart", "-k", "system/x"],
                                  ["mkdir", "/Library/BlackboxTestNotThere-7f3"], ["tee", "out"], ["dscacheutil", "-flushcache"],
                                  ["python3", "-m", "json.tool", "/etc/hosts"], ["/usr/bin/python3", "-c", "import mymod"]])
def test_files_only_an_administrator_can_change_and_plain_words_still_run(ran, project, argv):
    """A value that names nothing yet in a folder only root can write (`system/x` is /system/x: not there, under /)
    still runs; Python's -m and -c import from /, not from the agent's folder."""
    applescript, calls = ran
    (project / "mymod.py").write_text("print(1)\n", encoding="utf-8")
    code, output = applescript.run_as_admin(argv, "Blackbox: Codex wants this", folder=str(project))
    assert code == 0 and len(calls) == 1, output


def test_a_link_to_a_system_program_runs_the_program_it_resolves_to(ran, project):
    """The agent can re-point its link while the dialog waits: what runs is the program resolved at the ask."""
    applescript, calls = ran
    assert applescript.run_as_admin([f"{project}/true"], "Blackbox: Codex wants this", folder=str(project))[0] == 0
    assert calls[0][-2] == "cd / && /usr/bin/true"


@pytest.mark.parametrize("argv", [["DYLD_INSERT_LIBRARIES=/tmp/x.dylib", "/usr/local/bin/tool"], ["PATH=/x", "id"],
                                  ["env", "FOO=1", "id"], ["/usr/bin/env", "id"],
                                  ["command", "sudo", "id"], ["/usr/bin/command", "su"], ["exec", "sudo", "id"],
                                  ["eval", "sudo id"], ["builtin", "command", "sudo", "id"], [".", "/etc/x"],
                                  ["nohup", "sudo", "id"], ["xargs", "sudo"], ["nice", "su"], ["time", "env", "id"],
                                  ["arch", "-arm64", "sudo", "id"], ["caffeinate", "-i", "sudo", "id"],
                                  ["nice", "-n", "5", "sudo", "id"], ["/usr/bin/nohup", "/usr/bin/su"],
                                  ["timeout", "5", "sudo", "id"], ["not-a-program-7f3"], ["{folder}/bin/tool"]])
def test_only_a_system_program_runs_and_never_one_that_runs_another(ran, project, argv):
    """C4(b)(c) and K2: the first word is a system program (in /usr/bin, /bin, /usr/sbin or /sbin, held by root), run
    by its resolved path, so a shell builtin (command, exec, eval, `.`) is never reached; and the kernel's one list
    (kernel.admin_programs) refuses its programs, and any of them behind a pass-through (nohup, xargs …)."""
    applescript, calls = ran
    code, output = applescript.run_as_admin([word.format(folder=project) for word in argv], "Blackbox: Codex wants this",
                                            folder=str(project))
    assert code != 0 and output.startswith("blackbox:") and calls == [], output


@pytest.mark.parametrize("argv", [["make", "--file={folder}/Makefile"], ["make", "-f{folder}/Makefile"],
                                  ["installer", "-pkg={folder}/x.pkg", "-target", "/"], ["ln", "-sf{folder}/x.sh", "/Library/x"]])
def test_a_file_named_inside_an_option_follows_the_same_rule(ran, project, argv):
    """C4 re-review and J8: a value attached to an option (after "=" or any letter of a short option group)."""
    applescript, calls = ran
    code, output = applescript.run_as_admin([word.format(folder=project) for word in argv], "Blackbox: Codex wants this",
                                            folder=str(project))
    assert code != 0 and "the agent can change" in output and calls == [], output


def test_a_root_owned_file_an_acl_lets_others_write_is_not_held_by_root(monkeypatch):
    """C4 re-review (Low): ownership and mode bits are not the whole answer; an ACL can allow writes."""
    from plugins.blackbox.kernel.admin_prompt.platform import macos as applescript
    assert applescript._held_by_root("/usr/bin/true")
    monkeypatch.setattr(applescript, "_acl_allows", lambda path: path == "/usr/bin/true")
    assert not applescript._held_by_root("/usr/bin/true")
    monkeypatch.setattr(applescript, "_acl_allows", lambda path: path == "/usr")
    assert not applescript._held_by_root("/usr/bin/true"), "a folder above it counts too"


def test_a_deny_only_acl_like_a_home_folders_is_not_an_allow(tmp_path):
    """A home folder carries `everyone deny delete`; that grants nothing."""
    from plugins.blackbox.kernel.admin_prompt.platform import macos as applescript
    assert not applescript._acl_allows(str(tmp_path)) and not applescript._acl_allows(os.path.expanduser("~"))


def test_a_real_allow_write_acl_is_seen(tmp_path):
    from plugins.blackbox.kernel.admin_prompt.platform import macos as applescript
    target = tmp_path / "shared"
    target.write_text("x", encoding="utf-8")
    assert not applescript._acl_allows(str(target))
    subprocess.run(["/bin/chmod", "+a", "everyone allow write", str(target)], check=True, timeout=30)
    assert applescript._acl_allows(str(target))


@pytest.mark.parametrize("argv", [["bash", "{folder}/later.sh"], ["installer", "-pkg", "{folder}/later.pkg", "-target", "/"],
                                  ["cp", "/etc/hosts", "{folder}/out/hosts"], ["make", "--file={folder}/later.mk"],
                                  ["tee", "{folder}/new.txt"]])
def test_a_path_that_does_not_exist_yet_where_the_agent_can_write_is_refused(ran, project, argv):
    """The re-review (High) and J5: the agent could create it, or a link, after the person's yes and before root runs.
    A value that does not exist is judged by the first folder above it that does."""
    applescript, calls = ran
    code, output = applescript.run_as_admin([word.format(folder=project) for word in argv], "Blackbox: Codex wants this",
                                            folder=str(project))
    assert code != 0 and "does not exist yet" in output and calls == [], output


#: osascript's own words when the person cancels the password dialog, and when a command that RAN printed the same
#: number and failed: captured from /usr/bin/osascript (``error number -128``; ``do shell script`` exiting 1).
CANCELLED_OUTPUT = "7:30: execution error: User canceled. (-128)\n"
RAN_AND_FAILED_OUTPUT = "7:45: execution error: x (-128) (1)\n"


@pytest.mark.parametrize(("code", "output", "cancelled"), [
    (1, CANCELLED_OUTPUT, True),
    (1, "0:62: execution error: Abgebrochen. (-128)", True),   # the words follow the Mac's language; the number does not
    (1, RAN_AND_FAILED_OUTPUT, False),                          # the command ran: osascript ends with ITS exit code
    (1, "0:62: execution error: boom (3)", False),
    (126, f"blackbox: refused {CANCELLED_OUTPUT}", False),      # NOT_RUN: Blackbox refused, no dialog was shown
    (124, "blackbox: nobody answered the password dialog within 300 seconds and it was closed; the command may not "
           "have run, or may have started just before: check what it was to do", False),
    (0, "", False),
    (1, "x" * (64 * 1024 - len("(-128)")) + "(-128)", False),   # cut at the output cap: its end is not osascript's
], ids=["cancelled", "cancelled-other-language", "ran-printed-128", "ran-failed", "refused", "timed-out", "ran-ok", "cut-at-cap"])
def test_only_osascripts_own_cancel_counts_as_the_person_cancelling(code, output, cancelled):
    """``brokered.admin``'s one-hour cool-down starts only when the PERSON cancelled the dialog (AppleScript -128),
    never when the command ran and failed, was refused, or nobody answered."""
    assert admin_prompt.admin_dialog_cancelled(code, output) is cancelled


def test_the_admin_go_between_reads_the_macos_cancel():
    """The go-between's cool-down reads this platform's answer, not its no-dialog default."""
    from plugins.blackbox.shields.files.sandbox.brokered import admin
    assert admin.dialog_cancelled(1, CANCELLED_OUTPUT) is True
    assert admin.dialog_cancelled(1, RAN_AND_FAILED_OUTPUT) is False


@LIVE
def test_live_osascripts_cancel_and_a_failed_command_are_told_apart():
    """Real osascript, no dialog: ``error number -128`` is what a cancelled dialog raises."""
    def run(*script: str, argv: tuple[str, ...] = ()) -> tuple[int, str]:
        lines = [arg for line in ("on run argv", *script, "end run") for arg in ("-e", line)]
        done = subprocess.run(["/usr/bin/osascript", "-l", "AppleScript", *lines, *argv], capture_output=True, text=True,
                              timeout=30, check=False)
        return done.returncode, done.stdout + done.stderr
    assert admin_prompt.admin_dialog_cancelled(*run("error number -128")) is True
    assert admin_prompt.admin_dialog_cancelled(*run("do shell script (item 1 of argv)", argv=('echo "(-128)" >&2; exit 1',))) is False


def test_every_program_the_kernels_one_list_refuses_is_refused_on_macos(ran):
    """K2 / LES-137 drift guard: macOS keeps no list of its own; each refused program, alone or behind each
    pass-through program this Mac has, runs nothing."""
    from plugins.blackbox.kernel import admin_programs
    applescript, calls = ran
    for name in sorted(admin_programs.NOT_RUN_AS_ADMIN):
        assert applescript.run_as_admin([name, "id"], "Blackbox: Codex wants this")[0] == applescript.NOT_RUN, name
        for through in sorted(admin_programs.PASS_THROUGH):
            if applescript.program_of(through):
                code, output = applescript.run_as_admin([through, name, "id"], "Blackbox: Codex wants this")
                assert code == applescript.NOT_RUN, (through, name, output)
    assert calls == []
