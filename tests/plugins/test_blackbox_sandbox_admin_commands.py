"""The ``sudo`` go-between: one command an agent wants to run as an administrator, asked in the system's own password
dialog with the exact command shown, run once outside the sandbox, nothing cached (DEC-257, part 4 of the 1.9.1
everyday sandbox; brokered/admin.py).

* ``admin-commands`` blocked: refused, nothing shown; asked (the default): the system dialog shows the WHOLE command,
  and the person's password is the only allow — Blackbox never answers it, so there is no "allow for good";
* each request is its own dialog and its own run (no password or grant is kept between two);
* only ``sudo <command>`` is served: sudo's own options (another user, a shell, the environment), control or hidden
  characters, and a command too long to show whole are refused before anything is shown;
* a machine whose platform cannot run a command as an administrator yet answers so, explicitly (LES-160);
* the audit row names the program and the exit code, never the command line.
"""

from __future__ import annotations

import dataclasses

import pytest

from plugins.blackbox import audit
from plugins.blackbox.kernel import config as config_mod
from plugins.blackbox.shields.files import api
from plugins.blackbox.shields.files.sandbox import permissions, platform
from plugins.blackbox.shields.files.sandbox.brokered import admin
from plugins.blackbox.shields.files.sandbox.packages import jobs
from plugins.blackbox.shields.files.sandbox.permissions import BY_ID, answers, grants, requests
from plugins.blackbox.shields.shield_api import InstanceRef, Peer, ShieldApiError, ShieldContext

CLAUDE_PID = 4242
OWNERS = {CLAUDE_PID: InstanceRef("claude-code", "claude-code:s1")}


@pytest.fixture(autouse=True)
def entry(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    state: dict = {"shields": {"file-shield": {"enabled": True, "protected": [], "sandboxed": ["claude-code"]}}}
    monkeypatch.setattr(config_mod, "_blackbox_entry", lambda: state)
    offered = dataclasses.replace(BY_ID[admin.PERMISSION], controllable=True, note="")
    monkeypatch.setitem(BY_ID, admin.PERMISSION, offered)
    monkeypatch.setattr(platform, "connection_pid", lambda seen: CLAUDE_PID)
    requests.reset()
    grants.reset()
    admin.reset()
    yield state
    requests.reset()
    grants.reset()
    admin.reset()


@pytest.fixture
def shown(monkeypatch):
    calls: list[tuple[list[str], str]] = []

    def run_as_admin(argv, prompt, folder=""):
        calls.append((list(argv), prompt, folder))
        return 0, "done"
    monkeypatch.setattr(admin, "run_as_admin", run_as_admin)
    # The platform's own checks (K4) judge the machine's real programs (launchctl is a Mac's; Linux refuses a program it
    # does not have): these tests are the broker's, so the platform stand-in refuses nothing; the order of a real
    # refusal before the question has its own test (test_the_platforms_own_refusal_comes_before_anyone_is_asked).
    monkeypatch.setattr(admin, "platform_refusal", lambda argv, prompt, folder: "")
    return calls


def _context(launched="/"):
    """The asking agent as the dashboard sees it: Claude Code, started in *launched* (security review B2)."""
    return ShieldContext(network_indicators=lambda: None, ask_assistant=lambda message: None, owner_of_pid=OWNERS.get,
                         launch_folder_of_pid=lambda pid, agent: launched, peer=Peer("127.0.0.1", 50001, 9700))


def _post(argv, launched="/"):
    return api.API.writes["admin"](_context(launched), {"argv": argv, "cwd": launched})


def _ask(argv, launched="/"):
    """C2: the first post is asked (423, Blackbox's own question naming the agent); the person allows it once; the
    second post runs it (the system's password dialog is the second factor)."""
    try:
        return _post(argv, launched)
    except ShieldApiError as waiting:
        if waiting.status != 423:
            raise
    [request] = [each for each in requests.pending() if each.permission == admin.PERMISSION]
    answers.answer({"id": request.id, "choice": "once"}, act=lambda _request: None)
    return _post(argv, launched)


def _finished(answer):
    from tests.waiting import wait_until
    wait_until(lambda: jobs.get(answer["job"]).since(0)[2], timeout=5)
    return jobs.get(answer["job"]).since(0)


def test_the_admin_permission_is_asked_by_default_and_never_allowed_for_good():
    permission = BY_ID[admin.PERMISSION]
    assert permission.default is permissions.Mode.ASK and permissions.Mode.ALLOW not in permission.modes


def test_the_system_dialog_shows_the_whole_command_and_the_password_is_the_only_allow(shown):
    answer = _finished(_ask(["launchctl", "kickstart", "-k", "system/com.example.svc"]))
    assert answer[3] == 0
    [(argv, prompt, _folder)] = shown
    assert argv == ["launchctl", "kickstart", "-k", "system/com.example.svc"]
    assert "launchctl kickstart -k system/com.example.svc" in prompt and "Claude Code" in prompt


def test_each_request_is_its_own_dialog_and_its_own_run(shown):
    _finished(_ask(["true"]))
    _finished(_ask(["true"]))
    assert len(shown) == 2


def test_a_blocked_admin_permission_refuses_and_shows_nothing(entry, shown):
    entry["agent_sandbox"] = {"permissions": [{"permission": admin.PERMISSION, "mode": "block"}]}
    with pytest.raises(ShieldApiError) as refused:
        _ask(["true"])
    assert refused.value.status == 403 and shown == []


@pytest.mark.parametrize("argv", [
    ["-u", "someone", "id"], ["-s"], ["-i"], ["-E", "env"], ["--", "true"], [], ["echo", "padded  argument"],
    ["FOO=bar", "make"], ["env", "make"], ["sudo", "ls"], ["su"], ["doas", "ls"], ["login"], ["pkexec", "ls"],
    ["echo", "a\nb"], ["echo", "tab\there"], ["echo", "hidden\u202eword"], ["echo", "x" * 2000],
])
def test_only_one_plain_command_that_can_be_shown_whole_is_served(shown, argv):
    with pytest.raises(ShieldApiError) as refused:
        _ask(argv)
    assert refused.value.status == 400 and shown == []


def test_a_machine_that_cannot_run_a_command_as_an_administrator_says_so(monkeypatch):
    monkeypatch.setattr(admin, "run_as_admin", None)
    with pytest.raises(ShieldApiError) as refused:
        _ask(["true"])
    assert refused.value.status == 501 and "this machine" in refused.value.message


def test_the_audit_row_names_the_program_never_the_command_line(monkeypatch, shown):
    rows: list = []
    monkeypatch.setattr(audit, "record_for", lambda *args, **kwargs: rows.append(kwargs))
    _finished(_ask(["/usr/sbin/dseditgroup", "-o", "edit", "-a", "secret-token-123", "admin"]))
    ran = [row for row in rows if row.get("event") == "brokered_admin"]
    assert ran and ran[0]["detail"]["program"] == "dseditgroup" and "secret-token-123" not in repr(rows)


@pytest.mark.parametrize("endpoint", ["admin", "keychain"])
def test_the_go_betweens_endpoints_pass_the_boundary_without_a_token(endpoint):
    """The sandbox's client holds no token (one connection rule): each go-between endpoint names its asker from the
    connection and decides for that agent, so the dashboard's boundary lets it through as it does brew and open."""
    from plugins.blackbox.dashboard import session_gate
    assert f"/api/shields/file-shield/api/{endpoint}" in session_gate.OPEN_CHANGES



def test_the_dialog_and_the_question_say_the_command_runs_in_the_root_folder(shown, tmp_path, monkeypatch):
    """Security review J10 / C5 / K3: every OS runs the command in "/" (never a folder the agent can write), so the
    dialog and Blackbox's question say so, and that a file in the agent's folder must be named by its full path."""
    work = tmp_path / "work"
    work.mkdir()
    answer = _ask(["make", "install"], str(work))
    from tests.waiting import wait_until
    wait_until(lambda: jobs.get(answer["job"]).since(0)[2], timeout=5)
    [(_argv, prompt, _folder)] = shown
    assert "in /:" in prompt and "full path" in prompt and str(work.resolve()) not in prompt
    with pytest.raises(ShieldApiError):
        _post(["make", "install"], str(work))
    [request] = [each for each in requests.pending() if each.permission == admin.PERMISSION]
    assert "runs in /" in request.detail and "full path" in request.detail



# -- C2, C3, C7: Blackbox asks first; one at a time; a cancelled dialog cools the session; the log is named ----------

def test_blackbox_asks_with_the_whole_command_the_folder_and_what_it_can_not_check_before_any_dialog(shown):
    with pytest.raises(ShieldApiError) as waiting:
        _post(["make", "install"])
    assert waiting.value.status == 423 and shown == []
    [request] = [each for each in requests.pending() if each.permission == admin.PERMISSION]
    assert request.agent == "claude-code" and "make install" in request.detail and "in /" in request.detail
    assert "reads the files it is given" in request.detail


def test_an_allow_is_spent_by_one_run_and_the_next_is_asked_again(shown):
    _finished(_ask(["true"]))
    with pytest.raises(ShieldApiError) as again:
        _post(["true"])
    assert again.value.status == 423 and len(shown) == 1


def test_one_administrator_command_runs_at_a_time_per_agent(monkeypatch):
    import threading
    release = threading.Event()
    monkeypatch.setattr(admin, "run_as_admin", lambda argv, prompt, folder="": (release.wait(10), (0, "done"))[1])
    first = _ask(["true"])
    try:
        with pytest.raises(ShieldApiError) as busy:
            _post(["ls"])
        assert busy.value.status == 409
    finally:
        release.set()
        _finished(first)


def test_a_cancelled_dialog_stops_the_asking_for_that_session(monkeypatch):
    monkeypatch.setattr(admin, "run_as_admin", lambda argv, prompt, folder="": (1, "User canceled. (-128)"))
    monkeypatch.setattr(admin, "dialog_cancelled", lambda code, output: True)
    _finished(_ask(["true"]))
    with pytest.raises(ShieldApiError) as cooled:
        _post(["ls"])
    assert cooled.value.status == 403 and not [each for each in requests.pending() if each.permission == admin.PERMISSION]


def test_the_ask_says_the_command_goes_to_the_systems_log_where_it_does(monkeypatch, shown):
    monkeypatch.setattr(admin, "LOG_NOTE", "the command and its arguments are written to the system's log")
    with pytest.raises(ShieldApiError):
        _post(["ls"])
    [request] = [each for each in requests.pending() if each.permission == admin.PERMISSION]
    assert "written to the system's log" in request.detail


def test_the_job_keeps_only_the_programs_name_never_the_command_line(shown):
    answer = _ask(["/usr/sbin/dseditgroup", "-o", "edit", "-a", "secret-token-123", "admin"])
    assert answer["command"] == "sudo dseditgroup" and "secret-token-123" not in repr(jobs.get(answer["job"]).request)


# -- K2: a refused program is found behind a pass-through program, from ONE shared list ------------------------------

@pytest.mark.parametrize("argv", [
    ["nice", "sudo", "id"], ["nohup", "su", "root"], ["timeout", "5", "env", "X=1", "id"], ["xargs", "-n", "1", "sudo"],
    ["stdbuf", "-o0", "doas", "id"], ["setsid", "login"], ["caffeinate", "-i", "sudo", "id"], ["arch", "-x86_64", "sudo", "id"],
    ["nice", "-n", "5", "nohup", "/usr/bin/sudo", "id"], ["command", "sudo", "id"], ["exec", "su"], ["eval", "sudo id"],
    ["builtin", "echo"],
])
def test_a_refused_program_behind_a_pass_through_program_or_a_shell_builtin_is_refused(shown, argv):
    with pytest.raises(ShieldApiError) as refused:
        _post(argv)
    assert refused.value.status == 400 and shown == []


@pytest.mark.parametrize("argv", [["nice", "make", "install"], ["timeout", "30", "make", "install"], ["make", "CC=gcc"]])
def test_a_pass_through_program_running_an_ordinary_one_is_asked_as_usual(shown, argv):
    with pytest.raises(ShieldApiError) as waiting:
        _post(argv)
    assert waiting.value.status == 423


def test_the_refused_programs_are_one_kernel_list():
    from plugins.blackbox.kernel import admin_programs
    assert admin.NOT_RUN_AS_ADMIN is admin_programs.NOT_RUN_AS_ADMIN
    assert {"sudo", "su", "env", "doas", "login", "pkexec", "eval", "exec", "command", "builtin"} <= admin_programs.NOT_RUN_AS_ADMIN
    assert admin_programs.refused_program(["nice", "-n", "5", "sudo"]) == "sudo"
    assert admin_programs.refused_program(["make", "install"]) == ""


# -- K4, K5 ----------------------------------------------------------------------------------------------------------

def test_the_platforms_own_refusal_comes_before_anyone_is_asked(shown, monkeypatch):
    """K4: a command the platform refuses (a file the agent can change, a word relative to no folder) is refused
    before Blackbox's question and the system's dialog, never after the person said yes."""
    monkeypatch.setattr(admin, "platform_refusal", lambda argv, prompt, folder: "runs a file the agent can change")
    with pytest.raises(ShieldApiError) as refused:
        _post(["make", "install"])
    assert refused.value.status == 403 and "file the agent can change" in refused.value.message
    assert not [each for each in requests.pending() if each.permission == admin.PERMISSION] and shown == []


def test_checking_and_marking_one_at_a_time_is_one_step():
    """K5: two requests decided at the same moment can not both pass the one-at-a-time check."""
    admin.claim("claude-code:s1")
    with pytest.raises(ShieldApiError) as busy:
        admin.claim("claude-code:s1")
    assert busy.value.status == 409
    admin.release("claude-code:s1")
    admin.claim("claude-code:s1")


# -- re-review M: more programs that run another one; the two one-at-a-time edges --------------------------------------

@pytest.mark.parametrize("argv", [
    ["find", ".", "-exec", "sudo", "id", ";"], ["nsenter", "-t", "1", "id"], ["unshare", "-r", "id"], ["systemd-run", "id"],
    ["sg", "wheel", "id"], ["script", "-q", "/dev/null", "id"], ["busybox", "sh"], ["sandbox-exec", "-n", "x", "id"],
    ["launchctl", "asuser", "0", "id"], ["launchctl", "bsexec", "1", "id"],
])
def test_more_programs_that_run_another_one_are_refused(shown, argv):
    with pytest.raises(ShieldApiError) as refused:
        _post(argv)
    assert refused.value.status == 400 and shown == []


def test_launchctl_and_find_on_their_own_are_still_asked(shown):
    for argv in (["launchctl", "kickstart", "-k", "system/x"], ["find", "/var/log", "-name", "*.old", "-delete"]):
        with pytest.raises(ShieldApiError) as waiting:
            _post(argv)
        assert waiting.value.status == 423
        requests.reset()


def test_a_busy_session_is_told_so_before_its_once_allow_is_spent(shown, monkeypatch):
    """M: two requests that pass the early check at the same moment: the one that finds the session busy is refused
    (409) BEFORE its once grant is spent, so the grant still runs the command afterwards."""
    monkeypatch.setattr(admin, "_admitted", lambda session: None)   # both passed the early check together
    with pytest.raises(ShieldApiError):
        _post(["true"])
    [request] = [each for each in requests.pending() if each.permission == admin.PERMISSION]
    answers.answer({"id": request.id, "choice": "once"}, act=lambda _request: None)
    admin.claim("claude-code:s1")
    with pytest.raises(ShieldApiError) as busy:
        _post(["true"])
    assert busy.value.status == 409
    admin.release("claude-code:s1")
    assert _finished(_post(["true"]))[3] == 0 and len(shown) == 1


def test_a_claim_whose_job_never_starts_lapses(monkeypatch):
    """M: a planned run that is never started does not hold the session's one-at-a-time mark for good."""
    clock = {"now": 1000.0}
    monkeypatch.setattr(admin.time, "time", lambda: clock["now"])
    admin.claim("claude-code:s1")
    with pytest.raises(ShieldApiError):
        admin.claim("claude-code:s1")
    clock["now"] += admin.START_SECONDS + 1
    admin.claim("claude-code:s1")


def test_sandbox_exec_and_script_run_the_words_after_them():
    """The macOS half follows a pass-through program to the real one: both are pass-through programs too."""
    from plugins.blackbox.kernel import admin_programs
    assert {"sandbox-exec", "script"} <= admin_programs.PASS_THROUGH
    assert admin_programs.refused_program(["script", "-q", "/dev/null", "su"]) in ("script", "su")


def test_admin_commands_is_offered_with_ask_by_default_and_an_ask_reaches_the_go_between(shown, monkeypatch):
    """The security review's final gate (1.9.1): every administrator finding is fixed, so the person may set it, Ask by default; no
    "arrives with the next release" note. The catalogue as shipped, not this file's stand-in."""
    shipped = next(each for each in permissions.PERMISSIONS if each.id == admin.PERMISSION)
    assert shipped.controllable and shipped.default is permissions.Mode.ASK and not shipped.note
    monkeypatch.setitem(BY_ID, admin.PERMISSION, shipped)
    with pytest.raises(ShieldApiError) as waiting:
        _post(["launchctl", "kickstart", "-k", "system/x"])
    assert waiting.value.status == 423 and shown == []
    assert [each for each in requests.pending() if each.permission == admin.PERMISSION]
