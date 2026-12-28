"""A Hermes session that lost Blackbox during an upgrade is named, everywhere, until it is closed.

Live round, macOS, 1.5.0 to 1.10.0 (2026-12-28): a Hermes started while the old dashboard was still copying the plugin
could not load it and read a protected file 15 of 15 times, while ``blackbox status`` said "ok, nothing to do". Three
causes, each red on the base: the first look at Hermes's log skipped what was logged before the END of the upgrade, the
list of processes without Blackbox knows the coding agents only, and health never heard of such a session.

Second round, the same day: a Hermes started the normal way is ``python3 -I -c "<its launcher's script>" chat …`` and was
not recognised (BB-LINUX-PENDING-01d019), and the OLD dashboard had read the line first (BB-INSTALL-019). The launcher
here is one captured on Linux; macOS's ``ps`` writes its line breaks as ``\\012``.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from _blackbox_loader import load_blackbox

audit = load_blackbox("audit")
constants = load_blackbox("kernel.constants")
health = load_blackbox("kernel.health")
hermes_load = load_blackbox("agent_hooks.hermes_load")
observe_platform = load_blackbox("agent_hooks.observe.platform")
hermes_process = load_blackbox("agent_hooks.observe.hermes_process")
observe = load_blackbox("agent_hooks.observe")
store = load_blackbox("agent_hooks.instances.store")
model = load_blackbox("agent_hooks.instances.model")
tracking = load_blackbox("agent_hooks.tracking")
wording = load_blackbox("notify.wording")

REPO = Path(__file__).resolve().parents[2]
CHAT = "/opt/h/venv/bin/python3 /opt/h/venv/bin/hermes chat -q hello"
PID = 4242
LAUNCHER = json.loads((Path(__file__).parent / "fixtures" / "blackbox_hermes_launcher" / "linux.json").read_text(encoding="utf-8"))
#: What Hermes's gateway service on macOS runs (``hermes_cli._launchers.runtime_command``): one line, no launcher file.
SERVICE = ("import os, sys, runpy; os.environ.pop('PYTHONHOME', None); sys.path.insert(0, '/home/user/agent-blackbox'); "
           "sys._hermes_pin_default_home = True; import hermes_bootstrap; runpy.run_module('hermes_cli.main', run_name='__main__', alter_sys=True)")


def _line(seconds_ago: float) -> str:
    at = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - seconds_ago))
    return f"{at},123 WARNING hermes_cli.plugins: Failed to load plugin 'blackbox': No module named 'hermes_plugins.blackbox.guard'\n"


def _set_age(path: Path, seconds_ago: float) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch()
    os.utime(path, (time.time() - seconds_ago, time.time() - seconds_ago))


@pytest.fixture
def upgraded(monkeypatch, tmp_path):
    """An upgrade that began 600 s ago and finished 60 s ago; ``table`` is the machine's process list."""
    root = tmp_path / "hermes-root"
    (root / "logs").mkdir(parents=True)
    monkeypatch.setattr(constants, "hermes_root", lambda: root)
    _set_age(constants.blackbox_home() / hermes_load.UPGRADE_BEGAN, 600)
    _set_age(constants.blackbox_home().joinpath(*hermes_load.INSTALL_MANIFEST), 60)
    table: dict[int, object] = {}
    monkeypatch.setattr(observe, "read_table", lambda: dict(table))
    hermes_load._reported.clear()
    store.reset()
    yield root / "logs" / "errors.log", table
    store.reset()
    hermes_load._reported.clear()


def _runs(table: dict, started_ago: float, pid: int = PID, command: str = CHAT) -> None:
    table[pid] = observe.Proc(pid, 1, time.time() - started_ago, command)


@pytest.fixture
def launched(monkeypatch):
    """Puts a Hermes started through its launcher in a process list, as the system shows it there."""
    kernel: dict[int, list[str]] = {}
    monkeypatch.setattr(observe_platform, "process_argv", lambda pid: kernel.get(pid, []))

    def start(table: dict, started_ago: float, words: list[str], system: str = "linux", pid: int = PID,
              script: str = LAUNCHER["script"], readable: bool = True) -> None:
        argv = [LAUNCHER["python"], "-I", "-c", script, *words]
        if readable:
            kernel[pid] = argv
        line = " ".join(argv)
        shown = line.split("\n")[0] if system == "linux" else line.replace("\n", "\\012")   # one line per process
        _runs(table, started_ago, pid=pid, command=shown[:4000])
    return start


def _findings() -> list[dict]:
    return [row for row in audit.read_findings(limit=200) if str(row.get("tool_call_id")).startswith("hermes-load:")]


def test_a_session_that_lost_blackbox_during_the_upgrade_is_told_and_listed_until_it_is_closed(upgraded):
    log, table = upgraded
    log.write_text(_line(300), encoding="utf-8")
    _runs(table, 303)
    assert hermes_load.catch_up() == 1 and len(_findings()) == 1
    row, = hermes_load.still_running()
    assert (row["pid"], row["agent"], row["status"]) == (PID, "hermes", "unprotected")
    assert [run["pid"] for run in tracking.live()["unprotected"] if run["agent"] == "hermes"] == [PID]
    assert "No module" not in row["reason"]           # the log's words, which any program can write, are not repeated
    assert len(audit.read_findings(limit=200)) == 1   # the list does not record the same session a second time
    table.clear()
    assert hermes_load.still_running() == []


@pytest.mark.parametrize("logged, started", [(300, None), (300, 200), (900, 903)],
                         ids=["ended", "started-after-the-line", "before-the-upgrade"])
def test_no_session_is_named_for_an_ended_process_or_a_line_from_before_the_upgrade(upgraded, logged, started):
    log, table = upgraded
    log.write_text(_line(logged), encoding="utf-8")
    if started is not None:
        _runs(table, started)
    told = 0 if logged == 900 else 1                      # a load that failed during the upgrade is told once, whoever wrote it
    assert hermes_load.catch_up() == told == len(_findings()) and hermes_load.still_running() == []
    assert not hermes_load.may_still_run() and all(str(PID) not in str(row["title"]) for row in _findings())


def _seen(pid: int, ago: float) -> None:
    at = time.time() - ago
    store.put(model.Instance(key=f"hermes:{pid}", agent="hermes", kind="session", pid=pid, started=at, last=at))


def test_a_protected_session_is_never_named_nor_hinted_at(upgraded):
    """The control: an ordinary session opened just before another one failed to load and ended."""
    log, table = upgraded
    log.write_text(_line(300), encoding="utf-8")
    _runs(table, 303)
    _seen(PID, 301)
    assert hermes_load.catch_up() == 1                    # the other one did run without Blackbox
    assert hermes_load.still_running() == [] and not hermes_load.may_still_run()


def test_a_line_that_fits_no_process_is_said_without_naming_one_until_none_is_left(upgraded):
    log, table = upgraded
    log.write_text(_line(300), encoding="utf-8")
    _runs(table, 400)                                     # open since before the line, too long to be tied to it
    assert hermes_load.catch_up() == 1
    found, = _findings()
    assert "may still run without Blackbox" in found["title"] and str(PID) not in found["title"] + found["evidence"] + found["advice"]
    assert hermes_load.still_running() == [] and hermes_load.may_still_run()
    _runs(table, 100, pid=PID + 1)                        # a Hermes opened after that line does not keep it said
    del table[PID]
    assert not hermes_load.may_still_run()
    _runs(table, 400)
    _seen(PID, 5)                                         # nor does one Blackbox sees
    assert not hermes_load.may_still_run()


def test_a_gateway_idle_for_days_does_not_keep_the_message_for_ever(upgraded, monkeypatch):
    log, table = upgraded
    log.write_text(_line(300), encoding="utf-8")
    _runs(table, 5 * 86400, command="/x/python3 -m hermes_cli.main gateway run")
    assert hermes_load.catch_up() == 1 and hermes_load.may_still_run()
    now = time.time()
    monkeypatch.setattr(hermes_load.time, "time", lambda: now + 23 * 3600)
    assert hermes_load.may_still_run()
    monkeypatch.setattr(hermes_load.time, "time", lambda: now + 24 * 3600)
    assert not hermes_load.may_still_run()
    assert hermes_load.catch_up() == 0 and len(_findings()) == 1      # said once, and kept there


def test_the_message_is_one_finding_and_no_line_can_keep_it_longer_than_its_day(upgraded, monkeypatch):
    """Anything can write to that log: lines dated years ahead, many of them, and an upgrade that never finished."""
    log, table = upgraded
    constants.blackbox_home().joinpath(*hermes_load.INSTALL_MANIFEST).unlink()
    log.write_text("", encoding="utf-8")
    assert hermes_load.catch_up() == 0                    # the first look is behind us: every new line is read
    _runs(table, 5 * 86400)
    with log.open("a", encoding="utf-8") as handle:
        handle.write(_line(300) + _line(299) + _line(-9 * 365 * 86400))
    assert hermes_load.catch_up() == 1 and hermes_load.may_still_run()
    now = time.time()
    monkeypatch.setattr(hermes_load.time, "time", lambda: now + 24 * 3600 + 5)
    assert not hermes_load.may_still_run()
    with log.open("a", encoding="utf-8") as handle:
        handle.write(_line(-24 * 3600))                   # a load that failed a day later is not the upgrade's
    assert hermes_load.catch_up() == 1 and not hermes_load.may_still_run()
    assert "started without Blackbox" in _findings()[0]["title"] or "started without Blackbox" in _findings()[-1]["title"]


def test_the_live_rounds_three_lines_name_the_session_and_nothing_else(upgraded):
    """macOS round: the session's line 4 s after its start, then two of commands that had ended by the look."""
    log, table = upgraded
    log.write_text(_line(300) + _line(164) + _line(164), encoding="utf-8")
    _runs(table, 304)
    assert hermes_load.catch_up() == 1
    assert [row["pid"] for row in hermes_load.still_running()] == [PID] and not hermes_load.may_still_run()


def test_many_lines_cost_one_pass_over_the_processes(upgraded, monkeypatch):
    log, table = upgraded
    log.write_text("".join(_line(300) for _ in range(1000)), encoding="utf-8")
    _runs(table, 303)
    passes, real = [], hermes_process.sessions
    monkeypatch.setattr(hermes_process, "sessions", lambda found: passes.append(1) or real(found))
    assert hermes_load.catch_up() == 1 and len(passes) == 1


def test_a_look_while_the_upgrade_is_still_running_counts_from_its_start_too(upgraded):
    """The new dashboard starts before the installer is done: the install record still carries the LAST install's time."""
    log, table = upgraded
    _set_age(constants.blackbox_home().joinpath(*hermes_load.INSTALL_MANIFEST), 86400)
    log.write_text(_line(7200) + _line(300), encoding="utf-8")
    _runs(table, 303)
    assert hermes_load.catch_up() == 1
    assert "times since" not in _findings()[0]["evidence"]


def test_a_reused_pid_or_a_session_blackbox_sees_is_not_called_unprotected(upgraded):
    log, table = upgraded
    log.write_text(_line(300), encoding="utf-8")
    _runs(table, 303)
    assert hermes_load.catch_up() == 1
    _runs(table, 10)                                      # the same number, another process
    assert hermes_load.still_running() == []
    _runs(table, 303)
    now = time.time()
    store.put(model.Instance(key="hermes:s1", agent="hermes", kind="session", pid=PID, started=now, last=now))
    assert hermes_load.still_running() == []


@pytest.mark.parametrize("command, is_session", [
    (CHAT, True), ("/x/python3.13 -m hermes_cli.main -p work chat", True), ("/x/python3 -m tui_gateway.entry", True),
    ("/x/python3 /x/bin/hermes chat -q blackbox", True),
    ("/x/python3 /x/bin/hermes blackbox dashboard", False), ("/x/python3 -m hermes_cli.main -p work blackbox sync", False),
    ("vim hermes", False), ("/x/python3 -c hermes", False)])
def test_which_processes_are_hermes_sessions(command, is_session):
    proc = observe.Proc(PID, 1, time.time(), command)
    assert bool(hermes_process.sessions({PID: proc})) is is_session


@pytest.mark.parametrize("system", ["linux", "macos"])
@pytest.mark.parametrize("typed", sorted(LAUNCHER["typed"]))
def test_a_hermes_started_the_normal_way_is_recognised(launched, system, typed):
    table: dict = {}
    launched(table, 303, LAUNCHER["typed"][typed], system)
    found = hermes_process.sessions(table)
    assert [(each.pid, each.sure) for each in found] == ([] if typed == "hermes-blackbox-command" else [(PID, True)])


@pytest.mark.parametrize("script, words, is_session", [
    (SERVICE, ["gateway", "run", "--replace"], True), (SERVICE, ["-p", "work", "blackbox", "dashboard"], False),
    (LAUNCHER["script"], ["--run-module", "tui_gateway.entry"], True),
    (LAUNCHER["script"], ["--run-module", "gateway.cgroup_cleanup"], False),
    ("import os, re, sys\nprint('import hermes_bootstrap')", ["chat"], False),
    ("import os, re, sys\nfrom hermes_cli.main import main", ["chat"], False), ("import time", ["hermes", "chat"], False)])
def test_only_hermess_own_start_code_makes_a_python_one(launched, script, words, is_session):
    table: dict = {}
    launched(table, 303, words, script=script)
    assert bool(hermes_process.sessions(table)) is is_session


@pytest.mark.skipif(sys.platform not in ("darwin", "linux"), reason="no process list is read on this system")
@pytest.mark.live_system_guard_bypass   # the "Hermes" it starts is a stand-in in a temp folder that waits for a line; nothing is signalled
def test_a_real_process_of_the_launcher_is_read_from_this_systems_own_list(tmp_path):
    """No stand-in: the captured start code runs, on a Hermes that only waits, and this machine's process list is read."""
    (tmp_path / "hermes_cli").mkdir()
    (tmp_path / "hermes_cli" / "__init__.py").touch()
    (tmp_path / "hermes_bootstrap.py").touch()
    (tmp_path / "hermes_cli" / "main.py").write_text("def main():\n    print('up', flush=True)\n    input()\n", encoding="utf-8")
    script = LAUNCHER["script"].replace("/home/user/agent-blackbox", str(tmp_path))
    runs = {}
    try:
        for words in (("chat", "-q", "two words"), ("-p", "work", "blackbox", "sync")):
            runs[words[0]] = subprocess.Popen([sys.executable, "-I", "-c", script, *words], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                              text=True, encoding="utf-8", env={**os.environ, "HERMES_HOME": str(tmp_path)})
            assert runs[words[0]].stdout.readline() == "up\n"
        found = {each.pid: each.sure for each in hermes_process.sessions(observe.read_table())}
        assert found.get(runs["chat"].pid) is True and runs["-p"].pid not in found
    finally:
        for run in runs.values():
            run.communicate("\n", timeout=30)


@pytest.mark.parametrize("separator", ["\u2028", "\u2029", "\x85"])
def test_a_line_separator_in_a_command_does_not_make_a_row_of_another_process(monkeypatch, separator):
    """macOS's ``ps`` writes a line break as ``\\012`` but, under a UTF-8 locale, U+2028 as itself (read on macOS 27)."""
    forged = f"/bin/sleep probe-row{separator} 4242 1 Mon Dec 28 09:00:00 2026 /x/bin/claude"
    monkeypatch.setattr(observe_platform, "process_table", lambda: f"  777     1 Mon Dec 28 09:00:00 2026     {forged}\n  778     1 Mon Dec 28 09:00:01 2026     vim\n")
    table = observe.read_table()
    assert sorted(table) == [777, 778] and table[777].command == forged


@pytest.mark.parametrize("system", ["linux", "macos"])
def test_a_normally_started_hermes_is_named_and_one_that_cannot_be_read_is_hinted_at(upgraded, launched, system):
    log, table = upgraded
    log.write_text(_line(300), encoding="utf-8")
    launched(table, 304, ["chat"], system)
    assert hermes_load.catch_up() == 1 and [row["pid"] for row in hermes_load.still_running()] == [PID]
    table.clear()
    launched(table, 10, ["chat"], system, pid=PID + 1, readable=False)   # its words can not be read: it may be `hermes blackbox`
    with log.open("a", encoding="utf-8") as handle:
        handle.write(_line(90))
    _set_age(constants.blackbox_home().joinpath(*hermes_load.INSTALL_MANIFEST), 1)
    table[PID + 1] = observe.Proc(PID + 1, 1, time.time() - 94, table[PID + 1].command)
    assert hermes_load.catch_up() == 1 and hermes_load.still_running() == [] and hermes_load.may_still_run()


def _old_dashboard_reads(log: Path, reports: list[str]) -> None:
    """What 1.9.2's dashboard leaves: the shared bookmark at the log's end, and one finding per line it told."""
    stat = log.stat()
    cursor = constants.blackbox_home() / "agent-hooks" / "hermes-load-cursor.json"
    cursor.parent.mkdir(parents=True, exist_ok=True)
    cursor.write_text(json.dumps({str(log): {"inode": stat.st_ino, "offset": stat.st_size}}), encoding="utf-8")
    home = str(log.parent.parent)
    for line in reports:
        audit.record_for("hermes", event="unguarded_run", workspace=home, findings=[hermes_load._finding(home, "x", line[:19])],
                         detail={"decision": "flag", "tool_name": "hermes", "tool_call_id": hermes_load._call_id(log, line.strip())})


def test_a_line_the_old_dashboard_read_first_still_names_its_session_and_is_not_told_twice(upgraded, launched):
    log, table = upgraded
    told, untold, before = _line(300), _line(200), _line(7200)
    log.write_text(before + told + untold, encoding="utf-8")
    _old_dashboard_reads(log, [told])
    launched(table, 304, ["chat"])
    assert hermes_load.catch_up() == 1                    # the line nobody told; not the told one, not last week's
    assert [row["pid"] for row in hermes_load.still_running()] == [PID] and len(_findings()) == 2
    hermes_load._reported.clear()                         # the dashboard restarts
    assert hermes_load.catch_up() == 0 and len(_findings()) == 2
    _set_age(constants.blackbox_home() / hermes_load.UPGRADE_BEGAN, 100)   # the next upgrade: again, from ITS start
    _set_age(constants.blackbox_home().joinpath(*hermes_load.INSTALL_MANIFEST), 20)
    late = _line(50)
    with log.open("a", encoding="utf-8") as handle:
        handle.write(late)
    _old_dashboard_reads(log, [late])
    launched(table, 54, ["chat"], pid=PID + 1)
    assert hermes_load.catch_up() == 0 and [row["pid"] for row in hermes_load.still_running()] == [PID, PID + 1]


def test_lines_the_old_dashboard_told_as_one_finding_are_not_told_again(upgraded):
    log, _table = upgraded
    log.write_text(_line(300) + _line(290), encoding="utf-8")
    assert hermes_load.catch_up() == 1 and "2 times since" in _findings()[0]["evidence"]
    (constants.blackbox_home() / "agent-hooks" / "hermes-unguarded.json").unlink()   # a version that kept no such record
    hermes_load._reported.clear()
    assert hermes_load.catch_up() == 0 and len(_findings()) == 1


OPEN = ("Hermes is running without Blackbox", "Nothing this Hermes session does is checked or recorded. Close it and start it again.")


@pytest.mark.parametrize("started, title, says", [
    (303, *OPEN), (400, "A Hermes may still run without Blackbox", "Close every Hermes you had open during the upgrade and start it again"),
    (None, "Hermes started without Blackbox", "If it is still open, close it and start it again")], ids=["open", "may-be-open", "closed"])
@pytest.mark.parametrize("profile", ["", "work"])
def test_the_notice_of_a_stored_finding_says_what_is_known_of_the_session(upgraded, started, title, says, profile):
    """Written by the real watcher and read back from the audit, as the notifier does (LES-PENDING-44a153)."""
    log, table = upgraded
    if profile:
        log = log.parents[1] / "profiles" / profile / "logs" / "errors.log"
        log.parent.mkdir(parents=True)
    log.write_text(_line(300), encoding="utf-8")
    if started is not None:
        _runs(table, started)
    assert hermes_load.catch_up() == 1
    notice = wording.finding(_findings()[0])
    assert notice.title == title + (" (profile work)" if profile else "") and says in notice.body
    assert not re.search(r"Your Hermes|\.hermes|hermes-root|No module|/", notice.title + notice.body)   # no path, not the log's words
    for row in hermes_load.still_running():               # the live view's notice of the same session reads the same
        assert (wording.unprotected(row, 0.0).title, wording.unprotected(row, 0.0).body) == (notice.title, notice.body)


def test_the_notice_of_a_refusal_does_not_say_that_starting_again_helps(upgraded):
    log, table = upgraded
    log.write_text(_line(300).split("WARNING")[0] + "WARNING hermes_cli.plugins: Refusing to load plugin 'blackbox' \u2014 removed from the "
                   "Hermes plugin catalog: recalled\n", encoding="utf-8")
    _runs(table, 303)
    assert hermes_load.catch_up() == 1
    notice = wording.finding(_findings()[0])
    assert notice.title == "Hermes refuses to load Blackbox" and "does not help" in notice.body


def test_the_notice_reads_the_fields_the_watcher_writes():
    words = load_blackbox("notify.unguarded_words")
    assert (words.STATE, words.OPEN, words.MAY_BE_OPEN, words.REFUSED) == (hermes_load.STATE, hermes_load.OPEN, hermes_load.MAY_BE_OPEN, hermes_load.REFUSED)


def test_health_names_the_session_and_is_never_ok_while_it_runs():
    facts = dict(node_reachable=True, ruleset_age_s=1.0, sync_interval_s=900.0, rule_count=5)
    assert "nothing to do" in health.render_lines(health.operator_health(health.HealthInputs(**facts)))[0]
    line, = health.render_lines(health.operator_health(health.HealthInputs(**facts, hermes_unguarded=(PID,))))
    assert "[SECURITY]" in line and str(PID) in line and "start it again" in line and "nothing to do" not in line
    line, = health.render_lines(health.operator_health(health.HealthInputs(**facts, hermes_may_be_unguarded=True)))
    assert "a Hermes started during the upgrade may still run without Blackbox" in line and "close it and start it again" in line


def _bash(text: str, name: str) -> str:
    return re.search(rf"^{name}\(\)\s*\{{.*?^\}}\n", text, re.MULTILINE | re.DOTALL).group(0)


@pytest.mark.parametrize("was_here", [True, False])
def test_the_installer_marks_the_start_of_an_upgrade_and_its_last_lines_name_hermes(tmp_path, was_here):
    text = (REPO / "scripts" / "blackbox-install.sh").read_text(encoding="utf-8")
    home = tmp_path / "blackbox"
    home.mkdir()
    made = "" if was_here else f"{home}\n"
    script = "\n".join([f'BLACKBOX_HOME="{home}"', f'INSTALL_LOCK_MADE_FOLDERS="{made}"', "BLACKBOX_UPGRADE=false",
                        *(_bash(text, name) for name in ("install_path_exists", "install_existed_before", "note_upgrade_began",
                                                         "restart_agents_notice")),
                        "note_upgrade_began", "restart_agents_notice"])
    said = subprocess.run(["/bin/bash", "-euc", script], capture_output=True, text=True, timeout=60, check=True).stdout
    assert (home / hermes_load.UPGRADE_BEGAN).exists() is was_here
    assert ("Hermes" in said and "start" in said) is was_here
    assert "note_upgrade_began" in _bash(text, "install_record_begin") and "restart_agents_notice" in _bash(text, "next_steps")


@pytest.mark.skipif(shutil.which("pwsh") is None, reason="PowerShell (pwsh) is not installed")
@pytest.mark.parametrize("was_here", [True, False])
def test_the_windows_installer_does_the_same(tmp_path, was_here):
    text = (REPO / "scripts" / "blackbox-install.ps1").read_text(encoding="utf-8")
    parts = [re.search(rf"^function {name} \{{.*?^\}}\n", text, re.MULTILINE | re.DOTALL).group(0)
             for name in ("Set-UpgradeBegan", "Show-RestartAgents")]
    file = tmp_path / "t.ps1"
    file.write_text("\n".join([f"$BlackboxHome = '{tmp_path}'", f"function Test-WasHere($Path) {{ ${was_here} }}", *parts,
                               "Set-UpgradeBegan", "Show-RestartAgents"]), encoding="utf-8")
    said = subprocess.run(["pwsh", "-NoProfile", "-File", str(file)], capture_output=True, text=True, timeout=60, check=True).stdout
    assert (tmp_path / hermes_load.UPGRADE_BEGAN).exists() is was_here and ("Hermes" in said) is was_here
