"""One dashboard per Blackbox home (BB-222; plugins/blackbox/dashboard/command.py).

``blackbox dashboard --port 9701`` beside the one on 9700 wrote its own pid, port and keys over the running engine's
records (``agent-hooks/dashboard.json``, ``engine.json``), so agents and programs lost the engine as soon as it ended.

* A second dashboard does not start while a recorded one runs on another port, and says where that one is.
* A dashboard that ended, or a pid another program has now, holds nobody back; nor does the same port (a restart).
* The main dashboard (the configured port: what an install, an upgrade and the system's service start) always wins: once it
  holds its port it stops the recorded one on another port. When it gave way, an upgrade found nothing on 9700 and was
  rolled back. Until it holds its port it stops nobody.
* Two started at the same moment: exactly one stays, and ``dashboard.json`` and ``engine.json`` both name it.

The live dashboard is a real process this test starts, recorded with the start time the real writer records.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from plugins.blackbox.dashboard import command
from plugins.blackbox.kernel import constants
from tests.waiting import wait_until


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "blackbox"))
    return constants.blackbox_home()


@pytest.fixture
def running(home):
    """``running(port, words…)``: a process recorded as the dashboard on *port*; its command line holds *words*."""
    children = []

    def start(port: int, *words: str) -> subprocess.Popen:
        child = subprocess.Popen([sys.executable, "-c", "print('up', flush=True); import time; time.sleep(120)", *words],
                                 stdout=subprocess.PIPE, text=True)
        children.append(child)
        child.stdout.readline()
        path = home / "agent-hooks" / command.DASHBOARD_RECORD_FILE
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"pid": child.pid, "port": port, "start": command.started_at(child.pid)}), encoding="utf-8")
        return child

    yield start
    for child in children:
        child.kill()
        child.wait(timeout=10)


@pytest.fixture
def start(monkeypatch):
    """``start(port)`` runs the command up to the server: ``(exit code, the ports it would have served)``."""
    from plugins.blackbox.dashboard import platform, server
    served: list[int] = []
    monkeypatch.setattr(platform, "start_through_service", lambda port: "not-handed")
    monkeypatch.setattr(server, "start_dashboard", lambda port, prepare=None: served.append(port))
    monkeypatch.setattr(command, "_replace_existing_dashboard", lambda port: True)
    monkeypatch.setattr(command.attach, "attach_all", lambda **_: {})
    monkeypatch.setattr(command.process_guard, "make_private", lambda: command.process_guard.PRIVATE)
    return lambda port: (command.cmd_dashboard(SimpleNamespace(port=port)), served)


def test_a_second_dashboard_does_not_start_beside_a_running_one(running, start, home, capsys):
    child = running(9700, "blackbox", "dashboard")
    before = (home / "agent-hooks" / command.DASHBOARD_RECORD_FILE).read_bytes()
    assert start(9701) == (1, [])
    said = capsys.readouterr().out
    assert "http://127.0.0.1:9700" in said and str(child.pid) in said and "9701" in said
    assert (home / "agent-hooks" / command.DASHBOARD_RECORD_FILE).read_bytes() == before and child.poll() is None


def test_the_same_port_is_a_restart(running, start):
    running(9700, "blackbox", "dashboard")
    assert start(9700) == (0, [9700])


def test_a_dashboard_that_ended_holds_nobody_back(running, start):
    child = running(9700, "blackbox", "dashboard")
    child.kill()
    child.wait(timeout=10)
    assert start(9701) == (0, [9701])


def test_a_pid_another_program_has_now_holds_nobody_back(running, start, home):
    child = running(9700, "some", "program")
    path = home / "agent-hooks" / command.DASHBOARD_RECORD_FILE
    path.write_text(json.dumps({"pid": child.pid, "port": 9700, "start": 12345}), encoding="utf-8")
    assert start(9701) == (0, [9701])


@pytest.mark.parametrize("text", ["", "[]", "{}", '{"pid": "x", "port": 9700}', '{"pid": 0, "port": 9700}', '{"pid": 1, "port": "9700"}'])
def test_a_record_that_names_no_process_holds_nobody_back(home, start, text):
    path = home / "agent-hooks" / command.DASHBOARD_RECORD_FILE
    path.parent.mkdir(parents=True)
    path.write_text(text, encoding="utf-8")
    assert start(9701) == (0, [9701])


def test_the_record_a_real_start_writes_is_recognised_on_this_os(home):
    """The writer's start time and the reader's are read the same way, on macOS too."""
    command.record_dashboard(9700)
    row = json.loads((home / "agent-hooks" / command.DASHBOARD_RECORD_FILE).read_text(encoding="utf-8"))
    assert row["start"] is not None and row["start"] == command.started_at(row["pid"])


def _serve(port: int, monkeypatch) -> tuple[SimpleNamespace, list[int]]:
    """A server that holds *port*, taken through what a dashboard does then: ``(server, the ports it published)``."""
    from plugins.blackbox.dashboard import v1_routes
    published: list[int] = []
    monkeypatch.setattr(v1_routes, "publish", lambda app, port: published.append(port))
    server = SimpleNamespace(started=True, should_exit=False, servers=[], config=SimpleNamespace(port=port, app=None))
    command.record_when_serving(server)
    for thread in [each for each in threading.enumerate() if each.name == "blackbox-dashboard-record"]:
        thread.join(20)
        assert not thread.is_alive()
    return server, published


def _recorded(home) -> dict:
    return json.loads((home / "agent-hooks" / command.DASHBOARD_RECORD_FILE).read_text(encoding="utf-8"))


def test_a_second_one_that_got_its_port_leaves_the_record_and_ends(running, home, monkeypatch):
    child = running(9700, "blackbox", "dashboard")
    server, published = _serve(9701, monkeypatch)
    assert server.should_exit and published == [] and _recorded(home)["pid"] == child.pid and child.poll() is None


def test_the_main_dashboard_replaces_one_on_another_port(running, start, home, monkeypatch, capsys):
    child = running(9701, "blackbox", "dashboard")
    assert start(9700) == (0, [9700]), "an upgrade starts the main dashboard: it is never the one that gives way"
    assert child.poll() is None, "nobody is stopped before the main one holds its port"
    server, published = _serve(9700, monkeypatch)
    assert child.wait(timeout=10) is not None and not server.should_exit
    assert published == [9700] and _recorded(home)["pid"] == os.getpid() and "9701" in capsys.readouterr().out


def test_a_main_dashboard_that_can_not_have_its_port_stops_nobody(running, start, monkeypatch):
    """Another program holds 9700, and the service tries again every few seconds: the person's own on 9701 stays."""
    child = running(9701, "blackbox", "dashboard")
    monkeypatch.setattr(command, "_replace_existing_dashboard", lambda port: False)
    assert start(9700)[0] == 1 and child.poll() is None


def test_a_reused_pid_is_never_stopped_and_the_main_one_goes_on(running, home, monkeypatch):
    child = running(9701, "blackbox", "dashboard")
    path = home / "agent-hooks" / command.DASHBOARD_RECORD_FILE
    path.write_text(json.dumps({"pid": child.pid, "port": 9701, "start": 12345}), encoding="utf-8")
    server, published = _serve(9700, monkeypatch)
    assert child.poll() is None and not server.should_exit and published == [9700]


def test_a_lock_someone_holds_does_not_keep_the_dashboard_from_recording_itself(home, monkeypatch):
    """An agent may read the folder, and a read-only handle can hold the lock: the wait has an end."""
    from plugins.blackbox.kernel.bounded_files import file_lock
    monkeypatch.setattr(command, "RECORD_LOCK_SECONDS", 0.1)
    with file_lock(home / "agent-hooks" / command.RECORD_LOCK_FILE) as held:
        assert held
        assert _serve(9700, monkeypatch)[1] == [9700]


#: One dashboard's start from the moment it holds its port, as a process of its own. It writes the record only once the
#: other one has looked too, or a bounded wait passed: without one lock around the look and the write, both write.
_STARTS = """
import pathlib, sys, threading
from types import SimpleNamespace
from plugins.blackbox.dashboard import command, v1_routes
port, other, marks = int(sys.argv[1]), sys.argv[2], pathlib.Path(sys.argv[3])
look, record = command._running_elsewhere, command.record_dashboard
def looked(asked):
    found = look(asked)
    (marks / str(port)).touch()
    return found
def late(*args):
    for _ in range(40):
        if (marks / other).exists():
            break
        threading.Event().wait(0.05)
    record(*args)
command._running_elsewhere, command.record_dashboard = looked, late
state = SimpleNamespace(engine=SimpleNamespace(port=0), change_token="t" * 43, engine_instance=str(port))
server = SimpleNamespace(started=True, should_exit=False, servers=[], config=SimpleNamespace(port=port, app=SimpleNamespace(state=state)))
print("ready", flush=True)
sys.stdin.readline()
command._take_the_record(server)
print("ends" if server.should_exit else "stays", flush=True)
if not server.should_exit:
    sys.stdin.readline()
"""


@pytest.mark.parametrize("ports, winner", [((9701, 9702), None), ((9700, 9701), 9700)])
def test_of_two_started_at_once_exactly_one_stays_and_both_records_name_it(home, tmp_path, ports, winner):
    marks = tmp_path / "looked"
    marks.mkdir()
    root = Path(__file__).resolve().parents[2]
    children = {port: subprocess.Popen([sys.executable, "-c", _STARTS, str(port), str(ports[1 - at]), str(marks)], cwd=root,
                                       env={**os.environ, "PYTHONPATH": str(root)}, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
                for at, port in enumerate(ports)}
    try:
        for child in children.values():
            assert child.stdout.readline() == "ready\n"
        for child in children.values():
            child.stdin.write("go\n")
            child.stdin.flush()
        wait_until(lambda: any(child.poll() is not None for child in children.values()), timeout=30, what="one of the two ends")
        [stays] = [port for port, child in children.items() if child.poll() is None]
        assert "stays\n" in iter(children[stays].stdout.readline, ""), "the one left wrote both records"
        engine = json.loads((home / "engine.json").read_text(encoding="utf-8"))
        assert winner in (None, stays)
        assert (_recorded(home)["pid"], _recorded(home)["port"]) == (engine["pid"], engine["port"]) == (children[stays].pid, stays)
    finally:
        for child in children.values():
            child.kill()
            child.communicate(timeout=10)
