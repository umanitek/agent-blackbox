"""The dashboard's service takes the port over from a dashboard that made itself not dumpable.

Live finding BB-LINUX-093 (the Linux tester's round 9, integ/linux-round-7h 9320ef7d9b, Ubuntu 24.04,
real kernel). On a fresh install the installer starts ``blackbox dashboard`` itself (no service is
registered yet), then registers the systemd user unit and starts it, counting on
``_replace_existing_dashboard`` to stop the copy it launched. Live, the unit's dashboard never took
the port: "Errno 98 address already in use" every 10 s (NRestarts 6-8), while the installer's copy
went on serving from the install shell's session with the shell's environment. That is why a moved
``XDG_CONFIG_HOME`` stayed open (BB-LINUX-PENDING-e095d3), and the dashboard the person restarts is
not the one in use.

Why: the dashboard makes itself not dumpable (8fd1a311e6, BB-LINUX-081). Its ``/proc/<pid>/fd`` is
then root's, so psutil lists the listening socket with ``pid=None`` and ``_listeners`` names nobody.
``_listening_pids`` sees the port answer, names no holder, and the takeover reads the port as free.
This is FIX-0559's symptom (the login service could never take the port over) by a new route.

Contract: when the port answers and the dashboard's own record (``agent-hooks/dashboard.json``, pid
and start time, written only by a dashboard that holds the port) names a live Blackbox dashboard,
the takeover stops that process, as it would one it could name; it never reads a port that answers
as free with nothing stopped.

Red on cb9af39b0c (both tests; the real one on Linux only).
"""

from __future__ import annotations

import json
import subprocess
import sys

import pytest

from plugins.blackbox.dashboard import command
from plugins.blackbox.kernel import constants

#: A loopback listener started by THIS test whose command line reads ``… blackbox dashboard``. On
#: Linux it makes itself not dumpable first, as the dashboard does (``kernel.process_guard``).
_LISTEN = ("import ctypes, socket, sys, time\n"
           "if sys.platform.startswith('linux'):\n"
           "    ctypes.CDLL(None, use_errno=True).prctl(4, 0, 0, 0, 0)   # PR_SET_DUMPABLE = 0\n"
           "s = socket.socket(); s.bind(('127.0.0.1', 0)); s.listen()\n"
           "print(s.getsockname()[1], flush=True)\n"
           "time.sleep(120)\n")


@pytest.fixture
def held_port(tmp_path, monkeypatch):
    """A dashboard stand-in holding a loopback port, and the dashboard record naming it."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    child = subprocess.Popen([sys.executable, "-c", _LISTEN, "blackbox", "dashboard"], stdout=subprocess.PIPE, text=True)
    port = int(child.stdout.readline())
    record = constants.blackbox_home() / "agent-hooks" / command.DASHBOARD_RECORD_FILE
    record.parent.mkdir(parents=True, exist_ok=True)
    record.write_text(json.dumps({"pid": child.pid, "port": port, "start": command.started_ticks(str(child.pid))}) + "\n",
                      encoding="utf-8")
    yield child, port
    if child.poll() is None:
        child.kill()
    child.wait(timeout=10)


def test_a_dashboard_whose_socket_names_no_pid_is_still_taken_over(held_port, monkeypatch):
    """The seam itself, on any OS: psutil lists the socket of a not-dumpable process with no pid."""
    child, port = held_port
    monkeypatch.setattr(command, "_listeners", lambda port: set())
    stopped: list[set[int]] = []
    monkeypatch.setattr(command, "_stop", lambda pids: stopped.append(set(pids)))
    free = command._replace_existing_dashboard(port)
    assert stopped == [{child.pid}], (
        f"the dashboard holding port {port} (pid {child.pid}, named in its own record) was not stopped; "
        f"the takeover answered {free}, so the service's dashboard binds into Errno 98 (BB-LINUX-093, FIX-0559)")


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="PR_SET_DUMPABLE is Linux's; the seam test covers every OS")
def test_a_not_dumpable_dashboard_on_a_real_kernel_is_stopped_so_the_service_can_take_the_port(held_port):
    child, port = held_port
    command._replace_existing_dashboard(port)
    try:
        child.wait(timeout=10)
    except subprocess.TimeoutExpired:
        pytest.fail(f"the not-dumpable dashboard (pid {child.pid}) still holds port {port}: the service's copy "
                    "would bind into Errno 98 (BB-LINUX-093, FIX-0559)")


def test_a_port_that_answers_with_no_holder_named_and_no_record_is_held_never_free(held_port, monkeypatch):
    """The fail-closed side (the manager's note on 18b1f14915): an answering port whose holder can not be
    named and is in no matching dashboard record is another program's; it is never read as free, and
    nothing is stopped."""
    _child, port = held_port
    (constants.blackbox_home() / "agent-hooks" / command.DASHBOARD_RECORD_FILE).unlink()
    monkeypatch.setattr(command, "_listeners", lambda port: set())
    stopped: list[set[int]] = []
    monkeypatch.setattr(command, "_stop", lambda pids: stopped.append(set(pids)))
    assert command._replace_existing_dashboard(port) is False
    assert stopped == []


def test_an_unnamed_program_on_the_port_raises_the_same_high_finding_as_a_visible_one(held_port, monkeypatch):
    """Review FIX FIRST on 5dd3eb345f: the unnamed-holder refusal never called port_held(), so a
    not-dumpable program squatting on the dashboard's port raised NO HIGH while a visible one did."""
    _child, port = held_port
    (constants.blackbox_home() / "agent-hooks" / command.DASHBOARD_RECORD_FILE).unlink()
    monkeypatch.setattr(command, "_listeners", lambda port: set())
    monkeypatch.setattr(command, "_stop", lambda pids: None)
    reported: list[tuple[int, set[int]]] = []
    monkeypatch.setattr(command, "port_held", lambda port, holders: reported.append((port, set(holders))) or True)
    assert command._replace_existing_dashboard(port) is False
    assert reported and reported[0][0] == port, "no HIGH for a squatter Blackbox can not name"


def test_the_port_held_evidence_is_cut_whole_however_many_programs_hold_the_port(monkeypatch):
    """Review on 803b0378d3: the cut applied only to the sentence's tail, so a long pid list ran past 300."""
    recorded: list[dict] = []
    monkeypatch.setattr(command.audit, "record", lambda **kw: recorded.extend(kw["findings"]))
    assert command.port_held(9700, set(range(100000, 100400)))
    assert len(recorded[0]["evidence"]) <= 300
