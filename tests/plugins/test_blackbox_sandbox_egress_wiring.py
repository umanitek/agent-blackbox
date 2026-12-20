"""The internet limit is wired to real agents (DEC-142, DEC-157; LOOP-001 cycle 15, N1): the
``internet`` permission, each sandboxed agent's own proxy port from the helper's range, and the
watch plan's ``egress`` list the helper's proxies follow (shields/files/sandbox/permissions/
egress_ports.py, permissions.allowances, sandbox.egress_rules, file-shield watch-plan).

Red on 15d666cdac: no permission named the internet, nothing set ``Allowances.egress_port``, and the
plan carried no ``egress`` list, so the limit was on for no agent.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from plugins.blackbox.shields.files import mode as files_mode, sandbox
from plugins.blackbox.shields.files.sandbox import permissions
from plugins.blackbox.shields.files.sandbox.permissions import egress_ports

MAC = pytest.mark.skipif(sys.platform != "darwin", reason="macOS's internet limit (Linux limits agents its own way)")


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / ".hermes" / "blackbox"))
    return tmp_path


def _store(home):
    return home / ".hermes" / "blackbox" / "sandbox" / "egress-ports.json"


def test_each_agent_keeps_the_port_it_was_first_given():
    first, second = egress_ports.port_for("codex"), egress_ports.port_for("claude-code")
    assert (first, second) == (egress_ports.FIRST_PORT, egress_ports.FIRST_PORT + 1)
    assert egress_ports.port_for("codex") == first and egress_ports.assigned() == {"codex": first, "claude-code": second}


def test_a_bad_entry_is_dropped_alone_and_a_full_range_gives_no_port(home):
    store = _store(home)
    store.parent.mkdir(parents=True)
    store.write_text(json.dumps({"codex": 47801, "x": "47802", "y": 9700, "z": True, "twin": 47801}), encoding="utf-8")
    assert egress_ports.assigned() == {"codex": 47801}
    store.write_text(json.dumps({f"agent-{n}": egress_ports.FIRST_PORT + n for n in range(egress_ports.PORT_COUNT)}), encoding="utf-8")
    assert egress_ports.port_for("one-more") == 0


@MAC
def test_a_blocked_internet_gives_the_agent_its_port_and_an_allowed_one_none():
    internet = permissions.BY_ID["internet"]
    assert internet.controllable and internet.default is permissions.Mode.BLOCK   # DEC-142's safer default
    settings = permissions.current()
    assert permissions.allowances(settings, "codex", "").egress_port == egress_ports.port_for("codex")
    assert permissions.allowances(settings, "", "").egress_port == 0, "no agent: no port"


@MAC
def test_the_watch_plan_names_each_sandboxed_agents_port():
    mode = files_mode.build(enabled=True, protected=(), sandboxed=("codex", "claude-code"))
    rules = sandbox.egress_rules(mode)
    assert sorted((rule["digest"], rule["port"]) for rule in rules) == sorted(
        (agent, egress_ports.port_for(agent)) for agent in ("codex", "claude-code"))
    assert all(rule["allow"] == [] for rule in rules)
    assert sandbox.egress_rules(files_mode.build(enabled=True, protected=(), sandboxed=())) == []


@MAC
def test_an_agent_past_the_full_range_has_its_internet_closed_never_open(home):
    """BB-048: with every port taken, a blocked internet renders closed, not unlimited."""
    store = _store(home)
    store.parent.mkdir(parents=True)
    store.write_text(json.dumps({f"agent-{n}": egress_ports.FIRST_PORT + n for n in range(egress_ports.PORT_COUNT)}), encoding="utf-8")
    allowed = permissions.allowances(permissions.current(), "one-more", "")
    assert allowed.egress_port == 0 and allowed.internet_closed
    assert not permissions.allowances(permissions.current(), "agent-0", "").internet_closed


def test_ports_of_agents_no_longer_sandboxed_are_released(home):
    """BB-048: a range filled by agents since unchosen empties again; the kept agents keep their ports."""
    for agent in ("codex", "claude-code", "gemini"):
        egress_ports.port_for(agent)
    egress_ports.release(("claude-code",))
    assert egress_ports.assigned() == {"claude-code": egress_ports.FIRST_PORT + 1}
    assert egress_ports.port_for("cursor") == egress_ports.FIRST_PORT


#: A process id no process has (above macOS's and Linux's default limits).
GONE = 4_000_000


def _record(port: int, *ids: int) -> None:
    egress_ports.live_dir().mkdir(parents=True, exist_ok=True)
    (egress_ports.live_dir() / str(port)).write_text("".join(f"{each}\n" for each in ids), encoding="utf-8")


def test_a_released_agents_port_stays_reserved_while_an_agent_it_started_runs(home):
    """G17.1: an unchosen agent still running keeps its port (its profile names it); once it stops,
    the port is freed and its record goes with it."""
    port = egress_ports.port_for("codex")
    _record(port, GONE, os.getpid())
    egress_ports.release(())
    assert egress_ports.assigned() == {"codex": port}
    assert (egress_ports.live_dir() / str(port)).read_text(encoding="utf-8") == f"{os.getpid()}\n", "only running ids kept"
    _record(port, GONE)
    egress_ports.release(())
    assert egress_ports.assigned() == {} and not (egress_ports.live_dir() / str(port)).exists()


def test_a_live_record_that_can_not_be_read_keeps_its_port(home):
    port = egress_ports.port_for("codex")
    egress_ports.live_dir().mkdir(parents=True, exist_ok=True)
    (egress_ports.live_dir() / str(port)).write_text("1\n" * egress_ports.MAX_LIVE_BYTES, encoding="utf-8")
    egress_ports.release(())
    assert egress_ports.assigned() == {"codex": port}


ASSIGN = "import sys; from plugins.blackbox.shields.files.sandbox.permissions import egress_ports; print(egress_ports.port_for(sys.argv[1]))"


def test_agents_assigned_at_once_by_several_processes_never_share_a_port(home):
    """G17.1: the store has one writer at a time across processes."""
    env = {**os.environ, "HOME": str(home), "HERMES_HOME": str(home / ".hermes"), "BLACKBOX_HOME": str(home / ".hermes" / "blackbox")}
    started = [subprocess.Popen([sys.executable, "-c", ASSIGN, f"agent-{n}"], stdout=subprocess.PIPE, text=True, env=env)
               for n in range(12)]
    ports = [int(each.communicate(timeout=120)[0]) for each in started]
    assert len(set(ports)) == 12 and all(egress_ports.in_range(port) for port in ports)
    assert sorted(egress_ports.assigned().values()) == sorted(ports)


HOLD = """import fcntl, sys, time
handle = open(sys.argv[1], "rb")   # read-only, as an agent inside the sandbox can open it
fcntl.flock(handle, fcntl.LOCK_EX); print("held", flush=True); time.sleep(60)"""


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX flock")
def test_a_held_store_lock_never_hangs_an_assignment_or_a_release(home, monkeypatch):
    """Cycle 19 review: the lock file is readable in the sandbox and flock takes a read-only handle.
    A held lock gives no new port (the agent's internet closes) and frees nothing, within the bound."""
    monkeypatch.setattr(egress_ports, "LOCK_SECONDS", 0.2)
    port = egress_ports.port_for("codex")
    lock = egress_ports._store().with_suffix(".lock")
    holder = subprocess.Popen([sys.executable, "-c", HOLD, str(lock)], stdout=subprocess.PIPE, text=True)
    try:
        assert holder.stdout.readline().strip() == "held"
        assert egress_ports.port_for("claude-code") == 0
        assert egress_ports.port_for("codex") == port, "a stored port needs no lock"
        egress_ports.release(())
        assert egress_ports.assigned() == {"codex": port}
    finally:
        holder.kill()
        holder.wait()
