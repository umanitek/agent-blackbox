"""``blackbox dashboard`` — start the local dashboard (replacing a stale one on the port)."""

from __future__ import annotations

import argparse
import contextlib
import json
import logging
import os
import threading
import time
from typing import Any, Iterator
from .. import attach, audit
from . import platform
from ..kernel import code_identity, constants, process_guard
from ..kernel.bounded_files import atomic_write, file_lock, read_json_object
from ..kernel.host_secrets import reviewer_key

logger = logging.getLogger(__name__)

#: The dashboard's record of the process serving it, ``{pid, port}``, in ``blackbox_home()/agent-hooks``:
#: the hook runner takes a verdict only from that process (DEC-176). Inside Blackbox's home, a place
#: every agent is refused a write to (hooks and sandbox), so no agent writes its own pid into it.
DASHBOARD_RECORD_FILE = "dashboard.json"


#: How often the record's watcher looks whether the server holds its port yet.
SERVING_LOOK_SECONDS = 0.05
#: The lock one dashboard holds while it looks for another one and writes the record (:func:`_take_the_record`), and how
#: long that waits. WHY a bound: agents may read this folder, and a read-only handle is enough to hold the lock forever;
#: past it the dashboard goes on without the lock. Longer than :func:`_stop` can take, which runs under it.
RECORD_LOCK_FILE, RECORD_LOCK_SECONDS = "dashboard.lock", 10.0


def started_ticks(pid: str = "self") -> int | None:
    """When the process *pid* started, as the kernel keeps it (``/proc/<pid>/stat`` field 22, clock
    ticks since boot; None where there is no such file). The runner reads the same field
    (``protect.identity``, which imports nothing of the plugin): a pid reused by another program
    after the dashboard ended has another start time (review of DEC-176)."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as handle:
            return int(handle.read(4096).rsplit(b")", 1)[1].split()[19])
    except (OSError, ValueError, IndexError):
        return None


def started_at(pid: int) -> int | None:
    """When *pid* started, as this OS's hook runner compares it: the one reading for the record's writer and its readers."""
    ticks = started_ticks(str(pid))
    if ticks is not None:
        return ticks
    from .. import agent_hooks   # no /proc (macOS)
    return agent_hooks.process_facts.started(pid)


def record_dashboard(port: int, sockets: list | None = None) -> None:
    """Record this process as the dashboard on *port* (:data:`DASHBOARD_RECORD_FILE`): its pid and its
    start time — the hook runner takes a verdict only from the process this names (DEC-176) — and, where the OS
    marks sockets (Linux), each of its listening *sockets*' inode and cookie (``listeners``): the runner proves
    those from the kernel's socket table, since an undumpable dashboard's descriptors can not be read
    (BB-LINUX-PENDING-027e91)."""
    record = constants.blackbox_home() / "agent-hooks" / DASHBOARD_RECORD_FILE
    record.parent.mkdir(parents=True, exist_ok=True)
    row: dict[str, Any] = {"pid": os.getpid(), "port": port, "start": started_at(os.getpid())}
    if marks := platform.listener_marks(list(sockets or [])):
        row["listeners"] = marks
    atomic_write(record, json.dumps(row) + "\n")


def record_when_serving(server: Any) -> None:
    """Record this process as the dashboard once *server* (a ``uvicorn.Server``) holds its port, never
    before. WHY (review of DEC-176): a second ``blackbox dashboard`` that fails to bind (the port is
    taken) wrote its own pid over the running dashboard's record and then exited, so every hook call
    was judged here; until the record names the server that is listening the runner does the same."""
    def watch() -> None:
        pause = threading.Event()
        while not server.started and not server.should_exit:
            pause.wait(SERVING_LOOK_SECONDS)
        if server.started:
            _take_the_record(server)
    threading.Thread(target=watch, name="blackbox-dashboard-record", daemon=True).start()   # health: allow HX012 -- writes one file under Blackbox's home, no profile scope


def _take_the_record(server: Any) -> None:
    """Make *server*, which holds its port, the one dashboard agents and programs find (BB-222): with another one recorded
    on another port, the main dashboard (:func:`_is_main`) stops that one and any other ends itself.

    WHY the main one wins: an install, an upgrade and the system's service start it; when it gave way, an upgrade beside a
    dashboard on another port found nothing on its own port and was rolled back. WHY only here, after the bind: a main one
    that can not have its port (another program holds it) must not end the dashboard the person started on another one."""
    port = int(server.config.port)
    with _one_recorder():
        other = _running_elsewhere(port)
        if other and not _is_main(port):
            print(_already_runs(*other, port))
            server.should_exit = True
            return
        if other:
            print(f"Blackbox's dashboard on http://127.0.0.1:{other[1]} (pid {other[0]}) is stopped: only one runs at a time, "
                  f"and this is the main one.")
            _stop({other[0]})
        record_dashboard(port, [sock for each in getattr(server, "servers", []) for sock in each.sockets])
        from . import v1_routes
        v1_routes.publish(server.config.app, port)   # the key and engine.json, after bind (G2)


@contextlib.contextmanager
def _one_recorder() -> Iterator[None]:
    """One dashboard at a time looks for another one and writes the record: two that both looked first both wrote. Without
    the lock (held past :data:`RECORD_LOCK_SECONDS`, or its file unusable) the caller goes on, and the log says so."""
    with contextlib.ExitStack() as stack:
        try:
            held = stack.enter_context(file_lock(constants.blackbox_home() / "agent-hooks" / RECORD_LOCK_FILE, timeout_s=RECORD_LOCK_SECONDS))
        except OSError:
            held = False
        if not held:
            logger.warning("blackbox: the dashboard records itself without its lock, which another program holds or which can not be used")
        yield


def _is_main(port: int) -> bool:
    """Whether *port* is the configured one: the dashboard an install and the system's service start."""
    from .. import engine
    return port == int(engine.Wiring.settings_now().dashboard_port)


def serving(server: Any) -> None:
    """What the dashboard does once its server exists: it records itself once it holds its port, and it watches its
    own code (BB-112): under its launchd job or systemd unit it ends cleanly when an upgrade wrote new code, and the
    service starts the new code."""
    record_when_serving(server)
    code_identity.restart_when_stale(lambda: setattr(server, "should_exit", True), threading.Event(), name="the dashboard")


def cmd_dashboard(args: argparse.Namespace) -> int:
    code_identity.remember()   # the code this process starts with, before anything else is imported (BB-112)
    from .. import engine   # after remember(): the engine is code this process starts with too
    reviewer_key.move_out_of_config()
    cfg = engine.Wiring.settings_now()   # before any app exists: a fresh wiring's reading (I2)
    port = args.port or cfg.dashboard_port
    # Before the port is touched: where the system's service runs the dashboard, a start by hand goes through
    # it (dashboard/platform) — replacing the service's process would run the dashboard outside its limits.
    said = platform.start_through_service(port)
    if said == platform.HANDED:
        print(f"Blackbox's dashboard service started it on http://127.0.0.1:{port}")
        return 0
    if port != cfg.dashboard_port and (other := _running_elsewhere(port)):   # the main one takes over instead (_take_the_record)
        print(_already_runs(*other, port))
        return 1
    try:
        from .server import start_dashboard
    except Exception as exc:
        print(f"error: dashboard requires the [web] extra (fastapi/uvicorn): {exc}")
        return 1
    if not _replace_existing_dashboard(port):
        return 1
    try:
        report = attach.attach_all(hermes=True, openclaw=True, dry_run=False)
        newly = [r for r in report.get("hermes", []) + report.get("openclaw", []) if not r.get("already") and not r.get("error")]
        if newly:
            for row in report.get("hermes", []):
                if not row.get("already") and not row.get("error"):
                    attach.print_hermes_attach_row(row, "Auto-attached")
            for row in report.get("openclaw", []):
                if not row.get("already") and not row.get("error"):
                    attach.print_openclaw_attach_row(row, "Auto-attached")
            print("  Restart any running agent to activate.")
    except Exception as exc:
        logger.debug("dashboard auto-attach skipped: %s", exc)
    print(f"Starting Blackbox dashboard on http://127.0.0.1:{port} (Ctrl-C to stop)")
    # Before the app (and its change token) exists (L-S-52, L-S-51): an agent of the same user
    # outside the sandbox must not read this process's memory or make it dump core.
    guarded = process_guard.make_private()
    if guarded != process_guard.PRIVATE:
        logger.warning("the dashboard's memory is not kept from other programs of this user: %s", guarded)
    start_dashboard(port, prepare=serving)
    return 0


def _replace_existing_dashboard(port: int) -> bool:
    """Make ``port`` ours before binding: a Blackbox dashboard already on it is
    stopped (SIGTERM, then SIGKILL after 3 s) so re-running ``blackbox dashboard``
    restarts it; anything else holding the port is left alone and named, and
    this returns False. Never signals ourselves. Fail-open: any error proceeds
    to the bind, which surfaces the normal port-in-use error.

    Why the ownership check: the port is a shared machine resource, and the
    working rule is never to kill a process you did not start — a reboot script
    once held 9700 with another product's service."""
    pids = _listening_pids(port)
    if not pids and _port_answers(port):
        # The port answers and no holder could be named: a dashboard that made itself not dumpable
        # lists its socket with no pid (BB-LINUX-093 round 9, FIX-0559's symptom by a new route). Its
        # own record names it; with no record that matches, the port is held, never free (fail closed).
        recorded = _recorded_dashboard(port)
        if recorded is None:
            port_held(port, set())   # the same HIGH as a visible stranger (review FIX FIRST on 5dd3eb345f)
            print(f"error: port {port} is held by a program Blackbox can not name — Blackbox will not take it "
                  f"over. Start on another port: blackbox dashboard --port {port + 1}")
            return False
        pids = {recorded}
    if not pids:
        return True
    ours = {pid for pid in pids if _is_blackbox_dashboard(pid) or pid == _recorded_dashboard(port)}
    strangers = pids - ours
    if strangers:
        port_held(port, strangers)   # the dashboard's own observation: a HIGH finding, once per episode
        named = ", ".join(f"{pid} ({_process_name(pid)})" for pid in sorted(strangers))
        print(f"error: port {port} is held by pid {named}, which is not a Blackbox dashboard — "
              f"Blackbox will not stop it. Start on another port: blackbox dashboard --port {port + 1}")
        return False
    print(f"restarting: found existing dashboard on port {port} (pid {', '.join(str(p) for p in sorted(ours))}) — stopping it...")
    _stop(ours)
    return True


#: Where the dashboard keeps the last port-held episode it reported, and how long one lasts.
PORT_HELD_FILE = ("agent-hooks", "port-held.json")
PORT_HELD_EPISODE_SECONDS = 30 * 60
#: The finding a program holding the dashboard's port raises.
PORT_HELD_ID = "blackbox:dashboard-port-held"


def port_held(port: int, strangers: set[int]) -> bool:
    """Record a HIGH finding that *strangers* hold the dashboard's *port*, once per episode: the same
    holders inside :data:`PORT_HELD_EPISODE_SECONDS` are the same episode (a service restarting every
    few seconds raises one finding, not hundreds). True when a finding was recorded.

    WHY here (review of 0147ed3d6d): the dashboard SAW the port held, by its own lookup at start; a
    reason inside a hook event can come through the sandbox-writable hook spool and is never evidence."""
    mark = constants.blackbox_home().joinpath(*PORT_HELD_FILE)
    holders, now = sorted(strangers), time.time()
    last = read_json_object(mark) or {}
    if last.get("holders") == holders and now - float(last.get("at") or 0) < PORT_HELD_EPISODE_SECONDS:
        return False
    atomic_write(mark, json.dumps({"holders": holders, "port": port, "at": now}) + "\n")
    audit.record(event="dashboard_port_held", findings=[{
        "identifier": PORT_HELD_ID, "category": "self-protection", "severity": "high",
        "title": "Another program holds Blackbox's dashboard port", "tool_name": "dashboard", "matched": f"port {port}",
        "evidence": ((f"pid {', '.join(str(pid) for pid in holders)}" if holders else "a program Blackbox can not name (its "
                      "socket lists no pid)") + f" listens on {port}; the dashboard did not start")[:300],
        "confirmed": True, "source": "custom", "kind": "flag-only",
        "advice": ("Agents' hooks judge every call themselves while it does (slower, still checked). Find and stop "
                   f"that program, or start the dashboard on another port: blackbox dashboard --port {port + 1}"),
        "fields": {"port": port}}])
    return True


def stop_running_dashboard(port: int) -> list[int]:
    """Stop the Blackbox dashboard serving loopback ``port``, if one does; returns the pids stopped.

    For `blackbox uninstall`: setup starts the dashboard directly (its login service takes over at
    the next login), so removing the service does not stop it, and a dashboard left running
    re-creates $BLACKBOX_HOME. Same ownership rule as a restart: only a process whose own command
    line is ``… blackbox dashboard``; anything else on the port is left alone."""
    ours = sorted(pid for pid in _listening_pids(port) if _is_blackbox_dashboard(pid))
    if ours:
        _stop(set(ours))
    return ours


def _port_answers(port: int) -> bool:
    """Whether something accepts connections on loopback *port*."""
    import socket

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(0.2)
    try:
        return sock.connect_ex(("127.0.0.1", int(port))) == 0
    finally:
        sock.close()


def _live_record() -> tuple[int, int] | None:
    """``(pid, port)`` of the dashboard's own record (:data:`DASHBOARD_RECORD_FILE`), when that process
    still runs with the start time recorded (a reused pid is another program) and is not this one; None
    otherwise. The record is written only by a dashboard once it holds its port, in Blackbox's home,
    where no agent may write."""
    record = read_json_object(constants.blackbox_home() / "agent-hooks" / DASHBOARD_RECORD_FILE) or {}
    pid, port, start = record.get("pid"), record.get("port"), record.get("start")
    if not isinstance(pid, int) or not isinstance(port, int) or pid <= 0 or pid == os.getpid():
        return None
    now = started_at(pid)
    if start is None or now is None:   # not read then or now: the running program itself must be a Blackbox dashboard
        return (pid, port) if _is_blackbox_dashboard(pid) else None
    return (pid, port) if now == start else None


def _recorded_dashboard(port: int) -> int | None:
    """The pid of the recorded dashboard still running on *port* (:func:`_live_record`); None otherwise."""
    live = _live_record()
    return live[0] if live and live[1] == port else None


def _running_elsewhere(port: int) -> tuple[int, int] | None:
    """``(pid, port)`` of the recorded dashboard still running on ANOTHER port than *port*. WHY one at a time
    (BB-222): agents' hooks and programs find Blackbox by the one record a dashboard writes; a second one
    took it over, and they lost Blackbox when it ended."""
    live = _live_record()
    return live if live and live[1] != port else None


def _already_runs(pid: int, running: int, asked: int) -> str:
    return (f"error: Blackbox's dashboard already runs on http://127.0.0.1:{running} (pid {pid}). Only one runs at a time, because "
            f"agents and programs find Blackbox through it. Open that one, or stop it first to use port {asked}.")


def _listening_pids(port: int) -> set[int]:
    """Other processes listening on loopback ``port`` (empty when nothing answers or none can be named).

    WHY psutil, not ``lsof``: ``lsof`` is not on every machine (a plain Linux install has none), and
    without it the port's holder went unnamed, so the login service's dashboard could never take
    the port over from the one setup started and failed "address already in use" for good.
    psutil ships with the engine and reads the listeners itself on every OS."""
    if not _port_answers(port):
        return set()
    return {pid for pid in _listeners(int(port)) if pid != os.getpid()}


def _listeners(port: int) -> set[int]:
    """The pids with a TCP socket listening on *port*: the machine-wide table where this user may
    read it (Linux), else each process this user may look into (macOS lets only root read the
    table; a dashboard Blackbox may stop is always this user's own)."""
    try:
        import psutil
    except ImportError:   # pragma: no cover - psutil ships with Hermes
        return set()
    def listening(connections) -> set[int]:
        return {c.pid for c in connections if c.status == psutil.CONN_LISTEN and c.laddr and c.laddr.port == port and c.pid}
    try:
        return listening(psutil.net_connections(kind="tcp"))
    except (psutil.AccessDenied, OSError):
        pass
    found: set[int] = set()
    for process in psutil.process_iter():
        try:
            if any(c.status == psutil.CONN_LISTEN and c.laddr and c.laddr.port == port
                   for c in process.net_connections(kind="tcp")):
                found.add(process.pid)
        except (psutil.Error, OSError):   # gone or not ours to look into
            continue
    return found


def _is_blackbox_dashboard(pid: int) -> bool:
    """True only when the process's own command line is ``… blackbox dashboard``
    (how the installer, launchd and systemd all start it). Unknown = not ours."""
    tokens = _cmdline(pid)
    return "blackbox" in tokens and "dashboard" in tokens


def _cmdline(pid: int) -> list[str]:
    try:
        import psutil
    except ImportError:   # pragma: no cover - never a reason to kill
        return []
    try:
        return [os.path.basename(t) if i == 0 else t for i, t in enumerate(psutil.Process(pid).cmdline())]
    except (psutil.Error, OSError):   # gone or denied: unknown is never ours
        return []


def _process_name(pid: int) -> str:
    tokens = _cmdline(pid)
    return " ".join(tokens[:3]) if tokens else "unknown process"


def _stop(pids: set[int]) -> None:
    """SIGTERM each pid, wait up to 3 s, SIGKILL the stragglers. Best-effort."""
    import signal
    import time as _time

    for pid in pids:
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        except OSError as exc:
            logger.debug("dashboard auto-restart: SIGTERM %s failed: %s", pid, exc)
    try:
        import psutil
    except ImportError:   # pragma: no cover - fail open
        return
    alive: list[int] = []
    for _ in range(30):
        alive = [pid for pid in pids if psutil.pid_exists(pid)]
        if not alive:
            return
        _time.sleep(0.1)
    kill_signal = getattr(signal, "SIGKILL", signal.SIGTERM)
    for pid in alive:
        try:
            os.kill(pid, kill_signal)
        except OSError as exc:
            logger.debug("dashboard auto-restart: SIGKILL %s failed: %s", pid, exc)
