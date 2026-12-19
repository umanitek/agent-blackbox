"""The managed local DKG node: its sync settings, process and restarts.

Decides whether Blackbox manages the node, keeps its sync environment at the
installer's settings, and restarts it safely — through the service manager
when one supervises it (FIX-0014: never stop/start behind systemd's back).
"""

from __future__ import annotations

import argparse
import logging
from contextlib import contextmanager
import os
import psutil
import shutil
import subprocess
import time
from pathlib import Path
from typing import Dict, List, Optional
from ..kernel import constants, node_pause
from ..kernel.config import BlackboxConfig
from ..kernel.dkg_client import DkgClient, DkgError
from . import node_process, node_service, process_limits, store_port
# The node's sync profile lives in node_profile. These names stay reachable as
# managed_node.<name>: sync/command.py calls them through this module and tests
# patch them here.
from .node_profile import (
    _DKG_CONFIG_SYNC_SETTINGS,
    _DKG_ENV_ONLY_SETTINGS,
    _DKG_RECOVERY_SPEEDUPS,
    _DKG_STEADY_SYNC_SETTINGS,
    _managed_dkg_sync_mode_matches,
    _persisted_dkg_sync_settings,
    _set_persisted_dkg_sync_state,
    node_sync_settings,
)
from ..kernel.bounded_files import atomic_write, file_lock

logger = logging.getLogger(__name__)

#: The folder in the DKG home that the installer fills with the node's own pinned ``oxigraph`` on a
#: glibc Linux the node mistakes for musl (musl-tools' loader beside glibc's, BB-LINUX-052), and
#: that every start of the node puts on its PATH. The installer names the same folder
#: (``BLACKBOX_DKG_OXIGRAPH_PATH_DIR``); without it a node Blackbox restarts finds no store binary.
OXIGRAPH_PATH_FOLDER = "oxigraph-on-path"


def _uses_managed_dkg(cfg: BlackboxConfig, args: argparse.Namespace) -> bool:
    """Return whether this is a blocking sync for Blackbox's managed DKG."""
    return bool(
        getattr(args, "wait", False)
        and cfg.context_graph_id == constants.DEFAULT_CONTEXT_GRAPH_ID
        and cfg.graph_peer_id
        and Path(cfg.dkg_bin).is_file()
        and Path(cfg.dkg_home).is_dir()
    )


@contextmanager
def _managed_sync_lock():
    """Hold the one cross-process slot used by dashboard and manual syncs."""
    with file_lock(constants.blackbox_home() / "sync-window.lock", blocking=False) as acquired:
        yield acquired


def _dkg_sync_environment(cfg: BlackboxConfig) -> dict[str, str]:
    env = os.environ.copy()
    sync_settings = node_sync_settings(cfg)
    sync_settings.update(_persisted_dkg_sync_settings(cfg))
    env.update(sync_settings)
    env["DKG_HOME"] = str(cfg.dkg_home)
    env.setdefault("DKG_CATCHUP_MAX_CONCURRENT_PEERS", "1")
    env.setdefault("DKG_STORE_QUEUE_WAIT_TIMEOUT_MS", "300000")
    # No effect: the node reads neither of the next two (DKG 10.0.25 has its sync
    # round and durable-sync limits built in).
    env.setdefault("DKG_SYNC_TOTAL_TIMEOUT_MS", "1800000")
    env.setdefault("DKG_SWM_RECOVERY_TIMEOUT_MS", "3600000")
    _apply_process_limits(cfg, env)
    # Native DKG dependencies are tied to the Node ABI used at installation.
    # A dashboard launched from another runtime can have a different ``node``
    # first on PATH, so preserve the executable of the currently managed node.
    oxigraph_folder = Path(cfg.dkg_home) / OXIGRAPH_PATH_FOLDER
    if oxigraph_folder.is_dir():
        env["PATH"] = str(oxigraph_folder) + os.pathsep + env.get("PATH", "")
    node_executable = _managed_dkg_node_executable(cfg)
    if node_executable is not None:
        env["PATH"] = str(node_executable.parent) + os.pathsep + env.get("PATH", "")
    return env


def _apply_process_limits(cfg: BlackboxConfig, env: dict[str, str]) -> None:
    """Give a restarted node the heap / queue / projection limits the installer
    chose (PR #21 runtime-safety gap): the recorded ones, else the installer's
    defaults for this host. Fail-open: an unsizeable host keeps Node's default."""
    try:
        limits = process_limits.read_process_limits(cfg.dkg_home)
        limits = limits or process_limits.default_process_limits(env.get("NODE_OPTIONS", ""))
    except process_limits.ProcessLimitsError as exc:
        logger.warning("blackbox: DKG process limits unavailable, node keeps its defaults: %s", exc)
        return
    process_limits.apply_process_limits(env, limits)


def _managed_dkg_node_executable(cfg: BlackboxConfig) -> Optional[Path]:
    """Find the Node executable whose ABI matches the installed DKG runtime."""
    candidates: list[Path] = []

    def _candidate(value: object) -> None:
        if value:
            path = Path(str(value)).expanduser()
            if path not in candidates:
                candidates.append(path)

    # Only a process running this exact installation, never another DKG node
    # (daemon.pid alone can name a dead auto-spawned daemon, KI-312).
    for process in node_process.managed_daemons(cfg):
        try:
            _candidate((getattr(process, "info", None) or {}).get("exe") or process.exe())
        except (OSError, psutil.Error):
            continue

    marker = Path(cfg.dkg_home) / ".blackbox-node-path"
    try:
        _candidate(marker.read_text(encoding="utf-8-sig").strip())
    except OSError:
        pass
    nvm_bin = os.environ.get("NVM_BIN")
    if nvm_bin:
        _candidate(Path(nvm_bin) / ("node.exe" if os.name == "nt" else "node"))
    _candidate(shutil.which("node"))

    for executable in candidates:
        if not executable.is_file() or not _node_runtime_matches_dkg(executable, cfg):
            continue
        try:
            marker.parent.mkdir(parents=True, exist_ok=True)
            atomic_write(marker, str(executable.resolve()) + "\n")
        except OSError:
            pass
        return executable
    return None


def _node_runtime_matches_dkg(executable: Path, cfg: BlackboxConfig) -> bool:
    """Load the installed native SQLite binding before trusting a Node path."""
    dkg_bin = Path(cfg.dkg_bin).expanduser()
    native_package = dkg_bin.parent.parent / "better-sqlite3"
    if not native_package.is_dir():
        return False
    probe = (
        "const DB=require(process.argv[1]);"
        "const db=new DB(':memory:');db.close();"
    )
    try:
        result = subprocess.run(
            [str(executable), "-e", probe, str(native_package)],
            stdin=subprocess.DEVNULL, capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0


def _systemd_unit_of(pid: int, proc_root: Path = Path("/proc")) -> Optional[str]:
    """Return the systemd ``.service`` unit supervising *pid*, if any.

    Reads the process's cgroup (Linux only; ``None`` elsewhere or when the
    process is not inside a service unit, e.g. a detached daemon or a user
    shell). Example cgroup-v2 line: ``0::/system.slice/blackbox-dkg.service``.
    """
    try:
        lines = (proc_root / str(pid) / "cgroup").read_text(encoding="utf-8-sig").splitlines()
    except OSError:
        return None
    for line in lines:
        leaf = line.rsplit("/", 1)[-1].strip()
        if leaf.endswith(".service"):
            return leaf
    return None


def expected_node_settings(cfg: BlackboxConfig) -> dict[str, str]:
    """The settings a running node must have for a sync to skip the restart.

    A node supervised by a service manager is restarted through it, with the
    unit's own environment, so an environment-only switch the unit lacks can
    never be added by a restart. Counting it would restart that node on every
    hourly sync (the KI-059/KI-065 loop), so it is left out here and logged;
    re-running the installer writes it into the unit.
    """
    expected = node_sync_settings(cfg)
    pid = _daemon_pid(cfg)
    if not _runs_under_a_service(cfg, pid):
        return expected
    # A restart through the service starts the node with the SERVICE's environment again, so a
    # setting the service pins there (an environment value outranks config.json) can not be
    # changed by restarting — counting it restarted the node on every sync (KI-541, E2E full5
    # 2026-11-22: the LaunchAgent pins sync-on-connect for KI-044 while the snapshot profile asks
    # for it off). Env-only switches the unit lacks are the same case (KI-059/KI-065).
    pinned = _service_environment(pid)
    skipped = sorted(name for name in expected
                     if name in _DKG_ENV_ONLY_SETTINGS or (name in pinned and pinned[name] != expected[name]))
    if skipped:
        logger.warning(
            "blackbox: the DKG node runs under a service unit; %s can only be changed in the unit's "
            "environment — re-run the Blackbox installer to update the unit", ", ".join(skipped))
    return {name: value for name, value in expected.items() if name not in skipped}


def _service_environment(pid: Optional[int]) -> dict[str, str]:
    """The environment the service started the node *pid* with ({} when it can not be read)."""
    if pid is None:
        return {}
    try:
        return dict(psutil.Process(pid).environ())
    except (OSError, psutil.Error):
        return {}


def _runs_under_a_service(cfg: BlackboxConfig, pid: Optional[int]) -> bool:
    """Whether the running node *pid* was started by a service (so it has the service's environment)."""
    if pid is None:
        return False
    if _systemd_unit_of(pid) is not None:
        return True
    service = node_service.registered(cfg)
    return service is not None and service.owns(pid)


def _daemon_pid(cfg: BlackboxConfig) -> Optional[int]:
    """The managed node's live daemon pid (never a stale daemon.pid, KI-312), or None."""
    return node_process.managed_daemon_pid(cfg)


def _refuse_while_paused() -> None:
    """Raise while the node is paused to protect the disk (FIX-0624): only the disk floor starts it again."""
    why = node_pause.reason()
    if why:
        raise DkgError(f"the node is paused to protect the disk ({why}); {node_pause.HINT}")


def _restart_managed_dkg(cfg: BlackboxConfig) -> None:
    """Restart the managed node with bounded native reconciliation enabled (never while paused).
    A node supervised by a systemd unit is restarted THROUGH systemd. Running
    ``dkg stop``/``dkg start`` behind the unit's back kills the unit's main
    process (systemd records a failure and restarts it), and the unit's
    ``ExecStartPre`` ``dkg stop`` then kills the detached daemon this function
    just started, so the node flaps and in-flight syncs hit a dead API
    (KI-059/KI-065). A service REGISTERED for this install's node (the macOS LaunchAgent, or an
    enabled unit while no node runs under it) restarts it too: it cannot supervise a node started
    here, and launchd's copy then fails "Daemon already running" for ever (KI-426).
    """
    _refuse_while_paused()
    env = _dkg_sync_environment(cfg)
    command = str(cfg.dkg_bin)
    old_pid = _daemon_pid(cfg)
    unit = _systemd_unit_of(old_pid) if old_pid is not None else None
    service = node_service.systemd_unit(unit) if unit is not None else node_service.registered(cfg)
    if service is not None:
        # a node in the unit's cgroup is the unit's own: nothing stray to stop first
        _restart_through_service(cfg, service, None if unit is not None else old_pid, env, command)
        return
    try:
        _stop_managed_dkg(cfg, old_pid, env, command)
        env["NODE_OPTIONS"] = store_port.prepare(cfg.dkg_home, env.get("NODE_OPTIONS", ""))
        started = subprocess.run(
            [command, "start"],
            env=env,
            stdin=subprocess.DEVNULL, capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.SubprocessError, store_port.StorePortError) as exc:
        raise RuntimeError(f"could not restart the managed DKG node: {exc}") from exc

    if started.returncode != 0:
        detail = (started.stderr or started.stdout or "").strip()
        raise RuntimeError(
            "could not start the managed DKG node"
            + (f": {detail[-500:]}" if detail else "")
        )
    _wait_for_managed_dkg_ready(cfg, (started.stderr or started.stdout or "").strip())


def _restart_through_service(cfg: BlackboxConfig, service: node_service.NodeService, stray_pid: Optional[int],
                             env: dict[str, str], command: str) -> None:
    """Restart the node through *service* and wait until it answers.

    *stray_pid*: a running node that may have been started OUTSIDE the service (by an install or an
    older Blackbox), or None. Such a node is stopped first: the service's ``dkg start --foreground``
    refuses while it lives.
    """
    try:
        if stray_pid is not None and not service.owns(stray_pid):
            _stop_managed_dkg(cfg, stray_pid, env, command)
        _prepare_store_port_for_service(cfg, _daemon_pid(cfg))
        restarted = service.restart()
    except (OSError, subprocess.SubprocessError, store_port.StorePortError) as exc:
        raise RuntimeError(f"could not restart {service.name}: {exc}") from exc
    if restarted.returncode != 0:
        detail = (restarted.stderr or restarted.stdout or "").strip()
        raise RuntimeError(f"could not restart {service.name}" + (f": {detail[-500:]}" if detail else ""))
    _wait_for_managed_dkg_ready(cfg, "")


def _prepare_store_port_for_service(cfg: BlackboxConfig, pid: Optional[int]) -> None:
    """Before a service restart: the preload is in place. The service's OWN environment has to name it;
    when it does not, the store is not moved yet or (after an OLDER installer) out of reach: said here."""
    store_port.prepare(cfg.dkg_home)
    if pid is None or store_port.preloaded(_service_environment(pid).get("NODE_OPTIONS", ""), cfg.dkg_home):
        return
    if store_port.state(cfg.dkg_home) == store_port.LISTED:
        logger.error("blackbox: the DKG node's service was written by an older Blackbox installer, so the node can not reach "
                     "its store and stays down. Run the newest Blackbox installer once; the data is kept")
    elif store_port.SUPPORTED and store_port.state(cfg.dkg_home) == store_port.ORDINARY:
        logger.warning("blackbox: the DKG node's store is not on its listed port yet; run the Blackbox installer once")


def _stop_managed_dkg(cfg: BlackboxConfig, old_pid: Optional[int], env: dict[str, str], command: str) -> None:
    """Stop the node with ``dkg stop`` and wait until its process and API are gone (≤ 45 s).

    Raises RuntimeError when it does not finish stopping; OSError / SubprocessError from the
    stop command pass through to the caller.
    """
    subprocess.run(
        [command, "stop"],
        env=env,
        stdin=subprocess.DEVNULL, capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    # ``dkg stop`` can return after its ten-second API wait while the
    # worker is still draining sync jobs. Starting immediately then sees
    # the old PID and refuses with "Daemon already running". Wait for the
    # exact managed worker and API listener to disappear first.
    stopped = DkgClient.for_config(cfg)
    stop_deadline = time.monotonic() + 45
    while time.monotonic() < stop_deadline:
        pid_running = old_pid is not None and node_process.is_managed_daemon(cfg, old_pid)
        if not pid_running and not stopped.reachable(timeout=0.5):
            break
        time.sleep(0.5)
    else:
        raise RuntimeError("managed DKG node did not finish stopping")

    # A forced worker exit can leave its PID file behind. Remove it only
    # after proving that exact managed process is no longer alive.
    if old_pid is not None:
        if not node_process.is_managed_daemon(cfg, old_pid):
            try:
                (Path(cfg.dkg_home) / "daemon.pid").unlink()
            except FileNotFoundError:
                pass


#: How long a (re)started managed node may take to answer again. An empty store starts in
#: seconds, but a node holding the whole verified graph (~10M triples) spends ~100 s reopening
#: its store (bb-install-1022b, 2026-10-28) — a fixed 90 s made every update of a synced node
#: fail (KI-457). The default leaves room for the graph to grow; the installers read the same
#: setting, so one value governs every wait for a restarting node.
NODE_READY_WAIT_SECONDS = 300.0
NODE_READY_WAIT_ENV = "BLACKBOX_DKG_RUNTIME_WAIT_SECONDS"


def node_ready_wait_seconds() -> float:
    """The wait for a restarting node: ``BLACKBOX_DKG_RUNTIME_WAIT_SECONDS`` when it holds a
    positive number, else :data:`NODE_READY_WAIT_SECONDS` (a bad value never shortens it)."""
    raw = os.environ.get(NODE_READY_WAIT_ENV, "").strip()
    try:
        value = float(raw) if raw else NODE_READY_WAIT_SECONDS
    except ValueError:
        return NODE_READY_WAIT_SECONDS
    return value if value > 0 else NODE_READY_WAIT_SECONDS


def _wait_for_managed_dkg_ready(cfg: BlackboxConfig, detail: str) -> None:
    """Block until the node API answers ``status`` (:func:`node_ready_wait_seconds`), else
    RuntimeError naming the wait and how to lengthen it.

    *detail* is the start command's output, appended to the error for context.
    """
    client = DkgClient.for_config(cfg)
    wait_seconds = node_ready_wait_seconds()
    deadline = time.monotonic() + wait_seconds
    while time.monotonic() < deadline:
        try:
            client.status(timeout=2)
            return
        except DkgError:
            time.sleep(1)
    raise RuntimeError(
        f"managed DKG node did not become ready within {wait_seconds:g}s "
        f"(set {NODE_READY_WAIT_ENV} to wait longer)"
        + (f": {detail[-500:]}" if detail else "")
    )
