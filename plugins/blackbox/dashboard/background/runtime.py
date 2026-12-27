"""The dashboard-owned Agent Blackbox backend: one supervised ``hermes`` gateway process on 127.0.0.1:9121, run
from Blackbox's own chat profile while the dashboard runs, restarted when it exits, fail-open.

Pattern: **Active Object** — :class:`BlackboxRuntime` owns one daemon thread (:meth:`BlackboxRuntime.loop`) and the
state the Agents screen reads (:meth:`BlackboxRuntime.snapshot`). It only ever terminates the exact child it started;
an occupied port is a conflict, never a process to stop. Moved out of ``server.create_app`` as is (engine SDK I3).

Usage::

    runtime = BlackboxRuntime(managed=True)
    runtime.start()     # on dashboard startup (only when the dashboard manages it)
    runtime.snapshot()  # {"managed", "ready", "error", "pid", "profile", "host", "port"}
    runtime.stop()      # on shutdown
"""

from __future__ import annotations

import logging
import os
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from ... import attach
from ...kernel import constants
from ...kernel.host_command import hermes_argv

logger = logging.getLogger(__name__)

_BLACKBOX_PROFILE = constants.BLACKBOX_CHAT_PROFILE
_BLACKBOX_RUNTIME_HOST = "127.0.0.1"
_BLACKBOX_RUNTIME_PORT = 9121
_BLACKBOX_RESTART_DELAY_SEC = 2.0


def _blackbox_runtime_argv(port: int = _BLACKBOX_RUNTIME_PORT) -> list[str]:
    """Command for the dashboard-owned, profile-isolated Agent Blackbox backend."""
    return hermes_argv("--profile", _BLACKBOX_PROFILE, "serve", "--host", _BLACKBOX_RUNTIME_HOST,
                       "--port", str(int(port)), "--isolated")


def _blackbox_runtime_env() -> dict[str, str]:
    """Build a clean named-profile environment without changing the parent."""
    env = dict(os.environ)
    # The explicit --profile selector must win even when Blackbox itself was
    # launched from another Hermes profile.
    env.pop("HERMES_HOME", None)
    return env


def _port_is_listening(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, int(port)), timeout=0.2):
            return True
    except OSError:
        return False


class BlackboxRuntime:
    """The supervised backend's state and its supervisor thread (see the module doc)."""

    def __init__(self, managed: bool) -> None:
        self.managed = bool(managed)
        self._stop = threading.Event()
        self._state: dict[str, Any] = {"process": None, "thread": None, "ready": False, "error": "", "lock": threading.Lock()}

    def profile_dir(self) -> Path:
        try:
            from hermes_cli.profiles import get_profile_dir
        except ImportError:   # a Hermes that keeps it elsewhere: where every Hermes has put a named profile
            return constants.hermes_root() / "profiles" / _BLACKBOX_PROFILE
        return get_profile_dir(_BLACKBOX_PROFILE)

    def _set(self, **updates: Any) -> None:
        with self._state["lock"]:
            self._state.update(updates)

    def snapshot(self) -> dict[str, Any]:
        with self._state["lock"]:
            process = self._state.get("process")
            return {
                "managed": self.managed,
                "ready": bool(self._state.get("ready")),
                "error": str(self._state.get("error") or ""),
                "pid": process.pid if process is not None and process.poll() is None else None,
                "profile": _BLACKBOX_PROFILE,
                "host": _BLACKBOX_RUNTIME_HOST,
                "port": _BLACKBOX_RUNTIME_PORT,
            }

    def loop(self) -> None:
        """Keep one dashboard-owned Agent Blackbox backend alive, fail-open.

        This supervisor only terminates the exact ``Popen`` child it created.
        An occupied port is treated as a conflict; it never searches for or
        stops an unrelated process.
        """
        profile_dir = self.profile_dir()
        if not profile_dir.is_dir():
            self._set(error="Agent Blackbox profile is not installed")
            logger.warning("agent blackbox runtime: profile not found at %s", profile_dir)
            return
        log_dir = profile_dir / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        log_path = log_dir / "blackbox-dashboard-runtime.log"

        while not self._stop.is_set():
            if _port_is_listening(_BLACKBOX_RUNTIME_HOST, _BLACKBOX_RUNTIME_PORT):
                self._set(
                    ready=False,
                    error=f"Port {_BLACKBOX_RUNTIME_PORT} is already in use",
                )
                logger.warning(
                    "agent blackbox runtime: port %d is occupied; leaving its process untouched",
                    _BLACKBOX_RUNTIME_PORT,
                )
                self._stop.wait(_BLACKBOX_RESTART_DELAY_SEC)
                continue

            process = None
            try:
                with log_path.open("a", encoding="utf-8") as log_handle:
                    process = subprocess.Popen(
                        _blackbox_runtime_argv(),
                        cwd=str(attach.repo_root()),
                        env=_blackbox_runtime_env(),
                        stdin=subprocess.DEVNULL,
                        stdout=log_handle,
                        stderr=subprocess.STDOUT,
                    )
                    self._set(process=process, ready=False, error="")
                    logger.info(
                        "agent blackbox runtime: started pid %d on %s:%d",
                        process.pid,
                        _BLACKBOX_RUNTIME_HOST,
                        _BLACKBOX_RUNTIME_PORT,
                    )

                    deadline = time.monotonic() + 30.0
                    while (
                        not self._stop.is_set()
                        and process.poll() is None
                        and time.monotonic() < deadline
                    ):
                        if _port_is_listening(_BLACKBOX_RUNTIME_HOST, _BLACKBOX_RUNTIME_PORT):
                            self._set(ready=True, error="")
                            break
                        self._stop.wait(0.2)
                    else:
                        if process.poll() is None and not self._stop.is_set():
                            self._set(error="Agent Blackbox runtime did not become ready")

                    while not self._stop.is_set() and process.poll() is None:
                        self._stop.wait(0.5)
            except Exception as exc:  # health: allow BLE001 -- fail-open loop moved as is from server.create_app (I3): one bad turn never ends it
                self._set(ready=False, error=str(exc))
                logger.warning("agent blackbox runtime: failed to start: %s", exc)
            finally:
                if process is not None and process.poll() is None and self._stop.is_set():
                    # Only the child created above is in scope for shutdown.
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=2)
                exit_code = process.poll() if process is not None else None
                self._set(process=None, ready=False)
                if process is not None and not self._stop.is_set():
                    self._set(error=f"Agent Blackbox runtime exited with code {exit_code}")
                    logger.warning(
                        "agent blackbox runtime: pid %d exited with code %s; restarting",
                        process.pid,
                        exit_code,
                    )
            if not self._stop.is_set():
                self._stop.wait(_BLACKBOX_RESTART_DELAY_SEC)

    def start(self) -> None:
        """Start the supervisor thread (when the dashboard manages the backend)."""
        if not self.managed:
            return
        thread = threading.Thread(target=self.loop, name="agent-blackbox-runtime", daemon=True)
        self._set(thread=thread)
        thread.start()
        logger.info("agent blackbox runtime: supervisor started")

    def stop(self) -> None:
        """Stop the supervisor and the child it started (it still owns the final reap or kill)."""
        self._stop.set()
        with self._state["lock"]:
            process = self._state.get("process")
            thread = self._state.get("thread")
        if process is not None and process.poll() is None:
            # Wake the supervisor immediately; it still owns final reap/kill.
            process.terminate()
        if thread is not None:
            thread.join(timeout=6)
