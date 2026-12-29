"""The REAL v1 app on a loopback port, for tests that must meet the engine itself, not a fake: the ONE helper that
serves it. Test support only.

Usage::

    from _real_engine import real_engine

    pytestmark = pytest.mark.integration

    def test_x(tmp_path, request):
        with real_engine(tmp_path, request) as home:     # the engine's Blackbox home: engine.json and the owner key
            bb = blackbox.connect(home=home)

``real_engine`` runs the app as its own process (it does not share pytest's interpreter lock), with a temp ``HOME``,
``HERMES_HOME`` and ``BLACKBOX_HOME``. A suite that has to reach inside the engine while it serves (stand in for one
of its parts, record what it was sent) serves it in the test's own process instead::

    monkeypatch.setenv("BLACKBOX_HOME", str(home))
    app = server.create_app()
    with ServedApp(app, v1_routes.publish, request) as served:   # served.port; served.stop() takes it down early
        ...

Either way the app runs under uvicorn on a free 127.0.0.1 port with none of the dashboard's start-up loops
(``lifespan="off"``), and its port is published as the real post-bind step does (``v1_routes.publish``: engine.json and
the key file). ``real_engine`` judges every caller as one plain program (``/usr/bin/bench``).

WHY both refuse (:class:`NotAnIntegrationTest`) in a test not marked ``integration``, before they bind a port or
start a process (LES-120): they start Blackbox's own app, which never runs on a person's own machine; such a test runs
on the test VM (``-m integration``).
"""

from __future__ import annotations

import contextlib
import os
import select
import subprocess
import sys
import threading
from pathlib import Path
from typing import Callable, Iterator, Protocol

import uvicorn

REPO = Path(__file__).resolve().parents[2]
LOOPBACK = "127.0.0.1"
START_SECONDS = 60
STOP_SECONDS = 10
INTEGRATION = "integration"
ENGINE = r"""
import sys
sys.path.insert(0, sys.argv[1])
sys.path.append(sys.argv[2])   # this helper's folder, after the repo: none of its test folders shadows a module
from _real_engine import ServedApp
from plugins.blackbox.dashboard import server, v1_routes
from plugins.blackbox import agent_hooks
v1_routes.scope.asker_of = lambda _request: agent_hooks.Asker(pid=1, program="/usr/bin/bench", signer="", agent="",
                                                              read=True)
app = server.create_app()
with ServedApp(app, v1_routes.publish, None):
    print("ready", flush=True)
    sys.stdin.readline()
"""


class NotAnIntegrationTest(RuntimeError):
    """The real app was asked for by a test that is not marked ``integration``."""


class _Node(Protocol):
    def get_closest_marker(self, name: str) -> object: ...


class _Request(Protocol):
    """The part of pytest's ``request`` fixture the gate reads."""

    node: _Node


def require_integration(request: _Request | None) -> None:
    """Raise :class:`NotAnIntegrationTest` unless *request*'s test is marked ``integration``. ``None`` only inside
    the engine process ``real_engine`` starts, which its own caller's mark already let through."""
    if request is not None and request.node.get_closest_marker(INTEGRATION) is None:
        raise NotAnIntegrationTest("a test that starts Blackbox's own app is marked integration and runs on the test "
                                   "VM only (-m integration)")


def free_port() -> int:
    """A loopback port free right now (the OS picks it)."""
    import socket
    with socket.socket() as probe:
        probe.bind((LOOPBACK, 0))
        return probe.getsockname()[1]


class ServedApp:
    """*app* served on a free loopback port in a daemon thread of this process, its port published with
    ``publish(app, port)``. A context manager; ``stop()`` takes it down early (idempotent), ``port`` stays known."""

    def __init__(self, app: object, publish: Callable[[object, int], None], request: _Request | None):
        require_integration(request)
        self.port = free_port()
        self._server = uvicorn.Server(uvicorn.Config(app, host=LOOPBACK, port=self.port, lifespan="off",
                                                     log_level="error"))
        self._thread = threading.Thread(target=self._server.run, name="blackbox-real-engine", daemon=True)
        self._thread.start()
        pause = threading.Event()
        for _ in range(START_SECONDS * 100):   # never wait on an engine that hangs
            if self._server.started or not self._thread.is_alive():
                break
            pause.wait(0.01)
        if not self._server.started:
            self.stop()
            raise AssertionError("the engine did not start in time")
        publish(app, self.port)

    @property
    def running(self) -> bool:
        return self._thread.is_alive()

    def stop(self) -> None:
        self._server.should_exit = True
        self._thread.join(timeout=STOP_SECONDS)

    def __enter__(self) -> ServedApp:
        return self

    def __exit__(self, *_exc) -> None:
        if self.running:
            self.stop()


@contextlib.contextmanager
def real_engine(tmp_path: Path, request: _Request) -> Iterator[Path]:
    """The engine running as its own process on a temp home under *tmp_path*; yields its Blackbox home and stops it
    after. *request* is the test's (or its fixture's) pytest ``request``: its test must be marked ``integration``."""
    require_integration(request)
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path), "HERMES_HOME": str(tmp_path / "hermes"),
           "BLACKBOX_HOME": str(tmp_path / "blackbox"), "TZ": "UTC"}
    (tmp_path / "blackbox").mkdir()
    process = subprocess.Popen([sys.executable, "-c", ENGINE, str(REPO), str(Path(__file__).resolve().parent)],
                               env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        ready, _, _ = select.select([process.stdout], [], [], START_SECONDS)   # never wait on an engine that hangs
        assert ready and process.stdout.readline().strip() == "ready", "the engine did not start in time"
        yield tmp_path / "blackbox"
    finally:
        process.communicate("stop\n", timeout=START_SECONDS)


__all__ = ["NotAnIntegrationTest", "ServedApp", "free_port", "real_engine", "require_integration"]
