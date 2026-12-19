"""The macOS agent sandbox closes the control sockets of the VM and container tools, not only Docker's
(LOOP-001 cycle 6, row N7 "other container and VM tools' sockets", gap G5.1;
plugins/blackbox/shields/files/sandbox/platform/macos/profile.py ``CONTAINER_SOCKETS`` /
``CONTAINER_SOCKET_GLOBS``).

Each socket makes something OUTSIDE the sandbox act for the agent, the same escape as Docker's
(KI-622): Lima's ``ssh.sock`` is an OpenSSH control master that runs commands in a VM which mounts
the home folder; Tart's ``control.sock`` is what ``tart exec`` uses; Colima's containerd, buildkitd
and incus sockets start containers; Podman's API socket lives under ``$TMPDIR``. The paths are the
tools' own (their source, read 2026-12-12: lima 2c5835f, colima 49dfe87, podman b0a7d0b, tart
8d593cd, rancher-desktop 5f8bf0f, minikube f8dc6e9df, multipass d95eb5d). They are closed while the
``docker`` permission is refused, and open with it, like Docker's.

BB-043: a Lima template forwards the guest's engine socket to ``<instance>/sock/`` (Lima's podman
template: ``~/.lima/podman/sock/podman.sock``), reached from inside before the fix.

A real Seatbelt run listens on each path under a temporary home (and in the real temporary
folders Podman uses), proves the connect works without the sandbox (LES-165), then refused
inside it and connected again for an agent allowed ``docker``. Multipass's socket is in
/var/run (root's to create): it is named by the list but not exercised here.

Red on the base fcc7e81d31: every new path connected from inside the sandbox.
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import tempfile
import threading
import uuid
from pathlib import Path

import pytest

from plugins.blackbox.shields.files.sandbox.permissions import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile

pytestmark = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                                reason="a real Seatbelt sandbox needs macOS")

#: One concrete path per tool and socket, under the home folder (relative).
HOME_SOCKETS = (
    ".lima/default/ssh.sock", ".lima/default/ha.sock", ".lima/default/ga.sock", ".lima/default/qmp.sock",
    ".lima/default/serial.sock", ".lima/podman/sock/podman.sock", ".colima/_lima/colima/sock/containerd.sock",
    "Library/Application Support/rancher-desktop/lima/0/sock/docker.sock",
    ".colima/docker.sock", ".colima/default/containerd.sock", ".colima/default/buildkitd.sock", ".colima/default/incus.sock",
    ".colima/_lima/colima/ssh.sock",
    ".local/share/containers/podman/machine/podman.sock",
    "Library/Application Support/rancher-desktop/lima/0/ssh.sock",
    ".tart/vms/dev/control.sock",
    ".minikube/machines/minikube/monitor",
)


@pytest.fixture
def home(monkeypatch):
    # A short home: a unix socket's path is at most 104 bytes on macOS.
    real = Path(tempfile.mkdtemp(prefix="bbv", dir="/tmp")).resolve()
    monkeypatch.setenv("HOME", str(real))
    yield real
    subprocess.run(["/bin/rm", "-rf", str(real)], check=False)


def _listen(path: Path) -> socket.socket:
    path.parent.mkdir(parents=True, exist_ok=True)
    server = socket.socket(socket.AF_UNIX)
    server.bind(str(path))
    server.listen(8)
    threading.Thread(target=lambda: [server.accept() for _ in range(8)], daemon=True).start()
    return server


CONNECT = ("import socket,sys\nfor p in sys.argv[1:]:\n s=socket.socket(socket.AF_UNIX)\n try:\n  s.connect(p); print('connected')\n"
           " except OSError as e: print('refused', e.errno)\n")


def _connect(profile: Path | None, paths: list[str]) -> list[str]:
    runner = [macos_profile.SANDBOX_EXEC, "-f", str(profile)] if profile else []
    done = subprocess.run([*runner, sys.executable, "-I", "-c", CONNECT, *paths], capture_output=True, text=True, timeout=60, check=False)
    return [line for line in done.stdout.splitlines() if line]


def _profile(home: Path, refused: frozenset[str]) -> Path:
    path = home / "agent.sb"
    path.write_text(macos_profile.render(build([], [], [], str(home / "canary")), "sha256:" + "0" * 64,
                                         Allowances(refused=refused)), encoding="utf-8")
    return path


@pytest.fixture
def podman_sockets():
    """Podman's API socket in the real temporary folders it uses ($TMPDIR/podman, /tmp/podman), under
    a name of the test's own; the podman folder is removed only when the test made it."""
    made, sockets = [], []
    # The person's own temporary folder (/var/folders/…/T), where podman puts it: the test runner's
    # TMPDIR is somewhere else.
    user_temp = subprocess.run(["/usr/bin/getconf", "DARWIN_USER_TEMP_DIR"], capture_output=True, text=True, check=True).stdout.strip()
    for folder in (Path(user_temp) / "podman", Path("/tmp/podman")):
        if not folder.exists():
            folder.mkdir()
            made.append(folder)
        sockets.append(folder / f"bb{uuid.uuid4().hex[:8]}-api.sock")
    yield sockets
    for path in sockets:
        path.unlink(missing_ok=True)
    for folder in made:
        folder.rmdir()


def test_vm_and_container_control_sockets_are_closed_unless_docker_is_allowed(home, podman_sockets):
    paths = [home / relative for relative in HOME_SOCKETS] + podman_sockets
    servers = [_listen(path) for path in paths]
    try:
        names = [str(path) for path in paths]
        assert _connect(None, names) == ["connected"] * len(names)   # each answers without the sandbox
        closed = _profile(home, frozenset({"docker"}))
        for _ in range(3):   # LES-138: a sandbox rule is proven by repeated runs
            seen = _connect(closed, names)
            assert seen == ["refused 1"] * len(names), [f"{name}: {what}" for name, what in zip(names, seen) if what != "refused 1"]
        assert _connect(_profile(home, frozenset()), names) == ["connected"] * len(names)
    finally:
        for server in servers:
            server.close()


def test_the_multipass_daemon_socket_is_named_in_both_spellings():
    assert {"/var/run/multipass_socket", "/private/var/run/multipass_socket"} <= set(macos_profile.CONTAINER_SOCKETS)
