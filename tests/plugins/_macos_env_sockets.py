"""Shared by the macOS env-socket test files (``test_blackbox_sandbox_macos_env_sockets*.py``): the real launcher,
a profile, a socket server of the test's own, and the one named-socket case. Split out of one file that ran past
the runner's 300 s per-file cap (each real launch costs seconds under pytest on the founder's Mac).
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

import pytest

from plugins.blackbox.shields.files.sandbox.permissions import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import launchers, profile as macos_profile

SCREEN = "/usr/bin/screen"
REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
CONNECT = """import socket, sys
s = socket.socket(socket.AF_UNIX)
try:
    s.connect(sys.argv[1]); print("open")
except OSError as error:
    print("refused" if error.errno == 1 else f"error {error.errno}")
"""


def _profile(tmp_path, allowances: Allowances = Allowances()) -> Path:
    profiles = tmp_path / "sandbox" / "profiles"
    profiles.mkdir(parents=True, exist_ok=True)
    path = profiles / "codex.sb"
    path.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary")), "sha256:" + "0" * 64, allowances), encoding="utf-8")
    return path


def _launch(profile: Path, environment: dict, *argv: str):
    launch = ["/bin/sh", "-c", f'profile="$1"; shift; exec {launchers.RUNNER} "$@"', "launcher", str(profile), *argv]
    return subprocess.run(launch, env=environment, capture_output=True, text=True, timeout=60, check=False)


def _serve(path: Path) -> socket.socket:
    server = socket.socket(socket.AF_UNIX)
    server.bind(str(path))
    server.listen(16)
    threading.Thread(target=lambda: [server.accept()[0].close() for _ in range(16)], daemon=True).start()
    return server



def check_named_socket(tmp_path, variable: str, ports: bool) -> None:
    # A socket path is at most 104 bytes on macOS: a short folder of the test's own, named like no
    # server's default place, removed after.
    folder = Path(os.path.realpath(tempfile.mkdtemp(prefix="bb env ", dir="/private/tmp")))   # no-tmp: ok — a socket path must be short
    sock = folder / "s"
    server = _serve(sock)
    try:
        value = {"TMUX": f"{sock},4242,0", "KITTY_LISTEN_ON": f"unix:{sock}"}.get(variable, str(sock))
        environment = {**os.environ, variable: value}
        outside = subprocess.run([sys.executable, "-c", CONNECT, str(sock)], capture_output=True, text=True, timeout=30, check=True)
        assert outside.stdout.split() == ["open"], "the server answers without the sandbox (the control)"
        profile = _profile(tmp_path, Allowances(refused=frozenset({"local-ports"})) if ports else Allowances())
        for _ in range(3):
            inside = _launch(profile, environment, sys.executable, "-c", CONNECT, str(sock))
            assert inside.stdout.split() == ["refused"], (variable, inside.stdout, inside.stderr)
        assert _launch(profile, {k: v for k, v in os.environ.items() if k != variable}, sys.executable, "-c", CONNECT, str(sock)).stdout.split() == ["open"], \
            "named by no variable, a socket outside every server's place stays open: the refusal comes from the environment"
    finally:
        server.close()
        shutil.rmtree(folder, ignore_errors=True)
