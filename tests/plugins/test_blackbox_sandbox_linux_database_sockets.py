"""A local database's default socket is closed in every Linux agent sandbox (the macOS twin:
``test_blackbox_sandbox_macos_database_sockets.py``).

A database is reached by its port, which the person controls with "Services on this computer"; its socket file was a
second way that no setting covered. These sockets live in SYSTEM folders and ``/tmp``, where the drift test of the
runtime folder never looks, so this is their own named list (LES-207).

The last test runs the real launcher (``tests/plugins/_blackbox_linux_live.py``) on servers of its own.
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from plugins.blackbox.shields.files.sandbox.permissions import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.linux import profile
from tests.plugins._blackbox_linux_live import cannot_run, live_launcher
from tests.plugins.test_blackbox_sandbox_linux_session_sockets import _hidden

RUNTIME = "/run/user/1000"
#: Where each server listens as its own source or a distribution's package sets it up.
SOCKETS = {
    "Postgres (Debian, Fedora, Arch)": "/run/postgresql/.s.PGSQL.5432",
    "Postgres (by its older name)": "/var/run/postgresql/.s.PGSQL.5433",
    "Postgres (its source's default)": "/tmp/.s.PGSQL.5432",
    "MySQL and MariaDB (Debian, Arch)": "/run/mysqld/mysqld.sock",
    "MySQL (by its older name)": "/var/run/mysqld/mysqld.sock",
    "MySQL's X protocol": "/var/run/mysqld/mysqlx.sock",
    "MySQL and MariaDB (openSUSE)": "/run/mysql/mysql.sock",
    "MySQL and MariaDB (Fedora, RHEL)": "/var/lib/mysql/mysql.sock",
    "MySQL's X protocol (Fedora, RHEL)": "/var/lib/mysql/mysqlx.sock",
    "MySQL (its source's default)": "/tmp/mysql.sock",
    "MariaDB (its own name)": "/tmp/mariadb.sock",
    "MongoDB": "/tmp/mongodb-27017.sock",
}
CONNECT = "import socket,sys; s=socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect(sys.argv[1]); print(s.recv(9).decode())"


def _never(tmp_path: Path, allowances: Allowances = Allowances()) -> list[str]:
    places = build([], [], [], str(tmp_path / "canary"), is_folder=lambda _path: False)
    lines = profile.render(places, allowances=allowances, home=str(tmp_path), runtime=RUNTIME).splitlines()
    return lines[lines.index(profile.NEVER_MARK):]


@pytest.mark.parametrize("allowances", [Allowances(), Allowances(refused=frozenset({"local-ports"}), ports=(5432, 3306))],
                         ids=["local services open", "its port listed"])
@pytest.mark.parametrize("server", SOCKETS)
def test_a_databases_default_socket_is_closed_whatever_the_permissions_say(tmp_path, server, allowances):
    assert _hidden(SOCKETS[server], _never(tmp_path, allowances)), server


def test_what_is_beside_a_databases_socket_stays_the_agents_to_use(tmp_path):
    lines = _never(tmp_path)
    for path in ("/tmp/mysql-dump.sql", "/tmp/mongodb.log", "/tmp/app.sock", "/run/app/app.sock", "/var/lib/mysql", "/tmp", "/run",
                 "/run/systemd/userdb", str(tmp_path / "project/.s.PGSQL.5432")):
        assert not _hidden(path, lines), path


def test_a_listed_port_stays_listed(tmp_path):
    """The port is the way in the person controls; closing the socket does not touch it."""
    places = build([], [], [], str(tmp_path / "canary"), is_folder=lambda _path: False)
    text = profile.render(places, allowances=Allowances(refused=frozenset({"local-ports"}), ports=(5432,)), home=str(tmp_path), runtime=RUNTIME)
    assert "allow-port 5432" in text.splitlines()


@pytest.fixture
def serve():
    """``serve(path)``: a server answering ``hello`` on the socket *path*; it and any folder made for it are removed after."""
    servers, made = [], []

    def start(path: str) -> str:
        folder = Path(path).parent
        if not folder.exists():
            folder.mkdir()
            made.append(folder)
        server = socket.socket(socket.AF_UNIX)
        server.bind(path)
        os.chmod(path, 0o777)   # as a database's own is: who may log in is its own decision
        server.listen(8)

        def answer() -> None:
            while True:
                try:
                    client, _ = server.accept()
                    client.sendall(b"hello")
                    client.close()
                except OSError:
                    return   # the test is over
        threading.Thread(target=answer, daemon=True).start()
        servers.append((server, path))
        return path
    yield start
    for server, path in servers:
        server.close()
        Path(path).unlink(missing_ok=True)
    for folder in made:
        folder.rmdir()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="a real Linux sandbox needs Linux")
@pytest.mark.parametrize("folder", ["/run/postgresql", "/run/mysqld"])
def test_a_real_sandboxed_program_can_not_connect(serve, tmp_path_factory, folder):
    launcher = live_launcher()
    if not os.access(folder if os.path.isdir(folder) else "/run", os.W_OK):
        cannot_run(f"this account can not start a server in {folder}")
    name = f"mysqld-{os.getpid()}.sock" if "mysql" in folder else f".s.PGSQL.{os.getpid()}"
    path = serve(f"{folder}/{name}")
    home = tmp_path_factory.mktemp("home")
    policy = home / "blackbox" / "sandbox" / "agent.policy"   # the launcher takes a policy only from such a folder
    policy.parent.mkdir(parents=True, mode=0o700)
    policy.write_text(profile.render(build([], [], [], str(home / "canary")), "sha256:" + "0" * 64, home=str(home), runtime=RUNTIME),
                      encoding="utf-8")
    connect = [sys.executable, "-c", CONNECT, path]
    assert subprocess.run(connect, capture_output=True, text=True, timeout=30, check=False).stdout == "hello\n", "the control: it answers outside"
    inside = subprocess.run([launcher, "run", "--policy", str(policy), "--", *connect], capture_output=True, text=True, timeout=60, check=False)
    assert "PermissionError" in inside.stderr and "hello" not in inside.stdout, inside
    own = home / "own.sock"
    serve(str(own))
    mine = subprocess.run([launcher, "run", "--policy", str(policy), "--", sys.executable, "-c", CONNECT, str(own)], capture_output=True,
                          text=True, timeout=60, check=False)
    assert mine.stdout.endswith("hello\n"), "a server in a folder of the agent's own still answers"
