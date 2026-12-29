"""A local database's socket file in ``/tmp`` is closed in each macOS agent sandbox, as its port is.

"Services on this Mac" closes the database's port while the agent's internet is limited; the same database also listens on
a socket file in ``/tmp``, which stayed open. A database is reached by a port the person lists, and by nothing else.

The servers here are the test's own, at a port number no database uses, and are removed after.
"""

from __future__ import annotations

import os
import re
import socket
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from plugins.blackbox.shields.files.sandbox.permissions import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile, session_servers, strict

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
TMP = "/private/tmp"   # no-tmp: ok — the databases' own default place is what is tested
NUMBER = f"{os.getpid()}9"
NAMES = (f".s.PGSQL.{NUMBER}", f"mysql_{NUMBER}.sock", f"mongodb-{NUMBER}.sock", f"mariadb-{NUMBER}.sock")
CONNECT = "import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); print(s.recv(9).decode())"
#: Moves the socket file to a name of the agent's own first, then connects to it there.
MOVE_THEN_CONNECT = "import os,sys; os.rename(sys.argv[1], sys.argv[2]); sys.argv[1] = sys.argv[2]\n" + CONNECT
LINK_THEN_CONNECT = "import os,sys; os.link(sys.argv[1], sys.argv[2]); sys.argv[1] = sys.argv[2]\n" + CONNECT
SYMLINK_THEN_CONNECT = "import os,sys; os.symlink(sys.argv[1], sys.argv[2]); sys.argv[1] = sys.argv[2]\n" + CONNECT


@pytest.fixture
def serve():
    """``serve(path)``: a server of the person's, answering ``hello`` on the socket file *path*."""
    running = []

    def start(path: str) -> str:
        server = socket.socket(socket.AF_UNIX)
        server.bind(path)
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
        running.append((server, path))
        return path
    yield start
    for server, path in running:
        server.close()
        Path(path).unlink(missing_ok=True)


def _run(profile: Path | None, code: str, *args: str, cwd: Path | None = None) -> subprocess.CompletedProcess:
    argv = [macos_profile.SANDBOX_EXEC, "-f", str(profile)] if profile else []
    return subprocess.run([*argv, sys.executable, "-c", code, *args], capture_output=True, text=True, timeout=30, check=False, cwd=cwd)


def _profile(tmp_path: Path, **chosen) -> Path:
    path = tmp_path / "agent.sb"
    path.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary")), "sha256:" + "0" * 64,
                                         Allowances(agent="claude-code", **chosen)), encoding="utf-8")
    return path


@REAL
@pytest.mark.parametrize("chosen", [{}, {"egress_port": 47811}, {"egress_port": 47811, "ports": (5432,)}, {"refused": frozenset({strict.PERMISSION})}],
                         ids=["internet open", "limited", "its port listed", "strict"])
@pytest.mark.parametrize("name", NAMES)
def test_a_databases_socket_in_tmp_is_closed(serve, tmp_path, name, chosen):
    place, profile = serve(f"{TMP}/{name}"), _profile(tmp_path, **chosen)
    assert _run(None, CONNECT, place).stdout == "hello\n", "the control: it answers outside"
    for code in (CONNECT, MOVE_THEN_CONNECT, LINK_THEN_CONNECT, SYMLINK_THEN_CONNECT):
        inside = _run(profile, code, place, "own", cwd=tmp_path)   # a relative name: a socket path is at most 104 bytes
        (tmp_path / "own").unlink(missing_ok=True)
        assert "not permitted" in inside.stderr and "hello" not in inside.stdout, inside
    assert _run(None, CONNECT, place).stdout == "hello\n", "and it is still there"


@REAL
def test_a_database_the_agent_starts_in_a_folder_of_its_own_works(serve, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)   # a socket path is at most 104 bytes: a relative one is enough
    serve(".s.PGSQL.5432")
    assert _run(_profile(tmp_path), CONNECT, ".s.PGSQL.5432").stdout == "hello\n"


def test_each_databases_own_default_name_is_closed_and_nothing_near_it():
    lines = session_servers.database_socket_lines()
    assert all(line in macos_profile.render(build([], [], [], "/x/canary")) for line in lines)
    closed = [re.compile(body.replace('\\"', '"')) for body in re.findall(r'\(regex #"(.*?)"\)', lines[0])]
    for name in (".s.PGSQL.5432", ".s.PGSQL.5433.lock", "mysql.sock", "mysqlx.sock", "mysql_3306.sock", "mariadb.sock", "mongodb-27017.sock"):
        assert any(each.search(f"{TMP}/{name}") for each in closed), name
    for name in ("mysql-dump.sql", "mariadb.log", "mongodb.log", "app.sock", "project/mysql.sock"):
        assert not any(each.search(f"{TMP}/{name}") for each in closed), name
