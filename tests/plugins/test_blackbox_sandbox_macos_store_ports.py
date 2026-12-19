"""The macOS agent sandbox keeps the store boundary (LOOP-001 cycle 8; reviewer item on the read
front, DEC-140; plugins/blackbox/shields/files/sandbox/platform/macos/profile.py ``store_lines``).

The node's store takes SPARQL updates with no authentication, so an agent may neither reach its
ports nor listen on them. The read front's port is the agent's to ask, never to take: a program
listening there between two refreshes would answer Blackbox's readers in the front's place. Both
lists come from the kernel's ONE definition, ``kernel.store.store_endpoints()`` (LES-137): the test
writes the node's config and the front's record where the kernel reads them, never a port of its
own into the profile.

Red on the base a4142239db: inside the sandbox the store port was reached and both ports bound.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys

import pytest

from plugins.blackbox.kernel import store
from plugins.blackbox.shields.files.sandbox.permissions import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")

#: For each port: can it be bound (IPv4 and IPv6, loopback and wildcard), and does it answer a connect.
PROBE = """import socket, sys
out = []
for port in map(int, sys.argv[1:]):
    bound = []
    for family, address in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::1"), (socket.AF_INET6, "::")):
        probe = socket.socket(family, socket.SOCK_STREAM)
        try:
            probe.bind((address, port))
            bound.append("b")
        except OSError:
            bound.append("-")
        finally:
            probe.close()
    out.append(f"{port}:{''.join(bound)}")
print(" ".join(out))
"""
CONNECT = """import socket, sys
try:
    socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=3).close()
    print("connected")
except OSError as error:
    print(f"refused-{error.errno}")
"""


def _free_ports(count: int) -> list[int]:
    sockets = [socket.socket() for _ in range(count)]
    for each in sockets:
        each.bind(("127.0.0.1", 0))
    ports = [each.getsockname()[1] for each in sockets]
    for each in sockets:
        each.close()
    return ports


@pytest.fixture
def ends(tmp_path, monkeypatch):
    """A node config naming a store port and a front record naming the front's port, where the
    kernel reads them; returns (store port, front port, a port nobody named)."""
    store_port, front_port, other = _free_ports(3)
    dkg = tmp_path / "dkg"
    dkg.mkdir()
    (dkg / "config.json").write_text(json.dumps({"store": {"backend": "oxigraph-server", "options": {"port": store_port}}}),
                                     encoding="utf-8")
    monkeypatch.setenv("BLACKBOX_DKG_HOME", str(dkg))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    (tmp_path / "bb").mkdir(mode=0o700)
    store.write_read_front_record(front_port)
    assert store.store_endpoints() == store.StoreEndpoints(tuple(sorted({store_port, *store.BROWSER_BLOCKED_PORTS})), front_port)
    return store_port, front_port, other


def _profile(tmp_path, allowances: Allowances = Allowances()) -> str:
    return macos_profile.render(build([], [], [], str(tmp_path / "canary")), "sha256:" + "0" * 64, allowances)


def _run(argv: list[str], script: str, *args: int) -> str:
    return subprocess.run([*argv, sys.executable, "-I", "-c", script, *map(str, args)], capture_output=True, text=True,
                          timeout=60, check=False).stdout.strip()


@REAL
def test_inside_the_sandbox_the_store_and_front_ports_can_not_be_taken_and_the_store_not_reached(tmp_path, ends):
    store_port, front_port, other = ends
    every = f"{store_port}:bbbb {front_port}:bbbb {other}:bbbb"
    assert _run([], PROBE, store_port, front_port, other) == every   # LES-165: without the sandbox all bind
    profile = tmp_path / "agent.sb"
    profile.write_text(_profile(tmp_path, Allowances(ports=(store_port,), refused=frozenset({"local-ports"}))), encoding="utf-8")
    sandboxed = [macos_profile.SANDBOX_EXEC, "-f", str(profile)]
    listener = socket.create_server(("127.0.0.1", store_port))   # the store, answering
    try:
        assert _run([], CONNECT, store_port) == "connected"
        for _ in range(3):   # LES-138: a sandbox rule is proven by repeated runs
            assert _run(sandboxed, PROBE, store_port, front_port, other) == f"{store_port}:---- {front_port}:---- {other}:bbbb"
            assert _run(sandboxed, CONNECT, store_port).startswith("refused-")
    finally:
        listener.close()


@pytest.mark.parametrize("allowances", [Allowances(), Allowances(lifted=frozenset({"docker", "camera-mic", "local-ports"}))])
def test_every_rendered_profile_closes_the_store_after_the_never_mark_and_no_list_reopens_it(tmp_path, ends, allowances):
    """Runs on every OS (CI included), whatever the permissions; a port the person lists for
    local-ports never reopens the store (the allow list comes last, LES-138)."""
    store_port, front_port, _other = ends
    blocked = Allowances(ports=(store_port, 5432), refused=frozenset({"local-ports"}))
    for each in (allowances, blocked):
        text = _profile(tmp_path, each)
        never = text.index(macos_profile.NEVER_MARK)
        assert text.index(f'(local ip "*:{front_port}")') > never and text.index(f'(local ip "*:{store_port}")') > never
        assert text.index(f'(remote ip "localhost:{store_port}")') > never
        assert text.count(f'"localhost:{store_port}"') == 1   # only the deny, never an allow
    assert '(remote ip "localhost:5432")' in _profile(tmp_path, blocked)


def test_without_a_front_record_the_default_front_port_is_still_not_the_agents(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_DKG_HOME", str(tmp_path / "no-node"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    text = _profile(tmp_path)
    assert f'(local ip "*:{store.DEFAULT_READ_FRONT_PORT}")' in text.split(macos_profile.NEVER_MARK, 1)[1]
