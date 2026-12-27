"""With the internet limit on, a macOS agent reaches the usual dev-server ports (BB-382, DEC-457).

The limit closes this Mac's own ports too, so an agent could not reach the server it had started itself: running a test or a
dev server failed with the default settings.

Contracts, through the REAL launcher and Seatbelt, with a stand-in for the root helper's list (LES-138: 3 runs):
* the agent reaches its own server on a port of the short list, over TCP; every other port and every other host stays refused;
* a listed port that another program holds when the agent starts stays closed, one that its own launches hold is open;
* without a fresh, whole list from the helper nothing opens, and the terminal says so;
* nothing opens while "Services on this Mac" is blocked, and never SSH's, the store's or blocked Docker's port.
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from plugins import blackbox as plugin
from plugins.blackbox.shields.files.sandbox.permissions import Allowances, dev_ports
from plugins.blackbox.shields.files.sandbox.permissions.catalogue import BY_ID
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import launchers, profile as macos_profile
from plugins.blackbox.shields.files.sandbox.platform.macos.launch import smart_ports

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
#: Inside the sandbox: ``serve:PORT`` starts a server and connects to it, ``PORT`` connects, ``udp:PORT`` sends, ``out`` dials a
#: documentation address (TEST-NET-1: no host answers there, so only a refusal by the sandbox ends at once).
AGENT = """import errno, socket, sys
def answer(act):
    try:
        act(); return "open"
    except OSError as error:
        return "refused" if error.errno == errno.EPERM else type(error).__name__
def connect(host, port):
    socket.create_connection((host, port), timeout=2).close()
kept = []
for word in sys.argv[1:]:
    kind, _, port = word.rpartition(":")
    if kind == "serve":
        server = socket.socket(); server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", int(port))); server.listen(4); kept.append(server)
    if word == "out":
        print(answer(lambda: connect("192.0.2.1", 443)))
    elif kind == "udp":
        print(answer(lambda: socket.socket(type=socket.SOCK_DGRAM).sendto(b"x", ("127.0.0.1", int(port)))))
    else:
        print(answer(lambda: connect("127.0.0.1", int(port))))
"""


def _listen() -> tuple[socket.socket, int]:
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(16)

    def serve() -> None:
        while True:
            try:
                server.accept()[0].close()
            except OSError:
                return
    threading.Thread(target=serve, daemon=True).start()
    return server, server.getsockname()[1]


def _free() -> int:
    server, port = _listen()
    server.close()
    return port


@pytest.fixture
def listed(monkeypatch) -> list[int]:
    """The short list, as three ports free on this Mac now (the real ones may be in use)."""
    ports = [_free() for _ in range(3)]
    monkeypatch.setattr(dev_ports, "DEV_PORTS", tuple(ports))
    return ports


LIMITED = Allowances(internet_closed=True)   # the limit's rules, with no proxy to stand in for


def _launch(tmp_path, held, *words, allowances: Allowances = LIMITED, owner: int | None = None, age: int = 0) -> subprocess.CompletedProcess:
    """Runs :data:`AGENT` as Codex; *held*: the lines of the helper's list, None for no list."""
    profiles = tmp_path / "sandbox" / "profiles"
    profiles.mkdir(parents=True, exist_ok=True)
    profile = profiles / "codex.sb"
    profile.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary")), "sha256:" + "0" * 64, allowances), encoding="utf-8")
    snapshot = tmp_path / "listening-ports"
    if held is not None:
        snapshot.write_text("".join(f"{line}\n" for line in held), encoding="utf-8")
        os.utime(snapshot, (time.time() - age,) * 2)
    runner = launchers.runner(lsof="/usr/bin/false", owner=os.getuid() if owner is None else owner, listening=str(snapshot))
    return subprocess.run(["/bin/sh", "-c", f'profile="$1"; shift; exec {runner} "$@"', "launcher", str(profile), sys.executable, "-c", AGENT,
                           *map(str, words)], capture_output=True, text=True, timeout=60, check=False)


@REAL
@pytest.mark.parametrize("run", range(3))
def test_the_agent_reaches_the_server_it_started_and_nothing_else(tmp_path, listed, run):
    other, other_port = _listen()
    try:
        done = _launch(tmp_path, ["47800"], f"serve:{listed[0]}", f"serve:{_free()}", other_port, 22, f"udp:{listed[1]}", "out")
        assert done.stdout.split() == ["open", "refused", "refused", "refused", "refused", "refused"], (done.stdout, done.stderr)
        assert smart_ports.DEV_CLOSED not in done.stderr
    finally:
        other.close()


@REAL
def test_it_does_with_the_limit_as_it_ships_through_the_proxy_port(tmp_path, listed):
    proxy, port = _listen()
    try:
        done = _launch(tmp_path, [port], f"serve:{listed[0]}", port, _free(), "out", allowances=Allowances(egress_port=port))
        assert done.stdout.split() == ["open", "open", "refused", "refused"], (done.stdout, done.stderr)
    finally:
        proxy.close()


@REAL
@pytest.mark.parametrize("run", range(3))
def test_a_listed_port_another_program_holds_stays_closed_and_its_own_is_open(tmp_path, listed, monkeypatch, run):
    (theirs, taken), (own, mine) = _listen(), _listen()
    monkeypatch.setattr(dev_ports, "DEV_PORTS", (taken, mine, listed[0]))
    try:
        done = _launch(tmp_path, [taken, f"{mine} {_profile_id('codex')}"], taken, mine, f"serve:{listed[0]}")
        assert done.stdout.split() == ["refused", "open", "open"], (done.stdout, done.stderr)
        shared = _launch(tmp_path, [mine, f"{mine} {_profile_id('codex')}"], mine)
        assert shared.stdout.split() == ["refused"], "held by its own launch AND another program"
    finally:
        theirs.close()
        own.close()


def _profile_id(name: str) -> int:
    done = subprocess.run(["/usr/bin/cksum"], input=name.encode(), capture_output=True, check=True)
    return int(done.stdout.split()[0]) % 2 ** smart_ports.AGENT_ID_BITS


@REAL
@pytest.mark.parametrize("held, how", [(None, {}), (["47800"], {"owner": os.getuid() + 1}), (["47800"], {"age": smart_ports.STALE_SECONDS + 5}),
                                       (["47800"], {"age": -600}), (["47800", "cut 2005"], {}), ([], {})],
                         ids=["no list", "not root's", "old", "from the future", "cut", "empty"])
def test_without_a_fresh_whole_list_nothing_opens_and_it_is_said(tmp_path, listed, held, how):
    done = _launch(tmp_path, held, f"serve:{listed[0]}", **how)
    assert done.stdout.split() == ["refused"], (done.stdout, done.stderr)
    assert f"blackbox: {smart_ports.DEV_CLOSED}" in done.stderr


def _marked(allowances: Allowances, store_ports: tuple[int, ...] = ()) -> list[str]:
    return [line for line in macos_profile.port_lines(allowances, store_ports) if line.startswith(smart_ports.DEV_MARK)]


def test_the_profile_asks_for_them_only_with_the_limit_and_local_services_allowed():
    every = [" ".join([smart_ports.DEV_MARK, *map(str, dev_ports.DEV_PORTS)])]
    assert _marked(Allowances(egress_port=47800)) == _marked(LIMITED) == every
    assert _marked(Allowances()) == [], "no limit: local ports are open but for what others hold"
    blocked = frozenset({"local-ports"})
    assert _marked(Allowances(egress_port=47800, refused=blocked)) == _marked(Allowances(internet_closed=True, refused=blocked)) == []


def test_no_closed_port_is_ever_asked_for(monkeypatch):
    monkeypatch.setattr(dev_ports, "DEV_PORTS", (22, 2375, 3000, 7878))
    assert _marked(Allowances(egress_port=47800, refused=frozenset({"docker"})), (7878,)) == [f"{smart_ports.DEV_MARK} 3000"]


def test_the_list_is_the_reviewed_one_and_the_page_names_it():
    """Drift (LES-137): one list, and what the person reads is made from it."""
    assert dev_ports.DEV_PORTS == (*range(3000, 3011), 4200, 4321, *range(5173, 5200), 8000)
    assert not {8080, 8081} & set(dev_ports.DEV_PORTS), "the usual ports of proxies: one started there later gets around the limit"
    assert dev_ports.words() == "3000 to 3010, 4200, 4321, 5173 to 5199 and 8000"
    folder = Path(plugin.__file__).parent
    for page in ("README.md", "docs/file-shield.md"):
        assert dev_ports.words() in (folder / page).read_text(encoding="utf-8"), page
    if sys.platform == "darwin":
        assert dev_ports.words() in BY_ID["local-ports"].cost
