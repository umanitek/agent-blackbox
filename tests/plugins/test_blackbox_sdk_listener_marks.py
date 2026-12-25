"""On Linux both SDK clients prove the dashboard by its listening sockets' kernel marks (BB-LINUX-PENDING-179a1c).

The dashboard makes itself undumpable, so no reader of descriptors (``/proc/<pid>/fd``) can tie its port to its pid on
Linux, and the SDK's public ``prove_listener`` / ``proveListener`` answered "could-not-tell" for every real 1.10
dashboard. The dashboard records each listening socket's inode and cookie (``agent-hooks/dashboard.json``,
``listeners``). The hook runner proves those from the kernel's socket table (sock_diag) and the SDK now does the same,
by the same rule (``agent_hooks.protect.identity._by_marks``):

- a record with each socket's address and no SO_REUSEPORT (a dashboard from 1.10 on): "proven" when every recorded
  socket is there with its cookie and this user's uid, and the host the client connects to (``host``, by default its
  own 127.0.0.1) is a recorded address or the loopback of a recorded every-address socket, never a name such as
  ``localhost``. A stranger's listener elsewhere on the port (``::1`` beside ``127.0.0.1``) does not unprove it.
- a record whose sockets allow SO_REUSEPORT, or one without addresses: "proven" only when the LISTEN sockets on the port
  are exactly the recorded ones, all made by this user;
- otherwise "not-ours" (another cookie: a squatter after the dashboard stopped; a missing recorded socket; another
  user's), and "could-not-tell" when the kernel names no listener or can not be asked.

A record without marks (macOS, an older dashboard) keeps the pid path. The marks are taken from the dashboard's record
in the engine's own home, and only when that record names the engine's port and pid.

The Python client reads sock_diag itself. The TypeScript client can not (Node has no netlink), so it asks the hook
runner's own Linux lookup (``dashboard_lookup.py --marks <port>``), run as on macOS: the interpreter the install
recorded, and only files this user or root can change.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
if str(REPO / "plugins" / "blackbox" / "sdk" / "python") not in sys.path:
    sys.path.insert(0, str(REPO / "plugins" / "blackbox" / "sdk" / "python"))

import blackbox
from _lookup_record import runner_record
from blackbox.platform import linux as sdk_linux

TSX = str(REPO / "node_modules/.bin/tsx") if (REPO / "node_modules/.bin/tsx").exists() else shutil.which("tsx")
SRC = REPO / "plugins/blackbox/sdk/typescript/src"
RUNNER_LOOKUP = REPO / "plugins/blackbox/agent_hooks/protect/platform/linux.py"
PORT = 9733
ME = os.getuid() if hasattr(os, "getuid") else 0   # windows-footgun: ok — the module skips on Windows
RECORDED = [{"inode": 555, "cookie": 7_000_001}]
NEEDS_TSX = pytest.mark.skipif(TSX is None, reason="tsx runs the SDK's TypeScript (npm install in the main checkout)")
CLIENTS = [pytest.param("typescript", marks=NEEDS_TSX), "python"]
pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="no listener proof on Windows")

HARNESS = """
import { loadPlatformCode, proveListener } from "%(src)s/listener.ts";
await loadPlatformCode("linux");
process.stdout.write(JSON.stringify({ proof: proveListener(%(port)d, %(home)s, "linux", {}, undefined, Date.now, %(host)s) }));
"""
#: A record from 1.10 on: the socket's bound address and whether it allows SO_REUSEPORT.
PLACED = [{"inode": 555, "cookie": 7_000_001, "address": "127.0.0.1", "reuse_port": False}]


def _home(tmp: Path, *, listeners=RECORDED, dashboard_pid: int = 4242, engine: dict | None = None) -> Path:
    home = tmp / "home"
    (home / "agent-hooks").mkdir(parents=True)
    row = {"pid": dashboard_pid, "port": PORT, "start": 500, **({"listeners": listeners} if listeners else {})}
    (home / "agent-hooks" / "dashboard.json").write_text(json.dumps(row), encoding="utf-8")
    if engine is not None:
        (home / "engine.json").write_text(json.dumps(engine), encoding="utf-8")
    return home


def _fake_lookup(home: Path, answer: str) -> None:
    """The runner's lookup, standing in: it prints *answer* for ``--marks PORT`` (the TypeScript client asks it)."""
    (home / "agent-hooks" / "judge-here.json").write_text(runner_record(sys.executable), encoding="utf-8")
    (home / "agent-hooks" / "dashboard_lookup.py").write_text(
        f"import sys\nassert sys.argv[1:] == ['--marks', '{PORT}'], sys.argv\nprint({answer!r})\n", encoding="utf-8")


def _typescript(tmp: Path, home: Path, host: str = "127.0.0.1") -> str:
    script = tmp / "marks.mts"
    script.write_text(HARNESS % {"src": SRC.as_uri(), "home": json.dumps(str(home)), "port": PORT, "host": json.dumps(host)},
                      encoding="utf-8")
    done = subprocess.run([TSX, str(script)], capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout)["proof"]


def _prove(tmp: Path, home: Path, client: str, marks, monkeypatch, host: str = "127.0.0.1") -> str:
    """*client*'s proof on Linux for *home*, connecting to *host*, the kernel naming *marks* (``(inode, cookie, uid)``;
    None: not asked)."""
    if client == "python":
        monkeypatch.setattr(sdk_linux, "listening_marks", lambda port: None if marks is None else set(marks), raising=False)
        return blackbox.prove_listener(PORT, home, platform="linux", environ={}, root=str(tmp / "no-proc"), host=host)
    _fake_lookup(home, json.dumps({"marks": None if marks is None else [list(mark) for mark in marks]}))
    return _typescript(tmp, home, host)


@pytest.mark.parametrize("marks, proof", [
    ({(555, 7_000_001, ME)}, "proven"),                               # exactly the recorded socket, made by this user
    ({(555, 7_000_002, ME)}, "not-ours"),                             # another cookie: a squatter's socket
    ({(555, 7_000_001, ME), (556, 7_000_003, ME)}, "not-ours"),       # a second listener beside it (::1 beside 127.0.0.1)
    ({(555, 7_000_001, ME + 1)}, "not-ours"),                         # made by another user
    (set(), "could-not-tell"),                                        # the kernel names no listener
    (None, "could-not-tell"),                                         # the kernel could not be asked
])
@pytest.mark.parametrize("client", CLIENTS)
def test_on_linux_the_recorded_socket_marks_prove_the_dashboard(tmp_path, monkeypatch, marks, proof, client):
    assert _prove(tmp_path, _home(tmp_path), client, marks, monkeypatch) == proof


STRANGER_ON_V6 = (556, 7_000_009, ME + 1)   # another user's listener on [::1]:PORT, beside the dashboard's 127.0.0.1


@pytest.mark.parametrize("listeners, marks, host, proof", [
    (PLACED, {(555, 7_000_001, ME), STRANGER_ON_V6}, "127.0.0.1", "proven"),      # the stranger is elsewhere: not asked
    (PLACED, {(555, 7_000_001, ME), STRANGER_ON_V6}, "::1", "not-ours"),          # toward ::1: the stranger answers
    (PLACED, {(555, 7_000_001, ME)}, "localhost", "not-ours"),                    # a name is never a recorded address
    (PLACED, {(555, 7_000_002, ME)}, "127.0.0.1", "not-ours"),                    # the recorded socket is gone
    (PLACED, {(555, 7_000_001, ME + 1)}, "127.0.0.1", "not-ours"),                # the recorded socket, another user's
    ([{**PLACED[0], "reuse_port": True}], {(555, 7_000_001, ME), STRANGER_ON_V6}, "127.0.0.1", "not-ours"),  # exact set
    ([{**PLACED[0], "address": "0.0.0.0"}], {(555, 7_000_001, ME)}, "127.0.0.1", "proven"),   # every address: its loopback
    ([{**PLACED[0], "address": "0.0.0.0"}], {(555, 7_000_001, ME)}, "::1", "not-ours"),       # ... not the other family's
])
@pytest.mark.parametrize("client", CLIENTS)
def test_a_record_with_addresses_proves_the_recorded_sockets_where_the_client_connects(tmp_path, monkeypatch, listeners,
                                                                                       marks, host, proof, client):
    """The runner's rule since its record carries addresses (BB-LINUX-PENDING-f57164): a stranger's listener on another
    address of the port does not unprove the dashboard, a connection toward an address it does not hold is never
    proven by it, and a socket that allows SO_REUSEPORT keeps the exact set."""
    assert _prove(tmp_path, _home(tmp_path, listeners=listeners), client, marks, monkeypatch, host) == proof


@pytest.mark.parametrize("dashboard_pid, proof", [
    (4242, "proven"),           # the engine's own dashboard record: its marks prove the engine's listener
    (77, "could-not-tell"),     # a record of another process: its marks are not the engine's, the pid path decides
])
@pytest.mark.parametrize("client", CLIENTS)
def test_an_engine_record_takes_the_marks_of_its_own_dashboard_record_only(tmp_path, monkeypatch, dashboard_pid, proof,
                                                                           client):
    engine = {"api": "v1", "engine_version": "1.10.0", "port": PORT, "pid": 4242, "started_at": 1000010,
              "instance_id": "i-1"}
    home = _home(tmp_path, dashboard_pid=dashboard_pid, engine=engine)
    assert _prove(tmp_path, home, client, {(555, 7_000_001, ME)}, monkeypatch) == proof


@pytest.mark.parametrize("client", CLIENTS)
def test_a_record_without_marks_keeps_the_pid_path(tmp_path, monkeypatch, client):
    """No ``listeners`` (macOS, an older dashboard): the kernel's marks are not what decides; with no /proc to read the
    pid path can not tell, whatever the marks say."""
    assert _prove(tmp_path, _home(tmp_path, listeners=None), client, {(555, 7_000_001, ME)}, monkeypatch) == "could-not-tell"


# -- the real kernel (Linux): an undumpable listener, as the dashboard is ------------------------------------------

LISTENER = r"""
import ctypes, json, os, socket, struct, sys
home = sys.argv[1]
server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.bind(("127.0.0.1", 0))
server.listen(1)
port = server.getsockname()[1]
cookie = struct.unpack("=Q", server.getsockopt(socket.SOL_SOCKET, 57, 8))[0]
inode = os.fstat(server.fileno()).st_ino
ctypes.CDLL(None, use_errno=True).prctl(4, 0, 0, 0, 0)   # PR_SET_DUMPABLE 0, as kernel.process_guard does
os.makedirs(os.path.join(home, "agent-hooks"), exist_ok=True)
with open(os.path.join(home, "agent-hooks", "dashboard.json"), "w", encoding="utf-8") as record:
    json.dump({"pid": os.getpid(), "port": port, "start": None,
               "listeners": [{"inode": inode, "cookie": cookie, "address": "127.0.0.1", "reuse_port": False}]}, record)
print(port, flush=True)
sys.stdin.read()
"""


@pytest.fixture
def undumpable_listener(tmp_path):
    """(home, port) of a real undumpable process listening on 127.0.0.1, its marks recorded as the dashboard records."""
    if not sys.platform.startswith("linux"):
        pytest.skip("the kernel's socket marks are Linux's")
    home = tmp_path / "home"
    child = subprocess.Popen([sys.executable, "-I", "-c", LISTENER, str(home)], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, text=True)
    try:
        port = int(child.stdout.readline())
        yield home, port
    finally:
        child.stdin.close()
        child.wait(timeout=30)


def test_on_the_real_kernel_the_python_client_proves_an_undumpable_listener(undumpable_listener):
    home, port = undumpable_listener
    assert sdk_linux.listening_owner(port) is None   # its descriptors can not be read: the pid path can not tell
    assert blackbox.prove_listener(port, home, platform="linux", environ={}) == "proven"


@NEEDS_TSX
def test_on_the_real_kernel_the_typescript_client_proves_an_undumpable_listener_through_the_runners_lookup(
        tmp_path, undumpable_listener):
    home, port = undumpable_listener
    (home / "agent-hooks" / "judge-here.json").write_text(runner_record(sys.executable), encoding="utf-8")
    shutil.copyfile(RUNNER_LOOKUP, home / "agent-hooks" / "dashboard_lookup.py")
    script = tmp_path / "real.mts"
    script.write_text(HARNESS.replace("%(port)d", str(port)) % {"src": SRC.as_uri(), "home": json.dumps(str(home)),
                                                                 "host": json.dumps("127.0.0.1")}, encoding="utf-8")
    done = subprocess.run([TSX, str(script)], capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    assert json.loads(done.stdout)["proof"] == "proven"


def test_the_runners_lookup_answers_marks_as_one_json_line(undumpable_listener):
    """``dashboard_lookup.py --marks <port>``: the command the TypeScript client runs (Node has no netlink)."""
    home, port = undumpable_listener
    recorded = json.loads((home / "agent-hooks" / "dashboard.json").read_text(encoding="utf-8"))["listeners"][0]
    done = subprocess.run([sys.executable, "-I", "-S", str(RUNNER_LOOKUP), "--marks", str(port)], capture_output=True,
                          text=True, timeout=60, check=False)
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout) == {"marks": [[recorded["inode"], recorded["cookie"], ME]]}
