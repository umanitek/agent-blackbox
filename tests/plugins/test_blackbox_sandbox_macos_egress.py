"""The macOS agent sandbox's internet limit (DEC-142, LOOP-001; plugins/blackbox/shields/files/sandbox/
platform/macos/profile.py ``egress_lines`` / ``port_lines`` and launchers.py ``RUNNER``).

With the limit on, an agent reaches nothing off this Mac but its own port on the root helper's
egress proxy (helper/src/egress). REAL Seatbelt runs prove it without a live network call: a
listener on this Mac's own LAN address stands in for "the internet" (Seatbelt's ``*:*`` names every
address, and that address is reachable without the limit — LES-165), and mDNSResponder's socket
stands in for a name lookup (LES-235).

Contracts:

* the limit refuses connections off this Mac and the system resolver, and keeps the agent's proxy
  port and the listed local ports reachable; other local services are closed (the probed cost:
  no rule order reopens them all while ssh into this Mac stays refused), the ssh port never opens;
* the launcher points the program's tools at the proxy when it answers — and, fail-open, starts
  the program WITHOUT the limit (saying so on stderr) when it does not;
* without a limit the profile and the launcher behave as before;
* the proxy port is the root helper's alone (LOOP-001 cycle 14, N1): the agent may never listen on
  it, and a program of the person's own user holding it (a squatter that would relay the agent
  everywhere with the limit reading "on") makes the agent start with that port closed too, told
  why. Red on 547c79b67c. The launcher's owner check asks ``lsof`` as the person, which never sees
  root's listener; a test can not take root's place, so the answering-proxy test hands the launcher
  a stand-in that sees nobody (``/usr/bin/false``).

Red on the base 8a5341d0f3: Allowances had no egress port and nothing refused the internet.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import threading

import pytest

from plugins.blackbox.shields.files.sandbox.permissions import Allowances, egress_ports
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import launchers, profile as macos_profile

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
RESOLVER = "/var/run/mDNSResponder"
#: The launcher's owner check as it reads root's proxy: lsof run by the person sees no listener of its own.
ROOTS_VIEW = "/usr/bin/false"
CONNECT = """import socket, sys
for target in sys.argv[1:]:
    try:
        if target.startswith("/"):
            s = socket.socket(socket.AF_UNIX); s.settimeout(2); s.connect(target)
        else:
            host, port = target.rsplit(":", 1); s = socket.create_connection((host, int(port)), timeout=2)
        s.close(); print("open")
    except OSError as error:
        print("refused" if error.errno == 1 else f"error {error.errno}")
"""


def _listen(host: str) -> int:
    server = socket.socket()
    server.bind((host, 0))
    server.listen(64)
    threading.Thread(target=lambda: [server.accept() for _ in range(64)], daemon=True).start()
    return server.getsockname()[1]


def _lan_address() -> str:
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    probe.connect(("192.0.2.1", 9))   # picks the route only: nothing is sent
    return probe.getsockname()[0]


@pytest.fixture
def lan():
    """This Mac's network address, standing in for the internet. VM only: a server on it makes the
    macOS firewall ask the person whether python may accept connections (it asked the founder,
    2026-12-13; LES-120), so it runs only where BLACKBOX_LIVE_PROBES=1 (the test VMs)."""
    if os.environ.get("BLACKBOX_LIVE_PROBES") != "1":
        pytest.skip("listens on this Mac's network address (the firewall asks): runs in the test VM (BLACKBOX_LIVE_PROBES=1)")
    address = _lan_address()
    if address.startswith("127."):
        pytest.skip("this Mac has no network address to stand in for the internet")
    return address


def _profile(tmp_path, allowances: Allowances) -> str:
    places = build([], [], [], str(tmp_path / "canary"))
    path = tmp_path / "agent.sb"
    path.write_text(macos_profile.render(places, "sha256:" + "0" * 64, allowances), encoding="utf-8")
    return str(path)


def _snapshot(tmp_path) -> str:
    """A trusted, empty stand-in for the helper's listening-ports snapshot (smart local ports): as on an
    installed Mac where nothing else listens, so these tests see only what they check."""
    path = tmp_path / "listening-ports"
    path.write_text("", encoding="utf-8")
    return str(path)


def _seen(argv: list[str], *targets: str) -> list[str]:
    done = subprocess.run([*argv, sys.executable, "-c", CONNECT, *targets], capture_output=True, text=True, timeout=60, check=False)
    return done.stdout.split()


def test_without_a_limit_the_profile_names_no_proxy():
    assert not any(line.startswith(macos_profile.EGRESS_PORT_MARK) for line in macos_profile.permission_lines(Allowances(), "/home"))
    assert macos_profile.port_lines(Allowances(dashboard_port=9700)) == []


def test_the_proxy_port_is_never_one_the_never_list_closes():
    assert all(macos_profile.EGRESS_BEGIN not in line for line in macos_profile.port_lines(Allowances(egress_port=22)))


@REAL
def test_the_limit_leaves_only_the_proxy_and_the_listed_ports(tmp_path, lan):
    internet, proxy, listed, other = _listen(lan), _listen("127.0.0.1"), _listen("127.0.0.1"), _listen("127.0.0.1")
    targets = (f"{lan}:{internet}", RESOLVER, f"127.0.0.1:{proxy}", f"127.0.0.1:{listed}", f"127.0.0.1:{other}", "127.0.0.1:22")
    assert _seen([], *targets[:5]) == ["open"] * 5   # all reachable without the sandbox
    limited = _profile(tmp_path, Allowances(egress_port=proxy, ports=(listed, 22)))
    for _ in range(10):   # LES-138: a network rule is proven by repeated runs
        assert _seen([macos_profile.SANDBOX_EXEC, "-f", limited], *targets) == ["refused", "refused", "open", "open", "refused", "refused"]


@REAL
def test_the_launcher_points_tools_at_an_answering_proxy(tmp_path, lan):
    proxy = _listen("127.0.0.1")
    limited = _profile(tmp_path, Allowances(egress_port=proxy))
    runner = launchers.runner(ROOTS_VIEW, owner=os.getuid(), listening=_snapshot(tmp_path))
    shown = subprocess.run(["/bin/sh", "-c", f'profile="$1"; shift; exec {runner} "$@"', "launcher", limited,
                            "/usr/bin/env"], capture_output=True, text=True, timeout=60, check=False, env={"PATH": "/usr/bin:/bin"})
    assert f"HTTPS_PROXY=http://127.0.0.1:{proxy}" in shown.stdout and "NO_PROXY=localhost,127.0.0.1,::1" in shown.stdout
    assert f"-x 127.0.0.1:{proxy} %h %p" in shown.stdout and shown.stderr == ""


@REAL
def test_with_the_proxy_down_the_agent_starts_without_the_limit_and_is_told(tmp_path, lan):
    internet = _listen(lan)
    silent = socket.socket()
    silent.bind(("127.0.0.1", 0))   # a port nothing listens on: the proxy is down
    down = silent.getsockname()[1]
    silent.close()
    limited = _profile(tmp_path, Allowances(egress_port=down))
    started = subprocess.run(["/bin/sh", "-c", f'profile="$1"; shift; exec {launchers.RUNNER} "$@"', "launcher", limited,
                              sys.executable, "-c", CONNECT, f"{lan}:{internet}"], capture_output=True, text=True, timeout=60, check=False)
    assert started.stdout.split() == ["open"]
    assert launchers.EGRESS_OFF in started.stderr


@REAL
def test_a_profile_without_a_limit_starts_as_before(tmp_path, lan):
    internet = _listen(lan)
    plain = _profile(tmp_path, Allowances())
    runner = launchers.runner(owner=os.getuid(), listening=_snapshot(tmp_path))
    started = subprocess.run(["/bin/sh", "-c", f'profile="$1"; shift; exec {runner} "$@"', "launcher", plain,
                              sys.executable, "-c", CONNECT, f"{lan}:{internet}"], capture_output=True, text=True, timeout=60, check=False)
    assert (started.stdout.split(), started.stderr) == (["open"], "")


#: A background download: macOS hands it to nsurlsessiond, a system service OUTSIDE the agent's
#: sandbox, which fetches for it (LOOP-001 cycle 4: the one on-behalf fetcher of those probed that
#: walked through the limit — a WebKit view and an AVPlayer stream were already refused).
BACKGROUND_DOWNLOAD = """import Foundation
class Done: NSObject, URLSessionDownloadDelegate {
  func urlSession(_ s: URLSession, downloadTask: URLSessionDownloadTask, didFinishDownloadingTo l: URL) { print("fetched"); exit(0) }
  func urlSession(_ s: URLSession, task: URLSessionTask, didCompleteWithError e: Error?) { print("failed"); exit(0) }
}
let session = URLSession(configuration: .background(withIdentifier: "blackbox.test.\\(UUID().uuidString)"), delegate: Done(), delegateQueue: nil)
session.downloadTask(with: URL(string: CommandLine.arguments[1])!).resume()
RunLoop.main.run(until: Date().addingTimeInterval(8)); print("no answer")
"""


def _http_listener(host: str) -> tuple[int, list[str]]:
    import http.server

    asked: list[str] = []

    class Record(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            asked.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *_):
            pass

    server = http.server.ThreadingHTTPServer((host, 0), Record)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server.server_address[1], asked


@REAL
@pytest.mark.skipif(not shutil.which("swiftc"), reason="the background-download probe is compiled with swiftc")
def test_a_background_download_does_not_walk_around_the_limit(tmp_path, lan):
    source = tmp_path / "download.swift"
    source.write_text(BACKGROUND_DOWNLOAD, encoding="utf-8")
    subprocess.run(["swiftc", "-O", str(source), "-o", str(tmp_path / "download")], check=True, capture_output=True, timeout=300)
    port, asked = _http_listener(lan)
    free = subprocess.run([str(tmp_path / "download"), f"http://{lan}:{port}/free"], capture_output=True, text=True, timeout=60, check=False)
    assert free.stdout.split() == ["fetched"] and asked == ["/free"]   # LES-165: it works without the limit
    limited = _profile(tmp_path, Allowances(egress_port=1))
    for attempt in range(3):
        subprocess.run([macos_profile.SANDBOX_EXEC, "-f", limited, str(tmp_path / "download"), f"http://{lan}:{port}/limited-{attempt}"],
                       capture_output=True, text=True, timeout=60, check=False)
    assert asked == ["/free"]


BIND = """import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET)
try:
    s.bind((host, port)); s.listen(); print("bound")
except OSError as error:
    print("refused" if error.errno == 1 else f"error {error.errno}")
"""


def _free_port(range_ports: bool = False) -> int:
    """A port free on every address: one of the proxy range when *range_ports* (BB-047), else any."""
    for port in (egress_ports.ports() if range_ports else [0]):
        try:
            with socket.socket(socket.AF_INET6) as probe:   # dual-stack: free at every address
                probe.bind(("::", port))
                return probe.getsockname()[1]
        except OSError:
            continue
    pytest.skip("no port of the proxy range is free on this Mac")


def _bind(argv: list[str], host: str, port: int) -> list[str]:
    return subprocess.run([*argv, sys.executable, "-c", BIND, host, str(port)], capture_output=True, text=True,
                          timeout=60, check=False).stdout.split()


@REAL
def test_no_sandboxed_agent_may_listen_on_any_proxy_port_at_any_address(tmp_path, lan):
    """BB-047: Seatbelt's ``localhost`` matches ::1 and this Mac's LAN address, so a listener on a range
    port at ANY address could relay a limited agent. Every profile refuses binding every range port,
    with the limit on, its lines stripped (the fail-open start) or no limit at all; other ports bind."""
    port, other = _free_port(range_ports=True), _free_port()
    limited = _profile(tmp_path, Allowances(egress_port=egress_ports.FIRST_PORT))
    text = open(limited, encoding="utf-8").read()
    stripped = "\n".join(line for line in text.split(macos_profile.EGRESS_BEGIN)[0].splitlines()) + "\n" + \
        "\n".join(part.split(macos_profile.EGRESS_END, 1)[1] for part in text.split(macos_profile.EGRESS_BEGIN)[1:])
    assert macos_profile.EGRESS_BEGIN not in stripped
    unlimited = _profile(tmp_path, Allowances())
    addresses = ("127.0.0.1", "::1", "0.0.0.0", "::", lan)
    for host in addresses:
        assert _bind([], host, port) == ["bound"], host   # control: free without the sandbox (LES-165)
    for _ in range(3):   # LES-138
        for host in addresses:
            assert _bind([macos_profile.SANDBOX_EXEC, "-f", limited], host, port) == ["refused"], host
            assert _bind([macos_profile.SANDBOX_EXEC, "-p", stripped], host, port) == ["refused"], host
            assert _bind([macos_profile.SANDBOX_EXEC, "-f", unlimited], host, port) == ["refused"], host
        assert _bind([macos_profile.SANDBOX_EXEC, "-f", limited], "127.0.0.1", other) == ["bound"]


def test_with_every_proxy_port_taken_the_internet_is_closed_not_open():
    """BB-048: no port for the agent closes its internet, unfenced, with no port for the launcher to read."""
    lines = macos_profile.permission_lines(Allowances(internet_closed=True), "/home")
    assert not any(line.startswith(macos_profile.EGRESS_PORT_MARK) or line == macos_profile.EGRESS_BEGIN for line in lines)
    assert any('(remote ip "*:*")' in line and line.startswith("(deny network-outbound") for line in lines)


@REAL
def test_a_closed_internet_stays_closed_through_the_launcher(tmp_path, lan):
    """BB-048 on a real sandbox: the launcher's fail-open start strips nothing from a closed profile."""
    internet, listed = _listen(lan), _listen("127.0.0.1")
    assert _seen([], f"{lan}:{internet}") == ["open"]   # control (LES-165)
    closed = _profile(tmp_path, Allowances(internet_closed=True, ports=(listed,)))
    launcher = ["/bin/sh", "-c", f'profile="$1"; shift; exec {launchers.runner(ROOTS_VIEW, str(tmp_path / "none"), os.getuid())} "$@"',
                "launcher", closed]
    for _ in range(3):   # LES-138
        assert _seen([macos_profile.SANDBOX_EXEC, "-f", closed], f"{lan}:{internet}", f"127.0.0.1:{listed}") == ["refused", "open"]
        assert _seen(launcher, f"{lan}:{internet}") == ["refused"]


@REAL
def test_a_program_of_the_person_holding_the_proxy_port_closes_the_internet_and_says_so(tmp_path, lan):
    """A squatter answers on the port as the proxy would: the agent is not pointed at it, and neither it
    nor the internet is reachable."""
    internet, squatter = _listen(lan), _listen("127.0.0.1")
    limited = _profile(tmp_path, Allowances(egress_port=squatter))
    launch = ["/bin/sh", "-c", f'profile="$1"; shift; exec {launchers.RUNNER} "$@"', "launcher", limited]
    for _ in range(3):   # LES-138
        started = subprocess.run([*launch, sys.executable, "-c", CONNECT, f"{lan}:{internet}", f"127.0.0.1:{squatter}"],
                                 capture_output=True, text=True, timeout=60, check=False)
        assert started.stdout.split() == ["refused", "refused"], started.stderr
        assert launchers.EGRESS_TAKEN in started.stderr
    shown = subprocess.run([*launch, "/usr/bin/env"], capture_output=True, text=True, timeout=60, check=False, env={"PATH": "/usr/bin:/bin"})
    assert "HTTPS_PROXY" not in shown.stdout


@REAL
def test_a_port_the_helper_could_not_hold_closes_the_internet_and_says_so(tmp_path, lan):
    """DEC-157: the helper's status names the agent's port failed (another program had it at the
    helper's start): fail closed, even though something answers there. A held port starts as before."""
    internet, other = _listen(lan), _listen("127.0.0.1")
    status = tmp_path / "egress-ports"
    limited = _profile(tmp_path, Allowances(egress_port=other))
    snapshot = _snapshot(tmp_path)
    launch = lambda: ["/bin/sh", "-c", f'profile="$1"; shift; exec {launchers.runner(ROOTS_VIEW, str(status), os.getuid(), snapshot)} "$@"',
                      "launcher", limited, sys.executable, "-c", CONNECT, f"{lan}:{internet}", f"127.0.0.1:{other}"]
    status.write_text(f"held 47800\nfailed {other}\n", encoding="utf-8")
    for _ in range(3):   # LES-138
        started = subprocess.run(launch(), capture_output=True, text=True, timeout=60, check=False)
        assert started.stdout.split() == ["refused", "refused"] and launchers.EGRESS_UNHELD in started.stderr, started.stderr
    status.write_text(f"held {other}\n", encoding="utf-8")
    held = subprocess.run(launch(), capture_output=True, text=True, timeout=60, check=False)
    assert held.stdout.split() == ["refused", "open"] and held.stderr == ""


@REAL
def test_the_launcher_records_the_agent_it_starts_on_its_port(tmp_path):
    """G17.1: ``exec`` keeps the launcher's id, so the id it records is the agent's own."""
    profiles = tmp_path / "sandbox" / "profiles"
    profiles.mkdir(parents=True)
    port = egress_ports.FIRST_PORT
    limited = profiles / "codex.sb"
    limited.write_text(open(_profile(tmp_path, Allowances(egress_port=port)), encoding="utf-8").read(), encoding="utf-8")
    launch = ["/bin/sh", "-c", f'profile="$1"; shift; exec {launchers.runner(ROOTS_VIEW, str(tmp_path / "none"), os.getuid())} "$@"',
              "launcher", str(limited), sys.executable, "-c", "import os; print(os.getpid())"]
    started = subprocess.run(launch, capture_output=True, text=True, timeout=60, check=False)
    record = tmp_path / "sandbox" / egress_ports.LIVE_FOLDER / str(port)
    assert record.read_text(encoding="utf-8").split() == started.stdout.split(), started.stderr
