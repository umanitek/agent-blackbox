"""OpenCode started inside Blackbox's sandbox with a server of its own (BB-362, DEC-455;
``platform/macos/launch/private_server.py``).

OpenCode 2's screen is a client: a shared background server runs its tools, and the sandbox refuses reaching it, so OpenCode
could not start. REAL Seatbelt runs with a stand-in ``opencode`` that does what the real one's documentation says. Contracts:

* its server runs inside the sandbox, on this Mac only, on one port opened for this start, with a password of its own;
* the client keeps the launcher's process, arguments and exit code, and the server ends when it does;
* what a person points at a server themselves, a command that needs none, and an OpenCode without ``--server`` start as they were;
* a server that does not come up is said, and no other agent's start changes.
"""

from __future__ import annotations

import os
import re
import socket
import subprocess
import sys
import threading

import pytest

from plugins.blackbox.shields.files.sandbox.permissions import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import launchers, profile as macos_profile
from plugins.blackbox.shields.files.sandbox.platform.macos.launch import private_server
from tests.waiting import wait_until

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
#: The documented behaviour: `serve` answers with HTTP Basic auth (user `opencode`) and prints its password; a client given
#: --server asks it, one without asks the shared server ($SHARED).
OPENCODE = r'''
import base64, http.server, os, subprocess, sys, urllib.error, urllib.request
args = sys.argv[1:]
if "--help" in args:
    known = os.environ.get("CASE") != "old" and args != ["list", "--help"]   # `list` alone is no command of OpenCode's
    print("--server <url>  --standalone" if known else "--standalone"); sys.exit()
def shell():
    try: open(os.environ["CANARY"]).read(); return "canary-read"
    except OSError: return "canary-refused"
class Server(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        want = "Basic " + base64.b64encode(b"opencode:" + os.environ["OPENCODE_PASSWORD"].encode()).decode()
        self.send_response(200 if self.headers.get("Authorization") == want else 401); self.end_headers()
        if self.headers.get("Authorization") == want: self.wfile.write(f"{shell()} server-pid={os.getpid()}".encode())
    def log_message(self, *_): pass
if args[:1] == ["serve"]:
    if os.environ.get("CASE") == "broken": sys.exit(3)
    if os.environ.get("CASE") == "npm": sys.exit(subprocess.call([sys.executable, *sys.argv], env={**os.environ, "CASE": ""}))
    print("server password", os.environ["OPENCODE_PASSWORD"], flush=True)
    http.server.HTTPServer((args[args.index("--hostname") + 1], int(args[args.index("--port") + 1])), Server).serve_forever()
print("args:", *args); print(f"client-pid={os.getpid()}")
url = args[args.index("--server") + 1] if "--server" in args else "http://127.0.0.1:" + os.environ["SHARED"]
def ask(password):
    asked = urllib.request.Request(url + "/run", headers={"Authorization": "Basic " + base64.b64encode(f"opencode:{password}".encode()).decode()})
    try: return urllib.request.build_opener(urllib.request.ProxyHandler({})).open(asked, timeout=5).read().decode()
    except urllib.error.HTTPError as error: return f"http-{error.code}"
    except Exception as error: return f"no-server: {error}"
print(ask(os.environ.get("OPENCODE_PASSWORD", ""))); print("without-password:", ask("guess"))
sys.stdout.flush()
if "wait" in args: sys.stdin.read()
sys.exit(7)
'''


@pytest.fixture
def listener():
    """A program of the person's listening on this Mac: the internet limit's proxy, or the shared server."""
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(16)

    def answer() -> None:
        while True:
            try:
                server.accept()[0].close()   # at once: a client that waits for words would sit out its time limit
            except OSError:
                return   # the test is over
    threading.Thread(target=answer, daemon=True).start()
    yield server.getsockname()[1]
    server.close()


@pytest.fixture
def start(tmp_path, listener):
    """``start(*args, agent=, case=, **allowances)``: the stand-in through the launcher's real start script (a Popen)."""
    canary, program, snapshot = tmp_path / "canary", tmp_path / "opencode", tmp_path / "listening-ports"
    canary.write_text("canary\n", encoding="utf-8")
    program.write_text(f"#!{sys.executable}\n{OPENCODE}", encoding="utf-8")
    program.chmod(0o755)
    snapshot.write_text("", encoding="utf-8")
    running = []

    def run(*args: str, agent: str = "opencode", case: str = "", **chosen) -> subprocess.Popen:
        path = tmp_path / f"{agent}.sb"
        allowances = Allowances(agent=agent, **{"egress_port": listener, **chosen})
        path.write_text(macos_profile.render(build([], [], [], str(canary)), "sha256:" + "0" * 64, allowances), encoding="utf-8")
        script = launchers.egress_run("/usr/bin/false", str(tmp_path / "none"), os.getuid(), str(snapshot), sys.executable)
        running.append(subprocess.Popen(["/bin/sh", "-c", script, "blackbox-sandbox", str(path), str(program), *args], text=True, encoding="utf-8",
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=tmp_path,
                                        env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "CANARY": str(canary), "SHARED": str(listener), "CASE": case}))
        return running[-1]

    yield run
    for each in running:
        each.kill()
        each.wait()


def _done(process: subprocess.Popen) -> tuple[str, str]:
    out, said = process.communicate(timeout=60)
    assert process.returncode == 7, said   # the client's own exit code
    return out, said


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


@REAL
@pytest.mark.parametrize("chosen", [{}, {"egress_port": 0}, {"egress_port": 0, "refused": frozenset({"local-ports"})},
                                    {"egress_port": 0, "internet_closed": True}], ids=["limited", "open", "local ports refused", "internet closed"])
def test_opencode_works_through_a_server_of_its_own_inside_the_sandbox(start, chosen):
    process = start("run", "two words", "it's", **chosen)
    out, _said = _done(process)
    port = int(re.search(r"args: run --server http://127\.0\.0\.1:(\d+) two words it's\n", out).group(1))
    assert "canary-refused server-pid=" in out and "canary-read" not in out      # its tools are inside the sandbox
    assert "without-password: http-401" in out
    assert f"client-pid={process.pid}\n" in out                                  # the launch record's process is the agent
    assert 20000 <= port < 40000
    server = int(re.search(r"server-pid=(\d+)", out).group(1))
    wait_until(lambda: not _alive(server), timeout=15)


@REAL
@pytest.mark.parametrize("args, given", [((), "--server URL"), (("-c",), "--server URL -c"), ((".",), "--server URL ."),
                                         (("mini", "-m", "x/y"), "mini --server URL -m x/y"), (("--print-logs", "run", "hi"), "--print-logs run --server URL hi"),
                                         (("models",), "models --server URL"), (("stats", "--days", "7"), "stats --server URL --days 7"),
                                         (("session", "list", "-n", "5"), "session list --server URL -n 5"),
                                         (("--print-logs", "session", "export", "id"), "--print-logs session export --server URL id"),
                                         (("auth", "list"), "auth list --server URL"), (("mcp", "list"), "mcp list --server URL")])
def test_every_command_that_asks_a_server_is_pointed_at_it(start, args, given):
    """BB-400: `models`, `session list` and `stats` waited for the shared server, which the sandbox refuses, for good."""
    out, _said = _done(start(*args))
    assert re.sub(r"http://127\.0\.0\.1:\d+", "URL", out).startswith(f"args: {given}\n") and "canary-refused" in out


@REAL
@pytest.mark.parametrize("args", [("service", "status"), ("mcp", "add", "x", "--", "run"), ("upgrade", "run"), ("debug", "paths"), ("models", "--help"),
                                  ("run", "--server", "http://127.0.0.1:9", "x"), ("--server=http://127.0.0.1:9",), ("run", "--standalone", "x")])
def test_other_commands_and_a_server_the_person_chose_start_as_they_were(start, args):
    process = start(*args)
    out, said = process.communicate(timeout=60)
    if "--help" in args:
        assert (process.returncode, out) == (0, "--server <url>  --standalone\n")
        return
    assert process.returncode == 7 and out.startswith("args: " + " ".join(args) + "\n") and private_server.NOT_STARTED not in said


@REAL
@pytest.mark.parametrize("args, given", [(("service", "status"), "service status"), (("models",), "models --server URL"), (("src",), "--server URL src"),
                                         (("--prompt", "service"), "--server URL --prompt service")])
def test_a_folder_named_like_a_command_changes_nothing(start, tmp_path, args, given):
    for name in ("service", "models", "src"):
        (tmp_path / name).mkdir()
    out, _said = _done(start(*args))
    assert re.sub(r"http://127\.0\.0\.1:\d+", "URL", out).startswith(f"args: {given}\n")


@REAL
def test_words_after_two_dashes_are_the_prompt(start):
    out, _said = _done(start("run", "--", "--standalone"))
    assert re.match(r"args: run --server http://127\.0\.0\.1:\d+ -- --standalone\n", out)


@REAL
def test_an_opencode_without_the_option_starts_as_it_was(start):
    out, _said = _done(start("run", "x", case="old"))
    assert out.startswith("args: run x\n")


@REAL
def test_a_server_that_does_not_come_up_is_said_and_opencode_still_starts(start):
    out, said = _done(start("run", "x", case="broken"))
    assert out.startswith("args: run x\n") and "could not start OpenCode's own server" in said


@REAL
@pytest.mark.parametrize("case", ["", "npm"])   # npm's `opencode` is a small program that starts the real one
def test_the_server_ends_when_the_client_is_killed(start, case):
    process = start("run", "wait", case=case)
    said = [process.stdout.readline() for _ in range(4)]   # its arguments, its pid, the two answers; then it waits
    process.kill()
    process.wait()
    server = int(said[2].split("server-pid=")[1])
    wait_until(lambda: not _alive(server), timeout=15)


@REAL
def test_what_the_server_prints_its_password_among_is_never_shown(start):
    out, said = _done(start("run", "x"))
    assert "server-pid=" in out and "server password" not in out + said


@REAL
def test_another_agent_is_started_as_it_was(start):
    out, _said = _done(start("run", "x", agent="claude-code"))
    assert out.startswith("args: run x\n")
