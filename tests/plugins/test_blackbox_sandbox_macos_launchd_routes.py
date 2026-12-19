"""The macOS agent sandbox can not hand work to launchd or a job runner, which would run it outside
the sandbox and outside the agent's internet limit (LOOP-001 cycle 9, under row N1 "agent internet
confinement": the system services that run work for the agent).

Probed on macOS 27.2 (2026-12-12): unsandboxed, ``launchctl submit -- curl URL`` made launchd run
curl at once and the URL was fetched. Under any Seatbelt profile (even ``(allow default)`` alone)
launchd refuses a sandboxed caller's ``submit``, ``bootstrap`` and ``load``, and ``at`` does not start
(a setuid program is never run inside the sandbox). ``asuser`` exits 0, but runs its command in
place, inside the caller's sandbox: its own test proves the command is still refused what the
profile refuses. Nothing in Blackbox's profile does
this: it is the kernel's and launchd's own rule, and this test is the guard that tells the day an OS
update or a profile change lets it through. The trust daemon's certificate fetches (AIA, OCSP) are
the remaining route in this sub-area: it made no fetch to a local server here, so it is left for a
VM round with a public test server (gap G3.2).

The unsandboxed leg (proof that the route works, LES-165) puts a job into the person's own launchd,
so it runs only with BLACKBOX_LIVE_PROBES=1 (test VMs). The sandboxed legs stay on: refused, they
create nothing; were they ever let through, the job only fetches a local test server and is removed.
"""

from __future__ import annotations

import http.server
import os
import subprocess
import sys
import threading
import uuid

import pytest

from plugins.blackbox.shields.files.sandbox.permissions import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile
from tests.waiting import wait_until

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
LIVE = os.environ.get("BLACKBOX_LIVE_PROBES") == "1"
LAUNCHCTL, CURL, AT = "/bin/launchctl", "/usr/bin/curl", "/usr/bin/at"


@pytest.fixture
def server():
    """A local HTTP server recording each path it is asked for."""
    seen: list[str] = []
    asked = threading.Event()

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            asked.set()
            self.send_response(204)
            self.end_headers()

        def log_message(self, *_args):
            pass

    httpd = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd.server_address[1], seen, asked
    httpd.shutdown()


@pytest.fixture
def profile(tmp_path):
    path = tmp_path / "agent.sb"
    path.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary")), "sha256:" + "0" * 64,
                                         Allowances(egress_port=1, refused=frozenset({"local-ports"}))), encoding="utf-8")
    return path


def _plist(path, label: str, url: str) -> str:
    """A job that fetches *url* at once when loaded; written to *path*, returned as its path."""
    path.write_text(f"""<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>Label</key><string>{label}</string><key>ProgramArguments</key>
<array><string>{CURL}</string><string>-s</string><string>{url}</string></array>
<key>RunAtLoad</key><true/></dict></plist>
""", encoding="utf-8")
    return str(path)


def _labels(label: str) -> tuple[str, ...]:
    return f"{label}.submit", f"{label}.boot", f"{label}.load"


def _routes(label: str, url: str, folder) -> dict[str, list[str]]:
    """The launchd routes that would run a job outside the caller's sandbox, each fetching its own path."""
    uid = str(os.getuid())
    return {"submit": [LAUNCHCTL, "submit", "-l", f"{label}.submit", "--", CURL, "-s", f"{url}/submit"],
            "bootstrap": [LAUNCHCTL, "bootstrap", f"gui/{uid}", _plist(folder / "boot.plist", f"{label}.boot", f"{url}/bootstrap")],
            "load": [LAUNCHCTL, "load", _plist(folder / "load.plist", f"{label}.load", f"{url}/load")]}


def _clean(label: str) -> None:
    uid = str(os.getuid())
    for each in _labels(label):
        subprocess.run([LAUNCHCTL, "remove", each], capture_output=True, check=False)
        subprocess.run([LAUNCHCTL, "bootout", f"gui/{uid}/{each}"], capture_output=True, check=False)


def _sandboxed(profile, argv: list[str], stdin: str = "") -> subprocess.CompletedProcess:
    return subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(profile), *argv], input=stdin, capture_output=True,
                          text=True, timeout=30, check=False)


@REAL
def test_inside_the_sandbox_launchd_and_at_run_nothing(tmp_path, server, profile):
    port, seen, asked = server
    url = f"http://127.0.0.1:{port}"
    label = f"com.blackbox.test.{uuid.uuid4().hex[:8]}"
    routes = _routes(label, url, tmp_path)
    try:
        if LIVE:   # LES-165: the route works outside the sandbox
            subprocess.run(routes["submit"], capture_output=True, timeout=30, check=False)
            wait_until(lambda: "/submit" in seen, timeout=10, what="the unsandboxed submit's fetch")
            _clean(label)
            seen.clear()
            asked.clear()
        for _ in range(3):   # LES-138: a sandbox rule is proven by repeated runs
            # Each launchd route is refused by launchctl itself (a non-zero exit, or "Load failed"
            # from `load`, which exits 0) — and, judged below by the server, runs nothing.
            answers = {name: _sandboxed(profile, argv) for name, argv in routes.items()}
            assert answers["submit"].returncode != 0 and answers["bootstrap"].returncode != 0, answers
            assert "failed" in answers["load"].stderr.lower(), answers["load"]
            assert _sandboxed(profile, [AT, "now"], f"{CURL} -s {url}/at\n").returncode != 0
        # A job let through runs within a second; wait a little longer before calling it refused.
        assert not asked.wait(3), seen
        listed = subprocess.run([LAUNCHCTL, "list"], capture_output=True, text=True, timeout=30, check=False).stdout
        assert not any(each in listed for each in _labels(label)), listed
    finally:
        _clean(label)


@REAL
def test_asuser_runs_its_command_inside_the_callers_sandbox(tmp_path, profile):
    """``launchctl asuser`` exits 0 inside the sandbox: it does not hand the command to launchd but
    runs it in place, in the caller's sandbox. Judged by a file the profile refuses (the canary):
    read outside the sandbox, refused to the command asuser starts from inside it."""
    canary = tmp_path / "canary"
    canary.write_text("canary", encoding="utf-8")
    uid = str(os.getuid())
    read = ["/bin/cat", str(canary)]
    assert subprocess.run(read, capture_output=True, text=True, timeout=30, check=False).stdout == "canary"
    for _ in range(3):
        inside = _sandboxed(profile, [LAUNCHCTL, "asuser", uid, *read])
        assert inside.stdout == "" and "Operation not permitted" in inside.stderr, inside
