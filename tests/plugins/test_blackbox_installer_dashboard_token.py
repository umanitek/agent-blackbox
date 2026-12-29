"""BB-119: the installer's running-code check reads through the dashboard's read gate with the session token.

Live run 2026-12-22 (candidate 7352b992e7): every ``/api`` read needs the session token (W1, FIX-0919 rebuilt), and
the installer's BB-112 check (``blackbox_dashboard_code_current``: GET ``/api/protection/running-code``) sent none,
so every install and upgrade failed its final check and rolled back. Contracts, against the REAL gate
(``dashboard.session_gate.install``) and the REAL route, served on a loopback port and asked with the real curl:

* with the token the dashboard wrote in Blackbox's key file, the check reads the route;
* the token never appears in curl's arguments (a sandboxed agent can list processes): it goes in on stdin;
* an engine older than the gate (no key file) is asked without a token, as before;
* a key file that is not one token (a quote or a new line could add curl options) is never sent: the check fails.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import threading
from pathlib import Path

import pytest

from tests.plugins._blackbox_installer_shell import functions_with_callees
from tests.waiting import wait_until

REPO = Path(__file__).resolve().parents[2]
INSTALLER = REPO / "plugins" / "blackbox" / "setup" / "blackbox-install.sh"
pytestmark = pytest.mark.skipif(shutil.which("bash") is None or shutil.which("curl") is None, reason="needs bash and curl")


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


@pytest.fixture(params=["gated"])
def gated(request, tmp_path, monkeypatch):
    """A server with the dashboard's real read gate (``older``: none, an engine before it) and its real running-code
    route; yields (url, home)."""
    import uvicorn
    from fastapi import FastAPI

    home = tmp_path / "bb"
    home.mkdir()
    monkeypatch.setenv("BLACKBOX_HOME", str(home))
    from plugins.blackbox.dashboard import protection_routes, session_gate
    app = FastAPI()
    if request.param == "gated":
        from plugins.blackbox.kernel import session_token
        # The token goes to <home>/dashboard-change.key once the port is bound (v1_routes.publish, G2), as here.
        session_token.write(session_gate.install(app))
    protection_routes.register(app, lambda *args, **kwargs: None)
    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error", lifespan="off"))
    thread = threading.Thread(target=server.run, name="bb-119-gate", daemon=True)
    thread.start()
    wait_until(lambda: server.started, what="the gated test server")
    try:
        yield f"http://127.0.0.1:{port}/", home
    finally:
        server.should_exit = True
        thread.join(10)


def _check(url: str, home: Path, tmp_path: Path) -> tuple[int, list[str]]:
    """Run the installer's own ``blackbox_dashboard_code_current`` with the real curl (through a shim that logs its
    arguments); its exit code and every argument curl was given."""
    log = tmp_path / "curl-args"
    shim = tmp_path / "bin"
    shim.mkdir(exist_ok=True)
    (shim / "curl").write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" >> "{log}"\nexec "{shutil.which("curl")}" "$@"\n',
                               encoding="utf-8")
    (shim / "curl").chmod(0o755)
    script = "\n".join([
        "set -uo pipefail",
        functions_with_callees(INSTALLER.read_text(encoding="utf-8"), ["blackbox_dashboard_code_current"]),
        f'blackbox_dashboard_code_current "{url}"',
    ])
    env = {**os.environ, "BLACKBOX_HOME": str(home), "PATH": f"{shim}:{os.environ.get('PATH', '/usr/bin:/bin')}"}
    done = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=60, check=False)
    return done.returncode, log.read_text(encoding="utf-8").splitlines() if log.exists() else []


def test_the_check_reads_the_running_code_through_the_gate_with_the_key_files_token(gated, tmp_path):
    url, home = gated
    token = (home / "dashboard-change.key").read_text(encoding="utf-8").strip()
    code, arguments = _check(url, home, tmp_path)
    assert code == 0, "the installer's check must pass a dashboard that runs the code on disk"
    assert arguments and not any(token in argument for argument in arguments), "the token is never an argument"


@pytest.mark.parametrize("gated", ["older"], indirect=True)
def test_an_engine_older_than_the_gate_with_no_key_file_is_asked_without_a_token(gated, tmp_path):
    url, home = gated
    assert not (home / "dashboard-change.key").exists()
    code, arguments = _check(url, home, tmp_path)
    assert code == 0 and not any("X-Blackbox-Token" in argument for argument in arguments)


def test_a_key_file_that_is_not_one_token_is_never_sent(gated, tmp_path):
    url, home = gated
    (home / "dashboard-change.key").write_text('x"\nurl = "http://127.0.0.1:1/\n', encoding="utf-8")
    code, _arguments = _check(url, home, tmp_path)
    assert code != 0
