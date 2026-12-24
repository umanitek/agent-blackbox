"""BB-112: an upgrade leaves every Blackbox service running the code it installed (kernel/code_identity).

Live run 2026-12-21: an in-place upgrade to 1.9.1 wrote the new code, but the dashboard kept running 1.9.0 (no PATH-block
beat, no link report, no history) until it was restarted by hand. Contracts:

* a service a Blackbox launchd job or systemd unit runs ENDS cleanly once the code on disk changed and stayed so (its
  supervisor starts the new code); one started by hand says so and keeps running;
* a change still being written is never acted on half-way: the same new code must be seen twice;
* the dashboard reports the code it loaded and the code on disk (``GET /api/protection/running-code``);
* the installer restarts a dashboard that still runs other code through its service, and fails the install when it
  still does after the wait.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from plugins.blackbox.kernel import code_identity
from tests.plugins._blackbox_installer_shell import functions_with_callees

REPO = Path(__file__).resolve().parents[2]
INSTALLER = REPO / "plugins" / "blackbox" / "setup" / "blackbox-install.sh"


def _tree(root: Path) -> Path:
    (root / "kernel").mkdir(parents=True)
    (root / "kernel" / "a.py").write_text("A = 1\n", encoding="utf-8")
    (root / "plugin.yaml").write_text("version: 1\n", encoding="utf-8")
    return root


def _rewrite(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    later = time.time() + 5
    os.utime(path, (later, later))   # an upgrade's write: a new modification time, whatever the clock's grain


def test_the_fingerprint_follows_the_code_and_nothing_else(tmp_path):
    root = _tree(tmp_path / "blackbox")
    first = code_identity.fingerprint(root)
    assert first and code_identity.fingerprint(root) == first
    (root / "kernel" / "__pycache__").mkdir()
    (root / "kernel" / "__pycache__" / "a.cpython-313.pyc").write_bytes(b"x")
    (root / "notes.txt").write_text("not code\n", encoding="utf-8")
    assert code_identity.fingerprint(root) == first
    _rewrite(root / "kernel" / "a.py", "A = 2\n")
    assert code_identity.fingerprint(root) != first
    assert code_identity.fingerprint(tmp_path / "missing") == ""


def test_a_blackbox_service_is_known_by_its_launchd_label_or_its_systemd_unit(tmp_path):
    assert code_identity.under_blackbox_service({"XPC_SERVICE_NAME": "ai.umanitek.blackbox-dashboard"}, str(tmp_path / "x"))
    assert not code_identity.under_blackbox_service({"XPC_SERVICE_NAME": "0"}, str(tmp_path / "x"))
    assert not code_identity.under_blackbox_service({"XPC_SERVICE_NAME": "application.com.apple.Terminal.1"}, str(tmp_path / "x"))
    cgroup = tmp_path / "cgroup"
    cgroup.write_text("0::/user.slice/user-1000.slice/user@1000.service/app.slice/blackbox-dashboard.service\n", encoding="utf-8")
    assert code_identity.under_blackbox_service({}, str(cgroup))
    cgroup.write_text("0::/user.slice/user-1000.slice/session-2.scope\n", encoding="utf-8")
    assert not code_identity.under_blackbox_service({}, str(cgroup))


_SERVICE = """
import sys, threading
from pathlib import Path
from plugins.blackbox.kernel import code_identity
root = Path(sys.argv[1])
code_identity.remember(root)
stopping = threading.Event()
code_identity.restart_when_stale(stopping.set, stopping, name="the test service", root=root, every=0.05)
print("serving", flush=True)
stopping.wait(20)
print("ended" if stopping.is_set() else "still old", flush=True)
"""


def _service(root: Path, label: str) -> subprocess.Popen:
    """A long-running service in its OWN process (LES-284: code that ends itself never runs inside pytest)."""
    env = {**os.environ, "XPC_SERVICE_NAME": label, "PYTHONPATH": str(REPO)}
    child = subprocess.Popen([sys.executable, "-c", _SERVICE, str(root)], cwd=str(REPO), env=env, text=True,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert child.stdout is not None and child.stdout.readline().strip() == "serving"
    return child


def test_a_supervised_service_ends_once_an_upgrade_wrote_new_code(tmp_path):
    """The old service must not keep running: under its Blackbox service it ends (the supervisor starts the new code)."""
    root = _tree(tmp_path / "blackbox")
    child = _service(root, "ai.umanitek.blackbox-read-front")
    _rewrite(root / "kernel" / "a.py", "A = 2\n")
    out, _err = child.communicate(timeout=15)
    assert child.returncode == 0 and out.strip() == "ended"


def test_a_service_started_by_hand_says_so_and_keeps_running(tmp_path):
    root = _tree(tmp_path / "blackbox")
    child = _service(root, "0")
    _rewrite(root / "kernel" / "a.py", "A = 2\n")
    try:
        deadline = time.monotonic() + 10
        said = ""
        assert child.stderr is not None
        while "started by hand" not in said and time.monotonic() < deadline:
            said += child.stderr.readline()
        assert "started by hand" in said and child.poll() is None
    finally:
        child.kill()
        child.communicate(timeout=10)


def test_the_dashboard_reports_the_code_it_runs(monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from plugins.blackbox.dashboard import protection_routes
    app = FastAPI()
    protection_routes.register(app, lambda *args, **kwargs: None)
    client = TestClient(app)
    answer = client.get("/api/protection/running-code").json()
    assert answer["current"] is True and answer["loaded"] == answer["on_disk"] and answer["version"]
    monkeypatch.setattr(code_identity, "fingerprint", lambda root=code_identity.PLUGIN_ROOT: "0123456789abcdef")
    answer = client.get("/api/protection/running-code").json()
    assert answer["current"] is False and answer["on_disk"] == "0123456789abcdef"


def test_the_dashboard_command_watches_its_own_code(monkeypatch):
    from plugins.blackbox.dashboard import command
    watched, recorded = [], []
    monkeypatch.setattr(command, "record_when_serving", recorded.append)
    monkeypatch.setattr(command.code_identity, "restart_when_stale", lambda stop, stopping, *, name: watched.append((stop, name)))

    class Server:
        should_exit = False
    server = Server()
    command.serving(server)
    [(stop, name)] = watched
    assert recorded == [server] and name == "the dashboard"
    stop()
    assert server.should_exit is True   # uvicorn ends cleanly; launchd / systemd starts the new code


# -- the installer ------------------------------------------------------------------------------------------------------

def _installer(tmp_path: Path, *, current_after_restart: bool | None, supervisor: str = "launchd") -> subprocess.CompletedProcess[str]:
    """The installer's ``blackbox_dashboard_runs_installed_code`` against a dashboard that runs OLD code: a restart
    through its service makes it current (True), never does (False); ``None``: it is current from the start."""
    state = tmp_path / "state"
    state.write_text("current" if current_after_restart is None else "old", encoding="utf-8")
    calls = tmp_path / "calls"
    after = "current" if current_after_restart else "old"
    script = "\n".join([
        "set -euo pipefail",
        f'curl() {{ [ "$(cat {state})" = current ] && echo \'{{"version":"1.9.1","current":true}}\' || echo \'{{"current":false}}\'; }}',
        f'blackbox_dashboard_supervisor() {{ echo "{supervisor}"; }}',
        f'blackbox_dashboard_control() {{ echo "restart $*" >> {calls}; echo {after} > {state}; }}',
        "sleep() { :; }",
        functions_with_callees(INSTALLER.read_text(encoding="utf-8"), ["blackbox_dashboard_runs_installed_code"],
                               provided={"curl", "blackbox_dashboard_supervisor", "blackbox_dashboard_control", "sleep"}),
        "blackbox_dashboard_runs_installed_code http://127.0.0.1:9700/ 10",
    ])
    result = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False)
    result.calls = calls.read_text(encoding="utf-8").splitlines() if calls.exists() else []   # type: ignore[attr-defined]
    return result


pytestmark_bash = pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")


@pytestmark_bash
def test_the_installer_leaves_a_dashboard_that_runs_the_new_code_alone(tmp_path):
    result = _installer(tmp_path, current_after_restart=None)
    assert result.returncode == 0 and result.calls == []


@pytestmark_bash
def test_the_installer_restarts_a_dashboard_still_running_the_old_code_through_its_service(tmp_path):
    result = _installer(tmp_path, current_after_restart=True)
    assert result.returncode == 0, result.stderr
    assert result.calls == ["restart restart launchd"]


@pytestmark_bash
@pytest.mark.parametrize("supervisor", ["launchd", "systemd-user", ""])
def test_the_installer_fails_when_the_dashboard_still_runs_other_code(tmp_path, supervisor):
    result = _installer(tmp_path, current_after_restart=False, supervisor=supervisor)
    assert result.returncode != 0
    assert len(result.calls) == (1 if supervisor else 0)


def test_the_installer_checks_the_running_code_in_its_final_check():
    text = INSTALLER.read_text(encoding="utf-8")
    final = text[text.index("verify_install() {"):text.index("\n}\n", text.index("verify_install() {"))]
    assert "blackbox_dashboard_runs_installed_code" in final
    assert (REPO / "scripts" / "blackbox-install.sh").read_text(encoding="utf-8") == text


# -- security review Q2: new code runs sooner, and a writer can not force restart after restart ------------------------

def test_new_code_is_looked_for_often_enough_to_run_within_about_ten_seconds():
    assert code_identity.CHECK_SECONDS <= 5   # seen twice: a restart within two looks


def test_a_service_restarts_for_new_code_at_most_a_few_times_an_hour(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    clock = {"now": 10_000.0}
    monkeypatch.setattr(code_identity.time, "time", lambda: clock["now"])
    allowed = [code_identity.may_restart("the dashboard") for _ in range(code_identity.MAX_RESTARTS_PER_HOUR + 2)]
    assert allowed == [True] * code_identity.MAX_RESTARTS_PER_HOUR + [False, False]
    assert code_identity.may_restart("the store read front")   # counted per service
    clock["now"] += 3601
    assert code_identity.may_restart("the dashboard")           # an hour later: again
