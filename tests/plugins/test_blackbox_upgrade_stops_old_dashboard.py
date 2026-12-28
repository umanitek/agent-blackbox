"""An upgrade from a release that copies the plugin in place stops that release's dashboard first (BB-INSTALL-017).

Up to 1.5.0 the running dashboard saw the new checkout and copied the plugin itself: it deleted the folder, then copied
into it. A session started then had no Blackbox, and a restart in the middle left half a copy, which failed the upgrade.
From 1.6.0 on the copy is swapped in by rename, and that dashboard keeps running through the upgrade.

The REAL installer functions run in bash on throwaway git repositories; ``launchctl`` / ``systemctl`` are stand-ins that
remember whether the service runs and note which release the checkout held at each call.
"""

from __future__ import annotations

import shlex
import shutil
import subprocess
import threading
from pathlib import Path

import pytest

from tests.plugins._blackbox_installer_shell import functions_with_callees, installer_functions
from tests.test_blackbox_install_repo_resolution import _commit_all

INSTALLER = Path(__file__).resolve().parents[2] / "scripts" / "blackbox-install.sh"
NEW = "1.10.0"

pytestmark = [
    pytest.mark.skipif(shutil.which("git") is None or shutil.which("bash") is None, reason="needs git and bash"),
    pytest.mark.live_system_guard_bypass,   # stand-in service managers in a temporary HOME; nothing real is touched
]


def _release(source: Path, version: str) -> None:
    (source / "plugins" / "blackbox" / "plugin.yaml").write_text(f"name: blackbox\n{version}\n", encoding="utf-8")
    _commit_all(source, version or "no version")


def _named(version: str) -> str:
    return f'version: "{version}"  # the release number'


class Upgrade:
    """A machine with the release *installed* (its ``plugin.yaml`` version line) and *NEW* waiting in the repository."""

    def __init__(self, tmp: Path, installed: str, *, manager: str = "launchd") -> None:
        self.tmp, self.manager = tmp, manager
        self.source, self.install, self.calls, self.runs = tmp / "source", tmp / "agent-blackbox", tmp / "calls", tmp / "runs"
        (self.source / "plugins" / "blackbox").mkdir(parents=True)
        subprocess.run(["git", "init", "-q", "-b", "main"], cwd=self.source, check=True)
        (self.source / "pyproject.toml").write_text("[project]\nname='agent-blackbox'\n", encoding="utf-8")
        _release(self.source, installed)
        self.calls.write_text("", encoding="utf-8")
        self.lsof = "exit 1"
        self.bash("resolve_repo")   # the first install
        (self.source / "MORE").write_text("newer\n", encoding="utf-8")   # so that 1.10.0 to 1.10.0 is an update too
        _release(self.source, _named(NEW))
        if manager == "launchd":
            definition = tmp / "Library" / "LaunchAgents" / "ai.umanitek.blackbox-dashboard.plist"
        else:
            definition = tmp / ".config" / "systemd" / "user" / "blackbox-dashboard.service"
        if manager != "none":
            definition.parent.mkdir(parents=True)
            definition.write_text("as it was\n", encoding="utf-8")
            self.runs.touch()
        self.calls.write_text("", encoding="utf-8")

    def _stubs(self) -> Path:
        stubs = self.tmp / "bin"
        stubs.mkdir(exist_ok=True)
        note = (f'echo "$(basename "$0") $* @ $(sed -n \'s/^version: *"\\([^"]*\\)".*/\\1/p\' '
                f'"{self.install}/plugins/blackbox/plugin.yaml" 2>/dev/null)" >>"{self.calls}"')
        bodies = {
            "launchctl": f'case "$1" in print) [ -e "{self.runs}" ]; exit;; bootout) rm -f "{self.runs}";; '
                         f'bootstrap) touch "{self.runs}";; esac\n{note}',
            "systemctl": f'case "$*" in *is-enabled*) exit 0;; *stop*) rm -f "{self.runs}";; '
                         f'*restart*) touch "{self.runs}";; esac\n{note}',
            "uname": f"echo {'Darwin' if self.manager == 'launchd' else 'Linux'}",
            "lsof": self.lsof,
        }
        for name, body in bodies.items():
            path = stubs / name
            path.unlink(missing_ok=True)
            if name in {"launchctl", "systemctl"} and self.manager != {"launchctl": "launchd", "systemctl": "systemd"}[name]:
                body = "exit 113"
            path.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
            path.chmod(0o755)
        return stubs

    def bash(self, *lines: str, auto_dashboard: str = "1") -> subprocess.CompletedProcess[str]:
        text = INSTALLER.read_text(encoding="utf-8")
        said = ("step", "ok", "warn", "err", "run_detached", "sleep", "forget_helper_download", "release_install_lock")
        # Of the rollback only the dashboard's part is under test here.
        others = tuple(name for name in installer_functions(text)
                       if name.startswith("rollback_") and name not in {"rollback_install", "rollback_restart_dashboard"})
        others += ("move_blazegraph",)
        start = text.index("\nrollback_run_restored() (\n")   # a subshell function, which the loader does not read
        run_restored = text[start:text.index("\n)\n", start) + 3]
        record = self.tmp / "record"
        record.mkdir(exist_ok=True)
        # What install_record_begin notes: the dashboard's service, or that it ran without one.
        service = {"launchd": "launchd ai.umanitek.blackbox-dashboard", "systemd": "systemd-user blackbox-dashboard"}.get(self.manager)
        (record / "services-running").write_text(f"{service}\n" if service else "", encoding="utf-8")
        if service is None:
            (record / "dashboard-ran-alone").touch()
        script = "\n".join([
            "set -euo pipefail",
            "step() { echo \"$*\"; }", "ok() { :; }", "warn() { echo \"WARN $*\"; }", "err() { echo \"$*\" >&2; }",
            "sleep() { command sleep 0.05; }", "forget_helper_download() { :; }", "release_install_lock() { :; }",
            f'run_detached() {{ shift; echo "alone: $*" >>{shlex.quote(str(self.calls))}; }}',
            *(f"{name}() {{ :; }}" for name in others),
            functions_with_callees(text, ["resolve_repo", "install_record_on_exit"], provided=said + others),
            run_restored,
            f"HOME={shlex.quote(str(self.tmp))}", 'HERMES_HOME="$HOME/.hermes"', 'BLACKBOX_HOME="$HERMES_HOME/blackbox"',
            f"BLACKBOX_AUTO_DASHBOARD={auto_dashboard}", 'BLACKBOX_SYSTEMD_DIR="$HOME/etc-systemd"',
            f"BLACKBOX_INSTALL_ROOT={shlex.quote(str(self.install))}", f"REPO_URL={shlex.quote(str(self.source))}",
            "REPO_BRANCH=main", f"INSTALL_RECORD_DIR={shlex.quote(str(record))}",
            "INSTALL_RECORD_COMMITTED=false", "INSTALL_RECORD_KEEP=true",
            *lines,
        ])
        done = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False, timeout=60,
                              env={"PATH": f"{self._stubs()}:/usr/bin:/bin"})
        assert "command not found" not in done.stderr and "unbound" not in done.stderr, done.stderr
        return done

    def recorded(self) -> list[str]:
        return self.calls.read_text(encoding="utf-8").splitlines()

    def updated(self) -> bool:
        return NEW in (self.install / "plugins" / "blackbox" / "plugin.yaml").read_text(encoding="utf-8")


STOPS = {"launchd": "launchctl bootout", "systemd": "systemctl --user stop blackbox-dashboard"}


@pytest.mark.parametrize("manager", ["launchd", "systemd"])
@pytest.mark.parametrize("version", ["1.2.0", "1.5.0"])
def test_a_dashboard_that_copies_in_place_is_stopped_before_the_checkout_changes(tmp_path, version, manager):
    machine = Upgrade(tmp_path, _named(version), manager=manager)
    done = machine.bash("resolve_repo")
    assert done.returncode == 0 and machine.updated(), done.stderr
    stops = [call for call in machine.recorded() if call.startswith(STOPS[manager])]
    assert stops and stops[0].endswith(f"@ {version}"), machine.recorded()
    assert not machine.runs.exists(), "it stays stopped until the new one starts"


@pytest.mark.parametrize("line", [_named("1.6.0"), _named("1.8.0"), _named("1.9.2"), _named("1.10.0"), _named("1.50.0"),
                                  'version: "1.5.x"', "version:", "description: no version"])
def test_a_later_or_unknown_release_keeps_its_dashboard(tmp_path, line):
    machine = Upgrade(tmp_path, line)
    done = machine.bash("resolve_repo")
    assert done.returncode == 0 and (machine.install / "MORE").exists(), done.stderr
    assert machine.recorded() == [] and machine.runs.exists()


def test_a_run_told_to_start_no_dashboard_stops_none(tmp_path):
    machine = Upgrade(tmp_path, _named("1.5.0"))
    assert machine.bash("resolve_repo", auto_dashboard="0").returncode == 0
    assert machine.updated() and machine.recorded() == [] and machine.runs.exists()


@pytest.mark.parametrize("manager", ["launchd", "systemd"])
@pytest.mark.parametrize(("ends", "code"), [("exit 1", 1), ("kill -INT $$", 130)], ids=["failure", "ctrl-c"])
def test_the_old_dashboard_runs_again_after_a_rollback(tmp_path, manager, ends, code):
    machine = Upgrade(tmp_path, _named("1.5.0"), manager=manager)
    done = machine.bash("trap install_record_on_exit EXIT", "trap 'exit 130' INT", "resolve_repo",
                        f'[ ! -e "{machine.runs}" ] || echo STILL-RUNNING', ends)
    assert done.returncode == code and "STILL-RUNNING" not in done.stdout, done.stdout + done.stderr
    assert machine.runs.exists(), machine.recorded()


def test_a_dashboard_without_a_service_is_stopped_and_started_again_by_a_rollback(tmp_path):
    machine = Upgrade(tmp_path, _named("1.5.0"), manager="none")
    hermes = tmp_path / ".local" / "bin" / "hermes"
    hermes.parent.mkdir(parents=True)
    hermes.write_text("#!/bin/sh\nwhile :; do sleep 0.1; done\n", encoding="utf-8")
    hermes.chmod(0o755)
    dashboard = subprocess.Popen([str(hermes), "blackbox", "dashboard"])
    threading.Thread(target=dashboard.wait, daemon=True).start()   # so that it is gone once it ended, as for init
    try:
        machine.lsof = f"kill -0 {dashboard.pid} 2>/dev/null && echo {dashboard.pid}"
        done = machine.bash("trap install_record_on_exit EXIT", "resolve_repo",
                            f"kill -0 {dashboard.pid} 2>/dev/null && echo STILL-RUNNING", "exit 1")
        assert "STILL-RUNNING" not in done.stdout and dashboard.wait(timeout=10) != 0
    finally:
        dashboard.kill()
    assert machine.recorded() == [f"alone: {hermes} blackbox dashboard"], done.stdout + done.stderr
