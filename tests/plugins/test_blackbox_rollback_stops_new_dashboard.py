"""A rollback stops the dashboard, and waits until it is gone, before it puts the files back.

An upgrade that failed late left Blackbox's lines in the shell startup files: by then the dashboard ran the new code, and
it wrote them again after the rollback had put the files back. The dashboard here is a real process that writes its file
again as soon as it is changed, also for a while after it was told to stop. The installer's own record and rollback run in
bash; ``launchctl`` and ``systemctl`` are stand-ins that start and stop that process.
"""

from __future__ import annotations

import shlex
import subprocess
import sys
from pathlib import Path

import pytest

from tests.plugins._blackbox_installer_shell import installer_functions
from tests.test_blackbox_install_all_or_nothing import TEXT, _alive, _assignment, _run, _sandbox
from tests.waiting import wait_until

pytestmark = pytest.mark.live_system_guard_bypass   # stand-in service managers in a temporary HOME; nothing real is touched

LABEL, UNIT = "ai.umanitek.blackbox-dashboard", "blackbox-dashboard"
FUNCTIONS = ("blackbox_launchd_wait_gone", "blackbox_launchd_reload", "blackbox_dashboard_supervisor", "blackbox_dashboard_control",
             "blackbox_dashboard_pids", "stop_blackbox_dashboard", "stop_dashboard_and_wait", "can_write_system_units", "run_detached")

#: ``dashboard.py <state> <release> <file>``: "new" writes its line whenever the file lacks it, and ends 0.6 s after TERM.
_DASHBOARD = """
import os, pathlib, signal, sys, time
state, release, target = pathlib.Path(sys.argv[1]), sys.argv[2], pathlib.Path(sys.argv[3])
ends = []
signal.signal(signal.SIGTERM, lambda *_: ends or ends.append(time.monotonic() + 0.6))
(state / "pid").write_text(str(os.getpid()), encoding="utf-8")
with (state / "started").open("a", encoding="utf-8") as log:
    log.write(release + "\\n")
while not ends or time.monotonic() < ends[0]:
    if release == "new" and "sandbox" not in (target.read_text(encoding="utf-8") if target.exists() else ""):
        with target.open("a", encoding="utf-8") as file:
            file.write("sandbox lines\\n")
    time.sleep(0.01)
"""

#: Starts what the service's file names, as it was at the last read; a stop answers at once (launchd) or when it ended.
_MANAGER = """#!/usr/bin/env bash
state=@STATE@; echo "$(basename "$0") $*" >>"$state/calls"
pid="$(cat "$state/pid" 2>/dev/null)"
run() { rm -f "$state/pid"; @PYTHON@ "$state/dashboard.py" "$state" "$(cat "$1")" "$HOME/.zshrc" </dev/null >/dev/null 2>&1 & : >"$state/loaded"
        while [ ! -s "$state/pid" ]; do sleep 0.02; done; }
end() { rm -f "$state/loaded"; [ -z "$pid" ] || kill "$pid" 2>/dev/null; }
gone() { while [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; do sleep 0.02; done; }
case "$(basename "$0") $*" in
    *blackbox-dashboard*|*daemon-reload*) ;;   # the only service here
    *) exit 3 ;;
esac
case "$(basename "$0") $*" in
    "launchctl print "*) [ -e "$state/loaded" ] || { [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; } ;;
    "launchctl bootout "*) end ;;
    "launchctl bootstrap "*) run "$3" ;;
    "launchctl "*) exit 3 ;;
    *is-active*) @SCOPE@ && [ -e "$state/loaded" ] ;;
    *is-enabled*) @SCOPE@ ;;
    *daemon-reload*) ;;
    *restart*) @SCOPE@ && { end; gone; run @UNITS@/blackbox-dashboard.service; } ;;
    *stop*) @SCOPE@ && { end; gone; } ;;
    *) exit 3 ;;
esac
"""


class Machine:
    """A machine whose dashboard runs the "old" release under *manager* ("alone": started by hand), or is off."""

    def __init__(self, tmp_path: Path, manager: str, *, on: bool = True) -> None:
        self.manager, self.paths, self.state = manager, _sandbox(tmp_path), tmp_path / "state"
        self.home, self.zshrc = self.paths["home"], self.paths["home"] / ".zshrc"
        self.state.mkdir()
        (self.state / "dashboard.py").write_text(_DASHBOARD, encoding="utf-8")
        (self.state / "started").write_text("", encoding="utf-8")
        self.zshrc.write_text("mine\n", encoding="utf-8")
        units = self.home / ("system-units" if manager == "systemd" else ".config/systemd/user")
        self.definition = {"launchd": self.home / "Library" / "LaunchAgents" / f"{LABEL}.plist"}.get(manager, units / f"{UNIT}.service")
        if manager != "alone":
            self.definition.parent.mkdir(parents=True)
            self.definition.write_text("old", encoding="utf-8")
        scope = '[ "$1" = --user ]' if manager == "systemd-user" else '[ "$1" != --user ]'
        for name in ("launchctl",) if manager == "launchd" else ("systemctl",) if manager.startswith("systemd") else ():
            self._tool(name, _MANAGER.replace("@SCOPE@", scope).replace("@UNITS@", shlex.quote(str(units))))
        self._tool("uname", f"#!/bin/sh\necho {'Darwin' if manager == 'launchd' else 'Linux'}\n")
        # The dashboard's process, as the installer asks for it: who listens on the port, and its command line.
        self._tool("lsof", '#!/bin/sh\npid="$(cat @STATE@/pid 2>/dev/null)"; kill -0 "$pid" 2>/dev/null && echo "$pid"\n')
        self._tool("ps", "#!/bin/sh\necho hermes blackbox dashboard\n")
        for tool in ("bash", "basename", "nohup"):
            real = next(folder / tool for folder in (Path("/bin"), Path("/usr/bin")) if (folder / tool).exists())
            (self.paths["bin"] / tool).symlink_to(real)
        hermes = self.home / ".local" / "bin" / "hermes"
        hermes.parent.mkdir(parents=True)
        self._tool(str(hermes), '#!/bin/sh\nexec @PYTHON@ @STATE@/dashboard.py @STATE@ old "$HOME/.zshrc"\n')
        self.before = self._start_before() if on else ""

    def _tool(self, name: str, text: str) -> None:
        path = self.paths["bin"] / name
        path.write_text(text.replace("@STATE@", shlex.quote(str(self.state))).replace("@PYTHON@", shlex.quote(sys.executable)),
                        encoding="utf-8")
        path.chmod(0o755)

    def _start_before(self) -> str:
        if self.manager == "alone":
            return f'"$HOME/.local/bin/hermes" blackbox dashboard </dev/null >/dev/null 2>&1 &\n{self.wait}'
        return {"launchd": f'launchctl bootstrap gui/0 "{self.definition}"', "systemd": f"systemctl restart {UNIT}",
                "systemd-user": f"systemctl --user restart {UNIT}"}[self.manager]

    @property
    def wait(self) -> str:
        return f'while [ ! -s "{self.state}/pid" ]; do sleep 0.02; done\n'

    @property
    def upgrade(self) -> str:
        """What the end of an upgrade does: the new dashboard runs, in place of the old one, and has written its lines."""
        if self.manager == "alone":
            start = (f'stop_blackbox_dashboard; rm "{self.state}/pid"\n'
                     f'run_detached /dev/null {shlex.quote(sys.executable)} "{self.state}/dashboard.py" "{self.state}" new "$HOME/.zshrc"\n{self.wait}')
        else:
            start = f'printf new >"{self.definition}"\nblackbox_dashboard_control reload {self.manager}\n'
        return start + 'while ! grep -q sandbox "$HOME/.zshrc"; do sleep 0.02; done\n'

    def fail(self, body: str, *, ends: str = "false") -> subprocess.CompletedProcess[str]:
        """One run that records the machine, does *body* and fails; what is still running is stopped afterwards."""
        defined = installer_functions(TEXT)
        functions = "\n".join(defined[name] for name in FUNCTIONS if name in defined)
        return _run(self.paths, f"""
{_assignment("BLACKBOX_DASHBOARD_LAUNCHD_LABEL")}
BLACKBOX_LAUNCHD_GONE_TRIES=60 BLACKBOX_DASHBOARD_STOP_TRIES=100 BLACKBOX_AUTO_DASHBOARD=${{BLACKBOX_AUTO_DASHBOARD:-1}}
sleep() {{ command sleep 0.05; }}
{functions}
{self.before}
install_record_begin
{body}
{ends}
""")

    def releases(self) -> list[str]:
        return (self.state / "started").read_text(encoding="utf-8").split()

    def pid(self) -> int:
        return int((self.state / "pid").read_text(encoding="utf-8"))

    def runs(self) -> bool:
        return (self.state / "pid").exists() and _alive(self.pid())


@pytest.fixture
def machine_of(tmp_path):
    made: list[Machine] = []

    def make(manager: str, **options) -> Machine:
        made.append(Machine(tmp_path, manager, **options))
        return made[-1]

    yield make
    for machine in made:
        if machine.runs():
            subprocess.run(["kill", "-9", str(machine.pid())], check=False)


EVERY = pytest.mark.parametrize("manager", ["launchd", "systemd", "systemd-user", "alone"])


@EVERY
@pytest.mark.parametrize("ends", ["false", "kill -INT $$"], ids=["failure", "ctrl-c"])
def test_the_new_dashboard_writes_nothing_after_the_files_are_back(machine_of, manager, ends):
    machine = machine_of(manager)
    done = machine.fail(machine.upgrade, ends=ends)
    wait_until(lambda: machine.releases()[-1] == "old" and machine.runs(), timeout=10, what="the old dashboard")
    assert machine.releases() == ["old", "new", "old"], done.stdout + done.stderr
    assert machine.zshrc.read_text(encoding="utf-8") == "mine\n", done.stdout + done.stderr
    assert "Checked: the Blackbox program and your settings are as they were before this attempt." in done.stdout


@EVERY
def test_a_dashboard_that_was_off_stays_off(machine_of, manager):
    machine = machine_of(manager, on=False)
    done = machine.fail(machine.upgrade if manager != "alone" else machine.upgrade.replace("stop_blackbox_dashboard; rm", "rm -f"))
    assert machine.releases() == ["new"] and not machine.runs(), done.stdout + done.stderr
    assert machine.zshrc.read_text(encoding="utf-8") == "mine\n"


@EVERY
def test_a_run_that_starts_no_dashboard_leaves_the_old_one_running(machine_of, manager):
    machine = machine_of(manager)
    done = machine.fail("BLACKBOX_AUTO_DASHBOARD=0")
    wait_until(machine.runs, timeout=10, what="the old dashboard")
    assert set(machine.releases()) == {"old"}, done.stdout + done.stderr


@EVERY
def test_a_refusal_before_the_first_change_leaves_the_dashboard_alone(machine_of, manager):
    machine = machine_of(manager)
    done = machine.fail("INSTALL_ONLY_LOOKED=true")
    assert machine.releases() == ["old"] and machine.runs(), done.stdout + done.stderr


def test_the_old_dashboard_copying_its_plugin_again_is_not_a_leftover(machine_of):
    """Up to 1.5.0 a starting dashboard copied the plugin anew: looked at after that, the folder read as "not restored"."""
    machine = machine_of("systemd-user")
    plugin = machine.paths["hermes"] / "plugins" / "blackbox"
    plugin.mkdir(parents=True)
    (plugin / "plugin.yaml").write_text("old\n", encoding="utf-8")
    copies = f'rollback_confirm_services() {{ {machine.wait}mkdir "{plugin}/copied-again"; }}\n'
    done = machine.fail(copies + machine.upgrade)
    assert (plugin / "copied-again").is_dir() and "not restored" not in done.stdout + done.stderr, done.stdout
