"""The dashboard and the ``blackbox`` command start although Blackbox's entry is gone from Hermes's settings (BB-379).

Live rounds, macOS and Linux: with the dashboard stopped, the entry was taken out. Hermes then knows no ``blackbox``
command, so the service's ``hermes blackbox dashboard`` ended with status 2 for ever, ``blackbox status`` failed too, and
the watch that puts an entry back runs inside the dashboard that could not start. Nobody was told.

Contracts, through what the installer writes (the systemd unit, the launchd launcher, the ``blackbox`` command) and the
real ``hermes`` command line in a throwaway home: the entry is back before Hermes is asked for the command, and the loss
waits for the dashboard, which says it as HIGH; an agent the person switched off stays off, with the command kept; and a
check that fails or hangs never keeps the dashboard from starting.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import sysconfig
import time
from pathlib import Path

import pytest

from plugins.blackbox.kernel import yaml_files

ROOT = Path(__file__).resolve().parents[2]
INSTALLER = ROOT / "scripts" / "blackbox-install.sh"
CHECK = ROOT / "plugins" / "blackbox" / "attach" / "entry_watch" / "before_start.py"
pytestmark = [pytest.mark.live_system_guard_bypass,   # the installer's text names services; every tool here is a stub
              pytest.mark.skipif(os.name == "nt", reason="the POSIX installer's services and command")]


class Home:
    """A throwaway home with Blackbox attached to its Hermes the way an install leaves it (a copy under ``plugins/``)."""

    def __init__(self, folder: Path, bytecode: Path) -> None:
        self.folder, self.hermes = folder, folder / ".hermes"
        self.state, self.config = self.hermes / "blackbox", self.hermes / "config.yaml"
        self.state.mkdir(parents=True)
        self.config.write_text("plugins:\n  enabled:\n  - disk-cleanup\n", encoding="utf-8")
        self.env = {"HOME": str(folder), "HERMES_HOME": str(self.hermes), "BLACKBOX_HOME": str(self.state), "TZ": "UTC",
                    "PATH": f"{folder}/bin:/usr/bin:/bin", "PYTHONPATH": str(ROOT), "PYTHONPYCACHEPREFIX": str(bytecode)}
        (folder / "venv" / "bin").mkdir(parents=True)
        for program, line in (("venv/bin/python", f'exec "{sys.executable}" "$@"'),
                              ("venv/bin/hermes", f'exec "{sys.executable}" -m hermes_cli.main "$@"')):
            (folder / program).write_text(f"#!/bin/sh\n{line}\n", encoding="utf-8")
            (folder / program).chmod(0o755)
        self.python("from plugins.blackbox import attach; attach.attach_hermes(Path(os.environ['HERMES_HOME']))")

    def python(self, code: str) -> None:
        subprocess.run([sys.executable, "-P", "-c", "import os\nfrom pathlib import Path\n" + code], env=self.env, check=True,
                       capture_output=True, timeout=60)

    def run(self, *command: str, **extra: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(command, env={**self.env, **extra}, capture_output=True, text=True, timeout=60, check=False)

    def take_the_entry_out(self) -> None:
        """As the live rounds did: the one line of ``plugins.enabled``, the rest unchanged."""
        text = self.config.read_text(encoding="utf-8")
        left = re.sub(r"(?m)^\s*- blackbox\s*\n", "", text)
        assert left != text
        self.config.write_text(left, encoding="utf-8")

    def plugins(self) -> dict:
        return yaml_files.load_for_edit(self.config)["plugins"]

    def losses(self) -> list[dict]:
        kept = self.state / "attach-entry-losses.json"
        return json.loads(kept.read_text(encoding="utf-8"))["losses"] if kept.exists() else []


@pytest.fixture(scope="module")
def bytecode(tmp_path_factory):
    """Hermes's compiled modules, kept for the whole file: compiling them again at every start took most of its time."""
    return tmp_path_factory.mktemp("bytecode")


@pytest.fixture()
def home(tmp_path, bytecode):
    return Home(tmp_path.resolve(), bytecode)


def _function(name: str) -> str:
    source = INSTALLER.read_text(encoding="utf-8")
    start = source.index(f"\n{name}() {{\n") + 1
    return source[start:source.index("\n}\n", start) + 3]


def _constant(name: str) -> str:
    return re.search(rf"^{name}=\S+", INSTALLER.read_text(encoding="utf-8"), re.MULTILINE).group(0)


def _install(home: Home, system: str, *lines: str, venv: str = "") -> None:
    """Runs the installer's own functions for *home* on a machine that says it is *system*; services are stubs."""
    stubs = home.folder / "bin"
    stubs.mkdir(exist_ok=True)
    for name, body in (("uname", f"echo {system}"), ("systemctl", "exit 0"), ("launchctl", "exit 0"), ("loginctl", "exit 0"),
                       ("node", "exit 0"), ("curl", "exit 0")):
        (stubs / name).write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        (stubs / name).chmod(0o755)
    names = ("through_engine_link", "blackbox_unit_values_plain", "blackbox_pycache", "shell_quoted", "entry_check_command", "write_service_launcher",
             "blackbox_dashboard_service_path", "blackbox_launchd_wait_gone", "blackbox_launchd_reload", "blackbox_dashboard_supervisor",
             "blackbox_dashboard_control", "blackbox_dashboard_answers_within", "register_dashboard_service", "systemd_unavailable",
             "can_write_system_units", "linux_services_unavailable", "system_sudo", "install_blackbox_shim")
    script = "\n".join([
        "set -euo pipefail", 'ok() { :; }', 'warn() { echo "WARN $*" >&2; }', "step() { :; }", "sleep() { :; }", "id() { echo 1000; }",
        "ensure_user_lingering() { :; }", "xml_escape() { printf '%s' \"$1\"; }", "run_detached() { :; }",
        f"HOME={home.folder}", f"HERMES_HOME={home.hermes}", f"BLACKBOX_HOME={home.state}", f"REPO_DIR={ROOT}",
        f"VENV_DIR={venv or home.folder / 'venv'}", f"HERMES_BIN={home.folder}/venv/bin/hermes", "BLACKBOX_AUTO_DASHBOARD=1",
        f"BLACKBOX_SYSTEMD_RUNTIME_DIR={home.folder}", f"BLACKBOX_SYSTEMD_DIR={home.folder}/etc-systemd",
        *(_constant(name) for name in ("BLACKBOX_SERVICE_SYSTEM_PATH", "BLACKBOX_DASHBOARD_LAUNCHD_LABEL", "BLACKBOX_DASHBOARD_ANSWER_WAIT_SECONDS",
                                       "BLACKBOX_DASHBOARD_RESTART_PENDING", "BLACKBOX_DASHBOARD_UNIT_OWNS", "BLACKBOX_LAUNCHD_GONE_TRIES")),
        *(_function(name) for name in names), *lines])
    done = subprocess.run(["bash", "-c", script], env={"PATH": f"{stubs}:/usr/bin:/bin"}, capture_output=True, text=True, check=False)
    assert done.returncode == 0 and "WARN" not in done.stderr, done.stderr


def _systemd(home: Home, *arguments: str) -> subprocess.CompletedProcess[str]:
    """What systemd does with the unit the installer wrote: each ExecStartPre (a "-" one may fail), then ExecStart."""
    _install(home, "Linux", "register_dashboard_service")
    unit = (home.folder / ".config/systemd/user/blackbox-dashboard.service").read_text(encoding="utf-8")
    said = dict(line.removeprefix("Environment=").split("=", 1) for line in unit.splitlines() if line.startswith("Environment="))
    for before in re.findall(r"^ExecStartPre=-(.*)$", unit, re.MULTILINE):
        home.run(*before.split(), **{**said, "PATH": home.env["PATH"], "PYTHONPYCACHEPREFIX": home.env["PYTHONPYCACHEPREFIX"]})
    return home.run(*re.search(r"^ExecStart=(.*)$", unit, re.MULTILINE).group(1).split(), *arguments)


def _launchd(home: Home, *arguments: str) -> subprocess.CompletedProcess[str]:
    _install(home, "Darwin", "register_dashboard_service")
    return home.run(str(home.state / "bin" / "Blackbox"), "blackbox", "dashboard", *arguments)


def _command(home: Home, *arguments: str) -> subprocess.CompletedProcess[str]:
    """The ``blackbox`` command, beside the person's ``hermes``."""
    folder = home.folder / ".local" / "bin"
    folder.mkdir(parents=True, exist_ok=True)
    if not (folder / "hermes").exists():
        (folder / "hermes").symlink_to(home.folder / "venv" / "bin" / "hermes")
    _install(home, "Linux", f'install_blackbox_shim "{folder}"')
    return home.run(str(folder / "blackbox"), "dashboard", *arguments)


STARTS = pytest.mark.parametrize("start", [_systemd, _launchd, _command])


@STARTS
@pytest.mark.parametrize("how", ["entry-taken-out", "hermes-plugins-disable"])
def test_a_start_puts_a_lost_entry_back_and_leaves_the_loss_to_be_said(home, start, how):
    if how == "entry-taken-out":
        home.take_the_entry_out()
    else:
        # What `hermes plugins disable blackbox` leaves (captured from the real command, which takes 20 s and more).
        home.config.write_text("plugins:\n  enabled:\n  - disk-cleanup\n  disabled:\n  - blackbox\n", encoding="utf-8")
    assert home.run(str(home.folder / "venv/bin/hermes"), "blackbox", "dashboard", "--help").returncode == 2, "the live failure"
    done = start(home, "--help")   # --help: the command is there; no dashboard is started
    assert done.returncode == 0 and "--port" in done.stdout, done.stderr
    assert "blackbox" in home.plugins()["enabled"] and "disk-cleanup" in home.plugins()["enabled"]
    # This home never had settings, and nothing read them: there is no copy to tell that by.
    assert home.losses() == [{"kind": "hermes", "target": str(home.hermes), "outcome": "restored", "settings": "gone"}]


@pytest.mark.parametrize("lost", ["the section", "the file"])
def test_a_start_puts_settings_lost_with_the_entry_back_too(home, lost):
    mine = {"mode": "block", "protected_paths": ["~/Private/**"]}
    config = yaml_files.load_for_edit(home.config)
    config["plugins"]["entries"] = {"blackbox": mine}
    yaml_files.dump_yaml(home.config, config)
    home.python("import hermes_cli.config\nfrom plugins.blackbox.kernel.config_values import saved_entry\nsaved_entry.read()")
    home.config.unlink()
    if lost == "the section":
        home.config.write_text("plugins:\n  enabled:\n  - disk-cleanup\n", encoding="utf-8")
    assert _systemd(home, "--help").returncode == 0
    assert "blackbox" in home.plugins()["enabled"] and home.plugins()["entries"]["blackbox"] == mine
    assert [loss.get("settings") for loss in home.losses()] == ["back"]


@STARTS
def test_a_hermes_the_person_switched_off_stays_off_and_the_command_works(home, start):
    home.python("from plugins.blackbox import attach; attach.detach_hermes(Path(os.environ['HERMES_HOME']))")
    home.take_the_entry_out()
    assert start(home, "--help").returncode == 0
    home.python("from plugins.blackbox import attach\nassert not attach.is_attached('hermes', os.environ['HERMES_HOME'])")
    assert home.losses() == []


@STARTS
def test_a_start_with_the_entry_in_place_changes_nothing(home, start):
    (home.folder / "venv/bin/hermes").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    before = home.config.read_text(encoding="utf-8")
    assert start(home, "--help").returncode == 0
    assert home.config.read_text(encoding="utf-8") == before and home.losses() == []


@STARTS
def test_settings_that_can_not_be_read_or_a_check_that_is_gone_do_not_stop_the_start(home, start):
    """The start goes on to Hermes, whatever came of the check: here a stand-in that says it was reached."""
    (home.folder / "venv/bin/hermes").write_text('#!/bin/sh\necho "reached $*"\n', encoding="utf-8")
    home.config.write_text("plugins: [\n", encoding="utf-8")
    assert "reached blackbox dashboard" in start(home).stdout
    assert home.config.read_text(encoding="utf-8") == "plugins: [\n", "never written over"
    (home.folder / "venv/bin/python").unlink()
    if start is _launchd:
        assert "reached blackbox dashboard" in home.run(str(home.state / "bin" / "Blackbox"), "blackbox", "dashboard").stdout
    elif start is _command:
        assert "reached blackbox dashboard" in home.run(str(home.folder / ".local/bin/blackbox"), "dashboard").stdout


@pytest.mark.parametrize("work", ["threading.Event().wait", "lambda: 1 / 0"], ids=["hangs", "fails"])
def test_a_check_that_hangs_or_fails_is_left_behind_and_says_nothing_was_put_back(home, work):
    began = time.monotonic()
    done = home.run(sys.executable, "-P", "-c", f"""
import runpy, threading
check = runpy.run_path({str(CHECK)!r})
raise SystemExit(check["run"]({work}, within=0.2 if "Event" in {work!r} else 20))""")
    assert done.returncode == 0 and "NOT put back" in done.stderr, done.stderr
    assert time.monotonic() - began < 30


def test_a_home_whose_command_was_taken_out_on_purpose_is_left_alone(home):
    """``detach --remove-command`` (an uninstall): the entry is meant to be gone."""
    home.python("from plugins.blackbox import attach; attach.detach_hermes(Path(os.environ['HERMES_HOME']), remove_command=True)")
    before = home.config.read_text(encoding="utf-8")
    assert home.run(sys.executable, "-P", str(CHECK)).returncode == 0
    assert home.config.read_text(encoding="utf-8") == before and home.losses() == []


@pytest.mark.parametrize("start", ["launcher", "command"])
def test_a_check_an_older_version_does_not_have_is_passed_over_without_a_word(home, start):
    """A failed upgrade puts the older code back, not the command written in between: it named a file that is gone."""
    code, folder = home.folder / "code", home.folder / ".local" / "bin"
    check = code / CHECK.relative_to(ROOT)
    for program in (check, folder / "hermes", home.folder / "venv/bin/hermes"):
        program.parent.mkdir(parents=True, exist_ok=True)
        program.write_text('#!/bin/sh\necho "reached $*"\n', encoding="utf-8")
        program.chmod(0o755)
    _install(home, "Darwin", f'REPO_DIR="{code}"', "register_dashboard_service", f'install_blackbox_shim "{folder}"')
    written = {"launcher": (home.state / "bin" / "Blackbox", "blackbox", "status"), "command": (folder / "blackbox", "status")}[start]
    assert str(check) in written[0].read_text(encoding="utf-8")
    check.unlink()
    done = home.run(*map(str, written))
    assert (done.returncode, done.stdout, done.stderr) == (0, "reached blackbox status\n", "")


def test_setup_run_by_hermess_shared_python_names_the_environment_that_reads_the_settings(home):
    """BB-452: Hermes's launcher runs a shared Python and adds its environment's library folder by hand, so ``blackbox setup``
    named the shared one: no YAML library, and both the dashboard's launcher and the ``blackbox`` command put nothing back."""
    bare, environment = getattr(sys, "_base_executable", sys.executable), home.folder / "environments" / "1" / "venv"
    subprocess.run([bare, "-m", "venv", "--without-pip", str(environment)], check=True, capture_output=True, timeout=120)
    library = next(environment.glob("lib/python*/site-packages"))
    (library / "hermes.pth").write_text(f"{ROOT}\nimport site; site.addsitedir({sysconfig.get_paths()['purelib']!r})\n", encoding="utf-8")
    as_hermes_starts = f"import site, sys; site.addsitedir({str(library)!r}); sys.path.insert(0, {str(ROOT)!r}); "
    setup = home.run(bare, "-P", "-c", as_hermes_starts + "from plugins.blackbox import setup; print(setup.setup_environment()['VENV_DIR'])", PYTHONPATH="")
    assert setup.returncode == 0, setup.stderr
    folder = home.folder / ".local" / "bin"
    folder.mkdir(parents=True)
    (folder / "hermes").symlink_to(home.folder / "venv" / "bin" / "hermes")
    (home.folder / "venv/bin/hermes").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    _install(home, "Darwin", "register_dashboard_service", f'install_blackbox_shim "{folder}"', venv=setup.stdout.strip())
    for command in ((str(home.state / "bin" / "Blackbox"), "blackbox", "status"), (str(folder / "blackbox"), "status")):
        home.take_the_entry_out()
        done = home.run(*command, PYTHONPATH="")
        assert "blackbox" in home.plugins()["enabled"] and "defaults" not in done.stderr, done.stderr
