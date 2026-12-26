"""The store read front starts, and is proven and put in service, from the EXACT command the installer registers, in
both engine layouts (BBD-025; scripts/blackbox-install.sh ``register_read_front_service``).

The installer started the front with ``<VENV_DIR>/bin/python -P -m plugins.blackbox.sync.read_front``. In an engine
that ships its own interpreter (Hermes' launcher layout: a bare interpreter that the ``hermes`` launcher starts with
the code's folders on ``PYTHONPATH`` and the site folder added by a bootstrap, ``scripts/build/launchers.py``),
VENV_DIR is the bare interpreter's prefix: ``No module named 'plugins'``, so the front never ran, its proof failed the
same way, and verified lookups stayed down. A plain venv install was not affected. The front now starts as every
Blackbox service does, through the recorded ``hermes``: ``blackbox read-front serve <port>`` for the LaunchAgent and
the Linux user unit, ``blackbox read-front prove`` for the proof step.

Each case runs the installer's real functions with a ``launchctl`` / ``systemctl`` stand-in that STARTS what it is
given (the plist's ProgramArguments and environment, the unit's ExecStart and Environment), so the front that answers
the proof is the registered command itself; nothing reaches the person's launchd or systemd. The dashboard's
registered command is checked to reach the plugin in each layout too (``--help``: the dashboard itself is never
started here, LES-120).
"""

from __future__ import annotations

import importlib.util
import json
import plistlib
import shlex
import socket
import subprocess
import sys
import sysconfig
from pathlib import Path

import pytest

from plugins.blackbox.kernel.store import identity

REPO = Path(__file__).resolve().parents[2]
TEXT = (REPO / "scripts" / "blackbox-install.sh").read_text(encoding="utf-8")
LABEL = "ai.umanitek.blackbox-read-front"
POSIX = pytest.mark.skipif(sys.platform == "win32", reason="the launchd and systemd services are POSIX")


def _function(name: str) -> str:
    """The text of one installer function, skipping `}` lines inside its heredocs."""
    lines = TEXT[TEXT.index(f"\n{name}() {{\n") + 1:].splitlines(keepends=True)
    heredoc_end = None
    for index, line in enumerate(lines):
        if heredoc_end is not None:
            heredoc_end = None if line.strip() == heredoc_end else heredoc_end
        elif "<<" in line and not line.lstrip().startswith("#"):
            heredoc_end = line.split("<<", 1)[1].strip().strip("'").split()[0]
        elif line == "}\n":
            return "".join(lines[:index + 1])
    raise AssertionError(f"{name}() has no end")


def _assignment(name: str) -> str:
    return next(line for line in TEXT.splitlines() if line.startswith(f"{name}="))


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


SITE = sysconfig.get_paths()["purelib"]   # this interpreter's packages: Hermes' and Blackbox's dependencies
BARE = getattr(sys, "_base_executable", sys.executable)   # the interpreter with no environment of its own


def _plain_venv(where: Path) -> tuple[Path, Path]:
    """A real venv on the bare interpreter: the repo and this interpreter's packages on its path (as an install maps
    them), and a ``hermes`` console script as pip writes one. Returns (VENV_DIR, its hermes)."""
    subprocess.run([BARE, "-m", "venv", "--without-pip", str(where)], check=True, capture_output=True, timeout=120)
    venv_site = Path(subprocess.run([str(where / "bin" / "python"), "-c", "import sysconfig; print(sysconfig.get_paths()['purelib'])"],
                                    check=True, capture_output=True, text=True, timeout=60).stdout.strip())
    (venv_site / "blackbox-test-install.pth").write_text(f"{REPO}\nimport site; site.addsitedir({SITE!r})\n", encoding="utf-8")
    hermes = where / "bin" / "hermes"
    hermes.write_text(f"#!{where / 'bin' / 'python'}\nimport sys\nfrom hermes_cli.main import main\nsys.exit(main())\n",
                      encoding="utf-8")
    hermes.chmod(0o755)
    return where, hermes


def _bundled(where: Path) -> tuple[Path, Path]:
    """Hermes' launcher layout, minted by the build's own launcher writer: a bare interpreter, the code and the site
    folder reached only through the launcher. Returns (VENV_DIR as the installer read it: the bare prefix, its hermes)."""
    spec = importlib.util.spec_from_file_location("blackbox_test_launchers", REPO / "scripts" / "build" / "launchers.py")
    launchers = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(launchers)
    target = "darwin-arm64" if sys.platform == "darwin" else "linux-x64"
    commands = launchers.write_launchers(where, {"hermes": "hermes_cli.main:main"}, python=BARE, repo=str(REPO), site=SITE,
                                         target=target)
    return Path(sys.base_prefix), where / commands["hermes"]


LAYOUTS = {"plain-venv": _plain_venv, "bundled-engine": _bundled}

#: A launchctl that starts what it is given, as launchd would: ``bootstrap`` runs the plist's ProgramArguments with its
#: EnvironmentVariables from "/", ``bootout`` stops it, ``print`` answers while it runs. Pids are kept in *state*.
LAUNCHCTL = """
import os, plistlib, signal, subprocess, sys
state, args = {state!r}, sys.argv[1:]
open(state + ".calls", "a").write(" ".join(args) + "\\n")
def pid():
    try:
        value = int(open(state).read())
        os.kill(value, 0)
        return value
    except (OSError, ValueError):
        return None
if args[0] == "bootstrap":
    job = plistlib.load(open(args[2], "rb"))
    env = {{"PATH": "/usr/bin:/bin", "HOME": {home!r}, **job.get("EnvironmentVariables", {{}})}}
    log = open(state + ".log", "ab")
    child = subprocess.Popen(job["ProgramArguments"], cwd=job.get("WorkingDirectory", "/"), env=env, stdout=log,
                             stderr=log, start_new_session=True)
    open(state, "w").write(str(child.pid))
elif args[0] in ("bootout", "stop") and pid():
    os.kill(pid(), signal.SIGTERM)
elif args[0] == "print":
    sys.exit(0 if pid() else 113)
"""

#: A systemctl that starts what it is given (a user unit, or a system unit from *system*): ``restart <name>`` runs the
#: unit's ExecStart with its Environment= lines from its WorkingDirectory (or "/"), ``is-active`` answers while it runs.
#: It runs as the test's user: a system unit's User= is not taken (its node_uid is the installer's to record).
SYSTEMCTL = """
import os, shlex, signal, subprocess, sys
state, home, system, args = {state!r}, {home!r}, {system!r}, [arg for arg in sys.argv[1:] if arg != "--user"]
open(state + ".calls", "a").write(" ".join(args) + "\\n")
def pid():
    try:
        value = int(open(state).read())
        os.kill(value, 0)
        return value
    except (OSError, ValueError):
        return None
if args[0] == "restart":
    if pid():
        os.kill(pid(), signal.SIGTERM)
    user = os.path.join(home, ".config/systemd/user", args[1] + ".service")
    unit = open(user if os.path.exists(user) else os.path.join(system, args[1] + ".service")).read().splitlines()
    env, start, cwd = {{"PATH": "/usr/bin:/bin", "HOME": home}}, None, "/"
    for line in unit:
        if line.startswith("Environment="):
            name, _, value = shlex.split(line[len("Environment="):])[0].partition("=")
            env[name] = value
        elif line.startswith("ExecStart="):
            start = shlex.split(line[len("ExecStart="):])
        elif line.startswith("WorkingDirectory="):
            cwd = line[len("WorkingDirectory="):]
    log = open(state + ".log", "ab")
    child = subprocess.Popen(start, cwd=cwd, env=env, stdout=log, stderr=log, start_new_session=True)
    open(state, "w").write(str(child.pid))
elif args[0] == "stop" and pid():
    os.kill(pid(), signal.SIGTERM)
elif args[0] == "is-active":
    sys.exit(0 if pid() else 3)
"""


@pytest.fixture
def machine(tmp_path):
    """A home, a Blackbox home, a node home with its token, and a bin folder for the stand-ins; stops the front."""
    home, bb, dkg, bin_dir = (tmp_path / name for name in ("home", "bb", "dkg", "bin"))
    for folder in (home, dkg, bin_dir):
        folder.mkdir(parents=True)
    bb.mkdir(mode=0o700)
    (dkg / identity.TOKEN_FILE).write_text("node-token-for-the-test\n", encoding="utf-8")
    state = tmp_path / "service.pid"
    paths = {"home": home, "bb": bb, "dkg": dkg, "bin": bin_dir, "tmp": tmp_path, "state": state}
    yield paths
    for stand_in in ("launchctl", "systemctl"):   # the service is the stand-in's to stop, as launchd's or systemd's is
        if (bin_dir / stand_in).exists():
            subprocess.run([str(bin_dir / stand_in), "stop", LABEL], capture_output=True, timeout=30, check=False)


def _stand_in(machine, name: str, code: str) -> None:
    path = machine["bin"] / name
    path.write_text(f"#!{sys.executable}\n" + code.format(state=str(machine["state"]), home=str(machine["home"]),
                                                       system=str(machine["tmp"] / "system-units")), encoding="utf-8")
    path.chmod(0o755)


def _register(machine, layout: str, os_name: str, unit: str = "user") -> subprocess.CompletedProcess:
    venv_dir, hermes = LAYOUTS[layout](machine["tmp"] / layout)
    machine["hermes"] = hermes
    (machine["bin"] / "uname").write_text(f"#!/bin/sh\necho {os_name}\n", encoding="utf-8")
    (machine["bin"] / "uname").chmod(0o755)
    if os_name == "Darwin":
        _stand_in(machine, "launchctl", LAUNCHCTL)
    else:
        _stand_in(machine, "systemctl", SYSTEMCTL)
        units = machine["tmp"] / "system-units" if unit == "system" else machine["home"] / ".config" / "systemd" / "user"
        units.mkdir(parents=True)
        (units / "blackbox-dkg.service").write_text("[Unit]\nDescription=node\n[Service]\nExecStart=/bin/true\n", encoding="utf-8")
    script = f"""
ok() {{ echo "OK $*"; }}
warn() {{ echo "WARN $*"; }}
blackbox_launchd_wait_gone() {{ :; }}
blackbox_pycache() {{ echo {shlex.quote(str(machine['tmp'] / 'pycache'))}; }}
{_function("xml_escape")}
{_function("blackbox_launchd_reload")}
{_function("shell_quoted")}
{_function("entry_check_command")}
{_function("write_service_launcher")}
{_function("register_read_front_unit")}
{_assignment("BLACKBOX_READ_FRONT_LAUNCHD_LABEL")}
{_assignment("BLACKBOX_READ_FRONT_UNIT")}
BLACKBOX_SYSTEMD_DIR={shlex.quote(str(machine['tmp'] / 'system-units'))}
BLACKBOX_READ_FRONT_PORT={machine['port']}
BLACKBOX_READ_FRONT_PROOF_WAIT_SECONDS=45
HOME={shlex.quote(str(machine['home']))}
HERMES_HOME={shlex.quote(str(machine['tmp'] / 'hermes'))}
BLACKBOX_HOME={shlex.quote(str(machine['bb']))}
BLACKBOX_DKG_HOME={shlex.quote(str(machine['dkg']))}
VENV_DIR={shlex.quote(str(venv_dir))}
HERMES_BIN={shlex.quote(str(hermes))}
REPO_DIR={shlex.quote(str(REPO))}
{_function("register_read_front_service")}
register_read_front_service
"""
    path = machine["tmp"] / "under-test.sh"
    path.write_text(script, encoding="utf-8")
    env = {"PATH": f"{machine['bin']}:/usr/bin:/bin", "HOME": str(machine["home"])}
    return subprocess.run(["bash", str(path)], capture_output=True, text=True, timeout=240, env=env, check=False)


def _service_log(machine) -> str:
    log = Path(str(machine["state"]) + ".log")
    return log.read_text(encoding="utf-8", errors="replace")[-2000:] if log.exists() else "(the service wrote nothing)"


@POSIX
@pytest.mark.parametrize("os_name", ["Darwin", "Linux"])
@pytest.mark.parametrize("layout", sorted(LAYOUTS))
def test_the_registered_front_starts_and_is_put_in_service_in_every_engine_layout(machine, layout, os_name):
    machine["port"] = _free_port()
    result = _register(machine, layout, os_name)
    said = result.stdout + result.stderr
    assert "OK store read front registered and in service" in said, said + "\nservice: " + _service_log(machine)
    record = json.loads((machine["bb"] / "store-read-front.json").read_text(encoding="utf-8"))
    assert record == {"port": machine["port"]} and (machine["bb"] / "store-read-front.expected").exists()


@POSIX
def test_the_system_units_command_the_one_exception_starts_and_is_proven_in_a_plain_venv(machine):
    """The launch definition's one exception (the installer's register_read_front_unit says why): a Linux root install's
    system unit runs the venv's own python with -P as the node's user. Only a root install has one, and it always has
    the real venv, so its command is started here in a plain venv: it must answer the proof and go in service."""
    machine["port"] = _free_port()
    result = _register(machine, "plain-venv", "Linux", unit="system")
    said = result.stdout + result.stderr
    assert "OK store read front registered and in service" in said, said + "\nservice: " + _service_log(machine)
    unit = (machine["tmp"] / "system-units" / "blackbox-read-front.service").read_text(encoding="utf-8")
    venv_python = machine["tmp"] / "plain-venv" / "bin" / "python"
    assert f'\nExecStart="{venv_python}" -P -m plugins.blackbox.sync.read_front {machine["port"]}\n' in unit
    assert "\nProtectHome=read-only\n" in unit and f"\nWorkingDirectory={REPO}\n" in unit
    record = json.loads((machine["bb"] / "store-read-front.json").read_text(encoding="utf-8"))
    assert record == {"port": machine["port"], "node_uid": 0}   # a node unit with no User= runs as root


@POSIX
@pytest.mark.parametrize("layout", sorted(LAYOUTS))
def test_the_launchagent_and_the_user_unit_run_the_front_through_the_recorded_hermes(machine, layout):
    """One launch definition, as the dashboard's: the LaunchAgent runs Blackbox's service launcher for the recorded
    hermes, the user unit that hermes itself, each with ``blackbox read-front serve <port>``."""
    machine["port"] = _free_port()
    _register(machine, layout, "Darwin")
    with (machine["home"] / "Library" / "LaunchAgents" / f"{LABEL}.plist").open("rb") as handle:
        job = plistlib.load(handle)
    launcher, *rest = job["ProgramArguments"]
    assert rest == ["blackbox", "read-front", "serve", str(machine["port"])]
    assert str(machine["hermes"]) in Path(launcher).read_text(encoding="utf-8") and "WorkingDirectory" not in job


@POSIX
@pytest.mark.parametrize("layout", sorted(LAYOUTS))
def test_the_dashboards_registered_command_reaches_the_plugin_in_every_engine_layout(machine, layout):
    """The dashboard's LaunchAgent and unit run ``<hermes> blackbox dashboard``: in each layout that command reaches the
    plugin (asked for its usage only: the dashboard is never started here)."""
    _venv_dir, hermes = LAYOUTS[layout](machine["tmp"] / layout)
    env = {"PATH": "/usr/bin:/bin", "HOME": str(machine["home"]), "HERMES_HOME": str(machine["tmp"] / "hermes")}
    done = subprocess.run([str(hermes), "blackbox", "dashboard", "--help"], capture_output=True, text=True, timeout=180,
                          env=env, cwd="/", check=False)
    assert done.returncode == 0 and "--port" in done.stdout, done.stdout + done.stderr
