"""``blackbox setup`` on a machine that already has Blackbox uses the node installed there (BB-249, BB-LINUX-058).

The one-line installer keeps the DKG node in its checkout (``<install root>/.dkg``) and names it in config.yaml.
Setup always handed the installer ``<Blackbox home>/node`` instead: it found nothing there, took the next port and
set up a second node. These tests run ``cmd_setup`` and give what it hands over to the REAL installer, loaded up
to its ``main``, with a stand-in node answering on the recorded port.

When the settings name no usable node (a new or replaced config.yaml), the node's service definition says where it
is: used when that node is Blackbox's, and setup stops when it can not be told. Both systems' readers run here, on
the definitions the installer writes.
"""

from __future__ import annotations

import http.server
import json
import os
import shutil
import subprocess
import threading
from argparse import Namespace
from pathlib import Path
from types import SimpleNamespace

import pytest

from plugins.blackbox import setup
from plugins.blackbox.sync import node_service
from plugins.blackbox.sync.platform import linux, macos

INSTALLER = Path(setup.__file__).with_name("blackbox-install.sh")
MARKER = "blackbox-process-limits.json"


@pytest.fixture
def node_port():
    """A stand-in for the running node: it answers ``/api/status``."""
    class Status(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Status)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


class Machine:
    """A home folder with a Hermes home, and ``blackbox setup`` run in it up to the installer's start."""

    def __init__(self, tmp_path, monkeypatch):
        self.home, self.env = tmp_path / "person", {}
        self.hermes = self.home / ".hermes"
        self.blackbox = self.hermes / "blackbox"
        self.checkout = self.home / "agent-blackbox"
        self.blackbox.mkdir(parents=True)
        for name, value in {"HOME": self.home, "HERMES_HOME": self.hermes, "BLACKBOX_HOME": self.blackbox}.items():
            monkeypatch.setenv(name, str(value))
        for name in ("BLACKBOX_DKG_PORT", "BLACKBOX_DKG_HOME", "BLACKBOX_INSTALL_DIR", "BLACKBOX_DKG_STORE_URL"):
            monkeypatch.delenv(name, raising=False)
        self.system_units = tmp_path / "system-units"   # never this machine's own /etc/systemd/system
        self.system_units.mkdir()
        monkeypatch.setattr(linux, "SYSTEM_UNIT_DIR", self.system_units)
        self.monkeypatch = monkeypatch
        monkeypatch.setattr(setup, "_hermes_bin", lambda: "/x/hermes")
        monkeypatch.setattr(setup, "_environment_folder", lambda: "/x/venv")   # it starts Pythons; the installer is a stand-in here
        monkeypatch.setattr("plugins.blackbox.setup.sync_profile.configure", lambda args: None)
        monkeypatch.setattr(setup.subprocess, "run",
                            lambda command, env, **kw: self.env.update(env) or SimpleNamespace(returncode=0))

    def node(self, folder: Path, *, marker: bool = True) -> Path:
        folder.mkdir(parents=True)
        (folder / "config.json").write_text(json.dumps({"name": "agent-blackbox"}), encoding="utf-8")
        if marker:
            (folder / MARKER).write_text("{}", encoding="utf-8")
        return folder

    def runs(self, system: str) -> None:
        """The machine is a Mac or a Linux one: that system's reader of service definitions is asked."""
        self.monkeypatch.setattr(node_service, "os_platform", {"macos": macos, "linux": linux, "linux-system": linux}[system])

    def service(self, system: str, text: str) -> Path:
        """The node's service definition, where the installer puts it."""
        path = {"macos": self.home / "Library/LaunchAgents/ai.umanitek.blackbox-dkg.plist",
                "linux": self.home / ".config/systemd/user/blackbox-dkg.service",
                "linux-system": self.system_units / "blackbox-dkg.service"}[system]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def records(self, **entry) -> None:
        text = json.dumps({"plugins": {"entries": {"blackbox": {key: str(value) for key, value in entry.items()}}}})
        (self.hermes / "config.yaml").write_text(text, encoding="utf-8")   # JSON is YAML

    def setup(self) -> int:
        self.env.clear()
        return setup.cmd_setup(Namespace(store=None, setup_protect_new_agents=None))

    def installer(self, tmp_path) -> dict[str, str]:
        """What the real installer makes of the environment setup handed it: node folder, port, already running."""
        ran = self.in_installer(tmp_path, """
BLACKBOX_DKG_ALREADY_RUNNING=false
check_blackbox_dkg_port >&2
printf 'home=%s\\nport=%s\\nrunning=%s\\nknown=%s\\n' "$BLACKBOX_DKG_HOME" "$BLACKBOX_DKG_PORT" \\
    "$BLACKBOX_DKG_ALREADY_RUNNING" "$(installed_node_home || echo none)"
""", self.env)
        return dict(line.split("=", 1) for line in ran.stdout.splitlines() if "=" in line)

    def in_installer(self, tmp_path, commands: str, env: dict[str, str]) -> subprocess.CompletedProcess:
        """*commands* run in the real installer, loaded up to its ``main``."""
        body, main = INSTALLER.read_text(encoding="utf-8").split('\nif [ "$BLACKBOX_REMOVE_SYSTEM_PROTECTION" = true ]; then\n', 1)
        assert main.rstrip().endswith('main "$@"')
        script = tmp_path / "installer-without-main.sh"
        script.write_text(body + commands, encoding="utf-8")
        ran = REAL_RUN([shutil.which("bash"), str(script)], env=env, capture_output=True, text=True, timeout=60)
        assert ran.returncode == 0, ran.stdout + ran.stderr
        return ran



REAL_RUN = subprocess.run


@pytest.fixture
def machine(tmp_path, monkeypatch):
    return Machine(tmp_path, monkeypatch)


def test_setup_after_a_one_line_install_keeps_its_one_node_on_its_port(machine, node_port, tmp_path, capsys):
    node = machine.node(machine.checkout / ".dkg")
    machine.records(dkg_home=node, dkg_url=f"http://127.0.0.1:{node_port}")
    assert machine.setup() == 0
    said = capsys.readouterr().out
    assert str(node) in said and str(node_port) in said
    assert machine.installer(tmp_path) == {"home": str(node), "port": str(node_port), "running": "true", "known": str(node)}


def test_a_second_setup_keeps_the_node_the_first_one_made(machine, node_port, tmp_path):
    node = machine.node(machine.blackbox / "node" / ".dkg")
    machine.records(dkg_home=node, dkg_url=f"http://127.0.0.1:{node_port}")
    assert machine.setup() == 0
    assert machine.installer(tmp_path) == {"home": str(node), "port": str(node_port), "running": "true", "known": str(node)}


@pytest.mark.parametrize("recorded", [None, "gone"])
def test_with_no_node_installed_setup_makes_the_one_in_blackboxs_home(machine, recorded, capsys):
    if recorded:
        machine.records(dkg_home=machine.checkout / ".dkg", dkg_url="http://127.0.0.1:9320")
    assert machine.setup() == 0
    assert machine.env["BLACKBOX_INSTALL_DIR"] == str(machine.blackbox / "node")
    assert "BLACKBOX_DKG_PORT" not in machine.env
    assert str(machine.blackbox / "node" / ".dkg") in capsys.readouterr().out


def test_a_node_being_moved_out_of_its_checkout_is_not_taken_up_again(machine):
    """The move onto another Hermes copies the node to Blackbox's home and, across disks, keeps the old folder
    while config.yaml still names it; that checkout is retired right after setup."""
    old = machine.node(machine.checkout / ".dkg")
    machine.node(machine.blackbox / "node" / ".dkg")
    machine.records(dkg_home=old, dkg_url="http://127.0.0.1:9320")
    (machine.blackbox / "moving-from").write_text(f"{machine.checkout}\n", encoding="utf-8")
    assert machine.setup() == 0
    assert machine.env["BLACKBOX_INSTALL_DIR"] == str(machine.blackbox / "node")


def test_a_port_the_person_names_wins(machine, monkeypatch):
    node = machine.node(machine.checkout / ".dkg")
    machine.records(dkg_home=node, dkg_url="http://127.0.0.1:9320")
    monkeypatch.setenv("BLACKBOX_DKG_PORT", "9333")
    assert machine.setup() == 0
    assert machine.env["BLACKBOX_DKG_PORT"] == "9333"


def test_a_node_blackbox_did_not_set_up_stops_setup_before_any_change(machine, capsys):
    node = machine.node(machine.home / "my-node", marker=False)
    machine.records(dkg_home=node, dkg_url="http://127.0.0.1:9400")
    assert machine.setup() == 1
    assert machine.env == {}, "the installer never ran"
    assert str(node) in capsys.readouterr().out and not (machine.blackbox / "engine-link").exists()


def test_settings_that_can_not_be_read_stop_setup_instead_of_a_second_node(machine, capsys):
    machine.node(machine.checkout / ".dkg")
    (machine.hermes / "config.yaml").write_text("plugins: [unclosed\n", encoding="utf-8")
    assert machine.setup() == 1
    assert machine.env == {} and str(machine.hermes / "config.yaml") in capsys.readouterr().out
    assert sorted(path.name for path in machine.hermes.iterdir()) == ["blackbox", "config.yaml"], "nothing was written"


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="needs a folder this user can not open")
def test_a_node_folder_that_can_not_be_opened_stops_setup(machine, capsys):
    node = machine.node(machine.checkout / ".dkg")
    machine.records(dkg_home=node, dkg_url="http://127.0.0.1:9320")
    node.chmod(0)
    try:
        assert machine.setup() == 1
    finally:
        node.chmod(0o700)
    assert machine.env == {} and str(node) in capsys.readouterr().out


# ------------------------------------------- the settings name no usable node: the node's service definition says

SYSTEMS = ("macos", "linux", "linux-system")


def _definition(system: str, node: object, program: object = "/nowhere/dkg") -> str:
    """The lines the installer writes that matter here (register_boot_service); *node* None: no DKG_HOME."""
    if system == "macos":
        home = f"<key>DKG_HOME</key><string>{node}</string>" if node else ""
        return ('<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict>\n'
                f"<key>ProgramArguments</key><array><string>{program}</string><string>start</string></array>\n"
                f"<key>EnvironmentVariables</key><dict><key>PATH</key><string>/usr/bin</string>{home}</dict>\n</dict></plist>\n")
    home = f"Environment=DKG_HOME={node}\n" if node else ""
    return f'[Service]\nEnvironment=PATH=/usr/bin\n{home}Environment="NODE_OPTIONS=--a --b"\nExecStart={program} start --foreground\n'


def _on_port(node: Path, port: int) -> Path:
    (node / "config.json").write_text(json.dumps({"name": "agent-blackbox", "apiPort": port}), encoding="utf-8")
    return node


@pytest.mark.parametrize("settings", ["none", "no node", "gone"])
@pytest.mark.parametrize("system", SYSTEMS)
def test_the_node_its_service_names_is_kept_when_the_settings_name_none(machine, node_port, tmp_path, system, settings, capsys):
    machine.runs(system)
    node = _on_port(machine.node(machine.checkout / ".dkg"), node_port)
    machine.service(system, _definition(system, node))
    if settings != "none":
        machine.records(**({"dkg_home": machine.home / "gone/.dkg", "dkg_url": "http://127.0.0.1:9320"} if settings == "gone" else {"mode": "audit"}))
    assert machine.setup() == 0
    assert str(node) in capsys.readouterr().out
    assert machine.installer(tmp_path) == {"home": str(node), "port": str(node_port), "running": "true", "known": str(node)}


@pytest.mark.parametrize("system", SYSTEMS)
def test_a_node_from_before_the_marker_is_known_by_the_program_its_service_starts(machine, system):
    machine.runs(system)
    node = machine.node(machine.checkout / ".dkg", marker=False)
    program = machine.checkout / "dkg/node_modules/.bin/dkg"
    if system == "macos":   # launchd starts the installer's launcher, which names the program
        launcher = machine.blackbox / "Node"
        launcher.write_text(f"#!/bin/sh\n# started by launchd for Agent Blackbox\nfor program in '{program}'; do\n", encoding="utf-8")
        program = launcher
    machine.service(system, _definition(system, node, program))
    assert machine.setup() == 0
    assert machine.env["BLACKBOX_INSTALL_DIR"] == str(machine.checkout)


@pytest.mark.parametrize("unclear", ["not readable", "no DKG_HOME", "relative", "not ours", "a folder"])
@pytest.mark.parametrize("system", SYSTEMS)
def test_a_service_that_does_not_say_which_node_is_ours_stops_setup(machine, system, unclear, capsys):
    machine.runs(system)
    text = {"not readable": "<plist><dict>" if system == "macos" else 'Environment="DKG_HOME=/x\n', "no DKG_HOME": _definition(system, None),
            "relative": _definition(system, "agent-blackbox/.dkg"), "a folder": "",
            "not ours": _definition(system, machine.node(machine.home / "theirs/.dkg", marker=False))}[unclear]
    path = machine.service(system, text)
    if unclear == "a folder":
        path.unlink()
        path.mkdir()
    assert machine.setup() == 1
    said = capsys.readouterr().out
    assert machine.env == {}, "the installer never ran"
    assert str(path) in said and "Nothing was changed" in said
    assert not (machine.hermes / "config.yaml").exists() and not (machine.blackbox / "engine-link").exists()


@pytest.mark.parametrize("service", ["none", "of a node that is gone"])
@pytest.mark.parametrize("system", SYSTEMS)
def test_with_no_node_in_settings_or_service_setup_makes_one(machine, system, service):
    machine.runs(system)
    if service != "none":
        machine.service(system, _definition(system, machine.checkout / ".dkg"))
    assert machine.setup() == 0
    assert machine.env["BLACKBOX_INSTALL_DIR"] == str(machine.blackbox / "node")


def test_two_linux_services_naming_two_nodes_stop_setup(machine, capsys):
    machine.runs("linux")
    first, second = machine.node(machine.checkout / ".dkg"), machine.node(machine.blackbox / "node/.dkg")
    machine.service("linux", _definition("linux", first))
    machine.service("linux-system", _definition("linux", second))
    assert machine.setup() == 1
    said = capsys.readouterr().out
    assert machine.env == {} and str(first) in said and str(second) in said


@pytest.mark.parametrize("system", SYSTEMS)
def test_the_service_of_a_checkout_being_moved_out_of_is_not_taken_up_again(machine, system):
    machine.runs(system)
    machine.service(system, _definition(system, machine.node(machine.checkout / ".dkg")))
    machine.node(machine.blackbox / "node/.dkg")
    (machine.blackbox / "moving-from").write_text(f"{machine.checkout}\n", encoding="utf-8")
    assert machine.setup() == 0
    assert machine.env["BLACKBOX_INSTALL_DIR"] == str(machine.blackbox / "node")


@pytest.mark.parametrize("system", SYSTEMS)
def test_the_settings_node_wins_over_the_services(machine, system):
    machine.runs(system)
    node = machine.node(machine.checkout / ".dkg")
    machine.records(dkg_home=node, dkg_url="http://127.0.0.1:9320")
    machine.service(system, _definition(system, machine.node(machine.blackbox / "node/.dkg")))
    assert machine.setup() == 0
    assert machine.env["BLACKBOX_INSTALL_DIR"] == str(machine.checkout)


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="as root the installer writes the machine's own system unit")
@pytest.mark.parametrize(("system", "uname"), [("macos", "Darwin"), ("linux", "Linux")])
def test_the_definition_the_installer_really_writes_is_read_back(machine, tmp_path, system, uname):
    """The definitions above are short copies; this one is written by the installer's own register_boot_service."""
    machine.runs(system)
    node = _on_port(machine.node(machine.checkout / ".dkg", marker=False), 9345)   # known by the program alone
    program, tools = machine.checkout / "dkg/node_modules/.bin/dkg", tmp_path / "tools"
    for path in (program, tools / "node"):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        path.chmod(0o755)
    machine.in_installer(tmp_path, f"""
uname() {{ echo {uname}; }}
launchctl() {{ return 0; }}
systemctl() {{ return 0; }}
loginctl() {{ return 0; }}
linux_services_unavailable() {{ return 1; }}
blackbox_launchd_reload() {{ return 0; }}
hand_dkg_node_to_service() {{ return 0; }}
blackbox_dkg_answers() {{ return 1; }}
register_boot_service
""", {**os.environ, "PATH": f"{tools}:{os.environ['PATH']}", "BLACKBOX_INSTALL_DIR": str(machine.checkout)})
    (definition,) = node_service.definitions()
    assert definition.home == node and str(program) in definition.programs
    assert machine.setup() == 0
    assert (machine.env["BLACKBOX_INSTALL_DIR"], machine.env["BLACKBOX_DKG_PORT"]) == (str(machine.checkout), "9345")
