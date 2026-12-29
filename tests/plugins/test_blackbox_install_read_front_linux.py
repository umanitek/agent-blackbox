"""The Linux installer registers the store read front as a systemd service and puts it in service
only once it proves it serves this node (BB-040, Linux part; scripts/blackbox-install.sh
``register_read_front_service`` / ``register_read_front_unit``).

Contracts:
* the front's unit goes beside the node's own: a system unit when the node's is one, run as the
  node's user (its ``User=``, root when it names none) with systemd's sandboxing, and its record
  names that user (``node_uid``: readers that can not read the node's token prove the front by the
  port's owner, DEC-147); a user unit when the node's is one, as the person, with no ``node_uid``;
* the user unit runs the recorded hermes (``blackbox read-front serve``, BBD-025), the system unit the
  environment's python with ``-P`` (BB-045): code planted in its working folder never runs inside it;
* a front that never proves itself is never put in service (fail-open: readers keep the store);
* no node service, or a system one the installer can not write beside, registers nothing and says so;
* an unchanged unit that is running is left alone; rollback and uninstall know the unit.

``systemctl`` and ``uname`` are stubbed and a local HTTP server stands in for the front; nothing
reaches the person's systemd. Red on a1ed3c2467: the step did nothing on Linux.
Sources: systemd.exec(5) (User=, NoNewPrivileges=, ProtectSystem=, and that a user unit's
sandboxing needs unprivileged user namespaces), python(1) ``-P``.
"""

from __future__ import annotations

import os
import shlex
import subprocess


import pytest

from plugins.blackbox.kernel.store import identity
from tests.plugins.test_blackbox_install_read_front_macos import (REPO, _assignment, _free_port, _front, _function, _listening,
                                                                  _planted_root, _record, _venv_python)
from tests.waiting import wait_until

UNIT = "blackbox-read-front"
NODE_UNIT = "[Unit]\nDescription=node\n[Service]\n{user}ExecStart=/bin/true\n"


@pytest.fixture
def setup(tmp_path):
    home, bb, dkg, bin_dir, venv, system = (tmp_path / name for name in ("home", "bb", "dkg", "bin", "venv", "etc-systemd"))
    for folder in (home, dkg, bin_dir, venv / "bin", system):
        folder.mkdir(parents=True)
    bb.mkdir(mode=0o700)
    (dkg / identity.TOKEN_FILE).write_text("node-token-for-the-test\n", encoding="utf-8")
    _venv_python(venv, tmp_path / "site")
    calls = tmp_path / "systemctl-calls"
    (bin_dir / "systemctl").write_text(f'#!/bin/sh\necho "$*" >>{shlex.quote(str(calls))}\n'
                                       'case "$*" in *is-active*) exit "${FAKE_ACTIVE:-3}" ;; esac\nexit 0\n', encoding="utf-8")
    (bin_dir / "uname").write_text('#!/bin/sh\necho Linux\n', encoding="utf-8")
    for tool in ("systemctl", "uname"):
        (bin_dir / tool).chmod(0o755)
    return {"home": home, "bb": bb, "dkg": dkg, "bin": bin_dir, "venv": venv, "calls": calls, "tmp": tmp_path, "system": system}


def _node(setup, where: str, user: str = "") -> None:
    folder = setup["system"] if where == "system" else setup["home"] / ".config" / "systemd" / "user"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "blackbox-dkg.service").write_text(NODE_UNIT.format(user=f"User={user}\n" if user else ""), encoding="utf-8")


def _unit_path(setup, where: str):
    return (setup["system"] if where == "system" else setup["home"] / ".config" / "systemd" / "user") / f"{UNIT}.service"


def _run(setup, port: int, active: int = 3) -> subprocess.CompletedProcess:
    script = f"""
ok() {{ echo "OK $*"; }}
warn() {{ echo "WARN $*"; }}
blackbox_pycache() {{ echo {shlex.quote(str(setup['tmp'] / 'pycache'))}; }}
{_assignment("BLACKBOX_READ_FRONT_LAUNCHD_LABEL")}
{_assignment("BLACKBOX_READ_FRONT_UNIT")}
BLACKBOX_READ_FRONT_PORT={port}
BLACKBOX_READ_FRONT_PROOF_WAIT_SECONDS=3
BLACKBOX_SYSTEMD_DIR={shlex.quote(str(setup['system']))}
HOME={shlex.quote(str(setup['home']))}
HERMES_HOME={shlex.quote(str(setup['tmp'] / 'hermes'))}
BLACKBOX_HOME={shlex.quote(str(setup['bb']))}
BLACKBOX_DKG_HOME={shlex.quote(str(setup['dkg']))}
VENV_DIR={shlex.quote(str(setup['venv']))}
HERMES_BIN={shlex.quote(str(setup['venv'] / 'bin' / 'hermes'))}
REPO_DIR={shlex.quote(str(REPO))}
{_function("register_read_front_unit")}
{_function("register_read_front_service")}
register_read_front_service
"""
    path = setup["tmp"] / "under-test.sh"
    path.write_text(script, encoding="utf-8")
    env = {"PATH": f"{setup['bin']}:/usr/bin:/bin", "HOME": str(setup["home"]), "FAKE_ACTIVE": str(active)}
    return subprocess.run(["bash", str(path)], capture_output=True, text=True, timeout=120, env=env, check=False)


def _proven(setup, port: int, **kwargs) -> subprocess.CompletedProcess:
    server = _front(setup["dkg"], port, proves=True)
    try:
        return _run(setup, port, **kwargs)
    finally:
        server.shutdown()
        server.server_close()


def test_a_system_node_gets_a_system_front_as_its_user_with_its_uid_in_the_record(setup):
    _node(setup, "system", user="daemon")
    port = _free_port()
    result = _proven(setup, port)
    out = result.stdout + result.stderr
    assert "OK store read front registered and in service" in out, out
    uid = int(subprocess.run(["id", "-u", "daemon"], capture_output=True, text=True, check=True).stdout)
    assert _record(setup) == {"port": port, "node_uid": uid}
    unit = _unit_path(setup, "system").read_text(encoding="utf-8")
    assert "\nUser=daemon\n" in unit and f'ExecStart="{setup["venv"]}/bin/python" -P -m plugins.blackbox.sync.read_front {port}\n' in unit
    for line in ("NoNewPrivileges=yes", "PrivateTmp=yes", "ProtectSystem=strict", "ProtectHome=read-only", f"WorkingDirectory={REPO}"):
        assert f"\n{line}\n" in unit, line
    calls = setup["calls"].read_text(encoding="utf-8").splitlines()
    assert {"daemon-reload", f"enable {UNIT}", f"restart {UNIT}"} <= set(calls), calls


def test_a_system_node_with_no_user_line_runs_as_root_and_the_record_says_uid_0(setup):
    _node(setup, "system")
    port = _free_port()
    result = _proven(setup, port)
    assert _record(setup) == {"port": port, "node_uid": 0}, result.stdout + result.stderr
    assert "\nUser=" not in _unit_path(setup, "system").read_text(encoding="utf-8")


def test_a_user_node_gets_a_user_front_as_the_person_with_no_node_uid(setup):
    _node(setup, "user")
    port = _free_port()
    result = _proven(setup, port)
    assert _record(setup) == {"port": port}, result.stdout + result.stderr
    unit = _unit_path(setup, "user").read_text(encoding="utf-8")
    assert "NoNewPrivileges=yes" in unit and "ProtectSystem" not in unit and "PrivateTmp" not in unit and "User=" not in unit
    # The person's unit runs the recorded hermes, as the dashboard's does (BBD-025); no working folder.
    assert f'\nExecStart="{setup["venv"]}/bin/hermes" blackbox read-front serve {port}\n' in unit and "WorkingDirectory" not in unit
    assert f"--user restart {UNIT}" in setup["calls"].read_text(encoding="utf-8")


@pytest.mark.parametrize("proves", [False, None], ids=["wrong-proof", "nothing-answers"])
def test_a_front_that_does_not_prove_itself_is_never_put_in_service(setup, proves):
    _node(setup, "system")
    port = _free_port()
    server = _front(setup["dkg"], port, proves=proves) if proves is not None else None
    try:
        result = _run(setup, port)
    finally:
        if server:
            server.shutdown()
            server.server_close()
    assert f"WARN store read front registered but not proven yet; lookups keep asking the node's store (check: systemctl status {UNIT})" \
        in result.stdout, result.stdout + result.stderr
    assert _record(setup) == {} and not (setup["bb"] / "store-read-front.expected").exists()


def test_without_a_node_service_nothing_is_registered_and_the_person_is_told(setup):
    result = _run(setup, _free_port())
    assert "the node has no boot service here" in result.stdout + result.stderr
    assert not _unit_path(setup, "system").exists() and not _unit_path(setup, "user").exists() and _record(setup) == {}
    assert not setup["calls"].exists()


def test_a_system_node_the_installer_can_not_write_beside_registers_nothing(setup):
    if os.geteuid() == 0:
        pytest.skip("root can write any folder")
    _node(setup, "system")
    setup["system"].chmod(0o555)
    try:
        result = _run(setup, _free_port())
    finally:
        setup["system"].chmod(0o755)
    assert "needs the installer run as root" in result.stdout + result.stderr and _record(setup) == {}


def test_an_unchanged_running_unit_is_not_reloaded_but_restarted_for_the_new_code(setup):
    """BB-112: the unit's definition is unchanged, so it is not reloaded or re-enabled; the front is restarted all the
    same, since it keeps the code it imported and this run may have written new code."""
    _node(setup, "system")
    port = _free_port()
    _proven(setup, port)
    setup["calls"].unlink()
    _proven(setup, port, active=0)
    calls = setup["calls"].read_text(encoding="utf-8")
    assert f"restart {UNIT}" in calls and "daemon-reload" not in calls and "enable" not in calls, calls


def test_the_front_starts_without_running_code_planted_in_its_working_folder(setup):
    """BB-045 on Linux: the user unit's own ExecStart, run from a root holding a planted json.py and
    logging/, starts the front and runs neither; the module started from that root without -P runs
    them (the control, LES-165)."""
    _node(setup, "user")
    port = _free_port()
    _proven(setup, port)
    unit = _unit_path(setup, "user").read_text(encoding="utf-8")
    command = shlex.split(next(line for line in unit.splitlines() if line.startswith("ExecStart=")).split("=", 1)[1])
    env = {"PATH": "/usr/bin:/bin", "HOME": str(setup["home"]), "BLACKBOX_HOME": str(setup["bb"]),
           "BLACKBOX_DKG_HOME": str(setup["dkg"]), "HERMES_HOME": str(setup["tmp"] / "hermes")}
    root, marks = _planted_root(setup)
    control = subprocess.run([str(setup["venv"] / "bin" / "python"), "-m", "plugins.blackbox.sync.read_front", str(port)],
                             cwd=root, env=env, capture_output=True, timeout=60, check=False)
    assert any(mark.exists() for mark in marks), f"control: the planted code did not run ({control.returncode})"
    for mark in marks:
        mark.unlink(missing_ok=True)
    front = subprocess.Popen(command, cwd=root, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        wait_until(lambda: _listening(port) or front.poll() is not None, timeout=60, what="the front to listen")
        assert front.poll() is None, front.stderr.read().decode(errors="replace")
    finally:
        front.terminate()
        front.wait(timeout=30)
    assert not [mark.name for mark in marks if mark.exists()], "code planted in the root ran inside the front"


def test_rollback_retire_and_uninstall_know_the_unit():
    from plugins.blackbox.setup import uninstall
    assert UNIT in _assignment("BLACKBOX_SERVICE_NAMES").split('"')[1].split()
    assert f"{UNIT}.service" in uninstall.SYSTEMD_UNITS
    assert (REPO / "scripts" / "blackbox-install.sh").read_bytes() == (REPO / "plugins/blackbox/setup/blackbox-install.sh").read_bytes()

