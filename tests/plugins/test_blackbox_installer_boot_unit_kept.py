"""The node's boot service is left alone when the node is skipped, and never runs with a relative PATH
(BB-LINUX-057, and its private security record of 2026-12-12).

Live round 7 (Linux droplet, 1.95 GB): an update below the 4 GB floor on a machine that already has its
node (DEC-127) forces --skip-dkg and promises "the node is left as it is". register_boot_service still
ran (it skips only when the node's program is missing) and rewrote the node's systemd unit while Node.js
was not on PATH: ``dirname ""`` made the unit's PATH start with ".", NODE_OPTIONS came out empty, and
the node then exited 127 every 10 s. The "." also made systemd run a file named ``node`` from the
person's home folder, the unit's working directory.

These tests run the installer's real ``register_boot_service`` in bash on a stand-in Linux, with a
node program in place and no Node.js on PATH, as on the droplet.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.plugins._blackbox_installer_shell import functions_with_callees

INSTALL_SH = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "setup" / "blackbox-install.sh"
STUBS = {"heading", "ok", "warn", "step", "err", "uname", "systemctl", "linux_services_unavailable",
         "ensure_user_lingering", "secure_dkg_token_perms"}
#: The programs the function needs; the PATH holds only these, so no Node.js is found.
TOOLS = ("cat", "dirname", "mkdir", "id", "head", "sed", "chmod", "mv", "rm", "printf")


def _bin_without_node(tmp_path: Path) -> Path:
    folder = tmp_path / "bin"
    folder.mkdir()
    for tool in TOOLS:
        found = shutil.which(tool)
        if found:
            (folder / tool).symlink_to(found)
    return folder


def _register(tmp_path: Path, *, skip_dkg: bool, existing: str = "") -> Path:
    """Run register_boot_service with an existing node program (and *existing* as the node's unit
    already there, when given); return the user unit's path."""
    home = tmp_path / "home"
    if existing:
        unit = home / ".config" / "systemd" / "user" / "blackbox-dkg.service"
        unit.parent.mkdir(parents=True)
        unit.write_text(existing, encoding="utf-8")
    dkg_home = home / "agent-blackbox" / ".dkg"
    dkg_home.mkdir(parents=True)
    dkg_bin = home / "agent-blackbox" / "dkg" / "dkg"
    dkg_bin.parent.mkdir(parents=True)
    dkg_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    dkg_bin.chmod(0o755)
    functions = functions_with_callees(INSTALL_SH.read_text(encoding="utf-8"), ["register_boot_service"], provided=STUBS)
    script = "\n".join([
        "heading() { :; }", "ok() { :; }", "warn() { :; }", "step() { :; }", "err() { :; }",
        "uname() { echo Linux; }", "systemctl() { return 0; }", "linux_services_unavailable() { return 1; }",
        "ensure_user_lingering() { :; }", "secure_dkg_token_perms() { :; }",
        f'HOME="{home}" BLACKBOX_DKG_HOME="{dkg_home}" BLACKBOX_DKG_BIN="{dkg_bin}" BLACKBOX_HOME="{home}/.hermes/blackbox"',
        f'SKIP_DKG={"true" if skip_dkg else "false"} BLACKBOX_DKG_OXIGRAPH_PATH_DIR="{dkg_home}/oxigraph-on-path"',
        "BLACKBOX_SERVICE_SYSTEM_PATH=/usr/local/bin:/usr/bin:/bin BLACKBOX_DKG_NODE_OPTIONS= BLACKBOX_DKG_STORE_QUEUE_LIMIT=512",
        "BLACKBOX_DKG_EXACT_BATCH_STREAM_ENABLED=1 BLACKBOX_DKG_VM_RECOVERY_PREFETCH_ENABLED=1",
        "BLACKBOX_SYSTEMD_DIR=/nonexistent/systemd/system",
        functions,
        # The functions carry the installer's own SKIP_DKG=false: the skip is set after them, or
        # the skipped case would pass only because no Node.js is found.
        f'SKIP_DKG={"true" if skip_dkg else "false"}',
        "register_boot_service",
    ])
    env = {"PATH": str(_bin_without_node(tmp_path)), "HOME": str(home), "LANG": "C"}
    subprocess.run([shutil.which("bash") or "/bin/bash", "-c", script], capture_output=True, text=True,
                   timeout=30, check=False, env=env, cwd=home)
    return home / ".config" / "systemd" / "user" / "blackbox-dkg.service"


def test_a_skipped_node_keeps_its_boot_service_as_it_was(tmp_path):
    """DEC-127's update below the floor: the node and its unit are left exactly as they are."""
    unit = _register(tmp_path, skip_dkg=True)
    assert not unit.exists(), (
        "register_boot_service wrote the node's unit although the node was skipped:\n"
        + unit.read_text(encoding="utf-8")[:400])


def test_the_node_service_never_gets_a_relative_path_entry(tmp_path):
    """With Node.js not found, no unit may carry PATH=.:… (systemd would run ./node from the home folder)."""
    unit = _register(tmp_path, skip_dkg=False)
    if not unit.exists():
        return   # refusing to write a unit it cannot fill is a correct answer
    path_lines = [line for line in unit.read_text(encoding="utf-8").splitlines() if line.startswith("Environment=PATH=")]
    for line in path_lines:
        entries = line.split("=", 2)[2].split(":")
        assert all(os.path.isabs(entry) for entry in entries), f"relative PATH entry in the node's unit: {line}"


def test_a_skipped_node_on_a_linux_without_boot_services_still_says_so(tmp_path):
    """Review of the fix: the early return for a skipped node must not hide the "no boot services"
    answer — the install summary and the dashboard's step read BLACKBOX_BOOT_SERVICES."""
    home = tmp_path / "home"
    home.mkdir()
    functions = functions_with_callees(INSTALL_SH.read_text(encoding="utf-8"), ["register_boot_service"], provided=STUBS)
    script = "\n".join([
        "heading() { :; }", "ok() { :; }", 'warn() { echo "WARN $*"; }', "step() { :; }", "err() { :; }",
        "uname() { echo Linux; }", "systemctl() { return 0; }", 'linux_services_unavailable() { echo "systemd is not running"; }',
        "ensure_user_lingering() { :; }", "secure_dkg_token_perms() { :; }",
        functions,   # carries the installer's own SKIP_DKG=false: the skip is set after it
        f'HOME="{home}" SKIP_DKG=true BLACKBOX_BOOT_SERVICES=',
        "register_boot_service", 'echo "BOOT=$BLACKBOX_BOOT_SERVICES"',
    ])
    done = subprocess.run([shutil.which("bash") or "/bin/bash", "-c", script], capture_output=True, text=True,
                          timeout=30, check=False, env={"PATH": str(_bin_without_node(tmp_path)), "HOME": str(home)}, cwd=home)
    assert "WARN No boot services on this Linux: systemd is not running." in done.stdout, done.stdout + done.stderr
    assert "BOOT=none" in done.stdout
    assert not (home / ".config" / "systemd").exists()


def test_a_skipped_node_leaves_its_existing_unit_byte_for_byte(tmp_path):
    """Review: the unit the node already runs under is the same bytes after the skipped run."""
    before = "[Unit]\nDescription=the node as it was\n[Service]\nEnvironment=PATH=/opt/node/bin:/usr/bin\nExecStart=/x\n"
    unit = _register(tmp_path, skip_dkg=True, existing=before)
    assert unit.read_bytes() == before.encode("utf-8")


@pytest.mark.live_system_guard_bypass   # systemctl and hermes are stubs on a throwaway HOME, as the boot tests' own
def test_the_dashboard_service_never_gets_a_relative_path_entry(tmp_path):
    """Review: with Node.js not on PATH, the dashboard's unit names no "." (or other relative) folder."""
    home = tmp_path / "home"
    home.mkdir()
    bin_dir = _bin_without_node(tmp_path)
    for name, body in (("systemctl", "exit 0"), ("hermes", "exit 0")):
        (bin_dir / name).write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        (bin_dir / name).chmod(0o755)
    functions = functions_with_callees(INSTALL_SH.read_text(encoding="utf-8"), ["register_dashboard_service"],
                                       provided=STUBS | {"id"})
    script = "\n".join([
        "heading() { :; }", "ok() { :; }", "warn() { :; }", "step() { :; }", "err() { :; }",
        "uname() { echo Linux; }", "linux_services_unavailable() { return 1; }", "id() { echo 1000; }",
        "ensure_user_lingering() { :; }", "secure_dkg_token_perms() { :; }",
        functions,
        f'HOME="{home}" HERMES_HOME="{home}/.hermes" HERMES_BIN="{bin_dir}/hermes" BLACKBOX_AUTO_DASHBOARD=1',
        "BLACKBOX_DASHBOARD_RESTART_PENDING=false BLACKBOX_SYSTEMD_DIR=/nonexistent/systemd/system",
        "register_dashboard_service",
    ])
    done = subprocess.run([shutil.which("bash") or "/bin/bash", "-c", script], capture_output=True, text=True,
                          timeout=30, check=False, env={"PATH": str(bin_dir), "HOME": str(home)}, cwd=home)
    unit = home / ".config" / "systemd" / "user" / "blackbox-dashboard.service"
    assert unit.exists(), done.stdout + done.stderr
    path_lines = [line for line in unit.read_text(encoding="utf-8").splitlines() if line.startswith("Environment=PATH=")]
    assert path_lines, unit.read_text(encoding="utf-8")
    for line in path_lines:
        entries = line.split("=", 2)[2].split(":")
        assert all(os.path.isabs(entry) for entry in entries), f"relative PATH entry in the dashboard's unit: {line}"

