"""The Linux installer writes no systemd unit holding a value a unit file would read as syntax (G5.4).

A unit file reads "%" as a specifier, "$" in an Exec line as a variable, quotes and backslashes as
syntax, and a newline as the start of a NEW directive. The installer put its paths into the node's
and the dashboard's units as they were, so a home or install path holding one of those characters
(anything that can create a folder there can choose one) became part of a unit root runs at boot —
a newline adds its own ExecStartPre=. The installer now refuses: a unit is written only when every
value it holds is plain (ASCII letters, digits and _ . / + : @ , = -: no space, which splits Environment= and Exec lines), else it is not written and
the person is told why.

These run the installer's real ``register_boot_service`` and ``register_dashboard_service`` in bash
on a stand-in Linux; nothing reaches the person's systemd.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from tests.plugins._blackbox_installer_shell import functions_with_callees

INSTALL_SH = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "setup" / "blackbox-install.sh"
STUBS = {"heading", "ok", "warn", "step", "err", "uname", "systemctl", "linux_services_unavailable",
         "ensure_user_lingering", "secure_dkg_token_perms", "id", "hand_dkg_node_to_service"}
TOOLS = ("cat", "dirname", "mkdir", "id", "head", "sed", "chmod", "mv", "rm", "printf", "tr", "grep")
#: Names that are syntax in a unit file, each with a newline-injected directive for the worst case.
CRAFTED = ("a%nb", "a$PATHb", 'a"b', "a\\b", "a\nExecStartPre=/bin/sh -c touch-PWNED\nX=b",
           "a LD_PRELOAD=/tmp/e.so", "caf\u00e9")   # a space splits an assignment list; a non-ASCII letter


def _bin(tmp_path: Path) -> Path:
    folder = tmp_path / "bin"
    folder.mkdir(exist_ok=True)
    for tool in TOOLS:
        found = shutil.which(tool)
        if found and not (folder / tool).exists():
            (folder / tool).symlink_to(found)
    for name, body in (("node", "exit 0"), ("hermes", "exit 0")):
        (folder / name).write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        (folder / name).chmod(0o755)
    return folder


def _shell(tmp_path: Path, function: str, settings: dict[str, str]) -> tuple[subprocess.CompletedProcess, Path]:
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    dkg_bin = home / "dkg" / "dkg"
    dkg_bin.parent.mkdir(exist_ok=True)
    dkg_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    dkg_bin.chmod(0o755)
    bin_dir = _bin(tmp_path)
    functions = functions_with_callees(INSTALL_SH.read_text(encoding="utf-8"), [function], provided=STUBS)
    values = {"HOME": str(home), "HERMES_HOME": str(home / ".hermes"), "HERMES_BIN": str(bin_dir / "hermes"),
              "BLACKBOX_DKG_HOME": str(home / ".dkg"), "BLACKBOX_DKG_BIN": str(dkg_bin),
              "BLACKBOX_DKG_OXIGRAPH_PATH_DIR": str(home / ".dkg" / "oxigraph-on-path"), **settings}
    script = "\n".join([
        "heading() { :; }", "ok() { :; }", 'warn() { echo "WARN $*"; }', "step() { :; }", "err() { :; }",
        "uname() { echo Linux; }", "systemctl() { return 0; }", "linux_services_unavailable() { return 1; }",
        "id() { echo 1000; }", "ensure_user_lingering() { :; }", "secure_dkg_token_perms() { :; }",
        "hand_dkg_node_to_service() { :; }",
        functions,
        "SKIP_DKG=false BLACKBOX_AUTO_DASHBOARD=1 BLACKBOX_DASHBOARD_RESTART_PENDING=false",
        "BLACKBOX_SYSTEMD_DIR=/nonexistent/systemd/system",
        *(f"{key}={shlex_quote(value)}" for key, value in values.items()),
        function,
    ])
    done = subprocess.run([shutil.which("bash") or "/bin/bash", "-c", script], capture_output=True, text=True,
                          timeout=60, check=False, env={"PATH": str(bin_dir), "HOME": str(home)}, cwd=home)
    return done, home / ".config" / "systemd" / "user"


def shlex_quote(value: str) -> str:
    import shlex
    return shlex.quote(value)


@pytest.mark.live_system_guard_bypass   # systemctl and hermes are stubs on a throwaway HOME
@pytest.mark.parametrize("crafted", CRAFTED)
def test_a_crafted_node_home_never_reaches_the_nodes_unit(tmp_path, crafted):
    done, units = _shell(tmp_path, "register_boot_service", {"BLACKBOX_DKG_HOME": str(tmp_path / "home" / crafted)})
    unit = units / "blackbox-dkg.service"
    assert not unit.exists(), "a unit holding unit syntax from a path was written:\n" + unit.read_text(encoding="utf-8")
    assert "was not written" in done.stdout, done.stdout + done.stderr


@pytest.mark.live_system_guard_bypass
@pytest.mark.parametrize("crafted", CRAFTED)
def test_a_crafted_hermes_home_never_reaches_the_dashboards_unit(tmp_path, crafted):
    done, units = _shell(tmp_path, "register_dashboard_service", {"HERMES_HOME": str(tmp_path / "home" / crafted)})
    unit = units / "blackbox-dashboard.service"
    assert not unit.exists(), "a unit holding unit syntax from a path was written:\n" + unit.read_text(encoding="utf-8")
    assert "was not written" in done.stdout, done.stdout + done.stderr


@pytest.mark.live_system_guard_bypass
def test_plain_paths_still_get_their_units(tmp_path):
    _done, units = _shell(tmp_path, "register_boot_service", {})
    assert (units / "blackbox-dkg.service").exists(), _done.stdout + _done.stderr
    _done, units = _shell(tmp_path, "register_dashboard_service", {})
    assert (units / "blackbox-dashboard.service").exists(), _done.stdout + _done.stderr
