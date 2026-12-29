"""The installer narrows the folders the hook runner's lookup and its Python sit under (BB-LINUX-PENDING-934e04).

Live round 2026-12-24, fresh Ubuntu desktop: its umask 002 left ~/.hermes, ~/.hermes/blackbox and Hermes's Python folders
0775, and the SDK's listener proof refuses a lookup any folder above which a group may write (unless the group is the
person's own private group). The installer's real function runs in bash on a built ~/.hermes (LES-206: every level).

Contracts: every such folder of this user, Blackbox's and Hermes's homes, agent-hooks, tools/python-*/bin and the venvs
under installs/ down to bin, loses group and other write, its other bits kept; the home folder itself, a folder
reached through a link, and a folder no install made are left alone; nothing there at all is no error.
"""

from __future__ import annotations

import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from tests.plugins._blackbox_installer_shell import functions_with_callees

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX modes")
INSTALL_SH = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "setup" / "blackbox-install.sh"
NARROWED = [".hermes", ".hermes/blackbox", ".hermes/blackbox/agent-hooks", ".hermes/tools",
            ".hermes/tools/python-3.14.7+20260901-linux-x64", ".hermes/tools/python-3.14.7+20260901-linux-x64/bin",
            ".hermes/installs", ".hermes/installs/043a10272e179603", ".hermes/installs/043a10272e179603/environments",
            ".hermes/installs/043a10272e179603/environments/3db311a2", ".hermes/installs/043a10272e179603/environments/3db311a2/venv",
            ".hermes/installs/043a10272e179603/environments/3db311a2/venv/bin"]


def _run(home: Path) -> subprocess.CompletedProcess:
    functions = functions_with_callees(INSTALL_SH.read_text(encoding="utf-8"), ["narrow_runner_folders"], provided={"warn"})
    script = f'set -euo pipefail\nwarn() {{ echo "WARN $1"; }}\nHERMES_HOME="{home}/.hermes"\nBLACKBOX_HOME="{home}/.hermes/blackbox"\n{functions}\nnarrow_runner_folders\n'
    return subprocess.run(["/bin/bash", "-c", script], capture_output=True, text=True, timeout=30, check=False)


def _mode(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the Linux installer's folder modes (a Mac's keep their own setgid and group)")
def test_under_umask_002_every_level_loses_group_and_other_write(tmp_path):
    """Red on 5eada2108f: no such step; the folders stayed 0775."""
    for relative in NARROWED:
        (tmp_path / relative).mkdir(parents=True, exist_ok=True)
    for relative in NARROWED:
        (tmp_path / relative).chmod(0o2777 if relative.endswith("venv") else 0o775)
    tmp_path.chmod(0o775)
    done = _run(tmp_path)
    assert done.returncode == 0, done.stdout + done.stderr
    for relative in NARROWED:
        want = 0o2755 if relative.endswith("venv") else 0o755
        assert _mode(tmp_path / relative) == want, (relative, oct(_mode(tmp_path / relative)))
    assert _mode(tmp_path) == 0o775, "the home folder is the person's choice"


def test_a_folder_reached_through_a_link_and_one_no_install_made_are_left_alone(tmp_path):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    elsewhere.chmod(0o775)
    (tmp_path / ".hermes" / "tools").mkdir(parents=True)
    os.symlink(elsewhere, tmp_path / ".hermes" / "tools" / "python-3.14.7+linked")
    (tmp_path / ".hermes" / "notes").mkdir()
    (tmp_path / ".hermes" / "notes").chmod(0o775)
    done = _run(tmp_path)
    assert done.returncode == 0, done.stdout + done.stderr
    assert _mode(elsewhere) == 0o775 and _mode(tmp_path / ".hermes" / "notes") == 0o775


def test_nothing_there_is_no_error(tmp_path):
    done = _run(tmp_path)
    assert done.returncode == 0 and "WARN" not in done.stdout, done.stdout + done.stderr

