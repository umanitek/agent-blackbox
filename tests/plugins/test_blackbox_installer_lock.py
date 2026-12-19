"""One install at a time (FIX-0570): a second installer run is refused while one runs.

Two runs at once (two app windows, or a terminal run beside an app run) raced on the same files:
both failed and one rollback reported leftovers. The installer now takes a lock before it changes
anything, refuses a second run in plain words, and takes over a lock its crashed owner left.
These tests run the installer's real functions in bash.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

from tests.plugins._blackbox_installer_shell import functions_with_callees
from tests.waiting import wait_until

INSTALL_SH = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "setup" / "blackbox-install.sh"


def _script(home: Path, then: str) -> str:
    functions = functions_with_callees(INSTALL_SH.read_text(encoding="utf-8"), ["take_install_lock", "release_install_lock"],
                                       provided={"err"})
    return (f"set -u\nerr() {{ echo \"ERR $1\"; }}\nBLACKBOX_HOME={home}\nINSTALL_LOCK_DIR=\"$BLACKBOX_HOME/.install.lock\"\n"
            f"{functions}\n{then}\n")


def test_a_second_install_is_refused_while_the_first_runs(tmp_path):
    lock = tmp_path / ".install.lock" / "pid"
    first = subprocess.Popen(["bash", "-c", _script(tmp_path, "take_install_lock || exit 1; sleep 60")])
    try:
        wait_until(lambda: lock.exists() and lock.read_text(encoding="utf-8").strip() == str(first.pid),
                   what="the first run holding the lock")
        second = subprocess.run(["bash", "-c", _script(tmp_path, "take_install_lock || exit 1; echo TOOK")],
                                capture_output=True, text=True, timeout=30, check=False)
        assert second.returncode == 1 and "TOOK" not in second.stdout
        assert f"Another Blackbox install is already running (process {first.pid})" in second.stdout
        assert lock.read_text(encoding="utf-8").strip() == str(first.pid)     # still the first run's
    finally:
        first.kill()
        first.wait(timeout=10)


def test_a_lock_whose_run_is_gone_is_taken_over_and_released_at_the_end(tmp_path):
    gone = subprocess.run(["bash", "-c", "echo $$"], capture_output=True, text=True, check=True).stdout.strip()
    (tmp_path / ".install.lock").mkdir()
    (tmp_path / ".install.lock" / "pid").write_text(gone + "\n", encoding="utf-8")
    run = subprocess.run(["bash", "-c", _script(tmp_path, "take_install_lock || exit 1; echo TOOK")],
                         capture_output=True, text=True, timeout=30, check=False)
    assert run.returncode == 0 and "TOOK" in run.stdout
    assert not (tmp_path / ".install.lock").exists()                         # released when the run exits


def _script_in(blackbox_home: Path, then: str) -> str:
    functions = functions_with_callees(INSTALL_SH.read_text(encoding="utf-8"), ["take_install_lock", "release_install_lock"],
                                       provided={"err"})
    return (f"set -u\nerr() {{ echo \"ERR $1\"; }}\nBLACKBOX_HOME={blackbox_home}\n"
            f"INSTALL_LOCK_DIR=\"$BLACKBOX_HOME/.install.lock\"\n{functions}\n{then}\n")


def test_a_refused_run_leaves_none_of_the_folders_its_lock_made(tmp_path):
    """BB-027 (live round 6, 2 GB): the memory refusal said "Nothing was changed" but left empty
    ~/.hermes and ~/.hermes/blackbox: the lock made its parents before the pre-flight refused."""
    home = tmp_path / "home"
    home.mkdir()
    refused = subprocess.run(["bash", "-c", _script_in(home / ".hermes" / "blackbox", "take_install_lock || exit 9; exit 1")],
                             capture_output=True, text=True, timeout=30, check=False)
    assert refused.returncode == 1, refused.stderr
    assert list(home.iterdir()) == [], list(home.rglob("*"))


def test_folders_a_run_filled_and_folders_that_were_there_stay(tmp_path):
    home = tmp_path / "home"
    (home / ".hermes").mkdir(parents=True)
    (home / ".hermes" / "config.yaml").write_text("x\n", encoding="utf-8")
    run = subprocess.run(["bash", "-c", _script_in(home / ".hermes" / "blackbox",
                                                   "take_install_lock || exit 9; echo kept > \"$BLACKBOX_HOME/state\"")],
                         capture_output=True, text=True, timeout=30, check=False)
    assert run.returncode == 0, run.stderr
    assert (home / ".hermes" / "blackbox" / "state").is_file() and not (home / ".hermes" / "blackbox" / ".install.lock").exists()
