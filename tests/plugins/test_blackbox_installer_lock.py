"""One install at a time (FIX-0570): a second installer run is refused while one runs.

Two runs at once (two app windows, or a terminal run beside an app run) raced on the same files:
both failed and one rollback reported leftovers. The installer now takes a lock before it changes
anything, refuses a second run in plain words, and takes over a lock its crashed owner left.
These tests run the installer's real functions in bash.
"""

from __future__ import annotations

import os
import subprocess
import time
from pathlib import Path

import pytest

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


def _beside_a_live_process(tmp_path: Path, *, lock_age: float, before: str = "") -> subprocess.CompletedProcess[str]:
    """An install that meets a lock *lock_age* seconds old, naming a process that lives and started just now."""
    other = subprocess.Popen(["sleep", "60"])
    try:
        pid = tmp_path / ".install.lock" / "pid"
        pid.parent.mkdir()
        pid.write_text(f"{other.pid}\n", encoding="utf-8")
        made = time.time() - lock_age
        for path in (pid, pid.parent):
            os.utime(path, (made, made))
        return subprocess.run(["bash", "-c", _script(tmp_path, f"{before}\ntake_install_lock || exit 1; echo TOOK")],
                              capture_output=True, text=True, timeout=30, check=False)
    finally:
        other.kill()
        other.wait(timeout=10)


def test_a_killed_installs_lock_does_not_count_when_another_program_has_its_process_number(tmp_path):
    """The number is given out again, after a restart above all: every later install was refused, for a program of the person's."""
    run = _beside_a_live_process(tmp_path, lock_age=3600)
    assert run.returncode == 0 and "TOOK" in run.stdout, run.stdout + run.stderr


@pytest.mark.parametrize("lock_age, before", [(0, ""), (3600, "ps() { return 1; }")])
def test_the_lock_counts_when_its_process_is_older_or_its_start_can_not_be_told(tmp_path, lock_age, before):
    run = _beside_a_live_process(tmp_path, lock_age=lock_age, before=before)
    assert run.returncode == 1 and "already running" in run.stdout and "TOOK" not in run.stdout


@pytest.mark.parametrize("elapsed, seconds", [("00:07", 7), ("  08:09", 489), ("01:02:03", 3723), ("2-03:04:05", 183845)])
def test_a_process_that_started_before_the_lock_is_known_from_any_elapsed_time(tmp_path, elapsed, seconds):
    """``ps`` writes the time since the start as [[days-]hours:]minutes:seconds, on Linux and on macOS."""
    before = f"ps() {{ echo '{elapsed}'; }}"
    assert _beside_a_live_process(tmp_path, lock_age=seconds - 30 if seconds > 60 else 0, before=before).returncode == 1
    (tmp_path / ".install.lock" / "pid").unlink()
    (tmp_path / ".install.lock").rmdir()
    assert _beside_a_live_process(tmp_path, lock_age=seconds + 30, before=before).returncode == 0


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
