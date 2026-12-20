"""A re-install keeps a node that its service restarted once while it reopened its store (BB-LINUX-070).

The Linux tester's round: 2 of 6 root re-installs rolled the whole install back with "the node
stopped and its service started it again". The wait failed on the FIRST change of the node's pid,
which a re-install's own restart (or one service restart under store load) makes, though the node
then answered. The wait now keys on the node's own answer: a restart is waited through (said), only
a crash loop (restarted again and again without answering) fails, and the existing ceilings stay.

These run the installer's real ``wait_for_blackbox_dkg_runtime`` in bash with stand-ins for the
node (its answer, its pid, its log); nothing reaches a real node.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from tests.plugins._blackbox_installer_shell import functions_with_callees

INSTALL_SH = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "setup" / "blackbox-install.sh"
STUBS = {"step", "ok", "warn", "err", "blackbox_helper", "blackbox_dkg_live_pid", "blackbox_dkg_log_size", "explain_dkg_not_ready"}


def _wait(tmp_path: Path, pids: list[str], answers_after: int) -> subprocess.CompletedProcess:
    """The real wait, with the node answering on look *answers_after* (0: never) and its pid read
    from *pids* one look at a time (the last one repeats)."""
    venv = tmp_path / "venv" / "bin"
    venv.mkdir(parents=True)
    looks = tmp_path / "looks"
    looks.write_text("0", encoding="utf-8")
    (venv / "python").write_text(
        "#!/bin/sh\n"
        'case "$2" in commit) echo 0123456789abcdef; exit 0;; esac\n'
        f'n=$(cat "{looks}"); n=$((n+1)); echo "$n" > "{looks}"\n'
        f'[ {answers_after} -gt 0 ] && [ "$n" -ge {answers_after} ] && exit 0\n'
        "exit 1\n", encoding="utf-8")
    (venv / "python").chmod(0o755)
    pid_list = " ".join(pids)
    functions = functions_with_callees(INSTALL_SH.read_text(encoding="utf-8"), ["wait_for_blackbox_dkg_runtime"], provided=STUBS)
    script = "\n".join([
        'step() { echo "STEP $*"; }', "ok() { :; }", 'warn() { echo "WARN $*"; }', "err() { :; }",
        "blackbox_helper() { echo verifier.py; }", "explain_dkg_not_ready() { :; }",
        "blackbox_dkg_log_size() { date +%s%N; }",   # the log always advances
        f'PIDS=({pid_list}); blackbox_dkg_live_pid() {{ local n; n=$(cat "{looks}"); [ "$n" -ge ${{#PIDS[@]}} ] && n=$((${{#PIDS[@]}}-1)); printf %s "${{PIDS[$n]}}"; }}',
        functions,
        f'VENV_DIR="{tmp_path / "venv"}" BLACKBOX_DKG_CLI_DIR=/x BLACKBOX_DKG_DAEMON_URL=http://127.0.0.1:9200',
        "BLACKBOX_DKG_RUNTIME_WAIT_SECONDS=0 BLACKBOX_DKG_STALL_SECONDS=600 BLACKBOX_DKG_LOAD_CEILING_SECONDS=600 BLACKBOX_DKG_WAIT_SLICE_SECONDS=0",
        "wait_for_blackbox_dkg_runtime; echo RESULT=$?",
    ])
    return subprocess.run([shutil.which("bash") or "/bin/bash", "-c", script], capture_output=True, text=True, timeout=60, check=False)


@pytest.mark.live_system_guard_bypass   # every program is a stand-in on a throwaway folder
def test_a_node_restarted_once_by_its_service_and_then_answering_is_kept(tmp_path):
    done = _wait(tmp_path, ["100", "100", "200", "200", "200"], answers_after=5)
    assert "RESULT=0" in done.stdout, done.stdout + done.stderr
    assert "restarted" in done.stdout, "the restart is said, not silent"


@pytest.mark.live_system_guard_bypass
def test_a_crash_loop_still_fails_with_its_cause(tmp_path):
    done = _wait(tmp_path, ["100", "200", "300", "400", "500", "600", "700"], answers_after=0)
    assert "RESULT=1" in done.stdout and "crash loop" in done.stdout, done.stdout + done.stderr
