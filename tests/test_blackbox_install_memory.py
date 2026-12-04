"""The installer warns on a machine with less memory than the threat-graph node needs (FIX-0623).

BB-LINUX-036: on a 6 GB Linux machine with no swap the kernel's out-of-memory killer stopped
Blackbox's DKG node during a sync. Owner decision D-17: say 8 GB is needed and warn below it; the
install goes on (the node restarts by itself, agents keep working). The node's memory caps wait for
a measurement on a 6 GB VM.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

INSTALLER = Path(__file__).resolve().parents[1] / "scripts" / "blackbox-install.sh"
TEXT = INSTALLER.read_text(encoding="utf-8")


def _function(name: str) -> str:
    start = TEXT.index(f"\n{name}() {{\n") + 1
    return TEXT[start:TEXT.index("\n}\n", start) + 3]


def _assignment(name: str) -> str:
    return next(line for line in TEXT.splitlines() if line.startswith(f"{name}="))


def _preflight(memory_kb: str) -> subprocess.CompletedProcess[str]:
    script = "\n".join([
        'ok() { echo "OK $1"; }', 'warn() { echo "WARN $1"; }', 'step() { echo "STEP $1"; }',
        _assignment("BLACKBOX_RECOMMENDED_MEMORY_GB"), _assignment("BLACKBOX_MEMORY_WARN_BELOW_KB"),
        _function("preflight_memory"), f'machine_memory_kb() {{ echo "{memory_kb}"; }}', "preflight_memory", "echo DONE"])
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30, check=False)


def test_six_gigabytes_is_warned_and_the_install_goes_on():
    done = _preflight(str(6 * 1024 * 1024))
    assert done.returncode == 0 and "WARN Memory: this machine has 6 GB" in done.stdout and "8 GB" in done.stdout
    assert done.stdout.strip().endswith("DONE")


def test_an_eight_gigabyte_machine_passes_quietly_and_an_unreadable_size_is_not_a_warning():
    eight_reported = str(7_900_000)   # what an 8 GB machine's /proc/meminfo reports (the kernel keeps some)
    assert "OK Memory: 8 GB" in _preflight(eight_reported).stdout
    for unreadable in ("", "n/a"):
        assert "WARN" not in _preflight(unreadable).stdout


def test_the_reader_answers_on_this_machine():
    reader = subprocess.run(["bash", "-c", _function("machine_memory_kb") + "\nmachine_memory_kb"], capture_output=True,
                            text=True, timeout=30, check=False)
    assert reader.stdout.strip().isdigit() and int(reader.stdout) > 1024 * 1024
