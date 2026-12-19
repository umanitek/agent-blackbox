"""Named POSIX shared memory and semaphores: a sandboxed agent's own tools keep working, the person's names are
refused (DOM-007 N1.15; ``platform/macos/ipc/posix.py``; the red test test_blackbox_sandbox_macos_posix_ipc.py).

REAL Seatbelt, 3 runs (LES-138), no prompt: Python's multiprocessing (Pool, ProcessPoolExecutor,
shared_memory, a Lock) works inside the rendered profile; a segment the test makes OUTSIDE under a name of no
agent family opens outside (the control) and is refused inside; one made outside under an agent family's name
stays reachable (the stated residual).
"""

from __future__ import annotations

import os
import subprocess
import sys
import uuid

import pytest

from plugins.blackbox.shields.files.sandbox.permissions import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import ipc, profile as macos_profile

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
WORK = """import multiprocessing as m, concurrent.futures as cf
from multiprocessing import shared_memory
def square(x): return x * x
if __name__ == "__main__":
    out = []
    with m.Pool(2) as pool: out.append(sum(pool.map(square, [1, 2, 3])))
    with cf.ProcessPoolExecutor(2) as executor: out.append(sum(executor.map(square, [1, 2])))
    block = shared_memory.SharedMemory(create=True, size=64); block.buf[0] = 7; out.append(block.buf[0]); block.close(); block.unlink()
    lock = m.Lock(); lock.acquire(); lock.release(); out.append("lock")
    print(*out)
"""
#: Open a named segment read-only with Python's own binding (ctypes can not pass shm_open's variadic mode on arm64).
OPEN_SEGMENT = """import _posixshmem, os, sys
try:
    os.close(_posixshmem.shm_open(sys.argv[1], os.O_RDONLY, 0)); print("OPENED")
except PermissionError:
    print("REFUSED")
"""


def _profile(tmp_path) -> str:
    profile = tmp_path / "agent.sb"
    profile.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary")), "", Allowances()), encoding="utf-8")
    return str(profile)


@REAL
@pytest.mark.parametrize("run", range(3))
def test_python_multiprocessing_keeps_working_in_the_sandbox(tmp_path, run):
    script = tmp_path / "work.py"
    script.write_text(WORK, encoding="utf-8")
    done = subprocess.run([macos_profile.SANDBOX_EXEC, "-f", _profile(tmp_path), sys.executable, str(script)],
                          capture_output=True, text=True, timeout=120, check=False)
    assert done.stdout.split() == ["14", "5", "7", "lock"], done.stderr[-500:]


@REAL
@pytest.mark.parametrize("family", [False, True])
def test_a_segment_of_the_persons_is_refused_and_an_agent_familys_is_not(tmp_path, family):
    import _posixshmem
    name = ("/psm_" if family else "/bbshm") + uuid.uuid4().hex[:8]   # macOS caps names at 31 bytes
    os.close(_posixshmem.shm_open(name, os.O_CREAT | os.O_RDWR, 0o600))
    try:
        outside = subprocess.run([sys.executable, "-c", OPEN_SEGMENT, name], capture_output=True, text=True, timeout=30, check=False)
        inside = subprocess.run([macos_profile.SANDBOX_EXEC, "-f", _profile(tmp_path), sys.executable, "-c", OPEN_SEGMENT, name],
                                capture_output=True, text=True, timeout=30, check=False)
        assert outside.stdout.strip() == "OPENED", "the control"
        assert inside.stdout.strip() == ("OPENED" if family else "REFUSED"), inside.stderr[-300:]
    finally:
        _posixshmem.shm_unlink(name)


def test_both_profiles_carry_the_refusal_with_the_families_after_it():
    """Later rules win: the families are reopened AFTER the refusal, in allow-default and strict alike."""
    for allowances in (Allowances(), Allowances(refused=frozenset({"unlisted-system-services"}))):
        lines = macos_profile.render(build([], [], [], "/x/canary"), "", allowances).splitlines()
        deny = next(at for at, line in enumerate(lines) if line.startswith("(deny ipc-posix-sem*"))
        allow = next(at for at, line in enumerate(lines) if line.startswith("(allow ipc-posix-shm* ipc-posix-sem*"))
        assert deny < allow and not any(line.startswith("(allow ipc-posix") and "ipc-posix-name" not in line for line in lines)
