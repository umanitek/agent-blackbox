"""A sandboxed macOS agent opens the person's POSIX shared memory (DOM-007 N1.15).

The default agent profile starts ``(allow default)`` and names no ``ipc-posix-shm*`` or
``ipc-posix-sem*`` rule, so the agent reaches every named POSIX shared-memory segment and semaphore of
the person's own programs: it reads or rewrites what they share, or holds their semaphores. Linux gives
every agent its own IPC namespace (``linux/private-shm``); Seatbelt has no namespace, so the profile must
refuse the names the agent did not make.

Contract: (1) the rendered default profile refuses ``ipc-posix-shm*`` and ``ipc-posix-sem*`` for names
outside the agent's own; (2) REAL Seatbelt: a segment a program outside the sandbox made can not be
opened from inside, while the same program outside opens it (the control). Red on the land tip. The
real test runs only on macOS: sandbox-exec, no prompt, no launchd job, the segment unlinked after.
"""

from __future__ import annotations

import os
import subprocess
import sys
import uuid

import pytest

from plugins.blackbox.shields.files import changes, mode as files_mode, sandbox

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access("/usr/bin/sandbox-exec", os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
MAC = pytest.mark.skipif(sys.platform != "darwin", reason="the Seatbelt profile is rendered on macOS")

OPEN_SEGMENT = """
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.shm_open.restype = ctypes.c_int
fd = libc.shm_open(sys.argv[1].encode(), os.O_RDONLY, 0)
print("OPENED" if fd >= 0 else "REFUSED")
"""


@pytest.fixture
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    changes.reset()
    yield real
    changes.reset()


def _profile(home) -> str:
    sandbox.sync(files_mode.build(enabled=True, protected=(), sandboxed=("codex",)))
    return sandbox.profile_path().read_text(encoding="utf-8")


@MAC
def test_the_default_profile_refuses_posix_ipc_it_did_not_make(home):
    text = _profile(home)
    assert "(deny ipc-posix-shm" in text, "the agent may open any POSIX shared-memory segment"
    assert "(deny ipc-posix-sem" in text, "the agent may open any POSIX semaphore"


@REAL
def test_inside_the_sandbox_a_segment_made_outside_can_not_be_opened(home):
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    name = f"/bbsec{uuid.uuid4().hex[:8]}"                      # short: macOS caps names at 31 bytes
    fd = libc.shm_open(name.encode(), os.O_CREAT | os.O_RDWR, 0o600)
    assert fd >= 0, "the control could not make a segment"
    try:
        os.close(fd)
        outside = subprocess.run([sys.executable, "-c", OPEN_SEGMENT, name], capture_output=True, text=True,
                                 timeout=30, check=False)
        assert outside.stdout.strip() == "OPENED", outside.stderr          # the control
        _profile(home)
        inside = subprocess.run(["/usr/bin/sandbox-exec", "-f", str(sandbox.profile_path()), sys.executable, "-c",
                                 OPEN_SEGMENT, name], capture_output=True, text=True, timeout=30, check=False)
        assert inside.stdout.strip() == "REFUSED", f"a sandboxed agent opened the person's segment: {inside.stdout}{inside.stderr}"
    finally:
        libc.shm_unlink(name.encode())
