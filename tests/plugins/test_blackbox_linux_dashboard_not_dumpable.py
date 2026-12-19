"""The dashboard's memory is kept from other programs of the same user (the inventory L-S-52,
L-S-51; LOOP-003 cycle 30). An agent outside the sandbox runs as the person; with Linux's
``ptrace_scope=0`` it could attach to the dashboard and read its change token from memory, or make
it dump core. The dashboard makes itself non-dumpable before its app (and token) exists.

Contracts: on Linux the kernel reports the process not dumpable afterwards, and another process of
the same user can not read its memory; elsewhere the answer is an explicit "not-supported" (LES-160);
the dashboard asks before it builds its app.
"""

from __future__ import annotations

import subprocess
import sys

import pytest

from plugins.blackbox.kernel import process_guard


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux's prctl")
def test_a_private_process_is_not_dumpable_and_its_memory_is_not_readable_by_its_own_user():
    code = ("import sys, time; sys.path.insert(0, '.'); from plugins.blackbox.kernel import process_guard; "
            "print(process_guard.make_private(), flush=True); time.sleep(5)")
    child = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)
    try:
        assert child.stdout.readline().strip() == process_guard.PRIVATE
        with pytest.raises(PermissionError):
            open(f"/proc/{child.pid}/mem", "rb").read(1)   # the same user, no capability: refused
    finally:
        child.kill()


@pytest.mark.skipif(sys.platform.startswith("linux"), reason="the explicit answer elsewhere")
def test_elsewhere_the_answer_says_it_is_not_supported():
    assert process_guard.make_private().startswith("not-supported:")


def test_the_dashboard_makes_itself_private_before_it_starts(monkeypatch):
    import argparse
    from plugins.blackbox.dashboard import command, server
    order = []
    monkeypatch.setattr(process_guard, "make_private", lambda: order.append("private") or process_guard.PRIVATE)
    monkeypatch.setattr(command, "_replace_existing_dashboard", lambda port: True)
    monkeypatch.setattr(command.attach, "attach_all", lambda **kwargs: {})
    monkeypatch.setattr(server, "start_dashboard", lambda port, prepare=None: order.append("started"))
    assert command.cmd_dashboard(argparse.Namespace(port=1)) == 0
    assert order == ["private", "started"], "made private before the app and its token exist"
