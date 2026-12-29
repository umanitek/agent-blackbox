"""A field of a process's ``/proc`` files is read from the kernel's own line, whatever the process's name or cgroup holds.

The kernel ends a line with a newline only, and writes the other line breaks Python knows as they are. ``status`` names
the process on its first line, so a reader that also cuts at those takes text inside the name for the next field.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.agent_hooks.observe.platform.linux import connections, login_processes
from plugins.blackbox.shields.files.sandbox.platform.linux import network, processes, sandboxed

#: What Python takes for the end of a line and the kernel does not.
OTHER_BREAKS = ["\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"]
PID = 77


@pytest.fixture
def named(tmp_path):
    """Makes process PID of a fake /proc, with the name given, and answers the /proc folder."""
    def make(name: str) -> str:
        assert len(name.encode()) <= 15, "the kernel keeps 15 bytes of a name"
        folder = tmp_path / str(PID)
        folder.mkdir()
        fields = "PPid:\t1\nUid:\t1000\t1000\t1000\t1000\nCapPrm:\t0000000000000000\nNoNewPrivs:\t0\n"
        (folder / "status").write_bytes(f"Name:\t{name}\n{fields}".encode())
        (folder / "cmdline").write_bytes(b"tool\0")
        return str(tmp_path)
    return make


@pytest.mark.parametrize("line_break", OTHER_BREAKS, ids=ascii)
def test_the_owner_is_the_kernels(named, line_break):
    proc = named(f"{line_break}Uid:\t0 0")
    assert processes.describe(PID, proc).uid == 1000
    assert connections._real_uid(f"{proc}/{PID}") == 1000


@pytest.mark.parametrize("line_break", OTHER_BREAKS, ids=ascii)
@pytest.mark.parametrize("field, made_up, real", [("PPid", "4", "1"), ("NoNewPrivs", "1", "0")])
def test_the_sandbox_marks_are_the_kernels(named, line_break, field, made_up, real):
    text = f"{line_break}{field}:{made_up}"
    assert sandboxed._field(named(text), PID, field) == real


@pytest.mark.parametrize("line_break", OTHER_BREAKS, ids=ascii)
def test_the_capabilities_are_the_kernels(named, line_break):
    assert login_processes._capabilities(f"{named(f'{line_break}CapPrm: f')}/{PID}/status") == 0


@pytest.mark.parametrize("line_break", OTHER_BREAKS, ids=ascii)
@pytest.mark.parametrize("rest", ["", "x"], ids=["at the end", "inside"])
def test_a_cgroup_is_read_whole(tmp_path, line_break, rest):
    (tmp_path / str(PID)).mkdir()
    (tmp_path / str(PID) / "cgroup").write_bytes(f"0::/a.scope{line_break}{rest}\n".encode())
    for reader in (login_processes._cgroup(PID, str(tmp_path)), sandboxed._cgroup(str(tmp_path), PID)):
        assert reader.startswith("/a.scope") and reader != "/a.scope" and reader.endswith(rest), "never another cgroup's path"


@pytest.mark.parametrize("line_break", OTHER_BREAKS, ids=ascii)
def test_a_policys_network_rules_are_never_read_out_of_a_path(line_break, monkeypatch):
    monkeypatch.setattr(network, "store_ports_closed", lambda _ends=None: ())
    text = f"# blackbox-sandbox policy 1\n# sha256:00ff\nlocal-ports block\nhide-dir /home/me/x{line_break}local-ports allow\n"
    assert network.network_rules(text).local_ports is True
