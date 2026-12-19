"""On Linux 6.12+ the status page does not promise "/proc access to programs outside" is refused.

Security finding (LOOP-002 cycle 49; the Linux pair of the macOS finding "an agent in the sandbox
reads other programs' arguments and environment"; map N5/N37). Below kernel 6.12 the launcher
enters a new pid namespace and mounts a fresh /proc, so outside programs are invisible. On 6.12+
it uses Landlock's scopes instead (helper ``platform/linux/sandbox/mod.rs``: ``pid_namespace = abi <
SCOPE_ABI``), and the host /proc stays visible. Landlock refuses ptrace-mode access across its
domain, so /proc/<pid>/environ is expected refused. But /proc/<pid>/cmdline is world-readable and
not ptrace-gated, so other programs' arguments (tokens passed as ``--token=…``) stay readable. The
status page's ``signals`` row still says "no signal, ptrace or /proc access to programs outside"
for ``landlock-scope``. A live run on a 6.12+ VM is asked of the Linux tester to settle what the
kernel refuses.

Contract: on the landlock-scope path, the enforced ``signals`` row does not claim /proc access to
outside programs is refused. On the fresh-/proc path the claim may stand. Red on fcc7e81d31.
"""

from __future__ import annotations

import json
import os

from plugins.blackbox.shields.files.sandbox.platform.linux import probe


def _launcher(tmp_path, answer: dict, version: int) -> str:
    fake = tmp_path / "blackbox-sandbox"
    fake.write_text(f"#!/bin/sh\necho '{json.dumps(answer)}'\n", encoding="utf-8")
    fake.chmod(0o755)
    os.utime(fake, ns=(version, version))   # each answer is a new file version: probed again
    return str(fake)


def _signals(fake: str) -> dict:
    return {row["layer"]: row for row in probe.layers(fake)}["signals"]


def test_on_6_12_the_signals_row_does_not_promise_proc_reads_are_refused(tmp_path):
    fake = _launcher(tmp_path, {"format": 1, "userns": True, "seccomp": True, "landlock_abi": 6,
                                "signals": "landlock-scope", "abstract_sockets": "landlock-scope"}, 21)
    row = _signals(fake)
    assert row["enforced"] == "yes"
    assert "/proc" not in row["note"], f"the host /proc stays visible on this path: {row['note']!r}"


def test_the_signals_row_is_still_on_for_the_landlock_path(tmp_path):
    fake = _launcher(tmp_path, {"format": 1, "userns": True, "seccomp": True, "landlock_abi": 6,
                                "signals": "landlock-scope"}, 22)
    assert _signals(fake)["enforced"] == "yes"


def test_a_proven_fresh_proc_on_6_12_brings_the_full_promise_back_and_starts_agents(tmp_path):
    """The launcher now mounts a fresh /proc on every kernel: where the probe proves it, the row
    promises /proc again; where it does not mount on 6.12+ (LXD), agents still start (Landlock's
    scope holds signals and ptrace) and the row says their process entries stay readable."""
    proven = _launcher(tmp_path, {"format": 1, "userns": True, "seccomp": True, "landlock_abi": 6, "signals": "landlock-scope",
                                  "fresh_proc": True}, 23)
    assert "/proc access" in _signals(proven)["note"]
    refused = _launcher(tmp_path, {"format": 1, "userns": True, "seccomp": True, "landlock_abi": 6, "signals": "landlock-scope",
                                   "fresh_proc": False}, 24)
    row = _signals(refused)
    assert row["enforced"] == "yes" and "readable" in row["note"], row
    assert probe.unavailable(refused) is None, "on 6.12+ a /proc that will not mount never stops agents from starting"
