"""The Linux sandbox's "no access to programs outside" layer reads enforced only when it is proven here.

Security finding (LOOP-002 cycle 25, map N5/N37: agent sandbox on Linux, depth 2). The sandbox hides
protected files with mounts inside its own mount namespace. Below kernel 6.12 (Ubuntu 22.04 and
24.04 among them) the only thing that keeps a sandboxed agent away from ``/proc/<pid>/root`` of the
person's own processes, where every hidden file shows unmasked, is a PID namespace with a FRESH
``/proc``. Reading another process's root needs only same-uid read access, which Yama's ptrace
scope does not limit. Two parts of it are taken on trust:

* the launcher (``helper/src/platform/linux/sandbox/mod.rs`` ``enter``) prints a warning and
  carries on when the fresh ``/proc`` cannot be mounted. The kernel refuses one wherever the
  existing ``/proc`` has overmounts (LXD and LXC's lxcfs, hardened ``/proc`` setups), so the
  agent then still sees the outside processes;
* the launcher's probe reports ``signals: "pid-namespace"`` from the kernel version alone, never
  mounting a ``/proc`` in its test child, and the status page shows the layer as enforced.

Contract: the status shows this layer as enforced only when the probe proved a fresh ``/proc``
mounts on this machine (``"fresh_proc": true``), or when Landlock's scope does the job. Red on
fcc7e81d31. The launcher half (refuse to start, exit 126, as for a lock failure) is in the private
record; it is Rust and needs a live check below 6.12 in a container with an overmounted ``/proc``.
"""

from __future__ import annotations

import importlib

import pytest

probe_module = importlib.import_module("plugins.blackbox.shields.files.sandbox.platform.linux.probe")

BASE = {"userns": True, "seccomp": True, "abstract_sockets": "none", "helper_rules": True, "scope": True}


def _signals_layer(monkeypatch, tmp_path, answer: dict) -> str:
    monkeypatch.setattr(probe_module, "probe", lambda sandbox=probe_module.SANDBOX, now=None: answer)
    rows = {row["layer"]: row for row in probe_module.layers("/nonexistent", runtime=str(tmp_path))}
    return rows["signals"]["enforced"]


def test_landlock_scope_is_enforced(monkeypatch, tmp_path):
    assert _signals_layer(monkeypatch, tmp_path, {**BASE, "signals": "landlock-scope"}) == "yes"


@pytest.mark.parametrize("answer", [{"signals": "pid-namespace"}, {"signals": "pid-namespace", "fresh_proc": False}])
def test_a_pid_namespace_without_a_proven_fresh_proc_is_not_shown_enforced(monkeypatch, tmp_path, answer):
    assert _signals_layer(monkeypatch, tmp_path, {**BASE, **answer}) == "no", \
        "the layer reads enforced although nothing proved a fresh /proc mounts here"


def test_a_pid_namespace_whose_fresh_proc_mounted_is_enforced(monkeypatch, tmp_path):
    assert _signals_layer(monkeypatch, tmp_path, {**BASE, "signals": "pid-namespace", "fresh_proc": True}) == "yes"


def test_where_no_fresh_proc_mounts_agents_are_not_started_through_the_launcher(monkeypatch, tmp_path):
    """The launcher refuses to start an agent there (exit 126), so the plugin must not wrap agents in
    it: they run with the hooks only and the person is told why. An older launcher that does not
    report ``fresh_proc`` keeps being used (it runs on, as before)."""
    launcher = tmp_path / "blackbox-sandbox"
    launcher.write_text("#!/bin/sh\n", encoding="utf-8")
    launcher.chmod(0o755)
    answers = {"refused": {**BASE, "signals": "pid-namespace", "fresh_proc": False},
               "older": {**BASE, "signals": "pid-namespace"},
               "proven": {**BASE, "signals": "pid-namespace", "fresh_proc": True},
               "scoped": {**BASE, "signals": "landlock-scope", "fresh_proc": None}}
    found = {}
    for name, answer in answers.items():
        monkeypatch.setattr(probe_module, "probe", lambda sandbox=probe_module.SANDBOX, now=None, answer=answer: answer)
        found[name] = probe_module.unavailable(str(launcher))
    assert found["refused"] and "/proc" in found["refused"] and "hooks still protect" in found["refused"], found
    assert found["older"] is None and found["proven"] is None and found["scoped"] is None, found



def test_where_no_fresh_proc_mounts_no_layer_reads_enforced(monkeypatch, tmp_path):
    """DEC-160 (manager): agents there run with the hooks only, so the status page must not show any
    sandbox layer as enforced, and the probe itself names no mechanism for the programs outside."""
    answer = {**BASE, "signals": "none", "fresh_proc": False}
    monkeypatch.setattr(probe_module, "probe", lambda sandbox=probe_module.SANDBOX, now=None: answer)
    rows = probe_module.layers("/nonexistent", runtime=str(tmp_path))
    sandbox_layers = rows   # the per-agent network rules need the launcher's scope too
    assert sandbox_layers and all(row["enforced"] == "no" for row in sandbox_layers), rows
    assert all(probe_module.NO_FRESH_PROC in row["note"] for row in sandbox_layers), rows


@pytest.mark.parametrize("fresh_proc", [False, None])
def test_where_user_namespaces_are_refused_every_layer_gives_that_reason_not_lxds(monkeypatch, tmp_path, fresh_proc):
    """Review of DEC-160: below 6.12 with AppArmor refusing unprivileged user namespaces (Ubuntu
    24.04's default), an older launcher says fresh_proc false and a newer one None. Either way every
    row is not enforced and names the namespaces' own reason — never LXD's /proc one, and the
    seccomp row does not read enforced while no agent is sandboxed."""
    why = "unprivileged user namespaces are refused (AppArmor)"
    answer = {**BASE, "userns": False, "why": why, "signals": "none", "fresh_proc": fresh_proc}
    monkeypatch.setattr(probe_module, "probe", lambda sandbox=probe_module.SANDBOX, now=None: answer)
    rows = probe_module.layers("/nonexistent", runtime=str(tmp_path))
    assert rows and all(row["enforced"] == "no" and row["note"] == why for row in rows), rows
    monkeypatch.setattr(probe_module.os, "access", lambda *_args: True)
    assert why in probe_module.unavailable("/x") and probe_module.NO_FRESH_PROC not in probe_module.unavailable("/x")
