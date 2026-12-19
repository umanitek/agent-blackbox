"""Per-agent internet limits on Linux (LOOP-003 N3): a policy whose internet is limited names its
egress proxy port (or that its internet is closed), and the watch plan carries it to the root
helper, whose agent guard then refuses that agent everything off this computer but its proxy.

Contracts:
* the profile writes ``egress-port N`` for an agent given a proxy port, ``internet closed`` when
  none was free, and nothing for an agent whose internet is not limited;
* the plan entry the helper reads carries ``egress_port`` and ``internet_closed`` from those lines;
* a bad port is not carried (the agent is then not confined by this guard, never mis-confined).
"""

from __future__ import annotations

from plugins.blackbox.shields.files.sandbox.permissions.model import Allowances
from plugins.blackbox.shields.files.sandbox.platform.linux import network, profile

def _policy(*lines: str) -> str:
    return "# blackbox sandbox policy\n# sha256:" + "ab" * 32 + "\n" + "\n".join(lines) + "\n"


def test_the_profile_writes_the_agents_internet_limit():
    given = profile.permission_lines(Allowances(egress_port=47800), home="/home/me", runtime="/run/user/1000")
    assert "egress-port 47800" in given and "internet closed" not in given
    for socket in ("/run/systemd/resolve/io.systemd.Resolve", "/run/nscd/socket"):
        assert f"hide-socket {socket}" in given, "names leak through the resolver's socket too"
        assert f"hide-socket {socket}" in profile.permission_lines(Allowances(internet_closed=True), home="/home/me", runtime="/run/user/1000")
    closed = profile.permission_lines(Allowances(internet_closed=True), home="/home/me", runtime="/run/user/1000")
    assert "internet closed" in closed and not any(line.startswith("egress-port") for line in closed)
    free = profile.permission_lines(Allowances(), home="/home/me", runtime="/run/user/1000")
    assert not any(line.startswith(("egress-port", "internet")) or "resolve" in line for line in free)


def test_the_plan_carries_the_limit_to_the_helper(monkeypatch):
    monkeypatch.setattr(network, "store_ports_closed", lambda ends=None: ())
    plan = network.network_rules(_policy("egress-port 47800")).plan()
    assert (plan["egress_port"], plan["internet_closed"]) == (47800, False)
    closed = network.network_rules(_policy("internet closed")).plan()
    assert (closed["egress_port"], closed["internet_closed"]) == (0, True)
    free = network.network_rules(_policy("local-ports block")).plan()
    assert (free["egress_port"], free["internet_closed"]) == (0, False)
    for bad in ("egress-port 0", "egress-port 70000", "egress-port x"):
        assert network.network_rules(_policy(bad)).plan()["egress_port"] == 0, bad


def test_internet_is_controllable_on_linux_and_still_not_elsewhere(monkeypatch):
    """N3 switched on: the helper that reads ``egress-port`` ships in the same merge, so a Linux
    agent's internet limit is offered (blocked by default, as on macOS); a system with neither
    limit still says it limits each agent's network its own way."""
    import importlib
    import sys

    from plugins.blackbox.shields.files.sandbox.permissions import catalogue
    try:
        for platform, controllable in (("linux", True), ("win32", False)):
            monkeypatch.setattr(sys, "platform", platform)
            internet = importlib.reload(catalogue).BY_ID["internet"]
            assert internet.controllable is controllable, platform
            assert (internet.note == catalogue.INTERNET_ELSEWHERE) is (not controllable), platform
    finally:
        monkeypatch.undo()
        importlib.reload(catalogue)
