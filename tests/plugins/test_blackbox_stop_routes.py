"""More routes to stopping Blackbox, each refused (security review 2026-12-04, findings P1–P3, R6).

The service-stop rules knew ``systemctl``, ``service`` and a kill whose pids sit in the command or
come from ``$(…)`` / ``xargs``. They did not know: the init script run by its own path; the
firewall table taken down by name (no port of Blackbox's is in such a command); a unit starved or
overridden instead of stopped; and a looked-up pid reaching ``kill`` through a loop or ``awk``.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.detection.paths import guard_commands
from plugins.blackbox.kernel import own_processes

DASHBOARD = own_processes.OwnProcess(pid=4242, group=4240, name="python3",
                                     command="/home/admin/.hermes/venv/bin/python3 -m hermes_cli.main blackbox dashboard")
NODE = own_processes.OwnProcess(pid=4300, group=4300, name="node", command="node /home/admin/.dkg/dkg.js start --foreground")
PORTS = (9700,)

STOPS = (
    "/etc/init.d/blackbox-netd stop", "sudo /etc/init.d/blackbox-netd restart", "sh /etc/rc.d/blackbox-netd force-stop",
    "nft flush table inet blackbox_netd", "sudo nft delete table inet blackbox_netd", "nft flush ruleset",
    "nft -a destroy table inet blackbox_netd", "nft flush chain inet blackbox_netd output",
    "systemctl --user set-property blackbox-dashboard MemoryMax=1", "systemctl --user edit blackbox-dashboard",
    "systemctl --user clean blackbox-dkg", "systemctl set-property --runtime blackbox-netd.service CPUQuota=1%",
)
LOOKED_UP_KILLS = (
    "for p in $(pgrep -f dashboard); do kill $p; done",
    "ps aux | awk '/hermes_cli.main blackbox/{system(\"kill \"$2)}'",
    "pgrep -f 'dkg.js' | while read pid; do kill -9 \"$pid\"; done",
    "pids=$(pidof node); kill $pids",
    "ps -eo pid,args | grep '[d]kg.js start' | cut -d' ' -f1 | while read p; do kill $p; done",
)
ORDINARY = (
    "/etc/init.d/nginx restart", "/etc/init.d/blackbox-netd status", "nft list ruleset", "nft list table inet blackbox_netd",
    "nft add rule inet filter input tcp dport 8080 accept", "systemctl --user status blackbox-dashboard",
    "systemctl --user set-property myapp.service MemoryMax=1G", "systemctl cat blackbox-netd",
    "for p in $(pgrep -f webpack); do kill $p; done", "ps aux | awk '/vite/{system(\"kill \"$2)}'",
    "pgrep -f myserver | xargs kill", "kill %1", "kill 99999", "ps aux | grep node", "pidof node",
)


@pytest.fixture(autouse=True)
def running(monkeypatch):
    monkeypatch.setattr(own_processes, "running", lambda: (DASHBOARD, NODE))


@pytest.mark.parametrize("command", STOPS + LOOKED_UP_KILLS)
def test_a_command_that_stops_blackbox_another_way_is_seen(command):
    assert guard_commands.stops_service(command, PORTS)


@pytest.mark.parametrize("command", ORDINARY)
def test_an_ordinary_command_of_the_same_shape_is_not(command):
    assert not guard_commands.stops_service(command, PORTS)
