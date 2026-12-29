"""Which running agents the launcher started without their internet limit (``launchers.EGRESS_OFF``), asked of macOS.

The launcher records every agent it starts on a proxy port (``egress_ports.live``) and every launch (``started/<nonce>``).
Of each one still running macOS is asked two things: whether it is that launch (its profile refuses the launch's own
probe name, so a program that got the number later is not), and whether its profile refuses the system's name-lookup
service, which only the limit's lines do. WHY the kernel and not a note the launcher leaves: a note can be lost, and
agents started by an earlier Blackbox left none.

Usage::

    internet_limits()       # InternetLimits(without=(RunningAgent("claude-code", 4242),), could_not_tell=False)
"""

from __future__ import annotations

from typing import Optional

from ....permissions import egress_ports
from ...internet_limit import InternetLimits, RunningAgent
from ...sandbox_check import process_started, same_process
from ..egress_profile import EGRESS_RESOLVERS
from ..launchers import LAUNCH_PROBE_PREFIX
from ..processes import launches, refuses_service


def _limited(pid: int, nonces: list[str]) -> Optional[bool]:
    """Whether the launch running as *pid* has its limit: True too when *pid* is none of *nonces* (another program now);
    None when macOS gave no clear answer."""
    probes = [refuses_service(pid, LAUNCH_PROBE_PREFIX + nonce) for nonce in nonces]
    if True not in probes:
        return None if None in probes else True
    return refuses_service(pid, EGRESS_RESOLVERS[0])


def internet_limits() -> InternetLimits:
    """Every running agent the launcher started that has no internet limit, measured now."""
    without: list[RunningAgent] = []
    recorded = launches()
    unread = recorded is None
    for agent, pids in egress_ports.live().items():
        if pids is None:
            unread = True
            continue
        for pid in pids:
            started = process_started(pid)
            if started is None:
                continue   # it ended
            limited = _limited(pid, [each.nonce for each in recorded or () if each.pid == pid])
            if not same_process(pid, started):
                continue   # it ended while macOS was asked
            if limited is None:
                unread = True
            elif not limited:
                without.append(RunningAgent(agent, pid))
    return InternetLimits(tuple(without), unread)


__all__ = ["internet_limits"]
