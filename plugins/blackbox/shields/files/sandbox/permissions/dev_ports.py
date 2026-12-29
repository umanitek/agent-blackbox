"""The local ports a macOS agent reaches while its internet is limited, for the servers it starts itself (BB-382, DEC-457).

WHY a short list: macOS's internet limit closes this Mac's own ports too, and Seatbelt has no rule for "every local port but
these" that holds. WHY no wider: a program that starts later on a listed port is reachable by the agents already running, and
whole ranges take in the usual ports of databases and proxies. 8080 and 8081 are left out for that: they are the usual ports of
proxies, and a proxy gets the agent around the limit.

The launcher opens a port of the list only while no other program holds it (``platform/macos/launch/smart_ports.py``).

Usage::

    DEV_PORTS     # (3000, 3001, …)
    words()       # "3000 to 3010, 4200 …": what the person reads
"""

from __future__ import annotations

DEV_PORTS = (*range(3000, 3011), 4200, 4321, *range(5173, 5200), 8000)


def words() -> str:
    """:data:`DEV_PORTS` as a person reads them: three or more in a row as "first to last"."""
    runs: list[list[int]] = []
    for port in DEV_PORTS:
        if runs and port == runs[-1][-1] + 1:
            runs[-1].append(port)
        else:
            runs.append([port])
    said = [word for run in runs for word in ([f"{run[0]} to {run[-1]}"] if len(run) > 2 else map(str, run))]
    return f"{', '.join(said[:-1])} and {said[-1]}"


__all__ = ["DEV_PORTS", "words"]
