"""Which running agents have no internet limit although they were started with one, as every OS answers it.

A running sandbox can not be tightened, so such an agent stays that way until it ends: the person is told which it is.
Each OS where an agent can start so adds ``internet_limits()`` to its platform module; the facade answers
:func:`no_such_start` for the others (LES-160).

Usage::

    limits = platform.internet_limits()        # None: no agent starts that way on this OS
    limits.without                             # (RunningAgent("claude-code", 4242),)
    limits.could_not_tell                      # True: some agent could not be checked, never "all limited"
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class RunningAgent:
    """One running agent: its catalogue id and its process id."""

    agent: str
    pid: int


@dataclass(frozen=True)
class InternetLimits:
    """The agents running *without* the limit they should have, as measured now, and whether any could not be checked."""

    without: tuple[RunningAgent, ...] = ()
    could_not_tell: bool = False


def no_such_start() -> Optional[InternetLimits]:
    """The answer of an OS where no agent starts without its limit this way: None."""
    return None


__all__ = ["InternetLimits", "RunningAgent", "no_such_start"]
