"""The terminal's privacy grants an agent inherits, said once per agent (LOOP-007; DOM-007 N1.16 / N5.4 /
N8; the live round M2 on a SIP-on VM: synthetic input escapes ONLY when the terminal holds
Accessibility).

The agent attack: macOS judges privacy by the RESPONSIBLE process, so an agent started from a terminal
that holds Accessibility, Input Monitoring, Screen Recording or Full Disk Access holds them too: it can
post keystrokes into the person's other apps, read their keys, see their screen and open the folders macOS
guards. The settings that stop it are opt-in (the founder's rule: a protection that blocks normal work is
opt-in), so the person must KNOW: a warning only, nothing changes by default.

How: at each start, at most once an hour per agent, the macOS launcher asks macOS, outside the sandbox and
in the background, which of these the terminal holds (preflights only: nothing asks the person;
``platform/macos/launch/grants.py``) and writes one line to ``<sandbox>/terminal-grants/<agent>``:
``<terminal>\\t<grant> <grant>…``. Nothing is written while the agent is started on its own responsibility
(``terminal-permissions`` refused); with the window server refused (``screen`` blocked), only Full Disk
Access is. :func:`held` reads them back for File Shield's alerts: one per agent per set of grants.

Usage::

    held()            # (TerminalGrants(agent="codex", terminal="Terminal", grants=("accessibility",), ts=…), …)
    sentence(found)   # what the person is told
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass

from ....kernel.bounded_files import read_small_text
from . import layout

FOLDER = "terminal-grants"
#: Each grant the launcher reports: what it lets the agent do, and the settings that stop it.
SCREEN, TERMINAL = "“Using the screen”", "“Your terminal's privacy permissions”"
SCREEN_STOPS = (SCREEN, TERMINAL)
GRANTS = {
    "accessibility": ("Accessibility", "control your other apps (type and click into them, your terminal included)", SCREEN_STOPS),
    "input-monitoring": ("Input Monitoring", "read what you type in other apps", SCREEN_STOPS),
    "screen-recording": ("Screen Recording", "see your screen", SCREEN_STOPS),
    "full-disk-access": ("Full Disk Access", "open the folders macOS guards without asking you",
                         (TERMINAL,)),
}
#: The most records read, and the most bytes of one.
MAX_AGENTS = 64
MAX_RECORD_BYTES = 512
_AGENT = re.compile(r"[a-z0-9][a-z0-9-]{0,40}")


@dataclass(frozen=True)
class TerminalGrants:
    """What one agent's terminal held at its last check: *agent* id ("" for the shared profile),
    *terminal* (its app's name, as the launcher read it), *grants* (keys of :data:`GRANTS`), *ts* (when)."""

    agent: str
    terminal: str
    grants: tuple[str, ...]
    ts: float


def held(folder: str = "") -> tuple[TerminalGrants, ...]:
    """Every agent whose terminal holds at least one grant, newest first. A record that can not be read
    or names no known grant is skipped."""
    folder = folder or str(layout.home() / FOLDER)
    try:
        names = sorted(os.listdir(folder))[:MAX_AGENTS]
    except OSError:
        return ()
    found = []
    for name in names:
        path = os.path.join(folder, name)
        text = read_small_text(path, MAX_RECORD_BYTES) if _AGENT.fullmatch(name) else None
        terminal, _, words = (text or "").strip().partition("\t")
        grants = tuple(word for word in words.split() if word in GRANTS)
        if grants:
            found.append(TerminalGrants("" if name == "agents" else name, terminal.strip()[:60] or "your terminal", grants,
                                        os.path.getmtime(path)))
    return tuple(sorted(found, key=lambda each: -each.ts))


def sentence(found: TerminalGrants, agent_name: str) -> str:
    """``Codex inherits Accessibility from Terminal: it can control your other apps (…). To stop it, block …``"""
    names = " and ".join(GRANTS[each][0] for each in found.grants)
    can = "; ".join(GRANTS[each][1] for each in found.grants)
    stops = " or ".join(dict.fromkeys(setting for each in found.grants for setting in GRANTS[each][2]))   # each setting once
    return (f"{agent_name} inherits {names} from {found.terminal}: it can {can}. To stop it, block {stops} for it in "
            "Blackbox's sandbox permissions.")


__all__ = ["FOLDER", "GRANTS", "TerminalGrants", "held", "sentence"]
