"""Puts Blackbox's lost entry back in Hermes's settings BEFORE Hermes is asked for ``hermes blackbox …`` (BB-379).

WHY a program of its own: Hermes knows the ``blackbox`` command only while its settings name the plugin. With the entry
gone the dashboard, whose watch (:mod:`.`) puts entries back, could not start at all, and neither could ``blackbox
status``. So the dashboard's service and the ``blackbox`` command (both written by the installer) run this file first,
with Hermes's own Python and without Hermes::

    <Hermes's environment>/bin/python -P <plugin>/attach/entry_watch/before_start.py

It looks at the Hermes homes only; OpenClaw's entry is not needed to start, and the dashboard's first round looks at it.
What it put back waits in the watch's record, which the dashboard says as HIGH, and is printed on stderr (stdout belongs
to the command that follows). It always ends with status 0 within :data:`WITHIN_SECONDS`: it never stops the start.
"""

from __future__ import annotations

import importlib
import sys
import threading
import types
from pathlib import Path
from typing import Callable

#: The longest the start waits for the check. WHY this much: a loaded machine's first import takes seconds; systemd
#: gives a start 90 s; another process may hold the attach lock for good.
WITHIN_SECONDS = 15.0
#: The stand-in parent the plugin is loaded under: its ``__init__``, which registers with Hermes, is not run.
_PARENT = "blackbox_before_start"


def check() -> None:
    """One look at every Hermes home, then the homes kept for the ``blackbox`` command alone."""
    package = types.ModuleType(_PARENT)
    package.__path__ = [str(Path(__file__).resolve().parents[2])]
    sys.modules[_PARENT] = package
    homes = importlib.import_module(_PARENT + ".attach.hermes_homes")
    watch = importlib.import_module(_PARENT + ".attach.entry_watch").WATCH
    found = homes.discover_hermes_homes()
    for row in watch.look([("hermes", home) for home in found]):
        done = "Blackbox put it back" if row.get("ok") else f"it could not be put back ({row.get('error') or 'unknown'})"
        print(f"blackbox: Blackbox's entry was gone from Hermes's settings; {done}. "
              "Restart every Hermes session started since then: it runs without Blackbox.", file=sys.stderr)
    for home in found:
        homes.keep_command(home)


def run(work: Callable[[], object] = check, within: float = WITHIN_SECONDS) -> int:
    """Run *work* for at most *within* seconds; 0 whatever came of it, with trouble said on stderr."""
    def guarded() -> None:
        try:
            work()
        except Exception as exc:  # health: allow BLE001 -- the start goes on whatever happened here
            print(f"blackbox: could not check Blackbox's entry in Hermes's settings, so a missing one was NOT put back: {exc}", file=sys.stderr)
    # A daemon thread: one stuck on a lock is left behind when this process ends, never waited for.
    worker = threading.Thread(target=guarded, name="blackbox-before-start", daemon=True)
    worker.start()
    worker.join(within)
    if worker.is_alive():
        print("blackbox: checking Blackbox's entry in Hermes's settings took too long; a missing one was NOT put back.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(run())
