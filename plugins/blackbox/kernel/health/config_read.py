"""Health's word on a config.yaml that cannot be read (FIX-0586).

While the file cannot be read, Blackbox keeps the last good settings (``config_values.saved_entry``,
protective: Block stays Block). Nothing told the person, so an edit that broke the file looked
applied. :func:`alarms` turns the read error into one ACTION item, gone with the next good read.

Usage::

    alarms("while parsing a flow sequence … line 4, column 13")   # [("action", "config.yaml could not …", …)]
    alarms("")                                                    # []
"""

from __future__ import annotations

from .. import yaml_files


def alarms(problem: str) -> list[tuple[str, str, str]]:
    """``(class, message, what to do)`` for a config read error *problem*; [] when there is none."""
    if not problem:
        return []
    if problem == yaml_files.NO_LIBRARY:
        return [("action", f"{problem}: Blackbox keeps the last good settings", yaml_files.NO_LIBRARY_ADVICE)]
    return [("action", f"config.yaml could not be read ({problem}): Blackbox keeps the last good settings",
             "fix the file where the error points — your last change is not applied until it reads; "
             "or set the setting again in the dashboard")]
