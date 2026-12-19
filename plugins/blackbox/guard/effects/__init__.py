"""What a tool call CHANGED, checked after it ran: effects no text check can see before it (a script's write).

* :mod:`.git_config` — a repository's ``.git/config`` gaining a key that runs code at the person's next git
  (DEC-218): taken back unless the person allowed it.

Usage (the guard's entry points; each never raises)::

    effects.before(folder)                        # before EVERY call: the snapshot again (a change then is reported, never undone)
    effects.outside_change(path)                  # the root helper's "settings file changed" event: reported, never undone
    findings = effects.after(folder, permissions)   # after a call, and at a session's end
"""

from __future__ import annotations

from .git_config import STATE_FILE, WATCH, after, before, outside_change, report_after

#: The names the guard's entry gives them (``guard.git_config_before``, ``guard.git_config_outside_change``): the
#: composer hands the second to Network Shield, which judges the root helper's git-config events with it.
git_config_before, git_config_outside_change = before, outside_change

__all__ = ["STATE_FILE", "WATCH", "after", "before", "git_config_before", "git_config_outside_change", "outside_change", "report_after"]
