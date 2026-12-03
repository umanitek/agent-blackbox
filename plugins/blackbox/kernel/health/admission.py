"""The normal wait for admission right after opting in to community sharing (FIX-0600).

A node that has just turned sharing on is not admitted for a few minutes while the graph owner's
approval reaches it. Health said so at once as a red action item, although its own advice was to
act only if it lasted about 30 minutes. Within :data:`ADMISSION_WAIT_S` of the opt-in it is now a
note; past it, or when the opt-in time is not known, ``kernel.health`` keeps the alarm.

Usage::

    if sharing_enabled and admission.just_opted_in(age_s):
        note = (admission.WAITING_MESSAGE, admission.WAITING_TODO)   # kernel.health shows it as INFO
"""

from __future__ import annotations

from typing import Optional

#: How long a node that has just opted in normally waits for the graph owner's admission to reach it.
ADMISSION_WAIT_S = 30 * 60


def just_opted_in(sharing_age_s: Optional[float]) -> bool:
    """Whether sharing was turned on less than :data:`ADMISSION_WAIT_S` ago (False when not known:
    an unknown opt-in time keeps the alarm, the protective reading)."""
    return sharing_age_s is not None and 0 <= sharing_age_s < ADMISSION_WAIT_S


#: The note shown during that wait. Its words are not "not admitted", so the dashboard's one-time
#: pop-up for a missing admission stays quiet until the wait is over.
WAITING_MESSAGE = "waiting for the community graph to admit this node (sharing was just turned on)"
WAITING_TODO = ("nothing to do — admission usually takes a few minutes; reports wait and are sent once it arrives. "
                "Community warnings from other members are already read and flagged")
WAITING_KEY = "admission-waiting"


__all__ = ["ADMISSION_WAIT_S", "WAITING_KEY", "WAITING_MESSAGE", "WAITING_TODO", "just_opted_in"]
