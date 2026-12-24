"""Which keys of an activity row carry the person's conversation, and the two helpers that read rows by them: a copy
with them emptied (:func:`without`) and how many rows hold one (:func:`holding`). Moved out of ``audit/activity.py`` by
the size alarm; use them through the ``audit`` entry (``audit.CONVERSATION_KEYS``, ``audit.without``).

Usage::

    shown = audit.without(rows, audit.CONVERSATION_KEYS | audit.QUOTING_KEYS)   # the rows, the conversation emptied
    kept = audit.holding(rows, audit.CONVERSATION_KEYS)                          # how many rows would show some
"""

from __future__ import annotations

from typing import Any


#: What carries the person's conversation in the activity rows (BB-134): a finding's ``context`` (the turn that asked,
#: the tool's input and its result) and every tool call's own input (``args``) and output (``result``) — DEC-290 counts
#: both as conversation (review CI1) — and, in the Local graph's tree, what can quote it: a threat's ``evidence`` and a
#: tool call's ``action`` (its command). The conversation-text switch decides who sees them (``engine.conversation``).
CONVERSATION_KEYS = frozenset({"context", "args", "result"})
QUOTING_KEYS = frozenset({"evidence", "action"})

#: The sequences of rows both helpers walk. WHY tuples too (the review): a row the walk skips is neither counted nor
#: emptied, so an answer holding its rows as a tuple would pass the conversation gate whole.
ROW_SEQUENCES = (list, tuple)


def without(value: Any, keys: frozenset[str]) -> Any:
    """A copy of *value* with each of *keys* emptied at any depth, its shape kept ("" for a text, {} otherwise; a tuple
    of rows stays a tuple). A copy: the rows are one cached structure every reader shares (``log_store.cached``)."""
    if isinstance(value, dict):
        return {key: ("" if isinstance(item, str) else {}) if key in keys else without(item, keys)
                for key, item in value.items()}
    if isinstance(value, ROW_SEQUENCES):
        rows = [without(item, keys) for item in value]
        return tuple(rows) if isinstance(value, tuple) else rows
    return value


def holding(value: Any, keys: frozenset[str]) -> int:
    """How many rows at any depth of *value* hold one of *keys* with something in it (what a read would show)."""
    if isinstance(value, dict):
        return int(any(value.get(key) for key in keys)) + sum(holding(item, keys) for item in value.values())
    if isinstance(value, ROW_SEQUENCES):
        return sum(holding(item, keys) for item in value)
    return 0


__all__ = ["CONVERSATION_KEYS", "QUOTING_KEYS", "holding", "without"]
