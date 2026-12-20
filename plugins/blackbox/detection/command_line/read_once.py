"""A reader that is asked again from inside itself, made to read each text once per judgement (Proxy).

A check that reads a command, finds the commands it hands on and reads each of those with itself, reads from the start
again at every level: a command that hands on a tree of commands (a wrapper chain in each piece) cost the size of the
tree. :func:`read_once` wraps such a reader: the outermost call opens one record of every text read and one budget,
and every call below it shares them.

Usage::

    def _tampers_read(text: str, left: list[int]) -> bool:   # spends left[0]; may call _text_tampers itself
        ...
    _text_tampers = read_once(_tampers_read, budget=200_000, name="blackbox_read_closely")
"""

from __future__ import annotations

import contextvars
from typing import Callable, Optional

#: One judgement's record: the answer for each text read, and what is left of its budget (a one-item list).
_Record = tuple[dict[str, bool], list[int]]


def read_once(read: Callable[[str, list[int]], bool], budget: int, name: str) -> Callable[[str], bool]:
    """*read* asked once per text in one judgement, all its calls sharing one *budget* (it spends ``left[0]``)."""
    current: contextvars.ContextVar[Optional[_Record]] = contextvars.ContextVar(name, default=None)

    def once(text: str) -> bool:
        record = current.get()
        if record is None:   # the outermost call: the record every call below it shares
            token = current.set(({}, [budget]))
            try:
                return once(text)
            finally:
                current.reset(token)
        answers, left = record
        if text not in answers:
            answers[text] = False   # while it is read: a text that hands on itself adds nothing
            answers[text] = read(text, left)
        return answers[text]

    return once


__all__ = ["read_once"]
