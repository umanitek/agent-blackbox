"""What one walk over a command's script runs has judged already (``detection.script_files.judge_runs``).

A command can run the same script again and again, or many long ones, and each run is judged by the script's whole
text. The same run is judged once, and the texts of one walk are bounded together.

Usage::

    judged = Judged()
    judged.first_time(run, len(run.text), depth=2)   # -> True: judge it
    judged.first_time(run, len(run.text), depth=1)   # -> False: judged already, and deeper
"""

from __future__ import annotations

from typing import Hashable

#: The most script text one command's runs are judged by, every run and every depth together (four of the longest).
MAX_JUDGED_CHARS = 4 * 256 * 1024


class Judged:
    """The runs one walk has judged, and how much text that was."""

    def __init__(self) -> None:
        self._deepest: dict[Hashable, int] = {}
        self._read = 0

    def first_time(self, run: Hashable, characters: int, depth: int) -> bool:
        """False when *run* was judged with at least *depth* scripts to go. Raises ValueError past the bound: the
        call is refused as one that was not read in full."""
        if self._deepest.get(run, 0) >= depth:
            return False
        self._deepest[run] = depth
        self._read += characters
        if self._read > MAX_JUDGED_CHARS:
            raise ValueError("the scripts this command runs are too long to judge")
        return True


__all__ = ["MAX_JUDGED_CHARS", "Judged"]
