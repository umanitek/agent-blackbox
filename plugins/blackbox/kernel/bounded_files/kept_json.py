"""A small JSON object on disk that still holds in this process when the disk refuses it.

WHY (BB-336): a watch that notes "this was said" in a file says the same finding again on every look, every few seconds,
while the file can not be written (a full disk, a folder's mode). What could not be saved is kept in memory until a save works.

Usage::

    BASELINE = KeptJson(baseline_path, "the agent hooks baseline")   # the path is asked each time
    data = BASELINE.read()        # {} when nothing is saved
    BASELINE.save(data)           # True on disk; False: warned, kept in memory
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Mapping

from .json_files import read_json_object, write_json_object


class KeptJson:
    """The object in the file *path* answers, *what* it is in the log."""

    def __init__(self, path: Callable[[], Path], what: str) -> None:
        self._path, self._what = path, what
        self._unsaved: dict[Path, dict[str, Any]] = {}

    def read(self) -> dict[str, Any]:
        path = self._path()
        return dict(self._unsaved[path]) if path in self._unsaved else read_json_object(path) or {}

    def save(self, data: Mapping[str, Any]) -> bool:
        path = self._path()
        saved = write_json_object(path, data, what=self._what)
        if saved:
            self._unsaved.pop(path, None)
        else:
            self._unsaved[path] = dict(data)
        return saved


__all__ = ["KeptJson"]
