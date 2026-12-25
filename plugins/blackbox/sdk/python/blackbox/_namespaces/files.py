"""File Shield's namespace of a client (``bb.shields.files``): the files and folders protected from agents, its
refusals and real-time changes, and the OS sandbox as its part (``.sandbox``).

Usage::

    bb.shields.files.list().items                    # the protected files and folders
    bb.shields.files.add("~/.aws")                   # at once
    change = bb.shields.files.remove("~/.aws")       # stopping protection waits for the person
    bb.shields.files.sandbox.get()                   # the OS sandbox's state
"""

from __future__ import annotations

from .. import models
from ..namespaces import _Namespace, _op
from ..pages import Change, Page


class FileSandbox(_Namespace):
    """The OS sandbox agents run in: its state, and relaunching an editor app inside it."""

    def get(self) -> models.SandboxStatus:
        return self._get(_op("shields.files.sandbox"), models.SandboxStatus)

    def open(self, app: str) -> Change[models.SandboxOpened]:
        """Relaunch GUI editor *app* (``cursor`` | ``windsurf``) inside the sandbox."""
        return self._change(_op("shields.files.open"), {"app": app}, models.SandboxOpened)


class FileShield(_Namespace):
    """File Shield: the files and folders protected from agents, its refusals and its real-time changes.
    Every call is the owner's. Protecting is at once; stopping protection waits for the person (``Change.wait``). The
    sandbox is its part (``.sandbox``)."""

    def __init__(self, connection):
        super().__init__(connection)
        self.sandbox = FileSandbox(connection)

    def list(self) -> Page[models.ProtectedItem]:
        return self._list(_op("shields.files.protected"), models.ProtectedItem)

    def add(self, path: str) -> Change[Page[models.ProtectedItem]]:
        """Protect one more file or folder (from ``~/`` or ``/``); the change's value is the protected list."""
        return self._change(_op("shields.files.protect"), {"path": path}, models.ProtectedItem, many=True)

    def remove(self, path: str) -> Change[Page[models.ProtectedItem]]:
        """Stop protecting *path*: it turns protection down, so it waits for the person."""
        return self._change(_op("shields.files.unprotect"), {"path": path}, models.ProtectedItem,
                            many=True)

    def refusals(self, *, limit: int = 50) -> Page[models.FileRefusal]:
        return self._list(_op("shields.files.refusals"), models.FileRefusal, limit=limit)

    def changes(self, *, cursor: str = "") -> Page[models.FileChange]:
        """The real-time changes after *cursor*; read on from the page's ``next_cursor`` (also when it is empty)."""
        return self._list(_op("shields.files.changes"), models.FileChange, cursor=cursor or None)


__all__ = ["FileSandbox", "FileShield"]
