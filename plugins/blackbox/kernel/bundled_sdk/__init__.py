"""The engine SDK's Python client that ships inside the plugin (``sdk/python/blackbox``), for Blackbox's own programs
(DEC-283: they reach the engine through the SDK, never a side door — the CLI first, I4).

Usage::

    sdk = bundled_sdk.client()
    bb = bundled_sdk.connect()         # this install's engine; never raises when no engine answers: bb.running is False
    if bb.running and bb.scope == "owner": bb.approvals.waiting()   # owner calls need the key: scope says so

WHY loaded under a private name (:data:`PACKAGE`) and never by putting its folder on ``sys.path``: a person may have
another ``blackbox`` package installed (an older SDK, or something else by that name); the plugin must use the client
it shipped with and must not change what ``import blackbox`` means in their programs. The client imports only the
standard library and itself (relative imports), so it loads alone. Not a plugin package: the kernel imports nothing of
the plugin, and this is the separate SDK distribution the install carries.
"""

from __future__ import annotations

import importlib.util
import sys
import threading
from pathlib import Path
from types import ModuleType
from typing import Any

PACKAGE = "blackbox_sdk_bundled"
#: Where the client lives in the plugin folder (``attach`` copies it with the rest).
ROOT = Path(__file__).resolve().parents[2] / "sdk" / "python" / "blackbox"
_lock = threading.Lock()


def client() -> ModuleType:
    """The bundled client package (loaded once per process)."""
    with _lock:
        loaded = sys.modules.get(PACKAGE)
        if loaded is not None:
            return loaded
        spec = importlib.util.spec_from_file_location(PACKAGE, ROOT / "__init__.py", submodule_search_locations=[str(ROOT)])
        if spec is None or spec.loader is None:
            raise ImportError(f"the bundled engine SDK is missing from {ROOT}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[PACKAGE] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(PACKAGE, None)
            raise
        return module


def connect() -> Any:
    """The bundled client connected to THIS install's engine: ``connect(home=constants.blackbox_home())``.

    WHY the home is given, never found by asking the port: the plugin keeps one engine for every Hermes profile in
    the main Hermes home (``constants.blackbox_home``), and its record names the port it took. Asking the default
    port would find another program there, or nothing while the engine runs on another port. Returns what the
    client's ``connect`` returns (a client, whose ``running`` says whether the engine answered)."""
    from .. import constants   # imported when used: client() loads the SDK without reading any Hermes setting

    return client().connect(home=constants.blackbox_home())


__all__ = ["PACKAGE", "ROOT", "client", "connect"]
