"""The engine SDK's Python client that ships inside the plugin (``sdk/python/blackbox``), for Blackbox's own programs
(DEC-283: they reach the engine through the SDK, never a side door — the CLI first, I4).

Usage::

    sdk = bundled_sdk.client()
    try:
        bb = bundled_sdk.connect()     # this install's engine; never raises when no engine answers: bb.running is False
    except sdk.errors.BlackboxError as unusable:   # a program answers on its port, and it is not an engine to use
        print(bundled_sdk.why_unusable(unusable))
    if bb.running and bb.scope == "owner": bb.approvals.list()   # owner calls need the key: scope says so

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
    client's ``connect`` returns (a client, whose ``running`` says whether the engine answered); raises what it raises
    for a program that answers on the port and can not be used (:func:`why_unusable` words it)."""
    from .. import constants   # imported when used: client() loads the SDK without reading any Hermes setting

    sdk = client()
    bb = sdk.connect(home=constants.blackbox_home())
    if not bb.running and bb.why_not_running == sdk.errors.NOT_CONNECTED_WHY[sdk.errors.OtherProgram]:
        # WHY raised here: to a guarded agent the engine is just not there, but the person must hear that their
        # dashboard's port is another program's (BB-201).
        raise sdk.errors.EngineIdentityUnproven("another program answers on the dashboard's port")
    return bb


def why_unusable(error: Any) -> str:
    """Why the program that answers on the engine's port is not used, in words for the person: *error* is the
    ``BlackboxError`` :func:`connect` raised. An older engine, else a program that is not trusted (BB-201).

    WHY every other error is one answer: a stranger's error depends on what it happens to answer (no proof, a web
    page, a 404), and what the person must do is the same. WHY never ``error.message``, for an older engine either:
    without the owner key nothing is proven, so those words (and the version in them) may be the stranger's own —
    escape codes, or advice to run something."""
    if isinstance(error, client().errors.EngineTooOld):
        return "running, but older than this command; restart it after an upgrade"
    return ("NOT trusted — a program on the dashboard's port did not prove it is Blackbox. Stop that program, then run "
            "`blackbox dashboard`; until then do not open the dashboard's address")


__all__ = ["PACKAGE", "ROOT", "client", "connect", "why_unusable"]
