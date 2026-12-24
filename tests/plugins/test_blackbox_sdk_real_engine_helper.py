"""Blackbox's own app is served on a real port only by ONE helper, and only in a test marked ``integration``.

The rule (a person's machine never runs Blackbox's own app: such tests run on the test VM with ``-m integration``):

* ``_real_engine`` is the one helper that serves the app on a loopback port — as its own process
  (``real_engine``) or in the test's process for a suite that has to reach inside it (``ServedApp``, the
  conformance suite's real target). Both refuse, before they bind a port or start a process, in a test that is not
  marked ``integration``.
* No other Blackbox test file starts a server for the app itself (``uvicorn.Server`` / ``uvicorn.run``): the two
  conformance real-engine targets once disagreed on this (one marked, one in every default run, with its own port
  probe and environment handling). Review finding: TESTS MUST 3.

WHY the second part reads source: a server started by a default-run test can not be seen from another test without
running that test, and running it starts the very server the rule keeps off this machine; the helper's gate (the
first part, a behaviour test) holds only for code that goes through it, so what bypasses it is found where it is
written. Scope (LES-207): the Blackbox test files, ``tests/plugins/test_blackbox_*.py`` and
``tests/test_blackbox_*.py``; files outside it are Hermes' own.
"""

from __future__ import annotations

import re
import types
from pathlib import Path

import pytest

import _real_engine

REPO = Path(__file__).resolve().parents[2]
#: A server started for an app: uvicorn's two ways.
STARTS_A_SERVER = re.compile(r"\buvicorn\.(Server|run)\s*\(")
#: Blackbox test files that serve something other than the engine (never the app ``server.create_app()`` builds),
#: each with why it may.
SERVES_A_STAND_IN = {
    "test_blackbox_installer_dashboard_token.py": "a FastAPI app of its own holding two dashboard routes, for the "
                                                  "installer's real curl to call",
}
#: Blackbox test files that serve the dashboard app outside the helper and are not yet moved under it, each with
#: why it is listed; the list may only shrink.
NOT_YET_UNDER_THE_HELPER = {
    "test_blackbox_dashboard_browser.py": "the dashboard page's browser smoke test (skipped without Playwright); its "
                                          "move under the helper is its owner's",
}


def _unmarked():
    """A pytest ``request`` whose test carries no ``integration`` mark."""
    return types.SimpleNamespace(node=types.SimpleNamespace(get_closest_marker=lambda name: None))


def test_the_helper_refuses_a_test_not_marked_integration_before_it_starts_anything(tmp_path, monkeypatch, request):
    started = []
    monkeypatch.setattr(_real_engine.subprocess, "Popen", lambda *args, **kwargs: started.append(args))
    for asked in (request, _unmarked()):   # this very test is not marked: the real mark is read, and a stand-in's
        with pytest.raises(_real_engine.NotAnIntegrationTest):
            with _real_engine.real_engine(tmp_path, asked):
                pass
    assert started == []


def test_the_in_process_server_refuses_a_test_not_marked_integration_before_it_binds_a_port(monkeypatch, request):
    bound = []
    monkeypatch.setattr(_real_engine.uvicorn, "Server", lambda *args, **kwargs: bound.append(args))
    monkeypatch.setattr(_real_engine, "free_port", lambda: bound.append("port") or 0)
    with pytest.raises(_real_engine.NotAnIntegrationTest):
        _real_engine.ServedApp(object(), lambda app, port: None, request)
    assert bound == []


def test_no_blackbox_test_serves_the_app_outside_the_helper():
    files = sorted((REPO / "tests" / "plugins").glob("test_blackbox_*.py")) + sorted(
        (REPO / "tests").glob("test_blackbox_*.py"))
    assert files, "the scope is empty: the guard would prove nothing"
    serving = {path.name for path in files if STARTS_A_SERVER.search(path.read_text(encoding="utf-8"))}
    assert serving == set(SERVES_A_STAND_IN) | set(NOT_YET_UNDER_THE_HELPER), (
        "serve the engine through _real_engine (and mark the test integration), or list a stand-in app here with why")
    assert all(SERVES_A_STAND_IN.values()) and all(NOT_YET_UNDER_THE_HELPER.values())
