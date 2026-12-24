"""Every gate that asks "is this an agent's process?" reads the ONE rule on ``agent_hooks.Asker``: ``placed`` and
``acting_agent`` — the agent among the parents, the macOS responsible process's agent, the Linux sandbox scope
(the security review's HIGH on the owner key, and its follow-up: pairing and Set up kept their own narrower copies).

Contracts, for an asker tied to an agent ONLY by the responsible process (an agent's app launched it, the chain
detached), and for one tied only by its sandbox scope:
* it may not pair a browser, nor read the page's conversation text (``may_pair``);
* Hermes Desktop's routes refuse it (``plugin_api._refuse_agent_callers``), the Set up click included;
* setup's root step refuses it (``setup.elevate``).
A placed, browser-signed process no agent is tied to still may pair.
"""

from __future__ import annotations

import importlib.util
import sys
import types
from pathlib import Path

import pytest

from plugins.blackbox.agent_hooks import Asker

BROWSER = dict(pid=812, program="/Applications/Safari.app/Contents/MacOS/Safari", signer="Safari", agent="", read=True)
TIED = {"responsible": dict(BROWSER, responsible_agent="claude-code"), "scope": dict(BROWSER, scope="claude-code.scope")}


@pytest.mark.parametrize("tie", sorted(TIED))
def test_an_agent_tied_process_may_not_pair_and_says_why(tie):
    asker = Asker(**TIED[tie])
    assert asker.acting_agent and not asker.may_pair
    assert asker.why_not and "agent" in asker.why_not


def test_a_browser_no_agent_is_tied_to_still_pairs():
    asker = Asker(**BROWSER)
    assert asker.may_pair and asker.why_not == ""


def _plugin_routes(monkeypatch, asker):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from plugins import blackbox
    name = "hermes_dashboard_plugin_blackbox_one_rule"
    spec = importlib.util.spec_from_file_location(name, Path(blackbox.__file__).resolve().parent / "dashboard" / "plugin_api.py")
    api = importlib.util.module_from_spec(spec)
    sys.modules[name] = api
    spec.loader.exec_module(api)
    started: list = []
    monkeypatch.setattr(api, "_desktop_module", lambda: types.SimpleNamespace(start_setup=lambda protect: started.append(protect) or {"started": True}))
    monkeypatch.setattr(api, "_asker_of", lambda _request: asker, raising=False)
    app = FastAPI()
    app.include_router(api.router, prefix="/api/plugins/blackbox")
    return TestClient(app, base_url="http://127.0.0.1:9119"), started


@pytest.mark.parametrize("tie", sorted(TIED))
def test_hermes_desktops_routes_and_the_set_up_click_refuse_it(monkeypatch, tie):
    client, started = _plugin_routes(monkeypatch, Asker(**dict(TIED[tie], signer="")))
    assert client.post("/api/plugins/blackbox/setup", json={}).status_code == 403 and started == []


@pytest.mark.parametrize("tie", sorted(TIED))
def test_setups_root_step_refuses_it(tie):
    from plugins.blackbox.setup import elevate
    assert elevate._parents_refusal(lambda: Asker(**dict(TIED[tie], signer=""))) != ""
