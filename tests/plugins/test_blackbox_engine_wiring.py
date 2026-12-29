"""``engine.Wiring``: the settings, the node's clients and the one node probe of one dashboard run (engine SDK I2).

Contracts: the settings are the kernel's reading of them; the graph client is THE client for the node they name; one
app's wiring is the one its Engine and its routes read; two apps keep apart (their probes do not share state).
"""

from __future__ import annotations

from plugins.blackbox import engine
from plugins.blackbox.kernel import config as config_mod
from plugins.blackbox.kernel.dkg_client import DkgClient


def test_the_settings_and_the_client_are_the_kernels():
    wiring = engine.Wiring()
    cfg = wiring.config()
    assert cfg == config_mod.load_blackbox_config()
    client = wiring.graph_client(cfg)
    assert isinstance(client, DkgClient) and client.url == DkgClient.for_config(cfg).url


def test_the_probe_answers_from_its_own_check_and_two_wirings_keep_apart():
    asked = []
    first = engine.Wiring()
    first.liveness._check = lambda cfg, timeout: asked.append("first") or True
    first.liveness.check_now(first.config())
    assert first.node_reachable() is True and asked == ["first"]
    second = engine.Wiring()
    assert second.liveness is not first.liveness


def test_the_dashboards_engine_holds_the_apps_wiring(tmp_path, monkeypatch):
    from fastapi import FastAPI
    from plugins.blackbox.dashboard import v1_routes
    app = FastAPI()
    app.state.wiring = engine.Wiring()
    v1_routes.register(app)
    assert app.state.engine.wiring is app.state.wiring


def test_a_bare_app_gets_one_wiring_every_route_package_shares():
    from fastapi import FastAPI
    app = FastAPI()
    first = engine.Wiring.of(app)
    assert engine.Wiring.of(app) is first and app.state.wiring is first
    built = FastAPI()
    built.state.wiring = engine.Wiring()
    assert engine.Wiring.of(built) is built.state.wiring


def test_settings_now_reads_the_given_reader_or_the_kernels():
    marker = object()
    assert engine.Wiring.settings_now(lambda: marker) is marker
    assert engine.Wiring.settings_now() == config_mod.load_blackbox_config()
