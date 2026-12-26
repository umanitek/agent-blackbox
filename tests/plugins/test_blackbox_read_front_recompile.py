"""After the read front was away, the rules are compiled again and a listed package's lookup answers (BB-249).

A generation compiled while the front could not be used keeps "no store to ask": measured on macOS (2026-12-25), lookups
stayed "could not tell" after the front was back, until the rules were compiled again. ``blackbox read-front
recompile`` does that at the end of an installer's rollback, and the ordinary refresh now comes back soon by itself.

The front and its node proof are the real ones, over HTTP; the store behind it answers with a real SPARQL engine.
"""

from __future__ import annotations

import http.server
import threading
import urllib.parse
from types import SimpleNamespace

import pytest

from plugins.blackbox import ruleset
from plugins.blackbox.kernel import store
from plugins.blackbox.kernel.store import identity
from plugins.blackbox.ruleset import live, refresh_cycle
from plugins.blackbox.sync import read_front
from plugins.blackbox.sync.read_front import command, recompile
from tests.plugins.test_blackbox_live_lookup import CG, GRAPHS, PART_A, PART_B
from tests.plugins.test_blackbox_live_lookup_store_tamper import WATCHED, _quiet_and_fresh, _RealStore  # _quiet_and_fresh: autouse

pytest.importorskip("rdflib")


class _SparqlHandler(http.server.BaseHTTPRequestHandler):
    """The node's store: every query is answered by rdflib over the graphs of the live-lookup tests."""

    def do_POST(self) -> None:
        asked = urllib.parse.parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())["query"][0]
        with self.server.engine_lock:
            answer = self.server.engine.dataset.query(asked).serialize(format="json")
        self.send_response(200)
        self.send_header("Content-Type", "application/sparql-results+json")
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    def log_message(self, *args) -> None:
        pass


@pytest.fixture
def machine(monkeypatch, tmp_path):
    """A node with a store and a read front in service that is NOT running, and the refresh reduced to its scope:
    the verified rows are compiled elsewhere; which store the generation asks is what is tested here."""
    monkeypatch.setenv("BLACKBOX_DKG_HOME", str(tmp_path / "dkg"))
    (tmp_path / "dkg").mkdir()
    (tmp_path / "dkg" / identity.TOKEN_FILE).write_text("node-token-for-the-test\n", encoding="utf-8")
    backing = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SparqlHandler)
    backing.engine, backing.engine_lock, backing.daemon_threads = _RealStore(GRAPHS), threading.Lock(), True
    threading.Thread(target=backing.serve_forever, daemon=True).start()
    store_url = f"http://127.0.0.1:{backing.server_address[1]}/query"
    front = read_front.ReadFront(0, upstream=lambda: store_url, prove=lambda nonce: store.node_proof(tmp_path / "dkg", nonce))
    front.start()
    port = front.port
    front.stop()
    read_front.enable(port)

    node = SimpleNamespace(status=lambda timeout=None: {"storeUrl": store_url}, subscribe_context_graph=lambda graph, **_: {})
    cfg = SimpleNamespace(context_graph_id=CG, dkg_home=str(tmp_path / "dkg"), sync_interval=3600)
    monkeypatch.setattr(recompile, "load_blackbox_config", lambda: cfg)
    monkeypatch.setattr(recompile, "reads_graph_directly", lambda _cfg: False)
    monkeypatch.setattr(recompile.DkgClient, "for_config", classmethod(lambda _cls, _cfg: node))
    state = SimpleNamespace(rules=None, port=port, store_url=store_url, tmp=tmp_path, cfg=cfg, front=None)

    def refresh(_cfg, client, *, force_query=False):
        previous = state.rules.verified_scope if state.rules else None
        scope = live.refresh_scope(client, CG, previous=previous, confirmed=[PART_A, PART_B], suppressed=set(), revoked=set())
        state.rules = ruleset.Ruleset(context_graph_id=CG, verified_scope=scope)
        return state.rules
    monkeypatch.setattr(ruleset, "refresh", refresh)

    def start_front() -> None:
        state.front = read_front.ReadFront(port, upstream=lambda: store_url,
                                           prove=lambda nonce: store.node_proof(tmp_path / "dkg", nonce))
        state.front.start()
    state.start_front, state.refresh = start_front, lambda: refresh(cfg, node)
    yield state
    if state.front:
        state.front.stop()
    backing.shutdown()
    backing.server_close()


def _recompile(wait: str = "0") -> int:
    import argparse
    parser = argparse.ArgumentParser()
    command.add_read_front_parser(parser.add_subparsers())
    args = parser.parse_args(["read-front", "recompile", "--wait", wait])   # as the installer's rollback calls it
    return args.func(args)


def test_a_listed_package_is_found_again_after_the_front_came_back(machine, monkeypatch):
    machine.start_front()
    machine.refresh()
    machine.refresh()   # two equal readings: the assets are believed
    assert machine.rules.dependency_rules([WATCHED]).outcome == live.HIT
    machine.front.stop()
    machine.refresh()   # compiled while the front was away
    machine.start_front()
    assert machine.rules.dependency_rules([WATCHED]).outcome == live.COULD_NOT_TELL, "the front alone is not enough"

    # Lookups still pause after the outage (ten seconds on a real machine): the command waits that out.
    monkeypatch.setattr(live.lookup, "RETRY_AFTER_SECONDS", 2.0)
    assert _recompile() == 0

    assert machine.rules.dependency_rules([WATCHED]).outcome == live.HIT


def test_a_front_that_is_still_away_is_said_and_the_rules_are_left_alone(machine, capsys):
    assert _recompile() == 1
    assert "read front" in capsys.readouterr().err and machine.rules is None


def test_rules_that_can_not_be_compiled_are_said_never_ok(machine, monkeypatch, capsys):
    machine.start_front()

    def refused(*_args, **_kwargs):
        raise ruleset.RulesetRefreshUnavailable("the verified graph could not be read")
    monkeypatch.setattr(ruleset, "refresh", refused)
    assert _recompile() == 1
    assert "could not be read" in capsys.readouterr().err


def test_a_generation_compiled_while_the_front_was_away_is_refreshed_soon_not_after_an_hour(machine, monkeypatch):
    monkeypatch.setattr(refresh_cycle.time, "time", lambda: 1_000_000.0)
    monkeypatch.setattr(refresh_cycle.partitions, "catching_up", lambda _graph: False)
    machine.refresh()
    assert machine.rules.verified_scope.store_url == ""
    refresh_cycle._schedule_next_refresh(machine.rules, machine.cfg, False)
    assert machine.rules.refresh_due_at == 1_000_000.0 + refresh_cycle._CATCHING_UP_RETRY_S

    machine.start_front()
    machine.refresh()
    refresh_cycle._schedule_next_refresh(machine.rules, machine.cfg, False)
    assert machine.rules.refresh_due_at == 0.0


def test_status_says_live_only_while_the_store_answers(machine):
    from plugins.blackbox import cli
    machine.start_front()
    machine.refresh()
    assert cli._verified_lookups_text(machine.rules).startswith("live against ")
    machine.front.stop()
    live.network_lists._reachable["url"] = None   # its short memory of the last answer
    said = cli._verified_lookups_text(machine.rules)
    assert said.startswith("NOT answering now") and "not being checked" in said
