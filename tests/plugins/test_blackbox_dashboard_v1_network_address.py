"""``shields.network.address``: what this machine knows of an address, on v1, as the old ``address?ip=`` read says it.

The contract review of the engine SDK: the companion app's connection view asked the old Network Shield read
``address?ip=`` (the name DNS Shield saw an address looked up as), the one read it still had outside v1. Decided: a v1
operation, the owner's, with the same answer shape.

Contracts (the real v1 app and Network Shield's real ``address`` read, its DNS record filled as DNS Shield fills it):
* ``GET /api/v1/shields/network-shield/address?ip=…`` answers ``{ip, domain, seen_at, source, country, network}``: the
  name and when, ``source`` "dns-shield"; "" and None for an address no lookup named; country and network "unknown"
  (no source, and no outside lookups);
* something that is not an IP address is a 400 naming ``ip``; an agent is refused (the addresses are the person's);
* both clients read it as ``bb.shields.network.address(ip)``.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

import pytest
from _blackbox_loader import load_blackbox
from _node_check import node
from _v1_app import as_agent, as_plain_program
from _v1_network import network_v1

BASE = "/api/v1/shields/network-shield/address"
SDK = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "sdk"
SEEN, NAME = "93.184.216.34", "example.com"


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    app = network_v1(tmp_path, monkeypatch)
    api = load_blackbox("shields.network.api")
    monkeypatch.setattr(api, "require_on", lambda: None)   # Network Shield on (its own refusal is its own test)
    load_blackbox("shields.network.monitor.resolved").record([(SEEN, NAME, time.time())])
    return app


def _get(v1, query: str):
    as_plain_program(v1)
    return v1.client.get(f"{BASE}?{query}", headers={"X-Blackbox-Token": v1.bearer})


def test_an_address_dns_shield_saw_answers_its_name_and_when(v1):
    answer = _get(v1, f"ip={SEEN}")
    assert answer.status_code == 200, answer.text
    body = answer.json()
    assert {key: body[key] for key in ("ip", "domain", "source", "country", "network")} == {
        "ip": SEEN, "domain": NAME, "source": "dns-shield", "country": "unknown", "network": "unknown"}
    assert isinstance(body["seen_at"], float)


def test_an_address_no_lookup_named_answers_nothing_known(v1):
    body = _get(v1, "ip=198.51.100.7").json()
    assert (body["ip"], body["domain"], body["seen_at"], body["source"]) == ("198.51.100.7", "", None, "")


def test_something_that_is_not_an_address_is_refused_naming_ip_and_an_agent_is_refused(v1):
    refused = _get(v1, "ip=not-an-address")
    assert refused.status_code == 400 and refused.json()["error"]["param"] == "ip"
    assert _get(v1, "").status_code == 400
    as_agent(v1)
    assert v1.client.get(f"{BASE}?ip={SEEN}").status_code == 403


def test_both_clients_read_it_as_shields_network_address():
    if str(SDK / "python") not in sys.path:
        sys.path.insert(0, str(SDK / "python"))
    from blackbox import models
    from blackbox.testing import FakeEngine
    with FakeEngine() as engine:   # the test engine answers the contract's example record
        assert isinstance(engine.connect().shields.network.address(SEEN), models.AddressInfo)
    testing = json.dumps((SDK / "typescript" / "dist" / "testing.js").as_uri())
    script = (f"const {{ FakeEngine }} = await import({testing}); const engine = await FakeEngine.start(); "
              f"try {{ const bb = await engine.connect(); const found = await bb.shields.network.address("
              f"{json.dumps(SEEN)}); console.log(JSON.stringify(typeof found.country === 'string' && 'seen_at' in found)); }} "
              f"finally {{ await engine.close(); }}")
    done = subprocess.run([node(), "--input-type=module", "-e", script], capture_output=True, text=True, timeout=90,
                          check=False)
    assert done.returncode == 0 and json.loads(done.stdout.strip().splitlines()[-1]), done.stderr
