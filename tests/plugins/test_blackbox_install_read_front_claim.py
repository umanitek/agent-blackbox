"""The installer's read-front line claims only what this machine enforces (BB-LINUX-072).

Live (LOOP-005 cycle 2, Ubuntu 24.04, linux/read-front-service 192368f6ab installed alone): the installer
said "store read front registered and in service ... — agents can no longer reach the node's store",
yet a sandboxed agent connect()ed to the store port and its SPARQL UPDATE was stored. Closing the
store ports to agents is the helper's rule (linux/store-ports, FIX-0852), not the front's: the front
being in service is what lets that rule switch on (DEC-163), not the refusal itself.

Contract: when the front is proven and put in service on a machine where nothing refuses the store
ports to agents (here: no helper, no sandbox launcher), the installer still says the front is in
service, and does not tell the person that agents can no longer reach the store.

Uses the read-front installer harness (systemctl and uname stubbed, a local server as the front).
"""

from __future__ import annotations

from tests.plugins.test_blackbox_install_read_front_linux import _node, _proven, setup  # setup: the pytest fixture
from tests.plugins.test_blackbox_install_read_front_macos import _free_port

CLAIM = "agents can no longer reach the node's store"


def test_a_front_in_service_without_the_store_rule_does_not_claim_agents_are_kept_out(setup):   # health: allow F811 -- pytest passes the imported fixture by this name
    _node(setup, "user")
    result = _proven(setup, _free_port())
    out = result.stdout + result.stderr
    assert "OK store read front registered and in service" in out, out          # control: the front step succeeded
    assert CLAIM not in out, out
