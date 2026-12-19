"""The Linux sandbox closes the node's store ports to every agent (BB-039, DEC-140; DEC-161: the
store's SERVICE feature can not be switched off, so its port's reach is the boundary).

Contracts:
* once the read front is in service, every rendered policy's network rules name the store's ports
  (from ``kernel.store.store_endpoints``, the one definition), whatever the person's local-ports
  permission says — and the watch plan carries them to the root helper;
* while no front is in service they name none: on Linux the hooks run inside the agent's own scope
  and still ask the store directly (DEC-141), so closing it then would blind every lookup.

The helper's side (refused before any other rule, for every scope, on a real kernel) is
``agent_guard.rs``'s tests (Linux CI).
"""

from __future__ import annotations

import json
from pathlib import Path

from plugins.blackbox.kernel import store
from plugins.blackbox.shields.files.sandbox import profiles
from plugins.blackbox.shields.files.sandbox.permissions import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.linux import network, profile

IN_SERVICE = store.StoreEndpoints(store_ports=(7879, 7879), front_port=7980)
NOT_YET = store.StoreEndpoints(store_ports=(7879,), front_port=None)


def _rendered(allowances: Allowances, tmp_path) -> str:
    places = build([], [], [str(tmp_path / "own")], str(tmp_path / "canary"), is_folder=lambda _path: True)
    text = profile.render(places, allowances=allowances, home=str(tmp_path), runtime="/run/user/1000")
    return profile.render(places, f"sha256:{profiles.digest(text)}", allowances, home=str(tmp_path), runtime="/run/user/1000")


def test_every_policy_closes_the_store_ports_once_the_front_is_in_service(tmp_path):
    for allowances in (Allowances(), Allowances(refused=frozenset({"local-ports"}), ports=(7879, 5432))):
        rules = network.network_rules(_rendered(allowances, tmp_path), IN_SERVICE)
        assert rules is not None and rules.store_ports == (7879,), allowances
        assert rules.plan()["store_ports"] == [7879]


def test_no_store_port_is_closed_while_the_front_is_not_in_service(tmp_path):
    rules = network.network_rules(_rendered(Allowances(), tmp_path), NOT_YET)
    assert rules is not None and rules.store_ports == () and rules.plan()["store_ports"] == []
    assert network.store_ports_closed(store.StoreEndpoints(store_ports=(), front_port=7980)) == ()


def test_the_store_ports_come_from_the_kernels_one_definition(monkeypatch):
    monkeypatch.setattr(store, "store_endpoints", lambda: store.StoreEndpoints(store_ports=(9999,), front_port=7980))
    assert network.store_ports_closed() == (9999,)


def test_the_watch_plan_carries_the_store_ports_to_the_helper(tmp_path, monkeypatch):
    folder = tmp_path / "profiles"
    folder.mkdir()
    (folder / "claude-code.policy").write_text(_rendered(Allowances(), tmp_path), encoding="utf-8")
    monkeypatch.setattr(profiles, "profiles_dir", lambda: folder)
    monkeypatch.setattr(profiles, "profile_path", lambda: tmp_path / "agents.policy")
    monkeypatch.setattr(profiles.platform, "PROFILE_SUFFIX", ".policy")
    monkeypatch.setattr(profiles.platform, "network_rules", lambda text: network.network_rules(text, IN_SERVICE))
    [rule] = profiles.network_rules()
    assert rule["store_ports"] == [7879]


#: The plan the helper's Rust test reads (agent_guard.rs, include_str!): the two layers meet on it.
PLAN_FIXTURE = Path(__file__).resolve().parents[2] / "plugins/blackbox/helper/src/platform/linux/fixtures/store_ports_plan.json"
POLICY = "# blackbox-sandbox policy 1\n# generated sha256:0123456789abcdef\nlocal-ports block\nallow-port 7879\nallow-port 9999\n"


def test_both_layers_refuse_every_store_port_from_the_one_definition():
    """LES-137 drift guard (BB-040 Linux): the plugin's plan for a policy that even LISTS the
    store ports as allowed is exactly the fixture the helper's own test proves its nft table refuses
    every one of (agent_guard.rs every_store_port_in_the_plugins_plan_is_refused): a field renamed or
    dropped on either side fails one of the two."""
    ends = store.StoreEndpoints(store_ports=(9999, 7879), front_port=7980)
    rules = network.network_rules(POLICY, ends)
    assert rules is not None and set(rules.store_ports) == set(ends.store_ports)
    assert {"agents": [rules.plan()]} == json.loads(PLAN_FIXTURE.read_text(encoding="utf-8"))


def test_a_record_that_is_there_but_not_believed_keeps_the_ports_closed(tmp_path, monkeypatch):
    """Security finding (Linux store ports reopen): readers get no endpoint while the record has a
    problem, so the ports stay closed then too; only a machine with neither mark nor record leaves
    them open (DEC-141)."""
    home = tmp_path / "bb"
    home.mkdir()
    monkeypatch.setenv("BLACKBOX_HOME", str(home))
    (home / store.READ_FRONT_RECORD).symlink_to(tmp_path / "elsewhere.json")   # a link is never believed
    assert network.store_ports_closed(NOT_YET) == (7879,)
    (home / store.READ_FRONT_RECORD).unlink()
    assert network.store_ports_closed(NOT_YET) == ()


def test_a_node_config_that_is_there_but_unreadable_names_every_port_the_store_may_be_on(tmp_path, monkeypatch):
    """Fail closed (LES-159): "no port" from a spoilt config.json reopened the store; a config that is
    there but can not be read names every port the store may be on, and only a missing one names none."""
    from plugins.blackbox.kernel.store import BROWSER_BLOCKED_PORTS, node_config
    dkg = tmp_path / "dkg"
    dkg.mkdir()
    monkeypatch.setattr(node_config.config, "dkg_home", lambda: dkg)
    assert node_config.configured_ports() == ()
    every = tuple(sorted({node_config.DEFAULT_OXIGRAPH_PORT, *BROWSER_BLOCKED_PORTS}))
    (dkg / "config.json").write_text("{not json", encoding="utf-8")
    assert node_config.configured_ports() == every
    (dkg / "config.json").write_text("[1, 2]", encoding="utf-8")   # JSON, but the wrong shape
    assert node_config.configured_ports() == every
    (dkg / "config.json").write_text('{"store": {"backend": "oxigraph", "options": {"port": 7999}}}', encoding="utf-8")
    assert node_config.configured_ports() == (7999,)
