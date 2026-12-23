"""What the sync says about the DKG node's settings when a service unit runs the node (``sync.managed_node``
``expected_node_settings``; for 1.9.2).

Seen on a macOS VM and the Linux droplet (54 lines in a day there): every hourly sync warned "DKG_EXACT_BATCH_STREAM_ENABLED,
DKG_SYNC_ON_CONNECT_ENABLED, DKG_VM_RECOVERY_PREFETCH_ENABLED can only be changed in the unit's environment — re-run
the Blackbox installer". It was not true for any of them:

* the unit already carried DKG_EXACT_BATCH_STREAM_ENABLED=1, the value wanted — it was named only for being an
  environment-only switch;
* DKG_SYNC_ON_CONNECT_ENABLED and DKG_VM_RECOVERY_PREFETCH_ENABLED are pinned to 1 in the unit by the installer on purpose
  (KI-044) while the snapshot profile asks 0 — re-running the installer writes the same 1s, so the advice could never
  help.

Contract: an environment-only switch the unit LACKS (or carries another value of) is the one case a re-run fixes —
a WARNING saying so; a value the unit pins differently is the installer's choice — one INFO line naming it, without
the advice; a switch the unit carries as wanted is not named; each is said once per process, not at every sync.
Whatever is said, the restart rule is unchanged: nothing the unit pins is a reason to restart through it (KI-541,
KI-059/KI-065).
"""

from __future__ import annotations

import json
import logging

import pytest

from plugins.blackbox.kernel import config as config_mod
from plugins.blackbox.sync import managed_node, node_profile

WANTED = {"DKG_EXACT_BATCH_STREAM_ENABLED": "1", "DKG_SYNC_ON_CONNECT_ENABLED": "0", "DKG_VM_RECOVERY_PREFETCH_ENABLED": "0",
          "DKG_SYNC_GLOBAL_MAX_INFLIGHT": "10"}
INSTALLED_UNIT = {"DKG_EXACT_BATCH_STREAM_ENABLED": "1", "DKG_SYNC_ON_CONNECT_ENABLED": "1", "DKG_VM_RECOVERY_PREFETCH_ENABLED": "1"}


@pytest.fixture
def unit(tmp_path, monkeypatch):
    """A node run by a systemd unit whose environment the test sets; the snapshot profile's wanted values."""
    (tmp_path / "config.json").write_text(json.dumps({"name": "agent-blackbox"}), encoding="utf-8")
    environment: dict[str, str] = {}
    monkeypatch.setattr(managed_node, "_daemon_pid", lambda _cfg: 4242)
    monkeypatch.setattr(managed_node, "_systemd_unit_of", lambda _pid: "blackbox-dkg.service")
    monkeypatch.setattr(managed_node, "_service_environment", lambda _pid: dict(environment))
    monkeypatch.setattr(managed_node, "node_sync_settings", lambda _cfg: dict(WANTED))
    monkeypatch.setattr(node_profile, "_said", set())
    return environment, config_mod.BlackboxConfig(dkg_home=str(tmp_path))


def _said(caplog, level: int) -> list[str]:
    return [record.getMessage() for record in caplog.records if record.levelno == level and record.name.endswith("managed_node")]


def test_the_installed_unit_gives_no_warning_and_names_only_what_it_pins_differently(unit, caplog):
    environment, cfg = unit
    environment.update(INSTALLED_UNIT)
    with caplog.at_level(logging.INFO):
        expected = managed_node.expected_node_settings(cfg)
    assert _said(caplog, logging.WARNING) == []
    [info] = _said(caplog, logging.INFO)
    assert "DKG_SYNC_ON_CONNECT_ENABLED" in info and "DKG_VM_RECOVERY_PREFETCH_ENABLED" in info
    assert "DKG_EXACT_BATCH_STREAM_ENABLED" not in info and "re-run" not in info
    assert expected == {"DKG_SYNC_GLOBAL_MAX_INFLIGHT": "10"}   # the restart rule unchanged: nothing the unit pins counts


def test_an_environment_only_switch_the_unit_lacks_is_a_warning_with_the_advice(unit, caplog):
    environment, cfg = unit
    environment.update({"DKG_SYNC_ON_CONNECT_ENABLED": "0", "DKG_VM_RECOVERY_PREFETCH_ENABLED": "0"})   # no stream switch
    with caplog.at_level(logging.INFO):
        expected = managed_node.expected_node_settings(cfg)
    [warning] = _said(caplog, logging.WARNING)
    assert "DKG_EXACT_BATCH_STREAM_ENABLED" in warning and "re-run the Blackbox installer" in warning
    assert "DKG_EXACT_BATCH_STREAM_ENABLED" not in expected   # still never a reason to restart (KI-059/KI-065)


def test_each_is_said_once_per_process_not_at_every_sync(unit, caplog):
    environment, cfg = unit
    environment.update({"DKG_SYNC_ON_CONNECT_ENABLED": "1"})   # pinned differently, and the stream switch missing
    with caplog.at_level(logging.INFO):
        for _hourly_sync in range(3):
            managed_node.expected_node_settings(cfg)
    assert len(_said(caplog, logging.WARNING)) == 1 and len(_said(caplog, logging.INFO)) == 1
