"""A plugin an update turned off is said out loud, recorded, and turned back on once it fits (FIX-1006).

Only what an update did is undone: a plugin the user turned off stays off, and when nothing shows
who did it the update says so and leaves it. Real ``pm.install.sync_venv``, real uv, temp homes.
"""
from __future__ import annotations

import importlib
import json
import shutil

import hermes_yaml as yaml
import pytest

from tests.pm import _fixtures
from tests.pm._plugin_index import Install

pytest_plugins = ["tests.pm._plugin_index"]  # the `installed` fixture
pytestmark = pytest.mark.skipif(shutil.which("uv") is None, reason="uv not on PATH")


def test_a_real_conflict_turns_the_plugin_off_says_so_and_the_fix_turns_it_back_on(installed, capsys):
    from pm.receipt import latest

    installed.plugin("rival", "guard-dep==2.0")
    installed.enable("guard", "rival")
    installed.core_moves()
    installed.update()
    plugins = installed.plugins()
    assert plugins["enabled"] == ["guard"] and plugins["disabled"] == ["rival"]
    assert plugins["disabled_by_update"]["rival"]["enabled"] is True and plugins["disabled_by_update"]["rival"]["tried"]
    said = capsys.readouterr().err
    assert "Disabled plugin 'rival'" in said and "OFF" in said and "hermes plugins enable rival" in said
    assert "Disabled plugin 'rival'" in json.dumps(latest()["warnings"])

    installed.plugin("rival", "guard-dep>=1")
    installed.update()
    assert installed.plugins() == {"enabled": ["guard", "rival"], "disabled": []}
    assert "Turned plugin 'rival'" in capsys.readouterr().err


def test_a_plugin_already_off_never_costs_the_update(installed, capsys):
    """A retried plugin whose download fails stays off and recorded; the enabled ones still update. The
    next update tries it again although nothing about it changed."""
    _fixtures._wheel(installed.index.root, "late_dep", "1.0")
    installed.plugin("late", "late-dep==1.0")
    installed.config.write_text(yaml.safe_dump({"plugins": {
        "enabled": ["guard"], "disabled": ["late"],
        "disabled_by_update": {"late": {"enabled": True, "reason": "earlier"}}}}), encoding="utf-8")
    before = installed.state()
    installed.core_moves()
    installed.index.mode, installed.index.only = "500", "late-dep"
    installed.update()
    assert installed.state()[2] != before[2]
    assert installed.plugins()["enabled"] == ["guard"] and "late" in installed.plugins()["disabled_by_update"]
    assert "Plugin 'late'" in capsys.readouterr().err
    installed.index.mode = "ok"
    installed.update()
    assert installed.plugins()["enabled"] == ["guard", "late"]


def _old_receipt(install: Install, message: str) -> None:
    receipts = install.home / "logs" / "update_receipts"
    receipts.mkdir(parents=True, exist_ok=True)
    (receipts / "20261201.json").write_text(json.dumps({"warnings": [{"message": message}]}), encoding="utf-8")


def test_a_plugin_an_older_update_turned_off_comes_back(installed, capsys):
    """Older updates left the plugin in both lists and kept no record; their receipt is the evidence."""
    installed.enable("guard", disabled=["guard"])
    _old_receipt(installed, f"Disabled plugin 'guard' in {installed.home}: its dependencies could not be prepared, twice")
    installed.update()
    assert installed.plugins() == {"enabled": ["guard"], "disabled": []}
    assert installed.environment_has("guard_dep")
    assert "Turned plugin 'guard'" in capsys.readouterr().err


@pytest.mark.parametrize("receipt", [None, "Disabled plugin 'guard' in /another/home: x", "Disabled plugin 'other' in {home}: x"])
def test_without_evidence_the_plugin_stays_off_and_the_update_says_it_cannot_tell(installed, capsys, receipt):
    installed.enable("guard", disabled=["guard"])
    if receipt:
        _old_receipt(installed, receipt.format(home=installed.home))
    before = installed.config.read_bytes()
    installed.update()
    assert installed.config.read_bytes() == before
    said = capsys.readouterr().err
    assert "Plugin 'guard'" in said and "nothing shows whether an earlier update or you turned it off" in said


def test_a_plugin_the_user_turned_off_is_left_alone_without_a_word(installed, capsys):
    """``hermes plugins disable`` takes the name out of plugins.enabled, whatever the receipts say."""
    installed.enable(disabled=["guard"])
    _old_receipt(installed, f"Disabled plugin 'guard' in {installed.home}: x")
    installed.update()
    assert installed.plugins() == {"enabled": [], "disabled": ["guard"]}
    assert "guard" not in capsys.readouterr().err


def test_disabling_a_plugin_an_update_turned_off_settles_it(installed, monkeypatch):
    """The command used to answer "already disabled" and keep the record, so a later update undid it."""
    from hermes_cli import plugins_cmd

    monkeypatch.setattr(plugins_cmd, "_plugin_aliases", lambda key, entries=None: {key})
    install = importlib.import_module("pm.install")
    monkeypatch.setattr("pm.client.sync_venv", install.sync_venv)
    installed.config.write_text(yaml.safe_dump({"plugins": {
        "enabled": [], "disabled": ["guard"],
        "disabled_by_update": {"guard": {"enabled": True, "reason": "x"}}}}), encoding="utf-8")
    assert plugins_cmd._activate_key("guard", enable=False) is True
    assert installed.plugins() == {"enabled": [], "disabled": ["guard"]}
    installed.update()
    assert installed.plugins() == {"enabled": [], "disabled": ["guard"]}
