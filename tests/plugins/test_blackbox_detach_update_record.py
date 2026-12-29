"""Switching Blackbox off holds against a later Hermes update (FIX-1006).

Hermes records a plugin an update had to turn off (``plugins.disabled_by_update``) and turns it
back on once it fits. When the person detaches Blackbox after that, the record must go too.
"""
from __future__ import annotations

import hermes_yaml as yaml
import pytest

from plugins.blackbox.attach import is_attached
from plugins.blackbox.attach.hermes_homes import detach_hermes


def _home(tmp_path, plugins: dict):
    (tmp_path / "config.yaml").write_text(yaml.safe_dump({"plugins": plugins, "model": "kept"}), encoding="utf-8")
    return tmp_path


def _plugins(home) -> dict:
    return yaml.safe_load((home / "config.yaml").read_text(encoding="utf-8"))["plugins"]


@pytest.mark.parametrize("enabled", [[], ["other"], ["blackbox", "other"]])
def test_detaching_forgets_the_updates_record_and_keeps_other_plugins(tmp_path, enabled):
    home = _home(tmp_path, {"enabled": enabled, "disabled": ["blackbox", "third"], "disabled_by_update": {
        "blackbox": {"enabled": True, "reason": "x"}, "third": {"enabled": True, "reason": "y"}}})
    report = detach_hermes(home)
    assert report["ok"] and report["disabled"]
    plugins = _plugins(home)
    assert plugins["disabled_by_update"] == {"third": {"enabled": True, "reason": "y"}}
    assert plugins["enabled"] == enabled   # the plugin stays for its command; its hooks are out (BB-244)
    assert not is_attached("hermes", home)
    assert plugins["disabled"] == ["blackbox", "third"]


def test_a_home_without_a_record_is_not_rewritten(tmp_path):
    home = _home(tmp_path, {"enabled": ["other"], "disabled": ["blackbox"]})
    before = (home / "config.yaml").read_bytes()
    assert detach_hermes(home)["already"]
    assert (home / "config.yaml").read_bytes() == before
