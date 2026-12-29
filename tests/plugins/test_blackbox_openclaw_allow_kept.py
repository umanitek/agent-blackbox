"""Attaching Blackbox to OpenClaw never narrows which plugins OpenClaw may load (BB-156).

OpenClaw reads ``plugins.allow`` as an allow-list: when it is absent every plugin may load; when it is there only the
plugins it names do. Attach used to create ``plugins.allow = ["blackbox"]`` when the person had none, so OpenClaw then
refused every other plugin, the person's model provider among them ("blocked by allowlist" right after onboarding;
live round 2026-12-24, OpenClaw 2026.9.2 on Ubuntu 24.04). Contracts:

* a config with no ``plugins.allow`` keeps none after attach, and its provider plugin entry is untouched;
* an allow-list the person keeps gets ``blackbox`` added, and detach gives it back as it was;
* a list holding only ``blackbox`` (what attach wrote before) is Blackbox's own: attach takes it away again, and detach
  never leaves an empty list (which would refuse every plugin);
* Blackbox counts as attached when OpenClaw would load it: its entry enabled, and no list or a list naming it.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
from _blackbox_loader import load_blackbox

attach = load_blackbox("attach")

#: What ``openclaw onboard --non-interactive --install-daemon --auth-choice openrouter-api-key`` wrote on the live
#: round's Ubuntu guest (OpenClaw 2026.9.2 (3928bad)), verbatim from its openclaw.json.blackbox.bak (the copy attach
#: kept from before it wrote), the gateway token redacted (LES-145): the provider's plugin enabled in
#: ``plugins.entries``, no ``plugins.allow`` and no ``plugins.load``.
ONBOARDED = json.loads((Path(__file__).parent / "fixtures" / "openclaw" / "onboarded-2026.9.2.json").read_text(encoding="utf-8"))


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr("pathlib.Path.home", lambda: home)
    folder = home / ".openclaw"
    folder.mkdir()
    return folder


def _write(folder, data) -> None:
    (folder / "openclaw.json").write_text(json.dumps(data, indent=2), encoding="utf-8")


def _read(folder) -> dict:
    return json.loads((folder / "openclaw.json").read_text(encoding="utf-8"))


def test_attach_to_a_config_with_no_allow_list_keeps_none(workspace):
    assert "allow" not in ONBOARDED["plugins"] and "load" not in ONBOARDED["plugins"]   # the shape onboarding wrote
    _write(workspace, ONBOARDED)
    assert attach.attach_openclaw(workspace)["ok"]
    written = _read(workspace)
    assert {key: written[key] for key in ONBOARDED if key != "plugins"} == {key: value for key, value in ONBOARDED.items()
                                                                              if key != "plugins"}   # the rest as it was
    plugins = written["plugins"]
    assert "allow" not in plugins, plugins.get("allow")   # every plugin may still load, the provider's too
    assert plugins["entries"]["openrouter"] == {"enabled": True}
    assert plugins["entries"]["blackbox"]["enabled"] is True
    assert attach.is_attached("openclaw", workspace)


def test_attach_adds_blackbox_to_the_persons_own_list_and_detach_gives_it_back(workspace):
    kept = copy.deepcopy(ONBOARDED)
    kept["plugins"]["allow"] = ["openrouter", "memory-core"]
    _write(workspace, kept)
    attach.attach_openclaw(workspace)
    assert _read(workspace)["plugins"]["allow"] == ["openrouter", "memory-core", "blackbox"]
    attach.detach_openclaw(workspace)
    assert _read(workspace)["plugins"]["allow"] == ["openrouter", "memory-core"]


def test_the_list_an_earlier_attach_made_is_taken_away_again(workspace):
    """What every release before this one wrote into an onboarded config: re-attaching (every update does) repairs it."""
    earlier = copy.deepcopy(ONBOARDED)
    earlier["plugins"]["allow"] = ["blackbox"]
    _write(workspace, earlier)
    attach.attach_openclaw(workspace)
    assert "allow" not in _read(workspace)["plugins"]
    assert attach.is_attached("openclaw", workspace)


def test_detach_never_leaves_an_empty_list(workspace):
    earlier = copy.deepcopy(ONBOARDED)
    earlier["plugins"]["allow"] = ["blackbox"]
    _write(workspace, earlier)
    attach.detach_openclaw(workspace)
    assert "allow" not in _read(workspace)["plugins"]   # [] would refuse every plugin


def test_attach_then_detach_gives_back_the_persons_plugins_as_they_were(workspace):
    _write(workspace, ONBOARDED)
    attach.attach_openclaw(workspace)
    attach.detach_openclaw(workspace)
    plugins = _read(workspace)["plugins"]
    assert "allow" not in plugins and plugins["entries"] == ONBOARDED["plugins"]["entries"]
    assert not attach.is_attached("openclaw", workspace)


def test_detach_leaves_no_empty_load_where_onboarding_had_none(workspace):
    """Live round 2026-12-24: after ``blackbox detach --openclaw-only`` the config held ``"load": {"paths": []}``, which
    onboarding never wrote. A load list detach leaves empty goes, as an emptied allow-list does."""
    _write(workspace, ONBOARDED)
    attach.attach_openclaw(workspace)
    assert _read(workspace)["plugins"]["load"]["paths"]   # attach added Blackbox's own
    attach.detach_openclaw(workspace)
    assert _read(workspace)["plugins"] == ONBOARDED["plugins"]   # exactly as onboarding wrote it


def test_detach_keeps_the_persons_own_load_paths(workspace):
    own = copy.deepcopy(ONBOARDED)
    own["plugins"]["load"] = {"paths": ["/opt/my-plugin"]}
    _write(workspace, own)
    attach.attach_openclaw(workspace)
    attach.detach_openclaw(workspace)
    assert _read(workspace)["plugins"]["load"] == {"paths": ["/opt/my-plugin"]}


def test_a_list_that_leaves_blackbox_out_is_not_attached(workspace):
    other = copy.deepcopy(ONBOARDED)
    other["plugins"]["allow"] = ["openrouter"]
    other["plugins"]["entries"]["blackbox"] = {"enabled": True}
    _write(workspace, other)
    assert not attach.is_attached("openclaw", workspace)   # OpenClaw would not load it
