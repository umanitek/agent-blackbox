"""An agent the person switched off stays off until the person switches it on again, whatever its kind (BB-459).

2026-12-28, a real upgrade on macOS: the installer's own ``blackbox attach --all --auto --leave-switched-off`` spared coding
agents only. It protected a switched-off Hermes profile again and took it off the switched-off list, which ended empty.
"""

from __future__ import annotations

import argparse
import json

import pytest
from _blackbox_loader import load_blackbox

attach = load_blackbox("attach")
command = load_blackbox("attach.command")
declined = load_blackbox("attach.declined")
discovery = load_blackbox("attach.openclaw_discovery")
openclaw_bridge = load_blackbox("attach.openclaw_bridge")
agent_hooks = load_blackbox("agent_hooks")
settings = load_blackbox("kernel.settings")
hermes_homes = load_blackbox("attach.hermes_homes")
yaml_files = load_blackbox("kernel.yaml_files")

KINDS = ("hermes", "openclaw")
#: The commands an installer runs by itself, with the agents each is about.
INSTALLERS = {"every agent, now and later": lambda _target: ["--all", "--auto", "--leave-switched-off"],
              "every agent": lambda _target: ["--all", "--leave-switched-off"],
              "one agent by name": lambda target: [str(target), "--leave-switched-off"]}


@pytest.fixture
def agents(tmp_path, monkeypatch):
    """One protected agent of each kind, on a machine of its own."""
    homes = {"hermes": tmp_path / ".hermes" / "profiles" / "work", "openclaw": tmp_path / ".openclaw"}
    for name, value in (("HOME", tmp_path), ("HERMES_HOME", tmp_path / ".hermes"), ("BLACKBOX_HOME", tmp_path / "bb")):
        monkeypatch.setenv(name, str(value))
    for home in homes.values():
        home.mkdir(parents=True)
    (tmp_path / ".hermes" / "config.yaml").write_text("model: mine\n", encoding="utf-8")
    (homes["hermes"] / "config.yaml").write_text("model: mine\n", encoding="utf-8")
    (homes["openclaw"] / "openclaw.json").write_text("{}\n", encoding="utf-8")
    monkeypatch.setattr(openclaw_bridge, "_openclaw_version", lambda *_a, **_k: "2099.1.1", raising=False)
    for kind, home in homes.items():
        assert attach.set_protection(kind, str(home), True)["ok"]
    return homes


def _attach(*argv: str) -> int:
    parser = argparse.ArgumentParser()
    command.add_attach_parsers(parser.add_subparsers())
    args = parser.parse_args(["attach", *argv])
    return args.func(args)


def _listed() -> list[str]:
    return json.loads((declined.constants.blackbox_home() / declined.FILE_NAME).read_text(encoding="utf-8"))["targets"]


@pytest.mark.parametrize("run", INSTALLERS)
@pytest.mark.parametrize("kind", KINDS)
def test_an_installers_run_leaves_it_off_and_keeps_it_on_the_list(agents, capsys, kind, run):
    assert attach.set_protection(kind, str(agents[kind]), False)["ok"]
    listed = _listed()
    assert _attach(*INSTALLERS[run](agents[kind])) == 0
    assert not attach.is_attached(kind, agents[kind]) and _listed() == listed == [declined.key(kind, agents[kind])]
    assert "left off, as you switched it off" in capsys.readouterr().out
    if run != "one agent by name":
        other = next(each for each in KINDS if each != kind)
        assert attach.is_attached(other, agents[other])


@pytest.mark.parametrize("kind", KINDS)
def test_with_new_agents_protected_automatically_a_sweep_leaves_it_off(agents, kind):
    assert attach.set_protection(kind, str(agents[kind]), False)["ok"]
    assert settings.write_settings({"auto_attach": True})["ok"]
    attach.attach_all()
    attach.attach_all(auto_attach=True)
    assert not attach.is_attached(kind, agents[kind]) and _listed() == [declined.key(kind, agents[kind])]


@pytest.mark.parametrize("kind", KINDS)
def test_the_persons_own_attach_switches_it_on_again(agents, kind):
    for argv in (["--all"], [str(agents[kind])]):
        assert attach.set_protection(kind, str(agents[kind]), False)["ok"]
        assert _attach(*argv) == 0
        assert attach.is_attached(kind, agents[kind]) and _listed() == []


def test_a_damaged_list_is_kept_beside_the_new_one_and_one_that_can_not_be_read_is_not_written(agents, monkeypatch):
    path = declined.constants.blackbox_home() / declined.FILE_NAME
    path.write_text('{"targets": ["hermes:/somewhere"', encoding="utf-8")
    assert attach.set_protection("openclaw", str(agents["openclaw"]), False)["ok"]
    assert _listed() == [declined.key("openclaw", agents["openclaw"])]
    assert "hermes:/somewhere" in path.with_name(declined.FILE_NAME + ".damaged").read_text(encoding="utf-8")

    def refused():
        raise PermissionError("not now")
    before = path.read_bytes()
    monkeypatch.setattr(declined, "_load", refused)
    assert attach.set_protection("hermes", str(agents["hermes"]), False)["ok"]
    assert path.read_bytes() == before


@pytest.fixture
def from_1_9_2(agents):
    """What 1.9.2 left of a switched-off main Hermes home and profile: on its list, and out of Hermes's plugins."""
    homes = {"main": agents["hermes"].parent.parent, "profile": agents["hermes"]}
    for home in homes.values():
        (home / "config.yaml").write_text("model: mine\nplugins:\n  enabled: [other]\n", encoding="utf-8")
    path = declined.constants.blackbox_home() / declined.FILE_NAME
    path.write_text(json.dumps({"targets": sorted(declined.key("hermes", home) for home in homes.values())}), encoding="utf-8")
    return homes


def _enable(home):
    """``hermes plugins enable blackbox``, as the installer runs it in the main home."""
    data = yaml_files.load_for_edit(home / "config.yaml")
    data["plugins"]["enabled"].append("blackbox")
    yaml_files.dump_yaml(home / "config.yaml", data)


@pytest.mark.parametrize("argv", [["--all", "--auto"], ["--all"], ["the main home"]], ids=["all, now and later", "all", "by name"])
def test_a_main_home_switched_off_in_1_9_2_stays_off_when_the_upgrade_enables_the_plugin(from_1_9_2, capsys, argv):
    main, listed = from_1_9_2["main"], _listed()
    _enable(main)
    assert attach.is_attached("hermes", main)   # the control: enabled alone, its hooks would run
    assert _attach(*[str(main) if word == "the main home" else word for word in argv], "--leave-switched-off") == 0
    assert not any(attach.is_attached("hermes", home) for home in from_1_9_2.values()) and _listed() == listed
    assert "blackbox" in yaml_files.load_yaml(main / "config.yaml")["plugins"]["enabled"]   # its command stays
    assert "left off, as you switched it off" in capsys.readouterr().out
    attach.attach_all(auto_attach=True)   # the dashboard's sweep, after the upgrade
    assert not attach.is_attached("hermes", main)


def test_a_profile_the_person_enabled_in_hermes_after_that_is_not_switched_off(from_1_9_2):
    _enable(from_1_9_2["profile"])
    assert _attach("--all", "--auto", "--leave-switched-off") == 0
    assert attach.is_attached("hermes", from_1_9_2["profile"])


def test_a_home_that_could_not_be_switched_off_again_is_said(from_1_9_2, capsys, monkeypatch):
    _enable(from_1_9_2["main"])
    monkeypatch.setattr(hermes_homes, "detach_hermes", lambda _home: {"ok": False, "error": "disk full"})
    _attach("--all", "--leave-switched-off")
    assert "is on again, though you switched it off: disk full" in capsys.readouterr().out
