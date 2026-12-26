"""Blackbox's node does not update itself, also when its config already has an auto-update entry (I6).

Blackbox installs one DKG release and checks its sha512. A node that updates itself replaces that
checked release with whatever the registry serves next. The installer turned auto-update off only when
the config had no entry at all, so an entry the node or an older tool had written kept it on.

A person may still want it. The installer can not see who wrote an entry it finds, so it turns it off
once, says so, and leaves a mark beside the config. Auto-update found on again after the mark was turned
on by somebody since, and stays on.

These run the installer's real config writer on a temporary node home.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from tests.test_blackbox_install_all_or_nothing import REPO, _run, _sandbox
from tests.test_blackbox_install_llm_setup import _extract_unix_config_writer


#: Off, and no version check either: `enabled: false` alone still asks the npm registry every 30 minutes (TEL-01).
OFF = {"enabled": False, "source": "monorepo"}


def _write_config(home: Path) -> tuple[dict, subprocess.CompletedProcess[str]]:
    result = subprocess.run(
        [sys.executable, "-c", _extract_unix_config_writer(), str(home), "9320", "oxigraph-server", "", "false",
         "graph", "graph", "7879", "10", "20"], capture_output=True, text=True, check=True)
    return json.loads((home / "config.json").read_text(encoding="utf-8")), result


def _node(tmp_path: Path, auto_update: object) -> Path:
    home = tmp_path / ".dkg"
    home.mkdir()
    (home / "config.json").write_text(json.dumps({"autoUpdate": auto_update}), encoding="utf-8")
    return home


@pytest.mark.parametrize("entry", [{"enabled": True}, {"source": "npm", "checkIntervalMinutes": 5}, True, {}],
                         ids=["on", "no-enabled-key", "bare-true", "empty"])
def test_an_entry_already_there_is_turned_off_and_said(tmp_path, entry):
    """The node reads every entry but `enabled: false` as on."""
    home = _node(tmp_path, entry)

    config, result = _write_config(home)

    assert config["autoUpdate"]["enabled"] is False
    if isinstance(entry, dict):
        assert config["autoUpdate"] == {**entry, **OFF}   # its other settings stay
    assert "auto-update is now off" in result.stderr and str(home / "config.json") in result.stderr
    assert result.stdout.strip() == "changed"   # the one word the installer reads


def test_auto_update_a_person_turns_on_afterwards_stays_on(tmp_path):
    home = _node(tmp_path, {"enabled": True})
    _write_config(home)
    config = json.loads((home / "config.json").read_text(encoding="utf-8"))
    config["autoUpdate"]["enabled"] = True
    (home / "config.json").write_text(json.dumps(config), encoding="utf-8")

    for _ in range(2):   # and on every later run
        kept, result = _write_config(home)
        assert kept["autoUpdate"] == {"enabled": True}   # our source would keep the node from updating
        assert "auto-update stays on" in result.stderr


def test_a_choice_made_on_a_new_node_is_respected_too(tmp_path):
    home = tmp_path / ".dkg"
    config, result = _write_config(home)
    assert config["autoUpdate"] == OFF and result.stderr == ""

    config["autoUpdate"]["enabled"] = True
    (home / "config.json").write_text(json.dumps(config), encoding="utf-8")
    assert _write_config(home)[0]["autoUpdate"]["enabled"] is True


def test_a_second_run_with_it_off_changes_and_says_nothing(tmp_path):
    home = tmp_path / ".dkg"
    _write_config(home)
    config, result = _write_config(home)
    assert config["autoUpdate"] == OFF
    assert result.stdout.strip() == "unchanged" and result.stderr == ""


def test_an_upgrade_from_off_alone_stops_the_version_check_too(tmp_path):
    """What every install before 1.10.0 wrote, its mark included."""
    home = _node(tmp_path, {"enabled": False})
    (home / ".blackbox-auto-update-off").write_text("off", encoding="utf-8")
    config, result = _write_config(home)
    assert config["autoUpdate"] == OFF and result.stderr == ""


def test_a_rolled_back_run_leaves_no_mark_behind(tmp_path):
    """With the mark left and the config put back, the next run would take the old entry for a
    person's choice and keep auto-update on."""
    paths = _sandbox(tmp_path)
    home = paths["root"] / ".dkg"
    home.mkdir(parents=True)
    (home / "config.json").write_text('{"autoUpdate": {"enabled": true}}', encoding="utf-8")
    before = {p.name for p in home.iterdir()}
    writer = tmp_path / "writer.py"
    writer.write_text(_extract_unix_config_writer(), encoding="utf-8")

    result = _run(paths, f"""
install_record_begin
"{sys.executable}" "{writer}" "$BLACKBOX_DKG_HOME" 9320 oxigraph-server "" false graph graph 7879 10 20
rm -f "$BLACKBOX_DKG_HOME/auth.token"   # not what this test is about
false
""")

    assert result.returncode != 0 and "changed" in result.stdout
    assert {p.name for p in home.iterdir()} == before
    assert json.loads((home / "config.json").read_text(encoding="utf-8")) == {"autoUpdate": {"enabled": True}}


def _windows_auto_update(data: dict) -> dict:
    """The Windows installer's own auto-update step, taken from its config writer and run on *data*."""
    text = (REPO / "scripts" / "blackbox-install.ps1").read_text(encoding="utf-8-sig")
    step = re.search(r'^data\["syncContextGraphPriorities"\] = priorities\n(?P<code>.*?)^data\["chain"\]', text, re.MULTILINE | re.DOTALL)
    assert step is not None
    exec(step["code"], {"data": data})
    return data


@pytest.mark.parametrize(("before", "after"), [
    ({}, OFF),
    ({"autoUpdate": {"enabled": False}}, OFF),
    ({"autoUpdate": {"enabled": False, "checkIntervalMinutes": 5}}, {**OFF, "checkIntervalMinutes": 5}),
    ({"autoUpdate": OFF}, OFF),
    ({"autoUpdate": {"enabled": True, "source": "monorepo"}}, {"enabled": True}),
    ({"autoUpdate": {"enabled": True, "source": "npm"}}, {"enabled": True, "source": "npm"}),
], ids=["fresh", "upgrade", "other settings stay", "again", "turned on since", "a person's on"])
def test_the_windows_installer_stops_the_version_check_too(before, after):
    assert _windows_auto_update(json.loads(json.dumps(before)))["autoUpdate"] == after
