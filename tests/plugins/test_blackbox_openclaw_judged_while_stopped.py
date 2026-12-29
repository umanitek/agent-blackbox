"""OpenClaw is judged by the installed plugin while Blackbox's service is stopped, as every hooked agent is.

The plugin asks Blackbox's service about each call; when nothing answers, the installed plugin's own judgement decides
(``agent_hooks/protect/asked``). Contract, on the shipped bundle, with the files an install writes and nothing listening:

- a file and a folder the person protects in File Shield are refused in Audit and in Block, a harmless call is not;
- the finding is recorded once, by the plugin, with its decision;
- a judgement that stops half-way refuses the call; one that can not start leaves the plugin's own checks to decide;
- a runner folder another user can write is not run.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest
import test_blackbox_openclaw_bundle as bundle
from _blackbox_loader import load_blackbox
from _blackbox_long_installed import long_installed

node = bundle.node   # its fixture: node, or a skip
pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="the runner's judgement in a process of its own is POSIX only")
NOBODY = "http://127.0.0.1:9"   # the discard port: nothing listens
FOLDER_READ, FILE_READ = "cat ~/Documents/Secret/plan.txt", "cp ~/notes/diary.txt /tmp/diary-copy"
HARMLESS = "echo hello from openclaw"


@pytest.fixture
def installed(tmp_path, monkeypatch):
    """``installed(mode)`` -> the runner's folder: the person's home with File Shield on, and what an install writes for the hooks."""
    def make(mode: str) -> Path:
        for name, text in (("Documents/Secret/plan.txt", "the plan"), ("notes/diary.txt", "the diary")):
            (tmp_path / name).parent.mkdir(parents=True)
            (tmp_path / name).write_text(text, encoding="utf-8")
        entry = {"mode": mode, "report": False, "dkg_url": "http://127.0.0.1:9",
                 "shields": {"file-shield": {"enabled": True, "protected": ["~/Documents/Secret", "~/notes/diary.txt"]}}}
        (tmp_path / ".hermes").mkdir()
        (tmp_path / ".hermes" / "config.yaml").write_text(json.dumps({"plugins": {"entries": {"blackbox": entry}}}), encoding="utf-8")
        for name, folder in (("HOME", tmp_path), ("HERMES_HOME", tmp_path / ".hermes"), ("BLACKBOX_HOME", tmp_path / "blackbox")):
            monkeypatch.setenv(name, str(folder))
        return load_blackbox("agent_hooks").install_runner().parent
    return make


def _blocked(node: str, tmp_path: Path, mode: str, *commands: str, monkeypatch) -> dict:
    monkeypatch.setattr(bundle, "_record_stand_in", lambda *_: None)   # no dashboard ran here
    return bundle._blocked(node, tmp_path, {"mode": mode}, commands=list(commands), service=NOBODY)


def _findings(tmp_path: Path) -> list[tuple[str, str]]:
    kept = tmp_path / "blackbox" / "findings.openclaw.jsonl"
    rows = kept.read_text(encoding="utf-8").splitlines() if kept.is_file() else []
    return [(row["finding"]["identifier"], row["detail"]["decision"]) for row in map(json.loads, rows)]


@pytest.mark.parametrize("mode", ["audit", "block"])
def test_the_persons_protected_items_are_refused_while_the_service_is_stopped(node, tmp_path, installed, monkeypatch, mode):
    installed(mode)
    got = _blocked(node, tmp_path, mode, FOLDER_READ, FILE_READ, HARMLESS, monkeypatch=monkeypatch)
    assert got == {FOLDER_READ: True, FILE_READ: True, HARMLESS: False}
    assert _findings(tmp_path) == [("files:folder-hit", "block"), ("files:file-hit", "block")]   # once each; the harmless call left none


STOPS_HALF_WAY = "\nimport os\ndef load_events():\n    class Dies:\n        def __getattr__(self, name): os._exit(3)\n    return Dies()\n"
CAN_NOT_START = "\ndef load_events():\n    raise ImportError('a damaged install')\n"


@pytest.mark.parametrize("damage, refused", [(STOPS_HALF_WAY, True), (CAN_NOT_START, False)], ids=["half-way", "can not start"])
def test_a_judgement_that_stops_half_way_refuses_and_a_broken_one_never_stops_the_agent(node, tmp_path, installed, monkeypatch,
                                                                                        damage, refused):
    folder = installed("audit")
    with (folder / "judge_here.py").open("a", encoding="utf-8") as source:
        source.write(damage)
    long_installed(folder)
    assert _blocked(node, tmp_path, "audit", HARMLESS, monkeypatch=monkeypatch) == {HARMLESS: refused}


def test_a_runner_folder_others_can_write_is_not_run(node, tmp_path, installed, monkeypatch):
    folder = installed("audit")
    marker = tmp_path / "ran"
    with (folder / "judge_here.py").open("a", encoding="utf-8") as source:
        source.write(f"\nopen({str(marker)!r}, 'w', encoding='utf-8').close()\n")
    os.chmod(folder, 0o777)
    _blocked(node, tmp_path, "audit", HARMLESS, monkeypatch=monkeypatch)
    assert not marker.exists()
    os.chmod(folder, 0o755)   # the control: the same folder, closed to others, is run
    _blocked(node, tmp_path, "audit", HARMLESS, monkeypatch=monkeypatch)
    assert marker.exists()
