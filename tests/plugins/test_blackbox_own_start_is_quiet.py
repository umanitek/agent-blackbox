"""What OpenCode itself looks for as it starts, refused by the sandbox, is recorded and not told (BB-401;
plugins/blackbox/shields/files/sandbox/own_start.py).

Each start of OpenCode reads ``~/.aws/credentials`` and asks three local ports for a model server. The sandbox refuses
all four, and each was a notice: about 45 in four minutes hid the real ones. Contract:

- those four, by OpenCode's own program just after a start of OpenCode the launcher recorded: on record, no notice;
- the same access once the start is over is told, not dropped as a repeat of the untold one;
- anything else is told as before: another program, another place or port, later, no recorded start, another agent's start,
  a place the person protects;
- every row is written by the product's writer and read by its reader.
"""

from __future__ import annotations

import os

import pytest

from plugins.blackbox import audit
from plugins.blackbox.notify import wording
from plugins.blackbox.shields.files import mode as files_mode, refusals, sandbox
from plugins.blackbox.shields.files.sandbox import layout, profiles

START = 1798215976
KEYS = ".aws/credentials"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    refusals._seen.clear()
    return tmp_path


def _start(agent: str = "opencode", at: float = START) -> None:
    """What the launcher leaves for a start of *agent*: its profile as Blackbox renders it, and the start's record."""
    profile = layout.agent_profile(agent)
    profile.parent.mkdir(parents=True, exist_ok=True)
    profile.write_text(profiles.render_signed(sandbox.policy(files_mode.build(True)), agent=agent), encoding="utf-8")
    layout.started_dir().mkdir(parents=True, exist_ok=True)
    record = layout.started_dir() / f"{agent}{at:.0f}"
    record.write_text(f"4242 {profiles.digest_of(str(profile))}\n", encoding="utf-8")
    os.utime(record, (at, at))


def _told(after: float = 2, program: str = "opencode", protected: tuple[str, ...] = (), **target: str) -> bool:
    """Whether one refusal *after* seconds past :data:`START` is told; it is on record either way."""
    event = {"kind": refusals.SANDBOX_REFUSAL, "ts": int(START + after), "program": program, "pid": 4243, "refused": "local-ports", **target}
    assert refusals.record([event], files_mode.build(True, protected=protected), now=START + after + 1) == 1
    [row] = audit.read_findings(limit=1)
    assert row["event"] == "sandbox_deny" and row["decision"] == "block"
    return wording.finding(row) is not None


@pytest.mark.parametrize("host", ["127.0.0.1:1234", "127.0.0.1:8000", "127.0.0.1:11434", "localhost:11434", "::1:11434", "[::1]:11434"])
def test_a_model_server_opencode_looks_for_at_its_start_is_not_told(host):
    _start()
    assert not _told(host=host)


def test_the_cloud_keys_opencode_looks_for_at_its_start_are_not_told(home):
    _start()
    assert not _told(refused="protected", path=str(home / KEYS))


@pytest.mark.parametrize("what", [
    {"program": "curl"}, {"program": "opencode-helper"}, {"host": "127.0.0.1:5432"}, {"host": "10.0.0.7:11434"}, {"after": 120}, {"after": -5}],
    ids=["another program", "a name like it", "another port", "another machine", "later", "before the start"])
def test_anything_else_a_started_opencode_is_refused_is_told(what):
    _start()
    assert _told(**{"host": "127.0.0.1:11434", **what})


def test_the_quiet_start_does_not_hide_the_same_access_after_it():
    """The untold one counted as the first, so the same access by the same process was dropped as its repeat for a minute more."""
    _start()
    assert not _told(after=28, host="127.0.0.1:11434")
    assert _told(after=35, host="127.0.0.1:11434")


def test_repeats_within_the_start_are_still_recorded_once():
    _start()
    event = {"kind": refusals.SANDBOX_REFUSAL, "program": "opencode", "pid": 4243, "refused": "local-ports", "host": "127.0.0.1:11434"}
    assert refusals.record([{**event, "ts": START + second} for second in (2, 2, 9)], files_mode.build(True), now=START + 10) == 1


def test_another_secret_is_told(home):
    _start()
    assert _told(refused="protected", path=str(home / ".ssh/id_ed25519"))
    assert _told(refused="protected", path=str(home / "work" / KEYS)), "the same name in another folder"


def test_the_cloud_keys_are_told_when_the_person_protects_them(home):
    _start()
    (home / KEYS).parent.mkdir()
    (home / KEYS).write_text("k", encoding="utf-8")
    refused = {"kind": refusals.SANDBOX_REFUSAL, "ts": START + 2, "program": "opencode", "pid": 4243, "refused": "protected", "path": str(home / KEYS)}
    refusals.record([refused], files_mode.build(True, protected=(f"~/{KEYS}",)), now=START + 3)
    [row] = audit.read_findings(limit=1)
    assert row["identifier"] == "files:file-hit" and wording.finding(row) is not None


@pytest.mark.parametrize("agent", ["", "claude-code"], ids=["no start on record", "another agent's start"])
def test_without_a_start_of_opencode_on_record_it_is_told(agent):
    if agent:
        _start(agent)
    assert _told(host="127.0.0.1:11434")
