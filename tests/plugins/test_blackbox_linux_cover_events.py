"""Every sandbox cover the Linux launcher lost is recorded; one the agent got through is HIGH.

A mount closes one file, not a name: a save from outside replaces the file and the cover goes with the
old one (four kernels, 2026-12-17). The launcher puts it back and writes what happened;
the plugin must record every case, raise the two that need the person, and never read one twice.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from plugins.blackbox import audit
from plugins.blackbox.shields.files.sandbox.platform import linux
from plugins.blackbox.shields.files.sandbox.platform.linux import cover_events

REPO = Path(__file__).resolve().parents[2]
FIXTURE = REPO / "plugins/blackbox/helper/src/platform/linux/fixtures/cover_events.json"


@pytest.fixture
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", "/home/me")
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    folder = tmp_path / "bb" / "sandbox" / cover_events.FOLDER
    folder.mkdir(parents=True)
    return folder.parent


def _write(state: Path, *events: object) -> None:
    for number, event in enumerate(events):
        (state / cover_events.FOLDER / f"{number}.json").write_text(event if isinstance(event, str) else json.dumps(event), encoding="utf-8")


def _found() -> dict[str, dict]:
    return {row["identifier"]: row for row in audit.read_findings(limit=50)}


def test_the_launchers_own_events_are_recorded_once_and_only_four_need_the_person(state):
    _write(state, *json.loads(FIXTURE.read_text(encoding="utf-8")))   # what cover_events.rs writes (LES-137)

    assert cover_events.collect(state) == 6
    assert cover_events.collect(state) == 0 and not list((state / cover_events.FOLDER).iterdir())

    found = _found()
    # An ordinary save alarms nobody, nor does a place the person accepted open.
    assert set(found) == {cover_events.OPENED_ID, cover_events.STOPPED_ID, cover_events.NOT_STARTED_ID, cover_events.LEFT_OPEN_ID}
    assert all(row["severity"] == "high" for row in found.values())
    opened = found[cover_events.OPENED_ID]
    assert "~/.hermes/.env" in opened["evidence"] and "node (7)" in opened["evidence"]
    records = [row for row in audit.read_audit(limit=50) if row.get("event") == "sandbox_cover_lost"]
    by_place = {row["detail"]["place"]: row["detail"] for row in records}
    assert by_place["/home/me/.bashrc"]["open_ms"] == 1 and by_place["/home/me/.bashrc"]["put_back"] is True
    assert by_place["/home/me/Documents"]["put_back"] is False
    assert by_place["/home/me/.bashrc"]["content"] == "as-left" and by_place["/home/me/.hermes/.env"]["content"] == "changed"
    assert by_place["/home/me/odd"]["result"] == "accepted-open"


@pytest.mark.parametrize("bad", ["", "[]", "{", {"version": 2}, {"version": 1, "place": "rc", "cover": "hidden", "result": "closed", "held": []},
                                 {"version": 1, "place": "/rc", "cover": "odd", "result": "closed", "held": []},
                                 {"version": 1, "place": "/rc", "cover": "hidden", "result": "closed", "held": [], "open_ms": "long"}])
def test_an_event_that_can_not_be_read_is_dropped_and_the_rest_still_recorded(state, bad, caplog):
    good = json.loads(FIXTURE.read_text(encoding="utf-8"))[0]
    _write(state, bad, good)
    assert cover_events.collect(state) == 1
    assert not list((state / cover_events.FOLDER).iterdir()) and "dropped" in caplog.text


def test_the_helpers_regular_question_records_them(state):
    _write(state, json.loads(FIXTURE.read_text(encoding="utf-8"))[2])
    linux.network_rules("# blackbox-sandbox policy 1\n# x sha256:0123abcd\n")
    assert cover_events.STOPPED_ID in _found()


def test_nothing_is_there_before_the_first_event(tmp_path):
    assert cover_events.collect(tmp_path) == 0


def _one(state, **row):
    good = json.loads(FIXTURE.read_text(encoding="utf-8"))[0]
    _write(state, {**good, "place": "/home/me/.bashrc", **row})
    cover_events.collect(state)
    return _found()


@pytest.mark.parametrize(("cover", "content", "finding", "severity"), [
    ("read-only", "as-left", None, None), ("read-only", "opened", None, None), ("hidden", "as-left", None, None),
    ("read-only", "written-anew", None, None), ("hidden", "written-anew", None, None),
    ("read-only", "changed", cover_events.CHANGED_ID, "high"), ("hidden", "opened", cover_events.UNTOLD_ID, "medium"),
    ("hidden", "changed", cover_events.CHANGED_ID, "high"), ("read-only", "could-not-tell", cover_events.UNTOLD_ID, "medium"),
])
def test_a_place_used_in_its_moment_open_is_a_finding_even_when_nobody_holds_it_now(state, cover, content, finding, severity):
    found = _one(state, cover=cover, content=content)
    assert ([finding] if finding else []) == list(found) and (not finding or found[finding]["severity"] == severity), found


def test_a_place_not_there_at_the_start_is_recorded_without_a_finding(state):
    assert _one(state, result="absent", content=None) == {}
    assert any(row["detail"].get("result") == "absent" for row in audit.read_audit(limit=20) if row.get("event") == "sandbox_cover_lost")

