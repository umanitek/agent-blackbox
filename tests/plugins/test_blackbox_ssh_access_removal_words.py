"""What the person is told about a key they asked removed (BB-235): the event said "Something other than Blackbox changed
SSH's configuration" for a removal that failed, and for one that worked. The rows are the helper's own (daemon/access.rs
``removals``), kept and read back through the real store."""

from __future__ import annotations

import pytest
from _blackbox_loader import load_blackbox

KEY = "SHA256:JVPv1u94KipntOOz1gh4qgLjt5xQfyiASs1b32cMnvU"
events = load_blackbox("shields.network.ssh_access.events")


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setattr(events.constants, "blackbox_home", lambda: tmp_path)


def _told(what: str, **fields: str) -> dict:
    events.note({"kind": "ssh_config_changed", "ts": 1.0, "what": what, **fields})
    return events.recent()[0]


def test_a_failed_removal_says_the_key_is_still_there_and_to_delete_the_line_by_hand():
    told = _told("could not be removed: Read-only file system (os error 30)", user="ops", fingerprint=KEY)
    assert KEY in told["text"] and "ops" in told["text"] and "Read-only file system" in told["text"]
    assert "still there" in told["text"] and "authorized_keys" in told["text"] and "by hand" in told["text"]
    assert "Flag level" in told["text"], "at Flag an unapproved key still gets in"
    assert "other than Blackbox" not in told["text"] and told["severity"] == "high"


@pytest.mark.parametrize("what", ["could not be removed: no line holding it was found in the account's own keys files",
                                  "removed 0 line(s) at the person's request"])   # the second: a helper from before BB-235
def test_a_removal_that_found_no_line_never_says_the_key_is_there_nor_that_it_worked(what):
    told = _told(what, user="ops", fingerprint=KEY)
    assert "could not remove" in told["text"] and "no line" in told["text"] and told["severity"] == "high"
    assert "is still there:" not in told["text"] and "Check that file" in told["text"] and "you asked" not in told["text"]


def test_a_removal_that_worked_is_said_as_the_person_s_own():
    told = _told("removed 1 line(s) at the person's request", user="ops", fingerprint=KEY)
    assert KEY in told["text"] and "you asked" in told["text"] and "other than Blackbox" not in told["text"]
    assert told["severity"] == "info", "not an alarm"


def test_a_change_from_outside_keeps_its_words():
    told = _told("sshd's files were changed outside Blackbox; put back")
    assert told["text"].startswith("Something other than Blackbox changed SSH's configuration") and told["severity"] == "high"
