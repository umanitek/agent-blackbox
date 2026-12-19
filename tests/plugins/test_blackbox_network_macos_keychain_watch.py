"""A person's keychain replaced by another is a HIGH alert (what the macOS sandbox leaves to the watch,
private security finding (2026-12-14); the root helper's ``observe/keychains.rs`` marks each
keychain by its DbBlob signature, which a save keeps and a replacement changes).

The helper's side is proven by its own Rust tests (a save is quiet; a replacement, garbage, and a forged
same-size same-mtime rename are changes). Here: the plugin accepts the helper's event and says it plainly.
"""

from __future__ import annotations

import time

from plugins.blackbox.shields.network.monitor import system_report
from plugins.blackbox.shields.network.respond import startup_items

EVENT = {"kind": "persistence-changed", "item_kind": "keychain", "id": "/Users/p/Library/Keychains/login.keychain-db",
         "label": "login.keychain-db", "program": "", "mark": "signature:" + "22" * 16}


def test_the_helpers_keychain_event_is_accepted_whole():
    now = time.time()
    kept = system_report.validate({"watching": False, "events": [EVENT]}, now)["events"][0]
    assert kept["item_kind"] == "keychain" and kept["mark"] == EVENT["mark"]


def test_a_replaced_keychain_is_high_and_said_plainly():
    assert startup_items.grade(EVENT, None) == "high"
    assert startup_items.grade({**EVENT, "kind": "persistence-new"}, None) == "high"
    # The review (d): a delete can not be refused in the sandbox (saving's rename is the same unlink), so it is loud
    assert startup_items.grade({**EVENT, "kind": "persistence-removed"}, None) == "high"
    assert startup_items.text_of({**EVENT, "kind": "persistence-removed"}, None).startswith("Keychain removed: “login.keychain-db”")
    text = startup_items.text_of(EVENT, None)
    assert text.startswith("Keychain replaced by a different keychain: “login.keychain-db”") and "Startup item" not in text
    assert "restore the keychain from Time Machine" in text, "the way back (no second copy is kept: the PM's decision)"
