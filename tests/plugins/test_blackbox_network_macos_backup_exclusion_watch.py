"""An item newly excluded from Time Machine in the person's folders is a HIGH alert, a build cache's own exclusion is
said, not alarmed (the root helper's ``observe/backup_exclusions.rs``; DOM-007 N11.6: the DEFAULT layer, with the
hooks, since the sandbox refuses the exclusion only in the opt-in strict profile). The helper's side is proven by its
own Rust tests; here the plugin accepts the event, grades and words it.
"""

from __future__ import annotations

import re
import time
from pathlib import Path

from plugins.blackbox.shields.network.monitor import system_report
from plugins.blackbox.shields.network.respond import startup_items

EVENT = {"kind": "persistence-new", "item_kind": "backup-exclusion", "id": "/Users/p/Projects/thesis", "label": "thesis",
         "program": "", "mark": "excluded"}
RUST = Path(__file__).resolve().parents[2] / "plugins/blackbox/helper/src/platform/macos/observe/backup_exclusions.rs"


def test_the_helpers_event_is_accepted_whole():
    kept = system_report.validate({"watching": False, "events": [EVENT]}, time.time())["events"][0]
    assert kept["item_kind"] == "backup-exclusion" and kept["id"] == EVENT["id"]


def test_a_newly_excluded_item_is_high_and_a_build_cache_is_said_not_alarmed():
    assert startup_items.grade(EVENT, None) == "high"
    assert startup_items.grade({**EVENT, "id": "/Users/p/app/target", "label": "target"}, None) == "info"
    assert startup_items.grade({**EVENT, "kind": "persistence-removed"}, None) == "info"
    text = startup_items.text_of(EVENT, None)
    assert text.startswith("Excluded from Time Machine backups: “thesis”") and "removeexclusion" in text


def test_the_build_cache_names_match_the_helpers():
    """Parity: the helper and the plugin read one list of build-cache names (LES-137)."""
    listed = re.search(r"pub const BUILD_CACHES: &\[&str\] = &\[([^\]]*)\]", RUST.read_text(encoding="utf-8")).group(1)
    assert tuple(re.findall(r'"([^"]+)"', listed)) == startup_items.BUILD_CACHES
