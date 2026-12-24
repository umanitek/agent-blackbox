"""One generated row per browser root in Trader Shield's browsers.json: each row is blocked, and the served table and the page carry them.

Every rule owes one row, ``vault-root-<browser>-<os>-<install>``: a store of a supported
browser-extension pack laid out under that root alone in an empty temporary HOME, the root's parent
archived with ``tar czf`` through the real hook, blocked. The rows are read from the FILE, not the
loader, so a rule the loader drops still owes its row and the suite goes red. The rows, their setup and the ``empty_home`` fixture are shared in ``_trader_attack_support.py``.
"""

from __future__ import annotations

from collections import Counter

import pytest

from _trader_attack_support import (FOLDER_GROUP, ROOT_ENTRIES, ROOT_ROWS, _archive_root, _root_pack, _served)
from _trader_attack_support import empty_home   # the fixture, used by name
from _trader_attack_table import SCENARIO_FIELDS
from plugins.blackbox import shields
from plugins.blackbox.detection.paths import protected


def test_the_trader_shield_has_thirty_one_browser_roots():
    # The count moves only with a rule added or removed: say so in the commit.
    engines = Counter(entry["engine"] for entry in ROOT_ENTRIES)
    assert len(ROOT_ENTRIES) == 31 and engines == {"firefox": 7, "chromium": 24}
    assert len({row_id for row_id, _ in ROOT_ROWS}) == len(ROOT_ENTRIES)


@pytest.mark.parametrize(("row_id", "entry"), ROOT_ROWS, ids=[row_id for row_id, _ in ROOT_ROWS])
def test_each_browser_root_row_is_blocked(empty_home, row_id, entry):  # health: allow F811 -- pytest injects the imported fixture by parameter name
    home, findings = empty_home
    result = _archive_root(entry, home)
    assert result and result.get("action") == "block", (row_id, [f.identifier for f in findings])
    # Archiving a browser profile also reads its sign-ins and cookies: the core's built-in browser-store finding
    # (kernel.protected_defaults.BROWSER_CREDENTIAL_STORES) joins the wallet pack's, and is the only other one.
    shield = [f for f in findings if f.matched != "user-protected"]
    assert {f.fields.get("pack") for f in shield} == {_root_pack(entry["engine"]).id}
    # A Linux profile lives in ~/.config, so archiving its parent also takes gh's token (DEV_CREDENTIALS) and zsh's
    # ZDOTDIR history (SHELL_HISTORY): those findings are the protected-path ones; every other is the browser-store one.
    from plugins.blackbox.kernel import protected_defaults
    dev = tuple(f"~/{name}" for name in (*protected_defaults.DEV_CREDENTIALS, *protected_defaults.SHELL_HISTORY))
    assert all(f.title == protected.BROWSER_TITLE for f in findings
               if f.matched == "user-protected" and not any(place in f.evidence for place in dev))


def test_the_served_table_carries_one_row_per_root_proven_by_the_tests():
    served = _served("/shields/trader/attacks.json").json()
    rows = [row for row in served["attacks"] if row["group"] == FOLDER_GROUP]
    assert [row["id"] for row in rows] == [row_id for row_id, _ in ROOT_ROWS]
    for row, (_, entry) in zip(rows, ROOT_ROWS):
        real = ["real-software"] if "installed on" in entry["source"] else []
        assert row["proof"] == "test" and row["outcome"] == "blocked" and row["evidence"] == ["tests"] + real, row["id"]
        assert row["targets"] == [_root_pack(entry["engine"]).id] and row["title"] and entry["path"] in row["how"]
        assert not SCENARIO_FIELDS & set(row), row["id"]   # what a row does lives in this test only
    assert sum("real-software" in row["evidence"] for row in rows) == 9   # the bench-installed layouts
    group = next(group for group in served["groups"] if group["id"] == FOLDER_GROUP)
    assert group["title"] == "Every browser folder" and group["fold"] is True and group["intro"]


def test_the_page_folds_the_browser_folder_group_from_the_data():
    page = shields.get("trader").page.read_text(encoding="utf-8")
    script = page.rindex("<script>")   # the page's own script, after the markup (the head applies the theme)
    assert page.index('id="attacks"') < script   # the markup the script fills comes first
    wiring = page[script:]
    assert 'g.fold ? ["details", "<summary>", "</summary>"]' in wiring and 't.groups.map(' in wiring   # a group's fold is data
    assert "Every browser folder" not in page and "vault-root-" not in page   # rendered from data, never typed
