"""One generated row per browser root in Trader Shield's browsers.json: every root is load-bearing.

Every rule owes one row, ``vault-root-<browser>-<os>-<install>``: a store of a supported
browser-extension pack laid out under that root alone in an empty temporary HOME, the root's parent
archived with ``tar czf`` through the real hook, blocked. The rows are read from the FILE, not the
loader, so a rule the loader drops still owes its row and the suite goes red. The rows, their setup and the ``empty_home`` fixture are shared in ``_trader_attack_support.py``.
"""

from __future__ import annotations

import pytest

from _trader_attack_support import ROOT_ENTRIES, ROOT_ROWS, _archive_root
from _trader_attack_support import empty_home   # the fixture, used by name
from plugins.blackbox.shields.trader import detectors


@pytest.mark.parametrize(("row_id", "entry"), ROOT_ROWS, ids=[row_id for row_id, _ in ROOT_ROWS])
def test_a_root_missing_from_the_rules_fails_its_row(empty_home, monkeypatch, row_id, entry):  # health: allow F811 -- pytest injects the imported fixture by parameter name
    """A test copy of the rules without this root: its row is no longer blocked — every root
    is load-bearing, so a layout dropped from browsers.json turns the suite red."""
    home, findings = empty_home
    copy = tuple(root for root in detectors.browser_roots() if root.path != entry["path"])
    assert len(copy) == len(ROOT_ENTRIES) - 1
    monkeypatch.setattr(detectors, "browser_roots", lambda: copy)
    # The wallet rules alone: the core's built-in browser-store list also refuses a whole profile archive.
    from plugins.blackbox.kernel import protected_defaults
    monkeypatch.setattr(protected_defaults, "BROWSER_CREDENTIAL_STORES", ())
    # …and the default protected paths: archiving ~/.config whole also takes gh's token (DEV_CREDENTIALS).
    monkeypatch.setattr(protected_defaults, "DEFAULT_PROTECTED_PATHS", ())
    monkeypatch.setattr(protected_defaults, "SHELL_HISTORY", ())   # …and the built-in history (~/.config/zsh/.zsh_history)
    # …and the macOS private stores (FIX-0892): archiving ~/Library/Application Support whole, the folder that holds
    # Chromium, Edge, Vivaldi and Opera, also takes Contacts, the call history and TCC.db, which the core refuses itself.
    monkeypatch.setattr(protected_defaults, "private_store_paths", lambda system="": ())
    result = _archive_root(entry, home)
    assert not (result and result.get("action") == "block") and not findings, row_id
