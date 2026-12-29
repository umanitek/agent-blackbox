"""File Shield shows what Blackbox protects from install (BBD-018).

A fresh install read "Nothing protected yet" while ``~/.ssh/*``, ``.env``, ``*.pem`` and the other
default protected paths were already refused to every agent: the view listed only File Shield's own
list. The default paths are now rows of the same view, marked ``built_in`` and not removable there.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.shields.files import api, mode as files_mode, status
from plugins.blackbox.shields.shield_api import ShieldApiError


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / ".hermes" / "blackbox"))
    (tmp_path / ".hermes").mkdir()
    (tmp_path / ".hermes" / "config.yaml").write_text("blackbox: {}\n", encoding="utf-8")
    return tmp_path


def test_a_fresh_install_lists_the_default_protected_paths_as_built_in():
    view = api.protected_view(None)
    built_in = {row["item"]: row for row in view["items"] if row.get("built_in")}
    assert {"~/.ssh/*", ".env", "*.pem", "~/.aws/credentials"} <= set(built_in)
    assert built_in["*.pem"]["kind"] == "pattern"
    # Says what is enforced: a default path is flagged, not refused, in Audit mode.
    assert "flagged in Audit" in built_in["*.pem"]["enforced"]


def test_the_old_protected_read_keeps_its_shape_for_an_installed_companion_app():
    """The contract review: v1's ``ProtectedItem`` now gives ``enforced`` as a bool and its words as ``enforcement``,
    but the old read (``/api/shields/file-shield/api/protected``) is what an installed companion app reads, and the
    engine does not update it: a built-in row's ``enforced`` stays its words, and a row of the person's has no
    ``enforced`` or ``enforcement`` key."""
    api.protect(None, {"path": "~/Documents/Taxes"})
    view = api.protected_view(None)
    own = next(row for row in view["items"] if not row.get("built_in"))
    assert set(own) == {"item", "kind", "exists", "hits"}
    built_in = next(row for row in view["items"] if row.get("built_in"))
    assert built_in["enforced"] == "Refused in Block mode, flagged in Audit mode" and "enforcement" not in built_in
    assert set(built_in) == {"item", "kind", "exists", "hits", "built_in", "enforced"}
    with pytest.raises(ShieldApiError) as refused:   # not File Shield's to remove
        api.unprotect(None, {"path": "~/.aws/credentials"})
    assert refused.value.status == 400 and "by default" in str(refused.value)


def test_the_status_card_never_says_nothing_is_protected_while_the_defaults_are():
    from dataclasses import replace
    card = status.build(replace(files_mode.current(), enabled=True))
    texts = [row.text for section in card.sections for row in section.rows]
    assert "Nothing protected yet" not in texts and "~/.ssh/*" in texts
    defaults = next(section for section in card.sections if section.title == "Protected by default")
    assert "flagged in Audit" in defaults.help and "closed to every" not in defaults.help
