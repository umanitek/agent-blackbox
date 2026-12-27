"""While File Shield is OFF, the person's own protected items read as not protected (BB-410).

A person's own item is refused inside Blackbox's guard, which the File Shield switch turns off. The list read
(``front.protected_items()`` — the SDK and the dashboard page both go through it) worked ``enforced`` out from
``built_in`` alone, so an own item read "enforced" and "Refused in Audit and Block mode" even with the shield off,
while every agent read was in fact allowed — a protection shown as on while off (LES-166). Now the own items follow
the switch: off -> ``enforced`` False and the OWN_OFF words. The built-in items (the engine's ``protected_paths``)
are enforced from install whatever the switch says, so they are left exactly as they are.
"""

from __future__ import annotations

import pytest

from plugins.blackbox import shields
from plugins.blackbox.kernel import settings
from plugins.blackbox.shields.files import status


@pytest.fixture
def home(tmp_path, monkeypatch):
    """A home with one own protected item (``~/Taxes``) on File Shield's list."""
    place = tmp_path.resolve() / "home"
    (place / "Taxes").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(place))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    return place


def _persist(enabled: bool) -> None:
    assert settings._persist({"mode": "block", "shields": {"file-shield": {"enabled": enabled, "protected": ["~/Taxes"]}}})


def _own(items):
    own = [item for item in items if not item.built_in]
    assert len(own) == 1, own
    return own[0]


def test_an_own_item_is_enforced_in_every_mode_while_the_shield_is_on(home):
    _persist(True)
    own = _own(shields.protected_items())
    assert own.enforced is True and own.enforcement == status.OWN_ENFORCED


def test_an_own_item_reads_not_protected_while_the_shield_is_off(home):
    _persist(False)
    own = _own(shields.protected_items())
    assert own.enforced is False, "an own item is not refused while File Shield is off"
    assert own.enforcement == status.OWN_OFF


def test_the_built_in_items_are_left_alone_while_the_shield_is_off(home):
    # Blackbox protects the engine's protected_paths from install whatever the switch says, so they do not change.
    _persist(False)
    built_in = [item for item in shields.protected_items() if item.built_in]
    assert built_in, "expected some default-protected items"
    assert all(item.enforced is False and item.enforcement == status.DEFAULTS_ENFORCED for item in built_in)
