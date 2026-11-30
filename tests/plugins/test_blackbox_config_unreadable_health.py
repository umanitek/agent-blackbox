"""A config.yaml that cannot be read is said, not silently ignored (FIX-0586).

The protective part already worked: Blackbox keeps the last good settings while the file cannot
be read. But nothing told the person their edit was not applied. Health now carries an ACTION
item naming the error (its line), which goes away with the next good read.
"""

from __future__ import annotations

from types import SimpleNamespace

from plugins.blackbox.kernel import health
from plugins.blackbox.kernel.config_values import saved_entry

GOOD = "plugins:\n  entries:\n    blackbox:\n      mode: block\n"
BROKEN = "plugins:\n  entries:\n    blackbox:\n      mode: [block\n"


def _health_now() -> list[health.HealthItem]:
    inputs = health.gather(SimpleNamespace(), SimpleNamespace(counts=lambda: {"ioc": 5}), True, None, {}, 0.0)
    return [item for item in health.operator_health(inputs) if item.message.startswith("config.yaml")]


def test_a_broken_config_keeps_the_last_good_settings_and_says_so(tmp_path, monkeypatch):
    config = tmp_path / "config.yaml"
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    saved_entry.forget()
    config.write_text(GOOD, encoding="utf-8")
    assert saved_entry.read()["mode"] == "block" and _health_now() == []
    config.write_text(BROKEN, encoding="utf-8")
    assert saved_entry.read()["mode"] == "block"                     # the last good settings stand
    [item] = _health_now()
    assert item.klass is health.HealthClass.ACTION and "line" in item.message
    assert "last good settings" in item.message
    config.write_text(GOOD, encoding="utf-8")
    saved_entry.read()
    assert _health_now() == []                                        # fixed: the item goes
