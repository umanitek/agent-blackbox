"""A recorded ``dkg_home`` becomes a protected place only when it is safe to guard (review of
FIX-0826, 2026-12-12; LES-PENDING-6e2af4).

``kernel.config.node_homes()`` feeds the hooks' places, their secret files and the agent sandbox.
Trusted as given, a ``dkg_home`` of ``~``, ``/`` or a relative value would make every layer guard the
person's whole home or the whole disk. Such a value is refused with one ERROR, and the default node
home plus the install root's ``.dkg`` stand in for it.
"""

from __future__ import annotations

import logging
import sys

import pytest

from plugins.blackbox.kernel import config, constants


@pytest.fixture
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("HERMES_HOME", str(real / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / ".hermes" / "blackbox"))
    monkeypatch.delenv("BLACKBOX_DKG_HOME", raising=False)
    (real / ".hermes").mkdir()
    try:   # each test sees its own first ERROR (the module notes a refused value once per process)
        from plugins.blackbox.kernel.config_values import node_home
        node_home._noted.clear()
    except ImportError:
        pass
    return real


def _record(home, value: str) -> None:
    (home / ".hermes" / "config.yaml").write_text(f'plugins:\n  entries:\n    blackbox:\n      dkg_home: "{value}"\n',
                                                  encoding="utf-8")


@pytest.mark.parametrize("value", ["~", "/", "relative/.dkg", "HERMES", "ABOVE-HOME", "LINK-TO-HOME",
                                   pytest.param("CASE-VARIANT", marks=pytest.mark.skipif(
                                       sys.platform != "darwin", reason="only macOS ignores case"))])
def test_an_unsafe_dkg_home_is_refused_and_logged(home, value, caplog):
    if value == "LINK-TO-HOME":   # a link spelled elsewhere that IS the home (review of b5b01cb620)
        (home.parent / f"{home.name}-link").symlink_to(home)
    value = {"HERMES": str(home / ".hermes"), "ABOVE-HOME": str(home.parent),
             "LINK-TO-HOME": str(home.parent / f"{home.name}-link"), "CASE-VARIANT": str(home).swapcase()}.get(value, value)
    _record(home, value)
    with caplog.at_level(logging.ERROR, logger=config.logger.name):
        homes = config.node_homes()
        config.node_homes()
    assert homes[0] == str(constants.blackbox_dkg_home())
    assert all(path.endswith(".dkg") or path == str(constants.blackbox_dkg_home()) for path in homes), homes
    for guarded in ("/", str(home), str(home.parent), str(home / ".hermes"), value):
        assert guarded not in homes, f"{value!r} made {guarded} a protected node home"
    errors = [record for record in caplog.records if record.levelno == logging.ERROR and "dkg_home" in record.getMessage()]
    assert len(errors) == 1, "a refused dkg_home is logged once as an ERROR"


def test_a_safe_dkg_home_is_kept(home, caplog):
    node = home / "agent-blackbox" / ".dkg"
    _record(home, str(node))
    with caplog.at_level(logging.ERROR, logger=config.logger.name):
        assert config.node_homes() == (str(node), str(constants.blackbox_dkg_home()))
    assert not [record for record in caplog.records if record.levelno == logging.ERROR]


def test_a_home_relative_dkg_home_below_the_home_is_kept(home):
    _record(home, "~/agent-blackbox/.dkg")
    assert config.node_homes()[0] == str(home / "agent-blackbox" / ".dkg")
