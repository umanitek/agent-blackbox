"""The ONE install-root rule (``kernel/config_values/install_roots``) both the hooks' guarded places
and the node homes read (review of FIX-0826, LES-137): a checkout is what the installer itself calls
its install root, ``pyproject.toml`` beside ``plugins/blackbox``; an installed copy's marker names one.
"""

from __future__ import annotations

from plugins.blackbox.kernel import config
from plugins.blackbox.kernel.config_values import install_roots, node_home


def test_a_checkout_is_the_installers_install_root(tmp_path):
    (tmp_path / "plugins" / "blackbox").mkdir(parents=True)
    assert not install_roots.is_checkout(tmp_path)   # no pyproject.toml: a Hermes home, not a checkout
    (tmp_path / "pyproject.toml").write_text("[project]\n", encoding="utf-8")
    assert install_roots.is_checkout(tmp_path)


def test_an_installed_copys_marker_names_its_root_and_a_relative_one_is_ignored(tmp_path, monkeypatch):
    plugin = tmp_path / "home" / ".hermes" / "plugins" / "blackbox"
    plugin.mkdir(parents=True)
    monkeypatch.setattr(install_roots, "PLUGIN_DIR", plugin)
    (plugin / install_roots.SOURCE_ROOT_MARKER).write_text(str(tmp_path / "agent-blackbox"), encoding="utf-8")
    assert install_roots.source_roots() == [tmp_path / "agent-blackbox"]
    (plugin / install_roots.SOURCE_ROOT_MARKER).write_text("agent-blackbox", encoding="utf-8")
    assert install_roots.source_roots() == []


def test_the_hooks_and_the_node_homes_read_the_same_roots(tmp_path, monkeypatch):
    """One definition: the hooks read config.source_roots, which IS the kernel function; the node
    homes follow the kernel function too."""
    assert config.source_roots is install_roots.source_roots
    root = tmp_path / "agent-blackbox"
    monkeypatch.setattr(install_roots, "source_roots", lambda: [root])
    assert node_home.install_root_homes() == (str(root / ".dkg"),)
