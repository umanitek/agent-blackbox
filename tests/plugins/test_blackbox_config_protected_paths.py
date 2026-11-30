"""A malformed ``protected_paths`` keeps the default list (review 2026-11-26, finding 10).

A scalar (``protected_paths: ~/.ssh/*`` — a list written without its dash) was read as an empty
list, so the defaults went too, Blackbox's own state among them. Only a real list replaces them;
an explicit empty list still clears them.
"""

from __future__ import annotations

from plugins.blackbox.kernel.config import default_protected_paths, load_blackbox_config


def test_a_scalar_keeps_the_defaults():
    assert load_blackbox_config(entry={"protected_paths": "~/.ssh/*"}).protected_paths == default_protected_paths()


def test_a_list_replaces_them_and_an_empty_one_clears_them():
    assert load_blackbox_config(entry={"protected_paths": ["~/.ssh/*"]}).protected_paths == ("~/.ssh/*",)
    assert load_blackbox_config(entry={"protected_paths": []}).protected_paths == ()


def test_the_defaults_protect_blackboxs_own_folders_where_this_install_keeps_them(tmp_path, monkeypatch):
    """FIX-0572: the defaults named ~/.hermes/blackbox/* and ~/.hermes/plugins/blackbox/* written
    out; an engine whose home is elsewhere showed folders that did not exist, and reads of its real
    state were not refused."""
    from plugins.blackbox.detection.paths.protected import touches
    home = tmp_path / "home"
    engine = home / "Library" / "Application Support" / "Blackbox" / "hermes"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(engine))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    defaults = default_protected_paths()
    assert "~/Library/Application Support/Blackbox/hermes/blackbox/*" in defaults
    assert "~/Library/Application Support/Blackbox/hermes/plugins/blackbox/*" in defaults
    assert not any(".hermes/" in path for path in defaults)
    assert touches("read_file", {"path": str(engine / "blackbox" / "allowlist.json")}, list(defaults))
