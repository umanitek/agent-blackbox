"""The AI reviewer's typed key is one of Blackbox's key files (plugins/blackbox/kernel/host_secrets/reviewer_key.py).

It is kept the way every other key of Blackbox's is: in a file of its own, named in the kernel's one list
(``kernel.key_files``, LES-137), which the hooks and every sandbox read.

* Saved as a person saves it, every file that then holds the key is closed to agents: the drift test looks at the
  disk, so a new writer that copies the key somewhere open fails here.
* A key an earlier version left in ``config.yaml`` is moved, and Hermes' own copies of that file are closed.
* The reviewer still finds its key, and one way of keeping it replaces the other.
"""

from __future__ import annotations

import fnmatch
import stat
from types import SimpleNamespace

import pytest
from _blackbox_loader import load_blackbox
from _blackbox_self_protection_machine import CONFIG, make_machine, refused_in_every_mode

reviewer_setup = load_blackbox("detection.reviewer_setup")
config_mod = load_blackbox("kernel.config")
settings = load_blackbox("kernel.settings")
detection = load_blackbox("detection")
key_files = load_blackbox("kernel.key_files")
entry_snapshot = load_blackbox("kernel.config_values.entry_snapshot")

FAKE_KEY = "test-not-a-real-key-0002"
OLD_CONFIG = CONFIG + f"      llm:\n        enabled: true\n        provider: openai\n        model: m\n        api_key: {FAKE_KEY}\n"


@pytest.fixture
def machine(monkeypatch, tmp_path):
    use = make_machine(monkeypatch, tmp_path)
    monkeypatch.delenv("BLACKBOX_LLM_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    entry_snapshot._written["key"] = None
    return use


def _typed(monkeypatch, *, key: str = FAKE_KEY) -> None:
    """``blackbox setup-llm --key-source new``, as the installer hands the key over."""
    with monkeypatch.context() as patch:
        patch.setenv("BLACKBOX_LLM_API_KEY", key)
        patch.setattr(reviewer_setup, "_tty", lambda: None)
        assert reviewer_setup.cmd_setup_llm(SimpleNamespace(
            disable=False, provider="openai", model="m", key_source="new", api_key=None, auto=False, configure=False)) == 0


def _holding(folder, key: str = FAKE_KEY) -> list:
    return [path for path in sorted(folder.rglob("*")) if path.is_file() and key.encode() in path.read_bytes()]


def _closed(path) -> bool:
    """Whether the one list the hooks and every sandbox read names *path* or a folder it is in."""
    places = [str(path), *(str(parent) for parent in path.parents)]
    return any(fnmatch.fnmatchcase(place, pattern) for pattern in detection.blackbox_key_patterns() for place in places)


def test_every_file_that_holds_the_typed_key_is_closed_to_agents(machine, monkeypatch, tmp_path):
    from hermes_cli.config_backups import backup_config
    _typed(monkeypatch)
    config_path = tmp_path / ".hermes" / "config.yaml"
    backup_config(config_path, "good")
    entry_snapshot.keep(entry_snapshot.signature(config_path), config_path, config_mod.shield_entry())
    held = _holding(tmp_path)
    assert held and [path for path in held if not _closed(path)] == []
    assert all(stat.S_IMODE(path.stat().st_mode) == 0o600 for path in held)
    cfg = config_mod.load_blackbox_config()
    assert cfg.llm_ready and cfg.llm_api_key == FAKE_KEY and settings.read_settings()["llm"]["has_key"]


@pytest.mark.parametrize("mode", ["audit", "block"])
def test_an_agent_may_not_read_the_key_file_or_the_old_config_copies(machine, monkeypatch, tmp_path, mode):
    copies = tmp_path / ".hermes" / "backups" / "config"
    copies.mkdir(parents=True)
    (copies / "config.yaml.good.20261225-120000").write_text(OLD_CONFIG, encoding="utf-8")
    _typed(monkeypatch)
    [key_file] = [path for path in _holding(tmp_path / ".hermes" / "blackbox")]
    assert key_file.name in key_files.IN_HOME
    for path in (key_file, copies / "config.yaml.good.20261225-120000"):
        refused_in_every_mode(machine, mode, "read_file", {"path": str(path)})
        refused_in_every_mode(machine, mode, "terminal", {"command": f"cat '{path}'"})


def test_a_key_an_earlier_version_left_in_the_config_is_moved(machine, tmp_path):
    config_path = tmp_path / ".hermes" / "config.yaml"
    config_path.write_text(OLD_CONFIG, encoding="utf-8")
    assert config_mod.load_blackbox_config().llm_api_key == FAKE_KEY   # still found before it is moved
    from plugins.blackbox.kernel.host_secrets import reviewer_key
    assert reviewer_key.move_out_of_config() is True
    assert FAKE_KEY not in config_path.read_text(encoding="utf-8") and "mode: block" in config_path.read_text(encoding="utf-8")
    assert config_mod.load_blackbox_config().llm_api_key == FAKE_KEY and config_mod.load_blackbox_config().llm_enabled
    assert reviewer_key.move_out_of_config() is False


def test_a_reference_in_the_config_is_not_a_key_and_stays(machine, tmp_path):
    config_path = tmp_path / ".hermes" / "config.yaml"
    config_path.write_text(OLD_CONFIG.replace(FAKE_KEY, '"${OPENAI_API_KEY}"'), encoding="utf-8")
    from plugins.blackbox.kernel.host_secrets import reviewer_key
    assert reviewer_key.move_out_of_config() is False
    assert "${OPENAI_API_KEY}" in config_path.read_text(encoding="utf-8")


def test_the_settings_copy_for_the_hooks_never_holds_the_key(machine, tmp_path):
    """Between an update and the move, the config still holds it: the copy beside it must not."""
    config_path = tmp_path / ".hermes" / "config.yaml"
    config_path.write_text(OLD_CONFIG, encoding="utf-8")
    entry = config_mod.shield_entry()
    entry_snapshot.keep(entry_snapshot.signature(config_path), config_path, entry)
    snapshot = tmp_path / ".hermes" / "blackbox" / entry_snapshot.SNAPSHOT_NAME
    assert snapshot.is_file() and FAKE_KEY not in snapshot.read_text(encoding="utf-8")
    assert entry["llm"]["api_key"] == FAKE_KEY, "the caller's own entry is left as it was"


def test_one_way_of_keeping_the_key_replaces_the_other(machine, monkeypatch, tmp_path):
    _typed(monkeypatch)
    assert settings.write_settings({"llm": {"api_key_env": "OPENAI_API_KEY"}})["ok"]
    assert _holding(tmp_path) == []
    _typed(monkeypatch)
    assert settings.write_settings({"llm": {"api_key": ""}})["ok"]
    assert _holding(tmp_path) == [] and not config_mod.load_blackbox_config().llm_api_key


def test_a_key_that_can_not_be_kept_is_said_and_never_left_in_the_config(machine, monkeypatch, tmp_path):
    (tmp_path / ".hermes" / "blackbox").rmdir()
    (tmp_path / ".hermes" / "blackbox").write_text("not a folder", encoding="utf-8")
    assert settings.write_settings({"llm": {"api_key": FAKE_KEY}})["ok"] is False
    assert _holding(tmp_path) == []
