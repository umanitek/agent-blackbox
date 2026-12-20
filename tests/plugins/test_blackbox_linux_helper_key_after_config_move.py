"""The helper link's key is still found after the person moves their config folder.

Live finding BB-LINUX-094 (the Linux tester's rounds 9 and 10, integ/linux-round-7h 9320ef7d9b and
integ/linux-round-7j 3a9428cfb6, Ubuntu 24.04, real kernel). With ``XDG_CONFIG_HOME=~/cfg`` set in
``environment.d`` and a re-login, every sandboxed agent starts with no network ("rules not in
force"): the root helper writes no ready mark for the agent's scope. The dashboard's
``sandbox.network_rules()`` DOES list that scope's digest (round 10), so the rules exist; they never
reach the helper.

Why: on Linux ``system_helper.user_key_folder()`` builds the folder of the key that signs the
helper's plans from ``$XDG_CONFIG_HOME``. The installer wrote the key under ``~/.config/blackbox/
helper/plan.key`` (no ``XDG_CONFIG_HOME`` then); once the dashboard runs with the moved value it
looks in ``~/cfg/blackbox/helper/``, finds no key, and ``helper_link.signed`` serves the plan
unsigned. A paired helper obeys only signed plans, so it loads no agent rules (fail-closed: no
network). Round 10 found the key at ``/home/admin/.config/blackbox/helper/plan.key`` only.

Contract: with the key where the installer put it and ``XDG_CONFIG_HOME`` then moved, the dashboard
still reads that key (``helper_link.read_key``), so its plans stay signed. Red on cb9af39b0c.
"""

from __future__ import annotations

import os

from plugins.blackbox.kernel import system_helper
from plugins.blackbox.kernel.system_helper.platform import linux as linux_helper
from plugins.blackbox.shields import helper_link


def test_the_key_written_at_install_is_read_after_xdg_config_home_moves(tmp_path, monkeypatch):
    home = tmp_path.resolve() / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    # The Linux key folder, as on the droplet (this test may run on any OS).
    monkeypatch.setattr(system_helper, "user_key_folder", linux_helper.user_key_folder)
    installed = linux_helper.user_key_folder() / system_helper.KEY_FILE_NAME
    installed.parent.mkdir(parents=True)
    key = os.urandom(32)
    installed.write_bytes(key)
    os.chmod(installed, 0o600)
    assert helper_link.read_key() == key, "precondition: the installed key is read before the move"
    (home / "cfg").mkdir()
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / "cfg"))
    assert helper_link.read_key() == key, (
        f"after XDG_CONFIG_HOME moved the dashboard looks for the key at {helper_link.key_path()}, finds none and "
        "serves the helper unsigned plans: no agent rules load and every agent starts with no network (BB-LINUX-094)")


def test_the_installer_writes_the_key_to_one_fixed_place_and_moves_an_earlier_one_there(tmp_path):
    """BB-LINUX-094: the installer names one fixed key folder, ``~/.config/blackbox/helper``, whatever
    XDG_CONFIG_HOME says, and moves a key an earlier install left under a moved XDG_CONFIG_HOME."""
    import re
    import subprocess
    from pathlib import Path
    source = (Path(__file__).resolve().parents[2] / "scripts" / "blackbox-install.sh").read_text(encoding="utf-8")
    assert 'BLACKBOX_HELPER_KEY_DIR="$HOME/.config/blackbox/helper"' in source
    function = re.search(r"^move_helper_key_to_its_place\(\) \{.*?\n\}", source, re.DOTALL | re.MULTILINE).group(0)
    home = tmp_path / "home"
    legacy = home / "cfg" / "blackbox" / "helper"
    legacy.mkdir(parents=True)
    (legacy / "plan.key").write_bytes(b"k" * 32)
    script = "\n".join(["set -eu", "step() { :; }", f"HOME={home}", f"XDG_CONFIG_HOME={home}/cfg",
                        'BLACKBOX_HELPER_KEY_DIR="$HOME/.config/blackbox/helper"', function, "move_helper_key_to_its_place"])
    subprocess.run(["bash", "-c", script], check=True, env={"PATH": "/usr/bin:/bin"})
    assert (home / ".config" / "blackbox" / "helper" / "plan.key").read_bytes() == b"k" * 32
    assert not (legacy / "plan.key").exists()
    subprocess.run(["bash", "-c", script], check=True, env={"PATH": "/usr/bin:/bin"})   # nothing left to move: a no-op


def test_both_the_fixed_key_folder_and_the_xdg_one_are_closed_to_agents(tmp_path, monkeypatch):
    """Review residual on 055fcebb0a: the hooks work out the key folder in the HOOK's environment,
    whose XDG_CONFIG_HOME can differ from the dashboard's. Both places a key may be read from are
    guarded, so an agent can neither plant nor remove a key in either (a planted key gives no trust,
    only a denial of service)."""
    from plugins.blackbox.detection.paths import guard_places
    home = tmp_path.resolve() / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / "cfg"))
    folders = [str(folder) for folder in linux_helper.user_key_folders()]
    assert folders == [str(home / ".config" / "blackbox" / "helper"), str(home / "cfg" / "blackbox" / "helper")]
    monkeypatch.setattr(system_helper, "user_key_folders", linux_helper.user_key_folders)
    guarded = guard_places.guarded_places()
    for folder in folders:
        assert folder in guarded, f"{folder} is not a protected place"
