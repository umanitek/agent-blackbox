"""The Windows installer never loses what a person set (the macOS/Linux half: ``test_blackbox_config_comments.py``).

``blackbox-install.ps1`` opened Hermes's ``config.yaml`` with "w" twice: empty for a moment, then written piece by piece.
A running dashboard that read that moment as "no settings" wrote its own over them, and an upgrade lost the person's
mode, protected folders and rules (2026-12-27, seen on macOS and Linux; the Windows code was the same). It also read the
file in the machine's own code page, took a damaged node ``config.json`` for an empty one, and its rollback deleted a
file before it copied the saved one back.

These run the installer's OWN functions, and the Python inside them, under PowerShell 7. What needs a real Windows (a
file another program holds open refuses the rename) is the Windows VM's to prove.
"""

from __future__ import annotations

import json
import os
import re
import sys
import threading
from pathlib import Path

import pytest

from tests import test_blackbox_install_windows_rollback as rollback
from tests.test_blackbox_install_windows_store_and_sync import PWSH, _function, _pwsh, _write_config

REPO = Path(__file__).resolve().parents[1]
PERSONS = ("# my own note\nmodel: mine\nname: Zoë 日本\nplugins:\n  entries:\n    blackbox:\n      mode: block\n"
           "      protected_folders:\n        - C:\\work\n")
DAMAGED = {"empty": b"", "comments only": b"# nothing yet\n", "cut off": b"model: [a,\n", "a list": b"- a\n",
           "not UTF-8": b"\xff\xfem\x00"}

pytestmark = pytest.mark.skipif(PWSH is None, reason="PowerShell (pwsh) is not installed")


def _home(tmp_path: Path, content: bytes) -> Path:
    config = tmp_path / "hermes" / "config.yaml"
    config.parent.mkdir()
    config.write_bytes(content)
    return config


def _configure(tmp_path: Path, step: str, env: dict[str, str] | None = None):
    """*step* run with the installer's settings functions loaded and this repository's Hermes as their Python."""
    (tmp_path / "temp").mkdir(exist_ok=True)
    names = ("Stop-UnreadableSettings", "Invoke-SettingsPython", "Get-BlackboxSettings", "Get-BlackboxMode", "Set-BlackboxMode", "Enable-AndConfigure",
             "Restore-LostSettings", "Get-SettingsDigest", "Get-SettingsRights", "Restore-SettingsRights", "Invoke-OwnSettingsStep", "Test-SettingsSavedMeanwhile")
    return _pwsh(tmp_path, [
        f"$env:TEMP = '{tmp_path / 'temp'}'", f"$VenvPython = '{sys.executable}'", f"$HermesHome = '{tmp_path / 'hermes'}'",
        f"$HermesBin = 'Fake-Hermes'; function Fake-Hermes {{ Add-Content -LiteralPath '{tmp_path / 'hermes-ran'}' -Value 'x'; $global:LASTEXITCODE = 0 }}",
        "$DkgDaemonUrl = 'http://127.0.0.1:9320'; $DkgHome = '/x/.dkg'; $DkgBin = '/x/dkg'; $ContextGraphId = 'graph'",
        f"$GraphPeerId = 'peer'; $RepoDir = '{tmp_path / 'no-checkout'}'",
        *(_function(name) for name in names), step, "'WENT-ON'"],
        env={"PYTHONPATH": str(REPO), **(env or {})})


def _settings(config: Path) -> dict:
    from plugins.blackbox.kernel import yaml_files
    return yaml_files.load_for_edit(config)


STEPS = {"defaults": "Enable-AndConfigure", "mode": "if (-not (Set-BlackboxMode 'block')) { 'NOT-SAVED' }"}


@pytest.mark.parametrize("step", STEPS.values(), ids=STEPS)
def test_the_settings_file_is_swapped_in_whole_and_everything_in_it_stays(tmp_path, step):
    """A program that has the file open still reads the old one whole; read as UTF-8 whatever the machine's code page."""
    config = _home(tmp_path, PERSONS.encode())
    with open(config, encoding="utf-8") as open_before:
        done = _configure(tmp_path, step, {"LC_ALL": "C", "PYTHONUTF8": "0", "PYTHONCOERCECLOCALE": "0"})
        assert open_before.read() == PERSONS, done.stdout + done.stderr
    assert "WENT-ON" in done.stdout and "NOT-SAVED" not in done.stdout, done.stdout + done.stderr
    after = _settings(config)
    blackbox = after["plugins"]["entries"]["blackbox"]
    assert (after["model"], after["name"]) == ("mine", "Zoë 日本") and "# my own note" in config.read_text(encoding="utf-8")
    assert blackbox["mode"] == "block" and list(blackbox["protected_folders"]) == ["C:\\work"]
    assert blackbox["block_severity"] == "critical"
    assert [path.name for path in config.parent.iterdir()] == ["config.yaml"]


@pytest.mark.parametrize("step", STEPS.values(), ids=STEPS)
@pytest.mark.parametrize("content", DAMAGED.values(), ids=DAMAGED)
def test_settings_that_cannot_be_read_stop_the_install_and_are_not_written(tmp_path, step, content):
    config = _home(tmp_path, content)
    done = _configure(tmp_path, step)
    assert config.read_bytes() == content, done.stdout
    assert done.returncode == 1 and "WENT-ON" not in done.stdout, done.stdout + done.stderr
    assert str(config) in done.stdout and "was not changed" in done.stdout
    assert not (tmp_path / "hermes-ran").exists()   # stopped before Hermes's own command could write it


def test_a_file_found_empty_for_a_moment_is_read_again(tmp_path):
    config = _home(tmp_path, b"")
    ready = tmp_path / "temp" / "started"
    done_writing = threading.Event()

    def the_other_program():
        while not ready.exists() and not done_writing.wait(0.05):
            pass
        done_writing.wait(1.5)   # longer than the installer needs to reach its first read, shorter than it waits
        config.write_text(PERSONS, encoding="utf-8")
    writer = threading.Thread(target=the_other_program)
    writer.start()
    try:
        done = _configure(tmp_path, f"Set-Content -LiteralPath '{ready}' -Value 'x'; Enable-AndConfigure")
    finally:
        done_writing.set()
        writer.join()
    assert "WENT-ON" in done.stdout, done.stdout + done.stderr
    assert _settings(config)["model"] == "mine" and _settings(config)["plugins"]["entries"]["blackbox"]["mode"] == "block"


def test_a_change_made_while_the_installer_writes_is_kept(tmp_path):
    """The other program saves between the installer's read and its rename: the installer reads again."""
    config = _home(tmp_path, PERSONS.encode())
    hook = tmp_path / "hook"
    hook.mkdir()
    (hook / "sitecustomize.py").write_text(
        "import os, pathlib\nreal, once = os.fsync, pathlib.Path(__file__).with_name('done')\n"
        "def fsync(fd):\n    real(fd)\n    if not once.exists():\n        once.touch()\n"
        f"        pathlib.Path({str(config)!r}).write_text({PERSONS.replace('model: mine', 'model: newer')!r}, encoding='utf-8')\n"
        "os.fsync = fsync\n", encoding="utf-8")
    done = _configure(tmp_path, "Enable-AndConfigure", {"PYTHONPATH": f"{hook}{os.pathsep}{REPO}"})
    assert (hook / "done").exists() and "WENT-ON" in done.stdout, done.stdout + done.stderr
    assert _settings(config)["model"] == "newer" and "dkg_url" in _settings(config)["plugins"]["entries"]["blackbox"]


def test_a_home_without_settings_gets_the_defaults(tmp_path):
    (tmp_path / "hermes").mkdir()
    done = _configure(tmp_path, "Enable-AndConfigure")
    assert "WENT-ON" in done.stdout, done.stdout + done.stderr
    assert _settings(tmp_path / "hermes" / "config.yaml")["plugins"]["entries"]["blackbox"]["mode"] == "audit"


# The node's config.json.

@pytest.mark.parametrize("content", [b"", b'{"name": "mine", "sto', b"[]"], ids=["empty", "cut off", "a list"])
def test_a_damaged_node_config_stops_the_install_and_is_not_written(tmp_path, content):
    dkg_home = tmp_path / "dkg"
    dkg_home.mkdir()
    (dkg_home / "config.json").write_bytes(content)
    written = _write_config(tmp_path, dkg_home, busy=[])
    assert (dkg_home / "config.json").read_bytes() == content and written.returncode == 1, written.stdout + written.stderr
    chosen = _pwsh(tmp_path, [
        f"$DkgHome = '{dkg_home}'; $StoreBackend = 'oxigraph'", "function Get-BlackboxHelper { }", "function Use-BlackboxOxigraph { }",
        *(_function(name) for name in ("Stop-UnreadableSettings", "Read-BlackboxNodeConfig")),
        _function("Initialize-BlackboxStore"), "$null = Initialize-BlackboxStore", "'WENT-ON'"])
    assert chosen.returncode == 1 and "WENT-ON" not in chosen.stdout, chosen.stdout + chosen.stderr
    for done in (written, chosen):
        assert str(dkg_home / "config.json") in done.stdout and "was not changed" in done.stdout


def test_the_node_config_is_swapped_in_whole(tmp_path):
    dkg_home = tmp_path / "dkg"
    dkg_home.mkdir()
    config, before = dkg_home / "config.json", json.dumps({"name": "Zoë", "mine": 1})
    config.write_text(before, encoding="utf-8")
    with open(config, encoding="utf-8") as open_before:
        done = _write_config(tmp_path, dkg_home, busy=[])
        assert open_before.read() == before, done.stdout + done.stderr
    after = json.loads(config.read_text(encoding="utf-8"))
    assert (after["name"], after["mine"], after["apiPort"]) == ("Zoë", 1, 9320)
    assert sorted(path.name for path in dkg_home.iterdir()) == ["auth.token", "config.json"]


# The rollback.

def _upgrade(tmp_path: Path) -> tuple[Path, Path]:
    home = tmp_path / "home"
    plugin = home / ".hermes" / "plugins" / "blackbox"
    plugin.mkdir(parents=True)
    (plugin / "old.py").write_text("old\n", encoding="utf-8")
    (home / ".hermes" / "config.yaml").write_text(PERSONS, encoding="utf-8")
    return home, home / ".hermes" / "config.yaml"


BREAK = """
Start-InstallRecord
Invoke-OwnSettingsStep { Set-Content -LiteralPath (Join-Path $HermesHome 'config.yaml') -Value 'model: half new' }
Set-Content -LiteralPath (Join-Path $HermesHome 'plugins/blackbox/new.py') -Value 'new'
"""


def test_a_rollback_swaps_the_saved_file_in_and_leaves_nothing_beside_it(tmp_path):
    home, config = _upgrade(tmp_path)
    ready = f"""{BREAK}
$open = [IO.File]::Open((Join-Path $HermesHome 'config.yaml'), 'Open', 'Read', 'ReadWrite,Delete')
try {{ Undo-Install; $script:InstallCommitted = $true }} finally {{
    'OPEN=' + (New-Object IO.StreamReader $open).ReadToEnd().Trim() }}
"""
    done = rollback._run(home, ready)
    assert "OPEN=model: half new" in done.stdout, done.stdout + done.stderr   # the open file was never cut or emptied
    assert config.read_text(encoding="utf-8") == PERSONS and "Checked: the Blackbox program and your settings are as they were before this attempt." in done.stdout
    assert rollback._tree(home / ".hermes") == {"config.yaml", "plugins", "plugins/blackbox", "plugins/blackbox/old.py"}


def test_a_rollback_that_cannot_copy_deletes_nothing_and_keeps_the_saved_copies(tmp_path):
    """A full disk: what is there stays, and the person is told where their own copy is."""
    home, config = _upgrade(tmp_path)
    done = rollback._run(home, BREAK + "function Copy-Item { throw 'the disk is full' }\nexit 1")
    assert config.read_text(encoding="utf-8").strip() == "model: half new", done.stdout + done.stderr
    assert (config.parent / "plugins" / "blackbox" / "old.py").exists()
    assert "config.yaml (not restored)" in done.stdout
    kept = re.search(r"saved copies are kept in (\S+)", done.stdout)
    assert kept is not None and PERSONS in [path.read_text(encoding="utf-8") for path in Path(kept[1]).rglob("*") if path.is_file()]


def test_a_copy_saved_while_the_file_was_empty_is_never_put_over_the_persons_settings(tmp_path):
    home, config = _upgrade(tmp_path)
    config.write_bytes(b"")
    body = """
Start-InstallRecord
Set-Content -LiteralPath (Join-Path $HermesHome 'config.yaml') -Value 'model: mine'
exit 1
"""
    done = rollback._run(home, body)
    assert config.read_text(encoding="utf-8").strip() == "model: mine", done.stdout + done.stderr
