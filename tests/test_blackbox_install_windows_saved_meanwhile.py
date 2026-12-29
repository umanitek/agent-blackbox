"""The person's ``config.yaml`` through a whole run of the Windows installer, a failed one too.

- Its access rights stay: every program that writes it swaps in a new file, Hermes's own command included.
- A rollback puts the file from before the run back only while nobody else saved it: a Block the person saved while the
  node was set up went back to Audit.
- Settings another program lost come back (the engine's own copy) before Hermes's command writes the file: that command's
  entry makes the loss look like the person's choice, and the defaults turned Block into Audit.

The installer's real ``Main`` and all its functions under PowerShell 7, with stand-ins for what needs the network, a node
or Windows. Real access rights are a Windows VM's to prove: here the file's permission bits stand in for them.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from plugins.blackbox.kernel import yaml_files
from tests.test_blackbox_install_windows_store_and_sync import PWSH, TEXT, _function

REPO = Path(__file__).resolve().parents[1]
MAIN = TEXT[TEXT.index("\nfunction Main {") + 1:]
STANDS_IN = ("Test-MachineMemory", "Test-Git", "Resolve-Python", "Test-NodeJs", "Resolve-Repo", "Install-PythonEnv", "Install-Dkg",
             "Sync-Ruleset", "Register-BlackboxStartupTasks", "Test-Install", "Write-InstallManifest", "Start-BlackboxDashboard",
             "Show-NextSteps", "Write-Banner", "Undo-InstallCheckout", "Invoke-BlackboxDkgControl")
AUDIT = "# my own note\nmodel: mine\nplugins:\n  enabled: [blackbox]\n  entries:\n    blackbox:\n      mode: audit\n      auto_attach: false\n"
KEPT = {"mode": "block", "auto_attach": False, "protected_paths": ["C:\\work\\"]}
#: ``hermes plugins enable`` as far as the file goes: its lines set, and a new file, open to all, swapped in.
HERMES = """import os, sys
from pathlib import Path
from plugins.blackbox.kernel import yaml_files
path = Path(os.environ["TEST_CONFIG"])
if sys.argv[1:3] == ["plugins", "enable"]:
    data = yaml_files.load_for_edit(path)
    plugins = data.setdefault("plugins", {})
    plugins["enabled"] = ["blackbox"]
    plugins.setdefault("entries", {}).setdefault("blackbox", {})["allow_tool_override"] = False
    yaml_files.dump_yaml(path, data)
    os.chmod(path, 0o644)
"""
SAVES = """import os, sys
from pathlib import Path
from plugins.blackbox.kernel import yaml_files
path = Path(os.environ["TEST_CONFIG"])
data = yaml_files.load_for_edit(path)
data.setdefault("plugins", {}).setdefault("entries", {}).setdefault("blackbox", {})["mode"] = "block"
yaml_files.dump_yaml(path, data)
"""

pytestmark = pytest.mark.skipif(PWSH is None, reason="PowerShell (pwsh) is not installed")


def _install(tmp_path: Path, config: Path, *, saved_in: str = "", fails_at: str = "") -> subprocess.CompletedProcess[str]:
    """One run of the installer. *saved_in*: the step during which the person saves Block; *fails_at*: the step that fails."""
    home = tmp_path / "home"
    (tmp_path / "temp").mkdir()
    for name, code in (("hermes.py", HERMES), ("saves.py", SAVES)):
        (tmp_path / name).write_text(code, encoding="utf-8")
    hermes = tmp_path / "hermes"
    hermes.write_text(f"#!/bin/sh\nexec '{sys.executable}' '{tmp_path / 'hermes.py'}' \"$@\"\n", encoding="utf-8")
    hermes.chmod(0o755)
    names = dict.fromkeys(re.findall(r"^function ([A-Za-z0-9]+-[A-Za-z0-9]+)", TEXT, re.MULTILINE))
    steps = [f"function {name} {{ " + (f"& '{sys.executable}' '{tmp_path / 'saves.py'}'; " if name == saved_in else "")
             + ("exit 1 " if name == fails_at else "") + "}" for name in STANDS_IN]
    script = "\n".join([
        '$ErrorActionPreference = "Stop"', f"$HermesHome = '{config.parent}'; $BlackboxHome = Join-Path $HermesHome 'blackbox'",
        f"$DefaultRepoDir = '{home / 'agent-blackbox'}'; $RepoDir = '{REPO}'; $InstallerCheckoutDir = $DefaultRepoDir",
        "$DkgHome = Join-Path $DefaultRepoDir '.dkg'; $DkgCliDir = Join-Path $DefaultRepoDir 'dkg'; $DkgBin = Join-Path $DkgCliDir 'none'",
        f"$DkgDaemonUrl = 'http://127.0.0.1:9'; $BlackboxShimDir = '{home / 'bin'}'; $StartupTaskNames = @(); $SetupOnly = $false",
        "$SkipDkg = $false; $ContextGraphId = 'graph'; $GraphPeerId = 'peer'; $AutoAttachPromptSeconds = 1",
        "$script:MovedNode = $null; $script:InstallRecord = $null; $script:InstallCommitted = $false; $script:InstallIncomplete = $false",
        "$script:AddedUserPath = $null; $script:AddedNodePath = $null; $script:InstallLock = ''; $script:InstallLockMadeFolders = @()",
        "$InstallLockDir = Join-Path $BlackboxHome '.install.lock'", f"$VenvPython = '{sys.executable}'; $script:HermesBin = '{hermes}'",
        *(_function(name) for name in names if name != "Main"), *steps, "function Install-BlackboxCommand { }",
        "function Get-SettingsRights { if (Test-Path $env:TEST_CONFIG) { (Get-Item $env:TEST_CONFIG).UnixMode } else { '' } }",
        "function Restore-SettingsRights([string]$Rights) { if ($Rights -eq '-rw-------') { & chmod 600 $env:TEST_CONFIG } }", MAIN])
    file = tmp_path / "under-test.ps1"
    file.write_text(script, encoding="utf-8")
    env = {name: value for name, value in os.environ.items() if not name.startswith("BLACKBOX_")}
    return subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-File", str(file)], capture_output=True, text=True, timeout=90, check=False,
                          stdin=subprocess.DEVNULL, env={**env, "PYTHONPATH": str(REPO), "TEST_CONFIG": str(config), "TEMP": str(tmp_path / "temp"),
                                                         "TMPDIR": str(tmp_path / "temp")})


def _home(tmp_path: Path, content: str | None, *, kept: bool = False) -> Path:
    config = tmp_path / "home" / ".hermes" / "config.yaml"
    (config.parent / "blackbox").mkdir(parents=True)
    if content is not None:
        config.write_text(content, encoding="utf-8")
        config.chmod(0o600)
    if kept:
        (config.parent / "blackbox" / "settings-snapshot.json").write_text(
            json.dumps({"key": [0], "of": str(config), "entry": KEPT}), encoding="utf-8")
    return config


def _saved(config: Path) -> dict:
    return yaml_files.blackbox_entry(yaml_files.load_for_edit(config))


def test_the_settings_file_keeps_its_access_rights(tmp_path):
    config = _home(tmp_path, AUDIT)
    done = _install(tmp_path, config)
    assert done.returncode == 0 and "allow_tool_override" in _saved(config), done.stdout + done.stderr
    assert config.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("fails_at", ["Install-Dkg", "Test-Install"])   # before and after the installer's own writes
def test_a_rollback_leaves_what_the_person_saved_meanwhile_and_names_both_files(tmp_path, fails_at):
    config = _home(tmp_path, AUDIT)
    done = _install(tmp_path, config, saved_in="Install-Dkg", fails_at=fails_at)
    assert done.returncode == 1 and _saved(config)["mode"] == "block", done.stdout + done.stderr
    copies = [path for path in (tmp_path / "temp").rglob("copies/*") if path.is_file() and path.read_text(encoding="utf-8") == AUDIT]
    assert len(copies) == 1 and str(copies[0]) in done.stdout and f"{config} was changed" in done.stdout, done.stdout


def test_settings_first_saved_while_a_failed_install_ran_stay(tmp_path):
    config = _home(tmp_path, None)
    done = _install(tmp_path, config, saved_in="Install-Dkg", fails_at="Test-Install")
    assert done.returncode == 1 and config.exists() and _saved(config)["mode"] == "block", done.stdout + done.stderr


@pytest.mark.parametrize("content", [AUDIT, None], ids=["there before", "not there before"])
def test_a_rollback_undoes_what_the_installer_alone_wrote(tmp_path, content):
    config = _home(tmp_path, content)
    done = _install(tmp_path, config, fails_at="Test-Install")
    assert done.returncode == 1 and "Checked: the Blackbox program and your settings are as they were before this attempt." in done.stdout, done.stdout + done.stderr
    assert (config.read_text(encoding="utf-8") if config.exists() else None) == content
    assert list((tmp_path / "temp").glob("blackbox-install-*")) == []


@pytest.mark.parametrize("content", [None, "model: mine\n"], ids=["deleted", "made anew"])
def test_settings_another_program_lost_are_back_before_hermes_writes_the_file(tmp_path, content):
    config = _home(tmp_path, content, kept=True)
    done = _install(tmp_path, config)
    assert done.returncode == 0, done.stdout + done.stderr
    assert {key: _saved(config).get(key) for key in KEPT} == KEPT, done.stdout
    assert "settings are back" in done.stdout


def test_lost_settings_with_no_copy_are_said(tmp_path):
    config = _home(tmp_path, "model: mine\n")
    (config.parent / "blackbox" / "install-manifest").mkdir()
    done = _install(tmp_path, config)
    assert done.returncode == 0 and "no copy of them was kept" in done.stdout, done.stdout + done.stderr
