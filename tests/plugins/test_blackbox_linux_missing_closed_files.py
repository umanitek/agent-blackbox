"""On Linux every file the agent sandbox closes is closed even when it does not exist yet.

Security finding (LOOP-002 cycle 76, map N5 depth 2: the Linux agent sandbox). The Linux launcher
closes a place by mounting over it when the agent starts (helper/src/platform/linux/sandbox plan.rs);
a place missing at that moment gets no mount, so the agent can create it. Round 6 and G62.2 answered
this for run-later settings with empty no-op placeholders (``placeholders.wanted``), but only files
in ``NOOP_FILES`` and the refused run-later settings get one. The sandbox's own policy also closes
Hermes' ``.env`` (credentials Hermes loads outside the sandbox) and the agents' hook settings files
(``own_places``), and those get no placeholder: when one is missing at start the sandboxed agent may
create it, and Hermes or the agent reads it later outside the sandbox. Among them are files those
agents RUN: OpenCode's Blackbox plugin file and Cline's hook scripts. (The shell files of G62.2 are
fixed on their own branch and left out here.) On macOS
the Seatbelt rule names the path whether or not the file exists, so this is Linux only.

Contract: for a home where the policy's closed files do not exist yet, ``placeholders.wanted`` returns
a placeholder for every file the policy closes to writing (``no_write_files``). Red on fcc7e81d31.
Unit level on any OS; the write itself needs a live Linux run (the OS tester's schedule).

The fix (linux/missing-closed-files): each placeholder holds that file's "no hooks" form
(``agent_placeholders``), made for the agents ON this machine (an absent agent's folder would make
it look installed). Further contracts: a drift test over every closed file, the forms read as
absence, and Blackbox's own hook installer replaces a placeholder and never counts it as installed.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

from plugins.blackbox.kernel import agent_hosts
from plugins.blackbox.shields.files import mode as files_mode, sandbox
from plugins.blackbox.shields.files.sandbox import platform
from plugins.blackbox.shields.files.sandbox.platform.linux import agent_placeholders, placeholders


def _policy():
    return sandbox.policy(files_mode.build(enabled=True, protected=(), sandboxed=("claude-code",)))


@pytest.fixture
def every_agent(monkeypatch):
    """A machine where every agent in the catalogue is installed."""
    monkeypatch.setattr(agent_hosts.Host, "installed", lambda self, home: True)


@pytest.fixture
def no_agent(monkeypatch):
    monkeypatch.setattr(agent_hosts.Host, "installed", lambda self, home: False)


@pytest.fixture
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    (real / ".hermes" / "blackbox").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("HERMES_HOME", str(real / ".hermes"))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    monkeypatch.setattr(platform, "startup_places", lambda folder: ([], [], []))
    return real


@pytest.mark.parametrize("place", [".hermes/.env", ".hermes/config.yaml", ".hermes/cache/plugin-catalog.json", ".claude/settings.json", ".cursor/hooks.json",
                                   ".config/opencode/plugin/blackbox.js", "Documents/Cline/Hooks/PreToolUse"])
def test_a_closed_file_missing_at_start_is_still_closed(home, every_agent, place):
    places = sandbox.policy(files_mode.build(enabled=True, protected=(), sandboxed=("claude-code",)))
    path = str(home / place)
    assert path in places.no_write_files, f"precondition: the policy closes {place}"
    _folders, made = placeholders.wanted(places, str(home))
    assert path in made, f"{place} is closed only if it exists: a sandboxed agent may create it on Linux"


def test_every_closed_file_has_a_placeholder_form_drift(home, every_agent):
    """DRIFT (LES-137): every file the policy closes to writing — shell startup, every agent's hook
    and switch files, Hermes' settings — gets a placeholder when missing. A new closed file with no
    known "no hooks" form fails here instead of staying creatable inside the sandbox."""
    places = _policy()
    _folders, made = placeholders.wanted(places, str(home))
    # A file with no safe form is named with its reason in placeholders.NO_PLACEHOLDER (the window
    # managers' configs, the tool start files); every other closed file must get its placeholder.
    named = {os.path.join(str(home), name) for name in placeholders.NO_PLACEHOLDER}
    missing = [path for path in places.no_write_files if not os.path.lexists(path) and path not in made and path not in named]
    assert missing == [], f"closed files with no placeholder: {missing}"


def test_an_absent_agent_gets_no_placeholder_and_no_folder(home, no_agent, tmp_path):
    """An agent not on this machine: its folder (its install sign) is never made; Hermes' are."""
    places = _policy()
    made = placeholders.ensure(places, str(home), tmp_path / "m.json")
    assert not (home / ".cursor").exists() and not (home / "Documents").exists() and not (home / ".claude").exists()
    assert str(home / ".hermes" / ".env") in made and str(home / ".hermes" / "config.yaml") in made


def test_each_form_reads_as_the_files_absence(home, every_agent, tmp_path):
    made = placeholders.ensure(_policy(), str(home), tmp_path / "m.json")
    catalogue = str(home / ".hermes" / "cache" / "plugin-catalog.json")   # empty: Hermes reads no saved copy and fetches again
    assert Path(catalogue).read_text(encoding="utf-8") == ""
    from hermes_cli import plugin_catalog
    assert plugin_catalog._stale_live_cache(Path(catalogue)) is None and plugin_catalog._live_cache_path() == Path(catalogue)
    json_files = [path for path in made if path.endswith(".json") and path != catalogue]
    assert json_files, "the agents' settings and hooks files"
    for path in json_files:
        document = json.loads(Path(path).read_text(encoding="utf-8"))
        assert document.get("hooks", {}) == {}, path
    assert json.loads((home / ".cursor" / "hooks.json").read_text(encoding="utf-8")) == {"version": 1, "hooks": {}}
    script = home / "Documents" / "Cline" / "Hooks" / "PreToolUse"
    assert script.stat().st_mode & 0o777 == agent_placeholders.RUN_MODE
    ran = subprocess.run(["/bin/sh", str(script)], input='{"preToolUse": {}}', capture_output=True, text=True, check=True)
    assert json.loads(ran.stdout) == {"cancel": False}
    assert (home / ".hermes" / ".env").read_text(encoding="utf-8") == ""
    # Review: an EMPTY config.yaml read as version 0 and skipped Hermes' migrations; the stamp reads as current.
    from hermes_cli.config import DEFAULT_CONFIG
    from hermes_cli.config_version_stamp import read_config_version_stamp
    assert (home / ".hermes" / "config.yaml").read_text(encoding="utf-8") == f"_config_version: {DEFAULT_CONFIG['_config_version']}\n"
    stamp, latest = read_config_version_stamp()
    assert stamp == latest, (stamp, latest)
    for plugin in (".config/opencode/plugin/blackbox.js", ".config/opencode/plugins/blackbox/index.js", "Documents/Cline/Plugins/blackbox.js"):
        assert agent_hosts.PLACEHOLDER_MARK in (home / plugin).read_text(encoding="utf-8"), plugin


def test_blackboxs_hook_installer_replaces_a_placeholder_and_never_counts_it_installed(home, every_agent, tmp_path):
    """A Cline placeholder script is not "the person's own script": installing Blackbox's hooks
    replaces it (it would otherwise leave that event unhooked), and until then it is not Blackbox's hook."""
    from plugins.blackbox.agent_hooks.protect import own_files
    placeholders.ensure(_policy(), str(home), tmp_path / "m.json")
    cline = agent_hosts.BY_ID["cline"]
    assert own_files.installed_commands(cline, home) == [], "a placeholder is never Blackbox's hook installed"
    invocations = {event: (["/usr/bin/true"], "/usr/bin/true") for event in cline.events}
    result = own_files.install(cline, home, invocations)
    assert result.ok and not result.error, result
    assert all("Blackbox Agent Hooks" in (home / "Documents/Cline/Hooks" / event).read_text(encoding="utf-8") for event in cline.events)
    assert len(own_files.installed_commands(cline, home)) >= len(cline.events)


def test_an_uninstall_takes_back_the_agent_placeholders_still_untouched(home, every_agent, tmp_path):
    manifest = tmp_path / "m.json"
    made = placeholders.ensure(_policy(), str(home), manifest)
    (home / ".claude" / "settings.json").write_text('{"model": "mine"}\n', encoding="utf-8")
    gone = placeholders.remove(manifest, str(home))
    assert (home / ".claude" / "settings.json").exists(), "the person's own settings stay"
    for path in (home / ".cursor" / "hooks.json", home / "Documents" / "Cline" / "Hooks" / "PreToolUse", home / ".hermes" / ".env"):
        assert str(path) in made and str(path) in gone and not path.exists(), path


def test_the_launcher_is_handed_every_placeholder_to_make_at_each_start(home, every_agent, monkeypatch):
    """BB-LINUX-PENDING-7649fb (HIGH, Linux tester's cycle 5): a placeholder the person deleted after
    the last sync (~/.bash_profile, ~/.ssh/rc) was creatable by the next agent, and their next ssh
    login ran it. The policy now names EVERY placeholder with its contents and mode, so the launcher
    makes the missing ones at each start; only for a launcher whose probe says it reads the lines."""
    from plugins.blackbox.shields.files.sandbox.platform.linux import probe as launcher_probe, profile
    places = _policy()
    monkeypatch.setattr(launcher_probe, "probe", lambda *args, **kwargs: {"placeholders": True})
    lines = profile.render(places, home=str(home)).splitlines()
    files = {line.rsplit(" ", 1)[1]: line.split(" ")[1:3] for line in lines if line.startswith("placeholder ")}
    _folders, wanted = placeholders.wanted(places, str(home))
    assert set(wanted) <= set(files), "every placeholder, made or not, reaches the launcher"
    rc_mode, rc_hex = files[str(home / ".hermes" / ".env")]
    assert rc_mode == "644" and bytes.fromhex(rc_hex) == b""
    cline_mode, cline_hex = files[str(home / "Documents/Cline/Hooks/PreToolUse")]
    assert cline_mode == "755" and agent_hosts.PLACEHOLDER_MARK.encode() in bytes.fromhex(cline_hex)
    monkeypatch.setattr(launcher_probe, "probe", lambda *args, **kwargs: {})
    assert not any(line.startswith("placeholder") for line in profile.render(places, home=str(home)).splitlines()), \
        "an older launcher is never handed a line it refuses"


def test_a_placeholder_past_the_launchers_bound_is_never_handed_to_it(home, every_agent, monkeypatch):
    """Review: the launcher refuses the whole policy for one placeholder over 4096 bytes."""
    from plugins.blackbox.shields.files.sandbox.platform.linux import probe as launcher_probe, profile
    monkeypatch.setattr(launcher_probe, "probe", lambda *args, **kwargs: {"placeholders": True})
    monkeypatch.setattr(placeholders, "form", lambda path, home, known=None: ("x" * (profile.MAX_PLACEHOLDER_BYTES + 1), 0o644))
    lines = profile.render(_policy(), home=str(home)).splitlines()
    assert not any(line.startswith("placeholder ") for line in lines)
