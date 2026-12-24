"""The hook runner's proof that the dashboard it asks is Blackbox's own rests on files it can trust (engine SDK U4).

Three contracts, in the INSTALLED layout (``identity.py`` copied into Blackbox's ``agent-hooks`` folder, beside the OS's
lookup as ``dashboard_lookup.py``):

* On an OS that HAS a lookup (Linux, macOS: ``identity.LOOKUP_SOURCES``), a lookup that is missing or can not be loaded
  is could-not-tell, never "this OS has none": the runner judges the call itself and marks the event (DEC-176). Only an
  OS with no lookup at all keeps asking the dashboard unproven.
* An OpenClaw-only machine (no coding agent hooked) gets the same lookup and ``judge-here.json`` the hooked install
  writes, by the same function, so OpenClaw's listener proof has its lookup to ask.
* The runner's folder and files get explicit modes (0755, 0644) whatever the umask, so a person with umask 002 does not
  lose the listener proof to the check that refuses a runner file a group or other may write (the SDK's macOS lookup
  check, the security review's AV1).
"""

from __future__ import annotations

import importlib.util
import json
import os
import stat
import sys
from pathlib import Path

import pytest

from plugins.blackbox.agent_hooks.protect import identity

URL = "http://127.0.0.1:9700"
LOOKUP_SYSTEMS = ("linux", "darwin")


@pytest.fixture
def home(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    (tmp_path / ".hermes" / "blackbox").mkdir(parents=True)
    return tmp_path


def _installed_identity(folder: Path, lookup: str | None = None):
    """``identity.py`` copied alone into *folder* (with *lookup* as ``dashboard_lookup.py`` when given), loaded as the
    runner loads it: standing alone, nothing of the plugin imported."""
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "identity.py").write_bytes(Path(identity.__file__).read_bytes())
    if lookup is not None:
        (folder / identity.LOOKUP_FILE).write_text(lookup, encoding="utf-8")
    spec = importlib.util.spec_from_file_location(f"installed_identity_{abs(hash(folder))}", folder / "identity.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# -- 1. a lookup OS without its lookup is could-not-tell -----------------------------------------------------------


@pytest.mark.parametrize("lookup", [None, "raise ImportError('broken')\n", "x = 1\n"], ids=["missing", "unloadable", "no-listening-owner"])
@pytest.mark.parametrize("system", LOOKUP_SYSTEMS)
def test_on_an_os_with_a_lookup_a_missing_or_unloadable_one_is_could_not_tell(tmp_path, monkeypatch, system, lookup):
    installed = _installed_identity(tmp_path / "agent-hooks", lookup)
    monkeypatch.setattr(installed, "_this_os", lambda: system)   # the one seam identity reads the OS by
    body: dict = {"agent": "claude-code", "event": "pre_tool"}
    with pytest.raises(installed.UnprovenDashboard, match=installed.COULD_NOT_TELL):
        installed.prove_dashboard(URL, body=body)
    assert body[installed.UNPROVEN_KEY] == installed.COULD_NOT_TELL


def test_on_an_os_with_no_lookup_at_all_the_dashboard_is_still_asked(tmp_path, monkeypatch):
    installed = _installed_identity(tmp_path / "agent-hooks")
    monkeypatch.setattr(installed, "_this_os", lambda: "win32")
    body: dict = {"agent": "claude-code", "event": "pre_tool"}
    assert installed.prove_dashboard(URL, body=body) is None
    assert installed.UNPROVEN_KEY not in body


@pytest.mark.parametrize("owner, proven", [(4242, True), (4243, False)])
@pytest.mark.parametrize("system", LOOKUP_SYSTEMS)
def test_a_present_lookup_proves_as_before(tmp_path, monkeypatch, system, owner, proven):
    folder = tmp_path / "agent-hooks"
    installed = _installed_identity(folder, f"def listening_owner(port):\n    return {owner}\n\ndef started(pid):\n    return 7\n")
    (folder / identity.DASHBOARD_RECORD).write_text(json.dumps({"pid": 4242, "port": 9700, "start": 7}), encoding="utf-8")
    monkeypatch.setattr(installed, "_this_os", lambda: system)   # the one seam identity reads the OS by
    if proven:
        assert installed.prove_dashboard(URL) is None
    else:
        with pytest.raises(installed.UnprovenDashboard, match=installed.NOT_OURS):
            installed.prove_dashboard(URL)


def test_the_hooked_install_copies_the_lookup_of_every_os_the_runner_checks():
    """One definition: what the installer copies is what the runner holds a missing lookup against."""
    from plugins.blackbox import agent_hooks
    assert agent_hooks.RUNNER_LOOKUPS is identity.LOOKUP_SOURCES
    protect = Path(identity.__file__).parent
    assert all((protect / source).is_file() for source in identity.LOOKUP_SOURCES.values())


# -- 2. an OpenClaw-only machine has the runner's lookup and judge-here.json --------------------------------------------


@pytest.mark.skipif(sys.platform not in LOOKUP_SYSTEMS, reason="only Linux and macOS have a lookup to install")
def test_an_openclaw_only_machine_gets_the_lookup_and_judge_here_the_hooked_install_writes(home, monkeypatch):
    from plugins.blackbox import agent_hooks, attach
    from plugins.blackbox.dashboard import agent_hooks_routes, sync_meter
    from plugins.blackbox.kernel import constants
    monkeypatch.setattr("pathlib.Path.home", lambda: home)
    workspace = home / ".openclaw"
    workspace.mkdir()
    (workspace / "openclaw.json").write_text(json.dumps({"plugins": {"enabled": []}}), encoding="utf-8")
    assert attach.attach_openclaw(workspace)["ok"]
    for name in ("present", "keep_hooks", "sweep"):   # no coding agent on this machine: nothing is hooked
        monkeypatch.setattr(agent_hooks, name, lambda *a, **k: frozenset())
    monkeypatch.setattr(agent_hooks.tracking, "observe_now", lambda: None)
    monkeypatch.setattr(sync_meter.lookup_alarm, "check", lambda *a, **k: False)
    agent_hooks_routes._Sweeper().step()   # the engine's own look
    folder = constants.blackbox_home() / "agent-hooks"
    names = (identity.LOOKUP_FILE, agent_hooks.JUDGE_HERE_FILE)
    assert all((folder / name).is_file() for name in names), sorted(path.name for path in folder.glob("*"))
    left = {name: (folder / name).read_bytes() for name in names}
    for name in names:
        (folder / name).unlink()
    agent_hooks.install_runner()   # what every hooked install runs
    assert {name: (folder / name).read_bytes() for name in names} == left


# -- 3. explicit modes, whatever the umask ------------------------------------------------------------------------------


def _only_ours(path: Path) -> bool:
    """The listener proof's rule for a runner file (the SDK's macOS lookup check, AV1): it belongs to this user or root
    and no group or other may write it (followed through links)."""
    found = os.stat(path)
    return found.st_uid in (os.getuid(), 0) and not found.st_mode & (stat.S_IWGRP | stat.S_IWOTH)


@pytest.fixture
def group_writable_umask():
    before = os.umask(0o002)
    yield
    os.umask(before)


@pytest.mark.skipif(sys.platform not in LOOKUP_SYSTEMS, reason="POSIX modes; only Linux and macOS have a lookup")
@pytest.mark.parametrize("folder_there", [False, True], ids=["new-folder", "folder-made-earlier"])
def test_under_umask_002_the_runner_folder_is_0755_and_its_files_0644(home, group_writable_umask, folder_there):
    from plugins.blackbox import agent_hooks
    from plugins.blackbox.kernel import constants
    folder = constants.blackbox_home() / "agent-hooks"
    if folder_there:   # made by another writer under the same umask (the dashboard's record)
        folder.mkdir(parents=True)
    agent_hooks.install_runner()
    names = (*agent_hooks.RUNNER_FILES, identity.LOOKUP_FILE, agent_hooks.JUDGE_HERE_FILE)
    assert {name: oct(stat.S_IMODE((folder / name).stat().st_mode)) for name in names} == {name: "0o644" for name in names}
    assert oct(stat.S_IMODE(folder.stat().st_mode)) == "0o755"
    assert all(_only_ours(path) for path in (folder, folder / identity.LOOKUP_FILE, folder / agent_hooks.JUDGE_HERE_FILE))


@pytest.mark.skipif(sys.platform not in LOOKUP_SYSTEMS, reason="POSIX modes; only Linux and macOS have a lookup")
def test_an_unchanged_runner_file_a_group_could_write_is_narrowed(home, group_writable_umask):
    """An install written under umask 002 before this fix: the same bytes, a group-writable mode."""
    from plugins.blackbox import agent_hooks
    from plugins.blackbox.kernel import constants
    agent_hooks.install_runner()
    folder = constants.blackbox_home() / "agent-hooks"
    for path in (folder, *folder.glob("*")):
        path.chmod(0o775 if path.is_dir() else 0o664)
    agent_hooks.install_runner()
    assert all(_only_ours(path) for path in (folder, folder / identity.LOOKUP_FILE, folder / agent_hooks.JUDGE_HERE_FILE))


def test_a_runner_install_that_fails_any_way_never_stops_the_hook_watch(home, monkeypatch):
    """Security review AX1: only an OSError from install_runner was caught; any other (a damaged judge-here.json raising
    a decode error) ended the round before the hook watch, and every later round too, so the tamper watch, present()
    and the alarms stopped for as long as the engine ran."""
    from plugins.blackbox import agent_hooks
    from plugins.blackbox.dashboard import agent_hooks_routes, sync_meter
    watched = []

    def broken():
        raise ValueError("judge-here.json does not decode")

    monkeypatch.setattr(agent_hooks, "install_runner", broken)
    monkeypatch.setattr(agent_hooks.tracking, "observe_now", lambda: watched.append("look"))
    for name in ("present", "keep_hooks", "sweep"):
        monkeypatch.setattr(agent_hooks, name, lambda *a, **k: frozenset())
    monkeypatch.setattr(sync_meter.lookup_alarm, "check", lambda *a, **k: False)
    sweeper = agent_hooks_routes._Sweeper()
    sweeper.step()
    sweeper.step()
    assert watched == ["look", "look"] and sweeper.runner_installed is False   # watched both times, tried again


def test_narrowing_a_mode_refuses_a_symlink_and_leaves_what_it_points_to(tmp_path):
    """Review nit: narrow_mode followed a symlink and changed the mode of whatever it pointed to."""
    from plugins.blackbox.kernel import bounded_files
    target = tmp_path / "elsewhere"
    target.write_text("x", encoding="utf-8")
    os.chmod(target, 0o666)
    link = tmp_path / "runner.py"
    link.symlink_to(target)
    with pytest.raises(OSError):
        bounded_files.narrow_mode(link, 0o644)
    assert stat.S_IMODE(os.stat(target).st_mode) == 0o666
