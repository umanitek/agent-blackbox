"""Agent timelines and the prompt text the person kept are closed to READS too, in every layer (security sweep of the
1.10 line, finding 10).

``$BLACKBOX_HOME/agent-hooks/instances/actions/*.jsonl`` holds every agent's timeline and, when the person kept it,
their prompts' text; the folder above holds the instance list (each agent's folder and names). The sandbox closed
Blackbox's home to writes only, and the hooks refused a read only when the person's own list named it (Block mode),
so a sandboxed agent read other agents' timelines and kept prompts with no audit row. The agent records folder
(``agent-hooks/instances``, ``kernel.protected_defaults.AGENT_TIMELINES``) is now one of Blackbox's built-in protected
places (``detection.blackbox_key_patterns``, one list every layer reads, LES-137): the hooks refuse a read in every
mode and every sandbox profile denies it. The rest of Blackbox's home stays readable.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from plugins.blackbox.detection.paths import guard_secrets
from plugins.blackbox.kernel import protected_defaults
from plugins.blackbox.shields.files import changes, mode as files_mode, sandbox

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access("/usr/bin/sandbox-exec", os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")


@pytest.fixture
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    timelines = real / "bb" / "agent-hooks" / "instances" / "actions"
    timelines.mkdir(parents=True)
    (timelines / "0123456789abcdef01234567.jsonl").write_text('{"text": "KEPT PROMPT"}\n', encoding="utf-8")
    (timelines.parent / "instances.json").write_text('{"cwd": "/Users/someone/secret-project"}\n', encoding="utf-8")
    (real / "bb" / "own-note.txt").write_text("AUDIT\n", encoding="utf-8")
    changes.reset()
    yield real
    changes.reset()


def _timeline(home) -> str:
    return str(home / "bb" / "agent-hooks" / "instances" / "actions" / "0123456789abcdef01234567.jsonl")


def test_the_agent_records_folder_is_one_kernel_place_the_store_keeps_its_records_in(home):
    from plugins.blackbox.agent_hooks.instances import store
    assert store.folder() == home / "bb" / "agent-hooks" / "instances"
    assert store.folder() == home.joinpath("bb", *protected_defaults.AGENT_TIMELINES)
    assert store._actions_path("some instance").parent == store.folder() / "actions"


def test_every_layer_closes_every_kernel_agent_record_place(home):
    """The drift guard (LES-137): each place in the kernel's one definition is closed by the hooks and by every
    sandbox profile (macOS's Seatbelt and Linux's render the same policy)."""
    place = str(home.joinpath("bb", *protected_defaults.AGENT_TIMELINES))
    assert place in guard_secrets.builtin_patterns()
    assert place in sandbox.policy(files_mode.build(enabled=True, protected=(), sandboxed=("codex",))).denied_folders


def test_the_instance_list_beside_the_timelines_is_closed_too(home):
    listing = str(home / "bb" / "agent-hooks" / "instances" / "instances.json")
    assert guard_secrets.reads_a_secret("terminal", {"command": f"cat {listing}"}) == guard_secrets.EVIDENCE


@pytest.mark.parametrize("args", [
    lambda path: ("terminal", {"command": f"cat {path}"}),
    lambda path: ("terminal", {"command": f"grep -h text {os.path.dirname(path)}/*.jsonl"}),
    lambda path: ("read_file", {"path": path}),
])
def test_the_hooks_refuse_a_read_of_a_timeline_in_every_mode(home, args):
    tool, call = args(_timeline(home))
    assert guard_secrets.reads_a_secret(tool, call) == guard_secrets.EVIDENCE


def test_the_rest_of_blackboxs_home_stays_readable_to_the_hooks(home):
    assert guard_secrets.reads_a_secret("terminal", {"command": f"cat {home / 'bb' / 'own-note.txt'}"}) == ""


def test_every_sandbox_profile_denies_the_agent_records_folder(home):
    places = sandbox.policy(files_mode.build(enabled=True, protected=(), sandboxed=("codex",)))
    assert str(home / "bb" / "agent-hooks" / "instances") in places.denied_folders


@REAL
def test_a_sandboxed_program_can_not_read_a_timeline_but_reads_the_rest_of_blackboxs_home(home):
    sandbox.sync(files_mode.build(enabled=True, protected=(), sandboxed=("codex",)))
    fake = home / "real-bin"
    fake.mkdir()
    (fake / "codex").write_text("#!/bin/sh\nfor f in \"$@\"; do cat \"$f\" 2>/dev/null || echo REFUSED; done\n", encoding="utf-8")
    (fake / "codex").chmod(0o755)
    listing = str(home / "bb" / "agent-hooks" / "instances" / "instances.json")
    done = subprocess.run([str(sandbox.launcher_dir() / "codex"), _timeline(home), listing, str(home / "bb" / "own-note.txt")],
                          capture_output=True, text=True, timeout=30, check=False,
                          env={"PATH": f"{sandbox.launcher_dir()}:{fake}:/usr/bin:/bin", "HOME": str(home),
                               "BLACKBOX_HOME": str(home / "bb")})
    assert done.stdout.split() == ["REFUSED", "REFUSED", "AUDIT"], done.stderr


def test_the_agent_records_folder_is_closed_before_it_exists(tmp_path, monkeypatch):
    """Security review CI1: on a fresh install the first agent session can start before the first instance record is
    written. The place is listed whether or not the folder exists yet (Seatbelt denies a path that does not exist), so
    a folder made later is never readable to a session whose profile was built first."""
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    (real / "bb").mkdir()
    place = str(real.joinpath("bb", *protected_defaults.AGENT_TIMELINES))
    assert not os.path.exists(place)
    assert place in guard_secrets.builtin_patterns()
    assert place in sandbox.policy(files_mode.build(enabled=True, protected=(), sandboxed=("codex",))).denied_folders


@REAL
def test_a_session_started_before_the_first_record_can_not_read_the_records_made_after(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    (real / "bb").mkdir()
    changes.reset()
    sandbox.sync(files_mode.build(enabled=True, protected=(), sandboxed=("codex",)))   # the folder does not exist yet
    timelines = real / "bb" / "agent-hooks" / "instances" / "actions"
    timelines.mkdir(parents=True)
    (timelines / "0123456789abcdef01234567.jsonl").write_text('{"text": "KEPT PROMPT"}\n', encoding="utf-8")
    fake = real / "real-bin"
    fake.mkdir()
    (fake / "codex").write_text("#!/bin/sh\nfor f in \"$@\"; do cat \"$f\" 2>/dev/null || echo REFUSED; done\n", encoding="utf-8")
    (fake / "codex").chmod(0o755)
    done = subprocess.run([str(sandbox.launcher_dir() / "codex"), str(timelines / "0123456789abcdef01234567.jsonl")],
                          capture_output=True, text=True, timeout=30, check=False,
                          env={"PATH": f"{sandbox.launcher_dir()}:{fake}:/usr/bin:/bin", "HOME": str(real),
                               "BLACKBOX_HOME": str(real / "bb")})
    changes.reset()
    assert done.stdout.split() == ["REFUSED"], done.stderr
