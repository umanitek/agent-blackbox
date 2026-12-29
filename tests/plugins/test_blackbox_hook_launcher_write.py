"""The hook launcher (``agent-hooks/python``) is written aside and renamed into place, like every other file of the
runner's folder (LES-167; the engine SDK's whole-branch review, finding 5).

Every hooked agent executes the launcher, at any moment. Rewritten in place, a hook starting during the write ran a cut
script: an empty ``sh`` script exits 0, so the agent's call passed unjudged and nothing said so. A shell also reads a
script it is running by offset, so an in-place write changes the script under a hook already running (LES-339).
"""

from __future__ import annotations

import os
import stat
import subprocess
import sys
import threading

import pytest

from plugins.blackbox import agent_hooks

pytestmark = pytest.mark.skipif(os.name == "nt", reason="a POSIX shell script")

REWRITES = 300


@pytest.fixture
def pythons(monkeypatch, tmp_path):
    """The launcher's interpreters, as a list the test changes: each change makes the next install rewrite it."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    named = [sys.executable]
    monkeypatch.setattr(agent_hooks.launcher, "pythons", lambda: list(named))
    return named


def test_a_hook_that_starts_while_the_launcher_is_rewritten_reads_a_whole_script(pythons):
    launcher = agent_hooks.launcher.write()
    done, cut = threading.Event(), []

    def hooks_starting() -> None:
        while not done.is_set():
            text = launcher.read_text(encoding="utf-8")
            if not (text.startswith("#!/bin/sh\n") and text.endswith("says so\n")):
                cut.append(len(text))

    readers = [threading.Thread(target=hooks_starting) for _ in range(2)]
    for reader in readers:
        reader.start()
    try:
        for turn in range(REWRITES):
            pythons[:] = [f"/gone/{turn}/python3", sys.executable]
            agent_hooks.launcher.write()
    finally:
        done.set()
        for reader in readers:
            reader.join(10)
    assert cut == []


def test_a_running_launcher_keeps_the_script_it_started(pythons):
    launcher = agent_hooks.launcher.write()
    with launcher.open(encoding="utf-8") as running:   # as the shell holds it
        before = launcher.read_text(encoding="utf-8")
        pythons[:] = ["/gone/python3", sys.executable]
        agent_hooks.launcher.write()
        assert running.read() == before
    assert launcher.read_text(encoding="utf-8") != before


@pytest.mark.parametrize("umask", [0o002, 0o022, 0o077], ids=oct)
def test_the_launcher_runs_and_only_its_owner_may_write_it_whatever_the_umask(pythons, umask):
    before = os.umask(umask)
    try:
        launcher = agent_hooks.launcher.write()
    finally:
        os.umask(before)
    mode = stat.S_IMODE(launcher.stat().st_mode)
    assert mode & stat.S_IXUSR and not mode & (stat.S_IWGRP | stat.S_IWOTH), oct(mode)
    ran = subprocess.run([str(launcher), "-c", "import os; os.write(3, b'1'); print('ran')"], capture_output=True, text=True, timeout=60, check=False)
    assert ran.stdout == "ran\n", ran.stderr


def test_an_unchanged_launcher_a_group_could_write_is_narrowed(pythons):
    launcher = agent_hooks.launcher.write()
    launcher.chmod(0o775)
    agent_hooks.launcher.write()
    assert stat.S_IMODE(launcher.stat().st_mode) == 0o755
