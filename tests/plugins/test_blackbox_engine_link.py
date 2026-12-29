"""Paths Blackbox writes for later go through the caller's stable engine link (FIX-0560, LES-179).

A caller that ships the engine runs it through a link that stays put (``<data>/engine``) while
what it points at is replaced. The interpreter's own launcher resolves that link, so every path
written from ``sys.executable`` / ``sys.prefix`` named the copy an update deletes: after one,
the hook launcher found no Python and every call passed in Block. ``kernel.engine_link`` maps a
path inside the link's target back under the link, for every writer, in every later process.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from plugins.blackbox import agent_hooks, setup
from plugins.blackbox.agent_hooks import judge_python
from tests.plugins._blackbox_installer_shell import functions_with_callees

INSTALL_SH = Path(setup.__file__).with_name("blackbox-install.sh")


@pytest.fixture
def linked_engine(tmp_path, monkeypatch):
    """A replaceable engine copy, the stable link to it, and this process running FROM the copy."""
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "hermes-home"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "blackbox-home"))
    copy = tmp_path / "app" / "Contents" / "Resources" / "engine"
    python = copy / "venv" / "bin" / "python3"
    python.parent.mkdir(parents=True)
    python.write_text("#!/bin/sh\n", encoding="utf-8")
    python.chmod(0o755)
    (copy / "venv" / "bin" / "hermes").write_text("#!/bin/sh\n", encoding="utf-8")
    link = tmp_path / "data" / "engine"
    link.parent.mkdir()
    link.symlink_to(copy)
    monkeypatch.setenv("BLACKBOX_ENGINE_LINK", str(link))   # what the caller names it in (kernel.engine_link.ENV)
    monkeypatch.setattr(sys, "executable", str(python))
    monkeypatch.setattr(sys, "prefix", str(copy / "venv"))
    return copy, link


def test_a_path_inside_the_copy_is_written_through_the_link_and_others_are_left_alone(linked_engine, tmp_path):
    from plugins.blackbox.kernel import engine_link
    copy, link = linked_engine
    assert engine_link.stable(str(copy / "venv" / "bin" / "python3")) == str(link / "venv" / "bin" / "python3")
    assert engine_link.stable(str(copy)) == str(link)
    assert engine_link.stable("/usr/bin/python3") == "/usr/bin/python3"


def test_setup_records_the_link_so_later_processes_without_it_map_the_same(linked_engine, monkeypatch):
    from plugins.blackbox.kernel import engine_link
    copy, link = linked_engine
    assert engine_link.remember() == str(link)
    monkeypatch.delenv(engine_link.ENV)                       # a service or the hook watch, started later
    assert engine_link.stable(str(copy / "venv")) == str(link / "venv")


def test_the_installer_is_handed_the_engine_through_the_link(linked_engine):
    _copy, link = linked_engine
    env = setup.setup_environment(base={})
    assert env["VENV_DIR"] == str(link / "venv")
    assert env["HERMES_BIN"] == str(link / "venv" / "bin" / "hermes")


def test_the_hook_launcher_names_the_engines_python_through_the_link(linked_engine, monkeypatch):
    copy, link = linked_engine
    monkeypatch.setattr(judge_python, "judgement_pythons", lambda: [str(copy / "venv" / "bin" / "python3")])
    text = agent_hooks.launcher.write().read_text(encoding="utf-8")
    assert str(link / "venv" / "bin" / "python3") in text
    # The copy is named only as a resolved base interpreter the sender check believes (FIX-0935 review);
    # a real environment's Python resolves out of the engine copy to its base interpreter.
    believed = agent_hooks.launcher.believed_pythons()
    assert str(copy) not in text.replace(" ".join(believed), "")


def test_the_installers_services_name_node_through_the_link(linked_engine, tmp_path):
    """A folder inside the copy is written through the link; any other folder exactly as given,
    a link elsewhere included (a Homebrew-style ``bin`` link is never resolved)."""
    copy, link = linked_engine
    (copy / "node" / "bin").mkdir(parents=True)
    elsewhere = tmp_path / "brew-bin"
    elsewhere.symlink_to(tmp_path / "data")
    script = functions_with_callees(INSTALL_SH.read_text(encoding="utf-8"), ["through_engine_link"])
    out = subprocess.run(["bash", "-c", f"{script}\nthrough_engine_link {copy}/node/bin; through_engine_link {elsewhere}"],
                         capture_output=True, text=True, timeout=30, check=True,
                         env={"BLACKBOX_ENGINE_LINK": str(link), "PATH": "/usr/bin:/bin", "BLACKBOX_HOME": "/nonexistent"})
    assert out.stdout.split() == [f"{link}/node/bin", str(elsewhere)]


def test_a_hermes_found_on_path_inside_the_copy_is_handed_over_through_the_link(linked_engine, monkeypatch):
    """FIX-0577: an engine that keeps ``hermes`` in its own ``bin`` (not beside the interpreter) was
    found on PATH by its resolved path, so the services' launcher named the copy an update replaces."""
    copy, link = linked_engine
    (copy / "venv" / "bin" / "hermes").unlink()                 # nothing beside the interpreter
    (copy / "bin").mkdir()
    (copy / "bin" / "hermes").write_text("#!/bin/sh\n", encoding="utf-8")
    (copy / "bin" / "hermes").chmod(0o755)
    monkeypatch.setenv("PATH", f"{copy / 'bin'}:/usr/bin:/bin")
    assert setup.setup_environment(base={})["HERMES_BIN"] == str(link / "bin" / "hermes")


def test_without_an_engine_link_a_path_under_the_current_folder_is_written_as_given(tmp_path):
    """FIX-0615 (BB-010, Enterprise test fleet 2026-12-02): with no engine link, bash's `cd ""`
    succeeded and stayed in the installer's folder (the person's home), so every path under it was
    rewritten onto the empty link: the services' PATH read /.nvm/versions/node/…/bin, the DKG node's
    unit failed with 127 about 970 times and the ruleset never compiled."""
    home = tmp_path / "home" / "employee"
    node_bin = home / ".nvm" / "versions" / "node" / "v22.23.5" / "bin"
    node_bin.mkdir(parents=True)
    script = functions_with_callees(INSTALL_SH.read_text(encoding="utf-8"), ["through_engine_link"])
    out = subprocess.run(["bash", "-c", f"{script}\nthrough_engine_link {node_bin}; through_engine_link {home}"],
                         capture_output=True, text=True, timeout=30, check=True, cwd=home,
                         env={"PATH": "/usr/bin:/bin", "BLACKBOX_HOME": str(tmp_path / "no-blackbox-home")})
    assert out.stdout.split() == [str(node_bin), str(home)]
