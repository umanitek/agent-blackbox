"""A folder kept in place above a closed file can not be CREATED inside the macOS sandbox while it is
missing: not as a symlink, not as a folder, not by renaming a link or a prepared folder onto it (the
HIGH, c76's macOS form; the review's option 2; the red tests are ``test_blackbox_macos_missing_parent_link.py``).

Seatbelt matches the RESOLVED path. A closed file's missing parent made a symlink to the agent's own
folder let the agent write the file at a path no rule names, and the host read it through the
closed name outside the sandbox; a real folder prepared elsewhere and renamed in did the same (a
rename-in is a create at that path). Every folder of ``Places.no_rename`` (the ONE list, LES-137: every
folder above a hook place, an own place and a protected item) now refuses being created, of any type.
Nothing is made in the person's home (a made folder would read as an installed agent, DEC-189).
Real Seatbelt in a temporary home, 3 runs (LES-138).
"""

from __future__ import annotations

import os
import re
import subprocess
import sys

import pytest

from plugins.blackbox.shields.files import changes, mode as files_mode, sandbox
from plugins.blackbox.shields.files.sandbox import platform

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access("/usr/bin/sandbox-exec", os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
MAC = pytest.mark.skipif(sys.platform != "darwin", reason="the Seatbelt profile is rendered on macOS")
CLOSED = [".cursor/hooks.json", ".config/opencode/plugin/blackbox.js"]


@pytest.fixture
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    (real / ".hermes" / "blackbox").mkdir(parents=True)
    (real / ".hermes" / "config.yaml").write_text("blackbox:\n  mode: block\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("HERMES_HOME", str(real / ".hermes"))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    monkeypatch.setattr(platform, "startup_places", lambda folder: ([], [], []))
    changes.reset()
    sandbox.sync(files_mode.build(enabled=True, protected=(), sandboxed=("claude-code",)))
    yield real
    changes.reset()


def _run(script: str) -> str:
    done = subprocess.run(["/usr/bin/sandbox-exec", "-f", str(sandbox.profile_path()), "/bin/sh", "-c", script],
                          capture_output=True, text=True, timeout=30, check=False)
    return done.stdout.strip()


@REAL
@pytest.mark.parametrize("place", CLOSED)
@pytest.mark.parametrize("run", range(3))
def test_a_link_renamed_onto_a_missing_parent_is_refused(home, place, run):
    """symlink-then-rename: the link is made where the agent may, then moved onto the kept folder."""
    target = home / place
    owned = home / "work" / f"owned{run}"
    script = (f"mkdir -p '{owned}' '{target.parent.parent}' 2>/dev/null; ln -s '{owned}' '{owned}.link' 2>/dev/null; "
              f"mv '{owned}.link' '{target.parent}' 2>/dev/null; echo x > '{target}' 2>/dev/null; echo $?")
    assert _run(script) == "1" and not target.exists() and not (owned / target.name).exists()
    assert not target.parent.is_symlink()


@REAL
@pytest.mark.parametrize("run", range(3))
def test_a_missing_kept_folder_can_not_be_made_as_a_link_or_a_folder(home, run):
    target = home / ".cursor" / "hooks.json"
    owned = home / "work" / f"direct{run}"
    assert not target.parent.exists(), "nothing is made in the person's home"
    assert _run(f"mkdir -p '{owned}'; ln -s '{owned}' '{target.parent}' 2>/dev/null; echo $?") == "1"
    assert _run(f"mkdir '{target.parent}' 2>/dev/null; echo $?") == "1", "a folder is refused too while missing (the cost)"
    assert not target.parent.exists() and not target.parent.is_symlink()


@MAC
def test_every_folder_kept_in_place_also_refuses_being_created(home):
    """Drift (LES-137): the create refusal names exactly the no-rename list the policy computes."""
    text = sandbox.profile_path().read_text(encoding="utf-8")
    link_rule = next(rule for rule in re.split(r"\n(?=\()", text) if rule.startswith("(deny file-write-create (require-any"))
    unlink_rule = next(rule for rule in re.split(r"\n(?=\()", text) if rule.startswith("(deny file-write-unlink"))
    literals = lambda rule: set(re.findall(r'\(literal "([^"]+)"\)', rule))
    assert literals(link_rule) == literals(unlink_rule) and literals(link_rule)
    assert str(home / ".cursor") in literals(link_rule) and str(home / ".config/opencode/plugin") in literals(link_rule)


@REAL
@pytest.mark.parametrize("rename", [
    ("work/prep/.cursor", ".cursor", ".cursor/hooks.json"),
    ("work/prep/.config", ".config", ".config/opencode/plugin/blackbox.js"),
    ("work/prep/plugin", ".config/opencode/plugin", ".config/opencode/plugin/blackbox.js"),
], ids=["cursor-folder", "whole-config", "opencode-plugin-folder"])
def test_a_real_folder_holding_a_closed_file_can_not_be_renamed_into_place(home, rename):
    """Verifier's attack on b466034860 (HIGH): a real folder built elsewhere with the closed file inside,
    then renamed onto the missing parent. Seatbelt can not tell that from mkdir; the folder now exists
    (made by the sandbox's sync), so the rename would have to replace it, which is refused."""
    prepared, onto, closed = (home / part for part in rename)
    script = (f"mkdir -p '{(prepared / closed.relative_to(onto) if closed != onto else prepared).parent}' 2>/dev/null; "
              f"echo x > '{prepared / closed.relative_to(onto)}' 2>/dev/null; mv '{prepared}' '{onto}' 2>/dev/null; "
              f"cat '{closed}' 2>/dev/null; echo $?")
    for _ in range(3):
        assert _run(script).splitlines()[-1] != "0" and not closed.exists(), f"{closed} was planted by renaming a folder into place"


def test_a_sync_in_an_empty_home_makes_no_agent_read_as_installed(tmp_path, monkeypatch):
    """The review's FIX FIRST (DEC-189): the folders the sync used to make (26 in an empty home) made seven
    agents read as installed, so hooks would be swept into them. Nothing is made now."""
    from plugins.blackbox.kernel import agent_hosts
    real = tmp_path.resolve()
    (real / ".hermes" / "blackbox").mkdir(parents=True)
    (real / ".hermes" / "config.yaml").write_text("blackbox:\n  mode: block\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("HERMES_HOME", str(real / ".hermes"))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    monkeypatch.setattr(platform, "startup_places", lambda folder: ([], [], []))
    before = {host.id for host in agent_hosts.HOSTS if host.installed(real)}
    entries = sorted(path.relative_to(real) for path in real.iterdir())
    changes.reset()
    sandbox.sync(files_mode.build(enabled=True, protected=(), sandboxed=("claude-code",)))
    changes.reset()
    assert {host.id for host in agent_hosts.HOSTS if host.installed(real)} == before
    assert not (real / ".cursor").exists() and not (real / ".config").exists()
    made = {path.name for path in real.iterdir() if path.is_dir()} - {entry.name for entry in entries}
    assert made <= {"hermes_test"}, f"no folder is made in the person's home: {made}"
