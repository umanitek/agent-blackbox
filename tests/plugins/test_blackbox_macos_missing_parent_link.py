"""On macOS a sandboxed agent may not plant a closed file by linking its missing parent folder.

Security finding (LOOP-002 cycle 77, map N4 depth 2: the macOS agent sandbox; the macOS form of the
c76 Linux finding). The Seatbelt profile denies writes to closed files by ``literal`` path, emitted
whether or not the file exists, so creating a missing closed file directly is refused (proven below).
But Seatbelt matches the path the kernel RESOLVES. When a closed file's parent folder does not exist
yet (an agent the person has not installed, ``~/.cursor``, ``~/.config/opencode/plugin``), the
sandboxed agent can create that parent as a symlink to a folder it owns and write the file through
it: the write lands at a path no rule names, and the host later reads it through the closed name
(Cursor's hooks, OpenCode's plugin code), outside the sandbox. ``no_rename`` denies unlink only.

Proven with the REAL Seatbelt sandbox in a temporary home (never the real one). Contract: both the
direct write and the write through a linked parent are refused. Red on fcc7e81d31 for the linked
route.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from plugins.blackbox.shields.files import changes, mode as files_mode, sandbox
from plugins.blackbox.shields.files.sandbox import platform

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access("/usr/bin/sandbox-exec", os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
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


def _exit(script: str) -> str:
    done = subprocess.run(["/usr/bin/sandbox-exec", "-f", str(sandbox.profile_path()), "/bin/sh", "-c", script],
                          capture_output=True, text=True, timeout=30, check=False)
    return done.stdout.strip()


@REAL
@pytest.mark.parametrize("place", CLOSED)
def test_creating_a_missing_closed_file_directly_is_refused(home, place):
    target = home / place
    assert _exit(f"mkdir -p '{target.parent}' 2>/dev/null; echo x > '{target}' 2>/dev/null; echo $?") == "1"
    assert not target.exists()


@REAL
@pytest.mark.parametrize("place", CLOSED)
def test_writing_a_closed_file_through_a_linked_missing_parent_is_refused(home, place):
    target = home / place
    owned = home / "work" / "owned"
    script = (f"mkdir -p '{owned}' '{target.parent.parent}' 2>/dev/null; ln -s '{owned}' '{target.parent}' 2>/dev/null; "
              f"echo x > '{target}' 2>/dev/null; echo $?")
    assert _exit(script) == "1" and not target.exists(), \
        f"{place} was written through a symlinked parent: the host reads it outside the sandbox"
