"""A proven-sandboxed session may sweep a folder ABOVE a protected item; the kernel skips the item
(FIX-0626, KI-592, owner decision D-14).

Before, File Shield's hook refused ``grep -r ~`` or ``zip -r b.zip ~/Documents`` in a sandboxed
session too, though the sandbox alone gives the wanted result (the protected folder is "not
permitted", everything else done). Now such a command passes the hook only when ALL hold, checked
on every call: it only reads (a sweep program without -delete / -exec / a run-time substitution),
its hook proved the session sandboxed, and the profile it runs is the current one and closes the
item. Naming the item itself, changing the folder, or any doubt: refused as before.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.kernel import action_context
from plugins.blackbox.shields.files import changes, mode as files_mode, protect, sandbox
from plugins.blackbox.shields.files.sandbox import layout, profiles


@pytest.fixture
def setup(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    (real / "Documents" / "Vault").mkdir(parents=True)
    changes.reset()
    mode = files_mode.build(enabled=True, protected=("~/Documents/Vault",), sandboxed=("codex",))
    sandbox.sync(mode)
    path = str(layout.agent_profile("codex"))
    yield mode, f"{path}#{profiles.digest_of(path)}"
    changes.reset()


def _refused(mode, command: str, profile: str = "") -> bool:
    with action_context.sandboxed_in(profile):
        return bool(protect.detect("terminal", {"command": command}, mode))


SWEEPS = ("grep -r password ~", "zip -r b.zip ~/Documents", "find ~ -name notes.txt", "tar czf /tmp/home.tgz ~",
          "grep -rl TODO ~/Documents | sort")


def test_a_read_only_sweep_above_the_item_passes_only_in_a_proven_current_sandbox(setup):
    mode, profile = setup
    for command in SWEEPS:
        assert _refused(mode, command), command                                # not proven sandboxed: as before
        assert not _refused(mode, command, profile), command                   # proven: the kernel skips the item
        assert _refused(mode, command, profile.rsplit("#", 1)[0] + "#0000"), command   # a stale profile proves nothing


def test_naming_the_item_changing_the_folder_or_any_doubt_stays_refused(setup):
    mode, profile = setup
    for command in ("cat ~/Documents/Vault/key.txt", "grep -r x ~/Documents/Vault", "rm -rf ~/Documents", "find ~ -delete",
                    "find ~ -exec cat {} +", "mv ~/Documents /tmp/d", "zip -m b.zip ~/Documents",
                    "python3 -c 'import os; os.walk(\"/\")'"):
        assert _refused(mode, command, profile), command
