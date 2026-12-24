"""A key folder the helper's first Set up creates is protected from the next call on, with no keep
to wait out (review of BB-147).

``detection.paths.guard_secrets`` lists the helper's key folders only when they exist (a Mac with no
helper must not have its ``Application Support`` archive refused for a key that is not there), and it
kept that list for 5 s. Right after a first Set up created the plan-key folder, a running hooks-only
agent could read the new key for up to 5 s. Now the folders' existence is on the stamps
(``kernel.persistence_places.Consulted``): the list changes the moment one is made.
"""

from __future__ import annotations

from plugins.blackbox.detection.paths import guard_secrets
from plugins.blackbox.kernel import system_helper


def test_a_key_folder_made_after_the_first_read_is_protected_at_once(tmp_path, monkeypatch):
    folder = tmp_path.resolve() / "Application Support" / "Blackbox" / "helper"
    monkeypatch.setattr(system_helper, "user_key_folders", lambda *args, **kwargs: [folder])
    assert str(folder) not in guard_secrets.builtin_patterns()   # no helper yet: nothing to keep
    folder.mkdir(parents=True)                                  # the first Set up made it
    assert str(folder) in guard_secrets.builtin_patterns()
    assert guard_secrets.reads_a_secret("terminal", {"command": f"cat '{folder}/plan.key'"})


def test_a_key_folder_that_is_gone_is_no_longer_listed(tmp_path, monkeypatch):
    folder = tmp_path.resolve() / "helper"
    folder.mkdir()
    monkeypatch.setattr(system_helper, "user_key_folders", lambda *args, **kwargs: [folder])
    assert str(folder) in guard_secrets.builtin_patterns()
    folder.rmdir()
    assert str(folder) not in guard_secrets.builtin_patterns()
