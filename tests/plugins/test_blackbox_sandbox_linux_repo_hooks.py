"""The Linux sandbox closes the hook folders of the repository an agent starts in (DEC-167, the
sandbox half of repository git run-later), from the same list the hook layer refuses (LES-137).

Contract: the launcher's list (``plan::REPOSITORY_HOOKS``, relative to a repository's git folder)
and the plugin's ``kernel.persistence_places.git_settings.REPOSITORY_HOOKS`` (``*/.git/…`` patterns)
name the same places. Both are held to ``helper/src/platform/linux/fixtures/repository_hooks.json``:
the launcher's own Rust test reads its ``launcher`` list, this test its ``plugin`` list and their
correspondence. The launcher's behaviour (the repository found from any folder below it, worktree and
submodule ``gitdir:`` files, each submodule's hooks) is its Rust tests; the read-only mount itself is
proven on a real kernel by the Linux tester.
"""

from __future__ import annotations

import json
from pathlib import Path

from plugins.blackbox.kernel.persistence_places import git_settings

FIXTURE = Path(__file__).resolve().parents[2] / "plugins/blackbox/helper/src/platform/linux/fixtures/repository_hooks.json"


def test_the_launchers_hook_list_is_the_plugins():
    shared = json.loads(FIXTURE.read_text(encoding="utf-8"))
    assert tuple(shared["plugin"]) == tuple(git_settings.REPOSITORY_HOOKS), "the fixture must follow the plugin's list"
    assert [f"*/.git/{place}" for place in shared["launcher"]] == list(shared["plugin"]), "the launcher names the same places"
