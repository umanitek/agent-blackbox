"""A repository's git hooks folders, closed to every write in each macOS agent sandbox (G20.3; the
sandbox half of DEC-167, from the ONE list ``kernel.persistence_places.git_settings.REPOSITORY_HOOKS``,
LES-137). Rendered in the never-list by :mod:`.profile`.

Usage::

    git_hooks_lines()   # ['(deny file-write* (regex #"/\\.git/hooks(/|$)") … (with message "blackbox:git-hooks"))']
"""

from __future__ import annotations

import re

from ......kernel.persistence_places import git_settings
from .sbpl import tagged


def git_hooks_lines() -> list[str]:
    """A repository's hooks folders (``git_settings.REPOSITORY_HOOKS``, the one list the hooks read,
    LES-137) closed to every write, the folder itself included: an executable there runs at the
    person's next git in their own terminal, outside the sandbox (CVE-2024-32002; DEC-167's working
    default, the sandbox half). Writing a hook, renaming one in, linking the folder away and renaming a
    prepared folder onto it are all refused (probed on macOS 27.2.1). ``git init`` and ``git clone``
    would copy git's template hooks there and stop, so the launcher gives agents an empty template
    folder (``launchers.GIT_TEMPLATE_FOLDER``)."""
    return tagged(["(deny file-write*\n  " + "\n  ".join(f'(regex #"/{_crossing(place)}(/|$)")' for place in git_settings.REPOSITORY_HOOKS) + ")"],
                  "git-hooks")


def _crossing(place: str) -> str:
    """*place* (``*/.git/modules/*/hooks``) as a Seatbelt regex body read the way the hook layer reads
    the same list (fnmatch: a ``*`` crosses ``/``), so ``modules/libs/foo/hooks`` and nested
    submodules (``modules/a/modules/b/hooks``) match too (cycle 27 review). The leading ``*/`` is
    "anywhere": the regex is unanchored."""
    return ".*".join(re.escape(part).replace('"', '\\"') for part in place.removeprefix("*/").split("*"))


__all__ = ["git_hooks_lines"]
