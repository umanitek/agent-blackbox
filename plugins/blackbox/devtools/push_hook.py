"""Install the push guard (``devtools/message_labels.py``) as the clone's pre-push hook, or take it out.

The hook goes in the clone's hooks folder (``git rev-parse --git-path hooks``). Every worktree
of a clone shares that folder, so one install covers every worktree, whichever branch it has
checked out. ``core.hooksPath``, when set, moves the folder, and the hook goes there.

What is written there:

- ``pre-push``: a short sh script (:data:`HOOK_BODY`) that runs the guard, then the hook that was
  there first, if any;
- the guard's own copies, :data:`COPIES` (WHY copies: a push from a branch cut before the guard
  existed has no guard in its tree, and a hook that ran the tree's copy would fail every such
  push). Installing again refreshes them.

A pre-push hook another program installed first (scripts/check's, lefthook's) is moved,
unchanged, to :data:`CHAINED_HOOK` and run after the guard with the same arguments and refs on
stdin; either refusing refuses the push. Installing those programs' hooks later leaves the guard
in front: ``scripts/check --install-hook pre-push`` refuses a hook that is not its own, and
lefthook installs only the hooks its ``lefthook.yml`` names (pre-commit here).

Called by ``message_labels.py --install-hook`` / ``--uninstall-hook``. Stdlib only, and nothing
in the plugin imports it.
"""
from __future__ import annotations

import os
from pathlib import Path

#: The mark that tells this guard's own hook file from another program's.
HOOK_MARK = "# blackbox message-labels guard"
#: The guard's files in devtools, and the names their copies take in the hooks folder. The guard
#: finds its sibling under either name (``message_labels._sibling``).
COPIES = {"message_labels.py": "blackbox-message-labels.py", "private_names.py": "blackbox-private-names.py"}
#: Where a pre-push hook that was there first is kept, unchanged, and run after this guard.
#: Not a name git runs by itself. Uninstalling moves it back.
CHAINED_HOOK = "pre-push.before-blackbox"
#: WHY stdin is read once and handed to both: git writes the pushed refs to the hook's stdin a
#: single time, and the chained hook (scripts/check's, lefthook's) reads the same lines.
HOOK_BODY = f"""#!/bin/sh
{HOOK_MARK} (plugins/blackbox/devtools/message_labels.py --install-hook; skip once with --no-verify)
here="$(dirname "$0")"
refs="$(cat)"
feed() {{ if [ -n "$refs" ]; then printf '%s\\n' "$refs"; fi; }}
feed | python3 "$here/{COPIES["message_labels.py"]}" "$@" || exit $?
if [ -e "$here/{CHAINED_HOOK}" ]; then
  feed | "$here/{CHAINED_HOOK}" "$@" || exit $?
fi
exit 0
"""


def _is_ours(hook: Path) -> bool:
    return hook.is_file() and HOOK_MARK in hook.read_text(encoding="utf-8-sig", errors="replace")


def install_hook(hooks: Path) -> int:
    """Write the pre-push hook and the guard's copies into *hooks*, keeping any hook that was there.

    Installing again only refreshes the copies. If a kept hook is already there and yet another
    program's hook now sits in front of it, nothing is moved: both are kept and the clash is
    reported (exit 1).
    """
    hook, chained = hooks / "pre-push", hooks / CHAINED_HOOK
    if hook.exists() and not _is_ours(hook):
        if chained.exists():
            print(f"not installed: {hook} is another program's hook, and {chained} already holds one; "
                  "keep one of them, then install again")
            return 1
        os.replace(hook, chained)                    # a true rename: that hook's bytes and mode stay as they were
        print(f"kept the existing hook as {chained}; it runs after this guard")
    hooks.mkdir(parents=True, exist_ok=True)
    here = Path(__file__).resolve().parent
    for source, copy in COPIES.items():
        (hooks / copy).write_bytes((here / source).read_bytes())
    hook.write_text(HOOK_BODY, encoding="utf-8")
    hook.chmod(0o755)
    print(f"installed {hook} (every worktree of this clone)")
    return 0


def uninstall_hook(hooks: Path) -> int:
    """Remove the guard's hook and copies from *hooks*, and put back the hook it kept (if any)."""
    hook, chained = hooks / "pre-push", hooks / CHAINED_HOOK
    if not _is_ours(hook):
        print(f"not removed: {hook} is not this guard's hook")
        return 1
    hook.unlink()
    for copy in COPIES.values():
        (hooks / copy).unlink(missing_ok=True)
    if chained.exists():
        os.replace(chained, hook)
        print(f"removed this guard; {hook} is the hook that was there before")
    else:
        print(f"removed {hook}")
    return 0
