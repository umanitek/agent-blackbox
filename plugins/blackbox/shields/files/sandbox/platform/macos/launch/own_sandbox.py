"""Codex started without its own sandbox on macOS, once the person said yes (BB-216; shared half: ``platform/codex_start``).

The launcher, outside the sandbox and before Codex starts, proves that the very profile text it is about to run starts a
program and refuses it the canary, and it may switch only where the internet limit's proxy has just answered. Any failure
keeps Codex as it was started.

Usage::

    own_sandbox_script(python)     # defines bb_codex <limited|open> PROGRAM ARGS…, which sets $bb_cn and $bb_cv
"""

from __future__ import annotations

from ...codex_start import ALLOWED_MARK, KEPT_MARK, ask
from ..profile import SANDBOX_EXEC

#: How a Seatbelt profile starts a comment.
COMMENT = ";"


def own_sandbox_script(python: str, plugin: str = "") -> str:
    """POSIX shell, after the profile text ``$t`` and the sandbox folder ``$d`` are set (module doc)."""
    return f"""bb_cn=""
bb_codex() {{
  if printf '%s\\n' "$t" | /usr/bin/grep -qx '{COMMENT} {ALLOWED_MARK}'; then bb_cy=yes
  elif printf '%s\\n' "$t" | /usr/bin/grep -qx '{COMMENT} {KEPT_MARK}'; then bb_cy=no; else return 0; fi
  bb_cl=$1; shift 2
  if [ "$bb_cl" = limited ] && ! {{ /bin/cat -- "$d/canary" >/dev/null 2>&1 && {SANDBOX_EXEC} -p "$t" /usr/bin/true >/dev/null 2>&1 &&
    ! {SANDBOX_EXEC} -p "$t" /bin/cat -- "$d/canary" >/dev/null 2>&1; }}; then bb_cl=open; fi
  {ask(python, '"$bb_cy"', '"$bb_cl"', plugin)}  [ "$bb_cy $bb_cl" = "yes limited" ] || bb_cn=""
  return 0
}}
"""


__all__ = ["COMMENT", "own_sandbox_script"]
