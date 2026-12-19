"""Strict home's started-in folder (DEC-212; the package doc of ``platform/macos/home``): the launcher
opens the folder the agent starts in to its writes and reads, on the profile's
:data:`~..home.PROJECT_MARK` line, before the permission lines and the never-list (theirs still win).

- The folder is the launch's own, read with ``pwd -P``. The home folder itself, or a folder above it,
  is never opened: the agent then writes only its caches and its own folders, and the terminal says so.
- A git worktree's main repository (``.git`` is a file naming ``<repo>/.git/worktrees/<name>``) is
  opened too, only when that repository's own record of the worktree points back at this folder: the
  agent can write the ``.git`` file, never the other repository's record, so it can not aim the next
  launch at a folder of its choice. The pointer must be absolute with no ``.`` or ``..`` part, and the
  record, resolved (``pwd -P``), must be exactly ``<resolved repository>/worktrees/<name>``: a pointer
  that walks out of a repository through ``..`` into a record the agent wrote opens nothing (the
  review of 5c1f501e5e, a private record).
- A folder whose name holds a quote, a backslash or a line break is not opened (said): its rule could
  not be written safely.

Usage::

    strict_home_script()   # the launcher's shell, after the profile text ``$t`` is made
"""

from __future__ import annotations

from ..home import PROJECT_MARK, READ_OPS, WRITE_OPS

#: What the terminal is told when the started-in folder is not opened.
NOT_OPENED = "strict home: this folder is not opened to the agent (your home folder itself, or a name with a quote); it writes only its caches and its own folders"


def strict_home_script() -> str:
    """POSIX shell: while ``$t`` carries :data:`PROJECT_MARK`, put the started-in folder's rule (and its
    worktree's repository's) on that line."""
    return f"""if printf '%s\\n' "$t" | /usr/bin/grep -qx '{PROJECT_MARK}'; then
  bb_w=$(/bin/pwd -P); bb_h=$(cd ~ 2>/dev/null && /bin/pwd -P); bb_r=""
  case "$bb_h/" in "$bb_w"/*) bb_w="";; esac
  case "$bb_w" in *'"'*|*\\\\*|*'
'*) bb_w="";; esac
  if [ -n "$bb_w" ]; then
    bb_r="(allow {READ_OPS} {WRITE_OPS} (subpath \\"$bb_w\\"))"
    if [ -f "$bb_w/.git" ]; then
      bb_g=$(/usr/bin/sed -n 's/^gitdir: //p' "$bb_w/.git" | /usr/bin/head -n 1); bb_n=${{bb_g##*/.git/worktrees/}}
      case "/$bb_g/" in */./*|*/../*) bb_g="";; esac
      case "$bb_g" in /*/.git/worktrees/*) ;; *) bb_g="";; esac
      case "$bb_n" in */*|'') bb_g="";; esac
      if [ -n "$bb_g" ]; then
        bb_c=$(cd "${{bb_g%/worktrees/*}}" 2>/dev/null && /bin/pwd -P); bb_rec=$(cd "$bb_g" 2>/dev/null && /bin/pwd -P)
        if [ -n "$bb_c" ] && [ "$bb_rec" = "$bb_c/worktrees/$bb_n" ] && [ "$(/usr/bin/head -n 1 "$bb_rec/gitdir" 2>/dev/null)" = "$bb_w/.git" ]; then
          case "$bb_c" in *'"'*|*\\\\*|*'
'*) ;; */.git) bb_r="$bb_r
(allow {READ_OPS} {WRITE_OPS} (subpath \\"$bb_c\\"))";; esac
        fi
      fi
    fi
  else
    echo "blackbox: {NOT_OPENED}" >&2
  fi
  t=$(printf '%s\\n' "$t" | BB_R="$bb_r" /usr/bin/awk '$0 == "{PROJECT_MARK}" {{ print ENVIRON["BB_R"]; next }} {{ print }}')
fi
"""


__all__ = ["NOT_OPENED", "strict_home_script"]
