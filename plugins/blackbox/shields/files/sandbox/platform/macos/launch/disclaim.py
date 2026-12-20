"""An agent never inherits the terminal's privacy permissions (LOOP-001 cycle 45; the DOM-007 audit's
biggest lever): the launcher starts it with its responsibility DISCLAIMED.

The agent attack: macOS's privacy checks (TCC) judge the RESPONSIBLE process. Every program a
terminal app starts is its responsibility, so an agent started from a terminal with Full Disk
Access, ~/Documents, ~/Desktop, camera or Accessibility grants uses all of them silently.
``responsibility_spawnattrs_setdisclaim`` (libSystem, private but exported, used by Apple's own
launchers) makes the started program responsible for itself. From then on macOS asks the person,
naming the agent's program, before that program opens a protected folder or device. Its children
stay its responsibility, so it is one answer per agent program, not one per tool.

Opt-in (the founder, superseding DEC-200): ``terminal-permissions`` is ALLOWED by default, so agents
keep the terminal's grants and can do document work and manage the system; Blackbox's
protected-places and secrets rules still guard those folders. A person who wants it refuses the
permission per agent, a STRICT setting beside the strict profile (DEC-198).

How: while ``terminal-permissions`` is refused, the profile carries :data:`DISCLAIM_MARK`. The
launcher's ``bb_exec`` then replaces itself, through the engine's own Python, with a
``posix_spawn`` that has ``POSIX_SPAWN_SETEXEC`` (exec in place: the agent keeps the launcher's
pid, which the live and started records rely on) and the disclaim attribute.

What breaks:
- The first time each agent program opens ~/Documents, ~/Desktop, ~/Downloads, another protected folder
  or a device, macOS asks the person (naming that program) instead of using the terminal's grant.
- Without the engine's Python, or if the spawn fails, the agent starts as before (fail-open) and
  the terminal says it keeps the terminal's permissions (:data:`NOT_DISCLAIMED`).

Usage::

    disclaim_lines(allowances)       # ['; disclaim-responsibility'] while terminal-permissions is refused
    exec_function(python)            # the launcher's bb_exec shell function
"""

from __future__ import annotations

from ....permissions import Allowances
from ...posix_scripts import quote_shell

#: The profile line that asks the launcher to disclaim.
DISCLAIM_MARK = "; disclaim-responsibility"
PERMISSION = "terminal-permissions"
#: What the terminal is told when the agent could not be started on its own responsibility.
NOT_DISCLAIMED = "this agent keeps your terminal's privacy permissions (Blackbox could not start it on its own)"
#: Tells the Python step which of LC_CTYPE (L) and __CF_USER_TEXT_ENCODING (C) the launcher had.
HAD_ENV = "BLACKBOX_DISCLAIM_HAD"
#: POSIX_SPAWN_SETEXEC (Apple's spawn.h): replace the calling process instead of making a child.
SPAWN_SETEXEC = 0x40
#: Run by the engine's Python as ``python -I -S -c CODE program args...``: replaces itself with the
#: program, disclaimed. WHY reset SIGPIPE and SIGXFSZ: Python ignores them, and an ignored signal
#: survives exec (the agent's `yes | head` would then never end). Returns only on failure: then it
#: execs the program plainly (fail-open) and says so.
CODE = f"""import ctypes, os, signal, sys
for name in ("SIGPIPE", "SIGXFSZ"):
    signal.signal(getattr(signal, name), signal.SIG_DFL)
# Python itself adds LC_CTYPE (PEP 538) and __CF_USER_TEXT_ENCODING when they were unset: drop what
# the launcher did not have, so the agent's environment is exactly its caller's.
had = os.environ.pop("{HAD_ENV}", "LC")
if "L" not in had:
    os.environ.pop("LC_CTYPE", None)
if "C" not in had:
    os.environ.pop("__CF_USER_TEXT_ENCODING", None)
program = [os.fsencode(arg) for arg in sys.argv[1:]]
try:
    libc = ctypes.CDLL(None, use_errno=True)
    attr = ctypes.c_void_p()
    libc.posix_spawnattr_init(ctypes.byref(attr))
    libc.posix_spawnattr_setflags(ctypes.byref(attr), ctypes.c_short({SPAWN_SETEXEC}))
    libc.responsibility_spawnattrs_setdisclaim(ctypes.byref(attr), 1)
    argv = (ctypes.c_char_p * (len(program) + 1))(*program, None)
    environment = [os.fsencode(key) + b"=" + os.fsencode(value) for key, value in os.environ.items()]
    envp = (ctypes.c_char_p * (len(environment) + 1))(*environment, None)
    libc.posix_spawn(ctypes.byref(ctypes.c_int()), argv[0], None, ctypes.byref(attr), argv, envp)
except Exception:
    pass
sys.stderr.write("blackbox: {NOT_DISCLAIMED}\\n")
os.execv(program[0], program)
"""


def disclaim_lines(allowances: Allowances) -> list[str]:
    """The marker, while the agent must not use the terminal's privacy permissions."""
    return [DISCLAIM_MARK] if PERMISSION in allowances.refused else []


def exec_function(python: str) -> str:
    """POSIX shell defining ``bb_exec PROGRAM ARGS...``, run by the launcher after the profile text
    ``$t`` is made. When ``$t`` carries :data:`DISCLAIM_MARK` and *python* runs, it execs PROGRAM
    disclaimed through *python*; otherwise plainly, saying so when it was asked for."""
    return f"""bb_exec() {{
  if printf '%s\\n' "$t" | /usr/bin/grep -qx '{DISCLAIM_MARK}'; then
    if [ -x {quote_shell(python)} ]; then
      {HAD_ENV}="${{LC_CTYPE+L}}${{__CF_USER_TEXT_ENCODING+C}}" exec {quote_shell(python)} -I -S -c {quote_shell(CODE)} "$@"
    fi
    echo "blackbox: {NOT_DISCLAIMED}" >&2
  fi
  exec "$@"
}}
"""


__all__ = ["CODE", "DISCLAIM_MARK", "HAD_ENV", "NOT_DISCLAIMED", "PERMISSION", "disclaim_lines", "exec_function"]
