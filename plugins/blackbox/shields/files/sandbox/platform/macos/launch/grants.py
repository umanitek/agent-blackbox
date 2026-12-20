"""The launcher's check of the terminal's privacy grants (the package doc of ``sandbox/terminal_grants.py``).

Run outside the sandbox, before it starts, in the BACKGROUND (the agent's start never waits on it), at most
once an hour per agent: the engine's Python asks macOS's preflights, which never ask the person
(``AXIsProcessTrusted``, ``CGPreflightPostEventAccess``, ``CGPreflightListenEventAccess``,
``CGPreflightScreenCaptureAccess``), and tries to OPEN the privacy database, which only Full Disk Access
allows (opened and closed, never read). The answers are the terminal's: the check is the terminal's child.

Skipped while the profile disclaims (the agent holds none of them). With the window server refused (the
``screen`` permission blocked, ``devices/screen.py``), the screen grants are dropped and only Full Disk
Access is said.

Usage::

    grants_script(python)   # the launcher's shell, after the profile text ``$t`` and ``$d`` are set
"""

from __future__ import annotations

from ...posix_scripts import quote_shell
from ....terminal_grants import FOLDER
from .disclaim import DISCLAIM_MARK

#: How often an agent's terminal is checked again, in minutes.
RECHECK_MINUTES = 60
#: In the profile only while the window server is refused (``devices/screen.py`` WINDOW_SERVER_PREFIXES).
SCREEN_RULE = '(global-name-prefix "com.apple.windowserver.")'
#: Bundle ids of terminals and editors, named as the person knows them (others: TERM_PROGRAM, else "your terminal").
TERMINALS = {"com.apple.Terminal": "Terminal", "com.googlecode.iterm2": "iTerm2", "com.microsoft.VSCode": "Visual Studio Code",
             "dev.warp.Warp-Stable": "Warp", "com.mitchellh.ghostty": "Ghostty", "net.kovidgoyal.kitty": "kitty",
             "com.github.wez.wezterm": "WezTerm", "co.zeit.hyper": "Hyper", "com.todesktop.230313mzl4w4u92": "Cursor",
             "org.alacritty": "Alacritty"}
#: ``python -I -S -c CODE <record> <screen refused: 1|0>``: writes ``<terminal>\\t<grants>`` atomically.
CODE = f"""import ctypes, os, sys
def asked(library, name):
    try:
        function = getattr(ctypes.CDLL(library), name)
        function.restype, function.argtypes = ctypes.c_bool, []
        return bool(function())
    except Exception:
        return False
AS = "/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices"
CG = "/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics"
held = []
if sys.argv[2] != "1":
    held += ["accessibility"] if asked(AS, "AXIsProcessTrusted") or asked(CG, "CGPreflightPostEventAccess") else []
    held += ["input-monitoring"] if asked(CG, "CGPreflightListenEventAccess") else []
    held += ["screen-recording"] if asked(CG, "CGPreflightScreenCaptureAccess") else []
try:
    os.close(os.open(os.path.expanduser("~/Library/Application Support/com.apple.TCC/TCC.db"), os.O_RDONLY))
    held.append("full-disk-access")
except OSError:
    pass
names = {TERMINALS!r}
bundle = os.environ.get("__CFBundleIdentifier", "")
terminal = names.get(bundle) or os.environ.get("TERM_PROGRAM", "") or "your terminal"
terminal = "".join(char for char in terminal if char.isalnum() or char in " ._-")[:60] or "your terminal"
record = sys.argv[1]
temporary = record + "." + str(os.getpid()) + ".tmp"   # WHY its own: two launches of one agent never share it
with open(temporary, "w", encoding="utf-8") as out:
    out.write(terminal + "\\t" + " ".join(held) + "\\n")
os.replace(temporary, record)   # stdlib only (run as python -I -S): kernel.bounded_files can not be imported here
"""


def grants_script(python: str, code: str = CODE) -> str:
    """POSIX shell: unless ``$t`` disclaims, check the terminal's grants for the agent ``$p`` names, in the
    background, when its record under ``$d`` is missing or older than :data:`RECHECK_MINUTES`. A test passes
    its own *code* (a real check would ask the founder's Mac's privacy service)."""
    return f"""if ! printf '%s\\n' "$t" | /usr/bin/grep -qx '{DISCLAIM_MARK}' && [ -x {quote_shell(python)} ]; then
  case $p in */profiles/*/*) bb_a=${{p%/*}}; bb_a=${{bb_a##*/}};; *) bb_a=${{p##*/}};; esac; bb_a=${{bb_a%%.*}}
  bb_f="$d/{FOLDER}/$bb_a"
  case $bb_a in *[!a-z0-9-]*|'') ;; *)
    if [ -z "$(/usr/bin/find "$bb_f" -mmin -{RECHECK_MINUTES} 2>/dev/null)" ] && /bin/mkdir -p "$d/{FOLDER}" 2>/dev/null; then
      bb_sc=0; printf '%s\\n' "$t" | /usr/bin/grep -qF '{SCREEN_RULE}' && bb_sc=1
      ( {quote_shell(python)} -I -S -c {quote_shell(code)} "$bb_f" "$bb_sc" </dev/null >/dev/null 2>&1 & )
    fi;;
  esac
fi
"""


__all__ = ["CODE", "RECHECK_MINUTES", "SCREEN_RULE", "TERMINALS", "grants_script"]
