"""What both POSIX launchers share to start Codex without its own sandbox, once the person said yes (BB-216, BB-224).

Codex's own sandbox can not start inside Blackbox's: macOS starts no sandbox inside another, and on Linux Codex's bubblewrap
fails there with the agent's own sandboxes refused or allowed. While the permission :data:`PERMISSION` is allowed, Codex's
signed profile says so (:data:`ALLOWED_MARK`); otherwise it carries :data:`KEPT_MARK`, and the terminal is told why commands
fail. No other agent's profile holds either mark.

Each OS's launcher proves its own half (its sandbox applies to this start; the internet limit answers) and asks
``agent_hooks/codex_launch`` for Codex's: read-only, a managed policy, its hooks' trust. WHY a program and not an import:
``shields`` never imports ``agent_hooks``.

Usage::

    own_sandbox_lines(allowances, ";")       # the profile's mark, a comment in its language, for Codex only
    ask(python, '"$bb_cy"', '"$bb_cl"')      # shell: the answer to "$@" (Codex's arguments) in $bb_cn and $bb_cv, or why not
    SWITCH_ARGUMENTS                         # shell: rewrites "$@" (program, then arguments) as it answered
"""

from __future__ import annotations

from pathlib import Path

from .....kernel import engine_link
from ..permissions import Allowances
from .posix_scripts import quote_shell

PERMISSION, AGENT = "codex-own-sandbox", "codex"
#: The marks, after the profile language's comment sign.
ALLOWED_MARK, KEPT_MARK = "codex-own-sandbox off", "codex-own-sandbox kept"
#: What the terminal is told when Codex's half could not be asked.
NOT_CHECKED = "Codex can not run commands here: its own sandbox can not start inside Blackbox's, and Blackbox could not check whether to switch it off"
#: The plugin's own folder, through the engine's stable link (LES-179).
PLUGIN = engine_link.stable(str(Path(__file__).resolve().parents[4]))
#: Run as ``python -I -c CODE <plugin folder> <yes|no> <limited|proxy:PORT|open> <codex's arguments>``: the plugin under a name of
#: its own, so no other ``plugins`` package on the path is taken for it.
CODE = """import importlib, importlib.util, sys
folder, name = sys.argv[1], "blackbox_codex_launch"
spec = importlib.util.spec_from_file_location(name, folder + "/__init__.py", submodule_search_locations=[folder])
sys.modules[name] = importlib.util.module_from_spec(spec)
sys.exit(importlib.import_module(name + ".agent_hooks.codex_launch").main(sys.argv[2:]))
"""


def own_sandbox_lines(allowances: Allowances, comment: str) -> list[str]:
    """The mark in Codex's own profile; nothing in any other."""
    if allowances.agent != AGENT:
        return []
    return [f"{comment} {ALLOWED_MARK if PERMISSION in allowances.lifted else KEPT_MARK}"]


def ask(python: str, allowed: str, limited: str, plugin: str = "") -> str:
    """POSIX shell: asks about ``"$@"`` (Codex's arguments, without its name) and sets ``$bb_cn`` (the argument to replace, 0 to
    put the option first, "" to change nothing) and ``$bb_cv`` (its text), or says why not. *allowed* and *limited*: the shell
    words that hold ``yes``/``no`` and ``limited``/``proxy:PORT``/``open``."""
    return f"""bb_cn=""; bb_cv=""
if bb_ca=$({quote_shell(python)} -I -c {quote_shell(CODE)} {quote_shell(plugin or PLUGIN)} {allowed} {limited} "$@" 2>/dev/null </dev/null); then
  case $bb_ca in
    "switch "*) bb_cv=${{bb_ca#switch * }}; bb_cn=${{bb_ca#switch }}; bb_cn=${{bb_cn%% *}};;
    "keep "*) echo "blackbox: ${{bb_ca#keep }}" >&2;;
  esac
else echo "blackbox: {NOT_CHECKED}" >&2; fi
"""


#: POSIX shell: Codex's arguments as ``bb_codex`` answered (``$1`` is the program, so argument N is word N+1).
SWITCH_ARGUMENTS = """if [ "$bb_cn" = 0 ]; then bb_cp=$1; shift; set -- "$bb_cp" --sandbox "$bb_cv" "$@"
elif [ -n "$bb_cn" ]; then
  bb_ci=0
  for bb_cw in "$@"; do
    [ "$bb_ci" = 0 ] && set --
    [ "$bb_ci" = "$bb_cn" ] && bb_cw=$bb_cv
    set -- "$@" "$bb_cw"; bb_ci=$((bb_ci+1))
  done
fi
"""


__all__ = ["AGENT", "ALLOWED_MARK", "CODE", "KEPT_MARK", "NOT_CHECKED", "PERMISSION", "PLUGIN", "SWITCH_ARGUMENTS", "ask", "own_sandbox_lines"]
