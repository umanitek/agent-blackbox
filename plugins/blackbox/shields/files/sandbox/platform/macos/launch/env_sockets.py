"""The session servers the agent's OWN environment names, closed by the launcher for that one start
(LOOP-001 cycle 33, the review of the session-server list; gaps G30.1 and G30.2).

:mod:`.session_servers` closes each server's DEFAULT place in every profile. An agent started inside
a server's own terminal inherits the address of that server, which can be anywhere:
``tmux -S <file>`` or ``$TMUX_TMPDIR``, a ``SCREENDIR``, Neovim's ``:terminal``, kitty's
``listen_on``, WezTerm's socket, an unsandboxed VS Code's IPC socket. Its ``tmux send-keys``,
``screen -X stuff``, ``nvim --remote-send``, ``kitty @ send-text``, ``wezterm cli send-text`` or
``code`` would then run what it sends outside the sandbox. Before the sandbox starts, the launcher
adds a refusal of each such socket to that start's profile text (``-p``: never a file an agent
could edit). The refusal goes after the never-list but BEFORE the reachable ports
(``profile.PORTS_MARK``): an allow list followed by a deny holds only sometimes (LES-138). It is
tagged ``blackbox:session-server:<nonce>``.

Read from the environment: ``$TMUX`` (``<socket>,<pid>,<session>``), ``$STY`` under ``$SCREENDIR``,
``$NVIM``, ``$KITTY_LISTEN_ON`` (``unix:<path>``), ``$WEZTERM_UNIX_SOCKET``, ``$VSCODE_IPC_HOOK_CLI``
and ``$VSCODE_GIT_IPC_HANDLE`` (an editor's git credential prompt: an agent must not ask the
person's editor for their git credentials). Each path is made canonical (``pwd -P`` of its folder),
as Seatbelt sees it; a folder that can not be read is refused by the name given, and the terminal
says so. The RESOLVED path is what is checked: one holding ``"`` or ``\\`` (through a link, too) can
not be written into the profile safely, so it is left open and the terminal says so.

Only a socket or a FIFO (screen's) is refused, or a path that does not exist yet: a value that names
anything else (``TMUX=<project folder>,1,0``) never closes it (the review). kitty's
``listen_on tcp:<host>:<port>`` names a TCP port, not a socket: it is governed by the ``local-ports``
permission (refused by default), not here.

Cost: an agent started in such a terminal can not drive that server or its editor's ``code`` CLI.
"""

from __future__ import annotations

from ..profile import PORTS_MARK
from ..sbpl import REFUSAL_TAG
from ..session_servers import KIND

#: The environment variables that name a session server's socket, as the launcher reads them.
ENV_SOCKETS = ("TMUX", "STY", "NVIM", "KITTY_LISTEN_ON", "WEZTERM_UNIX_SOCKET", "VSCODE_IPC_HOOK_CLI", "VSCODE_GIT_IPC_HANDLE")
#: What the terminal is told when a named socket's path can not be written into the profile.
UNCLOSED = "a session server this agent's terminal names could not be closed (its path has a quote or backslash)"
#: What the terminal is told when the named socket's folder can not be resolved at all (``cd`` and
#: ``readlink -f`` both fail): it is refused by the name given, which Seatbelt matches only when that
#: name goes through no link (it matches the resolved path). Said, never silently dropped (LES-160).
UNRESOLVED = ("a session server this agent's terminal names is in a folder Blackbox could not resolve: it is refused by the name "
              "given, which does not hold if that name goes through a link")


def env_sockets_script() -> str:
    """POSIX shell that adds to ``$t`` (the start's profile text, the nonce in ``$n``) a refusal of
    every socket the environment names, just above the reachable ports (or at the end). Run by the
    launcher before the sandbox starts."""
    tag = f"(with message \\\"{REFUSAL_TAG}{KIND}:$n\\\")"
    return f"""bb_x=""
bb_close() {{
  case $1 in /*) ;; *) return 0;; esac
  if bb_d=$(cd "${{1%/*}}" 2>/dev/null && /bin/pwd -P) || bb_d=$(/usr/bin/readlink -f "${{1%/*}}" 2>/dev/null); then bb_q="$bb_d/${{1##*/}}"
  else bb_q=$1; echo "blackbox: {UNRESOLVED}" >&2
  fi
  if [ -e "$bb_q" ] && [ ! -S "$bb_q" ] && [ ! -p "$bb_q" ]; then return 0; fi
  case $bb_q in *\\"*|*\\\\*) echo "blackbox: {UNCLOSED}" >&2; return 0;; esac
  bb_x="$bb_x(deny file-read* file-write* (literal \\"$bb_q\\") {tag})
(deny network-outbound (remote unix-socket (path-literal \\"$bb_q\\")) {tag})
"
}}
[ -n "$TMUX" ] && bb_close "${{TMUX%%,*}}"
[ -n "$STY" ] && [ -n "$SCREENDIR" ] && bb_close "$SCREENDIR/$STY"
[ -n "$NVIM" ] && bb_close "$NVIM"
case $KITTY_LISTEN_ON in unix:/*) bb_close "${{KITTY_LISTEN_ON#unix:}}";; esac
[ -n "$WEZTERM_UNIX_SOCKET" ] && bb_close "$WEZTERM_UNIX_SOCKET"
[ -n "$VSCODE_IPC_HOOK_CLI" ] && bb_close "$VSCODE_IPC_HOOK_CLI"
[ -n "$VSCODE_GIT_IPC_HANDLE" ] && bb_close "$VSCODE_GIT_IPC_HANDLE"
if [ -n "$bb_x" ]; then
  t=$(printf '%s\\n' "$t" | BB_X="$bb_x" /usr/bin/awk 'index($0, "{PORTS_MARK}") == 1 && !done {{ printf "%s", ENVIRON["BB_X"]; done = 1 }} {{ print }} END {{ if (!done) printf "%s", ENVIRON["BB_X"] }}')
fi
"""


__all__ = ["ENV_SOCKETS", "UNCLOSED", "UNRESOLVED", "env_sockets_script"]
