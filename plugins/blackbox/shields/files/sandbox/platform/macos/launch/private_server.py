"""OpenCode started with a server of its own inside the sandbox (BB-362, DEC-455).

OpenCode 2's commands are clients: one shared background server per person runs the tools, OUTSIDE any sandbox. Blackbox's
sandbox refuses reaching it, so OpenCode did not start; let through, its tools would have run outside. So each start gets
``opencode serve`` on one free port of 127.0.0.1, inside the same sandbox, and the client is pointed at it (``--server``).

How, once the profile carries :data:`SERVER_MARK` (OpenCode's own profile only):

- The launcher picks a port nothing listens on and the profile does not name (the store's, Docker's, the proxies'), and opens
  that one as the profile's last rule (LES-138: an allow is reliable only after every deny).
- Inside the sandbox :data:`INSIDE` draws a new password, starts the server, waits until it answers with it and refuses a
  request without it, then BECOMES the client: the launcher's process stays the agent's, with its terminal, signals and
  exit code. A watcher ends the server once that process is gone, however it ended.
- Every command that asks a server gets it (:data:`ASKS`, :data:`ASKS_UNDER`). OpenCode's own ``--help`` decides whether a command takes ``--server``. One that does not, a server that does not come up
  (said), a command that needs none, and a server the person chose start as they were.

Limits: ``reload``, ``pair``, ``machine``, ``debug heap-dump`` and ``service`` still ask for the shared server, which the
sandbox refuses. The password is in the environment, never in arguments or a file, so other programs of the person's own account
could still read it, as they can OpenCode's own; and the agent's tools have it, inside the same sandbox.

Usage::

    server_lines(allowances)     # ['; opencode-private-server'] in OpenCode's own profile
    PRIVATE_SERVER               # the launcher's shell: after $t is final, before it starts "$@"
"""

from __future__ import annotations

from ....permissions import Allowances
from ...posix_scripts import quote_shell

AGENT = "opencode"
#: The profile line that asks the launcher for the server.
SERVER_MARK = "; opencode-private-server"
#: The ports a server may get. WHY this band: below macOS's own temporary ports (49152 and up), the internet limit's
#: proxies (47800 and up) and OpenCode's shared server, above the ports services usually take.
FIRST_PORT, PORT_COUNT = 20000, 20000
#: How many ports are tried, and how long the server may take to answer, in tenths of a second.
PORT_TRIES, WAIT_TENTHS = 20, 150
#: OpenCode's commands that ask a server (shell patterns, from its own command table, 2.6.7): one word, and two. BB-400:
#: without one of their own they wait for the shared server for good.
ASKS = "run|mini|api|login|models|stats"
ASKS_UNDER = '"session "*|"auth "*|"mcp list"|"mcp auth"|"mcp logout"|"plugin list"|"plugin check"|"plugin update"|"debug agents"|"debug config"'
#: Its other commands: never a folder of that name to open. `reload`, `pair` and `service` are about the shared server itself,
#: so one of their own would only answer for the wrong server.
ASKS_NONE = "acp|auth|debug|machine|mcp|pair|plugin|reload|serve|service|session|uninstall|update|upgrade"
#: What the terminal is told when the server did not come up.
NOT_STARTED = "could not start OpenCode's own server inside the sandbox; OpenCode may not start either"

#: Run inside the sandbox as ``sh -c INSIDE blackbox-opencode PORT AT PROGRAM ARGS…``; *AT* is the argument ``--server`` follows
#: (0: it comes first). The watcher and the server hold none of the client's output, or ``$(opencode run …)`` would wait for
#: them. WHY its children too: an npm install's ``opencode`` is a small program that starts the real one.
INSIDE = f"""port=$1; at=$2; real=$3; shift 3
usage() {{   # what OpenCode says of the command: its words up to AT, then --help
  i=0
  for each in "$@"; do [ "$i" = 0 ] && set --; [ "$i" -lt "$at" ] && set -- "$@" "$each"; i=$((i+1)); done
  "$real" "$@" --help </dev/null 2>&1
}}
end() {{ for each in $(/usr/bin/pgrep -P "$server") "$server"; do kill "$1" "$each"; done; }} 2>/dev/null
password=$(/usr/bin/od -An -N16 -tx1 /dev/urandom | /usr/bin/tr -d ' \\n')
OPENCODE_PASSWORD=$password "$real" serve --hostname 127.0.0.1 --port "$port" </dev/null >/dev/null 2>&1 & server=$!
( trap '' HUP INT
  while kill -0 $$; do /bin/sleep 0.5; done
  end -TERM; /bin/sleep 3; end -KILL ) </dev/null >/dev/null 2>&1 &
case $(usage "$@") in *--server*) ;; *) end -TERM; exec "$real" "$@";; esac
code() {{ /usr/bin/curl -s -m 2 --noproxy '*' -o /dev/null -w '%{{http_code}}' "$@" "http://127.0.0.1:$port/api/info"; }}
i=0
until [ "$(printf 'user = "opencode:%s"\\n' "$password" | code -K -)" = 200 ]; do
  i=$((i+1))
  if [ "$i" -gt {WAIT_TENTHS} ] || ! kill -0 "$server" 2>/dev/null; then i=failed; break; fi
  /bin/sleep 0.1
done
if [ "$i" = failed ] || [ "$(code)" != 401 ]; then
  echo "blackbox: {NOT_STARTED}" >&2; end -TERM; exec "$real" "$@"
fi
OPENCODE_PASSWORD=$password; export OPENCODE_PASSWORD
[ "$at" = 0 ] && set -- --server "http://127.0.0.1:$port" "$@"
i=0
[ "$at" = 0 ] || for each in "$@"; do
  [ "$i" = 0 ] && set --
  i=$((i+1)); set -- "$@" "$each"
  [ "$i" = "$at" ] && set -- "$@" --server "http://127.0.0.1:$port"
done
exec "$real" "$@"
"""

#: POSIX shell, run by the launcher once the profile text ``$t`` is final but for the internet limit's own cuts. For a start
#: that needs the server it opens one port in ``$t`` and puts :data:`INSIDE` before the program in ``"$@"``.
#: ``bb_client`` answers the argument ``--server`` follows, or "" when this start needs none: the command's last word
#: (``session list``), 0 for the screen. *bb_c* is the command's first word, or the word before when options with values came
#: first (*bb_f*): then any word may be a value, and only a command of :data:`ASKS` or :data:`ASKS_UNDER` is taken for one.
PRIVATE_SERVER = f"""bb_client() {{
  shift; bb_i=0; bb_c=""; bb_r=""; bb_f=""
  for bb_a in "$@"; do
    case $bb_a in --) break;; --server|--server=*|--standalone|--standalone=*|-h|--help|-v|--version) return;; esac
    bb_i=$((bb_i+1))
    case $bb_a in --print-logs) continue;; -*) [ -n "$bb_c" ] || bb_f=1; continue;; esac
    [ -z "$bb_r" ] || continue
    case "$bb_c $bb_a" in {ASKS_UNDER}) bb_r=$bb_i; continue;; esac
    if [ -z "$bb_c" ] || [ -n "$bb_f" ]; then bb_c=$bb_a; case $bb_a in {ASKS}) bb_r=$bb_i;; esac; fi
  done
  if [ -n "$bb_r" ]; then echo "$bb_r"; elif [ -n "$bb_f" ] || [ -z "$bb_c" ]; then echo 0; else
    case $bb_c in {ASKS_NONE}) ;; *) [ -d "$bb_c" ] && echo 0;; esac
  fi
}}
if printf '%s\\n' "$t" | /usr/bin/grep -qx '{SERVER_MARK}'; then
  bb_at=$(bb_client "$@"); bb_sp=""; bb_i=0
  while [ -n "$bb_at" ] && [ "$bb_i" -lt {PORT_TRIES} ]; do
    bb_i=$((bb_i+1)); bb_q=$(( $(/usr/bin/od -An -N2 -tu2 /dev/urandom) % {PORT_COUNT} + {FIRST_PORT} ))
    case $t in *":$bb_q\\""*) continue;; esac
    /usr/bin/nc -z -G 1 127.0.0.1 "$bb_q" >/dev/null 2>&1 || {{ bb_sp=$bb_q; break; }}
  done
  if [ -n "$bb_sp" ]; then
    t="$t
(allow network-outbound (remote ip \\"localhost:$bb_sp\\"))"
    set -- /bin/sh -c {quote_shell(INSIDE)} blackbox-opencode "$bb_sp" "$bb_at" "$@"
  fi
fi
"""


def server_lines(allowances: Allowances) -> list[str]:
    """The mark in OpenCode's own profile; nothing in any other."""
    return [SERVER_MARK] if allowances.agent == AGENT else []


__all__ = ["AGENT", "FIRST_PORT", "INSIDE", "NOT_STARTED", "PORT_COUNT", "PRIVATE_SERVER", "SERVER_MARK", "server_lines"]
