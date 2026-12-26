"""Smart local ports (founder decision, safer defaults; LOOP-001 cycles 43-44): an agent reaches the
local ports its own launches open and the ports the person allowed, but none of the services the
person or another program runs (Blackbox's node, databases, other apps).

The agent attack: a sandboxed agent talking to anything that listens on this Mac, such as a database
with no password, another app's local API, or Blackbox's own node.

How:
- Every launch STAMPS its sandbox: it refuses made-up Mach service names (:data:`AGENT_MARK`, and
  one name per set bit of the profile's 16-bit id, :func:`agent_id`). Every process the agent starts
  inherits the stamp, even once its parent has exited. The agent can not stamp a process it does not
  sandbox itself, and it can not unstamp its own.
- The root helper (``helper/src/platform/macos/egress_ports.rs`` LISTENING) lists every listening
  port with its holder's id, which it gets by asking the kernel which names that process's sandbox
  refuses (sandbox_check, no log line): ``<port>`` for a non-agent holder, ``<port> <id>`` for an
  agent's process.
- At each start, the launcher refuses every port in that list that is held by anything other than
  this profile's own launches, except the person's ports and the dashboard (:data:`SMART_MARK`).
  Hermes starts a fresh shell for every tool call, so a dev server or test database started in one
  call is reached from the next (same profile id). A port the agent opens later is not in the list
  at all, so it is reached.

- The internet limit closes every local port, the agent's own servers' too. The profile then names the usual dev-server ports
  (:data:`DEV_MARK`, DEC-457), and the launcher opens those no other program holds, over TCP, as the last rule. Only from a
  whole list written within :data:`STALE_SECONDS`: without one nobody knows what else holds them, and none opens (said).

What can not be told apart:
- A program that starts later on an opened dev-server port is reached by the agents already running.
- The dashboard port stays reachable, because the agent's hooks run inside the same sandbox.
- Two profiles whose names give the same id (1 in 65,536) reach each other's servers.
- Without the helper (no root-owned list) local services stay reachable and the terminal says so
  (DEC-194). A list older than :data:`STALE_SECONDS` is used but SAID (BB-068). A list cut at the
  helper's cap of 2,000 ports is used and SAID.

Usage::

    smart_lines(allowances)                         # ['; smart-local-ports 3000 9700']
    smart_ports_script(LISTENING, owner=0)           # the launcher's shell, before the sandbox starts
"""

from __future__ import annotations

from typing import AbstractSet as Set

from ....permissions import Allowances, dev_ports
from ..profile import PORTS_MARK
from ..sbpl import REFUSAL_TAG

#: The marker line: the ports kept reachable follow it.
SMART_MARK = "; smart-local-ports"
#: The root helper's snapshot of every listening port (helper/src/platform/macos/egress_ports.rs LISTENING).
LISTENING = "/Library/Application Support/Blackbox/listening-ports"
#: The made-up Mach service name every agent launch's sandbox refuses; ``<AGENT_MARK>.<bit>`` for each
#: set bit of its profile's id (egress_ports.rs AGENT_MARK, the same names; a drift test holds them).
AGENT_MARK = "com.blackbox.sandbox.agent"
#: Bits of a profile's id.
AGENT_ID_BITS = 16
#: Past this age, in seconds, the list is said to be stale (the helper rewrites it every 20 s).
STALE_SECONDS = 60
#: What the terminal is told without a trusted snapshot.
UNAVAILABLE = "smart local ports need system protection: local services stay reachable for this agent"
#: What the terminal is told when the list is old (the helper is likely not running).
STALE = "the list of running services is old (is system protection running?): services started since are reachable"
#: What the terminal is told when the helper cut the list at its cap.
CUT = "more services are listening than smart local ports can refuse: some stay reachable"
#: The marker line of the usual dev-server ports a limited agent may reach (``permissions/dev_ports.py``).
DEV_MARK = "; dev-ports"
#: What the terminal is told when none of them could be opened.
DEV_CLOSED = "the usual dev-server ports stay closed for this start: Blackbox has no up-to-date list of the running services"
KIND = "local-ports"


def smart_lines(allowances: Allowances) -> list[str]:
    """The marker, while ``local-ports`` is not refused (refused: every local port is closed already)."""
    if "local-ports" in allowances.refused:
        return []
    keep = sorted({*allowances.ports, *([allowances.dashboard_port] if allowances.dashboard_port else [])})
    return [" ".join([SMART_MARK, *map(str, keep)])]


def dev_port_lines(closed: Set[int]) -> list[str]:
    """The marker naming the dev-server ports a limited agent may get, less the ones *closed* to it whoever holds them."""
    return [" ".join([DEV_MARK, *(str(port) for port in dev_ports.DEV_PORTS if port not in closed)])]


def agent_id_shell() -> str:
    """POSIX shell setting ``bb_id`` to the profile ``$p``'s id: cksum of its file name without ``.sb``,
    modulo 2**AGENT_ID_BITS. Any rule works as long as one launcher computes it the same way each time."""
    return f"""bb_me=${{p##*/}}; bb_me=${{bb_me%.sb}}
bb_id=$(( $(printf '%s' "$bb_me" | /usr/bin/cksum | /usr/bin/cut -d' ' -f1) % {2 ** AGENT_ID_BITS} ))
"""


def smart_ports_script(listening: str = LISTENING, owner: int = 0) -> str:
    """POSIX shell, run by the launcher after the profile text ``$t`` is made.
    - It stamps the sandbox with the profile's id.
    - While the profile carries :data:`SMART_MARK`, it refuses each port of the root helper's list
      *listening* (trusted only when *owner* owns it) that is held by anything but this profile's own
      launches. The kept ports and ``$port`` (the agent's own proxy) are left out.
    - The refusals go above the reachable ports (LES-138).
    A test passes a stand-in owner."""
    tag = f'(with message \\"{REFUSAL_TAG}{KIND}:$n\\")'
    return agent_id_shell() + f"""bb_stamp='(deny mach-lookup (global-name "{AGENT_MARK}")'; bb_b=0
while [ $bb_b -lt {AGENT_ID_BITS} ]; do
  [ $(( (bb_id >> bb_b) & 1 )) -eq 1 ] && bb_stamp="$bb_stamp (global-name \\"{AGENT_MARK}.$bb_b\\")"
  bb_b=$((bb_b + 1))
done
t="$t
$bb_stamp)"
bb_keep=$(printf '%s\n' "$t" | /usr/bin/sed -n 's/^{SMART_MARK} *//p' | /usr/bin/head -n 1)
if printf '%s\n' "$t" | /usr/bin/grep -q '^{SMART_MARK}'; then
  bb_s='{listening}'
  if [ -f "$bb_s" ] && [ "$(/usr/bin/stat -f %u "$bb_s")" = {owner} ]; then
    [ $(( $(/bin/date +%s) - $(/usr/bin/stat -f %m "$bb_s") )) -gt {STALE_SECONDS} ] && echo "blackbox: {STALE}" >&2
    /usr/bin/grep -q '^cut [0-9]' "$bb_s" && echo "blackbox: {CUT}" >&2
    bb_x=$(/usr/bin/awk -v me="$bb_id" -v keep=" $bb_keep $port " -v tag="{tag}" '
      $1 ~ /^[1-9][0-9]*$/ && length($1) <= 5 && $1 + 0 <= 65535 && NF <= 2 {{
        if (NF == 2 && $2 == me) mine[$1] = 1; else other[$1] = 1 }}
      END {{ for (q in other) if (index(keep, " " q " ") == 0) printf "(deny network-outbound (remote ip \\"localhost:%s\\") %s)\\n", q, tag }}' "$bb_s")
    if [ -n "$bb_x" ]; then
      t=$(printf '%s\n' "$t" | BB_X="$bb_x
" /usr/bin/awk 'index($0, "{PORTS_MARK}") == 1 && !done {{ printf "%s", ENVIRON["BB_X"]; done = 1 }} {{ print }} END {{ if (!done) printf "%s", ENVIRON["BB_X"] }}')
    fi
  else
    echo "blackbox: {UNAVAILABLE}" >&2
  fi
fi
""" + _dev_ports_script(listening, owner)


def _dev_ports_script(listening: str, owner: int) -> str:
    """The last step of :func:`smart_ports_script`: while the profile carries :data:`DEV_MARK`, the dev-server ports no other
    program holds are allowed after every other line."""
    return f"""bb_dev=$(printf '%s\n' "$t" | /usr/bin/sed -n 's/^{DEV_MARK} *//p' | /usr/bin/head -n 1)
if [ -n "$bb_dev" ]; then
  bb_s='{listening}'; bb_open=""
  if [ -f "$bb_s" ] && [ "$(/usr/bin/stat -f %u "$bb_s")" = {owner} ]; then
    bb_age=$(( $(/bin/date +%s) - $(/usr/bin/stat -f %m "$bb_s") ))
    [ $bb_age -ge 0 ] && [ $bb_age -le {STALE_SECONDS} ] && bb_open=$(/usr/bin/awk -v me="$bb_id" -v dev="$bb_dev" '
      $1 == "cut" {{ whole = 0; exit }}
      $1 ~ /^[1-9][0-9]*$/ {{ whole = 1; if (NF != 2 || $2 != me) other[$1] = 1 }}
      END {{ if (!whole) exit
        printf "; dev-server ports no other program held"; n = split(dev, d, " ")
        for (i = 1; i <= n; i++) if (!(d[i] in other)) printf "\\n(allow network-outbound (remote tcp \\"localhost:%s\\"))", d[i] }}' "$bb_s")
  fi
  if [ -n "$bb_open" ]; then t="$t
$bb_open"
  else echo "blackbox: {DEV_CLOSED}" >&2; fi
fi
"""


__all__ = ["AGENT_ID_BITS", "AGENT_MARK", "CUT", "DEV_CLOSED", "DEV_MARK", "LISTENING", "SMART_MARK", "STALE", "STALE_SECONDS", "UNAVAILABLE", "agent_id_shell", "dev_port_lines", "smart_lines", "smart_ports_script"]
