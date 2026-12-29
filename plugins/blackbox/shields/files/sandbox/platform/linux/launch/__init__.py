"""Codex started without its own sandbox on Linux, once the person said yes (BB-224; shared half: ``platform/codex_start``).

Codex's bubblewrap needs namespaces the sandbox refuses, and with them allowed (``nested-sandboxes``) its mounts still fail.
So Blackbox's own launcher is the program the sandbox starts: INSIDE, right before Codex, it reads by the canary that this very
process is in Blackbox's sandbox, asks for Codex's half, and becomes Codex. The internet limit holds in every start whose
policy names an ``egress-port`` (the root helper refuses the rest, or the start has no network at all); that its proxy
answers is tried from inside too.

Usage::

    codex_step(python)     # (before, inside) for posix_scripts.launcher_script
"""

from __future__ import annotations

from ...codex_start import ALLOWED_MARK, KEPT_MARK, SWITCH_ARGUMENTS, ask

#: How a sandbox policy starts a comment.
COMMENT = "#"
#: Set for the launcher's own second run only: ``yes <port>`` or ``no <port>`` from the policy. Whoever sets it by hand gains
#: nothing: it is read only where the canary proves the sandbox, and an agent inside could give Codex the option itself.
STEP = "BLACKBOX_CODEX_START"


def codex_step(python: str, plugin: str = "") -> tuple[str, str]:
    """The lines before the sandbox starts, and the ones inside it. Without a readable canary to prove the sandbox by, or
    with a policy that was changed after Blackbox wrote it (``$digest`` empty), Codex starts as it was."""
    before = f"""start=$real; unset {STEP}
  if [ -n "$digest" ] && [ -f "$canary" ] && [ -r "$canary" ] && [ -x "$here/codex" ]; then
    bb_cp=$(sed -n 's/^egress-port \\([0-9][0-9]*\\)$/\\1/p' "$profile" | head -n 1)
    if grep -qx '{COMMENT} {ALLOWED_MARK}' "$profile"; then {STEP}="yes $bb_cp"; start="$here/codex"
    elif grep -qx '{COMMENT} {KEPT_MARK}' "$profile"; then {STEP}="no $bb_cp"; start="$here/codex"; fi
    export {STEP}
  fi
  """
    inside = f"""if [ "$inside" = 1 ] && [ -n "${{{STEP}:-}}" ]; then
  bb_cy=${{{STEP}%% *}}; bb_cl="proxy:${{{STEP}#* }}"; unset {STEP}
  {ask(python, '"$bb_cy"', '"$bb_cl"', plugin)}  [ "$bb_cy" = yes ] || bb_cn=""
  set -- "$real" "$@"
  {SWITCH_ARGUMENTS}  exec "$@"
fi
"""
    return before, inside


__all__ = ["COMMENT", "STEP", "codex_step"]
