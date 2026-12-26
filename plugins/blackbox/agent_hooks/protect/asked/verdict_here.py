"""The verdict of a runtime that asks (OpenClaw's plugin), made here when Blackbox's service does not answer it.

A hooked agent's runner judges its call itself when the service is away (:mod:`..judge_apart`). A runtime that asks
``POST /api/v1/check`` instead runs THIS file: the same installed plugin, loaded the same way, answers with the same
rule for such a caller (``guard.caller_verdict``) in the shape of ``/api/guard/verdict``. It judges only: the asking
runtime records the finding under its own agent, as it does for the service's answer.

Standard library only until it loads the plugin; copied beside ``runner.py`` (``agent_hooks.RUNNER_FILES``). Its answer
is two lines, so the asker can tell a broken Blackbox from a call that broke the judgement:

* ``broken`` alone: the plugin does not load; the asker's own checks decide (fail open);
* ``ready``, said before the call is read, then ``{"verdict": …}``, or ``{"broken": <why>}`` when a plain call can not be
  judged either (fail open). ``ready`` and nothing more: this call stopped the judgement, and the asker refuses it.

Usage (:mod:`sdk.typescript`'s ``askRunner`` runs it, in the asking process's own folder and environment)::

    python3 -I -S verdict_here.py <deadline, epoch seconds> openclaw < {"tool_name": "exec", "args": {...}}
"""

from __future__ import annotations

import json
import os
import sys
import time


def _judged(events, agent: str, call: dict) -> dict:
    """The verdict on *call*, by the plugin *events* belongs to; a refusal when only this call can not be judged."""
    guard = events.guard

    def verdict(tool_name: str, args: object) -> dict:
        with events.action_context.judging_here(), events.one_entry_read(), events.one_snapshot():
            return guard.caller_verdict(tool_name, args, asked_cwd="", own_cwd=os.getcwd(), agent=agent)
    tool_name = str(call.get("tool_name") or "")
    try:
        return verdict(tool_name, call.get("args"))
    except Exception as broken:   # health: allow BLE001 -- told apart below: this call, or Blackbox itself
        refused = guard.refused_unjudged(broken, tool_name, lambda: verdict(*guard.PLAIN_CALL))
        if refused is None:
            raise
        return refused


def main(argv: list) -> None:
    """Load the plugin and say so, then read the call from stdin and answer it in one line."""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))   # -I: its own folder is put first by hand (runner.py)
    sys.dont_write_bytecode = not os.access(sys.path[0], os.W_OK)
    import judge_apart
    import judge_here
    judge_apart.ends_by(float(argv[1]) if len(argv) > 1 else time.time())
    out = os.dup(1)   # ours alone: what the plugin prints never mixes with the answer
    os.dup2(os.open(os.devnull, os.O_RDWR), 1)
    try:
        events = judge_here.load_events()
    except Exception:   # health: allow BLE001 -- a plugin that does not load is broken, whatever the reason
        events = None
    judge_apart.send(out, (judge_apart.BROKEN if events is None else judge_apart.READY) + b"\n")
    if events is None:
        return
    call = json.loads(sys.stdin.buffer.read().decode("utf-8", "surrogatepass"))
    try:
        answer = {"verdict": _judged(events, argv[2] if len(argv) > 2 else "", call)}
    except Exception as broken:   # health: allow BLE001 -- a plain call fails too: Blackbox is broken, not the call
        answer = {"broken": type(broken).__name__}
    judge_apart.send(out, json.dumps(answer, default=str).encode() + b"\n")


if __name__ == "__main__":
    main(sys.argv)
