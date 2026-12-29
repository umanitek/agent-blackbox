"""The verdict of a runtime that asks (OpenClaw's plugin), made here when Blackbox's service does not answer it.

A hooked agent's runner judges its call itself when the service is away (:mod:`..judge_apart`). A runtime that asks
``POST /api/v1/check`` instead runs THIS file: the same installed plugin, loaded the same way, answers with the same
rule for such a caller (``guard.caller_verdict``) in the shape of ``/api/guard/verdict``. It judges only: the asking
runtime records the finding under its own agent, as it does for the service's answer.

Standard library only until it loads the plugin; copied beside ``runner.py`` (``agent_hooks.RUNNER_FILES``). Its answer
is two lines, so the asker can tell a broken Blackbox from a call that broke the judgement:

* ``broken`` alone: the plugin does not load, in a second fresh process either (:func:`_once_more`); the asker's own
  checks decide (fail open);
* ``ready``, said before the call is read, then ``{"verdict": …}``, or ``{"broken": <why>}`` when a plain call can not be
  judged either (fail open). ``ready`` and nothing more: this call stopped the judgement, or an upgrade is under way
  (``kernel.upgrade_window``), and the asker refuses it.

Usage (:mod:`sdk.typescript`'s ``askRunner`` runs it, in the asking process's own folder and environment)::

    python3 -I -S verdict_here.py <deadline, epoch seconds> openclaw < {"tool_name": "exec", "args": {...}}
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time

#: The last argument of the second, fresh process: it does not start a third.
AGAIN = "--again"


def _once_more(argv: list, raw: bytes) -> bytes:
    """What a fresh process of this file prints on the call *raw*. WHY: an upgrade swaps the plugin's folder, and a load
    under way then is half old, half new; only a plugin that fails twice is broken. It has the same deadline, and is waited for a little past it: the asker
    has stopped waiting by then and refuses the call, and never reads a late "broken"."""
    import judge_apart
    left = max(0.0, float(argv[1]) - time.time()) + judge_apart.ENDS_AFTER_SECONDS
    return subprocess.run([sys.executable, "-I", "-S", os.path.abspath(__file__), *argv[1:3], AGAIN], input=raw,  # health: allow HX011 -- our own file, the running interpreter
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=left, check=False).stdout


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
    load = judge_apart.load_begun(float(argv[1]) if len(argv) > 1 else time.time())
    try:
        events = judge_here.load_events()
    except Exception:   # health: allow BLE001 -- a plugin that does not load is broken, whatever the reason
        events = None
    first = len(argv) > 2 and AGAIN not in argv
    if events is None and first:
        judge_apart.send(out, _once_more(argv, sys.stdin.buffer.read()))
        return
    refused = events is None and judge_apart.upgrading()   # "ready" and nothing more: the asker refuses the call
    judge_apart.send(out, (judge_apart.BROKEN if events is None and not refused else judge_apart.READY) + b"\n")
    if events is None:
        return
    raw = sys.stdin.buffer.read()
    call = json.loads(raw.decode("utf-8", "surrogatepass"))
    try:
        answer = {"verdict": _judged(events, argv[2] if len(argv) > 2 else "", call)}
        if load:
            load.whole()
    except Exception as broken:   # health: allow BLE001 -- a plain call fails too: Blackbox is broken (or a mixed load)
        loaded, _, said = _once_more(argv, raw).partition(b"\n") if first else (b"", b"", b"")
        if loaded == judge_apart.READY:   # "ready" is said already; nothing after it: the asker refuses the call
            judge_apart.send(out, said)
            return
        if type(broken).__name__ == judge_apart.CHANGED or judge_apart.upgrading():
            return   # "ready" and nothing more: the asker refuses the call
        answer = {"broken": type(broken).__name__}
    judge_apart.send(out, json.dumps(answer, default=str).encode() + b"\n")


if __name__ == "__main__":
    main(sys.argv)
