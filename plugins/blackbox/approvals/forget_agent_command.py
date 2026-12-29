"""``blackbox forget-agent <name>``: the person re-trusts a developer's own agent (``custom:<name>``, engine SDK P7):
the engine forgets which program the name is bound to, so the next use from the person's own program binds it again.

It lets another program become that agent (its permissions and rules), so it is a LOOSENING: held for the person
(``approvals.CUSTOM_FORGET_ROUTE``). The command asks through the bundled engine SDK client's owner connection
(``kernel.bundled_sdk``, I4), tells the person to confirm with ``blackbox approve`` in their own terminal, waits for
the answer, and the change applies once (``Change.wait`` sends it again). Usage::

    blackbox forget-agent my-bot
"""

from __future__ import annotations

import argparse
import sys
from typing import Any, TextIO

from ..kernel.display_safety import show_hidden
from .approve_command import _owner_client
from .store import APPROVAL_TTL_SECONDS

HOW_TO_CONFIRM = ("Re-trusting custom:{name} lets the next program that uses the name become it, so it needs your "
                  "confirmation: run `blackbox approve` in your own terminal (sudo asks for your password). Waiting…")


def forget_agent(name: str, out: TextIO, bb: Any = None) -> int:
    """Forget *name*'s binding through the engine (*bb*: an owner client; tests pass a fake). 0 only when the
    change applied; 1 when it was refused, ran out or is still held."""
    from ..kernel import bundled_sdk
    errors = bundled_sdk.client().errors
    bb = bb if bb is not None else _owner_client(out)
    if bb is None:
        return 1
    shown = show_hidden(name)
    try:
        change = bb.agents.forget(f"custom:{name}")
        if not change.applied:
            print(HOW_TO_CONFIRM.format(name=shown), file=out, flush=True)
            change = change.wait(timeout=APPROVAL_TTL_SECONDS)
    except errors.NotFound:
        print(f"No agent is bound to the name custom:{shown}: nothing to forget.", file=out)
        return 1
    except (errors.ApprovalDenied, errors.ApprovalExpired, errors.BlackboxError) as refused:
        print(f"Not forgotten: {show_hidden(refused.message)}. custom:{shown} stays bound to its program.", file=out)
        return 1
    # WHY check applied: ``Change.wait`` returns the change still held when its timeout passes first (and at once
    # when this client can not wait), so reaching here proves nothing was forgotten.
    if not change.applied:
        print(f"Not forgotten: it was still waiting for your confirmation when this command stopped waiting. "
              f"custom:{shown} stays bound to its program.", file=out)
        return 1
    print(f"Forgotten: the next time your own program uses custom:{shown}, it is bound to that program.", file=out)
    return 0


def cmd_forget_agent(args: argparse.Namespace) -> int:
    return forget_agent(args.name, sys.stdout)


def add_forget_agent_parser(sub: Any) -> None:
    parser = sub.add_parser("forget-agent", help="Re-trust a developer's own agent (custom:<name>): its name binds "
                                                 "again on its next use (asks for your confirmation)")
    parser.add_argument("name", help="the agent's name, without custom:")
    parser.set_defaults(func=cmd_forget_agent)


__all__ = ["HOW_TO_CONFIRM", "add_forget_agent_parser", "cmd_forget_agent", "forget_agent"]
