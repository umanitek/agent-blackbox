"""``blackbox stop`` and ``blackbox start`` — the person's Stop from a terminal (FIX-0617, BB-006).

Both speak to the engine only through the bundled engine SDK client's owner connection (``kernel.bundled_sdk``, I4).
``stop`` asks for ``protection.set(stopped=True)``. That turns every check and the agent sandbox off, so the engine
holds it for the person; the command then asks them on their own terminal and proves the yes with their sudo
password (``blackbox approve``'s flow, :func:`.approve_command.held_change`), and the Stop, sent again, applies. A
script or an agent can not answer: the question is on ``/dev/tty`` and the proof needs the password.

``start`` turns protection back on. It only strengthens, so it applies at once — through the engine when it answers,
else directly (``audit.protection_log.start_protection``): protection never waits for a running engine.

``blackbox attach --no-auto`` (stop protecting the agents added later) is held and confirmed the same way
(:func:`stop_new_agents`, BB-288); ``attach`` is handed the function by the CLI, as it may not import this package.

Usage::

    blackbox stop
    blackbox start
"""

from __future__ import annotations

import argparse
from typing import Any, Callable, TextIO

from ..audit import protection_log
from .approve_command import _owner_client, add_approve_parser, confirm_held, held_change, open_terminal

#: How a held change is confirmed (``blackbox approve`` on the owner client; tests pass a fake).
Approve = Callable[[Any, TextIO], int]
#: What blackbox stop says when no engine answers: a Stop is confirmed through it.
NOT_RUNNING = ("Not stopped: Blackbox is not running, and a Stop is confirmed through it. Start it with "
               "`blackbox dashboard`, then run `blackbox stop` again.")


def stop(tty: TextIO, bb: Any = None, confirm: Approve = confirm_held) -> int:
    """Stop protection, asking the person on *tty* (*bb*: the owner client; tests pass fakes). 0 when stopped,
    1 when not confirmed or refused, 2 when the engine is not running."""
    bb = bb if bb is not None else _owner_client(tty, NOT_RUNNING)
    if bb is None:
        return 2
    state = held_change(bb, tty, lambda: bb.protection.set(stopped=True), confirm=confirm,
                        asking="Stopping Blackbox needs your confirmation.",
                        declined="Not stopped: protection stays on.", not_done="Not stopped")
    if state is None:
        return 1
    if not state.stopped:
        print("Not stopped: protection stays on.", file=tty)
        return 1
    print("Blackbox is stopped: agents are not checked or sandboxed. Agents already running in the sandbox "
          "stay in it until you restart them. `blackbox start` turns protection back on.", file=tty)
    return 0


#: What blackbox attach --no-auto says when no engine answers.
NEW_AGENTS_NOT_RUNNING = ("Not changed: Blackbox is not running, and this is confirmed through it. Start it with "
                          "`blackbox dashboard`, then run `blackbox attach --no-auto` again.")


def stop_new_agents(open_tty: Callable[[], TextIO] = open_terminal, bb: Any = None, confirm: Approve = confirm_held) -> bool:
    """Stop protecting the agents added later, once the person confirmed it on their own terminal: the change goes to
    the engine, which holds it as it does the dashboard's. True when it is off (*open_tty*, *bb*: tests pass fakes)."""
    try:
        tty = open_tty()
    except OSError:
        print("Not changed: blackbox attach --no-auto needs your own terminal (it asks you there, and sudo asks for your password).")
        return False
    with tty:
        bb = bb if bb is not None else _owner_client(tty, NEW_AGENTS_NOT_RUNNING)
        saved = held_change(bb, tty, lambda: bb.settings.set(auto_attach=False), confirm=confirm,
                            asking="No longer protecting the agents you add later needs your confirmation.",
                            declined="Not changed: agents added later are still protected automatically.",
                            not_done="Not changed") if bb is not None else None
        if saved is not None and saved.auto_attach is not False:   # saved, yet the environment's value wins over it
            print("Saved, but BLACKBOX_AUTO_ATTACH still turns it on: agents added later are protected.", file=tty)
    return saved is not None and saved.auto_attach is False


def start(bb: Any = None) -> int:
    """Turn protection back on: through the engine when it answers (*bb*: tests pass a fake), else directly."""
    from ..kernel import bundled_sdk
    sdk = bundled_sdk.client()
    started = False
    try:
        bb = bb if bb is not None else bundled_sdk.connect()
        if bb.running and bb.scope == "owner":
            started = bb.protection.set(stopped=False).value.stopped is False
    except sdk.errors.BlackboxError:
        started = False
    if not started:
        protection_log.start_protection("terminal")   # strengthening needs no one's approval, and never waits for the engine
    print("Blackbox is protecting your agents again. Agents started while it was stopped run outside the sandbox until you restart them.")
    return 0


def cmd_stop(_args: argparse.Namespace) -> int:
    try:
        tty = open_terminal()
    except OSError:
        print("blackbox stop needs your own terminal (it asks you there, and sudo asks for your password).")
        return 2
    with tty:
        return stop(tty)


def cmd_start(_args: argparse.Namespace) -> int:
    return start()


def add_terminal_parsers(sub: Any) -> None:
    """``blackbox approve``, ``stop``, ``start``, ``accept-listing`` and ``forget-agent``: the commands the person answers on their own terminal."""
    add_approve_parser(sub)
    from .forget_agent_command import add_forget_agent_parser
    add_forget_agent_parser(sub)
    from .accept_listing_command import add_accept_listing_parser   # it uses this module's send
    add_accept_listing_parser(sub)
    sub.add_parser("stop", help="Stop all protection until `blackbox start` (asks for your password)").set_defaults(func=cmd_stop)
    sub.add_parser("start", help="Turn protection back on after `blackbox stop`").set_defaults(func=cmd_start)
