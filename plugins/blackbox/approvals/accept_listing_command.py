"""``blackbox accept-listing`` — the person accepts that verified threat assets the DKG node no
longer lists are gone (review 2026-12-18).

An asset that leaves the node's list keeps every lookup at "could not tell" until the node proves the
drop with a full sync (``ruleset.live.asset_listing``). Where it cannot (no dashboard watching, a node
that never finishes), the person decides. Believing the smaller list stops checking against those
assets, so it waits for their approval like any change that weakens protection: asked on their own
terminal and proved with their password, as ``blackbox stop`` is (:mod:`.stop_command`).

Usage::

    blackbox accept-listing
"""

from __future__ import annotations

import argparse
from typing import Any, TextIO

from .approve_command import _owner_client, confirm_held, held_change, open_terminal
from .stop_command import Approve

NOT_RUNNING = ("Not accepted: Blackbox is not running. Start it with `blackbox dashboard`, then run "
               "`blackbox accept-listing` again.")


def accept_listing(tty: TextIO, bb: Any = None, confirm: Approve = confirm_held) -> int:
    """Accept through the engine (the bundled SDK client's owner connection; *bb*: tests pass fakes), asking the
    person on *tty*. 0 when accepted (or nothing was missing), 1 when not confirmed or refused, 2 when the engine
    is not running."""
    bb = bb if bb is not None else _owner_client(tty, NOT_RUNNING)
    if bb is None:
        return 2
    done = held_change(bb, tty, bb.threats.accept_listing, confirm=confirm,
                       asking="Accepting the smaller list of verified threat records needs your confirmation.",
                       declined="Not accepted: lookups go on saying they could not tell.", not_done="Not accepted")
    if done is None:
        return 1
    accepted, still_listed = int(done.accepted), int(done.still_listed)
    said = [f"Accepted: {accepted} verified asset(s) are taken as gone at the next refresh."] if accepted else []
    if still_listed:   # BB-097: never accepted while the node still lists them
        said.append(f"Not accepted: {still_listed} asset{'' if still_listed == 1 else 's'} the node still lists "
                    "unconfirmed; the node usually re-confirms them after a full sync or a node restart.")
    print(" ".join(said) or "Nothing to accept: no verified asset is missing from the node's list.", file=tty)
    return 0


def cmd_accept_listing(_args: argparse.Namespace) -> int:
    try:
        tty = open_terminal()
    except OSError:
        print("blackbox accept-listing needs your own terminal (it asks you there, and for your password).")
        return 2
    with tty:
        return accept_listing(tty)


def add_accept_listing_parser(sub: Any) -> None:
    sub.add_parser("accept-listing", help="Accept that verified threat records the DKG node no longer lists are gone "
                   "(asks for your password)").set_defaults(func=cmd_accept_listing)
