"""``blackbox lookup <value>``: what the threat graph says about one value (a package, a domain, an address).

WHY a command: the local rule map (``ruleset.json``) is closed to agents (``kernel.protected_defaults.CLOSED_RECORDS``),
and Blackbox's own assistant looked values up there. It now asks the engine's threat lookup (``threats.lookup``,
through the bundled SDK, ``kernel.bundled_sdk``): a program without the owner key is an agent's client, and the engine
rate-limits an agent's lookups, so a value is answered one at a time and the map is never read whole.

Usage::

    blackbox lookup evil.example     # "evil.example: LISTED in the verified graph — ioc, high: C2 server"

Exit codes, for a script to branch on: 0 not listed, 1 LISTED, 3 could not tell (no engine, a graph it could not ask,
a value nothing was checked for, or any other error — never "not listed", and never Python's own exit 1 for an
uncaught error, which would read as LISTED), 4 too many lookups for now (the engine's limit for an agent). ``--help``
lists them.

WHY an error is said without the engine's words, and a listing as plain characters only (``term_safe``): without the
owner key the program on the port is not proven to be the engine (BB-201), and a graph's titles are written by outsiders.
"""

from __future__ import annotations

import argparse
from typing import Any

from ..kernel import threat_ids
from ..kernel.display_safety import term_safe

#: Exit codes: not listed, LISTED, could not tell (never "not listed"), and too many lookups for now.
NOT_LISTED, LISTED, COULD_NOT_TELL, TOO_MANY = 0, 1, 3, 4
#: The codes as ``--help`` shows them, for a script that branches on them.
EXIT_CODES_HELP = (f"exit codes: {NOT_LISTED} not listed, {LISTED} LISTED, {COULD_NOT_TELL} could not tell (no engine, a graph "
                   f"it could not ask, any other error: never \"not listed\"), {TOO_MANY} too many lookups for now")


def add_lookup_parser(sub: Any) -> None:
    parser = sub.add_parser("lookup", help="What the threat graph says about one value (a package, domain or address)",
                            epilog=EXIT_CODES_HELP)
    parser.add_argument("value", help="One exact value: a package (npm:name@1.0.0, name@1.0.0 or name), a domain, an IP address")
    parser.set_defaults(func=cmd_lookup)


def rules_from_engine(engine: Any = None) -> str:
    """The rules as the engine tells them (``threats.status``) — *engine* the owner's client when the caller has one,
    else an agent's — for ``status`` where the rule map may not be read; "could not tell" without an answer, never 0."""
    from ..kernel import bundled_sdk
    sdk = bundled_sdk.client()
    try:
        client = engine if engine is not None else sdk.connect()
        if engine is None and not client.running:
            return "could not tell (this program may not read the rule map, and Blackbox's engine is not running)"
        rules = client.threats.status()
    except sdk.errors.BlackboxError:   # WHY not its words: without the owner key they may be another program's (BB-201)
        return "could not tell (this program may not read the rule map, and the engine did not answer)"
    return f"{rules.verified_rules:,} verified and {rules.community_rules:,} community rules (the engine's)"


def cmd_lookup(args: argparse.Namespace) -> int:
    """Look *args.value* up and return its exit code (module doc)."""
    value = str(args.value)
    try:
        return _lookup(value)
    except Exception as failed:  # health: allow BLE001 -- WHY: an uncaught error exits 1, which here means LISTED
        print(f"{value}: could not tell — the lookup failed ({type(failed).__name__})")
        return COULD_NOT_TELL


def _lookup(value: str) -> int:
    from ..kernel import bundled_sdk
    sdk = bundled_sdk.client()
    engine = None   # a connect that fails leaves no engine to ask for the progress
    try:
        engine = sdk.connect()
        if not engine.running:
            print(f"{value}: could not tell — Blackbox's engine is not running")
            return COULD_NOT_TELL
        match = engine.threats.lookup(value)
    except sdk.errors.RateLimited as busy:
        print(f"{value}: could not tell yet — too many lookups; try again {_when(busy.retry_after)}")
        return TOO_MANY
    except sdk.errors.InvalidRequest:   # an answer about the value, said in this program's own words
        print(f"{value}: could not tell — {threat_ids.NOTHING_CHECKED}")
        return COULD_NOT_TELL
    except sdk.errors.BlackboxError as failed:
        print(f"{value}: could not tell — the engine did not answer it ({type(failed).__name__})" + _progress(engine))
        return COULD_NOT_TELL
    checked, hint = _plain(getattr(match, "checked", ())), term_safe(getattr(match, "hint", ""))
    if not match.found:
        print(f"{value}: not listed in the threat graph" + (f" (checked as: {', '.join(checked)})" if checked else ""))
        _say_hint(hint)
        return NOT_LISTED
    print(f"{value}: LISTED in the {term_safe(match.tier) or 'threat'} graph — {term_safe(match.category) or 'unknown kind'}, "
          f"{term_safe(match.severity) or 'unknown severity'}" + (f": {term_safe(match.title)}" if match.title else ""))
    matches = _plain(getattr(match, "matches", ()))
    if matches:
        print(f"  matched: {', '.join(matches)}")
    _say_hint(hint)
    return LISTED


def _plain(items: Any) -> list[str]:
    """Each of the answer's *items* (None: none) as plain characters."""
    return [term_safe(item) for item in items or ()]


def _when(seconds: Any) -> str:
    """When to try again: the engine's ``Retry-After`` seconds, or "in a moment" when it gave none."""
    return f"in {seconds:.0f} s" if isinstance(seconds, (int, float)) and seconds >= 1 else "in a moment"


def _progress(engine: Any) -> str:
    """How far the verified graph's download has come, when the engine says (its owner's meter); "" otherwise."""
    try:
        status = engine.threats.status()
        held, size = getattr(status, "downloaded_assets", None), getattr(status, "graph_assets", None)
    except Exception:  # health: allow BLE001 -- the progress is a courtesy; the could-not-tell answer stands without it
        return ""
    if isinstance(held, int) and isinstance(size, int) and size:
        return f" (the verified graph holds {held:,} of {size:,} assets so far)"
    return ""


def _say_hint(hint: str) -> None:
    """The engine's hint when its check was not the exact one (``give ecosystem:name@version …``)."""
    if hint:
        print(f"  {hint}")


__all__ = ["COULD_NOT_TELL", "EXIT_CODES_HELP", "LISTED", "NOT_LISTED", "TOO_MANY", "add_lookup_parser", "cmd_lookup", "rules_from_engine"]
